//! A check in Debug builds of the compiler: a unit that asks for the layout of a type has an incremental
//! dependency on it, be it during semantic analysis or while its machine code or its bytes are made.
//! Without one it keeps its old answer when the layout changes in a later update. `Type.assertHasLayout`,
//! which every such question passes through, calls it.
//!
//! Code is made on other threads, after the analysis: `remember` keeps what a unit depends on for them.
//! What the linker writes later on behalf of several units (`null` below) is not checked.

const std = @import("std");
const Allocator = std.mem.Allocator;

const InternPool = @import("InternPool.zig");
const Sema = @import("Sema.zig");
const Type = @import("Type.zig");
const Zcu = @import("Zcu.zig");
const assert = std.debug.assert;

const enabled = std.debug.runtime_safety;

/// The innermost unit under analysis on this thread. The check is off while this is `null`.
threadlocal var current: if (enabled) ?*Sema else void = if (enabled) null else {};

pub const Outer = if (enabled) ?*Sema else void;

const Types = std.array_hash_map.Auto(InternPool.Index, void);

/// The unit whose code or bytes this thread makes, and the layouts it depends on.
threadlocal var code: if (enabled) ?struct { unit: InternPool.AnalUnit, types: Types } else void = if (enabled) null else {};

/// Kept in `Zcu`. For each function and each declaration the layouts it depends on.
pub const Remembered = if (enabled) struct {
    mutex: std.Io.Mutex = .init,
    units: std.array_hash_map.Auto(InternPool.AnalUnit, []const InternPool.Index) = .empty,

    pub fn deinit(remembered: *Remembered, gpa: Allocator) void {
        for (remembered.units.values()) |types| gpa.free(types);
        remembered.units.deinit(gpa);
    }
} else struct {
    pub fn deinit(_: *Remembered, _: Allocator) void {}
};

/// Pass the result to `leave`. `null` is for work on behalf of no unit.
pub fn enter(sema: ?*Sema) Outer {
    if (!enabled) return;
    defer current = sema;
    return current;
}

pub fn leave(outer: Outer) void {
    if (enabled) current = outer;
}

/// Call when all dependencies of `sema.owner`, a function or a declaration, are known.
pub fn remember(sema: *Sema) Allocator.Error!void {
    if (!enabled) return;
    const zcu = sema.pt.zcu;
    if (!zcu.comp.config.incremental) return;
    const gpa = sema.gpa;
    var types: std.ArrayList(InternPool.Index) = .empty;
    defer types.deinit(gpa);
    for (sema.dependencies.keys()) |dependee| switch (dependee) {
        .type_layout => |ty| try types.append(gpa, ty),
        else => {},
    };
    const kept = try types.toOwnedSlice(gpa);
    errdefer gpa.free(kept);
    zcu.layout_check.mutex.lockUncancelable(zcu.comp.io);
    defer zcu.layout_check.mutex.unlock(zcu.comp.io);
    const gop = try zcu.layout_check.units.getOrPut(gpa, sema.owner);
    if (gop.found_existing) gpa.free(gop.value_ptr.*);
    gop.value_ptr.* = kept;
}

/// Before the code or the bytes of `unit` are made. Then call `leaveCode`. Without memory for it there is
/// no check.
pub fn enterCode(zcu: *Zcu, unit: InternPool.AnalUnit) void {
    if (!enabled) return;
    if (!zcu.comp.config.incremental) return;
    assert(code == null);
    var types: Types = .empty;
    zcu.layout_check.mutex.lockUncancelable(zcu.comp.io);
    defer zcu.layout_check.mutex.unlock(zcu.comp.io);
    const kept = zcu.layout_check.units.get(unit) orelse return;
    for (kept) |ty| types.put(zcu.gpa, ty, {}) catch return types.deinit(zcu.gpa);
    code = .{ .unit = unit, .types = types };
}

pub fn leaveCode(zcu: *Zcu) void {
    if (!enabled) return;
    if (code) |*of| of.types.deinit(zcu.gpa);
    code = null;
}

fn askedByCode(ty: Type, zcu: *const Zcu) void {
    if (code == null or code.?.types.contains(ty.toIntern())) return;
    // The check itself asks for layouts.
    var of = code.?;
    code = null;
    defer code = of;
    if (isBuiltIn(ty, zcu)) return;
    if (addInner(zcu, &of.types, ty.toIntern()) catch return) return;
    std.debug.panic("the code of '{f}' asks for the layout of '{s}' without depending on it", .{
        @constCast(zcu).fmtAnalUnit(of.unit), ty.containerTypeName(&zcu.intern_pool).toSlice(&zcu.intern_pool),
    });
}

/// `ty` is a struct, union or enum type.
pub fn asked(ty: Type, zcu: *const Zcu) void {
    if (!enabled) return;
    if (!zcu.comp.config.incremental) return;
    const sema = current orelse return askedByCode(ty, zcu);
    if (sema.dependencies.contains(.{ .type_layout = ty.toIntern() })) return;

    // The check itself asks for layouts.
    current = null;
    defer current = sema;

    if (sema.owner.unwrap() == .type_layout and sema.owner.unwrap().type_layout == ty.toIntern()) return;
    if (isBuiltIn(ty, zcu)) return;
    const depends = dependsThroughOther(sema, zcu, ty.toIntern()) catch return;
    if (depends) return;
    std.debug.panic("'{f}' asks for the layout of '{f}' without depending on it", .{
        sema.pt.zcu.fmtAnalUnit(sema.owner), ty.fmt(sema.pt),
    });
}

/// The types in `std.lang` and what they are made of only change together with the compiler.
fn isBuiltIn(ty: Type, zcu: *const Zcu) bool {
    return std.mem.startsWith(u8, ty.containerTypeName(&zcu.intern_pool).toSlice(&zcu.intern_pool), "lang.") or
        std.mem.startsWith(u8, ty.containerTypeName(&zcu.intern_pool).toSlice(&zcu.intern_pool), "@typeInfo(lang.");
}

/// A layout is resolved again whenever one inside it is, so it is enough to depend on the outer one.
fn dependsThroughOther(sema: *Sema, zcu: *const Zcu, wanted: InternPool.Index) Allocator.Error!bool {
    var types: Types = .empty;
    defer types.deinit(sema.gpa);
    for (sema.dependencies.keys()) |dependee| switch (dependee) {
        .type_layout => |ty| try types.put(sema.gpa, ty, {}),
        else => {},
    };
    return addInner(zcu, &types, wanted);
}

/// Adds the types inside of `types`, until `wanted` is among them.
fn addInner(zcu: *const Zcu, types: *Types, wanted: InternPool.Index) Allocator.Error!bool {
    const ip = &zcu.intern_pool;
    const gpa = zcu.gpa;
    var index: usize = 0;
    while (index < types.count()) : (index += 1) {
        const ty = types.keys()[index];
        if (ty == wanted) return true;
        switch (ip.indexToKey(ty)) {
            .struct_type => for (ip.loadStructType(ty).field_types.get(ip)) |inner| try types.put(gpa, inner, {}),
            .union_type => {
                try types.put(gpa, ip.loadUnionType(ty).enum_tag_type, {});
                for (ip.loadUnionType(ty).field_types.get(ip)) |inner| try types.put(gpa, inner, {});
            },
            .tuple_type => |tuple| for (tuple.types.get(ip)) |inner| try types.put(gpa, inner, {}),
            .array_type => |array| try types.put(gpa, array.child, {}),
            .vector_type => |vector| try types.put(gpa, vector.child, {}),
            .opt_type => |child| try types.put(gpa, child, {}),
            .error_union_type => |error_union| try types.put(gpa, error_union.payload_type, {}),
            else => {},
        }
    }
    return false;
}
