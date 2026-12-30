//! A check in Debug builds of the compiler: a unit that asks for the layout of a type during semantic
//! analysis has an incremental dependency on it. Without one it keeps its old answer when the layout
//! changes in a later update. `Type.assertHasLayout`, which every such question passes through, calls it.
//!
//! What code generation and the linker ask for is not checked here: that is `LayoutUses`.

const std = @import("std");
const Allocator = std.mem.Allocator;

const InternPool = @import("InternPool.zig");
const Sema = @import("Sema.zig");
const Type = @import("Type.zig");
const Zcu = @import("Zcu.zig");

const enabled = std.debug.runtime_safety;

/// The innermost unit under analysis on this thread. The check is off while this is `null`.
threadlocal var current: if (enabled) ?*Sema else void = if (enabled) null else {};

pub const Outer = if (enabled) ?*Sema else void;

/// Pass the result to `leave`. `null` is for work on behalf of no unit.
pub fn enter(sema: ?*Sema) Outer {
    if (!enabled) return;
    defer current = sema;
    return current;
}

pub fn leave(outer: Outer) void {
    if (enabled) current = outer;
}

/// `ty` is a struct, union or enum type.
pub fn asked(ty: Type, zcu: *const Zcu) void {
    if (!enabled) return;
    const sema = current orelse return;
    if (!zcu.comp.config.incremental) return;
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
    const ip = &zcu.intern_pool;
    var types: std.array_hash_map.Auto(InternPool.Index, void) = .empty;
    defer types.deinit(sema.gpa);
    for (sema.dependencies.keys()) |dependee| switch (dependee) {
        .type_layout => |ty| try types.put(sema.gpa, ty, {}),
        else => {},
    };
    var index: usize = 0;
    while (index < types.count()) : (index += 1) {
        const ty = types.keys()[index];
        if (ty == wanted) return true;
        switch (ip.indexToKey(ty)) {
            .struct_type => for (ip.loadStructType(ty).field_types.get(ip)) |inner| try types.put(sema.gpa, inner, {}),
            .union_type => {
                try types.put(sema.gpa, ip.loadUnionType(ty).enum_tag_type, {});
                for (ip.loadUnionType(ty).field_types.get(ip)) |inner| try types.put(sema.gpa, inner, {});
            },
            .tuple_type => |tuple| for (tuple.types.get(ip)) |inner| try types.put(sema.gpa, inner, {}),
            .array_type => |array| try types.put(sema.gpa, array.child, {}),
            .vector_type => |vector| try types.put(sema.gpa, vector.child, {}),
            .opt_type => |child| try types.put(sema.gpa, child, {}),
            .error_union_type => |error_union| try types.put(sema.gpa, error_union.payload_type, {}),
            else => {},
        }
    }
    return false;
}
