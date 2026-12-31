//! The struct, union and enum types whose layouts decide what some types, values or code are lowered to.
//!
//! Machine code and data hold sizes, field offsets, the bytes of constants and addresses inside them.
//! All of these follow from layouts, and none of them is part of an interned type or value:
//! `&item.name` stays the same value when a field before `name` grows, and so does
//! `Item{ .buffer = undefined, .count = 5 }`. Whoever lowers them is out of date all the same, so an
//! `AnalUnit` needs every type in here as an incremental dependency (`Sema.dependOnValueLayouts` and `Sema.dependOnAirLayouts`).
//!
//! For a function this looks at the finished AIR (`addAir`), not at the places where a value comes in.
//! There are too many of those: the body itself, generic arguments, captures, and values that sit in
//! a type (comptime fields, default values, sentinels, parameters with one possible value). Whatever
//! code generation will see is in the AIR.

const std = @import("std");
const Allocator = std.mem.Allocator;

const Air = @import("Air.zig");
const InternPool = @import("InternPool.zig");
const Type = @import("Type.zig");
const Value = @import("Value.zig");
const Zcu = @import("Zcu.zig");

const LayoutUses = @This();

/// Only `struct_type`, `union_type` and `enum_type`.
types: std.array_hash_map.Auto(InternPool.Index, void),
/// The values whose own form depends on the definition of one of `types`. See `outdatedValue`.
values: std.array_hash_map.Auto(InternPool.Index, void),
/// The types and unnamed constants that were followed already.
seen: std.hash_map.AutoHashMapUnmanaged(InternPool.Index, void),

pub const empty: LayoutUses = .{ .types = .empty, .values = .empty, .seen = .empty };

pub fn deinit(uses: *LayoutUses, gpa: Allocator) void {
    uses.types.deinit(gpa);
    uses.values.deinit(gpa);
    uses.seen.deinit(gpa);
}

fn firstTime(uses: *LayoutUses, gpa: Allocator, index: InternPool.Index) Allocator.Error!bool {
    return !(try uses.seen.getOrPut(gpa, index)).found_existing;
}

/// Adds the types which a value of type `ty` holds. Those inside another of them are left out: a layout
/// is resolved again whenever one inside it is.
pub fn addType(uses: *LayoutUses, gpa: Allocator, zcu: *const Zcu, ty: Type) Allocator.Error!void {
    const ip = &zcu.intern_pool;
    if (@backingInt(ty.toIntern()) < InternPool.static_len) return;
    switch (ip.indexToKey(ty.toIntern())) {
        .struct_type, .union_type, .enum_type => try uses.types.put(gpa, ty.toIntern(), {}),
        .array_type => |array| try uses.addType(gpa, zcu, .fromInterned(array.child)),
        .vector_type => |vector| try uses.addType(gpa, zcu, .fromInterned(vector.child)),
        .opt_type => |child| try uses.addType(gpa, zcu, .fromInterned(child)),
        .error_union_type => |error_union| try uses.addType(gpa, zcu, .fromInterned(error_union.payload_type)),
        .tuple_type => |tuple| if (try uses.firstTime(gpa, ty.toIntern())) {
            for (tuple.types.get(ip)) |field_ty| try uses.addType(gpa, zcu, .fromInterned(field_ty));
        },
        // They decide whether a function exists at run time, and with that the bytes of its address.
        .func_type => |func| if (try uses.firstTime(gpa, ty.toIntern())) {
            for (func.param_types.get(ip)) |param_ty| try uses.addType(gpa, zcu, .fromInterned(param_ty));
            try uses.addType(gpa, zcu, .fromInterned(func.return_type));
        },
        .spirv_type => if (ty.isSpirvRuntimeArray(zcu)) try uses.addType(gpa, zcu, ty.childType(zcu)),
        // A pointer is lowered to the same bytes whatever it points to, and so are the rest.
        .int_type,
        .ptr_type,
        .anyframe_type,
        .simple_type,
        .opaque_type,
        .error_set_type,
        .inferred_error_set_type,
        => {},
        // Values, not types.
        .undef,
        .simple_value,
        .@"extern",
        .func,
        .int,
        .err,
        .error_union,
        .enum_literal,
        .enum_tag,
        .float,
        .ptr,
        .slice,
        .opt,
        .aggregate,
        .un,
        .bitpack,
        .memoized_call,
        => unreachable,
    }
}

/// Adds the types which decide the bytes or the address that `val` is lowered to: those it holds, those
/// held by the unnamed constants it points to (however far down), and those it points into.
///
/// The value behind a pointer to a `Nav` is not followed: that `Nav` is a unit of its own.
pub fn addValue(uses: *LayoutUses, gpa: Allocator, zcu: *const Zcu, val: Value) Allocator.Error!void {
    const ip = &zcu.intern_pool;
    if (@backingInt(val.toIntern()) < InternPool.static_len) return;
    switch (ip.indexToKey(val.toIntern())) {
        // Numbers, names and functions are the same whatever the layouts are, and a type as a value has
        // no bytes at all.
        .simple_value, .@"extern", .func, .int, .err, .enum_literal, .float => {},
        .int_type,
        .ptr_type,
        .array_type,
        .vector_type,
        .opt_type,
        .anyframe_type,
        .error_union_type,
        .simple_type,
        .struct_type,
        .tuple_type,
        .union_type,
        .opaque_type,
        .spirv_type,
        .enum_type,
        .func_type,
        .error_set_type,
        .inferred_error_set_type,
        => {},

        .undef => |ty| try uses.addType(gpa, zcu, .fromInterned(ty)),
        .enum_tag => |enum_tag| {
            try uses.addType(gpa, zcu, .fromInterned(enum_tag.ty));
            try uses.values.put(gpa, val.toIntern(), {});
        },
        .bitpack => |bitpack| {
            try uses.addType(gpa, zcu, .fromInterned(bitpack.ty));
            try uses.values.put(gpa, val.toIntern(), {});
        },
        .opt => |opt| {
            try uses.addType(gpa, zcu, .fromInterned(opt.ty));
            if (opt.val != .none) try uses.addValue(gpa, zcu, .fromInterned(opt.val));
        },
        .error_union => |error_union| {
            try uses.addType(gpa, zcu, .fromInterned(error_union.ty));
            switch (error_union.val) {
                .err_name => {},
                .payload => |payload| try uses.addValue(gpa, zcu, .fromInterned(payload)),
            }
        },
        .un => |un| {
            try uses.addType(gpa, zcu, .fromInterned(un.ty));
            try uses.values.put(gpa, val.toIntern(), {});
            if (un.tag != .none) try uses.addValue(gpa, zcu, .fromInterned(un.tag));
            try uses.addValue(gpa, zcu, .fromInterned(un.val));
        },
        .aggregate => |aggregate| {
            try uses.addType(gpa, zcu, .fromInterned(aggregate.ty));
            if (ip.indexToKey(aggregate.ty) == .struct_type) try uses.values.put(gpa, val.toIntern(), {});
            switch (aggregate.storage) {
                .bytes => {},
                .elems => |elems| for (elems) |elem| try uses.addValue(gpa, zcu, .fromInterned(elem)),
                .repeated_elem => |elem| try uses.addValue(gpa, zcu, .fromInterned(elem)),
            }
        },
        .slice => |slice| try uses.addValue(gpa, zcu, .fromInterned(slice.ptr)),
        .ptr => |ptr| switch (ptr.base_addr) {
            .int, .comptime_alloc => {},
            // A `Nav` whose type has no bits has no address, only a made up one, until its type gets some.
            .nav => |nav| if (ip.getNav(nav).resolved) |resolved| {
                try uses.addType(gpa, zcu, .fromInterned(resolved.type));
            },
            .uav => |uav| try uses.addPointee(gpa, zcu, uav.val),
            .comptime_field => |field_val| try uses.addPointee(gpa, zcu, field_val),
            .eu_payload, .opt_payload => |base| try uses.addBase(gpa, zcu, .fromInterned(base)),
            .arr_elem => |base_index| try uses.addBase(gpa, zcu, .fromInterned(base_index.base)),
            .field => |base_index| {
                try uses.addBase(gpa, zcu, .fromInterned(base_index.base));
                try uses.values.put(gpa, val.toIntern(), {});
            },
        },
        .memoized_call => unreachable,
    }
}

fn addPointee(uses: *LayoutUses, gpa: Allocator, zcu: *const Zcu, index: InternPool.Index) Allocator.Error!void {
    // Constants can share constants, so each one is followed once.
    if (!try uses.firstTime(gpa, index)) return;
    const pointee: Value = .fromInterned(index);
    // Not only for its bytes: like a `Nav` it has no address while its type has no bits.
    try uses.addType(gpa, zcu, pointee.typeOf(zcu));
    try uses.addValue(gpa, zcu, pointee);
}

/// For a pointer into what `base` points to: its offset in there, and `base` itself.
fn addBase(uses: *LayoutUses, gpa: Allocator, zcu: *const Zcu, base: Value) Allocator.Error!void {
    try uses.addType(gpa, zcu, base.typeOf(zcu).childType(zcu));
    try uses.addValue(gpa, zcu, base);
}

/// Returns a value in `uses` that was made for an earlier definition of its type and does not fit the
/// current one, for example one with fewer fields. Lowering it is impossible.
///
/// Whoever still holds such a value is a leftover of an earlier update, like an instance of a generic
/// function for a comptime argument that is written differently now: everything that is referenced in
/// this update was handed values of the current definition.
///
/// Asserts that the layouts of all `types` are resolved.
pub fn outdatedValue(uses: *const LayoutUses, zcu: *const Zcu) ?InternPool.Index {
    const ip = &zcu.intern_pool;
    for (uses.values.keys()) |val| {
        const fits = switch (ip.indexToKey(val)) {
            .enum_tag => |enum_tag| ip.typeOf(enum_tag.int) == ip.loadEnumType(enum_tag.ty).int_tag_type,
            .bitpack => |bitpack| ip.typeOf(bitpack.backing_int_val) == switch (ip.indexToKey(bitpack.ty)) {
                .struct_type => ip.loadStructType(bitpack.ty).packed_backing_int_type,
                .union_type => ip.loadUnionType(bitpack.ty).packed_backing_int_type,
                else => unreachable,
            },
            .un => |un| fits: {
                if (un.tag == .none) break :fits true;
                const union_obj = ip.loadUnionType(un.ty);
                if (ip.typeOf(un.tag) != union_obj.enum_tag_type) break :fits false;
                const enum_obj = ip.loadEnumType(union_obj.enum_tag_type);
                const int_tag = ip.indexToKey(un.tag).enum_tag.int;
                if (ip.typeOf(int_tag) != enum_obj.int_tag_type) break :fits false;
                const field_index = enum_obj.tagValueIndex(ip, int_tag) orelse break :fits false;
                break :fits ip.typeOf(un.val) == union_obj.field_types.get(ip)[field_index];
            },
            .aggregate => |aggregate| fits: {
                const field_types = ip.loadStructType(aggregate.ty).field_types.get(ip);
                switch (aggregate.storage) {
                    .bytes => for (field_types) |field_ty| {
                        if (field_ty != .u8_type) break :fits false;
                    },
                    .elems => |elems| {
                        if (elems.len != field_types.len) break :fits false;
                        for (elems, field_types) |elem, field_ty| if (ip.typeOf(elem) != field_ty) break :fits false;
                    },
                    .repeated_elem => |elem| for (field_types) |field_ty| {
                        if (ip.typeOf(elem) != field_ty) break :fits false;
                    },
                }
                break :fits true;
            },
            .ptr => |ptr| fits: {
                const field = ptr.base_addr.field;
                const base_ty = Value.fromInterned(field.base).typeOf(zcu).childType(zcu).toIntern();
                break :fits switch (ip.indexToKey(base_ty)) {
                    .struct_type => field.index < ip.loadStructType(base_ty).field_types.len,
                    .union_type => field.index < ip.loadUnionType(base_ty).field_types.len,
                    else => true, // a slice or a tuple, neither has an earlier definition
                };
            },
            else => unreachable,
        };
        if (!fits) return val;
    }
    return null;
}

/// Whether a value of type `ty` can be lowered to other bytes when a layout changes. `false` for the
/// many constants that are only text or numbers.
pub fn canChangeValue(zcu: *const Zcu, ty: Type) bool {
    return switch (zcu.intern_pool.indexToKey(ty.toIntern())) {
        .int_type, .simple_type, .error_set_type, .inferred_error_set_type, .func_type, .opaque_type => false,
        .array_type => |array| canChangeValue(zcu, .fromInterned(array.child)),
        .vector_type => |vector| canChangeValue(zcu, .fromInterned(vector.child)),
        .opt_type => |child| canChangeValue(zcu, .fromInterned(child)),
        // A pointer can be an address in a struct.
        else => true,
    };
}

/// Adds the types which decide the machine code of a function, except those behind a runtime-known
/// pointer: `Sema` resolves such a layout, and so depends on it, before it adds an instruction that
/// goes through the pointer.
///
/// The switch in here has no `else`, so a new instruction does not compile until it is handled.
pub fn addAir(uses: *LayoutUses, gpa: Allocator, zcu: *const Zcu, air: *const Air) Allocator.Error!void {
    const walk: Walk = .{ .uses = uses, .gpa = gpa, .zcu = zcu, .air = air };
    try walk.body(air.getMainBody());
}

const Walk = struct {
    uses: *LayoutUses,
    gpa: Allocator,
    zcu: *const Zcu,
    air: *const Air,

    fn ty(walk: Walk, used: Type) Allocator.Error!void {
        return walk.uses.addType(walk.gpa, walk.zcu, used);
    }

    fn value(walk: Walk, used: InternPool.Index) Allocator.Error!void {
        return walk.uses.addValue(walk.gpa, walk.zcu, .fromInterned(used));
    }

    fn ref(walk: Walk, used: Air.Inst.Ref) Allocator.Error!void {
        if (used == .none) return;
        // Otherwise it is the result of an instruction, whose type is added with that instruction.
        if (used.toInterned()) |index| try walk.value(index);
    }

    fn refs(walk: Walk, used: []const Air.Inst.Ref) Allocator.Error!void {
        for (used) |one| try walk.ref(one);
    }

    fn body(walk: Walk, insts: []const Air.Inst.Index) Allocator.Error!void {
        const air = walk.air;
        const tags = air.instructions.items(.tag);
        const datas = air.instructions.items(.data);

        for (insts) |inst| {
            const data = datas[@backingInt(inst)];
            switch (tags[@backingInt(inst)]) {
                .inferred_alloc, .inferred_alloc_comptime => unreachable,

                .arg => try walk.ty(data.arg.ty),

                .add,
                .add_safe,
                .add_optimized,
                .add_wrap,
                .add_sat,
                .sub,
                .sub_safe,
                .sub_optimized,
                .sub_wrap,
                .sub_sat,
                .mul,
                .mul_safe,
                .mul_optimized,
                .mul_wrap,
                .mul_sat,
                .div_float,
                .div_float_optimized,
                .div_trunc,
                .div_trunc_optimized,
                .div_floor,
                .div_floor_optimized,
                .div_exact,
                .div_exact_optimized,
                .div_ceil,
                .div_ceil_optimized,
                .rem,
                .rem_optimized,
                .mod,
                .mod_optimized,
                .max,
                .min,
                .bit_and,
                .bit_or,
                .xor,
                .shr,
                .shr_exact,
                .shl,
                .shl_exact,
                .shl_sat,
                .cmp_lt,
                .cmp_lt_optimized,
                .cmp_lte,
                .cmp_lte_optimized,
                .cmp_eq,
                .cmp_eq_optimized,
                .cmp_gte,
                .cmp_gte_optimized,
                .cmp_gt,
                .cmp_gt_optimized,
                .cmp_neq,
                .cmp_neq_optimized,
                .store,
                .store_safe,
                .set_union_tag,
                .array_elem_val,
                .slice_elem_val,
                .ptr_elem_val,
                .memset,
                .memset_safe,
                .memcpy,
                .memmove,
                .atomic_store_unordered,
                .atomic_store_monotonic,
                .atomic_store_release,
                .atomic_store_seq_cst,
                .legalize_vec_elem_val,
                => {
                    try walk.ref(data.bin_op.lhs);
                    try walk.ref(data.bin_op.rhs);
                },

                .not,
                .bit_cast,
                .bit_cast_safe,
                .ptr_cast,
                .ptr_from_int,
                .int_from_ptr,
                .error_cast,
                .error_from_int,
                .int_from_error,
                .union_from_enum,
                .clz,
                .ctz,
                .popcount,
                .byte_swap,
                .bit_reverse,
                .abs,
                .load,
                .fptrunc,
                .fpext,
                .int_cast,
                .int_cast_safe,
                .trunc,
                .optional_payload,
                .optional_payload_ptr,
                .optional_payload_ptr_set,
                .wrap_optional,
                .unwrap_errunion_payload,
                .unwrap_errunion_err,
                .unwrap_errunion_payload_ptr,
                .unwrap_errunion_err_ptr,
                .errunion_payload_ptr_set,
                .wrap_errunion_payload,
                .wrap_errunion_err,
                .struct_field_ptr_index_0,
                .struct_field_ptr_index_1,
                .struct_field_ptr_index_2,
                .struct_field_ptr_index_3,
                .get_union_tag,
                .slice_len,
                .slice_ptr,
                .ptr_slice_len_ptr,
                .ptr_slice_ptr_ptr,
                .array_to_slice,
                .array_to_vector,
                .int_from_float,
                .int_from_float_optimized,
                .int_from_float_safe,
                .int_from_float_optimized_safe,
                .float_from_int,
                .splat,
                .error_set_has_value,
                .addrspace_cast,
                .c_va_arg,
                .c_va_copy,
                => {
                    try walk.ty(data.ty_op.ty);
                    try walk.ref(data.ty_op.operand);
                },

                .alloc,
                .ret_ptr,
                .c_va_start,
                => try walk.ty(data.ty),

                .ptr_add,
                .ptr_sub,
                .add_with_overflow,
                .sub_with_overflow,
                .mul_with_overflow,
                .shl_with_overflow,
                .slice,
                .slice_elem_ptr,
                .ptr_elem_ptr,
                => {
                    const bin = air.extraData(Air.Bin, data.ty_pl.payload).data;
                    try walk.ty(data.ty_pl.ty);
                    try walk.ref(bin.lhs);
                    try walk.ref(bin.rhs);
                },

                .block, .loop => {
                    const block = air.unwrapBlock(inst);
                    try walk.ty(block.ty);
                    try walk.body(block.body);
                },
                .dbg_inline_block => {
                    const block = air.unwrapDbgBlock(inst);
                    try walk.ty(block.ty);
                    try walk.body(block.body);
                },

                .sqrt,
                .sin,
                .cos,
                .tan,
                .exp,
                .exp2,
                .log,
                .log2,
                .log10,
                .floor,
                .ceil,
                .round,
                .trunc_float,
                .neg,
                .neg_optimized,
                .is_null,
                .is_non_null,
                .is_null_ptr,
                .is_non_null_ptr,
                .is_err,
                .is_non_err,
                .is_err_ptr,
                .is_non_err_ptr,
                .ret,
                .ret_safe,
                .ret_load,
                .is_named_enum_value,
                .tag_name,
                .error_name,
                .cmp_lte_errors_len,
                .c_va_end,
                .set_err_return_trace,
                => try walk.ref(data.un_op),

                .br, .switch_dispatch => try walk.ref(data.br.operand),

                .cmp_vector, .cmp_vector_optimized => {
                    const extra = air.extraData(Air.VectorCmp, data.ty_pl.payload).data;
                    try walk.ty(data.ty_pl.ty);
                    try walk.ref(extra.lhs);
                    try walk.ref(extra.rhs);
                },

                .reduce, .reduce_optimized => try walk.ref(data.reduce.operand),

                .struct_field_ptr, .agg_field_val, .spirv_runtime_array_len => {
                    const extra = air.extraData(Air.StructField, data.ty_pl.payload).data;
                    try walk.ty(data.ty_pl.ty);
                    try walk.ref(extra.struct_operand);
                },

                .shuffle_one => {
                    const shuffle = air.unwrapShuffleOne(walk.zcu, inst);
                    try walk.ty(shuffle.result_ty);
                    try walk.ref(shuffle.operand);
                    for (shuffle.mask) |mask| switch (mask.unwrap()) {
                        .elem => {},
                        .value => |val| try walk.value(val),
                    };
                },
                .shuffle_two => {
                    const shuffle = air.unwrapShuffleTwo(walk.zcu, inst);
                    try walk.ty(shuffle.result_ty);
                    try walk.ref(shuffle.operand_a);
                    try walk.ref(shuffle.operand_b);
                },

                .cmpxchg_weak, .cmpxchg_strong => {
                    const extra = air.extraData(Air.Cmpxchg, data.ty_pl.payload).data;
                    try walk.ty(data.ty_pl.ty);
                    try walk.ref(extra.ptr);
                    try walk.ref(extra.expected_value);
                    try walk.ref(extra.new_value);
                },

                .aggregate_init => {
                    const aggregate_ty = data.ty_pl.ty;
                    const elems_len: usize = @intCast(aggregate_ty.arrayLen(walk.zcu));
                    try walk.ty(aggregate_ty);
                    try walk.refs(@ptrCast(air.extra.items[data.ty_pl.payload..][0..elems_len]));
                },
                .union_init => {
                    const extra = air.extraData(Air.UnionInit, data.ty_pl.payload).data;
                    try walk.ty(data.ty_pl.ty);
                    try walk.ref(extra.init);
                },

                .field_parent_ptr => {
                    const extra = air.extraData(Air.FieldParentPtr, data.ty_pl.payload).data;
                    // The result is a pointer. Its address comes from the offset in the type it points to.
                    try walk.ty(data.ty_pl.ty.childType(walk.zcu));
                    try walk.ref(extra.field_ptr);
                },

                .atomic_load => try walk.ref(data.atomic_load.ptr),
                .prefetch => try walk.ref(data.prefetch.ptr),
                .runtime_nav_ptr => try walk.ty(data.ty_nav.ty),

                .select, .mul_add, .legalize_vec_store_elem => {
                    const bin = air.extraData(Air.Bin, data.pl_op.payload).data;
                    try walk.ref(data.pl_op.operand);
                    try walk.ref(bin.lhs);
                    try walk.ref(bin.rhs);
                },

                .atomic_rmw => {
                    const extra = air.extraData(Air.AtomicRmw, data.pl_op.payload).data;
                    try walk.ref(data.pl_op.operand);
                    try walk.ref(extra.operand);
                },

                .call,
                .call_always_tail,
                .call_never_tail,
                .call_never_inline,
                => {
                    const call = air.unwrapCall(inst);
                    try walk.ref(call.callee);
                    try walk.refs(call.args);
                    // How arguments and the result are passed depends on their types.
                    const callee_ty = air.typeOf(call.callee, &walk.zcu.intern_pool);
                    const fn_ty = switch (callee_ty.zigTypeTag(walk.zcu)) {
                        .@"fn" => callee_ty,
                        .pointer => callee_ty.childType(walk.zcu),
                        else => unreachable,
                    };
                    const fn_info = walk.zcu.typeToFunc(fn_ty).?;
                    for (fn_info.param_types.get(&walk.zcu.intern_pool)) |param_ty| try walk.ty(.fromInterned(param_ty));
                    try walk.ty(.fromInterned(fn_info.return_type));
                },

                .dbg_var_ptr, .dbg_var_val, .dbg_arg_inline => try walk.ref(data.pl_op.operand),

                .@"try", .try_cold => {
                    const unwrapped = air.unwrapTry(inst);
                    try walk.ref(unwrapped.error_union);
                    try walk.body(unwrapped.else_body);
                },
                .try_ptr, .try_ptr_cold => {
                    const unwrapped = air.unwrapTryPtr(inst);
                    try walk.ty(unwrapped.error_union_payload_ptr_ty);
                    try walk.ref(unwrapped.error_union_ptr);
                    try walk.body(unwrapped.else_body);
                },

                .cond_br => {
                    const cond_br = air.unwrapCondBr(inst);
                    try walk.ref(cond_br.condition);
                    try walk.body(cond_br.then_body);
                    try walk.body(cond_br.else_body);
                },
                .switch_br, .loop_switch_br => {
                    const switch_br = air.unwrapSwitch(inst);
                    try walk.ref(switch_br.operand);
                    var cases = switch_br.iterateCases();
                    while (cases.next()) |case| {
                        try walk.refs(case.items);
                        for (case.ranges) |range| try walk.refs(&range);
                        try walk.body(case.body);
                    }
                    try walk.body(cases.elseBody());
                },

                .assembly => {
                    const assembly = air.unwrapAsm(inst);
                    try walk.ty(data.ty_pl.ty);
                    try walk.refs(assembly.outputs);
                    try walk.refs(assembly.inputs);
                    try walk.value(assembly.clobbers);
                },

                .legalize_compiler_rt_call => try walk.refs(air.unwrapCompilerRtCall(inst).args),

                .trap,
                .breakpoint,
                .ret_addr,
                .frame_addr,
                .unreach,
                .wasm_memory_size,
                .work_item_id,
                .work_group_size,
                .work_group_id,
                .dbg_stmt,
                .dbg_empty_stmt,
                .err_return_trace,
                .save_err_return_trace_index,
                .repeat,
                => {},

                .wasm_memory_grow => try walk.ref(data.pl_op.operand),
            }
        }
    }
};
