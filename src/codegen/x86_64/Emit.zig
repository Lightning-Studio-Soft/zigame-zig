//! This file contains the functionality for emitting x86_64 MIR as machine code

lower: Lower,
bin_file: *link.File,
pt: Zcu.PerThread,
pic: bool,
atom_id: link.File.AtomId,
debug_output: link.File.DebugInfoOutput,
w: *std.Io.Writer,

prev_di_loc: Loc,
/// Relative to the beginning of `code`.
prev_di_pc: usize,

code_offset_mapping: std.ArrayList(u32),
relocs: std.ArrayList(Reloc),
table_relocs: std.ArrayList(TableReloc),

/// The frame the prologue sets up, for the Windows unwind tables.
prologue: Prologue = .{},

pub const Error = Lower.Error || error{
    AlreadyReported,
    EmitFail,
    NotFile,
} || std.posix.MMapError || std.posix.MRemapError || link.File.UpdateDebugInfoError;

pub fn emitMir(emit: *Emit) Error!void {
    const comp = emit.bin_file.comp;
    const gpa = comp.gpa;
    try emit.code_offset_mapping.resize(gpa, emit.lower.mir.instructions.len);
    emit.relocs.clearRetainingCapacity();
    emit.table_relocs.clearRetainingCapacity();
    var local_index: usize = 0;
    for (0..emit.lower.mir.instructions.len) |mir_i| {
        const mir_index: Mir.Inst.Index = @intCast(mir_i);
        emit.code_offset_mapping.items[mir_index] = @intCast(emit.w.end);
        const lowered = try emit.lower.lowerMir(mir_index);
        var lowered_relocs = lowered.relocs;
        lowered_inst: for (lowered.insts, 0..) |lowered_inst, lowered_index| {
            if (lowered_inst.prefix == .directive) {
                const start_offset: u32 = @intCast(emit.w.end);
                emit.prologue.directive(lowered_inst);
                switch (emit.debug_output) {
                    .dwarf => |dwarf| switch (lowered_inst.encoding.mnemonic) {
                        .@".cfi_def_cfa" => try dwarf.genDebugFrame(start_offset, .{ .def_cfa = .{
                            .reg = lowered_inst.ops[0].reg.dwarfNum(),
                            .off = lowered_inst.ops[1].imm.signed,
                        } }),
                        .@".cfi_def_cfa_register" => try dwarf.genDebugFrame(start_offset, .{
                            .def_cfa_register = lowered_inst.ops[0].reg.dwarfNum(),
                        }),
                        .@".cfi_def_cfa_offset" => try dwarf.genDebugFrame(start_offset, .{
                            .def_cfa_offset = lowered_inst.ops[0].imm.signed,
                        }),
                        .@".cfi_adjust_cfa_offset" => try dwarf.genDebugFrame(start_offset, .{
                            .adjust_cfa_offset = lowered_inst.ops[0].imm.signed,
                        }),
                        .@".cfi_offset" => try dwarf.genDebugFrame(start_offset, .{ .offset = .{
                            .reg = lowered_inst.ops[0].reg.dwarfNum(),
                            .off = lowered_inst.ops[1].imm.signed,
                        } }),
                        .@".cfi_val_offset" => try dwarf.genDebugFrame(start_offset, .{ .val_offset = .{
                            .reg = lowered_inst.ops[0].reg.dwarfNum(),
                            .off = lowered_inst.ops[1].imm.signed,
                        } }),
                        .@".cfi_rel_offset" => try dwarf.genDebugFrame(start_offset, .{ .rel_offset = .{
                            .reg = lowered_inst.ops[0].reg.dwarfNum(),
                            .off = lowered_inst.ops[1].imm.signed,
                        } }),
                        .@".cfi_register" => try dwarf.genDebugFrame(start_offset, .{ .register = .{
                            lowered_inst.ops[0].reg.dwarfNum(),
                            lowered_inst.ops[1].reg.dwarfNum(),
                        } }),
                        .@".cfi_restore" => try dwarf.genDebugFrame(start_offset, .{
                            .restore = lowered_inst.ops[0].reg.dwarfNum(),
                        }),
                        .@".cfi_undefined" => try dwarf.genDebugFrame(start_offset, .{
                            .undefined = lowered_inst.ops[0].reg.dwarfNum(),
                        }),
                        .@".cfi_same_value" => try dwarf.genDebugFrame(start_offset, .{
                            .same_value = lowered_inst.ops[0].reg.dwarfNum(),
                        }),
                        .@".cfi_remember_state" => try dwarf.genDebugFrame(start_offset, .remember_state),
                        .@".cfi_restore_state" => try dwarf.genDebugFrame(start_offset, .restore_state),
                        .@".cfi_escape" => try dwarf.genDebugFrame(start_offset, .{
                            .escape = lowered_inst.ops[0].bytes,
                        }),
                        else => unreachable,
                    },
                    .none => {},
                }
                continue;
            }
            var reloc_info_buf: [2]RelocInfo = undefined;
            var reloc_info_index: usize = 0;
            const ip = &emit.pt.zcu.intern_pool;
            while (lowered_relocs.len > 0 and
                lowered_relocs[0].lowered_inst_index == lowered_index) : ({
                lowered_relocs = lowered_relocs[1..];
                reloc_info_index += 1;
            }) reloc_info_buf[reloc_info_index] = .{
                .op_index = lowered_relocs[0].op_index,
                .off = lowered_relocs[0].off,
                .target = target: switch (lowered_relocs[0].target) {
                    .inst => |inst| .{ .inst = inst },
                    .table => .table,
                    .nav => |nav| {
                        const symbol_id = try codegen.genNavRef(
                            emit.bin_file,
                            emit.pt,
                            nav,
                        );
                        const target_symbol: RelocInfo.Target.Symbol = if (ip.getNav(nav).getExtern(ip)) |@"extern"| .{
                            .symbol = symbol_id,
                            .is_extern = switch (@"extern".visibility) {
                                .default => true,
                                .hidden, .protected => false,
                            },
                            .is_dll_import = @"extern".is_dll_import,
                            .force_pcrel_direct = switch (@"extern".relocation) {
                                .any => false,
                                .pcrel => true,
                            },
                        } else .{ .symbol = symbol_id, .is_extern = false };
                        if (ip.getNav(nav).resolved.?.@"threadlocal" and comp.config.any_non_single_threaded) {
                            break :target .{ .tlv = target_symbol };
                        } else {
                            break :target .{ .symbol = target_symbol };
                        }
                    },
                    .uav => |uav| .{ .symbol = .{
                        .symbol = try emit.bin_file.lowerUav(
                            emit.pt,
                            uav.val,
                            Type.fromInterned(uav.orig_ty).ptrAlignment(emit.pt.zcu),
                        ),
                        .is_extern = false,
                    } },
                    .lazy_sym => |lazy_sym| .{ .symbol = .{
                        .symbol = if (emit.bin_file.cast(.elf)) |elf_file|
                            @fromBackingInt(@intCast(
                                elf_file.zigObjectPtr().?.getOrCreateMetadataForLazySymbol(elf_file, emit.pt, lazy_sym) catch |err|
                                    return emit.fail("{s} creating lazy symbol", .{@errorName(err)}),
                            ))
                        else if (emit.bin_file.cast(.elf2)) |elf|
                            try elf.lazySymbol(lazy_sym)
                        else if (emit.bin_file.cast(.macho)) |macho_file|
                            @fromBackingInt(@intCast(macho_file.getZigObject().?.getOrCreateMetadataForLazySymbol(macho_file, emit.pt, lazy_sym) catch |err|
                                return emit.fail("{s} creating lazy symbol", .{@errorName(err)})))
                        else if (emit.bin_file.cast(.coff2)) |coff|
                            @fromBackingInt(@intCast(@backingInt(try coff.lazySymbol(lazy_sym))))
                        else
                            return emit.fail("lazy symbols unimplemented for {s}", .{@tagName(emit.bin_file.tag)}),
                        .is_extern = false,
                    } },
                    .extern_func => |extern_func| .{ .symbol = .{
                        .symbol = if (emit.bin_file.cast(.elf)) |elf_file|
                            @fromBackingInt(@intCast(try elf_file.getGlobalSymbol(extern_func.toSlice(&emit.lower.mir).?, null)))
                        else if (emit.bin_file.cast(.elf2)) |elf| try elf.externSymbol(.{
                            .name = extern_func.toSlice(&emit.lower.mir).?,
                            .lib_name = null,
                            .type = .FUNC,
                        }) else if (emit.bin_file.cast(.macho)) |macho_file|
                            @fromBackingInt(@intCast(try macho_file.getGlobalSymbol(extern_func.toSlice(&emit.lower.mir).?, null)))
                        else if (emit.bin_file.cast(.coff2)) |coff| @fromBackingInt(@intCast(@backingInt(try coff.globalSymbol(.{
                            .name = extern_func.toSlice(&emit.lower.mir).?,
                        })))) else return emit.fail("external symbol unimplemented for {s}", .{@tagName(emit.bin_file.tag)}),
                        .is_extern = true,
                    } },
                },
            };
            const reloc_info = reloc_info_buf[0..reloc_info_index];
            for (reloc_info) |*reloc| switch (reloc.target) {
                .inst, .table => {},
                .symbol => |target| {
                    switch (lowered_inst.encoding.mnemonic) {
                        .call => {
                            reloc.target = .{ .branch = target };
                            if (target.is_dll_import and emit.bin_file.cast(.coff2) != null) {
                                try emit.encodeInst(try .new(.none, .call, &.{
                                    .{ .mem = .initRip(.ptr, 0) },
                                }, emit.lower.target), reloc_info);
                            } else {
                                try emit.encodeInst(lowered_inst, reloc_info);
                            }
                            continue :lowered_inst;
                        },
                        else => {},
                    }
                    if (emit.bin_file.cast(.elf) != null or emit.bin_file.cast(.elf2) != null) {
                        if (!emit.pic) switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .imm = .s(0) },
                            }, emit.lower.target), reloc_info),
                            .mov => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initSib(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, .{}) },
                            }, emit.lower.target), reloc_info),
                            else => unreachable,
                        } else if (target.is_extern) switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.ptr, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => {
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initRip(.ptr, 0) },
                                }, emit.lower.target), reloc_info);
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, .{ .base = .{
                                        .reg = lowered_inst.ops[0].reg.to64(),
                                    } }) },
                                }, emit.lower.target), &.{});
                            },
                            else => unreachable,
                        } else switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .lea, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.none, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, 0) },
                            }, emit.lower.target), reloc_info),
                            else => unreachable,
                        }
                    } else if (emit.bin_file.cast(.macho)) |_| {
                        if (target.is_extern) switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.ptr, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => {
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initRip(.ptr, 0) },
                                }, emit.lower.target), reloc_info);
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, .{ .base = .{
                                        .reg = lowered_inst.ops[0].reg.to64(),
                                    } }) },
                                }, emit.lower.target), &.{});
                            },
                            else => unreachable,
                        } else switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .lea, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.none, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, 0) },
                            }, emit.lower.target), reloc_info),
                            else => unreachable,
                        }
                    } else if (emit.bin_file.cast(.coff2)) |_| {
                        if (target.is_dll_import) switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.ptr, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => {
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initRip(.ptr, 0) },
                                }, emit.lower.target), reloc_info);
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, .{ .base = .{
                                        .reg = lowered_inst.ops[0].reg.to64(),
                                    } }) },
                                }, emit.lower.target), &.{});
                            },
                            else => unreachable,
                        } else switch (lowered_inst.encoding.mnemonic) {
                            .lea => try emit.encodeInst(try .new(.none, .lea, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(.none, 0) },
                            }, emit.lower.target), reloc_info),
                            .mov => try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initRip(lowered_inst.ops[reloc.op_index].mem.sib.ptr_size, 0) },
                            }, emit.lower.target), reloc_info),
                            else => unreachable,
                        }
                    } else return emit.fail("TODO implement relocs for {s}", .{
                        @tagName(emit.bin_file.tag),
                    });
                    continue :lowered_inst;
                },
                .branch, .tls => unreachable,
                .tlv => |target| {
                    if (emit.bin_file.cast(.elf) != null or emit.bin_file.cast(.elf2) != null) {
                        // TODO handle extern TLS vars, i.e., emit GD model
                        if (emit.pic) switch (lowered_inst.encoding.mnemonic) {
                            .lea, .mov => {
                                // Here, we currently assume local dynamic TLS vars, and so
                                // we emit LD model.
                                try emit.encodeInst(try .new(.none, .lea, &.{
                                    .{ .reg = .rdi },
                                    .{ .mem = .initRip(.none, 0) },
                                }, emit.lower.target), &.{.{
                                    .op_index = 1,
                                    .target = .{ .tls = target.symbol },
                                }});
                                try emit.encodeInst(try .new(.none, .call, &.{
                                    .{ .imm = .s(0) },
                                }, emit.lower.target), &.{.{
                                    .op_index = 0,
                                    .target = .{ .branch = .{
                                        .symbol = if (emit.bin_file.cast(.elf)) |elf_file| @fromBackingInt(@intCast(try elf_file.getGlobalSymbol(
                                            "__tls_get_addr",
                                            if (comp.config.link_libc) "c" else null,
                                        ))) else if (emit.bin_file.cast(.elf2)) |elf| try elf.externSymbol(.{
                                            .name = "__tls_get_addr",
                                            .lib_name = if (comp.config.link_libc) "c" else null,
                                            .type = .FUNC,
                                        }) else unreachable,
                                        .is_extern = true,
                                    } },
                                }});
                                try emit.encodeInst(try .new(.none, lowered_inst.encoding.mnemonic, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(.none, .{
                                        .base = .{ .reg = .rax },
                                        .disp = std.math.minInt(i32),
                                    }) },
                                }, emit.lower.target), reloc_info);
                            },
                            else => unreachable,
                        } else switch (lowered_inst.encoding.mnemonic) {
                            .lea, .mov => {
                                // Since we are linking statically, we emit LE model directly.
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .rax },
                                    .{ .mem = .initSib(.qword, .{ .base = .{ .reg = .fs } }) },
                                }, emit.lower.target), &.{});
                                try emit.encodeInst(try .new(.none, lowered_inst.encoding.mnemonic, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(.none, .{
                                        .base = .{ .reg = .rax },
                                        .disp = std.math.minInt(i32),
                                    }) },
                                }, emit.lower.target), reloc_info);
                            },
                            else => unreachable,
                        }
                    } else if (emit.bin_file.cast(.macho)) |_| switch (lowered_inst.encoding.mnemonic) {
                        .lea => {
                            try emit.encodeInst(try .new(.none, .mov, &.{
                                .{ .reg = .rdi },
                                .{ .mem = .initRip(.ptr, 0) },
                            }, emit.lower.target), reloc_info);
                            try emit.encodeInst(try .new(.none, .call, &.{
                                .{ .mem = .initSib(.qword, .{ .base = .{ .reg = .rdi } }) },
                            }, emit.lower.target), &.{});
                            try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .reg = .rax },
                            }, emit.lower.target), &.{});
                        },
                        .mov => {
                            try emit.encodeInst(try .new(.none, .mov, &.{
                                .{ .reg = .rdi },
                                .{ .mem = .initRip(.ptr, 0) },
                            }, emit.lower.target), reloc_info);
                            try emit.encodeInst(try .new(.none, .call, &.{
                                .{ .mem = .initSib(.qword, .{ .base = .{ .reg = .rdi } }) },
                            }, emit.lower.target), &.{});
                            try emit.encodeInst(try .new(.none, .mov, &.{
                                lowered_inst.ops[0],
                                .{ .mem = .initSib(.qword, .{ .base = .{ .reg = .rax } }) },
                            }, emit.lower.target), &.{});
                        },
                        else => unreachable,
                    } else if (emit.bin_file.cast(.coff2)) |coff| {
                        switch (emit.lower.target.cpu.arch) {
                            else => unreachable,
                            .x86 => {
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .eax },
                                    .{ .mem = .initSib(.qword, .{
                                        .base = .{ .reg = .fs },
                                        .disp = 4 * 11,
                                    }) },
                                }, emit.lower.target), &.{});
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .edi },
                                    .{ .mem = .initSib(.dword, .{}) },
                                }, emit.lower.target), &.{.{
                                    .op_index = 1,
                                    .target = .{ .symbol = .{
                                        .symbol = @fromBackingInt(@intCast(@backingInt(
                                            try coff.globalSymbol(.{ .name = "__tls_index" }),
                                        ))),
                                        .is_extern = false,
                                    } },
                                }});
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .eax },
                                    .{ .mem = .initSib(.dword, .{
                                        .base = .{ .reg = .eax },
                                        .scale_index = .{ .index = .edi, .scale = 4 },
                                    }) },
                                }, emit.lower.target), &.{});
                                try emit.encodeInst(try .new(.none, lowered_inst.encoding.mnemonic, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(lowered_inst.ops[1].mem.sib.ptr_size, .{
                                        .base = .{ .reg = .eax },
                                        .disp = std.math.minInt(i32),
                                    }) },
                                }, emit.lower.target), reloc_info);
                            },
                            .x86_64 => {
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .rax },
                                    .{ .mem = .initSib(.qword, .{
                                        .base = .{ .reg = .gs },
                                        .disp = 8 * 11,
                                    }) },
                                }, emit.lower.target), &.{});
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .edi },
                                    .{ .mem = .initRip(.dword, 0) },
                                }, emit.lower.target), &.{.{
                                    .op_index = 1,
                                    .target = .{ .symbol = .{
                                        .symbol = @fromBackingInt(@intCast(@backingInt(
                                            try coff.globalSymbol(.{ .name = "_tls_index" }),
                                        ))),
                                        .is_extern = false,
                                    } },
                                }});
                                try emit.encodeInst(try .new(.none, .mov, &.{
                                    .{ .reg = .rax },
                                    .{ .mem = .initSib(.qword, .{
                                        .base = .{ .reg = .rax },
                                        .scale_index = .{ .index = .rdi, .scale = 8 },
                                    }) },
                                }, emit.lower.target), &.{});
                                try emit.encodeInst(try .new(.none, lowered_inst.encoding.mnemonic, &.{
                                    lowered_inst.ops[0],
                                    .{ .mem = .initSib(lowered_inst.ops[1].mem.sib.ptr_size, .{
                                        .base = .{ .reg = .rax },
                                        .disp = std.math.minInt(i32),
                                    }) },
                                }, emit.lower.target), reloc_info);
                            },
                        }
                    } else return emit.fail("TODO implement relocs for {s}", .{
                        @tagName(emit.bin_file.tag),
                    });
                    continue :lowered_inst;
                },
            };
            try emit.encodeInst(lowered_inst, reloc_info);
        }
        assert(lowered_relocs.len == 0);

        if (lowered.insts.len == 0) {
            const mir_inst = emit.lower.mir.instructions.get(mir_index);
            switch (mir_inst.tag) {
                else => unreachable,
                .pseudo => switch (mir_inst.ops) {
                    else => unreachable,
                    .pseudo_dbg_prologue_end_none => switch (emit.debug_output) {
                        .dwarf => |dwarf| try dwarf.setPrologueEnd(),
                        .none => {},
                    },
                    .pseudo_dbg_line_stmt_line_column => try emit.dbgAdvancePCAndLine(.{
                        .line = mir_inst.data.line_column.line,
                        .column = mir_inst.data.line_column.column,
                        .is_stmt = true,
                    }),
                    .pseudo_dbg_line_line_column => try emit.dbgAdvancePCAndLine(.{
                        .line = mir_inst.data.line_column.line,
                        .column = mir_inst.data.line_column.column,
                        .is_stmt = false,
                    }),
                    .pseudo_dbg_epilogue_begin_none => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            try dwarf.setEpilogueBegin();
                            log.debug("mirDbgEpilogueBegin (line={d}, col={d})", .{
                                emit.prev_di_loc.line, emit.prev_di_loc.column,
                            });
                            try emit.dbgAdvancePCAndLine(emit.prev_di_loc);
                        },
                        .none => {},
                    },
                    .pseudo_dbg_enter_block_none => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            log.debug("mirDbgEnterBlock (line={d}, col={d})", .{
                                emit.prev_di_loc.line, emit.prev_di_loc.column,
                            });
                            try dwarf.enterBlock(emit.w.end);
                        },
                        .none => {},
                    },
                    .pseudo_dbg_leave_block_none => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            log.debug("mirDbgLeaveBlock (line={d}, col={d})", .{
                                emit.prev_di_loc.line, emit.prev_di_loc.column,
                            });
                            try dwarf.leaveBlock(emit.w.end);
                        },
                        .none => {},
                    },
                    .pseudo_dbg_enter_inline_func => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            log.debug("mirDbgEnterInline (line={d}, col={d})", .{
                                emit.prev_di_loc.line, emit.prev_di_loc.column,
                            });
                            try dwarf.enterInlineFunc(mir_inst.data.ip_index, emit.w.end, emit.prev_di_loc.line, emit.prev_di_loc.column);
                        },
                        .none => {},
                    },
                    .pseudo_dbg_leave_inline_func => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            log.debug("mirDbgLeaveInline (line={d}, col={d})", .{
                                emit.prev_di_loc.line, emit.prev_di_loc.column,
                            });
                            try dwarf.leaveInlineFunc(mir_inst.data.ip_index, emit.w.end);
                        },
                        .none => {},
                    },
                    .pseudo_dbg_arg_none,
                    .pseudo_dbg_arg_i_s,
                    .pseudo_dbg_arg_i_u,
                    .pseudo_dbg_arg_i_64,
                    .pseudo_dbg_arg_ro,
                    .pseudo_dbg_arg_fa,
                    .pseudo_dbg_arg_m,
                    .pseudo_dbg_var_none,
                    .pseudo_dbg_var_i_s,
                    .pseudo_dbg_var_i_u,
                    .pseudo_dbg_var_i_64,
                    .pseudo_dbg_var_ro,
                    .pseudo_dbg_var_fa,
                    .pseudo_dbg_var_m,
                    => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            var loc_buf: [2]link.File.Dwarf.Loc = undefined;
                            const loc: link.File.Dwarf.Loc = loc: switch (mir_inst.ops) {
                                else => unreachable,
                                .pseudo_dbg_arg_none, .pseudo_dbg_var_none => .empty,
                                .pseudo_dbg_arg_i_s,
                                .pseudo_dbg_arg_i_u,
                                .pseudo_dbg_var_i_s,
                                .pseudo_dbg_var_i_u,
                                => .{ .stack_value = stack_value: {
                                    loc_buf[0] = switch (emit.lower.imm(mir_inst.ops, mir_inst.data.i.i)) {
                                        .signed => |s| .{ .consts = s },
                                        .unsigned => |u| .{ .constu = u },
                                    };
                                    break :stack_value &loc_buf[0];
                                } },
                                .pseudo_dbg_arg_i_64, .pseudo_dbg_var_i_64 => .{ .stack_value = stack_value: {
                                    loc_buf[0] = .{ .constu = mir_inst.data.i64 };
                                    break :stack_value &loc_buf[0];
                                } },
                                .pseudo_dbg_arg_fa, .pseudo_dbg_var_fa => {
                                    const reg_off = emit.lower.mir.resolveFrameAddr(mir_inst.data.fa);
                                    break :loc .{ .plus = .{
                                        reg: {
                                            loc_buf[0] = .{ .breg = reg_off.reg.dwarfNum() };
                                            break :reg &loc_buf[0];
                                        },
                                        off: {
                                            loc_buf[1] = .{ .consts = reg_off.off };
                                            break :off &loc_buf[1];
                                        },
                                    } };
                                },
                                .pseudo_dbg_arg_m, .pseudo_dbg_var_m => {
                                    const mem = emit.lower.mir.resolveMemoryExtra(mir_inst.data.x.payload).decode();
                                    break :loc .{ .plus = .{
                                        base: {
                                            loc_buf[0] = switch (mem.base()) {
                                                .none => .{ .constu = 0 },
                                                .reg => |reg| .{ .breg = reg.dwarfNum() },
                                                .frame, .table, .rip_inst => unreachable,
                                                .nav => |nav| .{ .addr_reloc = try codegen.genNavRef(
                                                    emit.bin_file,
                                                    emit.pt,
                                                    nav,
                                                ) },
                                                .uav => |uav| .{ .addr_reloc = try emit.bin_file.lowerUav(
                                                    emit.pt,
                                                    uav.val,
                                                    Type.fromInterned(uav.orig_ty).ptrAlignment(emit.pt.zcu),
                                                ) },
                                                .lazy_sym, .extern_func => unreachable,
                                            };
                                            break :base &loc_buf[0];
                                        },
                                        disp: {
                                            loc_buf[1] = switch (mem.disp()) {
                                                .signed => |s| .{ .consts = s },
                                                .unsigned => |u| .{ .constu = u },
                                            };
                                            break :disp &loc_buf[1];
                                        },
                                    } };
                                },
                            };

                            const local = &emit.lower.mir.locals[local_index];
                            local_index += 1;
                            try dwarf.genLocalVarDebugInfo(
                                switch (mir_inst.ops) {
                                    else => unreachable,
                                    .pseudo_dbg_arg_none,
                                    .pseudo_dbg_arg_i_s,
                                    .pseudo_dbg_arg_i_u,
                                    .pseudo_dbg_arg_i_64,
                                    .pseudo_dbg_arg_ro,
                                    .pseudo_dbg_arg_fa,
                                    .pseudo_dbg_arg_m,
                                    .pseudo_dbg_arg_val,
                                    => .arg,
                                    .pseudo_dbg_var_none,
                                    .pseudo_dbg_var_i_s,
                                    .pseudo_dbg_var_i_u,
                                    .pseudo_dbg_var_i_64,
                                    .pseudo_dbg_var_ro,
                                    .pseudo_dbg_var_fa,
                                    .pseudo_dbg_var_m,
                                    .pseudo_dbg_var_val,
                                    => .local_var,
                                },
                                local.name.toSlice(&emit.lower.mir),
                                .fromInterned(local.type),
                                loc,
                            );
                        },
                        .none => local_index += 1,
                    },
                    .pseudo_dbg_arg_val, .pseudo_dbg_var_val => switch (emit.debug_output) {
                        .dwarf => |dwarf| {
                            const local = &emit.lower.mir.locals[local_index];
                            local_index += 1;
                            try dwarf.genLocalConstDebugInfo(
                                switch (mir_inst.ops) {
                                    else => unreachable,
                                    .pseudo_dbg_arg_val => .comptime_arg,
                                    .pseudo_dbg_var_val => .local_const,
                                },
                                local.name.toSlice(&emit.lower.mir),
                                .fromInterned(mir_inst.data.ip_index),
                            );
                        },
                        .none => local_index += 1,
                    },
                    .pseudo_dbg_var_args_none => switch (emit.debug_output) {
                        .dwarf => |dwarf| try dwarf.genVarArgsDebugInfo(),
                        .none => {},
                    },
                    .pseudo_dead_none => {},
                },
            }
        }
    }
    if (emit.bin_file.cast(.coff2)) |coff| try coff.setUnwindInfo(
        @fromBackingInt(@intCast(@backingInt(emit.atom_id))),
        emit.prologue.unwindInfo(),
    );
    for (emit.relocs.items) |reloc| {
        const target = emit.code_offset_mapping.items[reloc.target];
        const disp = @as(i64, @intCast(target)) - @as(i64, @intCast(reloc.inst_offset + reloc.inst_length)) + reloc.target_offset;
        const inst_bytes = emit.w.buffered()[reloc.inst_offset..][0..reloc.inst_length];
        switch (reloc.source_length) {
            else => unreachable,
            inline 1, 4 => |source_length| std.mem.writeInt(
                @Int(.signed, @as(u16, 8) * source_length),
                inst_bytes[reloc.source_offset..][0..source_length],
                @intCast(disp),
                .little,
            ),
        }
    }
    if (emit.lower.mir.table.len > 0) {
        const ptr_size = @divExact(emit.lower.target.ptrBitWidth(), 8);
        var table_offset = std.mem.alignForward(u32, @intCast(emit.w.end), ptr_size);
        if (emit.bin_file.cast(.elf)) |elf_file| {
            const zo = elf_file.zigObjectPtr().?;
            const atom = zo.symbol(@backingInt(emit.atom_id)).atom(elf_file).?;

            for (emit.table_relocs.items) |table_reloc| try atom.addReloc(gpa, .{
                .r_offset = table_reloc.source_offset,
                .r_info = @as(u64, @backingInt(emit.atom_id)) << 32 | @backingInt(std.elf.R_X86_64.@"32S"),
                .r_addend = @as(i64, table_offset) + table_reloc.target_offset,
            }, zo);
            for (emit.lower.mir.table) |entry| {
                try atom.addReloc(gpa, .{
                    .r_offset = table_offset,
                    .r_info = @as(u64, @backingInt(emit.atom_id)) << 32 | @backingInt(std.elf.R_X86_64.@"64"),
                    .r_addend = emit.code_offset_mapping.items[entry],
                }, zo);
                table_offset += ptr_size;
            }
            try emit.w.splatByteAll(0, table_offset - emit.w.end);
        } else if (emit.bin_file.cast(.elf2)) |elf| {
            for (emit.table_relocs.items) |table_reloc| try elf.addReloc(
                emit.atom_id,
                table_reloc.source_offset,
                elf.symbolForAtom(emit.atom_id),
                @as(i64, table_offset) + table_reloc.target_offset,
                .{ .X86_64 = .@"32S" },
            );
            for (emit.lower.mir.table) |entry| {
                try elf.addReloc(
                    emit.atom_id,
                    table_offset,
                    elf.symbolForAtom(emit.atom_id),
                    emit.code_offset_mapping.items[entry],
                    .{ .X86_64 = .@"64" },
                );
                table_offset += ptr_size;
            }
            try emit.w.splatByteAll(0, table_offset - emit.w.end);
        } else unreachable;
    }
}

pub fn deinit(emit: *Emit) void {
    const gpa = emit.bin_file.comp.gpa;
    emit.code_offset_mapping.deinit(gpa);
    emit.relocs.deinit(gpa);
    emit.table_relocs.deinit(gpa);
    emit.* = undefined;
}

const RelocInfo = struct {
    op_index: Lower.InstOpIndex,
    off: i32 = 0,
    target: Target,

    const Target = union(enum) {
        inst: Mir.Inst.Index,
        table,
        branch: Symbol,
        symbol: Symbol,
        tlv: Symbol,
        tls: link.File.SymbolId,

        const Symbol = struct {
            symbol: link.File.SymbolId,
            is_extern: bool,
            is_dll_import: bool = false,
            force_pcrel_direct: bool = false,
        };
    };
};

fn encodeInst(emit: *Emit, lowered_inst: Instruction, reloc_info: []const RelocInfo) Error!void {
    const comp = emit.bin_file.comp;
    const gpa = comp.gpa;
    const start_offset: u32 = @intCast(emit.w.end);
    lowered_inst.encode(emit.w, .{}) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    const end_offset: u32 = @intCast(emit.w.end);
    emit.prologue.inst(lowered_inst, start_offset, end_offset);
    for (reloc_info) |reloc| switch (reloc.target) {
        .inst => |target_inst| {
            const inst_length: u4 = @intCast(end_offset - start_offset);
            const reloc_offset, const reloc_length = reloc_offset_length: {
                var reloc_offset = inst_length;
                var op_index: usize = lowered_inst.ops.len;
                while (true) {
                    op_index -= 1;
                    const op = lowered_inst.encoding.data.ops[op_index];
                    if (op == .none) continue;
                    const is_mem = op.isMemory();
                    const enc_length: u4 = if (is_mem) switch (lowered_inst.ops[op_index].mem.sib.base) {
                        .rip_inst => 4,
                        else => unreachable,
                    } else @intCast(@divCeil(op.immBitSize(), 8));
                    reloc_offset -= enc_length;
                    if (op_index == reloc.op_index) break :reloc_offset_length .{ reloc_offset, enc_length };
                    assert(!is_mem);
                }
            };
            try emit.relocs.append(emit.lower.allocator, .{
                .inst_offset = start_offset,
                .inst_length = inst_length,
                .source_offset = reloc_offset,
                .source_length = reloc_length,
                .target = target_inst,
                .target_offset = reloc.off,
            });
        },
        .table => try emit.table_relocs.append(emit.lower.allocator, .{
            .source_offset = end_offset - 4,
            .target_offset = reloc.off,
        }),
        .symbol => |target| if (emit.bin_file.cast(.elf)) |elf_file| {
            const zo = elf_file.zigObjectPtr().?;
            const atom = zo.symbol(@backingInt(emit.atom_id)).atom(elf_file).?;
            const r_type: std.elf.R_X86_64 = if (!emit.pic)
                .@"32S"
            else if (target.is_extern and !target.force_pcrel_direct)
                .GOTPCREL
            else
                .PC32;
            try atom.addReloc(gpa, .{
                .r_offset = end_offset - 4,
                .r_info = @as(u64, @backingInt(target.symbol)) << 32 | @backingInt(r_type),
                .r_addend = if (emit.pic) reloc.off - 4 else reloc.off,
            }, zo);
        } else if (emit.bin_file.cast(.macho)) |macho_file| {
            const zo = macho_file.getZigObject().?;
            const atom = zo.symbols.items[@backingInt(emit.atom_id)].getAtom(macho_file).?;
            try atom.addReloc(macho_file, .{
                .tag = .@"extern",
                .offset = end_offset - 4,
                .target = @backingInt(target.symbol),
                .addend = reloc.off,
                .type = if (target.is_extern and !target.force_pcrel_direct) .got_load else .signed,
                .meta = .{
                    .pcrel = true,
                    .has_subtractor = false,
                    .length = 2,
                    .symbolnum = @intCast(@backingInt(target.symbol)),
                },
            });
        } else if (emit.bin_file.cast(.elf2)) |elf| try elf.addReloc(
            emit.atom_id,
            end_offset - 4,
            target.symbol,
            if (emit.pic) reloc.off - 4 else reloc.off,
            .{ .X86_64 = rt: {
                if (!emit.pic) break :rt .@"32S";
                if (target.is_extern and !target.force_pcrel_direct) break :rt .GOTPCREL;
                break :rt .PC32;
            } },
        ) else if (emit.bin_file.cast(.coff2)) |coff| try coff.addReloc(
            @fromBackingInt(@intCast(@backingInt(emit.atom_id))),
            end_offset - 4,
            @fromBackingInt(@intCast(@backingInt(target.symbol))),
            .{ .known = reloc.off },
            .{ .AMD64 = .REL32 },
        ) else unreachable,
        .branch => |target| if (emit.bin_file.cast(.elf)) |elf_file| {
            const zo = elf_file.zigObjectPtr().?;
            const atom = zo.symbol(@backingInt(emit.atom_id)).atom(elf_file).?;
            const r_type: std.elf.R_X86_64 = .PLT32;
            try atom.addReloc(gpa, .{
                .r_offset = end_offset - 4,
                .r_info = @as(u64, @backingInt(target.symbol)) << 32 | @backingInt(r_type),
                .r_addend = reloc.off - 4,
            }, zo);
        } else if (emit.bin_file.cast(.elf2)) |elf| try elf.addReloc(
            emit.atom_id,
            end_offset - 4,
            target.symbol,
            reloc.off - 4,
            .{ .X86_64 = .PLT32 },
        ) else if (emit.bin_file.cast(.macho)) |macho_file| {
            const zo = macho_file.getZigObject().?;
            const atom = zo.symbols.items[@backingInt(emit.atom_id)].getAtom(macho_file).?;
            try atom.addReloc(macho_file, .{
                .tag = .@"extern",
                .offset = end_offset - 4,
                .target = @backingInt(target.symbol),
                .addend = reloc.off,
                .type = .branch,
                .meta = .{
                    .pcrel = true,
                    .has_subtractor = false,
                    .length = 2,
                    .symbolnum = @intCast(@backingInt(target.symbol)),
                },
            });
        } else if (emit.bin_file.cast(.coff2)) |coff| try coff.addReloc(
            @fromBackingInt(@intCast(@backingInt(emit.atom_id))),
            end_offset - 4,
            @fromBackingInt(@intCast(@backingInt(target.symbol))),
            .{ .known = reloc.off },
            .{ .AMD64 = .REL32 },
        ) else return emit.fail("TODO implement {s} reloc for {s}", .{
            @tagName(reloc.target), @tagName(emit.bin_file.tag),
        }),
        .tls => |target_symbol| if (emit.bin_file.cast(.elf)) |elf_file| {
            const zo = elf_file.zigObjectPtr().?;
            const atom = zo.symbol(@backingInt(emit.atom_id)).atom(elf_file).?;
            const r_type: std.elf.R_X86_64 = if (emit.pic) .TLSLD else unreachable;
            try atom.addReloc(gpa, .{
                .r_offset = end_offset - 4,
                .r_info = @as(u64, @backingInt(target_symbol)) << 32 | @backingInt(r_type),
                .r_addend = reloc.off - 4,
            }, zo);
        } else if (emit.bin_file.cast(.elf2)) |elf| try elf.addReloc(
            emit.atom_id,
            end_offset - 4,
            target_symbol,
            reloc.off - 4,
            .{ .X86_64 = if (emit.pic) .TLSLD else unreachable },
        ) else return emit.fail("TODO implement {s} reloc for {s}", .{
            @tagName(reloc.target), @tagName(emit.bin_file.tag),
        }),
        .tlv => |target| if (emit.bin_file.cast(.elf)) |elf_file| {
            const zo = elf_file.zigObjectPtr().?;
            const atom = zo.symbol(@backingInt(emit.atom_id)).atom(elf_file).?;
            const r_type: std.elf.R_X86_64 = if (emit.pic) .DTPOFF32 else .TPOFF32;
            try atom.addReloc(gpa, .{
                .r_offset = end_offset - 4,
                .r_info = @as(u64, @backingInt(target.symbol)) << 32 | @backingInt(r_type),
                .r_addend = reloc.off,
            }, zo);
        } else if (emit.bin_file.cast(.elf2)) |elf| try elf.addReloc(
            emit.atom_id,
            end_offset - 4,
            target.symbol,
            reloc.off,
            .{ .X86_64 = if (emit.pic) .DTPOFF32 else .TPOFF32 },
        ) else if (emit.bin_file.cast(.macho)) |macho_file| {
            const zo = macho_file.getZigObject().?;
            const atom = zo.symbols.items[@backingInt(emit.atom_id)].getAtom(macho_file).?;
            try atom.addReloc(macho_file, .{
                .tag = .@"extern",
                .offset = end_offset - 4,
                .target = @backingInt(target.symbol),
                .addend = reloc.off,
                .type = .tlv,
                .meta = .{
                    .pcrel = true,
                    .has_subtractor = false,
                    .length = 2,
                    .symbolnum = @intCast(@backingInt(target.symbol)),
                },
            });
        } else if (emit.bin_file.cast(.coff2)) |coff| try coff.addReloc(
            @fromBackingInt(@intCast(@backingInt(emit.atom_id))),
            end_offset - 4,
            @fromBackingInt(@intCast(@backingInt(target.symbol))),
            .{ .known = reloc.off },
            .{ .AMD64 = .SECREL },
        ) else return emit.fail("TODO implement {s} reloc for {s}", .{
            @tagName(reloc.target), @tagName(emit.bin_file.tag),
        }),
    };
}

fn fail(emit: *Emit, comptime format: []const u8, args: anytype) Error {
    return switch (emit.lower.fail(format, args)) {
        error.LowerFail => error.EmitFail,
        else => |e| e,
    };
}

/// Reads the frame that `CodeGen.gen` sets up off the prologue as it is emitted: `push rbp`,
/// `mov rbp, rsp` and `.cfi_def_cfa_register rbp`, then a push of each callee-saved register,
/// which `.cfi_rel_offset` directives follow, then, with Windows x64's xmm6 to xmm15, an
/// allocation below the pushes that a store of each of them fills, which directives follow too.
/// The COFF linker turns it into the x64 Windows unwind tables (`.pdata` and `.xdata`), without
/// which Windows cannot walk past the function: no stack traces, no structured exceptions and no
/// SEH `longjmp` through it.
const Prologue = struct {
    state: enum { push_rbp, mov_rbp, def_cfa, pushes, saves, sse, sse_saves, done, unknown } = .push_rbp,
    /// The end of `mov rbp, rsp`.
    frame_end: u8 = 0,
    pushes: [16]Push = undefined,
    len: u8 = 0,
    saves: u8 = 0,
    /// The allocation that holds the sse registers, and where it ends.
    sse_area: u32 = 0,
    sse_area_end: u8 = 0,
    stores: [16]Store = undefined,
    stores_len: u8 = 0,
    sse_saves: u8 = 0,

    const Push = struct { reg: Register, end: u8 };
    /// A store of an sse register at `rsp + disp`.
    const Store = struct { reg: Register, disp: u32, end: u8 };

    fn inst(p: *Prologue, lowered: Instruction, start: u32, end: u32) void {
        switch (p.state) {
            .push_rbp => p.state = if (start == 0 and isPush(lowered) == .rbp) .mov_rbp else .unknown,
            .mov_rbp => {
                const ops = lowered.ops;
                p.state = if (lowered.encoding.mnemonic == .mov and
                    ops[0] == .reg and ops[0].reg == .rbp and
                    ops[1] == .reg and ops[1].reg == .rsp and ops[2] == .none)
                    .def_cfa
                else
                    .unknown;
                p.frame_end = @intCast(end);
            },
            .def_cfa => p.state = .unknown,
            .pushes => if (isPush(lowered)) |reg| {
                if (p.len == p.pushes.len or end > std.math.maxInt(u8)) {
                    p.state = .unknown;
                    return;
                }
                p.pushes[p.len] = .{ .reg = reg, .end = @intCast(end) };
                p.len += 1;
            } else p.finishPushes(lowered, end),
            .saves => p.finishPushes(lowered, end),
            .sse => if (isStore(lowered)) |store| {
                // Not one of the sse registers' stores: the allocation is the frame's own.
                if (p.stores_len == p.stores.len or end > std.math.maxInt(u8) or store.disp >= p.sse_area)
                    return p.finishSse();
                p.stores[p.stores_len] = .{ .reg = store.reg, .disp = store.disp, .end = @intCast(end) };
                p.stores_len += 1;
            } else p.finishSse(),
            .sse_saves => p.finishSse(),
            .done, .unknown => {},
        }
    }

    fn directive(p: *Prologue, lowered: Instruction) void {
        const ops = lowered.ops;
        switch (p.state) {
            .push_rbp, .done, .unknown => {},
            .mov_rbp => {},
            .def_cfa => p.state = if (lowered.encoding.mnemonic == .@".cfi_def_cfa_register" and
                ops[0] == .reg and ops[0].reg == .rbp) .pushes else .unknown,
            .pushes, .saves => {
                if (lowered.encoding.mnemonic != .@".cfi_rel_offset") return p.finish();
                // The push that ends at `rbp - 8 * (i + 1)` saved register `i`.
                const off = ops[1].imm.signed;
                if (off >= 0 or @mod(off, 8) != 0 or @divExact(-off, 8) > p.len or
                    p.pushes[@intCast(@divExact(-off, 8) - 1)].reg != ops[0].reg)
                {
                    p.state = .unknown;
                    return;
                }
                p.saves += 1;
                p.state = .saves;
            },
            .sse, .sse_saves => {
                if (lowered.encoding.mnemonic != .@".cfi_rel_offset") return p.finishSse();
                // They follow the stores in order; `rsp` was `rbp` less the pushes and the area.
                const off: i64 = ops[1].imm.signed;
                const below: i64 = 8 * @as(i64, p.len) + p.sse_area;
                if (p.sse_saves == p.stores_len or p.stores[p.sse_saves].reg != ops[0].reg or
                    off != @as(i64, p.stores[p.sse_saves].disp) - below)
                {
                    p.state = .unknown;
                    return;
                }
                p.sse_saves += 1;
                p.state = .sse_saves;
            },
        }
    }

    fn finish(p: *Prologue) void {
        // Pushes no `.cfi_rel_offset` follows belong to the body: the frame saves no register.
        if (p.saves == 0) p.len = 0;
        p.state = if (p.saves == p.len) .done else .unknown;
    }

    /// An allocation right after the pushes holds the sse registers when directives follow
    /// their stores; otherwise it is the frame's own.
    fn finishPushes(p: *Prologue, lowered: Instruction, end: u32) void {
        p.finish();
        if (p.state != .done or end > std.math.maxInt(u8)) return;
        const ops = lowered.ops;
        if (lowered.encoding.mnemonic != .sub or ops[0] != .reg or ops[0].reg != .rsp or
            ops[1] != .imm or ops[2] != .none) return;
        const size = switch (ops[1].imm) {
            .signed => |size| std.math.cast(u32, size) orelse return,
            .unsigned => |size| std.math.cast(u32, size) orelse return,
        };
        p.sse_area = size;
        p.sse_area_end = @intCast(end);
        p.state = .sse;
    }

    fn finishSse(p: *Prologue) void {
        if (p.sse_saves == 0) {
            p.sse_area = 0;
            p.stores_len = 0;
            p.state = .done;
            return;
        }
        p.state = if (p.sse_saves == p.stores_len) .done else .unknown;
    }

    fn isPush(lowered: Instruction) ?Register {
        if (lowered.encoding.mnemonic != .push) return null;
        const ops = lowered.ops;
        if (ops[0] != .reg or ops[1] != .none) return null;
        const reg = ops[0].reg;
        if (reg.class() != .general_purpose or reg.to64() != reg) return null;
        return reg;
    }

    fn isStore(lowered: Instruction) ?struct { reg: Register, disp: u32 } {
        if (lowered.encoding.mnemonic != .movaps) return null;
        const ops = lowered.ops;
        if (ops[0] != .mem or ops[1] != .reg or ops[2] != .none or ops[0].mem != .sib) return null;
        const sib = ops[0].mem.sib;
        if (sib.base != .reg or sib.base.reg != .rsp or sib.scale_index.scale != 0 or
            sib.disp < 0 or @mod(sib.disp, 16) != 0 or ops[1].reg.class() != .sse) return null;
        return .{ .reg = ops[1].reg, .disp = @intCast(sib.disp) };
    }

    /// The x64 Windows UNWIND_INFO of the frame, or null when the function did not set one up,
    /// as a naked function does not.
    fn unwindInfo(p: *Prologue) ?link.File.Coff2.X64UnwindInfo {
        switch (p.state) {
            .pushes, .saves => p.finish(),
            .sse, .sse_saves => p.finishSse(),
            else => {},
        }
        if (p.state != .done) return null;
        // The unwinder restores the saved registers relative to the frame register, which it
        // takes to be set up below the pushes and the sse registers, at `rsp + 16 *
        // frame_offset`. rbp is that when they take a multiple of 16 bytes; otherwise, as the
        // sse registers' area never leaves it, an 8-byte allocation that the unwinder undoes and
        // the code never makes takes up the difference.
        const below = 8 * @as(u32, p.len) + p.sse_area;
        if (p.stores_len > 0 and (below % 16 != 0 or p.sse_area % 8 != 0)) return null;
        const frame_size = std.mem.alignForward(u32, below, 16);
        if (frame_size > 15 * 16) return null;
        const prolog_end: u8 = if (p.stores_len > 0)
            p.stores[p.stores_len - 1].end
        else if (p.len > 0)
            p.pushes[p.len - 1].end
        else
            p.frame_end;
        var info: link.File.Coff2.X64UnwindInfo = .{
            .size_of_prolog = prolog_end,
            .frame_register = @intCast(Register.rbp.enc()),
            .frame_offset = @intCast(frame_size / 16),
        };
        info.add(prolog_end, .set_fpreg, 0);
        if (p.stores_len > 0) {
            var i = p.stores_len;
            while (i > 0) {
                i -= 1;
                const store = p.stores[i];
                // Where the register is, in 16 bytes up from the frame register's setting.
                info.add2(store.end, .save_xmm128, @intCast(store.reg.enc()), @intCast(store.disp / 16));
            }
            if (p.sse_area <= 128)
                info.add(p.sse_area_end, .alloc_small, @intCast(p.sse_area / 8 - 1))
            else
                info.add2(p.sse_area_end, .alloc_large, 0, @intCast(p.sse_area / 8));
        } else if (below != frame_size) info.add(prolog_end, .alloc_small, 0);
        var i = p.len;
        while (i > 0) {
            i -= 1;
            info.add(p.pushes[i].end, .push_nonvol, @intCast(p.pushes[i].reg.enc()));
        }
        info.add(1, .push_nonvol, @intCast(Register.rbp.enc()));
        return info;
    }
};

const Reloc = struct {
    /// Offset of the instruction.
    inst_offset: u32,
    /// Length of the instruction.
    inst_length: u4,
    /// Offset of the relocation within the instruction.
    source_offset: u4,
    /// Length of the relocation.
    source_length: u4,
    /// Target of the relocation.
    target: Mir.Inst.Index,
    /// Offset from the target.
    target_offset: i32,
};

const TableReloc = struct {
    /// Offset of the relocation.
    source_offset: u32,
    /// Offset from the start of the table.
    target_offset: i32,
};

const Loc = struct {
    line: u32,
    column: u32,
    is_stmt: bool,
};

fn dbgAdvancePCAndLine(emit: *Emit, loc: Loc) Error!void {
    const delta_line = @as(i33, loc.line) - @as(i33, emit.prev_di_loc.line);
    const delta_pc: usize = emit.w.end - emit.prev_di_pc;
    log.debug("  (advance pc={d} and line={d})", .{ delta_pc, delta_line });
    switch (emit.debug_output) {
        .dwarf => |dwarf| {
            if (loc.is_stmt != emit.prev_di_loc.is_stmt) try dwarf.negateStmt();
            if (loc.column != emit.prev_di_loc.column) try dwarf.setColumn(loc.column);
            try dwarf.advancePCAndLine(delta_line, delta_pc);
            emit.prev_di_loc = loc;
            emit.prev_di_pc = emit.w.end;
        },
        .none => {},
    }
}

const assert = std.debug.assert;
const bits = @import("bits.zig");
const Register = bits.Register;
const codegen = @import("../../codegen.zig");
const Emit = @This();
const encoder = @import("encoder.zig");
const Instruction = encoder.Instruction;
const InternPool = @import("../../InternPool.zig");
const link = @import("../../link.zig");
const log = std.log.scoped(.emit);
const Lower = @import("Lower.zig");
const Mir = @import("Mir.zig");
const std = @import("std");
const Type = @import("../../Type.zig");
const Zcu = @import("../../Zcu.zig");
