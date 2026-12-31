const Coff = @This();

const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const std = @import("std");
const Io = std.Io;
const assert = std.debug.assert;
const log = std.log.scoped(.link);
const Crc32 = std.hash.crc.@"CRC-32/JAMCRC";

const codegen = @import("../codegen.zig");
const Compilation = @import("../Compilation.zig");
const Dwarf = @import("Dwarf.zig");
const InternPool = @import("../InternPool.zig");
const LayoutUses = @import("../LayoutUses.zig");
const link = @import("../link.zig");
const MappedFile = @import("MappedFile.zig");
const target_util = @import("../target.zig");
const Type = @import("../Type.zig");
const Value = @import("../Value.zig");
const Zcu = @import("../Zcu.zig");
const ModuleDefinition = @import("../libs/mingw/def.zig").ModuleDefinition;
const implib = @import("../libs/mingw/implib.zig");
const Path = std.Build.Cache.Path;
const Alignment = MappedFile.Alignment;

base: link.File,
options: link.File.OpenOptions,
mf: MappedFile,
nodes: std.MultiArrayList(Node),
members: std.ArrayList(Member),
pending_members: std.array_hash_map.Auto(Member.Index, void),
lib_string_table: std.ArrayList(String),
lib_string_len: u32,
long_names_table: LongNamesTable,
import_table: ImportTable,
export_table: ExportTable,
symbol_table: SymbolTable,
inputs: std.array_hash_map.Custom(std.Build.Cache.Path, void, std.Build.Cache.Path.TableAdapter, false),
input_archives: std.ArrayList(InputArchive),
input_archive_members: std.ArrayList(InputArchive.Member),
input_archive_symbols: std.ArrayList(InputArchive.Member.Symbol),
input_archive_symbol_indices: std.array_hash_map.Auto(String, InputArchive.SearchList),
pending_input: ?InputArchive.Member.Index,
pending_default_libs: std.ArrayList(struct {
    path: []const u8,
    ioi: InputObject.Index,
}),
alternate_names: std.array_hash_map.Auto(String, String),
input_objects: std.ArrayList(InputObject),
input_symbols: std.ArrayList(struct { si: Symbol.Index, name: String }),
input_sections: std.ArrayList(Node.InputSection),
input_section_pending_index: u32,
inputs_complete: bool,
exports_complete: bool,
pending_special_symbol: SpecialSymbol,
strings: std.HashMapUnmanaged(
    u32,
    void,
    std.hash_map.StringIndexContext,
    std.hash_map.default_max_load_percentage,
),
string_bytes: std.ArrayList(u8),
section_table: std.array_hash_map.Auto(String, Section),
pseudo_section_table: std.array_hash_map.Auto(String, Symbol.Index),
object_section_table: std.array_hash_map.Auto(String, Symbol.Index),
section_merges: std.array_hash_map.Auto(String, String),
section_merge_pending_index: u32,
/// The tables packed with no gaps: `.ctors`, `.dtors` and `.CRT` (see `PackedList`).
packed_lists: [3]PackedList,
/// The x64 unwind tables: what `.pdata` and `.xdata` hold (see `Unwind`).
unwind: Unwind,
/// The DWARF of the Zig code in an image, in its `.debug_*` sections, where `std.debug` reads it
/// (see `initDwarf`).
dwarf: ?Dwarf,
symbols: std.ArrayList(Symbol),
globals: std.array_hash_map.Auto(String, Global),
global_pending_index: u32,
navs: std.array_hash_map.Auto(InternPool.Nav.Index, Symbol.Index),
uavs: std.array_hash_map.Auto(InternPool.Index, Symbol.Index),
/// For each of `uavs`, `Zcu.link_generation` of the update in which it was last written.
uav_generations: std.ArrayList(u32),
lazy: std.EnumArray(link.File.LazySymbol.Kind, struct {
    map: std.array_hash_map.Auto(InternPool.Index, Symbol.Index),
    /// For each of `map`, `Zcu.link_generation` of the update in which it was last written.
    generations: std.ArrayList(u32),
    pending_index: u32,
}),
/// Lazy code/data from an earlier update which must be written again.
pending_lazy: std.ArrayList(Node.LazyMapRef),
pending_uavs: std.array_hash_map.Auto(Node.UavMapIndex, struct {
    alignment: InternPool.Alignment,
}),
relocs: std.ArrayList(Reloc),
first_free_reloc: Reloc.Index,
last_free_reloc: Reloc.Index,
const_prog_node: std.Progress.Node,
synth_prog_node: std.Progress.Node,
symbol_prog_node: std.Progress.Node,
member_prog_node: std.Progress.Node,
input_prog_node: std.Progress.Node,

pub const default_file_alignment: u16 = 0x200;
pub const default_size_of_stack_reserve: u32 = 0x1000000;
pub const default_size_of_stack_commit: u32 = 0x1000;
pub const default_size_of_heap_reserve: u32 = 0x100000;
pub const default_size_of_heap_commit: u32 = 0x1000;

pub const imp_prefix = "__imp_";

const header_name_max_len = @typeInfo(@FieldType(std.coff.SectionHeader, "name")).array.len;

const Error = link.Error || error{MappedFileIo};
const LoadInputError = Error ||
    Io.File.SeekError ||
    Io.File.Reader.SizeError ||
    Io.Reader.Error ||
    MappedFile.Error;

/// This is the start of a Portable Executable (PE) file.
/// It starts with a MS-DOS header followed by a MS-DOS stub program.
/// This data does not change so we include it as follows in all binaries.
///
/// In this context,
/// A "paragraph" is 16 bytes.
/// A "page" is 512 bytes.
/// A "long" is 4 bytes.
/// A "word" is 2 bytes.
pub const msdos_stub: [120]u8 = .{
    'M', 'Z', // Magic number. Stands for Mark Zbikowski (designer of the MS-DOS executable format).
    0x78, 0x00, // Number of bytes in the last page. This matches the size of this entire MS-DOS stub.
    0x01, 0x00, // Number of pages.
    0x00, 0x00, // Number of entries in the relocation table.
    0x04, 0x00, // The number of paragraphs taken up by the header. 4 * 16 = 64, which matches the header size (all bytes before the MS-DOS stub program).
    0x00, 0x00, // The number of paragraphs required by the program.
    0x00, 0x00, // The number of paragraphs requested by the program.
    0x00, 0x00, // Initial value for SS (relocatable segment address).
    0x00, 0x00, // Initial value for SP.
    0x00, 0x00, // Checksum.
    0x00, 0x00, // Initial value for IP.
    0x00, 0x00, // Initial value for CS (relocatable segment address).
    0x40, 0x00, // Absolute offset to relocation table. 64 matches the header size (all bytes before the MS-DOS stub program).
    0x00, 0x00, // Overlay number. Zero means this is the main executable.
}
    // Reserved words.
    ++ .{
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
    }
    // OEM-related fields.
    ++ .{
        0x00, 0x00, // OEM identifier.
        0x00, 0x00, // OEM information.
    }
    // Reserved words.
    ++ .{
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
    }
    // Address of the PE header (a long). This matches the size of this entire MS-DOS stub, so that's the address of what's after this MS-DOS stub.
    ++ .{ 0x78, 0x00, 0x00, 0x00 }
    // What follows is a 16-bit x86 MS-DOS program of 7 instructions that prints the bytes after these instructions and then exits.
    ++ .{
        // Set the value of the data segment to the same value as the code segment.
        0x0e, // push cs
        0x1f, // pop ds
        // Set the DX register to the address of the message.
        // If you count all bytes of these 7 instructions you get 14, so that's the address of what's after these instructions.
        0xba, 14, 0x00, // mov dx, 14
        // Set AH to the system call code for printing a message.
        0xb4, 0x09, // mov ah, 0x09
        // Perform the system call to print the message.
        0xcd, 0x21, // int 0x21
        // Set AH to 0x4c which is the system call code for exiting, and set AL to 0x01 which is the exit code.
        0xb8, 0x01, 0x4c, // mov ax, 0x4c01
        // Peform the system call to exit the program with exit code 1.
        0xcd, 0x21, // int 0x21
    }
    // Message to print.
    ++ "This program cannot be run in DOS mode.".*
    // Message terminators.
    ++ .{
        '$', // We do not pass a length to the print system call; the string is terminated by this character.
        0x00, 0x00, // Terminating zero bytes.
    };

pub const Node = union(enum) {
    file,
    header,
    /// Images and archives only.
    signature,
    /// Archives only.
    archive_member_header: Member.Index,
    archive_member: Member.Index,

    coff_header,

    /// Image only
    optional_header,
    data_directories,

    section_table,

    /// Archives and objects only
    symbol_table,
    string_table,
    relocation_table: Symbol.SectionNumber,
    relocation_table_entry: Reloc.Index,

    image_section: Symbol.Index,

    /// Images only
    import_directory_table,
    import_lookup_table: ImportTable.Index,
    import_address_table: ImportTable.Index,
    import_hint_name_table: ImportTable.Index,

    /// Images only
    export_directory_table,
    export_address_table,
    export_name_pointer_table,
    export_ordinal_table,
    export_name_table,

    pseudo_section: PseudoSectionMapIndex,
    object_section: ObjectSectionMapIndex,
    input_section: InputSection.Index,
    import_thunk: GlobalMapIndex,
    nav: NavMapIndex,
    uav: UavMapIndex,
    lazy_code: LazyMapRef.Index(.code),
    lazy_const_data: LazyMapRef.Index(.const_data),
    builtin: Symbol.Index,

    /// Takes the place of a known node index when that node is not present in the output
    placeholder,

    pub const PseudoSectionMapIndex = enum(u32) {
        _,

        pub fn name(psmi: PseudoSectionMapIndex, coff: *const Coff) String {
            return coff.pseudo_section_table.keys()[@backingInt(psmi)];
        }

        pub fn symbol(psmi: PseudoSectionMapIndex, coff: *const Coff) Symbol.Index {
            return coff.pseudo_section_table.values()[@backingInt(psmi)];
        }
    };

    pub const ObjectSectionMapIndex = enum(u32) {
        _,

        pub fn name(osmi: ObjectSectionMapIndex, coff: *const Coff) String {
            return coff.object_section_table.keys()[@backingInt(osmi)];
        }

        pub fn symbol(osmi: ObjectSectionMapIndex, coff: *const Coff) Symbol.Index {
            return coff.object_section_table.values()[@backingInt(osmi)];
        }
    };

    pub const GlobalMapIndex = enum(u32) {
        none,
        _,

        pub fn wrap(i: ?u32) GlobalMapIndex {
            return @fromBackingInt(@intCast((i orelse return .none) + 1));
        }

        pub fn unwrap(gmi: GlobalMapIndex) ?u32 {
            return switch (gmi) {
                .none => null,
                _ => @backingInt(gmi) - 1,
            };
        }

        pub fn name(gmi: GlobalMapIndex, coff: *const Coff) String {
            return coff.globals.keys()[gmi.unwrap().?];
        }

        pub fn symbol(gmi: GlobalMapIndex, coff: *const Coff) Symbol.Index {
            return coff.globals.values()[gmi.unwrap().?].si;
        }

        pub fn libName(gmi: GlobalMapIndex, coff: *const Coff) String.Optional {
            return coff.globals.values()[gmi.unwrap().?].lib_name;
        }
    };

    pub const NavMapIndex = enum(u32) {
        _,

        pub fn navIndex(nmi: NavMapIndex, coff: *const Coff) InternPool.Nav.Index {
            return coff.navs.keys()[@backingInt(nmi)];
        }

        pub fn symbol(nmi: NavMapIndex, coff: *const Coff) Symbol.Index {
            return coff.navs.values()[@backingInt(nmi)];
        }
    };

    pub const UavMapIndex = enum(u32) {
        _,

        pub fn uavValue(umi: UavMapIndex, coff: *const Coff) InternPool.Index {
            return coff.uavs.keys()[@backingInt(umi)];
        }

        pub fn symbol(umi: UavMapIndex, coff: *const Coff) Symbol.Index {
            return coff.uavs.values()[@backingInt(umi)];
        }
    };

    const InputSection = struct {
        ioi: InputObject.Index,
        si: Symbol.Index,
        comdat_si: Symbol.Index,
        file_location: MappedFile.Node.FileLocation,
        first_li: Node.InputSection.LocalIndex,
        crc: u32,

        pub const Index = enum(u32) {
            _,

            pub fn inputSection(isi: Index, coff: *const Coff) *InputSection {
                return &coff.input_sections.items[@backingInt(isi)];
            }

            pub fn input(isi: Index, coff: *const Coff) InputObject.Index {
                return coff.input_sections.items[@backingInt(isi)].ioi;
            }

            pub fn fileLocation(isi: Index, coff: *const Coff) MappedFile.Node.FileLocation {
                return coff.input_sections.items[@backingInt(isi)].file_location;
            }

            pub fn symbol(isi: Index, coff: *const Coff) Symbol.Index {
                return coff.input_sections.items[@backingInt(isi)].si;
            }

            pub fn firstSymbol(isi: Index, coff: *const Coff) LocalIndex {
                return coff.input_sections.items[@backingInt(isi)].first_li;
            }
        };

        const LocalIndex = enum(u32) {
            _,

            pub fn name(isli: LocalIndex, coff: *const Coff) String {
                return coff.input_symbols.items[@backingInt(isli)].name;
            }
        };
    };

    pub const LazyMapRef = struct {
        kind: link.File.LazySymbol.Kind,
        index: u32,

        pub fn Index(comptime kind: link.File.LazySymbol.Kind) type {
            return enum(u32) {
                _,

                pub fn ref(lmi: @This()) LazyMapRef {
                    return .{ .kind = kind, .index = @backingInt(lmi) };
                }

                pub fn lazySymbol(lmi: @This(), coff: *const Coff) link.File.LazySymbol {
                    return lmi.ref().lazySymbol(coff);
                }

                pub fn symbol(lmi: @This(), coff: *const Coff) Symbol.Index {
                    return lmi.ref().symbol(coff);
                }
            };
        }

        pub fn lazySymbol(lmr: LazyMapRef, coff: *const Coff) link.File.LazySymbol {
            return .{ .kind = lmr.kind, .ty = coff.lazy.getPtrConst(lmr.kind).map.keys()[lmr.index] };
        }

        pub fn symbol(lmr: LazyMapRef, coff: *const Coff) Symbol.Index {
            return coff.lazy.getPtrConst(lmr.kind).map.values()[lmr.index];
        }
    };

    pub const Tag = @typeInfo(Node).@"union".tag_type.?;

    const known_count = @typeInfo(@TypeOf(known)).@"struct".field_names.len;
    const known = known: {
        const Known = enum {
            file,
            header,
            signature,
            first_linker_member_header,
            first_linker_member,
            second_linker_member_header,
            second_linker_member,
            longnames_member_header,
            longnames_member,
            zcu_member_header,
            zcu_member,
            coff_header,
            optional_header,
            data_directories,
            section_table,
        };
        var mut_known: std.enums.EnumFieldStruct(Known, MappedFile.Node.Index, null) = undefined;
        const info = @typeInfo(Known).@"enum";
        for (info.field_names, info.field_values) |field_name, field_value|
            @field(mut_known, field_name) = @fromBackingInt(@intCast(field_value));
        break :known mut_known;
    };

    comptime {
        if (!std.debug.runtime_safety) std.debug.assert(@sizeOf(Node) == 8);
    }
};

pub const InputArchive = struct {
    path: std.Build.Cache.Path,

    const Index = enum(u32) {
        _,

        pub fn path(iai: InputArchive.Index, coff: *Coff) std.Build.Cache.Path {
            return coff.input_archives.items[@backingInt(iai)].path;
        }
    };

    pub const Member = struct {
        iai: InputArchive.Index,
        name: String,
        content: union(enum) {
            // This range includes the member header
            object: MappedFile.Node.FileLocation,
            import: struct {
                symbol_name: String,
                lib_name: String,
                // The name the DLL exports, set only when name_type is NAME_EXPORTAS
                export_name: String.Optional,
                // Either ordinal or hint, depending on value of name_type
                import_ordinal_hint: u16,
                type: std.coff.ImportType,
                name_type: std.coff.ImportNameType,
            },
        },
        flags: packed struct {
            // Set if an attempt was made to load this member
            is_loaded: bool,
        },

        const Index = enum(u32) {
            _,

            pub fn member(iami: InputArchive.Member.Index, coff: *Coff) *InputArchive.Member {
                return &coff.input_archive_members.items[@backingInt(iami)];
            }
        };

        pub const Symbol = struct {
            iami: InputArchive.Member.Index,
            // Set to its own index to indicate its the last in the list
            next: InputArchive.Member.Symbol.Index,

            const Index = enum(u32) {
                _,
            };
        };
    };

    pub const SearchList = struct {
        first: InputArchive.Member.Symbol.Index,
        last: InputArchive.Member.Symbol.Index,
    };
};

pub const InputObject = struct {
    path: std.Build.Cache.Path,
    member_name: ?[]const u8,
    source_name: String.Optional,

    pub const Index = enum(u32) {
        _,

        pub fn path(ioi: Index, coff: *const Coff) std.Build.Cache.Path {
            return coff.input_objects.items[@backingInt(ioi)].path;
        }

        pub fn memberName(ioi: Index, coff: *const Coff) ?[]const u8 {
            return coff.input_objects.items[@backingInt(ioi)].member_name;
        }
    };
};

pub const Member = struct {
    kind: std.coff.ArchiveMemberHeader.Kind,
    header_ni: MappedFile.Node.Index,
    content_ni: MappedFile.Node.Index,
    first_linker_indices: std.array_hash_map.Auto(struct {
        mi: Member.Index,
        name: String,
    }, FirstLinkerIndex),

    pub const Index = enum(u16) {
        first,
        second,
        longnames,
        _,

        const known_count = @typeInfo(Index).@"enum".field_names.len;

        pub fn get(member_index: Member.Index, coff: *Coff) *Member {
            return &coff.members.items[@backingInt(member_index)];
        }
    };

    pub const FirstLinkerIndex = enum(u32) {
        _,
    };

    pub fn headerPtr(member: *Member, coff: *Coff) *std.coff.ArchiveMemberHeader {
        return @ptrCast(@alignCast(member.header_ni.slice(&coff.mf)));
    }

    /// Sets `name` as the name field of this member's header, either directly (if it's short enough),
    /// or by creating an entry in the longnames member and storing a reference to that entry.
    pub fn initHeader(member: *Member, coff: *Coff, name: []const u8, timestamp: u32) !void {
        const max_name_len = @typeInfo(@FieldType(std.coff.ArchiveMemberHeader, "name")).array.len;
        const opt_name_offset = if (name.len >= max_name_len) offset: {
            const gpa = coff.base.comp.gpa;
            const entries_ctx = LongNamesTable.Adapter{ .coff = coff };
            const gop = try coff.long_names_table.entries.getOrPutAdapted(
                gpa,
                name,
                entries_ctx,
            );

            if (!gop.found_existing) {
                errdefer _ = coff.export_table.entries.pop();

                _, const old_size = Node.known.longnames_member.location(&coff.mf).resolve(&coff.mf);
                const new_size = Alignment.@"4".forward(old_size + name.len + 1);
                assert(new_size < comptime try std.math.powi(u64, 10, max_name_len - 1));

                try Node.known.longnames_member.resizeLeaf(&coff.mf, gpa, new_size);
                const name_table_slice = Node.known.longnames_member.slice(&coff.mf);
                const name_slice = name_table_slice[@intCast(old_size)..][0 .. name.len + 1];
                @memcpy(name_slice[0..name.len], name);
                name_slice[name.len] = 0;

                gop.value_ptr.* = .{
                    .offset = old_size,
                    .len = name.len,
                };
            }

            break :offset gop.value_ptr.offset;
        } else null;

        const header = member.headerPtr(coff);
        if (opt_name_offset) |name_offset| {
            header.name[0] = '/';
            storeHeaderDecimalStr(header.name[1..], name_offset);
        } else {
            @memcpy(header.name[0..name.len], name);
            header.name[name.len] = '/';
            const padding = max_name_len - name.len - 1;
            @memset(header.name[max_name_len - padding ..], ' ');
        }

        storeHeaderDecimalStr(&header.date, timestamp);

        // Matching the Microsoft behaviour of emitting blanks for these fields
        header.user_id = @splat(' ');
        header.group_id = @splat(' ');

        // file_mode is actually octal, but we only ever write 0 to it
        storeHeaderDecimalStr(&header.file_mode, 0);
        if (!member.content_ni.hasResized(&coff.mf))
            storeHeaderDecimalStr(
                &header.size,
                member.content_ni.location(&coff.mf).resolve(&coff.mf)[1],
            );

        @memcpy(&header.end_of_header, std.coff.archive_end_of_header);
    }

    pub fn storeHeaderDecimalStr(field_ptr: anytype, value: u64) void {
        const array_info = @typeInfo(@typeInfo(@TypeOf(field_ptr)).pointer.child).array;
        assert(array_info.child == u8);
        assert(value < comptime try std.math.powi(u64, 10, array_info.len));
        _ = std.fmt.printInt(field_ptr, value, 10, .lower, .{
            .width = array_info.len,
            .alignment = .left,
            .fill = ' ',
        });
    }

    pub fn loadHeaderDecimalStr(field_ptr: anytype, value: u64) void {
        const array_info = @typeInfo(@typeInfo(@TypeOf(field_ptr)).pointer.child).array;
        assert(array_info.child == u8);
        assert(value < comptime try std.math.powi(u64, 10, array_info.len));
        _ = std.fmt.printInt(field_ptr, value, 10, .lower, .{
            .width = array_info.len,
            .alignment = .left,
            .fill = ' ',
        });
    }
};

pub const LongNamesTable = struct {
    ni: MappedFile.Node.Index.Optional = .none,
    entries: std.array_hash_map.Auto(void, Entry),

    pub const Entry = struct {
        offset: u64,
        len: u64,
    };

    const Adapter = struct {
        coff: *Coff,

        pub fn eql(adapter: Adapter, lhs_key: []const u8, _: void, rhs_index: usize) bool {
            assert(adapter.coff.isArchive());
            const longnames_slice = Node.known.longnames_member.slice(&adapter.coff.mf);
            const rhs = adapter.coff.long_names_table.entries.values()[rhs_index];
            return std.mem.eql(u8, longnames_slice[@intCast(rhs.offset)..][0..@intCast(rhs.len)], lhs_key);
        }

        pub fn hash(_: Adapter, key: []const u8) u32 {
            assert(std.mem.findScalar(u8, key, 0) == null);
            return std.array_hash_map.hashString(key);
        }
    };
};

pub const SymbolTable = struct {
    ni: MappedFile.Node.Index,
    strings_ni: MappedFile.Node.Index,
    strings: std.array_hash_map.Auto(String, StringIndex),
    symbols: std.array_hash_map.Auto(Symbol.Index, SymbolTable.Index),
    pending_symbol_index: u32,

    // Resizing the symbol table node has the result of accumulating padding
    // between the last symbol in the symbol table node and the start of the
    // string table node, due to the shifting method when resizing the parent in MappedFile.
    // The spec requires the string table begin immediately after the last symbol,
    // so we compact the symbol table node and move the string table back if needed.
    pending_shrink: bool,

    pub const StringIndex = enum(u32) {
        _,
    };

    pub const SymbolName = union(enum) {
        short: []const u8,
        long: StringIndex,

        pub fn store(name: SymbolName, coff: *const Coff, field: *[8]u8) void {
            switch (name) {
                .short => |s| {
                    @memcpy(field[0..s.len], s);
                    @memset(field[s.len..], 0);
                },
                .long => |l| {
                    @memset(field[0..4], 0);
                    std.mem.writePackedInt(u32, field[4..], 0, @backingInt(l), coff.targetEndian());
                },
            }
        }
    };

    // Symbol.Index does not map 1:1 with SymbolTable.Index:
    //  - Not all symbols need a symbol table entry
    //  - A variable number of auxiliary entries may trail each symbol
    pub const Index = enum(u32) {
        none,
        _,

        pub fn wrap(i: u32) Index {
            return @fromBackingInt(@intCast(i + 1));
        }

        pub fn unwrap(sti: Index) ?u32 {
            return switch (sti) {
                .none => null,
                _ => @backingInt(sti) - 1,
            };
        }
    };
};

pub const ExportTable = struct {
    ni: MappedFile.Node.Index,
    export_directory_table_ni: MappedFile.Node.Index,
    export_address_table_si: Symbol.Index,
    name_pointer_table_ni: MappedFile.Node.Index,
    ordinal_table_ni: MappedFile.Node.Index,
    name_table_ni: MappedFile.Node.Index,
    entries: std.array_hash_map.Auto(void, Entry),
    pending_sort: bool = false,

    pub const Entry = struct {
        si: Symbol.Index,
        name_index: u32,
        name_len: u32,
        export_address_table_ri: Reloc.Index,
    };

    const Adapter = struct {
        coff: *Coff,

        pub fn eql(adapter: Adapter, lhs_key: []const u8, _: void, rhs_index: usize) bool {
            const coff = adapter.coff;
            const name_table_slice = coff.export_table.name_table_ni.slice(&coff.mf);
            const rhs = coff.export_table.entries.values()[rhs_index];
            return std.mem.eql(u8, name_table_slice[rhs.name_index..][0..rhs.name_len], lhs_key);
        }

        pub fn hash(_: Adapter, key: []const u8) u32 {
            assert(std.mem.findScalar(u8, key, 0) == null);
            return std.array_hash_map.hashString(key);
        }
    };

    pub const Ordinal = enum(u16) {
        _,

        pub fn get(export_index: ExportTable.Ordinal, coff: *Coff) *Entry {
            return &coff.export_table.entries.values()[@backingInt(export_index)];
        }
    };
};

pub const ImportTable = struct {
    ni: MappedFile.Node.Index,
    entries: std.array_hash_map.Auto(void, Entry),
    iat_symbol_indices: std.array_hash_map.Auto(struct {
        iti: ImportTable.Index,
        name: String.Optional,
        // If name == .none this is the ordinal, otherwise the hint
        ordinal_hint: u16,
    }, u32),

    pub const Entry = struct {
        import_lookup_table_ni: MappedFile.Node.Index,
        import_address_table_si: Symbol.Index,
        import_hint_name_table_ni: MappedFile.Node.Index,
        // All .iat_ptr globals that reference this table.
        // This is separate from `iat_symbol_indices` because multiple symbols
        // can reference to the same iat entry, after name demangling.
        import_address_table_symbols: std.ArrayList(Symbol.Index),
        len: u32,
        hint_name_len: u32,
    };

    const Adapter = struct {
        coff: *Coff,

        pub fn eql(adapter: Adapter, lhs_key: []const u8, _: void, rhs_index: usize) bool {
            const coff = adapter.coff;
            const dll_name = coff.import_table.entries.values()[rhs_index]
                .import_hint_name_table_ni.sliceConst(&coff.mf);
            return std.mem.startsWith(u8, dll_name, lhs_key) and
                std.mem.startsWith(u8, dll_name[lhs_key.len..], ".dll\x00");
        }

        pub fn hash(_: Adapter, key: []const u8) u32 {
            assert(std.mem.findScalar(u8, key, 0) == null);
            return std.array_hash_map.hashString(key);
        }
    };

    pub const Index = enum(u32) {
        _,

        pub fn get(import_index: ImportTable.Index, coff: *Coff) *Entry {
            return &coff.import_table.entries.values()[@backingInt(import_index)];
        }
    };
};

pub const String = enum(u32) {
    @".data" = 0,
    @".idata" = 6,
    @".rdata" = 13,
    @".text" = 20,
    @".tls$" = 26,
    @".edata" = 32,
    @".ctors" = 39,
    @".ctors$ZZZ" = 46,
    @".dtors" = 57,
    @".dtors$ZZZ" = 64,
    @".bss" = 75,
    @".fptable" = 80,
    @".tls" = 89,
    @".thunks" = 94,
    _,

    pub const Optional = enum(u32) {
        @".data" = @backingInt(String.@".data"),
        @".idata" = @backingInt(String.@".idata"),
        @".rdata" = @backingInt(String.@".rdata"),
        @".text" = @backingInt(String.@".text"),
        @".tls$" = @backingInt(String.@".tls$"),
        @".edata" = @backingInt(String.@".edata"),
        @".ctors" = @backingInt(String.@".ctors"),
        @".ctors$ZZZ" = @backingInt(String.@".ctors$ZZZ"),
        @".dtors" = @backingInt(String.@".dtors"),
        @".dtors$ZZZ" = @backingInt(String.@".dtors$ZZZ"),
        @".bss" = @backingInt(String.@".bss"),
        @".fptable" = @backingInt(String.@".fptable"),
        @".tls" = @backingInt(String.@".tls"),
        @".thunks" = @backingInt(String.@".thunks"),
        none = std.math.maxInt(u32),
        _,

        pub fn unwrap(os: String.Optional) ?String {
            return switch (os) {
                else => |s| @fromBackingInt(@intCast(@backingInt(s))),
                .none => null,
            };
        }

        pub fn toSlice(os: String.Optional, coff: *Coff) ?[:0]const u8 {
            return (os.unwrap() orelse return null).toSlice(coff);
        }
    };

    pub fn toSlice(s: String, coff: *Coff) [:0]const u8 {
        const slice = coff.string_bytes.items[@backingInt(s)..];
        return slice[0..std.mem.findScalar(u8, slice, 0).? :0];
    }

    pub fn toOptional(s: String) String.Optional {
        return @fromBackingInt(@intCast(@backingInt(s)));
    }
};

pub const Section = struct {
    si: Symbol.Index,
    relocation_table_ni: MappedFile.Node.Index.Optional,

    pub const RelocationIndex = enum(u16) {
        none,
        _,

        pub fn wrap(i: ?u16) RelocationIndex {
            return @fromBackingInt(@intCast((i orelse return .none) + 1));
        }

        pub fn unwrap(sri: RelocationIndex) ?u16 {
            return switch (sri) {
                .none => null,
                _ => @backingInt(sri) - 1,
            };
        }

        pub fn entry(
            sri: RelocationIndex,
            coff: *Coff,
            sn: Symbol.SectionNumber,
        ) ?*align(2) std.coff.Relocation {
            if (sri == .none) return null;
            const table_slice = sn.section(coff).relocation_table_ni.unwrap().?.slice(&coff.mf);
            return @ptrCast(@alignCast(&table_slice[@as(u32, sri.unwrap().?) * std.coff.Relocation.sizeOf()]));
        }
    };
};

pub const Global = struct {
    si: Symbol.Index,
    lib_name: String.Optional,
};

pub const WeakExternalStrat = enum(u3) {
    none,
    no_library,
    library,
    alias,
    anti_dependency,

    pub fn fromFlag(flag: std.coff.WeakExternalFlag) WeakExternalStrat {
        return switch (flag) {
            .SEARCH_NOLIBRARY => .no_library,
            .SEARCH_LIBRARY => .library,
            .SEARCH_ALIAS => .alias,
            .ANTI_DEPENDENCY => .anti_dependency,
            _ => unreachable,
        };
    }
};

const SpecialSymbol = enum {
    entry,
    tls,
    none,
};

pub const Symbol = struct {
    ni: MappedFile.Node.Index.Optional,
    rva: u32,
    value: std.meta.BareUnion(Symbol.Value),
    extra: std.meta.BareUnion(Symbol.Extra),
    flags: packed struct(u16) {
        value_tag: ValueTag,
        extra_tag: ExtraTag,
        type: Symbol.Type,
        dll_storage_class: DllStorageClass,
        weak_external_strat: WeakExternalStrat,
        _: u5 = 0,
    },
    /// Relocations contained within this symbol
    loc_relocs: Reloc.Index,
    /// Relocations targeting this symbol
    target_relocs: Reloc.Index,
    section_number: SectionNumber,
    gmi: Node.GlobalMapIndex,

    pub const DllStorageClass = enum(u2) {
        default,
        dllimport,
        dllexport,
    };

    pub const Type = enum(u2) {
        unknown,
        code,
        data,
    };

    const ValueTag = enum(u2) {
        none,
        node_offset,
        weak_alias_si,
        weak_alias_name,
    };

    pub const Value = union(ValueTag) {
        none,
        /// The offset of the symbol within its node. Used with symbols that
        /// don't create their own nodes: .input_section, .import_address_table
        /// Images only.
        node_offset: u32,
        /// Images: the weak alias that should replace this symbol if it is not resolved.
        /// Objects: he target of a weak external that hasn't been assigned an sti yet.
        /// Globals only.
        weak_alias_si: Symbol.Index,
        /// For weak externals that have an alias that is also an undef
        /// external, this is the name of the alias global that should
        /// be generated and resolved if this symbol is not resolved.
        /// Globals only, images only.
        weak_alias_name: String,
    };

    const ExtraTag = enum(u2) {
        size,
        isli,
        next_alias_si,
    };

    pub const Extra = union(ExtraTag) {
        // The size of the symbol
        size: u32,
        /// Only valid when .ni == .input_section and .value_tag == .node_offset
        isli: Node.InputSection.LocalIndex,
        /// The next symbol in the list of aliases of this symbol.
        next_alias_si: Symbol.Index,
    };

    pub fn setValue(sym: *Symbol, value: Symbol.Value) void {
        sym.flags.value_tag = std.meta.activeTag(value);
        sym.value = switch (sym.flags.value_tag) {
            inline else => |t| @unionInit(
                @FieldType(Symbol, "value"),
                @tagName(t),
                @field(value, @tagName(t)),
            ),
        };
    }

    pub fn setExtra(sym: *Symbol, extra: Symbol.Extra) void {
        sym.flags.extra_tag = std.meta.activeTag(extra);
        sym.extra = switch (sym.flags.extra_tag) {
            inline else => |t| @unionInit(
                @FieldType(Symbol, "extra"),
                @tagName(t),
                @field(extra, @tagName(t)),
            ),
        };
    }

    pub fn nodeOffset(sym: *const Symbol, coff: *Coff) u32 {
        return switch (sym.flags.value_tag) {
            .node_offset => offset: {
                assert(switch (coff.getNode(sym.ni.unwrap().?)) {
                    // Separate nodes are not created for these entries per-symbol
                    .input_section, .import_address_table => true,
                    else => false,
                });
                break :offset sym.value.node_offset;
            },
            else => 0,
        };
    }

    pub fn size(sym: *const Symbol) u32 {
        return if (sym.flags.extra_tag == .size) sym.extra.size else 0;
    }

    pub const SectionNumber = enum(i16) {
        UNDEFINED = 0,
        ABSOLUTE = -1,
        DEBUG = -2,
        _,

        fn toIndex(sn: SectionNumber) u15 {
            return @intCast(@backingInt(sn) - 1);
        }

        fn hasIndex(sn: SectionNumber) bool {
            return @backingInt(sn) > 0;
        }

        pub fn symbol(sn: SectionNumber, coff: *const Coff) Symbol.Index {
            return sn.section(coff).si;
        }

        pub fn name(sn: SectionNumber, coff: *const Coff) String {
            return coff.section_table.keys()[sn.toIndex()];
        }

        pub fn section(sn: SectionNumber, coff: *const Coff) *Section {
            return &coff.section_table.values()[sn.toIndex()];
        }

        pub fn header(sn: SectionNumber, coff: *Coff) *std.coff.SectionHeader {
            return &coff.sectionTableSlice()[sn.toIndex()];
        }
    };

    pub const Index = enum(u32) {
        null,
        bss,
        data,
        rdata,
        text,
        _,

        const known_count = @typeInfo(Index).@"enum".field_names.len;

        pub fn get(si: Symbol.Index, coff: *Coff) *Symbol {
            return &coff.symbols.items[@backingInt(si)];
        }

        pub fn unwrap(si: Symbol.Index) ?Symbol.Index {
            if (si == .null) return null;
            return si;
        }

        pub fn node(si: Symbol.Index, coff: *Coff) MappedFile.Node.Index {
            return si.get(coff).ni.unwrap().?;
        }

        pub fn sti(si: Symbol.Index, coff: *Coff) SymbolTable.Index {
            assert(!coff.isImage());
            return coff.symbol_table.symbols.get(si) orelse .none;
        }

        pub fn next(si: Symbol.Index) Symbol.Index {
            return @fromBackingInt(@intCast(@backingInt(si) + 1));
        }

        pub fn knownString(si: Symbol.Index) String.Optional {
            return switch (si) {
                .null, _ => .none,
                inline else => |tag| @field(String.Optional, "." ++ @tagName(tag)),
            };
        }

        pub fn flushMoved(si: Symbol.Index, coff: *Coff) !void {
            const sym = si.get(coff);
            sym.rva = coff.computeNodeRva(sym.ni.unwrap().?) + sym.nodeOffset(coff);
            try si.applyLocationRelocs(coff);
            try si.applyTargetRelocs(coff, .none);

            var alias_sym = sym;
            while (alias_sym.flags.extra_tag == .next_alias_si) {
                const alias_si = alias_sym.extra.next_alias_si;
                alias_sym = alias_si.get(coff);
                assert(alias_sym.ni == sym.ni);
                alias_sym.rva = sym.rva;
                try alias_si.applyTargetRelocs(coff, .none);
            }
        }

        pub fn flushSymbolTableIndex(si: Symbol.Index, coff: *Coff) void {
            const sym = si.get(coff);
            const index = si.sti(coff).unwrap().?;
            var ri = sym.target_relocs;
            while (ri != .none) {
                const reloc = ri.get(coff);
                assert(reloc.target == si);
                if (reloc.sri.entry(coff, reloc.loc.get(coff).section_number)) |entry|
                    coff.targetStore(&entry.symbol_table_index, index);
                ri = reloc.next;
            }
        }

        /// The last symbol in the list of aliases holds the size, see `updateExportInner`.
        pub fn setSize(si: Symbol.Index, coff: *Coff, new_size: u32) void {
            var sym = si.get(coff);
            while (sym.flags.extra_tag == .next_alias_si) sym = sym.extra.next_alias_si.get(coff);
            sym.setExtra(.{ .size = new_size });
        }

        pub fn applyLocationRelocs(si: Symbol.Index, coff: *Coff) !void {
            const sym = si.get(coff);
            switch (sym.loc_relocs) {
                .none => {},
                else => |loc_relocs| {
                    for (coff.relocs.items[@backingInt(loc_relocs)..]) |*reloc| {
                        if (reloc.loc != si) break;
                        if (reloc.sri.entry(coff, sym.section_number)) |entry| coff.targetStore(
                            &entry.virtual_address,
                            @intCast(coff.computeSymbolSectionOffset(sym, .image) + reloc.offset),
                        );
                        try reloc.apply(coff);
                    }
                },
            }
        }

        pub fn applyTargetRelocs(si: Symbol.Index, coff: *Coff, end: Reloc.Index) !void {
            const sym = si.get(coff);

            var ri = sym.target_relocs;
            while (ri != end) {
                const reloc = ri.get(coff);
                assert(reloc.target == si);
                try reloc.apply(coff);
                ri = reloc.next;
            }
        }

        pub fn deleteLocationRelocs(si: Symbol.Index, coff: *Coff) void {
            const sym = si.get(coff);
            switch (sym.loc_relocs) {
                .none => {},
                else => |loc_relocs| {
                    for (coff.relocs.items[@backingInt(loc_relocs)..]) |*reloc| {
                        if (reloc.loc != si) break;
                        reloc.delete(coff);
                    }
                    sym.loc_relocs = .none;
                },
            }
        }
    };

    comptime {
        if (!std.debug.runtime_safety) std.debug.assert(@sizeOf(Symbol) == 32);
    }
};

pub const Reloc = extern struct {
    offset: u64,
    addend: i64,
    type: Reloc.Type,
    sri: Section.RelocationIndex,
    prev: Reloc.Index,
    next: Reloc.Index,
    loc: Symbol.Index,
    target: Symbol.Index,
    flags: packed struct(u8) {
        /// Indicates the addend is not known and should be recovered from the location itself.
        /// COFF relocation tables don't encode the addend, only the location.
        recover_addend: bool,
        /// Set if this reloc is in the free list.
        /// When set, `prev` / `next` refer to other relocs in the free list.
        /// All other fields are undefined.
        free: bool,
        _: u6 = 0,
    },

    pub const Type = extern union {
        AMD64: std.coff.IMAGE.REL.AMD64,
        ARM: std.coff.IMAGE.REL.ARM,
        ARM64: std.coff.IMAGE.REL.ARM64,
        SH: std.coff.IMAGE.REL.SH,
        PPC: std.coff.IMAGE.REL.PPC,
        I386: std.coff.IMAGE.REL.I386,
        IA64: std.coff.IMAGE.REL.IA64,
        MIPS: std.coff.IMAGE.REL.MIPS,
        M32R: std.coff.IMAGE.REL.M32R,
        u16: u16,
    };

    pub const Index = enum(u32) {
        none = std.math.maxInt(u32),
        _,

        pub fn get(ri: Reloc.Index, coff: *Coff) *Reloc {
            return &coff.relocs.items[@backingInt(ri)];
        }
    };

    pub fn apply(reloc: *Reloc, coff: *Coff) !void {
        const loc_sym = reloc.loc.get(coff);

        const loc_sym_ni = loc_sym.ni.unwrap() orelse return;
        if (loc_sym_ni.hasMoved(&coff.mf)) return;

        const loc_slice = loc_sym_ni.slice(&coff.mf)[@intCast(reloc.offset)..];
        const target_endian = coff.targetEndian();
        const target_machine = coff.targetLoad(&coff.headerPtr().machine);

        if (!coff.isImage()) {
            assert(!reloc.flags.recover_addend);
            switch (target_machine) {
                else => |machine| @panic(@tagName(machine)),
                .AMD64 => switch (reloc.type.AMD64) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => {},
                    .ADDR64 => std.mem.writeInt(
                        u64,
                        loc_slice[0..8],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                    .ADDR32,
                    .ADDR32NB,
                    .SECREL,
                    => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                    .REL32,
                    .REL32_1,
                    .REL32_2,
                    .REL32_3,
                    .REL32_4,
                    .REL32_5,
                    => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                },
                .I386 => switch (reloc.type.I386) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => {},
                    .DIR16,
                    => std.mem.writeInt(
                        u16,
                        loc_slice[0..2],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                    .REL16,
                    => std.mem.writeInt(
                        i16,
                        loc_slice[0..2],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                    .DIR32,
                    .DIR32NB,
                    .SECREL,
                    => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                    .REL32,
                    => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        @intCast(reloc.addend),
                        target_endian,
                    ),
                },
            }

            return;
        } else if (reloc.flags.recover_addend) {
            reloc.flags.recover_addend = false;
            reloc.addend = switch (target_machine) {
                else => |machine| @panic(@tagName(machine)),
                .AMD64 => switch (reloc.type.AMD64) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => 0,
                    .ADDR64 => @bitCast(std.mem.readInt(
                        u64,
                        loc_slice[0..8],
                        target_endian,
                    )),
                    .ADDR32,
                    .ADDR32NB,
                    .SECREL,
                    .REL32,
                    .REL32_1,
                    .REL32_2,
                    .REL32_3,
                    .REL32_4,
                    .REL32_5,
                    => std.mem.readInt(
                        i32,
                        loc_slice[0..4],
                        target_endian,
                    ),
                },
                .I386 => switch (reloc.type.I386) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => 0,
                    .DIR16,
                    .REL16,
                    => std.mem.readInt(
                        i16,
                        loc_slice[0..2],
                        target_endian,
                    ),
                    .DIR32,
                    .DIR32NB,
                    .SECREL,
                    .REL32,
                    => std.mem.readInt(
                        i32,
                        loc_slice[0..4],
                        target_endian,
                    ),
                },
            };
        }

        const target_sym = reloc.target.get(coff);
        const is_abs = if (target_sym.ni.unwrap()) |ni| is_abs: {
            if (ni.hasMoved(&coff.mf)) return;
            break :is_abs false;
        } else is_abs: {
            if (target_sym.section_number != .ABSOLUTE) return;
            break :is_abs true;
        };

        const target_rva = target_sym.rva +% @as(u64, @bitCast(reloc.addend));
        if (is_abs) {
            switch (target_machine) {
                else => |machine| @panic(@tagName(machine)),
                .AMD64 => switch (reloc.type.AMD64) {
                    // TODO: Could wait to report these later, in reportUndefs -> reportRelocErrs,
                    //       so that this function doesn't return an err
                    else => |kind| return coff.base.comp.link_diags.fail(
                        "absolute symbol '{s}' targeted by invalid relocation type: {t}",
                        .{ target_sym.gmi.name(coff).toSlice(coff), kind },
                    ),
                    .ABSOLUTE => {},
                    .ADDR64 => std.mem.writeInt(
                        u64,
                        loc_slice[0..8],
                        target_rva,
                        target_endian,
                    ),
                    .ADDR32 => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(target_rva),
                        target_endian,
                    ),
                },
                .I386 => switch (reloc.type.I386) {
                    else => |kind| return coff.base.comp.link_diags.fail(
                        "absolute symbol '{s}' targeted by invalid relocation type: {t}",
                        .{ target_sym.gmi.name(coff).toSlice(coff), kind },
                    ),
                    .ABSOLUTE => {},
                    .DIR16 => std.mem.writeInt(
                        u16,
                        loc_slice[0..2],
                        @intCast(target_rva),
                        target_endian,
                    ),
                    .DIR32 => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(target_rva),
                        target_endian,
                    ),
                },
            }
        } else {
            switch (target_machine) {
                else => |machine| @panic(@tagName(machine)),
                .AMD64 => switch (reloc.type.AMD64) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => {},
                    .ADDR64 => std.mem.writeInt(
                        u64,
                        loc_slice[0..8],
                        coff.optionalHeaderField(.image_base) + target_rva,
                        target_endian,
                    ),
                    .ADDR32 => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(coff.optionalHeaderField(.image_base) + target_rva),
                        target_endian,
                    ),
                    .ADDR32NB => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(target_rva),
                        target_endian,
                    ),
                    .REL32 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 4),
                        target_endian,
                    ),
                    .REL32_1 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 5),
                        target_endian,
                    ),
                    .REL32_2 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 6),
                        target_endian,
                    ),
                    .REL32_3 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 7),
                        target_endian,
                    ),
                    .REL32_4 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 8),
                        target_endian,
                    ),
                    .REL32_5 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 9),
                        target_endian,
                    ),
                    .SECREL => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(coff.computeSymbolSectionOffset(target_sym, .pseudo) + reloc.addend),
                        target_endian,
                    ),
                },
                .I386 => switch (reloc.type.I386) {
                    else => |kind| @panic(@tagName(kind)),
                    .ABSOLUTE => {},
                    .DIR16 => std.mem.writeInt(
                        u16,
                        loc_slice[0..2],
                        @intCast(coff.optionalHeaderField(.image_base) + target_rva),
                        target_endian,
                    ),
                    .REL16 => std.mem.writeInt(
                        i16,
                        loc_slice[0..2],
                        @intCast(@as(i64, @bitCast(target_rva -% (loc_sym.rva + reloc.offset + 2)))),
                        target_endian,
                    ),
                    .DIR32 => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(coff.optionalHeaderField(.image_base) + target_rva),
                        target_endian,
                    ),
                    .DIR32NB => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(target_rva),
                        target_endian,
                    ),
                    .REL32 => std.mem.writeInt(
                        i32,
                        loc_slice[0..4],
                        relativeAddress(target_rva, loc_sym.rva + reloc.offset + 4),
                        target_endian,
                    ),
                    .SECREL => std.mem.writeInt(
                        u32,
                        loc_slice[0..4],
                        @intCast(coff.computeSymbolSectionOffset(target_sym, .pseudo) + reloc.addend),
                        target_endian,
                    ),
                },
            }
        }
    }

    /// While an image grows, a section can lie further away than an instruction reaches. It is written
    /// again when one of the two moves, or the link fails (see `max_image_size`).
    fn relativeAddress(target_rva: u64, from_rva: u64) i32 {
        return @truncate(@as(i64, @bitCast(target_rva -% from_rva)));
    }

    pub fn delete(reloc: *Reloc, coff: *Coff) void {
        if (reloc.sri != .none) {
            // TODO: Need to remove this from the COFF relocation table (maybe removeswap?)
            // TODO: If this was the last reloc causing something to be in the symbol table, we should remove
            //       the symbol table entry (and unset sti). That will require flushSymbolTableIndex on the
            //       swapped symbol if we exchange indices
            @panic("TODO implement symbol table reloc deletions");
        }

        switch (reloc.prev) {
            .none => {
                const target = reloc.target.get(coff);
                assert(target.target_relocs.get(coff) == reloc);
                target.target_relocs = reloc.next;
            },
            else => |prev| prev.get(coff).next = reloc.next,
        }
        switch (reloc.next) {
            .none => {},
            else => |next| next.get(coff).prev = reloc.prev,
        }

        reloc.* = undefined;
        reloc.flags = .{
            .recover_addend = false,
            .free = true,
        };

        const ri: Reloc.Index = @fromBackingInt(@intCast(reloc - coff.relocs.items.ptr));
        if (coff.last_free_reloc == .none) {
            assert(coff.first_free_reloc == .none);
            coff.first_free_reloc = ri;
            coff.last_free_reloc = ri;
        } else {
            coff.last_free_reloc.get(coff).next = ri;
            reloc.prev = coff.last_free_reloc;
            reloc.next = .none;
            coff.last_free_reloc = ri;
        }
    }

    comptime {
        if (!std.debug.runtime_safety) std.debug.assert(@sizeOf(Reloc) == 40);
    }
};

pub fn open(
    arena: std.mem.Allocator,
    comp: *Compilation,
    path: std.Build.Cache.Path,
    options: link.File.OpenOptions,
) !*Coff {
    return create(arena, comp, path, options);
}
pub fn createEmpty(
    arena: std.mem.Allocator,
    comp: *Compilation,
    path: std.Build.Cache.Path,
    options: link.File.OpenOptions,
) !*Coff {
    return create(arena, comp, path, options);
}
fn create(
    arena: std.mem.Allocator,
    comp: *Compilation,
    path: std.Build.Cache.Path,
    options: link.File.OpenOptions,
) !*Coff {
    const target = &comp.root_mod.resolved_target.result;
    assert(target.ofmt == .coff);
    if (target.cpu.arch.endian() != comptime targetEndian(undefined))
        return error.UnsupportedCOFFArchitecture;
    const machine = target.toCoffMachine();
    const timestamp: u32 = 0;
    const major_subsystem_version = options.major_subsystem_version orelse 6;
    const minor_subsystem_version = options.minor_subsystem_version orelse 0;
    const magic: std.coff.OptionalHeader.Magic = switch (target.ptrBitWidth()) {
        0...32 => .PE32,
        33...64 => .@"PE32+",
        else => return error.UnsupportedCOFFArchitecture,
    };
    const section_align: Alignment = switch (machine) {
        .AMD64, .I386 => @fromBackingInt(@intCast(12)),
        .SH3, .SH3DSP, .SH4, .SH5 => @fromBackingInt(@intCast(12)),
        .MIPS16, .MIPSFPU, .MIPSFPU16, .WCEMIPSV2 => @fromBackingInt(@intCast(12)),
        .POWERPC, .POWERPCFP => @fromBackingInt(@intCast(12)),
        .ALPHA, .ALPHA64 => @fromBackingInt(@intCast(13)),
        .IA64 => @fromBackingInt(@intCast(13)),
        .ARM => @fromBackingInt(@intCast(12)),
        else => return error.UnsupportedCOFFArchitecture,
    };

    const io = comp.io;

    const coff = try arena.create(Coff);
    const file = try path.root_dir.handle.createFile(io, path.sub_path, .{
        .read = true,
        .permissions = link.File.determinePermissions(comp.config.output_mode, comp.config.link_mode),
    });
    errdefer file.close(io);
    coff.* = .{
        .base = .{
            .tag = .coff2,

            .comp = comp,
            .emit = path,

            .file = file,
            .gc_sections = false,
            .print_gc_sections = false,
            .build_id = .none,
            .allow_shlib_undefined = false,
            .stack_size = 0,
        },
        .options = options,
        .mf = try .init(file, comp.gpa, io),
        .nodes = .empty,
        .members = .empty,
        .pending_members = .empty,
        .lib_string_table = .empty,
        .lib_string_len = 0,
        .long_names_table = .{
            .entries = .empty,
        },
        .import_table = .{
            .ni = undefined,
            .entries = .empty,
            .iat_symbol_indices = .empty,
        },
        .export_table = .{
            .ni = undefined,
            .export_directory_table_ni = undefined,
            .export_address_table_si = .null,
            .name_pointer_table_ni = undefined,
            .ordinal_table_ni = undefined,
            .name_table_ni = undefined,
            .entries = .empty,
        },
        .symbol_table = .{
            .ni = undefined,
            .strings_ni = undefined,
            .strings = .empty,
            .symbols = .empty,
            .pending_symbol_index = 0,
            .pending_shrink = false,
        },
        .inputs = .empty,
        .input_archives = .empty,
        .input_archive_members = .empty,
        .input_archive_symbols = .empty,
        .input_archive_symbol_indices = .empty,
        .pending_input = null,
        .pending_default_libs = .empty,
        .alternate_names = .empty,
        .input_objects = .empty,
        .input_symbols = .empty,
        .input_sections = .empty,
        .input_section_pending_index = 0,
        .inputs_complete = false,
        .exports_complete = false,
        .pending_special_symbol = .entry,
        .strings = .empty,
        .string_bytes = .empty,
        .section_table = .empty,
        .pseudo_section_table = .empty,
        .object_section_table = .empty,
        .section_merges = .empty,
        .section_merge_pending_index = 0,
        .packed_lists = .{ .{}, .{}, .{} },
        .unwind = .{},
        .dwarf = null,
        .symbols = .empty,
        .globals = .empty,
        .global_pending_index = 0,
        .navs = .empty,
        .uavs = .empty,
        .uav_generations = .empty,
        .lazy = .initFill(.{
            .map = .empty,
            .generations = .empty,
            .pending_index = 0,
        }),
        .pending_lazy = .empty,
        .pending_uavs = .empty,
        .relocs = .empty,
        .first_free_reloc = .none,
        .last_free_reloc = .none,
        .const_prog_node = .none,
        .synth_prog_node = .none,
        .symbol_prog_node = .none,
        .member_prog_node = .none,
        .input_prog_node = .none,
    };
    errdefer coff.deinit();

    {
        const strings = std.enums.values(String);
        try coff.strings.ensureTotalCapacityContext(comp.gpa, @intCast(strings.len), .{
            .bytes = &coff.string_bytes,
        });
        for (strings) |string| assert(try coff.getOrPutString(@tagName(string)) == string);
    }

    try coff.initHeaders(
        machine,
        timestamp,
        major_subsystem_version,
        minor_subsystem_version,
        magic,
        if (options.subsystem) |s| switch (s) {
            .console => .WINDOWS_CUI,
            .windows => .WINDOWS_GUI,
            else => return error.UnsupportedCOFFSubsystem,
        } else .WINDOWS_CUI,
        section_align,
        std.fs.path.basename(path.sub_path),
    );
    try coff.initBuiltins();
    if (comp.zcu != null and coff.isImage() and !comp.config.use_llvm) switch (comp.config.debug_format) {
        .strip => {},
        .dwarf => |format| try coff.initDwarf(format),
        // There is no PDB writer, and `std.debug` reads DWARF from an image as well.
        .code_view => try coff.initDwarf(.@"32"),
    };
    return coff;
}

pub fn deinit(coff: *Coff) void {
    const gpa = coff.base.comp.gpa;
    coff.mf.deinit(gpa);
    coff.nodes.deinit(gpa);
    for (coff.members.items) |*member| member.first_linker_indices.deinit(gpa);
    coff.members.deinit(gpa);
    coff.pending_members.deinit(gpa);
    coff.lib_string_table.deinit(gpa);
    coff.long_names_table.entries.deinit(gpa);
    coff.import_table.entries.deinit(gpa);
    coff.import_table.iat_symbol_indices.deinit(gpa);
    coff.export_table.entries.deinit(gpa);
    coff.symbol_table.strings.deinit(gpa);
    coff.symbol_table.symbols.deinit(gpa);
    coff.inputs.deinit(gpa);
    coff.input_archives.deinit(gpa);
    coff.input_archive_members.deinit(gpa);
    coff.input_archive_symbols.deinit(gpa);
    coff.input_archive_symbol_indices.deinit(gpa);
    for (coff.pending_default_libs.items) |l| gpa.free(l.path);
    coff.pending_default_libs.deinit(gpa);
    coff.alternate_names.deinit(gpa);
    for (coff.input_objects.items) |input_object| if (input_object.member_name) |member_name| gpa.free(member_name);
    coff.input_objects.deinit(gpa);
    coff.input_symbols.deinit(gpa);
    coff.input_sections.deinit(gpa);
    coff.strings.deinit(gpa);
    coff.string_bytes.deinit(gpa);
    coff.section_table.deinit(gpa);
    coff.pseudo_section_table.deinit(gpa);
    coff.object_section_table.deinit(gpa);
    coff.section_merges.deinit(gpa);
    for (&coff.packed_lists) |*list| list.entries.deinit(gpa);
    coff.unwind.deinit(gpa);
    if (coff.dwarf) |*dwarf| dwarf.deinit();
    coff.symbols.deinit(gpa);
    coff.globals.deinit(gpa);
    coff.navs.deinit(gpa);
    coff.uavs.deinit(gpa);
    coff.uav_generations.deinit(gpa);
    for (&coff.lazy.values) |*lazy| {
        lazy.map.deinit(gpa);
        lazy.generations.deinit(gpa);
    }
    coff.pending_lazy.deinit(gpa);
    coff.pending_uavs.deinit(gpa);
    coff.relocs.deinit(gpa);
    coff.* = undefined;
}

pub fn isImage(coff: *const Coff) bool {
    const comp = coff.base.comp;
    return switch (comp.config.output_mode) {
        .Exe => true,
        .Lib => switch (comp.config.link_mode) {
            .static => false,
            .dynamic => true,
        },
        .Obj => false,
    };
}

fn isArchive(coff: *const Coff) bool {
    const comp = coff.base.comp;
    return switch (comp.config.output_mode) {
        .Exe => false,
        .Lib => switch (comp.config.link_mode) {
            .static => true,
            .dynamic => false,
        },
        .Obj => false,
    };
}

fn isExe(coff: *const Coff) bool {
    return coff.base.comp.config.output_mode == .Exe;
}

fn isObj(coff: *const Coff) bool {
    return coff.base.comp.config.output_mode == .Obj;
}

fn hasCoffHeader(coff: *const Coff) bool {
    return coff.base.comp.zcu != null or !coff.isArchive();
}

fn sectionParent(coff: *Coff) MappedFile.Node.Index {
    assert(coff.hasCoffHeader());
    return if (coff.isArchive()) Node.known.zcu_member else Node.known.file;
}

fn initHeaders(
    coff: *Coff,
    machine: std.coff.IMAGE.FILE.MACHINE,
    timestamp: u32,
    major_subsystem_version: u16,
    minor_subsystem_version: u16,
    magic: std.coff.OptionalHeader.Magic,
    subsystem: std.coff.Subsystem,
    section_align: Alignment,
    file_name: []const u8,
) !void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const target_endian = coff.targetEndian();
    const file_align: Alignment = comptime .fromByteUnits(default_file_alignment);
    const is_image = coff.isImage();
    const is_archive = coff.isArchive();
    const target = &comp.root_mod.resolved_target.result;
    const optional_header_size: u16 = if (is_image) switch (magic) {
        _ => unreachable,
        inline else => |ct_magic| @sizeOf(@field(std.coff.OptionalHeader, @tagName(ct_magic))),
    } else 0;
    const data_directories_size: u16 = if (is_image)
        @sizeOf(std.coff.ImageDataDirectory) * std.coff.IMAGE.DIRECTORY_ENTRY.len
    else
        0;

    var expected_nodes_len: usize = Node.known_count;
    if (coff.hasCoffHeader()) {
        // Sections
        expected_nodes_len += 4;

        if (is_image) {
            // Pseudo-sections and import / export table
            expected_nodes_len += 9;
            if (comp.config.link_libc and target.abi == .msvc)
                expected_nodes_len += 1;
        } else
        // Symbol table
        expected_nodes_len += 2;

        // TLS section
        if (comp.config.any_non_single_threaded) {
            if (!is_image) expected_nodes_len += 1;
            expected_nodes_len += 1;
        }
    }
    defer assert(coff.nodes.len == expected_nodes_len);

    try coff.nodes.ensureTotalCapacity(gpa, expected_nodes_len);
    coff.nodes.appendAssumeCapacity(.file);

    const header_ni = Node.known.header;
    assert(header_ni == try Node.known.file.addOnlyHeaderChild(&coff.mf, gpa, .{
        .alignment = coff.mf.flags.block_size,
    }));
    coff.nodes.appendAssumeCapacity(.header);

    const coff_parent_ni: MappedFile.Node.Index = if (is_archive) parent: {
        assert(try Node.known.file.addHeaderChildAfter(&coff.mf, gpa, .wrap(header_ni), .{
            .size = std.coff.archive_signature.len,
            .alignment = .@"4",
        }) == Node.known.signature);
        coff.nodes.appendAssumeCapacity(.signature);
        const signature_slice = Node.known.signature.slice(&coff.mf);
        @memcpy(signature_slice, std.coff.archive_signature);

        const initial_member_count = Member.Index.known_count + @intFromBool(comp.zcu != null);
        try coff.members.ensureTotalCapacity(gpa, initial_member_count);

        assert(Member.Index.first == try coff.addMemberAssumeCapacity(.first_linker, @sizeOf(u32)));
        coff.targetStore(coff.firstLinkerMemberNumSymbolsPtr(), 0);

        assert(Member.Index.second == try coff.addMemberAssumeCapacity(.second_linker, 2 * @sizeOf(u32)));
        coff.targetStore(coff.secondLinkerMemberNumMembersPtr(), 0);
        coff.targetStore(coff.secondLinkerMemberNumSymbolsPtr(), 0);

        assert(Member.Index.longnames == try coff.addMemberAssumeCapacity(.longnames, 0));

        const first_linker_member = Member.Index.first.get(coff);
        const second_linker_member = Member.Index.second.get(coff);
        const longnames_member = Member.Index.longnames.get(coff);

        try first_linker_member.initHeader(coff, "", timestamp);
        try second_linker_member.initHeader(coff, "", timestamp);
        try longnames_member.initHeader(coff, "/", timestamp);

        if (comp.zcu) |zcu| {
            const zcu_mi = try coff.addMemberAssumeCapacity(.coff, @sizeOf(std.coff.Header));
            const zcu_member = zcu_mi.get(coff);
            try zcu_member.initHeader(coff, zcu.main_mod.fully_qualified_name, timestamp);

            assert(try zcu_member.content_ni.addOnlyHeaderChild(&coff.mf, gpa, .{
                .size = @sizeOf(std.coff.Header),
                .alignment = .@"4",
            }) == Node.known.coff_header);
            coff.nodes.appendAssumeCapacity(.coff_header);

            break :parent zcu_member.content_ni;
        }

        // If we're not generating any code, no more known nodes are used

        // These placeholder nodes are placed before the first member - if there are
        // no other members then the last linker member (longnames) needs to expand
        // to fill the padding at the end of the file.
        while (coff.nodes.len < Node.known_count) {
            _ = try Node.known.header.addHeaderChildAfter(&coff.mf, gpa, .none, .{});
            coff.nodes.appendAssumeCapacity(.placeholder);
        }

        return;
    } else parent: {
        assert(try header_ni.addOnlyHeaderChild(&coff.mf, gpa, .{
            .size = if (is_image) msdos_stub.len + std.coff.pe_signature.len else 0,
            .alignment = .@"4",
        }) == Node.known.signature);
        coff.nodes.appendAssumeCapacity(.signature);
        if (is_image) {
            const signature_slice = Node.known.signature.slice(&coff.mf);
            @memcpy(signature_slice[0..msdos_stub.len], &msdos_stub);
            @memcpy(signature_slice[signature_slice.len - std.coff.pe_signature.len ..], std.coff.pe_signature);
        }

        // TODO: Not ideal to have this many placeholder nodes - use two distinct `Node.known` types?
        while (true) {
            const placeholder_ni = try Node.known.file.addHeaderChildAfter(&coff.mf, gpa, .none, .{});
            coff.nodes.appendAssumeCapacity(.placeholder);
            if (placeholder_ni == Node.known.zcu_member) break;
        }

        assert(try header_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(Node.known.signature), .{
            .size = @sizeOf(std.coff.Header),
            .alignment = .@"4",
        }) == Node.known.coff_header);
        coff.nodes.appendAssumeCapacity(.coff_header);

        break :parent header_ni;
    };

    {
        const coff_header = coff.headerPtr();
        coff_header.* = .{
            .machine = machine,
            .number_of_sections = 0,
            .time_date_stamp = timestamp,
            .pointer_to_symbol_table = 0,
            .number_of_symbols = 0,
            .size_of_optional_header = optional_header_size + data_directories_size,
            .flags = .{
                .RELOCS_STRIPPED = is_image,
                .EXECUTABLE_IMAGE = is_image,
                .DEBUG_STRIPPED = true,
                .@"32BIT_MACHINE" = magic == .PE32,
                .LARGE_ADDRESS_AWARE = magic == .@"PE32+",
                .DLL = comp.config.output_mode == .Lib and comp.config.link_mode == .dynamic,
            },
        };
        if (target_endian != native_endian) std.mem.byteSwapAllFields(std.coff.Header, coff_header);
    }

    const optional_header_ni = Node.known.optional_header;
    assert(optional_header_ni == try coff_parent_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(Node.known.coff_header), .{
        .size = optional_header_size,
        .alignment = .@"4",
    }));
    coff.nodes.appendAssumeCapacity(.optional_header);
    if (is_image) {
        coff.targetStore(&coff.optionalHeaderStandardPtr().magic, magic);
        switch (coff.optionalHeaderPtr()) {
            .PE32 => |optional_header| {
                optional_header.* = .{
                    .standard = .{
                        .magic = .PE32,
                        .major_linker_version = 0,
                        .minor_linker_version = 0,
                        .size_of_code = 0,
                        .size_of_initialized_data = 0,
                        .size_of_uninitialized_data = 0,
                        .address_of_entry_point = 0,
                        .base_of_code = 0,
                    },
                    .base_of_data = 0,
                    .image_base = switch (coff.base.comp.config.output_mode) {
                        .Exe => 0x400000,
                        .Lib => switch (coff.base.comp.config.link_mode) {
                            .static => 0,
                            .dynamic => 0x10000000,
                        },
                        .Obj => 0,
                    },
                    .section_alignment = @intCast(section_align.toByteUnits()),
                    .file_alignment = @intCast(file_align.toByteUnits()),
                    .major_operating_system_version = 6,
                    .minor_operating_system_version = 0,
                    .major_image_version = 0,
                    .minor_image_version = 0,
                    .major_subsystem_version = major_subsystem_version,
                    .minor_subsystem_version = minor_subsystem_version,
                    .win32_version_value = 0,
                    .size_of_image = 0,
                    .size_of_headers = 0,
                    .checksum = 0,
                    .subsystem = subsystem,
                    .dll_flags = .{
                        .HIGH_ENTROPY_VA = true,
                        .DYNAMIC_BASE = true,
                        .TERMINAL_SERVER_AWARE = true,
                        .NX_COMPAT = true,
                    },
                    .size_of_stack_reserve = default_size_of_stack_reserve,
                    .size_of_stack_commit = default_size_of_stack_commit,
                    .size_of_heap_reserve = default_size_of_heap_reserve,
                    .size_of_heap_commit = default_size_of_heap_commit,
                    .loader_flags = 0,
                    .number_of_rva_and_sizes = std.coff.IMAGE.DIRECTORY_ENTRY.len,
                };
                if (target_endian != native_endian)
                    std.mem.byteSwapAllFields(std.coff.OptionalHeader.PE32, optional_header);
            },
            .@"PE32+" => |optional_header| {
                optional_header.* = .{
                    .standard = .{
                        .magic = .@"PE32+",
                        .major_linker_version = 0,
                        .minor_linker_version = 0,
                        .size_of_code = 0,
                        .size_of_initialized_data = 0,
                        .size_of_uninitialized_data = 0,
                        .address_of_entry_point = 0,
                        .base_of_code = 0,
                    },
                    .image_base = switch (coff.base.comp.config.output_mode) {
                        .Exe => 0x140000000,
                        .Lib => switch (coff.base.comp.config.link_mode) {
                            .static => 0,
                            .dynamic => 0x180000000,
                        },
                        .Obj => 0,
                    },
                    .section_alignment = @intCast(section_align.toByteUnits()),
                    .file_alignment = @intCast(file_align.toByteUnits()),
                    .major_operating_system_version = 6,
                    .minor_operating_system_version = 0,
                    .major_image_version = 0,
                    .minor_image_version = 0,
                    .major_subsystem_version = major_subsystem_version,
                    .minor_subsystem_version = minor_subsystem_version,
                    .win32_version_value = 0,
                    .size_of_image = 0,
                    .size_of_headers = 0,
                    .checksum = 0,
                    .subsystem = subsystem,
                    .dll_flags = .{
                        .HIGH_ENTROPY_VA = true,
                        .DYNAMIC_BASE = true,
                        .TERMINAL_SERVER_AWARE = true,
                        .NX_COMPAT = true,
                    },
                    .size_of_stack_reserve = default_size_of_stack_reserve,
                    .size_of_stack_commit = default_size_of_stack_commit,
                    .size_of_heap_reserve = default_size_of_heap_reserve,
                    .size_of_heap_commit = default_size_of_heap_commit,
                    .loader_flags = 0,
                    .number_of_rva_and_sizes = std.coff.IMAGE.DIRECTORY_ENTRY.len,
                };
                if (target_endian != native_endian)
                    std.mem.byteSwapAllFields(std.coff.OptionalHeader.@"PE32+", optional_header);
            },
        }
    }

    const data_directories_ni = Node.known.data_directories;
    assert(data_directories_ni == try coff_parent_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(optional_header_ni), .{
        .size = data_directories_size,
        .alignment = .@"4",
    }));
    coff.nodes.appendAssumeCapacity(.data_directories);
    if (is_image) {
        const data_directories = coff.dataDirectorySlice();
        @memset(data_directories, .{ .virtual_address = 0, .size = 0 });
        if (target_endian != native_endian) std.mem.byteSwapAllFields(
            [std.coff.IMAGE.DIRECTORY_ENTRY.len]std.coff.ImageDataDirectory,
            data_directories,
        );
    }

    const section_table_ni = Node.known.section_table;
    assert(section_table_ni == try coff_parent_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(data_directories_ni), .{
        .alignment = .@"4",
    }));
    coff.nodes.appendAssumeCapacity(.section_table);

    assert(coff.nodes.len == Node.known_count);

    if (!is_image) {
        // TODO: These two nodes could be inside one movable node?
        coff.symbol_table.ni = try coff_parent_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(section_table_ni), .{
            .alignment = .@"2",
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.symbol_table);

        coff.symbol_table.strings_ni = try coff_parent_ni.addHeaderChildAfter(&coff.mf, gpa, .wrap(coff.symbol_table.ni), .{
            .size = @sizeOf(u32),
            .resized = true,
        });
        coff.nodes.appendAssumeCapacity(.string_table);
        coff.targetStore(coff.symbolTableStringLenPtr(), @sizeOf(u32));
    }

    try coff.symbols.ensureTotalCapacity(gpa, Symbol.Index.known_count);
    assert(coff.addSymbolAssumeCapacity() == .null);

    // TODO: How do we tell MappedFile not to allocate physical space for .bss?
    // TODO: Could have a node flag 'virtual' that can never have slice* or fileLocation called on it
    // TODO: Instead of it's own section, place .bss as a pseudo-section at the end of .text in the extra space
    assert(try coff.addSection(.@".bss", .{
        .CNT_UNINITIALIZED_DATA = true,
        .MEM_READ = true,
        .MEM_WRITE = true,
    }) == .bss);
    assert(try coff.addSection(.@".data", .{
        .CNT_INITIALIZED_DATA = true,
        .MEM_READ = true,
        .MEM_WRITE = true,
    }) == .data);
    assert(try coff.addSection(.@".rdata", .{
        .CNT_INITIALIZED_DATA = true,
        .MEM_READ = true,
    }) == .rdata);
    assert(try coff.addSection(.@".text", .{
        .CNT_CODE = true,
        .MEM_EXECUTE = true,
        .MEM_READ = true,
    }) == .text);

    if (is_image) {
        if (comp.config.link_libc and target.abi == .msvc) {
            // This section contains a function pointer table used by control flow guard:
            // https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard
            // The page containing it is set to PAGE_READONLY during startup, so this can't
            // be merged into .data this protection would overlap writable memory.
            _ = try coff.addSection(.@".fptable", .{
                .CNT_INITIALIZED_DATA = true,
                .MEM_READ = true,
                .MEM_WRITE = true,
            });
        }

        // TODO: Lazily initialize this instead, avoid the extra logic for this in flushMoved / flushResized
        const import_table_parent_ni = (try coff.objectSectionMapIndex(
            .@".idata",
            coff.mf.flags.block_size,
            .{ .read = true, .initialized = true },
        )).symbol(coff).node(coff);
        coff.import_table.ni = try import_table_parent_ni.addFloatingChild(&coff.mf, gpa, .{
            .alignment = .@"4",
        });
        coff.nodes.appendAssumeCapacity(.import_directory_table);

        coff.export_table.ni = (try coff.pseudoSectionMapIndex(
            .@".edata",
            .of(std.coff.ExportDirectoryTable),
            .{ .read = true, .initialized = true },
        )).symbol(coff).node(coff);

        coff.export_table.export_directory_table_ni = try coff.export_table.ni.addHeaderChildAfter(&coff.mf, gpa, coff.export_table.ni.last(&coff.mf), .{
            .size = @sizeOf(std.coff.ExportDirectoryTable) + file_name.len + 1,
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.export_directory_table);

        const name_index = @sizeOf(std.coff.ExportDirectoryTable);
        const table_slice = coff.export_table.export_directory_table_ni.slice(&coff.mf);
        @memcpy(table_slice[name_index..][0..file_name.len], file_name[0..file_name.len]);
        @memset(table_slice[name_index + file_name.len ..], 0);

        const export_address_table_ni = try coff.export_table.ni.addFloatingChild(&coff.mf, gpa, .{
            .alignment = .of(std.coff.ExportAddressTableEntry),
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.export_address_table);

        try coff.symbols.ensureUnusedCapacity(gpa, 1);
        coff.export_table.export_address_table_si = coff.addSymbolAssumeCapacity();

        const export_address_table_sym = coff.export_table.export_address_table_si.get(coff);
        export_address_table_sym.ni = .wrap(export_address_table_ni);
        assert(export_address_table_sym.loc_relocs == .none);
        export_address_table_sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        export_address_table_sym.section_number =
            coff.getNode(coff.export_table.ni).pseudo_section.symbol(coff).get(coff).section_number;

        coff.export_table.name_pointer_table_ni = try coff.export_table.ni.addFloatingChild(&coff.mf, gpa, .{
            .alignment = .of(std.coff.ExportNamePointerTableEntry),
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.export_name_pointer_table);

        coff.export_table.ordinal_table_ni = try coff.export_table.ni.addFloatingChild(&coff.mf, gpa, .{
            .alignment = .of(std.coff.ExportOrdinalTableEntry),
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.export_ordinal_table);

        coff.export_table.name_table_ni = try coff.export_table.ni.addFloatingChild(&coff.mf, gpa, .{
            .alignment = .of(u8),
            .moved = true,
        });
        coff.nodes.appendAssumeCapacity(.export_name_table);

        const export_directory_table = coff.exportDirectoryTable();
        export_directory_table.* = .{
            .flags = 0,
            .time_date_stamp = timestamp,
            .major_version = 0,
            .minor_version = 0,
            .name_rva = 0,
            .ordinal_base = 1,
            .number_of_entries = 0,
            .number_of_names = 0,
            .export_address_table_rva = 0,
            .name_pointer_table_rva = 0,
            .ordinal_table_rva = 0,
        };
        if (target_endian != native_endian)
            std.mem.byteSwapAllFields(std.coff.ExportDirectoryTable, export_directory_table);
    }

    if (comp.config.any_non_single_threaded) {
        if (!is_image)
            _ = try coff.addSection(.@".tls$", .{
                .CNT_INITIALIZED_DATA = true,
                .MEM_READ = true,
                .MEM_WRITE = true,
            });

        // While tls variables allocated at runtime are writable, the template itself is not.
        // In images, the template is in a .tls pseudo section in .rdata.
        // In objects / archives, this section is part of the above .tls$ section. The suffix
        // is maintained so merging can occur with other input tls symbols when linked later.
        _ = try coff.pseudoSectionMapIndex(
            if (is_image) .@".tls" else .@".tls$",
            coff.mf.flags.block_size,
            .{ .read = true, .write = !is_image, .initialized = true },
        );
    }
}

pub fn initBuiltins(coff: *Coff) !void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const target = &comp.root_mod.resolved_target.result;
    if (coff.isImage()) {
        const si = try coff.globalSymbol(.{ .name = "__ImageBase", .type = .data });
        const sym = si.get(coff);
        sym.ni = .wrap(Node.known.header);
    }

    defer coff.flushSectionMerges() catch unreachable;
    if (coff.isImage() and target.isMinGW() and comp.config.link_libc) {
        // Each list makes a pseudo-section, two object sections, its global and its end: five
        // symbols and five nodes. Reserving them all keeps the pointers taken below valid.
        try coff.symbols.ensureUnusedCapacity(gpa, 10);
        try coff.globals.ensureUnusedCapacity(gpa, 2);
        try coff.nodes.ensureUnusedCapacity(gpa, 10);
        try coff.section_merges.ensureUnusedCapacity(gpa, 3);

        const lists: []const struct { global: []const u8, start: String, end: String } = &.{
            .{ .global = "__CTOR_LIST__", .start = .@".ctors", .end = .@".ctors$ZZZ" },
            .{ .global = "__DTOR_LIST__", .start = .@".dtors", .end = .@".dtors$ZZZ" },
        };

        // We need to explicitly merge these into .rdata as in objects they can be marked
        // as MEM_WRITE, and would have mismatced section flags.
        try coff.section_merges.put(gpa, .@".ctors", .@".rdata");
        try coff.section_merges.put(gpa, .@".dtors", .@".rdata");
        // So can the CRT's `.CRT$X*` tables, while Rust's std keeps its TLS callback in a
        // read-only one.
        try coff.section_merges.put(gpa, try coff.getOrPutString(".CRT"), .@".rdata");

        for (lists, coff.packed_lists[0..2]) |list, *packed_list| {
            const addr_info = coff.targetAddrInfo();

            // Any .(c|d)tor$(.*) input sections will merge in between these sections
            const start_osmi = try coff.objectSectionMapIndex(
                list.start,
                addr_info.alignment,
                .{ .read = true, .initialized = true },
            );
            const end_osmi = try coff.objectSectionMapIndex(
                list.end,
                addr_info.alignment,
                .{ .read = true, .initialized = true },
            );

            // Additional nodes are used here, instead of just adding the sentinel
            // directly to the section data, since once input sections are added
            // as children, they would overwrite that data.
            const list_len_si = try coff.globalSymbol(.{ .name = list.global, .type = .data });
            const start_sym = start_osmi.symbol(coff).get(coff);
            const list_len_sym = list_len_si.get(coff);
            list_len_sym.setExtra(.{ .size = addr_info.size });
            list_len_sym.ni = .wrap(try start_sym.ni.unwrap().?.addHeaderChildAfter(&coff.mf, gpa, .none, .{
                .size = addr_info.size,
            }));
            coff.nodes.appendAssumeCapacity(.{ .builtin = list_len_si });
            list_len_sym.section_number = start_sym.section_number;
            packed_list.* = .{ .section_si = start_osmi.symbol(coff), .head_ni = list_len_sym.ni };

            const start_slice = list_len_sym.ni.unwrap().?.slice(&coff.mf);
            switch (addr_info.magic) {
                _ => unreachable,
                inline .PE32, .@"PE32+" => |t| {
                    const addr: *TargetAddr(t) = @ptrCast(@alignCast(start_slice));
                    // For __CTOR_LIST__ -1 indicates that the list is null terminated.
                    // For __DTOR_LIST__, this value is ignored, the list is always null terminated
                    coff.targetStore(addr, std.math.maxInt(TargetAddr(t)));
                },
            }

            const end_sym = end_osmi.symbol(coff).get(coff);
            const list_end_si = coff.addSymbolAssumeCapacity();
            const list_end_sym = list_end_si.get(coff);
            list_end_sym.setExtra(.{ .size = addr_info.size });
            list_end_sym.ni = .wrap(try end_sym.ni.unwrap().?.addHeaderChildAfter(&coff.mf, gpa, .none, .{
                .size = addr_info.size,
            }));
            coff.nodes.appendAssumeCapacity(.{ .builtin = list_end_si });
            list_end_sym.section_number = start_sym.section_number;

            @memset(list_end_sym.ni.unwrap().?.slice(&coff.mf), 0);

            try list_len_si.flushMoved(coff);
            try list_end_si.flushMoved(coff);
        }
    }
}

pub fn startProgress(coff: *Coff, prog_node: std.Progress.Node) void {
    prog_node.increaseEstimatedTotalItems(3);
    coff.const_prog_node = prog_node.start("Constants", coff.pending_uavs.count());
    coff.synth_prog_node = prog_node.start("Synthetics", count: {
        var count =
            coff.globals.count() - coff.global_pending_index +
            coff.section_merges.count() - coff.section_merge_pending_index;

        for (&coff.lazy.values) |*lazy| count += lazy.map.count() - lazy.pending_index;
        break :count count;
    });
    if (!isImage(coff)) {
        prog_node.increaseEstimatedTotalItems(2);
        coff.symbol_prog_node = prog_node.start(
            "Symbols",
            coff.symbol_table.symbols.count() - coff.symbol_table.pending_symbol_index,
        );
        coff.member_prog_node = prog_node.start("Members", coff.pending_members.count());
    }
    coff.input_prog_node = prog_node.start(
        "Inputs",
        coff.input_sections.items.len - coff.input_section_pending_index,
    );
    coff.mf.update_prog_node = prog_node.start("Relocations", coff.mf.updates.items.len);
}

pub fn endProgress(coff: *Coff) void {
    coff.mf.update_prog_node.end();
    coff.mf.update_prog_node = .none;
    coff.input_prog_node.end();
    coff.input_prog_node = .none;
    if (!coff.isImage()) {
        coff.member_prog_node.end();
        coff.member_prog_node = .none;
        coff.symbol_prog_node.end();
        coff.symbol_prog_node = .none;
    }
    coff.synth_prog_node.end();
    coff.synth_prog_node = .none;
    coff.const_prog_node.end();
    coff.const_prog_node = .none;
}

fn getNode(coff: *const Coff, ni: MappedFile.Node.Index) Node {
    return coff.nodes.get(@backingInt(ni));
}
fn computeNodeRva(coff: *Coff, ni: MappedFile.Node.Index) u32 {
    const parent_rva = parent_rva: {
        const parent_si = switch (coff.getNode(ni.parent(&coff.mf).unwrap().?)) {
            .file,
            .header,
            .signature,
            .archive_member_header,
            .archive_member,
            .coff_header,
            .optional_header,
            .data_directories,
            .section_table,
            .export_name_table,
            .placeholder,
            .symbol_table,
            .string_table,
            .relocation_table,
            .relocation_table_entry,
            .input_section,
            .builtin,
            => unreachable,
            .image_section => |si| si,
            .import_directory_table => break :parent_rva coff.targetLoad(
                &coff.dataDirectoryPtr(.IMPORT).virtual_address,
            ),
            .import_lookup_table => |import_index| break :parent_rva coff.targetLoad(
                &coff.importDirectoryEntryPtr(import_index).import_lookup_table_rva,
            ),
            .import_address_table => |import_index| break :parent_rva coff.targetLoad(
                &coff.importDirectoryEntryPtr(import_index).import_address_table_rva,
            ),
            .import_hint_name_table => |import_index| break :parent_rva coff.targetLoad(
                &coff.importDirectoryEntryPtr(import_index).name_rva,
            ),
            .export_directory_table => break :parent_rva coff.targetLoad(
                &coff.dataDirectoryPtr(.EXPORT).virtual_address,
            ),
            .export_address_table => break :parent_rva coff.targetLoad(
                &coff.exportDirectoryTable().export_address_table_rva,
            ),
            .export_name_pointer_table => break :parent_rva coff.targetLoad(
                &coff.exportDirectoryTable().name_pointer_table_rva,
            ),
            .export_ordinal_table => break :parent_rva coff.targetLoad(
                &coff.exportDirectoryTable().ordinal_table_rva,
            ),
            inline .pseudo_section,
            .object_section,
            .import_thunk,
            .nav,
            .uav,
            .lazy_code,
            .lazy_const_data,
            => |mi| mi.symbol(coff),
        };
        break :parent_rva parent_si.get(coff).rva;
    };
    const offset, _ = ni.location(&coff.mf).resolve(&coff.mf);
    return @intCast(parent_rva + offset);
}

fn computeSymbolSectionOffset(
    coff: *Coff,
    sym: *const Symbol,
    relative_to: enum { image, pseudo },
) u32 {
    var section_offset: u32 = sym.nodeOffset(coff);
    var parent_ni = sym.ni.unwrap().?;
    while (true) {
        const offset, _ = parent_ni.location(&coff.mf).resolve(&coff.mf);
        section_offset += @intCast(offset);
        parent_ni = parent_ni.parent(&coff.mf).unwrap().?;
        switch (coff.getNode(parent_ni)) {
            else => unreachable,
            .image_section => break,
            .pseudo_section => if (relative_to == .pseudo) break,
            .object_section,
            => {},
        }
    }

    return section_offset;
}

pub inline fn targetEndian(_: *const Coff) std.lang.Endian {
    return .little;
}

fn targetAddrInfo(coff: *Coff) struct {
    size: u8,
    alignment: Alignment,
    magic: std.coff.OptionalHeader.Magic,
} {
    const magic = coff.targetLoad(&coff.optionalHeaderStandardPtr().magic);
    switch (magic) {
        _ => unreachable,
        .PE32 => return .{ .size = 4, .alignment = .@"4", .magic = magic },
        .@"PE32+" => return .{ .size = 8, .alignment = .@"8", .magic = magic },
    }
}

fn TargetAddr(comptime magic: std.coff.OptionalHeader.Magic) type {
    return switch (magic) {
        _ => comptime unreachable,
        .PE32 => u32,
        .@"PE32+" => u64,
    };
}

fn targetLoad(coff: *const Coff, ptr: anytype) @typeInfo(@TypeOf(ptr)).pointer.child {
    const Child = @typeInfo(@TypeOf(ptr)).pointer.child;
    return switch (@typeInfo(Child)) {
        else => @compileError(@typeName(Child)),
        .int => std.mem.toNative(Child, ptr.*, coff.targetEndian()),
        .@"enum" => |@"enum"| @fromBackingInt(@intCast(coff.targetLoad(@as(*@"enum".tag_type, @ptrCast(ptr))))),
        .@"struct" => |@"struct"| @bitCast(
            coff.targetLoad(@as(*@"struct".backing_integer.?, @ptrCast(ptr))),
        ),
    };
}
fn targetStore(coff: *const Coff, ptr: anytype, val: @typeInfo(@TypeOf(ptr)).pointer.child) void {
    const Child = @typeInfo(@TypeOf(ptr)).pointer.child;
    return switch (@typeInfo(Child)) {
        else => @compileError(@typeName(Child)),
        .int => ptr.* = std.mem.nativeTo(Child, val, coff.targetEndian()),
        .@"enum" => |@"enum"| coff.targetStore(
            @as(*@"enum".tag_type, @ptrCast(ptr)),
            @backingInt(val),
        ),
        .@"struct" => |@"struct"| coff.targetStore(
            @as(*@"struct".backing_integer.?, @ptrCast(ptr)),
            @bitCast(val),
        ),
    };
}

pub fn headerPtr(coff: *Coff) *std.coff.Header {
    assert(coff.hasCoffHeader());
    return @ptrCast(@alignCast(Node.known.coff_header.slice(&coff.mf)));
}

pub fn firstLinkerMemberNumSymbolsPtr(coff: *Coff) *u32 {
    assert(coff.isArchive());
    return @ptrCast(@alignCast(Node.known.first_linker_member.slice(&coff.mf)));
}

pub fn firstLinkerMemberOffsetsSlice(coff: *Coff) []u32 {
    const len = std.mem.toNative(u32, coff.firstLinkerMemberNumSymbolsPtr().*, .big);
    return @ptrCast(@alignCast(Node.known.first_linker_member.slice(&coff.mf)[@sizeOf(u32)..][0 .. len * @sizeOf(u32)]));
}

pub fn secondLinkerMemberNumMembersPtr(coff: *Coff) *align(2) u32 {
    assert(coff.isArchive());
    return @ptrCast(@alignCast(Node.known.second_linker_member.slice(&coff.mf)));
}

pub fn secondLinkerMemberOffsetsSlice(coff: *Coff) []align(2) u32 {
    const num_members = coff.targetLoad(coff.secondLinkerMemberNumMembersPtr());
    return @ptrCast(@alignCast(
        Node.known.second_linker_member.slice(&coff.mf)[@sizeOf(u32)..][0 .. num_members * @sizeOf(u32)],
    ));
}

pub fn secondLinkerMemberNumSymbolsPtr(coff: *Coff) *align(2) u32 {
    const num_members = coff.targetLoad(coff.secondLinkerMemberNumMembersPtr());
    return @ptrCast(@alignCast(
        Node.known.second_linker_member.slice(&coff.mf)[(1 + num_members) * @sizeOf(u32) ..],
    ));
}

pub fn secondLinkerMemberIndicesSlice(coff: *Coff) []u16 {
    const num_members = coff.targetLoad(coff.secondLinkerMemberNumMembersPtr());
    const num_symbols = coff.targetLoad(coff.secondLinkerMemberNumSymbolsPtr());
    return @ptrCast(@alignCast(
        Node.known.second_linker_member.slice(&coff.mf)[(2 + num_members) * @sizeOf(u32) ..][0 .. num_symbols * @sizeOf(u16)],
    ));
}

pub fn secondLinkerMemberStringsSlice(coff: *Coff) []u8 {
    const num_members = coff.targetLoad(coff.secondLinkerMemberNumMembersPtr());
    const num_symbols = coff.targetLoad(coff.secondLinkerMemberNumSymbolsPtr());
    return @ptrCast(@alignCast(
        Node.known.second_linker_member.slice(&coff.mf)[(2 + num_members) * @sizeOf(u32) + num_symbols * @sizeOf(u16) ..],
    ));
}

pub fn optionalHeaderStandardPtr(coff: *Coff) *std.coff.OptionalHeader {
    return @ptrCast(@alignCast(
        Node.known.optional_header.slice(&coff.mf)[0..@sizeOf(std.coff.OptionalHeader)],
    ));
}

pub const OptionalHeaderPtr = union(std.coff.OptionalHeader.Magic) {
    PE32: *std.coff.OptionalHeader.PE32,
    @"PE32+": *std.coff.OptionalHeader.@"PE32+",
};
pub fn optionalHeaderPtr(coff: *Coff) OptionalHeaderPtr {
    assert(coff.isImage());
    const slice = Node.known.optional_header.slice(&coff.mf);
    return switch (coff.targetLoad(&coff.optionalHeaderStandardPtr().magic)) {
        _ => unreachable,
        inline else => |magic| @unionInit(
            OptionalHeaderPtr,
            @tagName(magic),
            @ptrCast(@alignCast(slice)),
        ),
    };
}
pub fn optionalHeaderField(
    coff: *Coff,
    comptime field: std.meta.FieldEnum(std.coff.OptionalHeader.@"PE32+"),
) @FieldType(std.coff.OptionalHeader.@"PE32+", @tagName(field)) {
    assert(coff.isImage());
    return switch (coff.optionalHeaderPtr()) {
        inline else => |optional_header| coff.targetLoad(&@field(optional_header, @tagName(field))),
    };
}

pub fn dataDirectorySlice(
    coff: *Coff,
) *[std.coff.IMAGE.DIRECTORY_ENTRY.len]std.coff.ImageDataDirectory {
    assert(coff.isImage());
    return @ptrCast(@alignCast(Node.known.data_directories.slice(&coff.mf)));
}
pub fn dataDirectoryPtr(
    coff: *Coff,
    entry: std.coff.IMAGE.DIRECTORY_ENTRY,
) *std.coff.ImageDataDirectory {
    return &coff.dataDirectorySlice()[@backingInt(entry)];
}

pub fn sectionTableSlice(coff: *Coff) []std.coff.SectionHeader {
    return @ptrCast(@alignCast(
        Node.known.section_table.slice(&coff.mf)[0 .. coff.section_table.count() * @sizeOf(std.coff.SectionHeader)],
    ));
}

pub fn symbolTableEntryStoragePtr(coff: *Coff, index: u32) *[std.coff.Symbol.sizeOf()]u8 {
    assert(!coff.isImage());
    const offset = index * std.coff.Symbol.sizeOf();
    return @ptrCast(@alignCast(coff.symbol_table.ni.slice(&coff.mf)[offset..][0..std.coff.Symbol.sizeOf()]));
}

pub fn symbolTableEntryPtr(coff: *Coff, sti: SymbolTable.Index) ?*align(2) std.coff.Symbol {
    if (sti.unwrap()) |index|
        return @ptrCast(@alignCast(symbolTableEntryStoragePtr(coff, index)))
    else
        return null;
}

pub fn symbolTableSectionAuxEntryPtr(coff: *Coff, sti: SymbolTable.Index) ?*align(2) std.coff.SectionDefinition {
    if (symbolTableEntryPtr(coff, sti)) |entry| {
        assert(entry.storage_class == .STATIC and entry.number_of_aux_symbols == 1);
        return @ptrCast(@alignCast(symbolTableEntryStoragePtr(coff, sti.unwrap().? + 1)));
    } else {
        return null;
    }
}

pub fn symbolTableWeakExternalAuxEntryPtr(coff: *Coff, sti: SymbolTable.Index) ?*align(2) std.coff.WeakExternalDefinition {
    if (symbolTableEntryPtr(coff, sti)) |entry| {
        assert(entry.storage_class == .WEAK_EXTERNAL and entry.number_of_aux_symbols == 1);
        return @ptrCast(@alignCast(symbolTableEntryStoragePtr(coff, sti.unwrap().? + 1)));
    } else {
        return null;
    }
}

pub fn symbolTableStringLenPtr(coff: *Coff) *align(1) u32 {
    return @ptrCast(@alignCast(coff.symbol_table.strings_ni.slice(&coff.mf)[0..@sizeOf(u32)]));
}

pub fn importDirectoryTableSlice(coff: *Coff) []std.coff.ImportDirectoryEntry {
    assert(coff.isImage());
    return @ptrCast(@alignCast(coff.import_table.ni.slice(&coff.mf)));
}
pub fn importDirectoryEntryPtr(
    coff: *Coff,
    import_index: ImportTable.Index,
) *std.coff.ImportDirectoryEntry {
    return &coff.importDirectoryTableSlice()[@backingInt(import_index)];
}

pub fn exportDirectoryTable(coff: *Coff) *std.coff.ExportDirectoryTable {
    return @ptrCast(@alignCast(coff.export_table.export_directory_table_ni.slice(&coff.mf)));
}

pub fn exportNamePointerTableSlice(coff: *Coff) []std.coff.ExportNamePointerTableEntry {
    const debug = coff.export_table.name_pointer_table_ni.slice(&coff.mf);
    _ = debug;

    return @ptrCast(@alignCast(coff.export_table.name_pointer_table_ni.slice(&coff.mf)));
}

pub fn exportOrdinalTableSlice(coff: *Coff) []std.coff.ExportOrdinalTableEntry {
    return @ptrCast(@alignCast(coff.export_table.ordinal_table_ni.slice(&coff.mf)));
}

fn addSymbolAssumeCapacity(coff: *Coff) Symbol.Index {
    defer coff.symbols.addOneAssumeCapacity().* = .{
        .ni = .none,
        .rva = 0,
        .value = .{ .none = {} },
        .extra = .{ .size = 0 },
        .flags = .{
            .value_tag = .none,
            .extra_tag = .size,
            .type = .unknown,
            .dll_storage_class = .default,
            .weak_external_strat = .none,
        },
        .loc_relocs = .none,
        .target_relocs = .none,
        .section_number = .UNDEFINED,
        .gmi = .none,
    };
    return @fromBackingInt(@intCast(coff.symbols.items.len));
}

fn initSymbolAssumeCapacity(coff: *Coff) !Symbol.Index {
    const si = coff.addSymbolAssumeCapacity();
    return si;
}

fn getOrPutString(coff: *Coff, string: []const u8) !String {
    try coff.ensureUnusedStringCapacity(string.len);
    return coff.getOrPutStringAssumeCapacity(string);
}
fn getOrPutOptionalString(coff: *Coff, string: ?[]const u8) !String.Optional {
    return (try coff.getOrPutString(string orelse return .none)).toOptional();
}
fn getString(coff: *Coff, string: []const u8) String.Optional {
    if (coff.strings.getKeyAdapted(
        string,
        std.hash_map.StringIndexAdapter{ .bytes = &coff.string_bytes },
    )) |key|
        return @as(String, @fromBackingInt(@intCast(key))).toOptional()
    else
        return .none;
}

/// If the name does not fit in the symbol header, adds it to the symbol table string table.
/// If the caller knows this name already has a String associated with it, they can avoid
/// a redundant call to `getOrPutString` by specifying `opt_string`.
/// The lifetime of the return value matches that of `name`.
fn getOrPutSymbolName(coff: *Coff, name: []const u8, opt_string: ?String) !SymbolTable.SymbolName {
    assert(!coff.isImage());
    const gpa = coff.base.comp.gpa;

    return if (name.len > header_name_max_len) name: {
        const string = opt_string orelse try coff.getOrPutString(name);
        const string_gop = try coff.symbol_table.strings.getOrPut(gpa, string);
        if (!string_gop.found_existing) {
            const string_index = coff.symbol_table.strings_ni.location(&coff.mf).resolve(&coff.mf)[1];
            string_gop.value_ptr.* = @fromBackingInt(@intCast(string_index));

            try coff.symbol_table.strings_ni.resizeLeaf(&coff.mf, gpa, string_index + name.len + 1);
            const slice = coff.symbol_table.strings_ni.slice(&coff.mf);
            @memcpy(slice[@intCast(string_index)..][0..name.len], name);
            slice[@intCast(string_index + name.len)] = 0;
        }

        break :name .{ .long = string_gop.value_ptr.* };
    } else .{ .short = name };
}

/// `len` does not include null terminators
fn ensureUnusedStringCapacity(coff: *Coff, len: usize) !void {
    const gpa = coff.base.comp.gpa;
    try coff.strings.ensureUnusedCapacityContext(gpa, 1, .{ .bytes = &coff.string_bytes });
    try coff.string_bytes.ensureUnusedCapacity(gpa, len + 1);
}

/// `total_len` includes null terminators
fn ensureManyUnusedStringCapacity(coff: *Coff, num_strings: u32, total_len: usize) !void {
    const gpa = coff.base.comp.gpa;
    try coff.strings.ensureUnusedCapacityContext(gpa, num_strings, .{ .bytes = &coff.string_bytes });
    try coff.string_bytes.ensureUnusedCapacity(gpa, total_len + num_strings);
}

fn getOrPutStringAssumeCapacity(coff: *Coff, string: []const u8) String {
    const gop = coff.strings.getOrPutAssumeCapacityAdapted(
        string,
        std.hash_map.StringIndexAdapter{ .bytes = &coff.string_bytes },
    );
    if (!gop.found_existing) {
        gop.key_ptr.* = @intCast(coff.string_bytes.items.len);
        gop.value_ptr.* = {};
        coff.string_bytes.appendSliceAssumeCapacity(string);
        coff.string_bytes.appendAssumeCapacity(0);
    }
    return @fromBackingInt(@intCast(gop.key_ptr.*));
}

const GlobalOptions = struct {
    name: []const u8,
    lib_name: ?[]const u8 = null,
    type: Symbol.Type = .unknown,
    dll_storage_class: Symbol.DllStorageClass = .default,
};

fn getOrPutGlobalSymbol(
    coff: *Coff,
    opts: GlobalOptions,
) !std.array_hash_map.Auto(String, Global).GetOrPutResult {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    try coff.symbols.ensureUnusedCapacity(gpa, 1);

    const lib_name: String.Optional = if (opts.lib_name) |lib_name| lib_name: {
        const is_libc = std.zig.target.isLibCLibName(&comp.root_mod.resolved_target.result, lib_name);
        if (is_libc) {
            // This is guaranteed by Sema.handleExternLibName
            if (!comp.config.link_libc) unreachable;

            // TODO: The user has requested this symbol come from libc, but this logic allows
            //       it to come from anywhere. We need to know what inputs are libc inputs,
            //       and set a flag to only search them for this symbol.
            break :lib_name .none;
        }

        break :lib_name (try coff.getOrPutString(lib_name)).toOptional();
    } else .none;

    const sym_gop = try coff.globals.getOrPut(gpa, try coff.getOrPutString(opts.name));
    if (!sym_gop.found_existing) {
        const si = coff.addSymbolAssumeCapacity();
        const sym = si.get(coff);
        sym.gmi = .wrap(@intCast(sym_gop.index));
        sym.flags.type = opts.type;
        sym.flags.dll_storage_class = opts.dll_storage_class;
        sym_gop.value_ptr.* = .{
            .si = si,
            .lib_name = lib_name,
        };
        coff.synth_prog_node.increaseEstimatedTotalItems(1);

        log.debug("globalSymbol({s}, {?s}) = {d}", .{ opts.name, opts.lib_name, si });
    }

    return sym_gop;
}

fn getDefinedGlobal(coff: *Coff, name: []const u8) Symbol.Index {
    if (coff.globals.get(
        coff.getString(name).unwrap() orelse return .null,
    )) |global| if (global.si.get(coff).ni != .none) return global.si;
    return .null;
}

pub fn globalSymbol(coff: *Coff, opts: GlobalOptions) !Symbol.Index {
    const gop = try coff.getOrPutGlobalSymbol(opts);
    return gop.value_ptr.si;
}

pub fn pendingSymbolTableEntry(coff: *Coff, si: Symbol.Index) !void {
    assert(!coff.isImage());
    const sym = si.get(coff);

    assert(sym.ni != .none or sym.gmi != .none);
    const gpa = coff.base.comp.gpa;
    const gop = try coff.symbol_table.symbols.getOrPut(gpa, si);
    if (!gop.found_existing) {
        coff.symbol_prog_node.increaseEstimatedTotalItems(1);
        gop.value_ptr.* = .none;
    }
}

fn navSection(
    coff: *Coff,
    zcu: *Zcu,
    nav_resolved: @typeInfo(@FieldType(InternPool.Nav, "resolved")).optional.child,
) !Symbol.Index {
    const ip = &zcu.intern_pool;
    const default: String, const attributes: ObjectSectionAttributes =
        if (nav_resolved.@"threadlocal" and coff.base.comp.config.any_non_single_threaded) .{
            .@".tls$", .{ .read = true, .write = true, .initialized = true },
        } else if (ip.isFunctionType(nav_resolved.type)) .{
            .@".text", .{ .read = true, .execute = true },
        } else if (nav_resolved.@"const") .{
            .@".rdata", .{ .read = true, .initialized = true },
        } else .{
            .@".data", .{ .read = true, .write = true, .initialized = true },
        };

    return (try coff.objectSectionMapIndex(
        (try coff.getOrPutOptionalString(nav_resolved.@"linksection".toSlice(ip))).unwrap() orelse default,
        switch (nav_resolved.@"linksection") {
            .none => coff.mf.flags.block_size,
            else => switch (nav_resolved.@"align") {
                .none => .fromIp(Type.fromInterned(ip.typeOf(nav_resolved.value)).abiAlignment(zcu)),
                else => |a| .fromIp(a),
            },
        },
        attributes,
    )).symbol(coff);
}
fn navMapIndex(coff: *Coff, zcu: *Zcu, nav_index: InternPool.Nav.Index) !Node.NavMapIndex {
    const gpa = zcu.gpa;
    try coff.symbols.ensureUnusedCapacity(gpa, 1);
    const sym_gop = try coff.navs.getOrPut(gpa, nav_index);
    if (!sym_gop.found_existing) sym_gop.value_ptr.* = coff.addSymbolAssumeCapacity();
    return @fromBackingInt(@intCast(sym_gop.index));
}
pub fn navSymbol(coff: *Coff, zcu: *Zcu, nav_index: InternPool.Nav.Index) !Symbol.Index {
    const ip = &zcu.intern_pool;
    const nav = ip.getNav(nav_index);
    if (nav.getExtern(ip)) |@"extern"| return coff.globalSymbol(.{
        .name = @"extern".name.toSlice(ip),
        .lib_name = @"extern".lib_name.toSlice(ip),
        // TODO: Threadlocal as well?
        .type = if (ip.isFunctionType(nav.resolved.?.type)) .code else .data,
        .dll_storage_class = if (@"extern".is_dll_import) .dllimport else .default,
    });
    const nmi = try coff.navMapIndex(zcu, nav_index);
    return nmi.symbol(coff);
}

fn uavMapIndex(coff: *Coff, uav_val: InternPool.Index) !Node.UavMapIndex {
    const gpa = coff.base.comp.gpa;
    try coff.symbols.ensureUnusedCapacity(gpa, 1);
    try coff.uav_generations.ensureUnusedCapacity(gpa, 1);
    const sym_gop = try coff.uavs.getOrPut(gpa, uav_val);
    if (!sym_gop.found_existing) {
        sym_gop.value_ptr.* = coff.addSymbolAssumeCapacity();
        coff.uav_generations.appendAssumeCapacity(coff.base.comp.zcu.?.link_generation);
    }
    return @fromBackingInt(@intCast(sym_gop.index));
}
pub fn uavSymbol(coff: *Coff, uav_val: InternPool.Index) !Symbol.Index {
    const umi = try coff.uavMapIndex(uav_val);
    return umi.symbol(coff);
}

pub fn lazySymbol(coff: *Coff, lazy: link.File.LazySymbol) !Symbol.Index {
    const gpa = coff.base.comp.gpa;
    const zcu = coff.base.comp.zcu.?;
    const generations = &coff.lazy.getPtr(lazy.kind).generations;
    try coff.symbols.ensureUnusedCapacity(gpa, 1);
    try coff.pending_lazy.ensureUnusedCapacity(gpa, 1);
    try generations.ensureUnusedCapacity(gpa, 1);
    const sym_gop = try coff.lazy.getPtr(lazy.kind).map.getOrPut(gpa, lazy.ty);
    if (!sym_gop.found_existing) {
        sym_gop.value_ptr.* = try coff.initSymbolAssumeCapacity();
        generations.appendAssumeCapacity(zcu.link_generation);
        coff.synth_prog_node.increaseEstimatedTotalItems(1);
    } else if (generations.items[sym_gop.index] != zcu.link_generation) {
        generations.items[sym_gop.index] = zcu.link_generation;
        // Like a UAV: whoever refers to this was analyzed again, and the same enum type can have its
        // tags in another order or with other values. What belongs to an error set never changes, and
        // the names of all errors are written by `updateErrorData`.
        if (Type.fromInterned(lazy.ty).zigTypeTag(zcu) == .@"enum") {
            coff.synth_prog_node.increaseEstimatedTotalItems(1);
            coff.pending_lazy.appendAssumeCapacity(.{ .kind = lazy.kind, .index = @intCast(sym_gop.index) });
        }
    }
    return sym_gop.value_ptr.*;
}

pub fn getNavVAddr(
    coff: *Coff,
    pt: Zcu.PerThread,
    nav: InternPool.Nav.Index,
    reloc_info: link.File.RelocInfo,
) link.Error!u64 {
    return coff.getVAddr(reloc_info, try coff.navSymbol(pt.zcu, nav));
}

pub fn getUavVAddr(
    coff: *Coff,
    uav: InternPool.Index,
    reloc_info: link.File.RelocInfo,
) link.Error!u64 {
    return coff.getVAddr(reloc_info, try coff.uavSymbol(uav));
}

pub fn getVAddr(coff: *Coff, reloc_info: link.File.RelocInfo, target_si: Symbol.Index) link.Error!u64 {
    switch (reloc_info.parent) {
        .none => unreachable,
        .atom_index => |atom_index| try coff.addReloc(
            @fromBackingInt(@intCast(@backingInt(atom_index))),
            reloc_info.offset,
            target_si,
            .{ .known = reloc_info.addend },
            switch (coff.targetLoad(&coff.headerPtr().machine)) {
                else => unreachable,
                .AMD64 => .{ .AMD64 = .ADDR64 },
                .I386 => .{ .I386 = .DIR32 },
            },
        ),
        // A value in the debug info: `Dwarf` fills in the address (`dwarfSymbolAddress`).
        .debug_output => |debug_output| switch (debug_output) {
            .dwarf => |wip_nav| try wip_nav.infoExternalReloc(.{
                .source_off = @intCast(reloc_info.offset),
                .target_sym = @fromBackingInt(@backingInt(target_si)),
                .target_off = reloc_info.addend,
            }),
            .none => unreachable,
        },
    }

    var vaddr: u64 = target_si.get(coff).rva;
    if (coff.isImage()) vaddr += coff.optionalHeaderField(.image_base);
    return vaddr;
}

/// Caller guarantees there is capacity for one member and two nodes
fn addMemberAssumeCapacity(coff: *Coff, kind: std.coff.ArchiveMemberHeader.Kind, size: u64) !Member.Index {
    const comp = coff.base.comp;
    const gpa = comp.gpa;

    const header_ni = try Node.known.file.addHeaderChildAfter(&coff.mf, gpa, Node.known.file.last(&coff.mf), .{
        .size = @sizeOf(std.coff.ArchiveMemberHeader),
        .alignment = .@"2",
        .moved = true,
    });

    // The actual alignment required by the spec is 2, but  to allow aligned access to
    // the various COFF data structures in-place during linking we overalign
    const content_align: Alignment = switch (kind) {
        .first_linker, .second_linker, .longnames, .coff => .@"4",
        else => .@"2",
    };
    const content_ni = try Node.known.file.addHeaderChildAfter(&coff.mf, gpa, .wrap(header_ni), .{
        .alignment = content_align,
        .size = content_align.forward(size),
        .resized = size > 0,
    });

    const mi: Member.Index = @fromBackingInt(@intCast(coff.members.items.len));
    coff.members.appendAssumeCapacity(.{
        .kind = kind,
        .header_ni = header_ni,
        .content_ni = content_ni,
        .first_linker_indices = .empty,
    });

    coff.nodes.appendAssumeCapacity(.{ .archive_member_header = mi });
    coff.nodes.appendAssumeCapacity(.{ .archive_member = mi });

    switch (kind) {
        .first_linker, .second_linker, .longnames => {},
        else => {
            const new_num_members = coff.members.items.len - Member.Index.known_count;
            coff.targetStore(
                coff.secondLinkerMemberNumMembersPtr(),
                @intCast(new_num_members),
            );

            const old_size = Node.known.second_linker_member.location(&coff.mf).resolve(&coff.mf)[1];
            const old_header_size = new_num_members * @sizeOf(u32);
            const trailing_size: usize = @intCast(old_size - old_header_size);
            try Node.known.second_linker_member.resizeLeaf(&coff.mf, gpa, old_size + @sizeOf(u32));

            const slice = Node.known.second_linker_member.slice(&coff.mf);
            @memmove(
                slice[old_header_size + @sizeOf(u32) ..][0..trailing_size],
                slice[old_header_size..][0..trailing_size],
            );

            // Offset will be written by flushMoved on header_ni
        },
    }

    switch (kind) {
        .first_linker,
        .longnames,
        .import,
        => {},
        .second_linker,
        .coff,
        => {
            try coff.pending_members.ensureTotalCapacity(
                gpa,
                coff.pending_members.capacity() + 1,
            );
            coff.member_prog_node.increaseEstimatedTotalItems(1);
        },
    }

    return mi;
}

fn appendMemberSymbolString(
    coff: *Coff,
    strings_ni: MappedFile.Node.Index,
    new_size: u64,
    name: []const u8,
    offset: u64,
) !void {
    try strings_ni.resizeLeaf(&coff.mf, coff.base.comp.gpa, new_size);
    const name_slice = strings_ni.slice(&coff.mf)[offset..][0 .. name.len + 1];
    @memcpy(name_slice[0..name.len], name);
    name_slice[name.len] = 0;
}

fn ensureMemberSymbol(coff: *Coff, mi: Member.Index, name: String) !void {
    const gpa = coff.base.comp.gpa;
    const member = mi.get(coff);
    assert(member.kind == .coff);

    const gop = try member.first_linker_indices.getOrPut(gpa, .{ .mi = mi, .name = name });
    if (gop.found_existing) return;

    const mfli: Member.FirstLinkerIndex = blk: {
        const num_symbols_ptr = coff.firstLinkerMemberNumSymbolsPtr();
        const num_symbols = std.mem.toNative(u32, num_symbols_ptr.*, .big);
        num_symbols_ptr.* = std.mem.nativeTo(u32, num_symbols + 1, .big);
        break :blk @fromBackingInt(@intCast(num_symbols));
    };

    gop.value_ptr.* = mfli;

    // Linker member fields are not modeled as nodes because MappedFile
    // can't guarantee that they will be tightly packed after resizing

    const name_slice = name.toSlice(coff);
    const new_string_table_size: u32 = @intCast(coff.lib_string_len + name_slice.len + 1);
    defer coff.lib_string_len = new_string_table_size;

    {
        const old_header_size: usize = @intCast(@sizeOf(u32) + @backingInt(mfli) * @sizeOf(u32));
        const new_header_size: usize = @intCast(old_header_size + @sizeOf(u32));
        try Node.known.first_linker_member.resizeLeaf(&coff.mf, gpa, Alignment.@"4".forward(new_header_size + new_string_table_size));

        const slice = Node.known.first_linker_member.slice(&coff.mf);
        @memmove(slice[new_header_size..][0..coff.lib_string_len], slice[old_header_size..][0..coff.lib_string_len]);
        @memcpy(slice[new_header_size + coff.lib_string_len ..][0..name_slice.len], name_slice[0..name_slice.len]);
        slice[new_header_size + coff.lib_string_len + name_slice.len] = 0;

        // New offset entry is written in flushMember
    }

    {
        const num_members = coff.targetLoad(coff.secondLinkerMemberNumMembersPtr());
        const old_header_size = 2 * @sizeOf(u32) + num_members * @sizeOf(u32) + @backingInt(mfli) * @sizeOf(u16);
        const new_header_size = old_header_size + @sizeOf(u16);
        try Node.known.second_linker_member.resizeLeaf(&coff.mf, gpa, Alignment.@"4".forward(new_header_size + new_string_table_size));

        const old_needs_sort = coff.pending_members.get(Member.Index.second) != null;
        const needs_sort = old_needs_sort or (if (coff.lib_string_table.items.len > 0)
            std.mem.lessThan(
                u8,
                name_slice,
                coff.lib_string_table.items[coff.lib_string_table.items.len - 1].toSlice(coff),
            )
        else
            false);

        try coff.lib_string_table.append(gpa, name);

        const slice = Node.known.second_linker_member.slice(&coff.mf);
        coff.targetStore(coff.secondLinkerMemberNumSymbolsPtr(), @backingInt(mfli) + 1);
        if (!needs_sort) {
            @memmove(slice[new_header_size..][0..coff.lib_string_len], slice[old_header_size..][0..coff.lib_string_len]);
            @memcpy(slice[new_header_size + coff.lib_string_len ..][0..name_slice.len], name_slice[0..name_slice.len]);
            slice[new_header_size + coff.lib_string_len + name_slice.len] = 0;
        } else if (!old_needs_sort) {
            // The entire string table is rebuilt in flushMember after sorting
            coff.pending_members.putAssumeCapacity(Member.Index.second, {});
        }

        // Indices in this table are 1-based
        const index_ptr: *u16 = @ptrCast(@alignCast(slice[old_header_size..]));
        coff.targetStore(index_ptr, @intCast(@backingInt(mi) - Member.Index.known_count + 1));
    }

    coff.pending_members.putAssumeCapacity(mi, {});
    coff.member_prog_node.increaseEstimatedTotalItems(1);
}

fn flushSymbolTableEntry(coff: *Coff, index: u32, pt: Zcu.PerThread) !void {
    assert(!coff.isImage());
    const gpa = coff.base.comp.gpa;

    const si = coff.symbol_table.symbols.keys()[index];
    const sti = &coff.symbol_table.symbols.values()[index];

    const sym = si.get(coff);
    assert(sym.ni != .none or sym.gmi != .none);

    const entry = coff.symbolTableEntryPtr(sti.*) orelse entry: {
        var buf: [15]u8 = undefined;
        const symbol_name, const num_aux_symbols: u8, const complex_type: std.coff.ComplexType =
            if (sym.gmi != .none) blk: {
                const name = sym.gmi.name(coff);
                break :blk .{
                    try coff.getOrPutSymbolName(name.toSlice(coff), name),
                    @intFromBool(sym.flags.weak_external_strat != .none),
                    if (Symbol.Index.text.get(coff).section_number == sym.section_number)
                        .FUNCTION
                    else
                        .NULL,
                };
            } else blk: switch (coff.getNode(sym.ni.unwrap().?)) {
                .image_section => .{
                    try coff.getOrPutSymbolName(&sym.section_number.header(coff).name, null),
                    1,
                    .NULL,
                },
                .nav => |nmi| {
                    const zcu = coff.base.comp.zcu.?;
                    const ip = &zcu.intern_pool;
                    const nav = ip.getNav(nmi.navIndex(coff));
                    break :blk .{
                        try coff.getOrPutSymbolName(nav.fqn.toSlice(ip), null),
                        0,
                        if (ip.isFunctionType(nav.resolved.?.type)) .FUNCTION else .NULL,
                    };
                },
                .uav => |umi| {
                    var w = Io.Writer.fixed(&buf);
                    w.print("__anon_{x}", .{umi.uavValue(coff)}) catch unreachable;
                    break :blk .{
                        try coff.getOrPutSymbolName(w.buffered(), null),
                        0,
                        .NULL,
                    };
                },
                inline .lazy_code, .lazy_const_data => |mi, tag| {
                    const lazy_sym = mi.lazySymbol(coff);
                    const name = try std.fmt.allocPrint(gpa, "__lazy_{s}_{f}", .{
                        @tagName(lazy_sym.kind),
                        Type.fromInterned(lazy_sym.ty).fmt(pt),
                    });
                    defer gpa.free(name);

                    const string = try coff.getOrPutString(name);
                    break :blk .{
                        try coff.getOrPutSymbolName(string.toSlice(coff), string),
                        0,
                        if (tag == .lazy_code) .FUNCTION else .NULL,
                    };
                },
                else => {
                    log.err("TODO implement symbol table init for {s} ({d})", .{ @tagName(coff.getNode(sym.ni.unwrap().?)), si });
                    unreachable;
                },
            };

        const old_num_symbols = coff.targetLoad(&coff.headerPtr().number_of_symbols);
        const new_num_symbols = old_num_symbols + 1 + num_aux_symbols;
        coff.targetStore(&coff.headerPtr().number_of_symbols, new_num_symbols);

        try coff.symbol_table.ni.resizeLeaf(&coff.mf, gpa, new_num_symbols * std.coff.Symbol.sizeOf());

        sti.* = .wrap(old_num_symbols);
        si.flushSymbolTableIndex(coff);

        const entry = coff.symbolTableEntryPtr(sti.*).?;
        symbol_name.store(coff, &entry.name);

        entry.section_number = @fromBackingInt(@intCast(@backingInt(sym.section_number)));
        entry.type = .{
            .complex_type = complex_type,
            .base_type = .NULL,
        };

        entry.storage_class = if (sym.gmi != .none)
            .EXTERNAL
        else if (sym.flags.extra_tag == .next_alias_si) storage: {
            var alias_sym = sym;
            const weak_external = while (alias_sym.flags.extra_tag == .next_alias_si) {
                const alias_si = alias_sym.extra.next_alias_si;
                alias_sym = alias_si.get(coff);
                assert(alias_sym.ni == sym.ni);
                if (alias_sym.flags.weak_external_strat != .none)
                    break true;
            } else false;
            break :storage if (weak_external) .EXTERNAL else .STATIC;
        } else .STATIC;

        entry.number_of_aux_symbols = num_aux_symbols;
        if (coff.targetEndian() != native_endian)
            std.mem.byteSwapAllFieldsAligned(std.coff.Symbol, .@"2", entry);

        if (num_aux_symbols > 0) aux_init: {
            if (sym.gmi != .none) {
                entry.section_number = .UNDEFINED;
                entry.storage_class = .WEAK_EXTERNAL;

                const tag_index = sym.value.weak_alias_si.sti(coff).unwrap().?;
                const aux_ptr = coff.symbolTableWeakExternalAuxEntryPtr(sti.*).?;
                aux_ptr.* = .{
                    .tag_index = tag_index,
                    .flag = switch (sym.flags.weak_external_strat) {
                        .none => unreachable,
                        .no_library => .SEARCH_NOLIBRARY,
                        .library => .SEARCH_LIBRARY,
                        .alias => .SEARCH_ALIAS,
                        .anti_dependency => .ANTI_DEPENDENCY,
                    },
                    .unused = @splat(0),
                };
                if (coff.targetEndian() != native_endian)
                    std.mem.byteSwapAllFieldsAligned(std.coff.WeakExternalDefinition, .@"2", aux_ptr);

                break :aux_init;
            } else switch (coff.getNode(sym.ni.unwrap().?)) {
                .image_section => |sec_si| {
                    assert(si == sec_si);
                    const header = sym.section_number.header(coff);
                    const aux_ptr = coff.symbolTableSectionAuxEntryPtr(sti.*).?;
                    aux_ptr.* = .{
                        .length = @intCast(sym.ni.unwrap().?.location(&coff.mf).resolve(&coff.mf)[1]),
                        .number_of_relocations = header.number_of_relocations,
                        .number_of_linenumbers = header.number_of_linenumbers,
                        .checksum = 0,
                        .number = 0,
                        .selection = .NONE,
                        .unused = @splat(0),
                    };
                    if (coff.targetEndian() != native_endian)
                        std.mem.byteSwapAllFieldsAligned(std.coff.SectionDefinition, .@"2", aux_ptr);

                    break :aux_init;
                },
                else => {},
            }

            unreachable;
        }

        break :entry entry;
    };

    // A weak external has no value of its own, also when its fallback is defined in this object.
    coff.targetStore(&entry.value, if (entry.storage_class == .WEAK_EXTERNAL) 0 else switch (sym.section_number) {
        .UNDEFINED => sym.size(),
        .ABSOLUTE,
        .DEBUG,
        => unreachable,
        else => switch (coff.getNode(sym.ni.unwrap().?)) {
            .image_section => 0,
            else => coff.computeSymbolSectionOffset(sym, .image),
        },
    });

    log.debug("flushSymbolTableEntry({d}) = {d}", .{ si, sti.* });
}

fn flushInputMember(coff: *Coff, iami: InputArchive.Member.Index) !void {
    const member = iami.member(coff);
    assert(!member.flags.is_loaded);
    defer member.flags.is_loaded = true;
    switch (member.content) {
        .import => unreachable,
        .object => |file_location| {
            if (file_location.size == 0) return;
            const comp = coff.base.comp;
            const io = comp.io;
            const path = member.iai.path(coff);
            const file = try path.root_dir.handle.openFile(io, path.sub_path, .{});
            defer file.close(io);
            var buffer: [4096]u8 = undefined;
            var fr = file.reader(io, &buffer);
            const offset = file_location.offset + @sizeOf(std.coff.ArchiveMemberHeader);
            try fr.seekTo(offset);
            log.debug("flushInputMember({f}({s}))", .{ path, member.name.toSlice(coff) });
            try coff.loadObject(path, member.name.toSlice(coff), &fr, .{
                .offset = offset,
                .size = file_location.size,
            });
        },
    }
}

fn flushInputSection(coff: *Coff, isi: Node.InputSection.Index) !void {
    const file_loc = isi.fileLocation(coff);
    if (file_loc.size == 0) return;
    const comp = coff.base.comp;
    const io = comp.io;
    const gpa = comp.gpa;
    const ioi = isi.input(coff);
    const path = ioi.path(coff);
    const file = try path.root_dir.handle.openFile(io, path.sub_path, .{});
    defer file.close(io);
    var fr = file.reader(io, &.{});
    try fr.seekTo(file_loc.offset);
    var nw: MappedFile.Node.Writer = undefined;
    const si = isi.symbol(coff);
    si.node(coff).writer(&coff.mf, gpa, &nw);
    defer nw.deinit();
    log.debug("flushInputSection({f}{f}, {s}, {d}, n{d})", .{
        path,
        fmtMemberNameString(ioi.memberName(coff)),
        si.get(coff).section_number.name(coff).toSlice(coff),
        si,
        si.node(coff),
    });
    if (try nw.interface.sendFileAll(&fr, .limited(@intCast(file_loc.size))) != file_loc.size)
        return error.EndOfStream;
    try si.applyLocationRelocs(coff);
}

fn addSection(coff: *Coff, name: String, flags: std.coff.SectionHeader.Flags) !Symbol.Index {
    assert(coff.hasCoffHeader());

    const gpa = coff.base.comp.gpa;
    try coff.nodes.ensureUnusedCapacity(gpa, 1);
    try coff.section_table.ensureUnusedCapacity(gpa, 1);
    try coff.symbols.ensureUnusedCapacity(gpa, 1);
    if (!isImage(coff)) try coff.symbol_table.symbols.ensureUnusedCapacity(gpa, 1);

    const coff_header = coff.headerPtr();
    const section_index = coff.targetLoad(&coff_header.number_of_sections);
    const section_table_len = section_index + 1;
    coff.targetStore(&coff_header.number_of_sections, section_table_len);
    try Node.known.section_table.resizeLeaf(
        &coff.mf,
        gpa,
        @sizeOf(std.coff.SectionHeader) * section_table_len,
    );

    const ni = try coff.sectionParent().addFloatingChild(&coff.mf, gpa, .{
        .alignment = coff.mf.flags.block_size,
        .moved = true,
        .bubbles_moved = false,
    });

    const si = coff.addSymbolAssumeCapacity();
    coff.section_table.putAssumeCapacity(name, .{
        .si = si,
        .relocation_table_ni = .none,
    });
    coff.nodes.appendAssumeCapacity(.{ .image_section = si });
    const section_table = coff.sectionTableSlice();

    const virtual_size, const rva = if (coff.isImage()) block: {
        const virtual_size = coff.optionalHeaderField(.section_alignment);
        const rva: u32 = switch (section_index) {
            0 => @intCast(Node.known.header.location(&coff.mf).resolve(&coff.mf)[1]),
            else => std.mem.alignForward(
                u32,
                coff.section_table.values()[section_index - 1].si.get(coff).rva +
                    coff.targetLoad(&section_table[section_index - 1].virtual_size),
                virtual_size,
            ),
        };

        break :block .{ virtual_size, rva };
    } else .{ 0, 0 };

    {
        const sym = si.get(coff);
        sym.ni = .wrap(ni);
        sym.rva = rva;
        sym.section_number = @fromBackingInt(@intCast(section_table_len));
    }
    const section = &section_table[section_index];
    section.* = .{
        .name = undefined,
        .virtual_size = virtual_size,
        .virtual_address = rva,
        .size_of_raw_data = 0,
        .pointer_to_raw_data = 0,
        .pointer_to_relocations = 0,
        .pointer_to_linenumbers = 0,
        .number_of_relocations = 0,
        .number_of_linenumbers = 0,
        .flags = flags,
    };
    if (coff.targetEndian() != native_endian)
        std.mem.byteSwapAllFields(std.coff.SectionHeader, section);

    const name_slice = name.toSlice(coff);
    if (coff.isImage()) {
        if (name_slice.len <= header_name_max_len) {
            @memcpy(section.name[0..name_slice.len], name_slice);
            @memset(section.name[name_slice.len..], 0);
        } else {
            // A long name is "/" and its offset in the string table (see `initDwarf`).
            @memset(&section.name, 0);
            _ = std.fmt.bufPrint(&section.name, "/{d}", .{
                @backingInt(coff.symbol_table.strings.get(name).?),
            }) catch unreachable;
        }
        switch (coff.optionalHeaderPtr()) {
            inline else => |optional_header| coff.targetStore(
                &optional_header.size_of_image,
                @intCast(rva + virtual_size),
            ),
        }
    } else {
        (try coff.getOrPutSymbolName(name_slice, name)).store(coff, &section.name);
        try coff.pendingSymbolTableEntry(si);
    }

    return si;
}

const ObjectSectionAttributes = packed struct {
    read: bool = false,
    write: bool = false,
    execute: bool = false,
    shared: bool = false,
    nopage: bool = false,
    nocache: bool = false,
    discard: bool = false,
    remove: bool = false,
    initialized: bool = false,
    uninitialized: bool = false,

    pub fn fromFlags(flags: std.coff.SectionHeader.Flags) ObjectSectionAttributes {
        return .{
            .read = flags.MEM_READ,
            .write = flags.MEM_WRITE,
            .execute = flags.MEM_EXECUTE,
            .shared = flags.MEM_SHARED,
            .nopage = flags.MEM_NOT_PAGED,
            .nocache = flags.MEM_NOT_CACHED,
            .discard = flags.MEM_DISCARDABLE,
            .remove = flags.LNK_REMOVE,
            .initialized = flags.CNT_INITIALIZED_DATA,
            .uninitialized = flags.CNT_UNINITIALIZED_DATA,
        };
    }

    pub fn asFlags(attr: ObjectSectionAttributes) std.coff.SectionHeader.Flags {
        return .{
            .MEM_READ = attr.read,
            .MEM_WRITE = attr.write,
            .MEM_EXECUTE = attr.execute,
            .MEM_SHARED = attr.shared,
            .MEM_NOT_PAGED = attr.nopage,
            .MEM_NOT_CACHED = attr.nocache,
            .MEM_DISCARDABLE = attr.discard,
            .LNK_REMOVE = attr.remove,
            .CNT_INITIALIZED_DATA = attr.uninitialized,
            .CNT_UNINITIALIZED_DATA = attr.uninitialized,
        };
    }
};

fn pseudoSectionMapIndex(
    coff: *Coff,
    name: String,
    alignment: Alignment,
    attributes: ObjectSectionAttributes,
) !Node.PseudoSectionMapIndex {
    const gpa = coff.base.comp.gpa;
    const pseudo_section_gop = try coff.pseudo_section_table.getOrPut(gpa, name);
    const psmi: Node.PseudoSectionMapIndex = @fromBackingInt(@intCast(pseudo_section_gop.index));
    const parent_sn = if (!pseudo_section_gop.found_existing) sn: {
        const effective_name = coff.section_merges.get(name) orelse name;
        const parent = if (coff.section_table.get(effective_name)) |existing_sec|
            existing_sec.si
        else if (coff.isImage()) parent: {
            const parent: Symbol.Index = if (attributes.uninitialized)
                .bss
            else if (attributes.execute)
                .text
            else if (attributes.write)
                .data
            else
                .rdata;

            break :parent parent;
        } else try coff.addSection(effective_name, attributes.asFlags());

        try coff.nodes.ensureUnusedCapacity(gpa, 1);
        try coff.symbols.ensureUnusedCapacity(gpa, 1);
        const ni = try parent.node(coff).addFloatingChild(&coff.mf, gpa, .{ .alignment = alignment });
        const si = coff.addSymbolAssumeCapacity();
        pseudo_section_gop.value_ptr.* = si;
        const sym = si.get(coff);
        sym.ni = .wrap(ni);
        sym.rva = coff.computeNodeRva(ni);
        sym.section_number = parent.get(coff).section_number;
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        coff.nodes.appendAssumeCapacity(.{ .pseudo_section = psmi });
        break :sn sym.section_number;
    } else pseudo_section_gop.value_ptr.get(coff).section_number;

    try coff.verifyParentSectionAttributes(
        parent_sn,
        name,
        .pseudo,
        .fromFlags(parent_sn.header(coff).flags),
        attributes,
    );

    return psmi;
}

/// A table that a reader walks up to its first null entry: MinGW's `__CTOR_LIST__` and
/// `__DTOR_LIST__`, and in an image the `.CRT$X*` tables, whose TLS callbacks the Windows loader
/// reads that way. Each is one object section whose entries are header children, packed with no
/// gaps. Spread over several object sections, the spare room an object section keeps at its end
/// would put a null between two entries and end the table early.
const PackedList = struct {
    /// The table's object section; `.null` until the table exists.
    section_si: Symbol.Index = .null,
    /// The node the entries go after (`__CTOR_LIST__`, `__DTOR_LIST__`), or `.none` for the start.
    head_ni: MappedFile.Node.Index.Optional = .none,
    /// The entries in table order, with the input section name that orders them.
    entries: std.ArrayList(Entry) = .empty,

    const Entry = struct { name: String, ni: MappedFile.Node.Index };
    /// The object section of each table, in `Coff.packed_lists` order.
    const section_names = [_][]const u8{ ".ctors", ".dtors", ".CRT" };
};

/// The packed table an input section belongs to. GNU names a MinGW list entry with a priority
/// `.ctors.NNNNN` (`.dtors.NNNNN`); the MinGW lists exist only when the image links MinGW's CRT.
/// In an image, every `.CRT$` section joins the `.CRT` table.
fn packedListIndex(coff: *Coff, name: []const u8) ?usize {
    for (PackedList.section_names[0..2], coff.packed_lists[0..2], 0..) |prefix, *list, index| {
        if (list.section_si == .null or !std.mem.startsWith(u8, name, prefix)) continue;
        const rest = name[prefix.len..];
        if (rest.len == 0) return index;
        if (rest[0] != '.' or rest.len == 1) return null;
        for (rest[1..]) |char| if (!std.ascii.isDigit(char)) return null;
        return index;
    }
    if (coff.isImage() and std.mem.startsWith(u8, name, ".CRT$")) return 2;
    return null;
}

/// The object section of a packed table, made on first use.
fn packedListSection(coff: *Coff, index: usize, alignment: Alignment, attributes: ObjectSectionAttributes) !Symbol.Index {
    const name = try coff.getOrPutString(PackedList.section_names[index]);
    const si = (try coff.objectSectionMapIndex(name, alignment, attributes)).symbol(coff);
    coff.packed_lists[index].section_si = si;
    return si;
}

/// Adds an input section to a packed table where GNU and Microsoft linkers place it: sorted
/// by section name (`.ctors` before `.ctors.NNNNN`, `.CRT$XLA` before `.CRT$XLC`), each name's
/// entries in load order.
fn addPackedListEntry(coff: *Coff, list: *PackedList, name: String, opts: MappedFile.Node.AddOptions) !MappedFile.Node.Index {
    const gpa = coff.base.comp.gpa;
    const name_slice = name.toSlice(coff);
    var insert_index = list.entries.items.len;
    while (insert_index > 0) : (insert_index -= 1) {
        const prev_name = list.entries.items[insert_index - 1].name.toSlice(coff);
        if (std.mem.order(u8, prev_name, name_slice) != .gt) break;
    }
    const prev_ni: MappedFile.Node.Index.Optional = if (insert_index == 0)
        list.head_ni
    else
        .wrap(list.entries.items[insert_index - 1].ni);
    try list.entries.ensureUnusedCapacity(gpa, 1);
    const ni = try list.section_si.node(coff).addHeaderChildAfter(&coff.mf, gpa, prev_ni, opts);
    list.entries.insertAssumeCapacity(insert_index, .{ .name = name, .ni = ni });
    return ni;
}

/// An x64 UNWIND_INFO with no handler, as the x86_64 backend builds it for a function.
pub const X64UnwindInfo = struct {
    size_of_prolog: u8,
    frame_register: u4,
    frame_offset: u4,
    count: u8 = 0,
    /// In the order the unwinder reads them: the reverse of the prologue's.
    codes: [max_codes][2]u8 = undefined,

    pub const max_codes = 32;

    pub const Op = enum(u4) {
        push_nonvol = 0,
        alloc_large = 1,
        alloc_small = 2,
        set_fpreg = 3,
        save_xmm128 = 8,
    };

    /// `code_offset` is where in the prologue the operation ends.
    pub fn add(info: *X64UnwindInfo, code_offset: u8, op: Op, op_info: u4) void {
        info.codes[info.count] = .{ code_offset, @as(u8, @backingInt(op)) | @as(u8, op_info) << 4 };
        info.count += 1;
    }

    /// An operation that takes a second slot: an allocation's size, or where it saved a register.
    pub fn add2(info: *X64UnwindInfo, code_offset: u8, op: Op, op_info: u4, slot: u16) void {
        info.add(code_offset, op, op_info);
        info.codes[info.count] = @bitCast(std.mem.nativeToLittle(u16, slot));
        info.count += 1;
    }

    fn encode(info: *const X64UnwindInfo) Unwind.Info {
        var bytes: Unwind.Info = @splat(0);
        bytes[0] = 1; // version 1, no handler
        bytes[1] = info.size_of_prolog;
        bytes[2] = info.count;
        bytes[3] = @as(u8, info.frame_register) | @as(u8, info.frame_offset) << 4;
        for (info.codes[0..info.count], 0..) |code, i| bytes[4 + 2 * i ..][0..2].* = code;
        return bytes;
    }
};

/// The x64 unwind tables of an image. Windows finds a function's UNWIND_INFO (in `.xdata`)
/// through the exception directory: a table of RUNTIME_FUNCTIONs (`.pdata`) sorted by address.
/// A function missing from it is taken for a leaf whose return address is at `rsp`, so nothing
/// can walk past its frame: no stack trace, no structured exception, no SEH `longjmp`.
const Unwind = struct {
    /// The UNWIND_INFO of each Zig function, by its symbol: an index into `infos`.
    funcs: std.array_hash_map.Auto(Symbol.Index, u32) = .empty,
    /// The distinct UNWIND_INFOs of Zig functions, written after the table.
    infos: std.array_hash_map.Auto(Info, void) = .empty,
    /// The RUNTIME_FUNCTIONs of objects' `.pdata` sections: begin, end and UNWIND_INFO.
    objects: std.ArrayList([3]Ref) = .empty,
    /// The builtin holding the table, then `infos`.
    si: Symbol.Index = .null,

    const Info = [4 + 2 * X64UnwindInfo.max_codes]u8;

    /// A place that an object's `.pdata` names: a symbol, and an offset from it.
    const Ref = struct { si: Symbol.Index, addend: u32 };

    fn deinit(unwind: *Unwind, gpa: std.mem.Allocator) void {
        unwind.funcs.deinit(gpa);
        unwind.infos.deinit(gpa);
        unwind.objects.deinit(gpa);
    }

    fn infoLen(info: *const Info) u32 {
        // The codes are padded to an even count.
        return 4 + 2 * std.mem.alignForward(u32, info[2], 2);
    }
};

/// Records the UNWIND_INFO of a Zig function, or that it has none.
pub fn setUnwindInfo(coff: *Coff, si: Symbol.Index, info: ?X64UnwindInfo) !void {
    // TODO: an object needs `.pdata` and `.xdata` sections with relocations instead.
    if (!coff.isImage()) return;
    const gpa = coff.base.comp.gpa;
    const encoded = (info orelse {
        _ = coff.unwind.funcs.swapRemove(si);
        return;
    }).encode();
    const gop = try coff.unwind.infos.getOrPut(gpa, encoded);
    try coff.unwind.funcs.put(gpa, si, @intCast(gop.index));
}

/// The bytes of the unwind tables: a RUNTIME_FUNCTION for each function, then the UNWIND_INFOs.
fn unwindLen(coff: *Coff) u32 {
    const unwind = &coff.unwind;
    var len: u32 = @intCast(12 * (unwind.funcs.count() + unwind.objects.items.len));
    for (unwind.infos.keys()) |*info| len += Unwind.infoLen(info);
    return len;
}

/// Gives the unwind tables `len` bytes in `.rdata`. A packed image places them before it packs
/// (`compactSections`): they name addresses, so nothing moves once they are written.
fn placeUnwind(coff: *Coff, tid: Zcu.PerThread.Id, len: u32) !void {
    const gpa = coff.base.comp.gpa;
    const unwind = &coff.unwind;
    if (unwind.si == .null) {
        try coff.nodes.ensureUnusedCapacity(gpa, 1);
        try coff.symbols.ensureUnusedCapacity(gpa, 1);
        const ni = try Symbol.Index.rdata.node(coff).addFloatingChild(&coff.mf, gpa, .{
            .size = len,
            .alignment = .@"4",
            .moved = true,
        });
        unwind.si = coff.addSymbolAssumeCapacity();
        coff.nodes.appendAssumeCapacity(.{ .builtin = unwind.si });
        const sym = unwind.si.get(coff);
        sym.ni = .wrap(ni);
        sym.section_number = Symbol.Index.rdata.get(coff).section_number;
    } else try unwind.si.node(coff).ensureMinimumSize(&coff.mf, gpa, len);
    while (try coff.idle(tid)) {}
}

/// An image that is not updated again gives back the room its nodes grew ahead: each grows a
/// quarter at a time, and one that cannot grow in place moves and leaves its old range empty,
/// all of it zeros in the file. This packs every section and the headers before any address is
/// written down (the unwind tables, the DWARF); `compactFile` then packs the sections in the file.
fn compactSections(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const unwind = &coff.unwind;
    if (unwind.funcs.count() + unwind.objects.items.len > 0 or unwind.si != .null)
        try coff.placeUnwind(tid, coff.unwindLen());
    const mf = &coff.mf;
    const gpa = coff.base.comp.gpa;
    // The sections, and the object sections the linker made, are aligned to the file's block
    // size (64 KiB on Windows) so that growing one can insert whole blocks. Nothing grows now:
    // each takes what its contents need, and a section in the file the file alignment.
    for (coff.section_table.values()) |entry| {
        const ni = entry.si.node(coff);
        const contents = try coff.relaxAlignments(ni);
        if (ni.alignment(mf) == mf.flags.block_size)
            try ni.realign(mf, gpa, contents.max(.fromByteUnits(default_file_alignment)));
    }
    // A DWARF section keeps what `Dwarf` wrote, before `flushDwarf` makes that its virtual size.
    if (coff.dwarf) |*dwarf| inline for (dwarf_section_fields) |field| {
        const sec = &@field(dwarf, field).section;
        const ni = @as(Symbol.Index, @fromBackingInt(sec.index)).node(coff);
        const size = ni.alignment(mf).forward(sec.len);
        if (size < ni.location(mf).resolve(mf)[1]) try ni.resizeLeaf(mf, gpa, size);
    };
    for (coff.section_table.values()) |entry|
        try entry.si.node(coff).compact(mf, gpa, .deep);
    // The headers keep only their bytes too, and the sections follow them in memory: the loader
    // refuses an image whose first section does not start at the headers' size rounded up to the
    // section alignment, and the headers took a whole block (64 KiB on Windows).
    try Node.known.header.realign(mf, gpa, .fromByteUnits(default_file_alignment));
    try Node.known.header.compact(mf, gpa, .children);
    while (try coff.idle(tid)) {}
    const first_rva = std.mem.alignForward(
        u32,
        coff.optionalHeaderField(.size_of_headers),
        coff.optionalHeaderField(.section_alignment),
    );
    // Each section also gives back the room in memory it had to grow into: left in, a large image is
    // more than Windows loads.
    for (coff.section_table.values(), coff.sectionTableSlice()) |entry, *header| {
        _, const size = entry.si.node(coff).location(mf).resolve(mf);
        coff.targetStore(&header.virtual_size, @intCast(std.mem.alignForward(
            u64,
            @max(size, 1),
            coff.optionalHeaderField(.section_alignment),
        )));
    }
    try coff.virtualSlide(0, first_rva);
    while (try coff.idle(tid)) {}
}

/// Lowers each node under `ni` that is aligned to the file's block size to the alignment its own
/// children need (an empty leaf needs none), and returns what `ni`'s children need. Header
/// siblings keep their alignments non-increasing, as `objectSectionMapIndex` places them.
fn relaxAlignments(coff: *Coff, ni: MappedFile.Node.Index) !Alignment {
    const mf = &coff.mf;
    var needed_by_children: Alignment = .@"1";
    var next_header: Alignment = .@"1";
    var child_oni = ni.last(mf);
    while (child_oni.unwrap()) |child_ni| : (child_oni = child_ni.prev(mf)) {
        const alignment = child_ni.alignment(mf);
        const inner: ?Alignment = if (child_ni.first(mf) != .none) try coff.relaxAlignments(child_ni) else null;
        var needed = if (alignment != mf.flags.block_size)
            alignment
        else if (inner) |a|
            a
        else if (child_ni.location(mf).resolve(mf)[1] == 0)
            .@"1"
        else
            alignment;
        if (child_ni.position(mf) == .header) {
            needed = needed.max(next_header);
            next_header = needed;
        }
        if (needed.compare(.lt, alignment)) try child_ni.realign(mf, coff.base.comp.gpa, needed);
        needed_by_children = needed_by_children.max(needed);
    }
    return needed_by_children;
}

/// Once every address is written: the headers and then the sections lie end to end in the file,
/// which ends with the last one. Only the sections move, and only in the file (an address is
/// virtual), so what is written inside them stays true.
fn compactFile(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const mf = &coff.mf;
    const gpa = coff.base.comp.gpa;
    try Node.known.file.realign(mf, gpa, .fromByteUnits(default_file_alignment));
    try Node.known.file.compact(mf, gpa, .children);
    while (try coff.idle(tid)) {}
}

/// Writes the RUNTIME_FUNCTION table sorted by address, then the UNWIND_INFOs of Zig functions,
/// and points the exception directory at the table. It runs at the end of every flush of an
/// image, once every symbol has its final address.
fn flushUnwind(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const unwind = &coff.unwind;
    const count = unwind.funcs.count() + unwind.objects.items.len;
    if (count == 0 and unwind.si == .null) return;

    const entry_size = 12;
    const table_len: u32 = @intCast(entry_size * count);
    const info_offsets = try gpa.alloc(u32, unwind.infos.count());
    defer gpa.free(info_offsets);
    var len = table_len;
    for (unwind.infos.keys(), info_offsets) |*info, *offset| {
        offset.* = len;
        len += Unwind.infoLen(info);
    }

    try coff.placeUnwind(tid, len);

    const RuntimeFunction = struct {
        begin: u32,
        end: u32,
        info: u32,

        fn lessThan(_: void, lhs: @This(), rhs: @This()) bool {
            return lhs.begin < rhs.begin;
        }
    };
    var entries: std.ArrayList(RuntimeFunction) = try .initCapacity(gpa, count);
    defer entries.deinit(gpa);
    const unwind_rva = unwind.si.get(coff).rva;
    for (unwind.funcs.keys(), unwind.funcs.values()) |si, info_index| {
        const sym = si.get(coff);
        // An exported function's last alias holds its size (see `updateExportInner`).
        var last_alias = sym;
        while (last_alias.flags.extra_tag == .next_alias_si) last_alias = last_alias.extra.next_alias_si.get(coff);
        if (sym.ni == .none or last_alias.size() == 0) continue;
        entries.appendAssumeCapacity(.{
            .begin = sym.rva,
            .end = sym.rva + last_alias.size(),
            .info = unwind_rva + info_offsets[info_index],
        });
    }
    for (unwind.objects.items) |refs| {
        var rvas: [3]u32 = undefined;
        for (refs, &rvas) |ref, *rva| {
            const sym = ref.si.get(coff);
            if (sym.ni == .none) break;
            rva.* = sym.rva + ref.addend;
        } else entries.appendAssumeCapacity(.{ .begin = rvas[0], .end = rvas[1], .info = rvas[2] });
    }
    std.mem.sortUnstable(RuntimeFunction, entries.items, {}, RuntimeFunction.lessThan);

    const slice = unwind.si.node(coff).slice(&coff.mf);
    const target_endian = coff.targetEndian();
    for (entries.items, 0..) |entry, i| {
        const bytes = slice[entry_size * i ..][0..entry_size];
        std.mem.writeInt(u32, bytes[0..4], entry.begin, target_endian);
        std.mem.writeInt(u32, bytes[4..8], entry.end, target_endian);
        std.mem.writeInt(u32, bytes[8..12], entry.info, target_endian);
    }
    for (unwind.infos.keys(), info_offsets) |*info, offset| {
        const info_len = Unwind.infoLen(info);
        @memcpy(slice[offset..][0..info_len], info[0..info_len]);
    }

    const directory = coff.dataDirectoryPtr(.EXCEPTION);
    coff.targetStore(&directory.virtual_address, if (entries.items.len > 0) unwind_rva else 0);
    coff.targetStore(&directory.size, @intCast(entry_size * entries.items.len));
}

/// The `Dwarf` sections an image holds, each in an image section of the same name with a dot.
/// `.debug_frame` is left out: on Windows, the unwind tables say how to walk the stack.
const dwarf_section_fields = .{
    "debug_abbrev",
    "debug_aranges",
    "debug_info",
    "debug_line",
    "debug_line_str",
    "debug_loclists",
    "debug_rnglists",
    "debug_str",
};

/// Gives an image the DWARF of its Zig code, in sections named `.debug_*` after all the others,
/// as MinGW's linkers do: `std.debug` reads them from the image file to name a stack trace's
/// functions, files and lines. Those names are longer than a section header holds, so the image
/// gets a string table too, which `pointer_to_symbol_table` leads to (there are no symbols).
fn initDwarf(coff: *Coff, format: std.dwarf.Format) !void {
    const gpa = coff.base.comp.gpa;

    var strings_size: u32 = @sizeOf(u32);
    inline for (dwarf_section_fields) |field| strings_size += 1 + field.len + 1;
    try coff.nodes.ensureUnusedCapacity(gpa, 1);
    try coff.symbol_table.strings.ensureUnusedCapacity(gpa, dwarf_section_fields.len);
    coff.symbol_table.strings_ni = try Node.known.header.addHeaderChildAfter(&coff.mf, gpa, .wrap(Node.known.section_table), .{
        .size = strings_size,
        .moved = true,
    });
    coff.nodes.appendAssumeCapacity(.string_table);
    const strings = coff.symbol_table.strings_ni.slice(&coff.mf);
    std.mem.writeInt(u32, strings[0..4], strings_size, coff.targetEndian());
    var strings_len: u32 = @sizeOf(u32);
    inline for (dwarf_section_fields) |field| {
        const name = "." ++ field;
        @memcpy(strings[strings_len..][0..name.len], name);
        strings[strings_len + name.len] = 0;
        coff.symbol_table.strings.putAssumeCapacity(try coff.getOrPutString(name), @fromBackingInt(strings_len));
        strings_len += name.len + 1;
    }

    var dwarf: Dwarf = .init(&coff.base, format);
    errdefer dwarf.deinit();
    inline for (dwarf_section_fields) |field| {
        const si = try coff.addSection(try coff.getOrPutString("." ++ field), .{
            .CNT_INITIALIZED_DATA = true,
            .MEM_DISCARDABLE = true,
            .MEM_READ = true,
        });
        @field(dwarf, field).section.index = @backingInt(si);
    }
    try dwarf.initMetadata();
    coff.dwarf = dwarf;
}

pub fn dwarfSectionOffset(coff: *Coff, index: u32) u64 {
    const si: Symbol.Index = @fromBackingInt(index);
    return si.node(coff).fileLocation(&coff.mf, true).offset;
}

pub fn resizeDwarfSection(coff: *Coff, index: u32, size: u64) link.Error!void {
    const si: Symbol.Index = @fromBackingInt(index);
    si.node(coff).ensureMinimumSize(&coff.mf, coff.base.comp.gpa, size) catch |err| switch (err) {
        else => |e| return e,
        error.MappedFileIo => return coff.base.comp.link_diags.fail(
            "linker failed to grow a debug section: {t}",
            .{coff.mf.io_err.?},
        ),
    };
}

/// The address a `Dwarf` relocation names: where the image's preferred base puts the symbol.
pub fn dwarfSymbolAddress(coff: *Coff, sym: link.File.SymbolId) u64 {
    const si: Symbol.Index = @fromBackingInt(@backingInt(sym));
    const symbol = si.get(coff);
    if (symbol.ni == .none) return 0;
    return coff.optionalHeaderField(.image_base) + symbol.rva;
}

/// Once the image is laid out: fills in the addresses in the DWARF, and makes each debug
/// section's virtual size the exact length of its DWARF, which is all of the section that
/// `std.debug` reads.
fn flushDwarf(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const comp = coff.base.comp;
    const dwarf = &(coff.dwarf orelse return);
    dwarf.resolveRelocs() catch |err|
        return comp.link_diags.fail("linker failed to write the debug info: {t}", .{err});

    const first_index = coff.section_table.count() - dwarf_section_fields.len;
    var section_index = first_index;
    inline for (dwarf_section_fields) |field| {
        defer section_index += 1;
        const sec = &@field(dwarf, field).section;
        const si: Symbol.Index = @fromBackingInt(sec.index);
        assert(si.get(coff).section_number.toIndex() == section_index);
        coff.targetStore(&coff.sectionTableSlice()[section_index].virtual_size, @intCast(sec.len));
    }
    const before = coff.section_table.values()[first_index - 1].si.get(coff).rva +
        coff.targetLoad(&coff.sectionTableSlice()[first_index - 1].virtual_size);
    try coff.virtualSlide(first_index, std.mem.alignForward(u32, before, coff.optionalHeaderField(.section_alignment)));
    while (try coff.idle(tid)) {}
}

fn objectSectionParentName(coff: *Coff, name: []const u8) []const u8 {
    // In images we want to sort object sections into the final root section name.
    // Otherwise, we want to keep the full name so that this sort can occur correctly when
    // the object is finally linked into an image.
    return if (coff.isImage())
        name[0 .. std.mem.findScalar(u8, name, '$') orelse name.len]
    else
        name;
}

fn objectSectionMapIndex(
    coff: *Coff,
    name: String,
    alignment: Alignment,
    attributes: ObjectSectionAttributes,
) !Node.ObjectSectionMapIndex {
    const gpa = coff.base.comp.gpa;
    const name_slice = name.toSlice(coff);
    // TODO: Should this be a section merge instead?
    const effective_attributes = if (coff.isImage() and std.mem.startsWith(u8, name_slice, ".tls")) attr: {
        // In images, the .tls section is a read-only template
        var attr = attributes;
        attr.write = false;
        break :attr attr;
    } else attributes;

    const object_section_gop = try coff.object_section_table.getOrPut(gpa, name);
    const osmi: Node.ObjectSectionMapIndex = @fromBackingInt(@intCast(object_section_gop.index));
    const sym = if (!object_section_gop.found_existing) sym: {
        try coff.ensureUnusedStringCapacity(name_slice.len);
        // Growing the string bytes may have moved them: read the name again.
        const name_slice_now = name.toSlice(coff);
        const parent_name = coff.getOrPutStringAssumeCapacity(coff.objectSectionParentName(name_slice_now));
        const parent = (try coff.pseudoSectionMapIndex(parent_name, alignment, effective_attributes)).symbol(coff);
        try coff.nodes.ensureUnusedCapacity(gpa, 1);
        try coff.symbols.ensureUnusedCapacity(gpa, 1);
        const parent_ni = parent.node(coff);
        var prev_oni: MappedFile.Node.Index.Optional = .none;
        {
            var child_oni = parent_ni.first(&coff.mf);
            while (child_oni.unwrap()) |child_ni| : (child_oni = child_ni.next(&coff.mf)) {
                switch (std.mem.order(
                    u8,
                    name_slice_now,
                    coff.getNode(child_ni).object_section.name(coff).toSlice(coff),
                )) {
                    .lt => break,
                    .eq => unreachable,
                    .gt => prev_oni = .wrap(child_ni),
                }
            }
        }
        const ni = try parent_ni.addHeaderChildAfter(&coff.mf, gpa, prev_oni, .{
            .alignment = alignment,
        });
        const si = coff.addSymbolAssumeCapacity();
        object_section_gop.value_ptr.* = si;
        const sym = si.get(coff);
        sym.ni = .wrap(ni);
        sym.rva = coff.computeNodeRva(ni);
        sym.section_number = parent.get(coff).section_number;
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        coff.nodes.appendAssumeCapacity(.{ .object_section = osmi });
        break :sym sym;
    } else object_section_gop.value_ptr.get(coff);

    const parent_ni = sym.ni.unwrap().?.parent(&coff.mf).unwrap().?;
    const parent_alignment = parent_ni.alignment(&coff.mf);
    if (alignment.compare(.gt, parent_alignment)) {
        log.debug("realignParent({s}, {d}) {d}->{d}", .{ name.toSlice(coff), parent_ni, parent_alignment, alignment });
        try parent_ni.realign(&coff.mf, gpa, alignment);
    }

    // Object sections are header nodes, packed with no padding between them, and a header
    // node's size, not its offset, is aligned. Keeping their alignments non-increasing in
    // section order makes every size before a section a multiple of its alignment, so it
    // starts aligned: this one takes at least the next one's alignment, and the ones before
    // it at least this one's.
    const object_ni = sym.ni.unwrap().?;
    var needed = alignment.max(object_ni.alignment(&coff.mf));
    if (object_ni.next(&coff.mf).unwrap()) |next_ni| {
        if (next_ni.position(&coff.mf) == .header) needed = needed.max(next_ni.alignment(&coff.mf));
    }
    var realign_oni: MappedFile.Node.Index.Optional = .wrap(object_ni);
    while (realign_oni.unwrap()) |realign_ni| : (realign_oni = realign_ni.prev(&coff.mf)) {
        const old_alignment = realign_ni.alignment(&coff.mf);
        if (needed.compare(.gt, old_alignment)) {
            log.debug("realignObject({s}, {d}) {d}->{d}", .{ name.toSlice(coff), realign_ni, old_alignment, needed });
            try realign_ni.realign(&coff.mf, gpa, needed);
        } else if (realign_ni != object_ni) break; // the ones before it are aligned at least as much
    }

    try coff.verifyParentSectionAttributes(
        sym.section_number,
        name,
        .object,
        .fromFlags(sym.section_number.header(coff).flags),
        effective_attributes,
    );

    return osmi;
}

fn verifyParentSectionAttributes(
    coff: *Coff,
    parent: Symbol.SectionNumber,
    child_name: String,
    child_kind: enum { pseudo, object },
    parent_attrs: ObjectSectionAttributes,
    child_attrs: ObjectSectionAttributes,
) !void {
    if (parent_attrs == child_attrs) return;

    const was_merged = switch (child_kind) {
        .pseudo => coff.section_merges.contains(child_name),
        .object => if (coff.getString(
            coff.objectSectionParentName(child_name.toSlice(coff)),
        ).unwrap()) |pseudo_name|
            coff.section_merges.contains(pseudo_name)
        else
            false,
    };

    // The section was intentionally merged by the user or builtin rule
    if (was_merged) return;

    const BackingT = @typeInfo(ObjectSectionAttributes).@"struct".backing_integer.?;
    const num_notes = @popCount(@as(BackingT, @bitCast(parent_attrs)) ^ @as(BackingT, @bitCast(child_attrs)));
    var err = try coff.base.comp.link_diags.addErrorWithNotes(num_notes);
    try err.addMsg("{t} section '{s}' was placed in parent section '{s}' with mismatched flags", .{
        child_kind,
        child_name.toSlice(coff),
        parent.name(coff).toSlice(coff),
    });

    inline for (@typeInfo(ObjectSectionAttributes).@"struct".field_names) |field| {
        if (@field(child_attrs, field) != @field(parent_attrs, field)) {
            err.addNote("flags.{s} was {d} in {s}, but {d} in {s}", .{
                field,
                @intFromBool(@field(child_attrs, field)),
                child_name.toSlice(coff),
                @intFromBool(@field(parent_attrs, field)),
                parent.name(coff).toSlice(coff),
            });
        }
    }

    return error.AlreadyReported;
}

const RelocAddend = union(enum) {
    known: i64,
    /// Relocs tables in input objects don't include the addend.
    /// The value needs to be recovered from the reloc location.
    pending: void,
};

// TODO: There should be an API where the caller can indicate how many contiguous relocs they need
//       and it should attempt to allocate these from from the free list if available. We can cache
//       the run length of each segment on Reloc when `free` is set.
pub fn addReloc(
    coff: *Coff,
    loc_si: Symbol.Index,
    offset: u64,
    target_si: Symbol.Index,
    addend: RelocAddend,
    @"type": Reloc.Type,
) link.Error!void {
    const diags = &coff.base.comp.link_diags;
    try coff.ensureUnusedRelocCapacity(loc_si, 1);
    coff.addRelocAssumeCapacity(loc_si, offset, target_si, addend, @"type") catch |err| switch (err) {
        error.MappedFileIo => return diags.fail(
            "failed to write output file: {t}",
            .{coff.mf.io_err.?},
        ),
        else => |e| return e,
    };
}

fn ensureUnusedRelocCapacity(coff: *Coff, loc_si: Symbol.Index, len: usize) !void {
    const gpa = coff.base.comp.gpa;
    try coff.relocs.ensureUnusedCapacity(gpa, len);
    if (isImage(coff)) return;
    switch (loc_si.get(coff).section_number) {
        .UNDEFINED, .ABSOLUTE, .DEBUG => {},
        else => |loc_sn| {
            const section = loc_sn.section(coff);
            if (section.relocation_table_ni == .none)
                try coff.nodes.ensureUnusedCapacity(gpa, 1);
        },
    }
}

fn addRelocAssumeCapacity(
    coff: *Coff,
    loc_si: Symbol.Index,
    offset: u64,
    target_si: Symbol.Index,
    addend: RelocAddend,
    @"type": Reloc.Type,
) !void {
    const gpa = coff.base.comp.gpa;
    const target = target_si.get(coff);

    const ri: Reloc.Index = @fromBackingInt(@intCast(coff.relocs.items.len));
    log.debug("addReloc({d}@{d}+0x{x} -> {d}@{d}+0x{x}{s}) = {d}", .{
        loc_si,
        loc_si.get(coff).section_number,
        offset,
        target_si,
        target_si.get(coff).section_number,
        if (addend == .pending) 0 else addend.known,
        if (addend == .pending) "p" else "k",
        ri,
    });

    const sri: Section.RelocationIndex = if (isImage(coff))
        .none
    else switch (loc_si.get(coff).section_number) {
        .UNDEFINED,
        .ABSOLUTE,
        .DEBUG,
        => .none,
        else => |loc_sn| sri: {
            // The target may not have a node yet, or it could be an extern that will never
            // have a node. In that case, flushGlobal will create the symbol table entry.
            const existing_sti = target_si.sti(coff);
            const sti: SymbolTable.Index = if (existing_sti != .none)
                existing_sti
            else if (target.ni != .none) sti: {
                try coff.pendingSymbolTableEntry(target_si);
                break :sti .none;
            } else .none;

            const sri: Section.RelocationIndex = blk: {
                const section = loc_sn.section(coff);
                const header = loc_sn.header(coff);
                const old_num_relocations = coff.targetLoad(&header.number_of_relocations);
                const new_num_relocations = old_num_relocations + 1;
                const new_size = @as(u32, new_num_relocations) * std.coff.Relocation.sizeOf();

                coff.targetStore(&header.number_of_relocations, new_num_relocations);
                if (coff.symbolTableSectionAuxEntryPtr(loc_sn.symbol(coff).sti(coff))) |aux_ptr|
                    coff.targetStore(&aux_ptr.number_of_relocations, new_num_relocations);

                if (section.relocation_table_ni.unwrap()) |relocation_table_ni| {
                    try relocation_table_ni.resizeLeaf(&coff.mf, gpa, new_size);
                } else {
                    section.relocation_table_ni = .wrap(try coff.sectionParent().addFloatingChild(&coff.mf, gpa, .{
                        .size = new_size,
                        .alignment = .@"2",
                        .moved = true,
                        .resized = true,
                    }));
                    coff.nodes.appendAssumeCapacity(.{ .relocation_table = loc_sn });
                }

                // TODO: These need to allocate from a free list, once deleting relocs from the table is supported
                break :blk .wrap(old_num_relocations);
            };

            const entry = sri.entry(coff, loc_sn).?;
            if (sti.unwrap()) |index| coff.targetStore(&entry.symbol_table_index, index);

            // applyLocationRelocs updates `virtual_address`
            // flushSymbolTableIndex updates `symbol_table_index`
            coff.targetStore(&entry.type, @"type".u16);

            break :sri sri;
        },
    };

    coff.relocs.addOneAssumeCapacity().* = .{
        .type = @"type",
        .prev = .none,
        .next = target.target_relocs,
        .loc = loc_si,
        .target = target_si,
        .sri = sri,
        .offset = offset,
        .addend = if (addend == .pending) 0 else addend.known,
        .flags = .{
            .recover_addend = addend == .pending,
            .free = false,
        },
    };
    switch (target.target_relocs) {
        .none => {},
        else => |target_ri| target_ri.get(coff).prev = ri,
    }
    target.target_relocs = ri;
}

fn failLoadInput(
    coff: *Coff,
    err: LoadInputError,
    fr: *Io.File.Reader,
    path: std.Build.Cache.Path,
) link.Error {
    const diags = &coff.base.comp.link_diags;
    switch (err) {
        else => |e| return e,
        error.MappedFileIo => return diags.fail(
            "failed to write output file: {t}",
            .{coff.mf.io_err.?},
        ),
        error.EndOfStream => return diags.failParse(
            path,
            "unexpected eof",
            .{},
        ),
        error.AccessDenied,
        error.Unexpected,
        error.Unseekable,
        => |e| return diags.fail(
            "failed to read \"{f}\": {t}",
            .{ path.fmtEscapeString(), e },
        ),
        error.PermissionDenied,
        error.SystemResources,
        error.Streaming,
        => |e| return diags.fail(
            "failed to stat \"{f}\": {t}",
            .{ path.fmtEscapeString(), e },
        ),
        error.ReadFailed => switch (fr.err.?) {
            error.Canceled => |e| return e,
            else => |e| return diags.fail(
                "failed to read \"{f}\": {t}",
                .{ path.fmtEscapeString(), e },
            ),
        },
    }
}

pub fn loadInput(coff: *Coff, input: link.Input) link.Error!void {
    const comp = coff.base.comp;
    const io = comp.io;

    const path = input.path() orelse unreachable;
    const gop = try coff.inputs.getOrPut(comp.gpa, path);
    if (gop.found_existing) return;
    errdefer _ = coff.inputs.swapRemove(path);

    var buf: [4096]u8 = undefined;
    switch (input) {
        .object => |object| {
            var fr = object.file.reader(io, &buf);
            coff.loadObject(object.path, null, &fr, .{
                .offset = fr.logicalPos(),
                .size = fr.getSize() catch |err|
                    return coff.failLoadInput(err, &fr, object.path),
            }) catch |err| return coff.failLoadInput(err, &fr, object.path);
        },
        .archive => |archive| {
            var fr = archive.file.reader(io, &buf);
            coff.loadArchive(archive.path, &fr) catch |err|
                return coff.failLoadInput(err, &fr, archive.path);
        },
        .res => |res| {
            var fr = res.file.reader(io, &buf);
            coff.loadRes(res.path, &fr) catch |err|
                return coff.failLoadInput(err, &fr, res.path);
        },
        .dso => |dso| {
            var fr = dso.file.reader(io, &buf);
            coff.loadDll(dso.path, &fr) catch |err|
                return coff.failLoadInput(err, &fr, dso.path);
        },
        .dso_exact => unreachable,
    }
}

fn fmtMemberNameString(memberName: ?[]const u8) std.fmt.Alt(?[]const u8, memberNameStringEscape) {
    return .{ .data = memberName };
}

fn memberNameStringEscape(memberName: ?[]const u8, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.print("({f})", .{std.zig.fmtString(memberName orelse return)});
}

fn inputSectionHeaderNameSlice(
    coff: *Coff,
    header: *const std.coff.SectionHeader,
    string_table: []const u8,
    path: std.Build.Cache.Path,
    section_i: usize,
) ![]const u8 {
    const diags = &coff.base.comp.link_diags;
    return if (header.name[0] == '/') name: {
        const offset_str = std.mem.sliceTo(header.name[1..], 0);
        const name_offset = std.fmt.parseUnsigned(u24, offset_str, 10) catch
            return diags.failParse(path, "ill-formed section name in section {d}: '{s}'", .{
                section_i,
                header.name[0 .. offset_str.len + 1],
            });

        if (name_offset > string_table.len)
            return diags.failParse(path, "out-of-bounds section name offset in section {d}: {d}", .{ section_i, name_offset });

        break :name std.mem.sliceTo(string_table[name_offset..], 0);
    } else std.mem.sliceTo(&header.name, 0);
}

fn loadObject(
    coff: *Coff,
    path: std.Build.Cache.Path,
    member_name: ?[]const u8,
    fr: *Io.File.Reader,
    fl: MappedFile.Node.FileLocation,
) LoadInputError!void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const diags = &comp.link_diags;
    const r = &fr.interface;
    const target = &comp.root_mod.resolved_target.result;
    const target_endian = coff.targetEndian();
    const is_archive = coff.isArchive();
    assert(!coff.isObj());
    // We want to evaluate new merges as we see them in .drectve sections to avoid redundant work
    assert(coff.section_merge_pending_index == coff.section_merges.count());

    log.debug("loadObject({f}{f})", .{ path.fmtEscapeString(), fmtMemberNameString(member_name) });

    const header = try r.peekStruct(std.coff.Header, .little);
    if (header.machine != target.toCoffMachine())
        return diags.failParse(path, "machine mismatch: expected {t}, found {t}", .{
            target.toCoffMachine(),
            header.machine,
        });
    if (header.number_of_sections == 0) return;
    if (@sizeOf(std.coff.Header) + @as(usize, header.number_of_sections) * @sizeOf(std.coff.SectionHeader) > fl.size)
        return diags.failParse(path, "invalid section table", .{});
    const unexpected_header_flags: []const std.meta.FieldEnum(std.coff.Header.Flags) = &.{
        .RELOCS_STRIPPED,
        .EXECUTABLE_IMAGE,
        .AGGRESSIVE_WS_TRIM,
        .RESERVED,
        .BYTES_REVERSED_LO,
        .DLL,
        .BYTES_REVERSED_HI,
    };
    inline for (unexpected_header_flags) |flag|
        if (@field(header.flags, @tagName(flag)))
            return diags.failParse(path, "unexpected flag set: {t}", .{flag});

    if (header.size_of_optional_header != 0)
        return diags.failParse(path, "unexpected optional header", .{});

    const symbol_table_len = header.number_of_symbols * std.coff.Symbol.sizeOf();
    const symbol_table_end = header.pointer_to_symbol_table + symbol_table_len;
    // String table length (which includes the length field) immediately trails the symbol table
    if (symbol_table_end + @sizeOf(u32) > fl.size)
        return diags.failParse(path, "bad symbol table location", .{});

    try fr.seekTo(fl.offset + symbol_table_end);
    const string_table_len = try r.peekInt(u32, target_endian);
    if (string_table_len < @sizeOf(u32) or
        symbol_table_end + string_table_len > fl.size)
        return diags.failParse(path, "bad string table length: 0x{x}", .{string_table_len});

    const ioi: InputObject.Index = @fromBackingInt(@intCast(coff.input_objects.items.len));
    try coff.input_objects.ensureUnusedCapacity(gpa, 1);
    const input = coff.input_objects.addOneAssumeCapacity();
    input.* = .{
        .path = path,
        .member_name = if (member_name) |m| try gpa.dupe(u8, m) else null,
        .source_name = .none,
    };

    const string_table = string_table: {
        const string_table = try gpa.alloc(u8, string_table_len);
        errdefer gpa.free(string_table);
        try r.readSliceAll(string_table);
        break :string_table string_table;
    };
    defer gpa.free(string_table);

    // An object compiled with a section per function can have more than 65535 / 9 sections.
    try coff.ensureManyUnusedStringCapacity(
        @as(u32, header.number_of_sections) + header.number_of_symbols,
        @as(usize, header.number_of_sections) * 9 +
            @as(usize, header.number_of_symbols) * 9 +
            string_table_len - @sizeOf(u32),
    );

    const PendingSymbolIndex = enum(u32) {
        none,
        _,

        pub fn wrap(i: ?u32) @This() {
            return @fromBackingInt(@intCast((i orelse return .none) + 1));
        }

        pub fn unwrap(i: @This()) ?u32 {
            return switch (i) {
                .none => null,
                _ => @backingInt(i) - 1,
            };
        }
    };

    const PendingInputSection = struct {
        header: std.coff.SectionHeader,
        name: String,
        si: Symbol.Index,
        parent_si: Symbol.Index,
        psi: PendingSymbolIndex,
        num_symbols: u32,
        comdat: std.coff.ComdatSelection,
        comdat_psi: PendingSymbolIndex,
        comdat_crc: u32,
        comdat_association: Symbol.SectionNumber,
        comdat_result: union(enum) {
            pending,
            // Root of the association chain
            pending_association: Symbol.SectionNumber,
            include,
            skip,
        },
        /// An x64 `.pdata` section, whose entries go to `coff.unwind`.
        unwind: bool = false,
        /// Where the relocations start and how many there are: past 65535, the header says
        /// 0xffff and the first relocation holds the count, itself included.
        relocs_offset: u32 = 0,
        num_relocs: u32 = 0,
    };
    const relocation_size = std.coff.Relocation.sizeOf();

    const sections: []PendingInputSection = if (coff.isImage()) sections: {
        const sections = try gpa.alloc(PendingInputSection, header.number_of_sections);
        errdefer gpa.free(sections);

        try fr.seekTo(fl.offset + @sizeOf(std.coff.Header));
        for (sections, 0..) |*section, section_i| {
            section.* = .{
                .header = try r.takeStruct(std.coff.SectionHeader, target_endian),
                .name = undefined,
                .si = .null,
                .parent_si = .null,
                .psi = .none,
                .num_symbols = 0,
                .comdat = .NONE,
                .comdat_psi = .none,
                .comdat_crc = 0,
                .comdat_association = .UNDEFINED,
                .comdat_result = .pending,
            };

            const section_name_slice = if (section.header.name[0] == '/') name: {
                const offset_str = std.mem.sliceTo(section.header.name[1..], 0);
                const name_offset = std.fmt.parseUnsigned(u24, offset_str, 10) catch
                    return diags.failParse(path, "ill-formed section name offset in section {d}: '{s}'", .{
                        section_i,
                        section.header.name[0 .. offset_str.len + 1],
                    });

                if (name_offset > string_table.len)
                    return diags.failParse(
                        path,
                        "out-of-bounds section name offset in section {d}: {d}",
                        .{ section_i, name_offset },
                    );

                break :name std.mem.sliceTo(string_table[name_offset..], 0);
            } else std.mem.sliceTo(&section.header.name, 0);
            section.name = coff.getOrPutStringAssumeCapacity(section_name_slice);

            if (section.header.pointer_to_linenumbers +
                @as(u32, section.header.number_of_linenumbers) * std.coff.LineNumber.sizeOf() > fl.size)
                return diags.failParse(path, "bad line numbers location in section {d} `{s}`", .{
                    section_i,
                    section_name_slice,
                });

            section.relocs_offset = section.header.pointer_to_relocations;
            section.num_relocs = section.header.number_of_relocations;

            if (section.header.pointer_to_raw_data + section.header.size_of_raw_data > fl.size)
                return diags.failParse(path, "bad raw data location in section {d} `{s}`", .{
                    section_i,
                    section_name_slice,
                });
        }

        for (sections, 0..) |*section, section_i| {
            if (section.header.flags.LNK_NRELOC_OVFL and section.num_relocs == std.math.maxInt(u16)) {
                if (@as(u64, section.relocs_offset) + relocation_size > fl.size)
                    return diags.failParse(path, "bad relocations location in section {d} `{s}`", .{
                        section_i,
                        section.name.toSlice(coff),
                    });
                try fr.seekTo(fl.offset + section.relocs_offset);
                var first: std.coff.Relocation = undefined;
                @memcpy(std.mem.asBytes(&first)[0..relocation_size], try r.take(relocation_size));
                if (target_endian != native_endian)
                    std.mem.byteSwapAllFields(std.coff.Relocation, &first);
                if (first.virtual_address == 0)
                    return diags.failParse(path, "bad extended relocation count in section {d} `{s}`", .{
                        section_i,
                        section.name.toSlice(coff),
                    });
                section.relocs_offset += relocation_size;
                section.num_relocs = first.virtual_address - 1;
            }
            if (@as(u64, section.relocs_offset) + @as(u64, section.num_relocs) * relocation_size > fl.size)
                return diags.failParse(path, "bad relocations location in section {d} `{s}`", .{
                    section_i,
                    section.name.toSlice(coff),
                });
        }

        break :sections sections;
    } else &.{};
    defer gpa.free(sections);

    const mi = if (is_archive) mi: {
        try coff.nodes.ensureUnusedCapacity(gpa, 2);
        try coff.members.ensureUnusedCapacity(gpa, 1);
        const path_str = try path.toString(gpa);
        defer gpa.free(path_str);

        const mi = try coff.addMemberAssumeCapacity(.coff, fl.size);
        const member = mi.get(coff);
        try member.initHeader(coff, path_str, header.time_date_stamp);

        {
            // TODO: This should be deferred to an idle task (but resize it here!)
            var nw: MappedFile.Node.Writer = undefined;
            member.content_ni.writer(&coff.mf, gpa, &nw);
            defer nw.deinit();

            try fr.seekTo(fl.offset);
            const written = nw.interface.sendFileAll(fr, .limited64(fl.size)) catch |err| switch (err) {
                error.WriteFailed => return nw.err.?,
                else => |e| return e,
            };

            if (written != fl.size) return error.EndOfStream;
        }

        break :mi mi;
    } else undefined;

    try fr.seekTo(fl.offset + header.pointer_to_symbol_table);
    const symbol_size = std.coff.Symbol.sizeOf();

    const PendingSymbol = struct {
        name: String,
        value: union(enum) {
            // Size of the section
            section: u32,
            // If section is absolute, the symbol value.
            // Otherwise, offset within the section.
            static: u32,
            // If section is undefined, the symbol size.
            // If section is absolute, the symbol value.
            // Otherwise offset within the section.
            external: u32,
            // The index of the target symbol of this weak external
            weak_external: u32,
            // Trails .weak_external
            weak_external_aux: WeakExternalStrat,
        },
        section_number: Symbol.SectionNumber,
        si: Symbol.Index,
        // If a weak external targets this symbol, the index of the weak external
        weak_external_psi: PendingSymbolIndex,
    };

    var num_global_symbols: u32 = 0;
    var pending_symbols: std.array_hash_map.Auto(u32, PendingSymbol) = .empty;
    defer pending_symbols.deinit(gpa);
    if (!is_archive)
        try pending_symbols.ensureUnusedCapacity(gpa, header.number_of_symbols);

    var section_merges: std.ArrayList(struct {
        from: String,
        to: String,
    }) = .empty;
    defer section_merges.deinit(gpa);

    // Discover symbol names and COMDAT symbol mappings
    var symbol_i: u32 = 0;
    var num_included_symbols: u32 = 0;
    while (symbol_i < header.number_of_symbols) {
        var symbol: std.coff.Symbol = undefined;
        @memcpy(std.mem.asBytes(&symbol)[0..symbol_size], try r.take(symbol_size));
        if (target_endian != native_endian)
            std.mem.byteSwapAllFields(std.coff.Symbol, &symbol);

        const aux_symbols = if (symbol.number_of_aux_symbols > 0)
            try r.take(symbol_size * symbol.number_of_aux_symbols)
        else
            &.{};
        defer symbol_i += symbol.number_of_aux_symbols + 1;

        const name = std.mem.sliceTo(if (std.mem.eql(u8, symbol.name[0..4], "\x00\x00\x00\x00")) name: {
            const index = std.mem.readInt(u32, symbol.name[4..], target_endian);
            if (index >= string_table.len)
                return diags.failParse(path, "bad string offset for symbol 0x{x}", .{symbol_i});
            break :name string_table[index..];
        } else &symbol.name, 0);

        if (is_archive) {
            if (switch (symbol.storage_class) {
                .WEAK_EXTERNAL => true,
                .EXTERNAL => symbol.section_number != .UNDEFINED,
                else => false,
            }) try coff.ensureMemberSymbol(mi, coff.getOrPutStringAssumeCapacity(name));

            continue;
        }

        switch (symbol.section_number) {
            .UNDEFINED, .DEBUG, .ABSOLUTE => {},
            else => |sn| if (@backingInt(sn) > sections.len)
                return diags.failParse(path, "out-of-bounds section number {d} in symbol 0x{x}", .{ sn, symbol_i }),
        }

        const psi: PendingSymbolIndex = .wrap(@intCast(pending_symbols.count()));
        const section_number: Symbol.SectionNumber = @fromBackingInt(@intCast(@backingInt(symbol.section_number)));

        const values: []const @FieldType(PendingSymbol, "value") = pending_symbols: switch (symbol.storage_class) {
            .STATIC, .LABEL => |storage_class| switch (section_number) {
                // TODO: Do we need to do anything with @feat.00?
                //       https://llvm.org/doxygen/namespacellvm_1_1COFF.html#aeffa16735e18df727a173beaf748c392
                .UNDEFINED,
                .DEBUG,
                => &.{},
                .ABSOLUTE => &.{.{ .static = symbol.value }},
                else => |sn| {
                    const section = &sections[sn.toIndex()];

                    // Section symbol
                    const is_section = storage_class == .STATIC and
                        symbol.value == 0 and
                        symbol.type == std.coff.SymType{
                            .complex_type = .NULL,
                            .base_type = .NULL,
                        } and
                        symbol.number_of_aux_symbols > 0;

                    if (is_section) {
                        if (symbol.number_of_aux_symbols > 1)
                            return diags.failParse(path, "invalid number of aux symbols for section symbol 0x{x}: {d}", .{
                                symbol_i,
                                symbol.number_of_aux_symbols,
                            });

                        var section_def: std.coff.SectionDefinition = undefined;
                        @memcpy(std.mem.asBytes(&section_def)[0..symbol_size], aux_symbols[0..symbol_size]);
                        if (target_endian != native_endian)
                            std.mem.byteSwapAllFields(std.coff.SectionDefinition, &section_def);

                        if (section_def.number_of_relocations != section.header.number_of_relocations)
                            return diags.failParse(
                                path,
                                "section aux symbol 0x{x} for '{s}' relocation count did not match section header: {d} vs {d}",
                                .{ symbol_i + 1, name, section_def.number_of_relocations, section.header.number_of_relocations },
                            );

                        if (section_def.number_of_linenumbers != section.header.number_of_linenumbers)
                            return diags.failParse(
                                path,
                                "section aux symbol 0x{x} for '{s}' line number count did not match section header: {d} vs {d}",
                                .{ symbol_i + 1, name, section_def.number_of_linenumbers, section.header.number_of_linenumbers },
                            );

                        if (section.header.flags.LNK_COMDAT) {
                            if (section_def.selection == .ASSOCIATIVE) {
                                if (section_def.number == 0 or section_def.number > sections.len)
                                    return diags.failParse(
                                        path,
                                        "section aux symbol 0x{x} for '{s}' contained an invalid associated section number: 0x{x}",
                                        .{ symbol_i + 1, name, section_def.number },
                                    );

                                section.comdat_association = @fromBackingInt(@intCast(section_def.number));
                            }

                            section.comdat = section_def.selection;
                            section.comdat_crc = section_def.checksum;
                        }

                        section.psi = psi;
                    }

                    break :pending_symbols &.{if (is_section)
                        .{ .section = section.header.size_of_raw_data }
                    else
                        .{ .static = symbol.value }};
                },
            },
            .WEAK_EXTERNAL => switch (symbol.section_number) {
                .UNDEFINED => {
                    if (symbol.value != 0)
                        return diags.failParse(
                            path,
                            "invalid value {d} for weak external symbol 0x{x}",
                            .{ symbol.value, symbol_i },
                        );

                    var weak_external: std.coff.WeakExternalDefinition = undefined;
                    @memcpy(std.mem.asBytes(&weak_external)[0..symbol_size], aux_symbols[0..symbol_size]);
                    if (target_endian != native_endian)
                        std.mem.byteSwapAllFields(std.coff.WeakExternalDefinition, &weak_external);

                    if (weak_external.tag_index >= header.number_of_symbols)
                        return diags.failParse(
                            path,
                            "invalid tag_index 0x{x} for weak external symbol 0x{x}",
                            .{ weak_external.tag_index, symbol_i },
                        );

                    break :pending_symbols switch (weak_external.flag) {
                        else => |flag| &.{
                            .{ .weak_external = weak_external.tag_index },
                            .{ .weak_external_aux = WeakExternalStrat.fromFlag(flag) },
                        },
                        _ => return diags.failParse(
                            path,
                            "encountered unknown weak external characteristic 0x{x} for symbol 0x{x}",
                            .{ weak_external.flag, symbol_i },
                        ),
                    };
                },
                else => |sn| return diags.failParse(
                    path,
                    "invalid section number {d} for weak external symbol 0x{x}",
                    .{ sn, symbol_i },
                ),
            },
            .EXTERNAL => switch (section_number) {
                .UNDEFINED,
                .ABSOLUTE,
                => &.{.{ .external = symbol.value }},
                .DEBUG => return diags.failParse(
                    path,
                    "unexpected external symbol 0x{x} in DEBUG section: '{s}'",
                    .{ symbol_i, name },
                ),
                else => &.{.{ .external = symbol.value }},
            },
            .FILE => {
                if (!std.mem.eql(u8, name, ".file"))
                    return diags.failParse(
                        path,
                        "unexpected symbol name '{s}' for file symbol 0x{x}",
                        .{ name, symbol_i },
                    );

                var file: std.coff.FileDefinition = undefined;
                @memcpy(std.mem.asBytes(&file)[0..symbol_size], aux_symbols[0..symbol_size]);

                input.source_name = (try coff.getOrPutString(file.getFileName())).toOptional();
                break :pending_symbols &.{};
            },
            else => |storage_class| return diags.failParse(
                path,
                "TODO handle storage class {t} for symbol 0x{x}",
                .{ storage_class, symbol_i },
            ),
        };

        for (values, 0..) |value, i| {
            if (section_number == .ABSOLUTE)
                num_included_symbols += 1;

            switch (value) {
                .section => {},
                .static,
                .external,
                .weak_external,
                => {
                    num_global_symbols += 1;
                    if (section_number.hasIndex()) {
                        const section = &sections[section_number.toIndex()];
                        section.num_symbols += 1;
                        if (section.header.flags.LNK_COMDAT and section.comdat_psi == .none)
                            section.comdat_psi = psi;
                    }
                },
                .weak_external_aux => {},
            }

            const symbol_name = coff.getOrPutStringAssumeCapacity(name);
            pending_symbols.putAssumeCapacity(symbol_i + @as(u32, @intCast(i)), .{
                .name = symbol_name,
                .value = value,
                .section_number = section_number,
                .si = .null,
                .weak_external_psi = .none,
            });
        }
    }

    try coff.globals.ensureUnusedCapacity(gpa, num_global_symbols);
    for (sections) |*section| {
        if (section.header.flags.LNK_INFO) {
            if (std.mem.eql(u8, &section.header.name, ".drectve")) {
                // Arguments can be longer than any fixed buffer (MinGW's libc++ objects carry
                // `-exclude-symbols:` arguments of several hundred bytes): read the section whole.
                const directives_len = section.header.size_of_raw_data;
                if (@as(u64, section.header.pointer_to_raw_data) + directives_len > fl.size)
                    return diags.failParse(path, "truncated .drectve section", .{});
                try fr.seekTo(fl.offset + section.header.pointer_to_raw_data);
                const directives = try gpa.alloc(u8, directives_len);
                defer gpa.free(directives);
                r.readSliceAll(directives) catch |err| switch (err) {
                    error.EndOfStream => return diags.failParse(path, "truncated .drectve section", .{}),
                    else => |e| return e,
                };
                var args = std.mem.splitScalar(u8, directives, ' ');
                while (args.next()) |arg| {
                    // Microsoft tools emit 3 space characters into this section even with /Zl
                    if (arg.len == 0) continue;

                    if (std.ascii.startsWithIgnoreCase(arg, "-exclude-symbols:")) {
                        // TODO: When implementing mingw auto-exports (if at all?), track this to not export this symbol
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/include:")) {
                        _ = try coff.globalSymbol(.{ .name = arg["/include:".len..] });
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/alternatename:")) {
                        var split = std.mem.splitScalar(u8, arg["/alternatename:".len..], '=');
                        const orig = split.first();
                        const alt = split.next() orelse
                            return diags.failParse(path, "malformed .drectve argument: '{s}'", .{arg});

                        try coff.ensureManyUnusedStringCapacity(2, orig.len + alt.len + 2);
                        const orig_str = coff.getOrPutStringAssumeCapacity(orig);
                        const alt_str = coff.getOrPutStringAssumeCapacity(alt);
                        const gop = try coff.alternate_names.getOrPut(gpa, orig_str);
                        if (!gop.found_existing) {
                            log.debug("alternateName({s}={s})", .{ orig, alt });
                            gop.value_ptr.* = alt_str;
                        } else if (gop.value_ptr.* != alt_str)
                            return diags.failParse(
                                path,
                                "conflicting /alternatename .drectve arguments: first seen as {s}={s}, now seen as {s}={s}",
                                .{ orig, gop.value_ptr.toSlice(coff), orig, alt },
                            );
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/guardsym:")) {
                        // TODO: https://learn.microsoft.com/en-us/windows/win32/secbp/pe-metadata
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/merge:")) merge: {
                        var split = std.mem.splitScalar(u8, arg["/merge:".len..], '=');
                        const from = split.first();
                        const to = split.next() orelse
                            return diags.failParse(path, "malformed .drectve argument: '{s}'", .{arg});
                        if (to.len > header_name_max_len)
                            return diags.failParse(
                                path,
                                "/merge .drectve target exceeds max length of {d}: '{s}'",
                                .{ header_name_max_len, arg },
                            );
                        if (std.mem.eql(u8, from, to)) break :merge;

                        try coff.ensureManyUnusedStringCapacity(2, from.len + to.len + 2);
                        const from_str = coff.getOrPutStringAssumeCapacity(from);
                        const to_str = coff.getOrPutStringAssumeCapacity(to);

                        {
                            var iter = to_str;
                            while (coff.section_merges.get(iter)) |next_to| {
                                if (next_to == from_str)
                                    return diags.failParse(
                                        path,
                                        "/merge .drectve argument would create a cycle: {s}={s} leads to {s}={s}",
                                        .{ from, to, iter.toSlice(coff), to },
                                    );

                                iter = next_to;
                            }
                        }

                        try coff.section_merges.ensureUnusedCapacity(gpa, 1);
                        const gop = coff.section_merges.getOrPutAssumeCapacity(from_str);
                        if (!gop.found_existing) {
                            coff.synth_prog_node.increaseEstimatedTotalItems(1);
                            gop.value_ptr.* = to_str;
                        } else if (gop.value_ptr.* != to_str)
                            return diags.failParse(
                                path,
                                "conflicting /merge .drectve arguments: first seen as {s}={s}, now seen as {s}={s}",
                                .{ from, gop.value_ptr.toSlice(coff), from, to },
                            );
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/disallowlib:")) {
                        const lib_name = arg["/disallowlib:".len..];
                        // TODO: Track these and issue error in prelink if any match
                        _ = lib_name;
                    } else if (std.ascii.startsWithIgnoreCase(arg, "/defaultlib:")) {
                        const lib_path = arg["/defaultlib:".len..];
                        const trim = std.mem.trim(u8, lib_path, "\"");
                        if (lib_path.len == trim.len or lib_path.len - 2 == trim.len) {
                            if (!comp.config.link_libc or comp.libc_installation == null)
                                return diags.failParse(path, "encountered /DEFAULTLIB .drectve argument when libc was not available: {s}", .{arg});

                            (try coff.pending_default_libs.addOne(gpa)).* = .{
                                .path = try gpa.dupe(u8, lib_path),
                                .ioi = ioi,
                            };
                        } else return diags.failParse(
                            path,
                            "malformed /DEFAULTLIB .drectve argument: `{s}`",
                            .{arg},
                        );
                    } else return diags.failParse(path, "unsupported argument in .drectve section: `{s}`", .{arg});
                }
            }

            section.comdat_result = .skip;
            continue;
        }

        if (section.header.flags.LNK_REMOVE or
            section.header.flags.MEM_DISCARDABLE)
        {
            // TODO: Convert .debug$* sections into PDB
            section.comdat_result = .skip;
            continue;
        }

        section.comdat_result = comdat: switch (section.comdat) {
            .NONE => .include,
            .ASSOCIATIVE => {
                // Associative COMDAT sections have no COMDAT symbol.
                // They are linked if the assocated section is linked.
                var iter = section;
                var iter_sn = iter.comdat_association;
                while (iter.comdat == .ASSOCIATIVE) {
                    iter = &sections[iter_sn.toIndex()];
                    iter_sn = iter.comdat_association;
                    if (iter == section)
                        return diags.failParse(
                            path,
                            "circular COMDAT association loop detected, starting at symbol 0x{x}",
                            .{pending_symbols.keys()[section.psi.unwrap().?]},
                        );
                }

                assert(iter != section);
                break :comdat switch (iter.comdat_result) {
                    .pending => .{ .pending_association = iter_sn },
                    else => |iter_result| iter_result,
                };
            },
            else => |comdat| {
                const psi = section.comdat_psi.unwrap() orelse section.psi.unwrap().?;
                const symbol = &pending_symbols.values()[psi];
                const si = existing: switch (symbol.value) {
                    .weak_external => unreachable,
                    .weak_external_aux => unreachable,
                    .static => break :comdat .include,
                    .section => {
                        assert(section.comdat_psi == .none);
                        if (coff.object_section_table.get(section.name)) |si|
                            break :existing si
                        else if (coff.pseudo_section_table.get(section.name)) |si|
                            break :existing si
                        else if (coff.section_table.get(section.name)) |s|
                            break :existing s.si
                        else
                            break :comdat .include;
                    },
                    .external => {
                        const global_gop = try coff.getOrPutGlobalSymbol(.{
                            .name = symbol.name.toSlice(coff),
                        });

                        // TODO: What if the same symbol is incorrectly defined twice in this obj?
                        //       Would need to mark this global as pending, or notice it later when .ni != none
                        if (!global_gop.found_existing or global_gop.value_ptr.si.get(coff).ni == .none) {
                            symbol.si = global_gop.value_ptr.si;
                            break :comdat .include;
                        }

                        break :existing global_gop.value_ptr.si;
                    },
                };

                const index = pending_symbols.keys()[psi];
                switch (comdat) {
                    .NODUPLICATES => return coff.failMultipleDefinitions(
                        path,
                        member_name,
                        symbol.name,
                        index,
                        si,
                        .duplicate,
                    ),
                    .ANY => {
                        symbol.si = si;
                        break :comdat .skip;
                    },
                    .SAME_SIZE => {
                        // TODO: Verify that this node isn't resized after creation
                        _, const size = si.get(coff).ni.unwrap().?.location(&coff.mf).resolve(&coff.mf);
                        if (size == section.header.size_of_raw_data) {
                            symbol.si = si;
                            break :comdat .skip;
                        }

                        return coff.failMultipleDefinitions(
                            path,
                            member_name,
                            symbol.name,
                            index,
                            si,
                            .{ .size = .{ .a = size, .b = section.header.size_of_raw_data } },
                        );
                    },
                    .EXACT_MATCH => {
                        const sym = si.get(coff);
                        const existing_crc = switch (coff.getNode(sym.ni.unwrap().?)) {
                            .input_section => |isi| isi.inputSection(coff).crc,
                            else => Crc32.hash(sym.ni.unwrap().?.sliceConst(&coff.mf)),
                        };

                        if (existing_crc == section.comdat_crc) {
                            symbol.si = si;
                            break :comdat .skip;
                        }

                        return coff.failMultipleDefinitions(
                            path,
                            member_name,
                            symbol.name,
                            index,
                            si,
                            .{ .crc = .{ .a = existing_crc, .b = section.comdat_crc } },
                        );
                    },
                    .LARGEST => {
                        // TODO: Resize existing .ni and replace with this section's contents
                        // TODO: This will be tricky, what to do about existing InputSection?
                        unreachable;
                    },
                    .NONE, .ASSOCIATIVE, _ => unreachable,
                }
            },
        };
    }

    try coff.flushSectionMerges();

    // Resolve pending associations, create parent sections
    var num_included_sections: u16 = 0;
    var num_included_relocs: usize = 0;
    for (sections) |*section| {
        comdat: switch (section.comdat_result) {
            .pending_association => |root_assoc_sn| {
                const root_result = sections[root_assoc_sn.toIndex()].comdat_result;
                assert(root_result != .pending_association);
                section.comdat_result = root_result;
                continue :comdat root_result;
            },
            .include => {},
            .skip => {
                assert(switch (section.comdat) {
                    .NONE, .ASSOCIATIVE => true,
                    else => if (section.comdat_psi.unwrap()) |psi|
                        pending_symbols.values()[psi].si != .null
                    else
                        pending_symbols.values()[section.psi.unwrap().?].si != .null,
                });
                continue;
            },
            .pending => unreachable,
        }

        // The image has one `.pdata` table, sorted by address, which `flushUnwind` writes.
        const section_name = section.name.toSlice(coff);
        if (std.mem.startsWith(u8, section_name, ".pdata")) {
            section.unwind = header.machine == .AMD64;
            continue;
        }

        num_included_sections += 1;
        num_included_symbols += section.num_symbols;
        num_included_relocs += section.num_relocs;

        const section_alignment: Alignment = .fromByteUnits(section.header.flags.ALIGN.toByteUnits() orelse 1);
        const section_attributes: ObjectSectionAttributes = .fromFlags(section.header.flags);
        section.parent_si = if (coff.packedListIndex(section_name)) |list_index|
            try coff.packedListSection(list_index, section_alignment, section_attributes)
        else
            (try coff.objectSectionMapIndex(section.name, section_alignment, section_attributes)).symbol(coff);
    }

    try coff.nodes.ensureUnusedCapacity(gpa, num_included_sections);
    try coff.relocs.ensureUnusedCapacity(gpa, num_included_relocs);
    try coff.symbols.ensureUnusedCapacity(gpa, num_included_symbols + num_included_sections);
    try coff.input_sections.ensureUnusedCapacity(gpa, num_included_sections);

    for (sections) |*section| {
        if (section.parent_si == .null) continue;

        const alignment: Alignment = .fromByteUnits(section.header.flags.ALIGN.toByteUnits() orelse 1);
        const add_options: MappedFile.Node.AddOptions = .{
            .size = alignment.forward(section.header.size_of_raw_data),
            .alignment = alignment,
            .moved = true,
        };
        const ni = if (coff.packedListIndex(section.name.toSlice(coff))) |list_index|
            try coff.addPackedListEntry(&coff.packed_lists[list_index], section.name, add_options)
        else
            try section.parent_si.node(coff).addFloatingChild(&coff.mf, gpa, add_options);
        coff.nodes.appendAssumeCapacity(.{ .input_section = @fromBackingInt(@intCast(coff.input_sections.items.len)) });

        section.si = coff.addSymbolAssumeCapacity();
        if (section.psi.unwrap()) |psi|
            pending_symbols.values()[psi].si = section.si;

        const sym = section.si.get(coff);
        sym.ni = .wrap(ni);
        sym.section_number = section.parent_si.get(coff).section_number;

        coff.input_sections.addOneAssumeCapacity().* = .{
            .ioi = ioi,
            .si = section.si,
            .file_location = .{
                .offset = fl.offset + section.header.pointer_to_raw_data,
                .size = section.header.size_of_raw_data,
            },
            .first_li = @fromBackingInt(@intCast(coff.input_symbols.items.len)),
            .crc = section.comdat_crc,
            .comdat_si = if (section.comdat_psi.unwrap()) |psi|
                pending_symbols.values()[psi].si
            else
                .null,
        };

        log.debug(
            "addInputSection({s}, 0x{x}) = {d}@{d}",
            .{ section.name.toSlice(coff), section.comdat_crc, section.si, sym.section_number },
        );
        coff.synth_prog_node.increaseEstimatedTotalItems(1);
    }

    for (pending_symbols.values(), pending_symbols.keys(), 0..) |*symbol, index, i| {
        switch (symbol.value) {
            .weak_external_aux => continue,
            else => {},
        }

        defer log.debug("addInputSymbol({s}, 0x{x}@{d}, {t}=0x{x}) = n{d} {d}@{d}", .{
            symbol.name.toSlice(coff),
            index,
            symbol.section_number,
            symbol.value,
            switch (symbol.value) {
                .weak_external_aux => unreachable,
                inline else => |v| v,
            },
            symbol.si.get(coff).ni,
            symbol.si,
            symbol.si.get(coff).section_number,
        });

        const section = switch (symbol.section_number) {
            .UNDEFINED => switch (symbol.value) {
                .section,
                .static,
                .weak_external_aux,
                => unreachable,
                .external => {
                    if (symbol.weak_external_psi.unwrap()) |weak_external_i| {
                        // If the alias itself is an undef external, we need to wait until flushing the weak
                        // external global before creating a global for the alias, as another input could
                        // still provide the weak external.
                        const weak_sym = pending_symbols.values()[weak_external_i].si.get(coff);
                        weak_sym.setValue(.{ .weak_alias_name = symbol.name });
                        weak_sym.flags.weak_external_strat = pending_symbols.values()[weak_external_i + 1].value.weak_external_aux;
                    }

                    // Deferred until referenced by a reloc in this object.
                    // vcruntime.lib defines symbols like this (ie. memcpy_$fo$) that are not referenced
                    continue;
                },
                .weak_external => |alias_index| {
                    const global_gop = try coff.getOrPutGlobalSymbol(.{ .name = symbol.name.toSlice(coff) });
                    symbol.si = global_gop.value_ptr.si;
                    if (!global_gop.found_existing or symbol.si.get(coff).ni == .none) {
                        const sym = symbol.si.get(coff);
                        const alias = pending_symbols.getPtr(alias_index) orelse
                            return diags.failParse(
                                path,
                                "weak external 0x{x} {s}{f} targets unknown symbol index 0x{x}",
                                .{
                                    index,
                                    symbol.name.toSlice(coff),
                                    fmtMemberNameString(member_name),
                                    alias_index,
                                },
                            );

                        if (alias.si == .null and alias_index > index) {
                            // Resolve this once we see alias
                            alias.weak_external_psi = .wrap(@intCast(i));
                        } else {
                            sym.setValue(if (alias.si.unwrap()) |alias_si| .{
                                .weak_alias_si = alias_si,
                            } else .{
                                .weak_alias_name = alias.name,
                            });
                            sym.flags.weak_external_strat = pending_symbols.values()[i + 1].value.weak_external_aux;
                        }
                    }

                    continue;
                },
            },
            .ABSOLUTE => {
                const value = sym: switch (symbol.value) {
                    .static => |value| {
                        symbol.si = coff.addSymbolAssumeCapacity();
                        break :sym value;
                    },
                    .external => |value| {
                        const global_gop = try coff.getOrPutGlobalSymbol(.{ .name = symbol.name.toSlice(coff) });
                        symbol.si = global_gop.value_ptr.si;
                        if (global_gop.found_existing)
                            return coff.failMultipleDefinitions(
                                path,
                                member_name,
                                symbol.name,
                                index,
                                global_gop.value_ptr.si,
                                .none,
                            );
                        break :sym value;
                    },
                    else => unreachable,
                };

                const sym = symbol.si.get(coff);
                sym.rva = value;
                sym.section_number = .ABSOLUTE;
                continue;
            },
            .DEBUG => continue,
            else => |sn| &sections[sn.toIndex()],
        };

        if (section.si == .null)
            continue;

        if (symbol.si == .null) {
            switch (symbol.value) {
                .section => unreachable,
                .static => {
                    symbol.si = coff.addSymbolAssumeCapacity();
                },
                .external => {
                    assert(index != section.comdat_psi.unwrap());
                    const global_gop = try coff.getOrPutGlobalSymbol(.{ .name = symbol.name.toSlice(coff) });
                    symbol.si = global_gop.value_ptr.si;

                    const sym = symbol.si.get(coff);
                    if (global_gop.found_existing and sym.ni != .none)
                        return coff.failMultipleDefinitions(
                            path,
                            member_name,
                            symbol.name,
                            index,
                            global_gop.value_ptr.si,
                            .none,
                        );
                },
                .weak_external,
                .weak_external_aux,
                => unreachable,
            }

            if (section.comdat_psi.unwrap() == @as(u32, @intCast(i)))
                coff.getNode(section.si.get(coff).ni.unwrap().?).input_section.inputSection(coff).comdat_si = symbol.si;
        }

        if (symbol.weak_external_psi.unwrap()) |weak_external_i| {
            assert(symbol.si != .null);
            const weak_sym = pending_symbols.values()[weak_external_i].si.get(coff);
            weak_sym.setValue(.{ .weak_alias_si = symbol.si });
            weak_sym.flags.weak_external_strat = pending_symbols.values()[weak_external_i + 1].value.weak_external_aux;
        }

        if (section.si != symbol.si) {
            const sym = symbol.si.get(coff);
            assert(sym.ni == .none);
            sym.ni = section.si.get(coff).ni;
            switch (symbol.value) {
                .section => |v| sym.setExtra(.{ .size = v }),
                .static => |v| sym.setValue(.{ .node_offset = v }),
                .external => |v| switch (symbol.section_number) {
                    .UNDEFINED, .ABSOLUTE, .DEBUG => unreachable,
                    else => sym.setValue(.{ .node_offset = v }),
                },
                .weak_external,
                .weak_external_aux,
                => unreachable,
            }

            sym.section_number = section.si.get(coff).section_number;
        }
    }

    for (sections) |section| {
        if (section.si == .null) continue;

        const loc_sym = section.si.get(coff);
        assert(loc_sym.loc_relocs == .none);
        loc_sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));

        if (section.num_relocs == 0) continue;

        try fr.seekTo(fl.offset + section.relocs_offset);
        for (0..section.num_relocs) |reloc_i| {
            var reloc: std.coff.Relocation = undefined;
            @memcpy(std.mem.asBytes(&reloc)[0..relocation_size], try r.take(relocation_size));
            if (target_endian != native_endian)
                std.mem.byteSwapAllFields(std.coff.Relocation, &reloc);

            const symbol = pending_symbols.getPtr(reloc.symbol_table_index) orelse
                return diags.failParse(
                    path,
                    "relocation 0x{x} in section '{s}' of {f}{f} targets invalid symbol index 0x{x}",
                    .{
                        reloc_i,
                        section.name.toSlice(coff),
                        path.fmtEscapeString(),
                        fmtMemberNameString(member_name),
                        reloc.symbol_table_index,
                    },
                );

            if (symbol.si == .null) {
                assert(symbol.section_number == .UNDEFINED);
                switch (symbol.value) {
                    .external => |size| {
                        const global_gop = try coff.getOrPutGlobalSymbol(.{ .name = symbol.name.toSlice(coff) });
                        symbol.si = global_gop.value_ptr.si;
                        if (!global_gop.found_existing or symbol.si.get(coff).ni == .none) {
                            const sym = symbol.si.get(coff);
                            sym.setExtra(.{ .size = @max(sym.size(), size) });
                        }
                    },
                    else => unreachable,
                }
            }

            assert(symbol.si != .null);
            try coff.addReloc(
                section.si,
                reloc.virtual_address - section.header.virtual_address,
                symbol.si,
                .pending,
                .{ .u16 = reloc.type },
            );
        }
    }

    // An x64 `.pdata` section is read into `coff.unwind`, which `flushUnwind` sorts with the
    // entries of Zig functions into the image's one table. Each entry is three image-relative
    // addresses (begin, end and UNWIND_INFO) that relocations fill in.
    for (sections) |section| {
        if (!section.unwind) continue;
        const entry_size = 12;
        const data = try gpa.alloc(u8, section.header.size_of_raw_data);
        defer gpa.free(data);
        try fr.seekTo(fl.offset + section.header.pointer_to_raw_data);
        try r.readSliceAll(data);
        const refs = try gpa.alloc(?Unwind.Ref, data.len / 4);
        defer gpa.free(refs);
        @memset(refs, null);

        try fr.seekTo(fl.offset + section.relocs_offset);
        for (0..section.num_relocs) |reloc_i| {
            var reloc: std.coff.Relocation = undefined;
            @memcpy(std.mem.asBytes(&reloc)[0..relocation_size], try r.take(relocation_size));
            if (target_endian != native_endian)
                std.mem.byteSwapAllFields(std.coff.Relocation, &reloc);
            const offset = reloc.virtual_address -% section.header.virtual_address;
            if (reloc.type != @backingInt(std.coff.IMAGE.REL.AMD64.ADDR32NB) or
                offset % 4 != 0 or offset / 4 >= refs.len)
                return diags.failParse(path, "unexpected relocation 0x{x} in section '{s}' of {f}{f}", .{
                    reloc_i,
                    section.name.toSlice(coff),
                    path.fmtEscapeString(),
                    fmtMemberNameString(member_name),
                });
            const symbol = pending_symbols.getPtr(reloc.symbol_table_index) orelse continue;
            if (symbol.si == .null) continue;
            refs[offset / 4] = .{
                .si = symbol.si,
                .addend = std.mem.readInt(u32, data[offset..][0..4], target_endian),
            };
        }

        try coff.unwind.objects.ensureUnusedCapacity(gpa, data.len / entry_size);
        for (0..data.len / entry_size) |entry_i| {
            const entry_refs = refs[entry_i * 3 ..][0..3];
            coff.unwind.objects.appendAssumeCapacity(.{
                entry_refs[0] orelse continue,
                entry_refs[1] orelse continue,
                entry_refs[2] orelse continue,
            });
        }
    }

    // Set up contiguous symbol ranges in `input_symbols` for both symbols we just created,
    // and symbols that were previously created as undefined, but we just defined.
    const SortContext = struct {
        v: []const PendingSymbol,

        pub fn lessThan(ctx: @This(), a_index: usize, b_index: usize) bool {
            const lhs = &ctx.v[a_index];
            const rhs = &ctx.v[b_index];
            if (lhs.section_number == rhs.section_number)
                return @backingInt(lhs.si) < @backingInt(rhs.si);
            return @backingInt(lhs.section_number) < @backingInt(rhs.section_number);
        }
    };

    pending_symbols.sortUnstable(SortContext{ .v = pending_symbols.values() });

    try coff.input_symbols.ensureUnusedCapacity(gpa, num_included_symbols + num_included_sections);
    var prev_sn: Symbol.SectionNumber = .DEBUG;
    var include_section = false;
    for (pending_symbols.values()) |symbol| {
        // The symbol may have not been included, or it's an undefined external / aux
        if (symbol.si == .null or symbol.si.get(coff).ni == .none) continue;

        if (prev_sn != symbol.section_number) {
            prev_sn = symbol.section_number;
            if (symbol.section_number.hasIndex()) {
                const section = &sections[symbol.section_number.toIndex()];
                include_section = section.comdat_result == .include;
                if (include_section) {
                    const isi = coff.getNode(section.si.get(coff).ni.unwrap().?).input_section;
                    isi.inputSection(coff).first_li = @fromBackingInt(@intCast(coff.input_symbols.items.len));
                }
            }
        }

        if (include_section) {
            assert(coff.getNode(symbol.si.get(coff).ni.unwrap().?) == .input_section);
            symbol.si.get(coff).setExtra(.{ .isli = @fromBackingInt(@intCast(coff.input_symbols.items.len)) });
            coff.input_symbols.addOneAssumeCapacity().* = .{
                .si = symbol.si,
                .name = symbol.name,
            };
        }
    }
}

fn failMultipleDefinitions(
    coff: *Coff,
    path: std.Build.Cache.Path,
    member_name: ?[]const u8,
    name: String,
    index: u32,
    existing_si: Symbol.Index,
    comdat_reason: union(enum) {
        none: void,
        duplicate: void,
        size: struct { a: u64, b: u64 },
        crc: struct { a: u32, b: u32 },
    },
) error{ AlreadyReported, OutOfMemory } {
    const num_notes: usize = 2 + @as(usize, @intFromBool(comdat_reason != .none));
    var err = try coff.base.comp.link_diags.addErrorWithNotes(num_notes);
    try err.addMsg("multiple definitions of '{s}'", .{name.toSlice(coff)});

    switch (coff.getNode(existing_si.get(coff).ni.unwrap().?)) {
        .input_section => |isi| {
            const other_ioi = isi.input(coff);
            err.addNote("first seen in input '{f}{f}'", .{
                other_ioi.path(coff).fmtEscapeString(),
                fmtMemberNameString(other_ioi.memberName(coff)),
            });
        },
        .nav, .uav => err.addNote("first seen in module '{s}'", .{
            coff.base.comp.zcu.?.root_mod.fully_qualified_name,
        }),
        else => unreachable,
    }

    err.addNote("defined again in input '{f}{f}' (0x{x}))", .{ path, fmtMemberNameString(member_name), index });
    switch (comdat_reason) {
        .none => {},
        .duplicate => err.addNote("COMDAT rule requires no duplicates", .{}),
        .size => |s| err.addNote(
            "COMDAT rule require duplicates to have the same size ({d} vs {d})",
            .{ s.a, s.b },
        ),
        .crc => |s| err.addNote(
            "COMDAT rule require duplicates to have the same CRC (0x{x} vs 0x{x})",
            .{ s.a, s.b },
        ),
    }

    return error.AlreadyReported;
}

const ArchiveMemberHeader = struct {
    name: []const u8,
    size: u34,
};

/// Return value lifetime is that of `header`
fn parseArchiveMemberHeader(
    diags: *link.Diags,
    path: std.Build.Cache.Path,
    header: *const std.coff.ArchiveMemberHeader,
    opt_longnames: ?[]const u8,
) !ArchiveMemberHeader {
    return parseArchiveMemberHeaderInner(header, opt_longnames) catch |err| switch (err) {
        error.BadName => return diags.failParse(path, "malformed member name: '{s}'", .{&header.name}),
        error.BadSize => return diags.failParse(path, "malformed member size: '{s}'", .{&header.size}),
        error.BadEndOfHeader => return diags.failParse(path, "end of header was invalid", .{}),
        error.NoLongNames => return diags.failParse(path, "long name used without longnames member", .{}),
    };
}

fn parseArchiveMemberHeaderInner(
    header: *const std.coff.ArchiveMemberHeader,
    opt_longnames: ?[]const u8,
) !ArchiveMemberHeader {
    const name = try header.parseName(opt_longnames);
    const size = header.parseSize() catch return error.BadSize;

    if (!std.mem.eql(u8, &header.end_of_header, std.coff.archive_end_of_header))
        return error.BadEndOfHeader;

    return .{
        .name = name,
        .size = size,
    };
}

fn loadArchive(coff: *Coff, path: std.Build.Cache.Path, fr: *Io.File.Reader) LoadInputError!void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const diags = &comp.link_diags;
    const r = &fr.interface;
    const target_endian = coff.targetEndian();

    log.debug("loadArchive({f})", .{path.fmtEscapeString()});

    const signature = try r.take(std.coff.archive_signature.len);
    if (!std.mem.eql(u8, signature, std.coff.archive_signature))
        return diags.failParse(path, "bad signature", .{});

    var opt_expected_kind: ?std.coff.ArchiveMemberHeader.Kind = .first_linker;
    var opt_longnames: ?[]const u8 = null;
    defer if (opt_longnames) |l| gpa.free(l);

    var members: std.ArrayList(ArchiveMemberSlot) = .empty;
    var symbol_member_indices: std.ArrayList(u32) = .empty;
    var dlltool_imports: std.ArrayList(struct { member: *InputArchive.Member, head_symbol: String }) = .empty;
    defer dlltool_imports.deinit(gpa);

    const iai: InputArchive.Index = @fromBackingInt(@intCast(coff.input_archives.items.len));
    (try coff.input_archives.addOne(gpa)).* = .{
        .path = path,
    };

    const first_iami = coff.input_archive_members.items.len;
    const first_iamsi = coff.input_archive_symbols.items.len;
    const first_symbol_indices_index = coff.input_archive_symbol_indices.count();

    errdefer {
        for (coff.input_archive_symbol_indices.values()) |*v| {
            if (@backingInt(v.last) < first_iamsi) continue;
            if (@backingInt(v.first) >= first_iamsi) continue;

            var iter = v.first;
            v.last = while (iter != v.last) {
                const sym = &coff.input_archive_symbols.items[@backingInt(iter)];
                if (@backingInt(sym.next) >= first_iamsi) {
                    sym.next = iter;
                    break iter;
                }

                iter = sym.next;
            } else unreachable;
        }

        // New entries in this map will only have pointed to iamsi we also just added
        coff.input_archive_symbol_indices.shrinkRetainingCapacity(first_symbol_indices_index);
        coff.input_archive_symbols.shrinkRetainingCapacity(first_iamsi);
        coff.input_archive_members.shrinkRetainingCapacity(first_iami);
        _ = coff.input_archives.pop();
    }

    defer members.deinit(gpa);
    defer symbol_member_indices.deinit(gpa);
    var first_linker_start: u64 = 0;
    var first_linker_end: u64 = 0;
    var gnu = false;

    var pos = fr.logicalPos();
    const size = try fr.getSize();
    while (pos < size) : (pos = fr.logicalPos()) {
        if ((pos & 1) != 0) try r.discardAll(1);
        const header_pos = fr.logicalPos();
        const header = try r.takeStruct(std.coff.ArchiveMemberHeader, target_endian);
        const res = try parseArchiveMemberHeader(diags, path, &header, opt_longnames);

        const member_end = fr.logicalPos() + res.size;
        if (member_end > size)
            return diags.failParse(path, "out-of-bounds length 0x{x} in member '{s}'", .{ res.size, res.name });

        log.debug("loadArchiveMember({s})", .{res.name});

        if (opt_expected_kind) |expected_kind| switch (expected_kind) {
            .first_linker => {
                if (!std.mem.eql(u8, res.name, "/"))
                    return diags.failParse(path, "expected first linker member, found '{s}'", .{res.name});

                first_linker_start = fr.logicalPos();
                first_linker_end = member_end;
                try fr.seekTo(member_end);
                opt_expected_kind = .second_linker;
                continue;
            },
            .second_linker => {
                if (!std.mem.eql(u8, res.name, "/")) {
                    // A GNU archive (MinGW's and Rust's `ar`) has no second linker member: the first
                    // is its symbol table, a big-endian count, then a member offset for each symbol.
                    try fr.seekTo(first_linker_start);
                    const num_symbols = try r.takeInt(u32, .big);
                    if (first_linker_start + 4 + @as(u64, num_symbols) * @sizeOf(u32) > first_linker_end)
                        return diags.failParse(path, "invalid symbol count 0x{x} in first linker member", .{num_symbols});

                    var slots: std.AutoHashMapUnmanaged(u32, u32) = .empty;
                    defer slots.deinit(gpa);
                    try symbol_member_indices.ensureTotalCapacity(gpa, num_symbols);
                    for (0..num_symbols) |_| {
                        const offset = try r.takeInt(u32, .big);
                        const slot = try slots.getOrPut(gpa, offset);
                        if (!slot.found_existing) {
                            slot.value_ptr.* = @intCast(members.items.len);
                            try members.append(gpa, .{ .offset = offset, .iami = null });
                        }
                        symbol_member_indices.appendAssumeCapacity(slot.value_ptr.*);
                    }
                    try coff.loadArchiveSymbols(path, fr, iai, first_linker_end, members.items, symbol_member_indices.items);
                    gnu = true;

                    // This member is the longnames member or the first object: read it as such.
                    try fr.seekTo(header_pos);
                    opt_expected_kind = .longnames;
                    continue;
                }

                const num_members = try r.takeInt(u32, target_endian);
                pos = fr.logicalPos();
                if (pos + num_members * @sizeOf(u32) > member_end)
                    return diags.failParse(path, "invalid member count 0x{x} in second linker member", .{num_members});

                try members.ensureTotalCapacity(gpa, num_members);
                for (0..num_members) |_|
                    members.addOneAssumeCapacity().* = .{
                        .offset = try r.takeInt(u32, target_endian),
                        .iami = null,
                    };

                const num_symbols = try r.takeInt(u32, target_endian);
                pos = fr.logicalPos();
                if (pos + num_symbols * @sizeOf(u16) > member_end)
                    return diags.failParse(path, "invalid symbol count 0x{x} in second linker member", .{num_symbols});

                try symbol_member_indices.ensureTotalCapacity(gpa, num_symbols);
                for (0..num_symbols) |_|
                    symbol_member_indices.addOneAssumeCapacity().* = (try r.takeInt(u16, target_endian)) - 1;

                try coff.loadArchiveSymbols(path, fr, iai, member_end, members.items, symbol_member_indices.items);

                try fr.seekTo(member_end);
                opt_expected_kind = .longnames;
                continue;
            },
            .longnames => {
                // This member is optional
                if (std.mem.eql(u8, res.name, "//")) {
                    const longnames = try r.readAlloc(gpa, @intCast(res.size));
                    // A GNU archive ends each long name with "/\n" rather than a zero.
                    if (gnu) for (1..longnames.len) |i| {
                        if (longnames[i - 1] == '/' and longnames[i] == '\n') longnames[i - 1] = 0;
                    };
                    opt_longnames = longnames;
                }

                opt_expected_kind = null;
                break;
            },
            else => unreachable,
        };
    }

    if (opt_expected_kind) |expected_kind| switch (expected_kind) {
        .first_linker => return diags.failParse(path, "missing first linker member", .{}),
        .second_linker => return diags.failParse(path, "missing second linker member", .{}),
        else => {},
    };

    // Validate / read names and sizes of all the referenced members, enumerate imports
    for (coff.input_archive_members.items[first_iami..]) |*member| {
        try fr.seekTo(member.content.object.offset);

        const header = try r.takeStruct(std.coff.ArchiveMemberHeader, target_endian);
        const res = try parseArchiveMemberHeader(diags, path, &header, opt_longnames);

        try coff.ensureUnusedStringCapacity(res.name.len);
        member.name = coff.getOrPutStringAssumeCapacity(res.name);

        const member_sig = try r.peek(4);
        const machine: std.coff.IMAGE.FILE.MACHINE =
            @fromBackingInt(@intCast(std.mem.readInt(u16, member_sig[0..2], target_endian)));
        const sig = std.mem.readInt(u16, member_sig[2..4], target_endian);

        log.debug("verifyArchiveMember({s}) = 0x{x}+{x}", .{
            res.name,
            member.content.object.offset,
            res.size,
        });

        const expected_machine = comp.root_mod.resolved_target.result.toCoffMachine();
        if (machine == std.coff.IMAGE.FILE.MACHINE.UNKNOWN and sig == 0xffff) {
            const import_header = try r.takeStruct(std.coff.ImportHeader, target_endian);
            const strings = r.take(import_header.size_of_data) catch |err| switch (err) {
                error.EndOfStream => return diags.failParse(path, "invalid data size in import header '{s}'", .{res.name}),
                else => |e| return e,
            };

            var split = std.mem.splitScalar(u8, strings, 0);
            const symbol_name = split.next() orelse
                return diags.failParse(path, "invalid symbol name string in import header '{s}'", .{res.name});
            var lib_name = split.next() orelse
                return diags.failParse(path, "invalid dll name string in import header '{s}' ('{s}')", .{ res.name, symbol_name });
            // With NAME_EXPORTAS a third string is the name the DLL exports.
            const export_name: ?[]const u8 = if (import_header.types.name_type == .NAME_EXPORTAS) name: {
                const name = split.next() orelse "";
                if (name.len == 0)
                    return diags.failParse(path, "missing export name string in import header '{s}' ('{s}')", .{ res.name, symbol_name });
                break :name name;
            } else null;

            if (import_header.machine != expected_machine)
                return diags.failParse(path, "machine mismatch in import header '{s}' ('{s}'): expected {t}, found {t}", .{
                    res.name,
                    symbol_name,
                    expected_machine,
                    machine,
                });

            const ext = ".dll";
            if (!std.mem.endsWith(u8, lib_name, ext))
                return diags.failParse(
                    path,
                    "unexpected extension for import '{s} ('{s}'): '{s}'",
                    .{ res.name, symbol_name, lib_name },
                );

            lib_name = lib_name[0 .. lib_name.len - ext.len];
            log.debug("verifyArchiveImportHeader({s}, {s}, {s}) = {t} ({t})", .{
                res.name,
                symbol_name,
                lib_name,
                import_header.types.type,
                import_header.types.name_type,
            });

            try coff.ensureManyUnusedStringCapacity(3, strings.len - ext.len);
            member.content = .{
                .import = .{
                    .symbol_name = coff.getOrPutStringAssumeCapacity(symbol_name),
                    .lib_name = coff.getOrPutStringAssumeCapacity(lib_name),
                    .export_name = if (export_name) |name| coff.getOrPutStringAssumeCapacity(name).toOptional() else .none,
                    .import_ordinal_hint = import_header.hint,
                    .type = import_header.types.type,
                    .name_type = import_header.types.name_type,
                },
            };
        } else {
            member.content.object.size = res.size;
            // Microsoft's CRT contains members that set .UNKNOWN but do have undef symbols
            if (machine != expected_machine and machine != .UNKNOWN) {
                return diags.failParse(path, "machine mismatch in member header '{s}': expected {t}, found {t}", .{
                    res.name,
                    expected_machine,
                    machine,
                });
            }

            // GNU dlltool writes each import as a small object of `.idata$N` sections: read it
            // as the import it stands for, so its DLL joins the image's own import table.
            if (machine == expected_machine and res.size <= max_dlltool_member_size) {
                const bytes = try r.readAlloc(gpa, @intCast(res.size));
                defer gpa.free(bytes);
                const object = SmallObject.init(bytes) orelse continue;
                const import = object.dlltoolImport() orelse continue;
                try coff.ensureManyUnusedStringCapacity(3, import.symbol_name.len +
                    import.head_symbol.len + if (import.export_name) |n| n.len else 0);
                member.content = .{
                    .import = .{
                        .symbol_name = coff.getOrPutStringAssumeCapacity(import.symbol_name),
                        .lib_name = undefined,
                        .export_name = if (import.export_name) |n| coff.getOrPutStringAssumeCapacity(n).toOptional() else .none,
                        .import_ordinal_hint = import.ordinal_hint,
                        .type = if (import.code) .CODE else .DATA,
                        .name_type = if (import.export_name != null) .NAME_EXPORTAS else .ORDINAL,
                    },
                };
                try dlltool_imports.append(gpa, .{
                    .member = member,
                    .head_symbol = coff.getOrPutStringAssumeCapacity(import.head_symbol),
                });
            }
        }
    }

    // Each dlltool import names its DLL through two more members: its head's import directory
    // entry points at a symbol that the DLL's tail member defines, on the DLL's name.
    var lib_names: std.AutoHashMapUnmanaged(String, String) = .empty;
    defer lib_names.deinit(gpa);
    for (dlltool_imports.items) |import| {
        const lib_name = try lib_names.getOrPut(gpa, import.head_symbol);
        if (!lib_name.found_existing) {
            const iname = try coff.dlltoolMemberString(path, fr, iai, import.head_symbol, .head);
            defer gpa.free(iname);
            const dll = try coff.dlltoolMemberString(path, fr, iai, try coff.getOrPutString(iname), .tail);
            defer gpa.free(dll);
            const ext = ".dll";
            if (!std.ascii.endsWithIgnoreCase(dll, ext))
                return diags.failParse(path, "unexpected extension for dlltool import '{s}': '{s}'", .{
                    import.member.name.toSlice(coff),
                    dll,
                });
            lib_name.value_ptr.* = try coff.getOrPutString(dll[0 .. dll.len - ext.len]);
        }
        import.member.content.import.lib_name = lib_name.value_ptr.*;
    }
}

/// The largest member read to find out whether it is a dlltool import; theirs are a few hundred
/// bytes, and compilers' objects are rarely this small.
const max_dlltool_member_size = 4096;

/// Reads the object that defines `symbol` in archive `iai`: for `.head`, the symbol the import
/// directory entry there names its DLL by; for `.tail`, the string `symbol` labels. The caller
/// frees the result.
fn dlltoolMemberString(
    coff: *Coff,
    path: std.Build.Cache.Path,
    fr: *Io.File.Reader,
    iai: InputArchive.Index,
    symbol: String,
    kind: enum { head, tail },
) LoadInputError![]u8 {
    const gpa = coff.base.comp.gpa;
    const diags = &coff.base.comp.link_diags;
    const r = &fr.interface;
    const list = coff.input_archive_symbol_indices.get(symbol) orelse
        return diags.failParse(path, "no member defines dlltool symbol '{s}'", .{symbol.toSlice(coff)});
    const member = coff.input_archive_symbols.items[@backingInt(list.first)].iami.member(coff);
    if (member.iai != iai or member.content != .object or member.content.object.size > max_dlltool_member_size)
        return diags.failParse(path, "dlltool symbol '{s}' is not in a dlltool member", .{symbol.toSlice(coff)});

    try fr.seekTo(member.content.object.offset + @sizeOf(std.coff.ArchiveMemberHeader));
    const bytes = try r.readAlloc(gpa, @intCast(member.content.object.size));
    defer gpa.free(bytes);
    const found = found: {
        const object = SmallObject.init(bytes) orelse break :found null;
        break :found switch (kind) {
            .head => object.dlltoolHeadName(),
            .tail => object.definedString(symbol.toSlice(coff)),
        };
    } orelse return diags.failParse(path, "malformed dlltool member '{s}'", .{member.name.toSlice(coff)});
    return gpa.dupe(u8, found);
}

/// A COFF object in memory, read only as far as recognizing dlltool's members needs. Every offset
/// is checked: an archive can come from anywhere.
const SmallObject = struct {
    bytes: []const u8,
    section_table: []const u8,
    symbol_table: []const u8,
    strings: []const u8,

    const section_size = 40;
    const symbol_size = 18;
    const relocation_size = 10;

    fn init(bytes: []const u8) ?SmallObject {
        if (bytes.len < 20) return null;
        const num_sections = std.mem.readInt(u16, bytes[2..4], .little);
        const symbol_table_offset = std.mem.readInt(u32, bytes[8..12], .little);
        const num_symbols = std.mem.readInt(u32, bytes[12..16], .little);
        const sections_start = 20 + @as(usize, std.mem.readInt(u16, bytes[16..18], .little));
        const sections_end = sections_start + @as(usize, num_sections) * section_size;
        const symbols_end = @as(u64, symbol_table_offset) + @as(u64, num_symbols) * symbol_size;
        if (sections_end > bytes.len or symbols_end + 4 > bytes.len) return null;
        const strings_size = std.mem.readInt(u32, bytes[@intCast(symbols_end)..][0..4], .little);
        if (strings_size < 4 or symbols_end + strings_size > bytes.len) return null;
        return .{
            .bytes = bytes,
            .section_table = bytes[sections_start..sections_end],
            .symbol_table = bytes[symbol_table_offset..@intCast(symbols_end)],
            .strings = bytes[@intCast(symbols_end)..][0..strings_size],
        };
    }

    fn section(o: SmallObject, index: usize) []const u8 {
        return o.section_table[index * section_size ..][0..section_size];
    }

    /// The 0-based index of the section with this short name.
    fn sectionIndex(o: SmallObject, name: []const u8) ?usize {
        for (0..o.section_table.len / section_size) |i| {
            if (std.mem.eql(u8, std.mem.sliceTo(o.section(i)[0..8], 0), name)) return i;
        }
        return null;
    }

    fn sectionData(o: SmallObject, index: usize) ?[]const u8 {
        const header = o.section(index);
        const size = std.mem.readInt(u32, header[16..20], .little);
        const offset = std.mem.readInt(u32, header[20..24], .little);
        if (@as(u64, offset) + size > o.bytes.len) return null;
        return o.bytes[offset..][0..size];
    }

    fn relocations(o: SmallObject, index: usize) ?[]const u8 {
        const header = o.section(index);
        const offset = std.mem.readInt(u32, header[24..28], .little);
        const count = std.mem.readInt(u16, header[32..34], .little);
        if (@as(u64, offset) + @as(u64, count) * relocation_size > o.bytes.len) return null;
        return o.bytes[offset..][0 .. @as(usize, count) * relocation_size];
    }

    const SymbolEntry = struct {
        name: []const u8,
        value: u32,
        /// 1-based; 0 is undefined, and below 0 absolute or debug.
        section: i16,
        external: bool,
    };

    fn symbol(o: SmallObject, index: u32) ?SymbolEntry {
        if (@as(u64, index) * symbol_size + symbol_size > o.symbol_table.len) return null;
        const entry = o.symbol_table[index * symbol_size ..][0..symbol_size];
        const name = if (std.mem.readInt(u32, entry[0..4], .little) == 0) name: {
            const offset = std.mem.readInt(u32, entry[4..8], .little);
            if (offset < 4 or offset >= o.strings.len) return null;
            break :name std.mem.sliceTo(o.strings[offset..], 0);
        } else std.mem.sliceTo(entry[0..8], 0);
        return .{
            .name = name,
            .value = std.mem.readInt(u32, entry[8..12], .little),
            .section = std.mem.readInt(i16, entry[12..14], .little),
            .external = entry[16] == @backingInt(std.coff.StorageClass.EXTERNAL),
        };
    }

    /// Calls each symbol in turn, skipping auxiliary records.
    fn symbolIterator(o: SmallObject) SymbolIterator {
        return .{ .object = o, .index = 0 };
    }

    const SymbolIterator = struct {
        object: SmallObject,
        index: u32,

        fn next(it: *SymbolIterator) ?SymbolEntry {
            const sym = it.object.symbol(it.index) orelse return null;
            it.index += 1 + it.object.symbol_table[it.index * symbol_size + 17];
            return sym;
        }
    };

    /// The symbol a relocation at `offset` in section `index` points at.
    fn relocationTarget(o: SmallObject, index: usize, offset: u32) ?SymbolEntry {
        const relocs = o.relocations(index) orelse return null;
        var i: usize = 0;
        while (i < relocs.len) : (i += relocation_size) {
            if (std.mem.readInt(u32, relocs[i..][0..4], .little) == offset)
                return o.symbol(std.mem.readInt(u32, relocs[i + 4 ..][0..4], .little));
        }
        return null;
    }

    const DlltoolImport = struct {
        /// Without its `__imp_` prefix.
        symbol_name: []const u8,
        /// The name the DLL exports, or null for an import by ordinal.
        export_name: ?[]const u8,
        ordinal_hint: u16,
        code: bool,
        /// The symbol of the archive's head member, which leads to the DLL's name.
        head_symbol: []const u8,
    };

    /// A dlltool import: a `__imp_` symbol on its `.idata$5` entry, which points at a hint and
    /// name in `.idata$6` or holds an ordinal, and an `.idata$7` that points at the head member.
    fn dlltoolImport(o: SmallObject) ?DlltoolImport {
        const iat = o.sectionIndex(".idata$5") orelse return null;
        const name_link = o.sectionIndex(".idata$7") orelse return null;
        _ = o.sectionIndex(".idata$4") orelse return null;

        var imp_name: ?[]const u8 = null;
        var it = o.symbolIterator();
        while (it.next()) |sym| {
            if (sym.external and sym.section == iat + 1 and sym.value == 0 and
                std.mem.startsWith(u8, sym.name, "__imp_")) imp_name = sym.name;
        }
        const symbol_name = (imp_name orelse return null)["__imp_".len..];

        // A function's import also defines the symbol itself, on a jump through its entry.
        var code = false;
        it = o.symbolIterator();
        while (it.next()) |sym| {
            if (!sym.external or sym.section < 1 or !std.mem.eql(u8, sym.name, symbol_name)) continue;
            if (sym.section > o.section_table.len / section_size) return null;
            const flags = std.mem.readInt(u32, o.section(@intCast(sym.section - 1))[36..40], .little);
            code = flags & 0x20 != 0; // IMAGE_SCN_CNT_CODE
        }

        const head = o.relocationTarget(name_link, 0) orelse return null;
        if (head.external == false or head.section != 0) return null;

        const entry = o.sectionData(iat) orelse return null;
        if (entry.len < 8) return null;
        if (o.relocationTarget(iat, 0)) |hint_name| {
            if (hint_name.section < 1 or hint_name.section > o.section_table.len / section_size) return null;
            const data = o.sectionData(@intCast(hint_name.section - 1)) orelse return null;
            const offset = @as(u64, hint_name.value) + std.mem.readInt(u32, entry[0..4], .little);
            if (offset + 3 > data.len) return null;
            const name = std.mem.sliceTo(data[@intCast(offset + 2)..], 0);
            if (name.len == 0 or offset + 2 + name.len >= data.len) return null;
            return .{
                .symbol_name = symbol_name,
                .export_name = name,
                .ordinal_hint = std.mem.readInt(u16, data[@intCast(offset)..][0..2], .little),
                .code = code,
                .head_symbol = head.name,
            };
        }
        const value = std.mem.readInt(u64, entry[0..8], .little);
        if (value >> 63 == 0) return null;
        return .{
            .symbol_name = symbol_name,
            .export_name = null,
            .ordinal_hint = @truncate(value),
            .code = code,
            .head_symbol = head.name,
        };
    }

    /// The symbol a head member's import directory entry names its DLL by (the entry's name RVA).
    fn dlltoolHeadName(o: SmallObject) ?[]const u8 {
        const directory = o.sectionIndex(".idata$2") orelse return null;
        const name = o.relocationTarget(directory, 12) orelse return null;
        return if (name.external and name.section == 0) name.name else null;
    }

    /// The zero-terminated string that the defined symbol `name` labels.
    fn definedString(o: SmallObject, name: []const u8) ?[]const u8 {
        var it = o.symbolIterator();
        while (it.next()) |sym| {
            if (!sym.external or sym.section < 1 or !std.mem.eql(u8, sym.name, name)) continue;
            if (sym.section > o.section_table.len / section_size) return null;
            const data = o.sectionData(@intCast(sym.section - 1)) orelse return null;
            if (sym.value >= data.len) return null;
            const string = std.mem.sliceTo(data[sym.value..], 0);
            return if (string.len < data.len - sym.value) string else null;
        }
        return null;
    }
};

/// A member of an archive that its symbol table names, and its loaded index once a symbol needs it.
const ArchiveMemberSlot = struct {
    offset: u32,
    iami: ?InputArchive.Member.Index,
};

/// Reads the symbol names that follow an archive's symbol table, the `i`th naming the member in
/// `members[symbol_member_indices[i]]`, and records each symbol as one the archive defines.
fn loadArchiveSymbols(
    coff: *Coff,
    path: std.Build.Cache.Path,
    fr: *Io.File.Reader,
    iai: InputArchive.Index,
    member_end: u64,
    members: []ArchiveMemberSlot,
    symbol_member_indices: []const u32,
) LoadInputError!void {
    const gpa = coff.base.comp.gpa;
    const diags = &coff.base.comp.link_diags;
    const r = &fr.interface;
    const num_members: u32 = @intCast(members.len);
    const num_symbols: u32 = @intCast(symbol_member_indices.len);

    var pos = fr.logicalPos();
    try coff.ensureManyUnusedStringCapacity(num_symbols, @intCast(member_end - pos));
    try coff.input_archive_members.ensureUnusedCapacity(gpa, num_members);
    try coff.input_archive_symbols.ensureUnusedCapacity(gpa, num_symbols);
    try coff.input_archive_symbol_indices.ensureUnusedCapacity(gpa, num_symbols);

    var symbol_i: u32 = 0;
    while (pos < member_end and symbol_i < num_symbols) : ({
        pos = fr.logicalPos();
        symbol_i += 1;
    }) {
        const name = if (r.takeDelimiter(0) catch |err| switch (err) {
            error.StreamTooLong => null,
            else => |e| return e,
        }) |n| n else return diags.failParse(path, "unterminated string found in linker member", .{});

        const string = coff.getOrPutStringAssumeCapacity(name);
        const iamsi: InputArchive.Member.Symbol.Index = @fromBackingInt(@intCast(coff.input_archive_symbols.items.len));
        const symbol_gop = coff.input_archive_symbol_indices.getOrPutAssumeCapacity(string);
        if (!symbol_gop.found_existing) {
            symbol_gop.value_ptr.* = .{
                .first = iamsi,
                .last = iamsi,
            };
        } else {
            coff.input_archive_symbols.items[@backingInt(symbol_gop.value_ptr.last)].next = iamsi;
            symbol_gop.value_ptr.last = iamsi;
        }

        const slot = symbol_member_indices[symbol_i];
        if (slot >= members.len)
            return diags.failParse(path, "invalid member index {d} in linker member", .{slot + 1});
        const iami = members[slot].iami orelse iami: {
            const iami: InputArchive.Member.Index = @fromBackingInt(@intCast(coff.input_archive_members.items.len));
            const member_offset = members[slot].offset;
            coff.input_archive_members.addOneAssumeCapacity().* = .{
                .iai = iai,
                .name = undefined,
                .content = .{
                    .object = .{
                        .offset = member_offset,
                        .size = undefined,
                    },
                },
                .flags = .{
                    .is_loaded = false,
                },
            };

            members[slot].iami = iami;
            break :iami iami;
        };

        log.debug("loadArchiveMemberSymbol({s}) = ({d}, {d}, {d})", .{ name, iai, iami, iamsi });

        coff.input_archive_symbols.addOneAssumeCapacity().* = .{
            .iami = iami,
            .next = iamsi,
        };
    }

    if (symbol_i != num_symbols)
        return diags.failParse(
            path,
            " expected {d} entries in linker member string table, but found {d}",
            .{ num_symbols, symbol_i },
        );
}

fn loadRes(coff: *Coff, path: std.Build.Cache.Path, fr: *Io.File.Reader) LoadInputError!void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const diags = &comp.link_diags;
    const r = &fr.interface;

    log.debug("loadRes({f})", .{path.fmtEscapeString()});

    _ = gpa;
    _ = diags;
    _ = r;
}

fn loadDll(coff: *Coff, path: std.Build.Cache.Path, fr: *Io.File.Reader) LoadInputError!void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const diags = &comp.link_diags;
    const r = &fr.interface;

    log.debug("loadDll({f})", .{path.fmtEscapeString()});

    _ = gpa;
    _ = diags;
    _ = r;
}

pub fn prelink(coff: *Coff, prog_node: std.Progress.Node) link.Error!void {
    const sub_prog_node = prog_node.start("COFF Prelink", 0);
    defer sub_prog_node.end();

    const base = coff.base;
    const comp = base.comp;

    log.debug("prelink()", .{});

    if (coff.pending_default_libs.items.len > 0) {
        // Libs provided by /DEFAULTLIB arguments in objects are searched after all other inputs
        const gpa = comp.gpa;
        const arena = comp.arena;
        const target = &comp.root_mod.resolved_target.result;

        defer {
            for (coff.pending_default_libs.items) |l| gpa.free(l.path);
            coff.pending_default_libs.clearAndFree(gpa);
        }

        assert(comp.config.link_libc);
        const libc_installation = comp.libc_installation.?;
        const all_paths: [3]?[]const u8 = .{
            libc_installation.crt_dir,
            libc_installation.msvc_lib_dir,
            libc_installation.kernel32_lib_dir,
        };
        const search_paths = all_paths[0..if (target.abi == .msvc or target.abi == .itanium) 3 else 1];
        lib: for (coff.pending_default_libs.items) |lib| {
            if (!std.mem.eql(u8, std.fs.path.extension(lib.path), ".lib"))
                return comp.link_diags.failParse(
                    lib.ioi.path(coff),
                    "/DEFAULTLIB library '{s}' had unexpected extension",
                    .{lib.path},
                );

            log.debug("loadDefaultLib({s}, {f})", .{ lib.path, lib.ioi.path(coff) });
            for (search_paths) |opt_path| if (opt_path) |search_path| {
                const lib_path = try Path.initCwd(search_path).join(arena, lib.path);
                const archive = link.openObject(comp.io, lib_path, false, false) catch |err| switch (err) {
                    error.FileNotFound => {
                        arena.free(lib_path.sub_path);
                        continue;
                    },
                    else => |e| return comp.link_diags.failParse(
                        lib.ioi.path(coff),
                        "error opening /DEFAULTLIB library '{s}': {t}",
                        .{ lib.path, e },
                    ),
                };
                errdefer archive.file.close(comp.io);

                coff.loadInput(.{ .archive = archive }) catch |err| switch (err) {
                    else => |e| return comp.link_diags.failParse(
                        lib.ioi.path(coff),
                        "error loading /DEFAULTLIB library '{s}': {t}",
                        .{ lib.path, e },
                    ),
                };

                break :lib;
            };

            return comp.link_diags.failParse(
                lib.ioi.path(coff),
                "/DEFAULTLIB library '{s}' was not found",
                .{lib.path},
            );
        }
    }

    coff.inputs_complete = true;
    if (comp.zcu == null)
        coff.exports_complete = true;
}

pub fn updateNav(coff: *Coff, pt: Zcu.PerThread, nav_index: InternPool.Nav.Index) link.Error!void {
    coff.updateNavInner(pt, nav_index) catch |err| switch (err) {
        error.MappedFileIo => return coff.base.cgFail(
            nav_index,
            "linker failed to update variable: {t}",
            .{coff.mf.io_err.?},
        ),
        else => |e| return e,
    };
}
fn updateNavInner(coff: *Coff, pt: Zcu.PerThread, nav_index: InternPool.Nav.Index) !void {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;
    const ip = &zcu.intern_pool;

    const nav = ip.getNav(nav_index);
    if (ip.indexToKey(nav.resolved.?.value) == .@"extern") {
        if (coff.dwarf) |*dwarf| {
            const extern_si = try coff.navSymbol(zcu, nav_index);
            var debug_wip_nav = try dwarf.initWipNav(pt, nav_index, @fromBackingInt(@backingInt(extern_si)));
            defer debug_wip_nav.deinit();
            dwarf.finishWipNav(pt, nav_index, &debug_wip_nav) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled, error.AlreadyReported => |e| return e,
                else => |e| return coff.base.cgFail(nav_index, "failed to finish dwarf nav: {t}", .{e}),
            };
        }
        return;
    }
    if (!Type.fromInterned(nav.resolved.?.type).hasRuntimeBits(zcu)) {
        if (coff.dwarf) |*dwarf| try dwarf.updateComptimeNav(pt, nav_index);
        return;
    }

    const nmi = try coff.navMapIndex(zcu, nav_index);
    const si = nmi.symbol(coff);
    log.debug("updateNav({f}) = {d}", .{ nav.fqn.fmt(ip), si });
    const ni = ni: {
        switch (si.get(coff).ni) {
            .none => {
                const sec_si = try coff.navSection(zcu, nav.resolved.?);
                try coff.nodes.ensureUnusedCapacity(gpa, 1);
                if (!isImage(coff)) try coff.symbol_table.symbols.ensureUnusedCapacity(gpa, 1);
                const ni = try sec_si.node(coff).addFloatingChild(&coff.mf, gpa, .{
                    .alignment = .fromIp(zcu.navAlignment(nav_index)),
                    .moved = true,
                });
                coff.nodes.appendAssumeCapacity(.{ .nav = nmi });
                const sym = si.get(coff);
                sym.ni = .wrap(ni);
                sym.section_number = sec_si.get(coff).section_number;
            },
            else => {
                si.deleteLocationRelocs(coff);
                // The type may need a larger alignment than when this node was created.
                try coff.realignNode(si.get(coff).ni.unwrap().?, .fromIp(zcu.navAlignment(nav_index)));
            },
        }
        const sym = si.get(coff);
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        if (!isImage(coff) and sym.target_relocs != .none)
            try coff.pendingSymbolTableEntry(si);

        break :ni sym.ni.unwrap().?;
    };

    var debug_wip_nav = if (coff.dwarf) |*dwarf|
        try dwarf.initWipNav(pt, nav_index, @fromBackingInt(@backingInt(si)))
    else
        null;
    defer if (debug_wip_nav) |*wip_nav| wip_nav.deinit();

    const size: u32 = size: {
        var nw: MappedFile.Node.Writer = undefined;
        ni.writer(&coff.mf, gpa, &nw);
        defer nw.deinit();
        codegen.generateSymbol(
            &coff.base,
            pt,
            .fromInterned(nav.resolved.?.value),
            &nw.interface,
            .{ .atom_index = @fromBackingInt(@intCast(@backingInt(si))) },
        ) catch |err| switch (err) {
            error.WriteFailed => return nw.err.?,
            else => |e| return e,
        };
        const size: u32 = @intCast(nw.interface.end);
        si.setSize(coff, size);
        try si.applyLocationRelocs(coff);
        break :size size;
    };

    if (nav.resolved.?.@"linksection".unwrap()) |_| {
        try ni.resizeLeaf(&coff.mf, gpa, size);
    } else try coff.trimNode(ni, size);

    if (debug_wip_nav) |*wip_nav| coff.dwarf.?.finishWipNav(pt, nav_index, wip_nav) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled, error.AlreadyReported => |e| return e,
        else => |e| return coff.base.cgFail(nav_index, "failed to finish dwarf nav: {t}", .{e}),
    };
}

pub fn lowerUav(
    coff: *Coff,
    pt: Zcu.PerThread,
    uav_val: InternPool.Index,
    uav_align: InternPool.Alignment,
) link.Error!link.File.SymbolId {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;

    try coff.pending_uavs.ensureUnusedCapacity(gpa, 1);
    const umi = try coff.uavMapIndex(uav_val);
    const si = umi.symbol(coff);
    const need_update: bool = update: {
        const existing_ni = si.get(coff).ni.unwrap() orelse break :update true;
        // Whoever refers to this UAV was analyzed again in this update. The value is still the same,
        // but if the layout of a type in it changed, its bytes are not.
        const generation = &coff.uav_generations.items[@backingInt(umi)];
        if (generation.* != zcu.link_generation) {
            generation.* = zcu.link_generation;
            if (LayoutUses.canChangeValue(zcu, Value.fromInterned(uav_val).typeOf(zcu))) break :update true;
        }
        break :update Alignment.compare(.fromIp(uav_align), .gt, existing_ni.alignment(&coff.mf));
    };
    if (need_update) {
        const gop = coff.pending_uavs.getOrPutAssumeCapacity(umi);
        if (gop.found_existing) {
            gop.value_ptr.alignment = gop.value_ptr.alignment.max(uav_align);
        } else {
            gop.value_ptr.* = .{
                .alignment = uav_align,
            };
            coff.const_prog_node.increaseEstimatedTotalItems(1);
        }
    }
    return @fromBackingInt(@intCast(@backingInt(si)));
}

pub fn updateFunc(
    coff: *Coff,
    pt: Zcu.PerThread,
    func_index: InternPool.Index,
    mir: *const codegen.AnyMir,
) link.Error!void {
    coff.updateFuncInner(pt, func_index, mir) catch |err| switch (err) {
        else => |e| return e,
        error.MappedFileIo => return coff.base.cgFail(
            pt.zcu.funcInfo(func_index).owner_nav,
            "linker failed to update function: {t}",
            .{coff.mf.io_err.?},
        ),
    };
}
fn updateFuncInner(
    coff: *Coff,
    pt: Zcu.PerThread,
    func_index: InternPool.Index,
    mir: *const codegen.AnyMir,
) !void {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;
    const ip = &zcu.intern_pool;
    const func = zcu.funcInfo(func_index);
    const nav = ip.getNav(func.owner_nav);

    const nmi = try coff.navMapIndex(zcu, func.owner_nav);
    const si = nmi.symbol(coff);
    log.debug("updateFunc({f}) = {d}", .{ nav.fqn.fmt(ip), si });
    const ni = ni: {
        switch (si.get(coff).ni) {
            .none => {
                const sec_si = try coff.navSection(zcu, nav.resolved.?);
                try coff.nodes.ensureUnusedCapacity(gpa, 1);
                if (!isImage(coff)) try coff.symbol_table.symbols.ensureUnusedCapacity(gpa, 1);
                const mod = zcu.navFileScope(func.owner_nav).mod.?;
                const target = &mod.resolved_target.result;
                const ni = try sec_si.node(coff).addFloatingChild(&coff.mf, gpa, .{
                    .alignment = switch (nav.resolved.?.@"align") {
                        .none => switch (mod.optimize_mode) {
                            .debug,
                            .safe,
                            .fast,
                            => .fromIp(target_util.defaultFunctionAlignment(target)),
                            .small => .fromIp(target_util.minFunctionAlignment(target)),
                        },
                        else => |a| .fromIp(a.maxStrict(target_util.minFunctionAlignment(target))),
                    },
                    .moved = true,
                });
                coff.nodes.appendAssumeCapacity(.{ .nav = nmi });
                const sym = si.get(coff);
                sym.ni = .wrap(ni);
                sym.section_number = sec_si.get(coff).section_number;
            },
            else => si.deleteLocationRelocs(coff),
        }
        const sym = si.get(coff);
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        if (!isImage(coff) and sym.target_relocs != .none)
            try coff.pendingSymbolTableEntry(si);
        break :ni sym.ni.unwrap().?;
    };

    var debug_wip_nav = if (coff.dwarf) |*dwarf|
        try dwarf.initWipNav(pt, func.owner_nav, @fromBackingInt(@backingInt(si)))
    else
        null;
    defer if (debug_wip_nav) |*wip_nav| wip_nav.deinit();

    const code_size: u32 = code_size: {
        var nw: MappedFile.Node.Writer = undefined;
        ni.writer(&coff.mf, gpa, &nw);
        defer nw.deinit();
        codegen.emitFunction(
            &coff.base,
            pt,
            func_index,
            @fromBackingInt(@intCast(@backingInt(si))),
            mir,
            &nw.interface,
            if (debug_wip_nav) |*wip_nav| .{ .dwarf = wip_nav } else .none,
        ) catch |err| switch (err) {
            error.WriteFailed => return nw.err.?,
            else => |e| return e,
        };
        const code_size: u32 = @intCast(nw.interface.end);
        si.setSize(coff, code_size);
        try si.applyLocationRelocs(coff);
        break :code_size code_size;
    };
    try coff.trimNode(ni, code_size);

    if (debug_wip_nav) |*wip_nav| coff.dwarf.?.finishWipNavFunc(pt, func.owner_nav, code_size, wip_nav) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled, error.AlreadyReported => |e| return e,
        else => |e| return coff.base.cgFail(func.owner_nav, "failed to finish dwarf function: {t}", .{e}),
    };
}

/// A node's writer grows it a quarter at a time, and the room left over stayed in the file as
/// zeros. Once its content is final, a node of an image gives back what that content does not
/// use; an incremental link keeps it for the next update.
fn trimNode(coff: *Coff, ni: MappedFile.Node.Index, size: u64) !void {
    if (coff.base.comp.config.incremental or !coff.isImage()) return;
    if (ni.first(&coff.mf) != .none) return;
    const trimmed = ni.alignment(&coff.mf).forward(size);
    _, const node_size = ni.location(&coff.mf).resolve(&coff.mf);
    if (trimmed == 0 or trimmed >= node_size) return;
    try ni.resizeLeaf(&coff.mf, coff.base.comp.gpa, trimmed);
}

pub fn updateErrorData(coff: *Coff, pt: Zcu.PerThread) !void {
    coff.flushLazy(pt, .{
        .kind = .const_data,
        .index = @intCast(coff.lazy.getPtr(.const_data).map.getIndex(.anyerror_type) orelse return),
    }) catch |err| switch (err) {
        else => |e| return e,
        error.MappedFileIo => return coff.base.comp.link_diags.fail(
            "updateErrorData failed: {t}",
            .{coff.mf.io_err.?},
        ),
    };
}

fn flushImplib(
    coff: *Coff,
    implib_file: []const u8,
) !void {
    // Emitting implibs is only valid for images

    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const io = comp.io;

    const image_name = std.mem.sliceTo(
        coff.export_table.ni.slice(&coff.mf)[@sizeOf(std.coff.ExportDirectoryTable)..],
        0,
    );
    const machine_type = coff.targetLoad(&coff.headerPtr().machine);
    const members = members: {
        const def_arena: std.heap.ArenaAllocator = .init(gpa);
        var def: ModuleDefinition = .{
            .name = image_name,
            .arena = def_arena,
            .type = .mingw,
        };
        defer def.deinit();

        try def.exports.ensureUnusedCapacity(
            def.arena.allocator(),
            coff.export_table.entries.count(),
        );

        const name_table_slice = coff.export_table.name_table_ni.slice(&coff.mf);
        for (coff.export_table.entries.values(), 0..) |entry, ord| {
            const name = name_table_slice[entry.name_index..][0..entry.name_len];
            const section_number = entry.si.get(coff).section_number;
            const import_type: std.coff.ImportType = switch (section_number.symbol(coff)) {
                .data, .rdata => .DATA,
                .text => .CODE,
                else => return comp.link_diags.fail(
                    "unsupported section for export '{s}': {s}",
                    .{ name, &section_number.header(coff).name },
                ),
            };

            def.exports.appendAssumeCapacity(.{
                .name = name,
                .mangled_symbol_name = null,
                .ext_name = null,
                .import_name = null,
                .export_as = null,
                .no_name = false,
                .ordinal = @intCast(ord),
                .type = import_type,
                .private = false,
            });
        }

        def.fixupForImportLibraryGeneration(machine_type);
        break :members try implib.getMembers(gpa, def, machine_type);
    };
    defer members.deinit();

    const lib_sub_path = try std.fs.path.join(gpa, &.{
        std.fs.path.dirname(coff.base.emit.sub_path) orelse "",
        implib_file,
    });
    defer gpa.free(lib_sub_path);

    const lib_final_file = try coff.base.emit.root_dir.handle.createFile(io, lib_sub_path, .{ .truncate = true });
    defer lib_final_file.close(io);
    var buffer: [1024]u8 = undefined;
    var file_writer = lib_final_file.writer(io, &buffer);
    try implib.writeCoffArchive(gpa, &file_writer.interface, members);
    try file_writer.interface.flush();
}

fn reportUndefs(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const max_notes = 4;

    var undef_indices: std.ArrayList(u32) = .empty;
    for (coff.relocs.items, 0..) |reloc, reloc_i| {
        if (reloc.flags.free) continue;
        const target_sym = reloc.target.get(coff);
        switch (target_sym.ni) {
            .none => {
                assert(target_sym.gmi != .none);
                if (target_sym.section_number == .ABSOLUTE) continue;
                (try undef_indices.addOne(gpa)).* = @intCast(reloc_i);
            },
            else => continue,
        }
    }

    if (undef_indices.items.len == 0) return;

    const undefLessThan = struct {
        fn lessThan(ctx: *const Coff, lhs: u32, rhs: u32) bool {
            const reloc_l = &ctx.relocs.items[lhs];
            const reloc_r = &ctx.relocs.items[rhs];
            if (reloc_l.target == reloc_r.target)
                return @backingInt(reloc_l.loc) < @backingInt(reloc_r.loc)
            else
                return @backingInt(reloc_l.target) < @backingInt(reloc_r.target);
        }
    }.lessThan;

    std.mem.sortUnstable(u32, undef_indices.items, coff, undefLessThan);

    var start_i: usize = 0;
    var num_unique_references: usize = 1;
    for (0..undef_indices.items.len) |i| {
        const target = coff.relocs.items[undef_indices.items[start_i]].target;
        if (i == undef_indices.items.len - 1 or target != coff.relocs.items[undef_indices.items[i + 1]].target) {
            defer {
                start_i = i + 1;
                num_unique_references = 1;
            }

            const num_full_notes = @min(max_notes, num_unique_references);
            var err = try comp.link_diags.addErrorWithNotes(
                num_full_notes + @intFromBool(num_unique_references > max_notes),
            );
            const target_sym = target.get(coff);
            try err.addMsg("undefined symbol: {s}", .{target_sym.gmi.name(coff).toSlice(coff)});

            // TODO: If lib_name is set, show the user

            var prev_loc_si: Symbol.Index = .null;
            for (undef_indices.items[start_i .. i + 1]) |reference_i| {
                if (err.note_slot == num_full_notes) break;

                const reloc = &coff.relocs.items[reference_i];
                const loc_si = reloc.loc;
                if (loc_si == prev_loc_si) continue;
                defer prev_loc_si = loc_si;

                const loc_sym = loc_si.get(coff);

                // TODO: Make this a helper for anything that needs to report "referenced by" notes
                switch (coff.getNode(loc_sym.ni.unwrap().?)) {
                    .data_directories => {
                        const dir: std.coff.IMAGE.DIRECTORY_ENTRY =
                            @fromBackingInt(@intCast(reloc.offset / @sizeOf(std.coff.ImageDataDirectory)));
                        err.addNote("referenced by data directory entry: {t}", .{dir});
                    },
                    .optional_header => err.addNote("referenced by optional header field", .{}),
                    .input_section => |isi| {
                        const other_ioi = isi.input(coff);
                        if (loc_sym.gmi == .none) {
                            const section = isi.inputSection(coff);
                            const section_name = coff.getNode(loc_sym.ni.unwrap().?.parent(&coff.mf).unwrap().?)
                                .object_section.name(coff).toSlice(coff);

                            if (section.comdat_si != .null) {
                                const comdat_sym = section.comdat_si.get(coff);
                                const comdat_name = if (comdat_sym.gmi != .none)
                                    comdat_sym.gmi.name(coff).toSlice(coff)
                                else
                                    comdat_sym.extra.isli.name(coff).toSlice(coff);

                                err.addNote("referenced by input COMDAT section '{s}={s}' '{f}{f}'", .{
                                    section_name,
                                    comdat_name,
                                    other_ioi.path(coff).fmtEscapeString(),
                                    fmtMemberNameString(other_ioi.memberName(coff)),
                                });
                            } else {
                                err.addNote("referenced by input section '{s}' '{f}{f}'", .{
                                    section_name,
                                    other_ioi.path(coff).fmtEscapeString(),
                                    fmtMemberNameString(other_ioi.memberName(coff)),
                                });
                            }
                        } else {
                            err.addNote("referenced by input symbol '{s}' from '{f}{f}'", .{
                                loc_sym.gmi.name(coff).toSlice(coff),
                                other_ioi.path(coff).fmtEscapeString(),
                                fmtMemberNameString(other_ioi.memberName(coff)),
                            });
                        }
                    },
                    .import_thunk => |gmi| err.addNote("referenced by import thunk for '{s}'", .{
                        gmi.name(coff).toSlice(coff),
                    }),
                    inline .nav,
                    .uav,
                    .lazy_code,
                    .lazy_const_data,
                    => |val, tag| {
                        err.addNote("referenced by '{f}'", .{
                            format: switch (tag) {
                                .nav => {
                                    const ip = &comp.zcu.?.intern_pool;
                                    break :format ip.getNav(val.navIndex(coff)).fqn.fmt(ip);
                                },
                                .uav => Value.fromInterned(val.uavValue(coff)).fmtValue(.{
                                    .zcu = coff.base.comp.zcu.?,
                                    .tid = tid,
                                }),
                                inline .lazy_code, .lazy_const_data => Type.fromInterned(val.lazySymbol(coff).ty).fmt(.{
                                    .zcu = coff.base.comp.zcu.?,
                                    .tid = tid,
                                }),
                                else => unreachable,
                            },
                        });
                    },
                    else => unreachable,
                }
            }

            if (num_unique_references > max_notes)
                err.addNote("referenced {d} more times", .{num_unique_references - max_notes});
        } else if (i != start_i and
            coff.relocs.items[undef_indices.items[i - 1]].loc != coff.relocs.items[undef_indices.items[i]].loc)
        {
            num_unique_references += 1;
        }
    }

    return error.AlreadyReported;
}

pub fn flush(
    coff: *Coff,
    arena: std.mem.Allocator,
    tid: Zcu.PerThread.Id,
    prog_node: std.Progress.Node,
) link.Error!void {
    _ = arena;
    const sub_prog_node = prog_node.start("COFF Flush", 0);
    defer sub_prog_node.end();

    const comp = coff.base.comp;

    if (coff.dwarf) |*dwarf| {
        const active = comp.zcu.?.activate(tid);
        defer active.deactivate();
        dwarf.flush(active.pt) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.AlreadyReported => |e| return e,
            else => |e| return comp.link_diags.fail("failed to flush dwarf module: {t}", .{e}),
        };
    }

    while (try coff.resolve(tid)) {}
    while (try coff.idle(tid)) {}

    // This has to occur after all other flushMoved / flushResized have resolved,
    // but it will also generate one more set of resizes and moves.
    if (coff.symbol_table.pending_shrink) {
        coff.symbol_table.pending_shrink = false;

        const number_of_symbols = coff.targetLoad(&coff.headerPtr().number_of_symbols);
        coff.symbol_table.ni.resizeLeaf(
            &coff.mf,
            comp.gpa,
            number_of_symbols * std.coff.Symbol.sizeOf(),
        ) catch |err| switch (err) {
            else => |e| return e,
            error.MappedFileIo => return comp.link_diags.fail(
                "linker failed to compact symbol table: {t}",
                .{coff.mf.io_err.?},
            ),
        };
    }
    while (try coff.idle(tid)) {}

    if (coff.isImage()) {
        const packed_image = !comp.config.incremental;
        if (packed_image) coff.compactSections(tid) catch |err| switch (err) {
            else => |e| return e,
            error.MappedFileIo => return comp.link_diags.fail(
                "linker failed to pack the sections: {t}",
                .{coff.mf.io_err.?},
            ),
        };
        coff.flushUnwind(tid) catch |err| switch (err) {
            else => |e| return e,
            error.MappedFileIo => return comp.link_diags.fail(
                "linker failed to write the unwind tables: {t}",
                .{coff.mf.io_err.?},
            ),
        };
        try coff.flushDwarf(tid);
        try coff.reportUndefs(tid);
        if (packed_image) coff.compactFile(tid) catch |err| switch (err) {
            else => |e| return e,
            error.MappedFileIo => return comp.link_diags.fail(
                "linker failed to pack the file: {t}",
                .{coff.mf.io_err.?},
            ),
        };
        // While it is linked an image takes several times what it holds once packed. So this is known only now,
        // and until now an address may have been cut off.
        _, const file_size = Node.known.file.location(&coff.mf).resolve(&coff.mf);
        if (file_size > std.math.maxInt(u32)) return comp.link_diags.fail(
            "the image takes {Bi:.2} in the file, more than an address in it reaches",
            .{file_size},
        );
        const image_size: u64 = coff.optionalHeaderField(.size_of_image);
        if (image_size > max_image_size) return comp.link_diags.fail(
            "the image takes {Bi:.2} in memory, and Windows loads at most {Bi:.0}",
            .{ image_size, @as(u64, max_image_size) },
        );
    }

    if (comp.emit_implib) |implib_file|
        coff.flushImplib(implib_file) catch |err|
            return comp.link_diags.fail("flushing implib '{s}' failed: {t}", .{ implib_file, err });

    coff.mf.flush() catch |err| switch (err) {
        error.Canceled => |e| return e,
        else => |e| return comp.link_diags.fail("flush write failed: {t}", .{e}),
    };

    if (coff.options.enable_link_snapshots)
        coff.dumpStderr(tid) catch |err|
            return comp.link_diags.fail("dumping link snapshot failed: {t}", .{err});
}

/// Runs a single "resolution" task.
/// These are tasks that need to modify the node structure in some way.
/// They must run in a defined order with respect to linker tasks.
fn resolve(coff: *Coff, tid: Zcu.PerThread.Id) !bool {
    const comp = coff.base.comp;
    task: {
        while (coff.section_merge_pending_index < coff.section_merges.count()) {
            defer coff.section_merge_pending_index += 1;
            const sub_prog_node = coff.synth_prog_node.start(
                coff.section_merges.keys()[coff.section_merge_pending_index].toSlice(coff),
                0,
            );
            defer sub_prog_node.end();
            coff.flushSectionMerge(coff.section_merge_pending_index) catch |err| switch (err) {
                //error.OutOfMemory => |e| return e,
                else => |e| return comp.link_diags.fail(
                    "linker failed to merge section {s} into {s}: {t}",
                    .{
                        coff.section_merges.keys()[coff.section_merge_pending_index].toSlice(coff),
                        coff.section_merges.values()[coff.section_merge_pending_index].toSlice(coff),
                        e,
                    },
                ),
            };
            break :task;
        }
        while (coff.pending_uavs.pop()) |pending_uav| {
            const sub_prog_node = coff.idleProgNode(tid, coff.const_prog_node, .{ .uav = pending_uav.key });
            defer sub_prog_node.end();
            coff.flushUav(
                .{ .zcu = comp.zcu.?, .tid = tid },
                pending_uav.key,
                pending_uav.value.alignment,
            ) catch |err| switch (err) {
                else => |e| return e,
                error.MappedFileIo => return comp.link_diags.fail(
                    "linker failed to lower constant: {t}",
                    .{coff.mf.io_err.?},
                ),
            };
            break :task;
        }
        if (coff.pending_input) |pending_iami| {
            const name_slice = pending_iami.member(coff).name.toSlice(coff);
            const sub_prog_node = coff.input_prog_node.start(
                name_slice,
                0,
            );
            defer sub_prog_node.end();
            coff.pending_input = null;
            coff.flushInputMember(pending_iami) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => |e| return comp.link_diags.fail(
                    "linker failed to load archive member '{f}{f}': {t}",
                    .{
                        pending_iami.member(coff).iai.path(coff),
                        fmtMemberNameString(name_slice),
                        e,
                    },
                ),
            };
            break :task;
        }
        if (coff.exports_complete and coff.global_pending_index < coff.globals.count()) {
            const gmi: Node.GlobalMapIndex = .wrap(coff.global_pending_index);
            const sub_prog_node = coff.synth_prog_node.start(
                gmi.name(coff).toSlice(coff),
                0,
            );
            defer sub_prog_node.end();
            if (coff.flushGlobal(gmi) catch |err| switch (err) {
                else => |e| return e,
                error.MappedFileIo => return comp.link_diags.fail(
                    "linker failed to lower constant: {t}",
                    .{coff.mf.io_err.?},
                ),
            }) coff.global_pending_index += 1;
            break :task;
        }
        if (coff.exports_complete and coff.pending_special_symbol != .none) {
            coff.pending_special_symbol = coff.flushSpecialSymbol(coff.pending_special_symbol) catch |err|
                switch (err) {
                    error.OutOfMemory => |e| return e,
                    else => |e| return comp.link_diags.fail(
                        "linker failed to flush special symbols: {t}",
                        .{e},
                    ),
                };
            break :task;
        }
        const pending_lazy: ?Node.LazyMapRef = coff.pending_lazy.pop() orelse new: {
            var lazy_it = coff.lazy.iterator();
            while (lazy_it.next()) |lazy| if (lazy.value.pending_index < lazy.value.map.count()) {
                defer lazy.value.pending_index += 1;
                break :new .{ .kind = lazy.key, .index = lazy.value.pending_index };
            };
            break :new null;
        };
        if (pending_lazy) |lmr| {
            const pt: Zcu.PerThread = .{ .zcu = comp.zcu.?, .tid = tid };
            const kind = switch (lmr.kind) {
                .code => "code",
                .const_data => "data",
            };
            var name: [std.Progress.Node.max_name_len]u8 = undefined;
            const sub_prog_node = coff.synth_prog_node.start(
                std.fmt.bufPrint(&name, "lazy {s} for {f}", .{
                    kind,
                    Type.fromInterned(lmr.lazySymbol(coff).ty).fmt(pt),
                }) catch &name,
                0,
            );
            defer sub_prog_node.end();
            coff.flushLazy(pt, lmr) catch |err| switch (err) {
                else => |e| return e,
                error.MappedFileIo => return comp.link_diags.fail(
                    "linker failed to lower lazy {s}: {t}",
                    .{ kind, coff.mf.io_err.? },
                ),
            };
            break :task;
        }
        if (coff.symbol_table.pending_symbol_index < coff.symbol_table.symbols.count()) {
            defer coff.symbol_table.pending_symbol_index += 1;
            const si = coff.symbol_table.symbols.keys()[coff.symbol_table.pending_symbol_index];
            const sym = si.get(coff);
            const sub_prog_node = coff.idleProgNode(
                tid,
                coff.symbol_prog_node,
                if (sym.ni.unwrap()) |sym_ni|
                    coff.getNode(sym_ni)
                else
                    .{ .import_thunk = sym.gmi },
            );
            defer sub_prog_node.end();
            coff.flushSymbolTableEntry(
                coff.symbol_table.pending_symbol_index,
                .{ .zcu = comp.zcu.?, .tid = tid },
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => |e| return comp.link_diags.fail(
                    "linker failed to flush symbol table entry: {t}",
                    .{e},
                ),
            };
            break :task;
        }
    }

    if (coff.section_merge_pending_index < coff.section_merges.count()) return true;
    if (coff.pending_uavs.count() > 0) return true;
    if (coff.pending_lazy.items.len > 0) return true;
    if (coff.pending_input != null) return true;
    if (coff.exports_complete and coff.globals.count() > coff.global_pending_index) return true;
    assert(!coff.exports_complete or coff.inputs_complete);
    if (coff.exports_complete and coff.pending_special_symbol != .none) return true;
    for (&coff.lazy.values) |lazy| if (lazy.map.count() > lazy.pending_index) return true;
    if (coff.symbol_table.pending_symbol_index < coff.symbol_table.symbols.count()) return true;
    return false;
}

pub fn idle(coff: *Coff, tid: Zcu.PerThread.Id) !bool {
    // Idle tasks should not modify create / modify nodes, otherwise the output is not reproducible.
    coff.mf.nodes_lock.lock();
    defer coff.mf.nodes_lock.unlock();

    const comp = coff.base.comp;
    task: {
        // TODO: Idle task for flushing obj into lib
        if (coff.input_section_pending_index < coff.input_sections.items.len) {
            const isi: Node.InputSection.Index = @fromBackingInt(@intCast(coff.input_section_pending_index));
            coff.input_section_pending_index += 1;
            const sub_prog_node = coff.idleProgNode(tid, coff.input_prog_node, coff.getNode(isi.symbol(coff).node(coff)));
            defer sub_prog_node.end();
            coff.flushInputSection(isi) catch |err| switch (err) {
                else => |e| {
                    const ioi = isi.input(coff);
                    return comp.link_diags.fail(
                        "linker failed to read input section '{s}' from \"{f}{f}\": {t}",
                        .{
                            isi.symbol(coff).get(coff).section_number.name(coff).toSlice(coff),
                            ioi.path(coff).fmtEscapeString(),
                            fmtMemberNameString(ioi.memberName(coff)),
                            e,
                        },
                    );
                },
            };
            break :task;
        }
        while (coff.mf.updates.pop()) |ni| {
            const clean_moved = ni.cleanMoved(&coff.mf);
            const clean_resized = ni.cleanResized(&coff.mf);
            if (clean_moved or clean_resized) {
                const sub_prog_node =
                    coff.idleProgNode(tid, coff.mf.update_prog_node, coff.getNode(ni));
                defer sub_prog_node.end();
                if (clean_moved) try coff.flushMoved(ni);
                if (clean_resized) try coff.flushResized(ni);
                break :task;
            } else coff.mf.update_prog_node.completeOne();
        }
        while (coff.pending_members.pop()) |pending_mi| {
            const sub_prog_node = coff.idleProgNode(
                tid,
                coff.symbol_prog_node,
                coff.getNode(pending_mi.key.get(coff).content_ni),
            );
            defer sub_prog_node.end();
            try coff.flushMember(pending_mi.key);
            break :task;
        }
        if (coff.exports_complete and coff.export_table.pending_sort) {
            defer coff.export_table.pending_sort = false;
            const sub_prog_node = coff.idleProgNode(
                tid,
                coff.synth_prog_node,
                coff.getNode(coff.export_table.ni),
            );
            defer sub_prog_node.end();

            coff.flushExportsSort();
            break :task;
        }
    }
    if (coff.input_sections.items.len > coff.input_section_pending_index) return true;
    if (coff.mf.updates.items.len > 0) return true;
    if (coff.pending_members.count() > 0) return true;
    if (coff.exports_complete and coff.export_table.pending_sort) return true;
    return false;
}

fn idleProgNode(
    coff: *Coff,
    tid: Zcu.PerThread.Id,
    prog_node: std.Progress.Node,
    node: Node,
) std.Progress.Node {
    var name: [std.Progress.Node.max_name_len]u8 = undefined;
    return prog_node.start(name: switch (node) {
        else => |tag| @tagName(tag),
        .image_section => |si| std.mem.sliceTo(&si.get(coff).section_number.header(coff).name, 0),
        inline .pseudo_section, .object_section => |smi| smi.name(coff).toSlice(coff),
        .input_section => |isi| {
            const ioi = isi.input(coff);
            break :name std.fmt.bufPrint(&name, "{f}{f} {s}", .{
                ioi.path(coff).fmtEscapeString(),
                fmtMemberNameString(ioi.memberName(coff)),
                coff.getNode(isi.symbol(coff).node(coff).parent(&coff.mf).unwrap().?).object_section.name(coff).toSlice(coff),
            }) catch &name;
        },
        .import_thunk => |gmi| gmi.name(coff).toSlice(coff),
        .nav => |nmi| {
            const ip = &coff.base.comp.zcu.?.intern_pool;
            break :name ip.getNav(nmi.navIndex(coff)).fqn.toSlice(ip);
        },
        // Not its value: it can be left over from an earlier update and not fit its type any more.
        .uav => |umi| std.fmt.bufPrint(&name, "constant of type {f}", .{
            Value.fromInterned(umi.uavValue(coff)).typeOf(coff.base.comp.zcu.?).fmt(.{
                .zcu = coff.base.comp.zcu.?,
                .tid = tid,
            }),
        }) catch &name,
        .archive_member => |mi| &mi.get(coff).headerPtr(coff).name,
    }, 0);
}

/// Gives a NAV or UAV that already has a node a larger alignment. A smaller one changes nothing.
fn realignNode(coff: *Coff, ni: MappedFile.Node.Index, alignment: Alignment) !void {
    if (alignment.compare(.lte, ni.alignment(&coff.mf))) return;
    try ni.realign(&coff.mf, coff.base.comp.gpa, alignment);
}

fn flushUav(
    coff: *Coff,
    pt: Zcu.PerThread,
    umi: Node.UavMapIndex,
    uav_align: InternPool.Alignment,
) !void {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;

    const uav_val = umi.uavValue(coff);
    const si = umi.symbol(coff);
    const ni = ni: {
        switch (si.get(coff).ni) {
            .none => {
                const sec_si = (try coff.objectSectionMapIndex(
                    .@".rdata",
                    coff.mf.flags.block_size,
                    .{ .read = true, .initialized = true },
                )).symbol(coff);
                try coff.nodes.ensureUnusedCapacity(gpa, 1);
                if (!isImage(coff)) try coff.symbol_table.symbols.ensureUnusedCapacity(gpa, 1);
                const sym = si.get(coff);
                const ni = try sec_si.node(coff).addFloatingChild(&coff.mf, gpa, .{
                    .alignment = .fromIp(uav_align),
                    .moved = true,
                });
                coff.nodes.appendAssumeCapacity(.{ .uav = umi });
                sym.ni = .wrap(ni);
                sym.section_number = sec_si.get(coff).section_number;
            },
            else => {
                // Written before: a user needs it aligned further, or its layout changed.
                si.deleteLocationRelocs(coff);
                try coff.realignNode(si.get(coff).ni.unwrap().?, .fromIp(uav_align));
            },
        }
        const sym = si.get(coff);
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        if (!isImage(coff) and sym.target_relocs != .none)
            try coff.pendingSymbolTableEntry(si);

        break :ni sym.ni.unwrap().?;
    };

    const size: u32 = size: {
        var nw: MappedFile.Node.Writer = undefined;
        ni.writer(&coff.mf, gpa, &nw);
        defer nw.deinit();
        codegen.generateSymbol(
            &coff.base,
            pt,
            .fromInterned(uav_val),
            &nw.interface,
            .{ .atom_index = @fromBackingInt(@intCast(@backingInt(si))) },
        ) catch |err| switch (err) {
            error.WriteFailed => return nw.err.?,
            else => |e| return e,
        };
        const size: u32 = @intCast(nw.interface.end);
        si.setSize(coff, size);
        try si.applyLocationRelocs(coff);
        break :size size;
    };
    try coff.trimNode(ni, size);
}

fn aliasGlobal(coff: *Coff, gmi: Node.GlobalMapIndex, alias_si: Symbol.Index) !void {
    const si = gmi.symbol(coff);
    const sym = si.get(coff);
    const alias_sym = alias_si.get(coff);
    assert(sym.section_number == .UNDEFINED);
    assert(sym.loc_relocs == .none);

    log.debug("aliasGlobal({s}, {?s}) {d}->{d} ({?s})", .{
        gmi.name(coff).toSlice(coff),
        gmi.libName(coff).toSlice(coff),
        si,
        alias_si,
        if (alias_sym.gmi != .none) alias_sym.gmi.name(coff).toSlice(coff) else null,
    });

    var ri = sym.target_relocs;
    while (ri != .none) {
        const reloc = ri.get(coff);
        assert(reloc.target == si);
        reloc.target = alias_si;
        if (reloc.next == .none) {
            reloc.next = alias_sym.target_relocs;
            if (alias_sym.target_relocs != .none)
                alias_sym.target_relocs.get(coff).prev = ri;
            break;
        }
        ri = reloc.next;
    }

    const prev_target_relocs = alias_sym.target_relocs;
    if (sym.target_relocs != .none)
        alias_sym.target_relocs = sym.target_relocs;
    sym.target_relocs = .none;
    sym.gmi = alias_sym.gmi;
    coff.globals.values()[gmi.unwrap().?].si = alias_si;
    // Only apply the new relocs
    try alias_si.applyTargetRelocs(coff, prev_target_relocs);
}

fn flushGlobal(coff: *Coff, gmi: Node.GlobalMapIndex) !bool {
    const comp = coff.base.comp;
    const gpa = comp.gpa;
    const name = gmi.name(coff);
    const si = gmi.symbol(coff);

    log.debug(
        "flushGlobal({s}, {?s}) = n{d} {d}@{d}",
        .{
            name.toSlice(coff),
            gmi.libName(coff).toSlice(coff),
            si.get(coff).ni,
            si,
            si.get(coff).section_number,
        },
    );

    if (!coff.isImage()) {
        try coff.pendingSymbolTableEntry(si);
        if (coff.isArchive() and si.get(coff).ni != .none)
            try coff.ensureMemberSymbol(
                coff.getNode(Node.known.zcu_member).archive_member,
                name,
            );

        return true;
    }

    if (si.get(coff).ni != .none)
        return true;

    const Import = struct {
        lib_name: String,
        name: String.Optional,
        ordinal_hint: u16,
        kind: enum {
            iat_ptr,
            thunk,
        },
    };

    const import: Import = import: {
        const sym = si.get(coff);
        const name_slice = name.toSlice(coff);
        const imp_match = std.mem.startsWith(u8, name_slice, imp_prefix);

        // Globals may have the __imp_ prefix already if they are undef externals from another input.
        assert(sym.flags.dll_storage_class != .dllexport);
        const search_name, const is_imp = if (imp_match or sym.flags.dll_storage_class != .dllimport)
            .{ name, imp_match }
        else name: {
            try coff.ensureUnusedStringCapacity(imp_prefix.len + name_slice.len);
            const imp_name = try std.fmt.allocPrint(gpa, imp_prefix ++ "{s}", .{name_slice});
            defer gpa.free(imp_name);
            break :name .{ coff.getOrPutStringAssumeCapacity(imp_name), true };
        };

        const opt_alt_search_name = coff.alternate_names.get(search_name);
        const search_libs = switch (sym.flags.value_tag) {
            .weak_alias_si, .weak_alias_name => switch (sym.flags.weak_external_strat) {
                .none => unreachable,
                // Like LLD, an alias never loads an archive member: a second member defining the
                // same weak symbol (libc++abi's and libc++'s operator new) would collide.
                .no_library, .alias => false,
                .library => true,
                .anti_dependency => return comp.link_diags.fail(
                    // TODO: Figure out what the purpose of this is
                    "TODO support anti_dependency weak external: {s}",
                    .{name.toSlice(coff)},
                ),
            },
            else => true,
        };

        const opt_indices_lists: []const ?InputArchive.SearchList = if (search_libs) &.{
            coff.input_archive_symbol_indices.get(search_name),
            if (opt_alt_search_name) |alt| coff.input_archive_symbol_indices.get(alt) else null,
        } else &.{};

        for (opt_indices_lists) |opt_indices_list| {
            const indices_list = opt_indices_list orelse continue;
            var iter: InputArchive.Member.Symbol.Index = indices_list.first;
            while (true) {
                const archive_sym = &coff.input_archive_symbols.items[@backingInt(iter)];
                const member = &coff.input_archive_members.items[@backingInt(archive_sym.iami)];
                member: switch (member.content) {
                    .object => if (!member.flags.is_loaded) {
                        if (gmi.libName(coff).unwrap()) |lib_name|
                            if (!std.ascii.eqlIgnoreCase(
                                lib_name.toSlice(coff),
                                member.iai.path(coff).stem(),
                            )) break :member;

                        // Try loading the input member and then retry.
                        // This could still be a member containing imports
                        // that use the older non-IMPORT_HEADER method.
                        coff.pending_input = archive_sym.iami;
                        return false;
                    },
                    .import => |import| {
                        if (gmi.libName(coff).unwrap()) |lib_name|
                            if (!std.ascii.eqlIgnoreCase(
                                import.lib_name.toSlice(coff),
                                lib_name.toSlice(coff),
                            )) break :member;

                        const imp_name: String.Optional = name: switch (import.name_type) {
                            .NAME,
                            .NAME_NOPREFIX,
                            .NAME_UNDECORATE,
                            .NAME_EXPORTAS,
                            => |tag| {
                                const symbol_name: []const u8 = import.symbol_name.toSlice(coff);
                                const end_match = std.mem.endsWith(u8, name_slice, symbol_name);
                                const len_delta = name_slice.len -% symbol_name.len;
                                if (!end_match or
                                    (!imp_match and len_delta != 0) or
                                    (imp_match and len_delta != imp_prefix.len))
                                    return comp.link_diags.fail(
                                        "global '{s}' has mismatched symbol name in import header: '{s}'",
                                        .{
                                            name.toSlice(coff),
                                            import.symbol_name.toSlice(coff),
                                        },
                                    );

                                const imp_name = switch (tag) {
                                    .NAME => import.symbol_name,
                                    .NAME_EXPORTAS => import.export_name.unwrap().?,
                                    else => undecorated: {
                                        var imp_name = std.mem.trimStart(u8, symbol_name, "?@_");
                                        if (tag == .NAME_UNDECORATE)
                                            imp_name = std.mem.sliceTo(imp_name, '@');

                                        try coff.ensureUnusedStringCapacity(imp_name.len);
                                        break :undecorated coff.getOrPutStringAssumeCapacity(imp_name);
                                    },
                                };

                                break :name imp_name.toOptional();
                            },
                            .ORDINAL => break :name .none,
                            else => |t| return comp.link_diags.fail("TODO handle name_type {t}", .{t}),
                        };

                        break :import .{
                            .lib_name = import.lib_name,
                            .name = imp_name,
                            .ordinal_hint = import.import_ordinal_hint,
                            .kind = if (import.type == .CODE and !is_imp) .thunk else .iat_ptr,
                        };
                    },
                }

                if (archive_sym.next == iter) break;
                iter = archive_sym.next;
            }
        }

        switch (sym.flags.value_tag) {
            .weak_alias_si => {
                try coff.aliasGlobal(gmi, sym.value.weak_alias_si);
                return true;
            },
            .weak_alias_name => {
                // Convert an unresolved weak external that itself refers to an undef external
                // into a (possibly new) global, so it can be resolved separately.
                const alias_gop = try coff.getOrPutGlobalSymbol(.{
                    .name = sym.value.weak_alias_name.toSlice(coff),
                });
                try coff.aliasGlobal(gmi, alias_gop.value_ptr.si);
                return true;
            },
            else => {},
        }

        // If there was an object that had the alternate name, we've attempted to load it
        if (opt_alt_search_name) |alt_search_name| {
            if (coff.globals.get(alt_search_name)) |alias_global| {
                try coff.aliasGlobal(gmi, alias_global.si);
                return true;
            }
        }

        // Allow importing symbols with no implib entry, if a lib_name was specified.
        // This is necessary for certain ntdll symbols, such as LdrRegisterDllNotification,
        // which are not in the implib.
        if (sym.flags.type != .unknown) {
            if (gmi.libName(coff).unwrap()) |lib_name| break :import .{
                .lib_name = lib_name,
                .name = name.toOptional(),
                .ordinal_hint = 0,
                .kind = if (sym.flags.type == .code) .thunk else .iat_ptr,
            };
        }

        return true;
    };

    try coff.nodes.ensureUnusedCapacity(gpa, 4);
    try coff.symbols.ensureUnusedCapacity(gpa, 2);

    const target_endian = coff.targetEndian();
    const addr_info = coff.targetAddrInfo();
    const lib_name = import.lib_name.toSlice(coff);
    const gop = try coff.import_table.entries.getOrPutAdapted(
        gpa,
        lib_name,
        ImportTable.Adapter{ .coff = coff },
    );
    const import_hint_name_align: Alignment = .@"2";
    if (!gop.found_existing) {
        errdefer _ = coff.import_table.entries.pop();
        try coff.import_table.ni.resizeLeaf(
            &coff.mf,
            gpa,
            @sizeOf(std.coff.ImportDirectoryEntry) * (gop.index + 2),
        );
        const import_hint_name_table_len =
            import_hint_name_align.forward(lib_name.len + ".dll".len + 1);
        const idata_section_ni = coff.import_table.ni.parent(&coff.mf).unwrap().?;
        const import_lookup_table_ni = try idata_section_ni.addFloatingChild(&coff.mf, gpa, .{
            .size = addr_info.size * 2,
            .alignment = addr_info.alignment,
            .moved = true,
        });
        const import_address_table_ni = try idata_section_ni.addFloatingChild(&coff.mf, gpa, .{
            .size = addr_info.size * 2,
            .alignment = addr_info.alignment,
            .moved = true,
        });
        const import_address_table_si = coff.addSymbolAssumeCapacity();
        {
            const import_address_table_sym = import_address_table_si.get(coff);
            import_address_table_sym.ni = .wrap(import_address_table_ni);
            assert(import_address_table_sym.loc_relocs == .none);
            import_address_table_sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
            import_address_table_sym.section_number =
                coff.getNode(idata_section_ni).object_section.symbol(coff).get(coff).section_number;
        }
        const import_hint_name_table_ni = try idata_section_ni.addFloatingChild(&coff.mf, gpa, .{
            .size = import_hint_name_table_len,
            .alignment = import_hint_name_align,
            .moved = true,
        });
        gop.value_ptr.* = .{
            .import_lookup_table_ni = import_lookup_table_ni,
            .import_address_table_si = import_address_table_si,
            .import_hint_name_table_ni = import_hint_name_table_ni,
            .import_address_table_symbols = .empty,
            .len = 0,
            .hint_name_len = @intCast(import_hint_name_table_len),
        };
        const import_hint_name_slice = import_hint_name_table_ni.slice(&coff.mf);
        @memcpy(import_hint_name_slice[0..lib_name.len], lib_name);
        @memcpy(import_hint_name_slice[lib_name.len..][0..".dll".len], ".dll");
        @memset(import_hint_name_slice[lib_name.len + ".dll".len ..], 0);
        coff.nodes.appendAssumeCapacity(.{ .import_lookup_table = @fromBackingInt(@intCast(gop.index)) });
        coff.nodes.appendAssumeCapacity(.{ .import_address_table = @fromBackingInt(@intCast(gop.index)) });
        coff.nodes.appendAssumeCapacity(.{ .import_hint_name_table = @fromBackingInt(@intCast(gop.index)) });

        const import_directory_entries = coff.importDirectoryTableSlice()[gop.index..][0..2];
        import_directory_entries.* = .{ .{
            .import_lookup_table_rva = coff.computeNodeRva(import_lookup_table_ni),
            .time_date_stamp = 0,
            .forwarder_chain = 0,
            .name_rva = coff.computeNodeRva(import_hint_name_table_ni),
            .import_address_table_rva = coff.computeNodeRva(import_address_table_ni),
        }, .{
            .import_lookup_table_rva = 0,
            .time_date_stamp = 0,
            .forwarder_chain = 0,
            .name_rva = 0,
            .import_address_table_rva = 0,
        } };
        if (target_endian != native_endian)
            std.mem.byteSwapAllFields([2]std.coff.ImportDirectoryEntry, import_directory_entries);
    }

    log.debug(
        "flushGlobalImport({s}, {?s}, {d}, {s})",
        .{ name.toSlice(coff), import.name.toSlice(coff), import.ordinal_hint, lib_name },
    );

    const iat_symbol_gop = try coff.import_table.iat_symbol_indices.getOrPut(gpa, .{
        .iti = @fromBackingInt(@intCast(gop.index)),
        .name = import.name,
        .ordinal_hint = import.ordinal_hint,
    });
    if (!iat_symbol_gop.found_existing) {
        const import_symbol_index = gop.value_ptr.len;
        iat_symbol_gop.value_ptr.* = import_symbol_index;

        gop.value_ptr.len = import_symbol_index + 1;
        const new_symbol_table_size = addr_info.size * (import_symbol_index + 2);

        try gop.value_ptr.import_lookup_table_ni.resizeLeaf(&coff.mf, gpa, new_symbol_table_size);
        const import_address_table_ni = gop.value_ptr.import_address_table_si.node(coff);
        try import_address_table_ni.resizeLeaf(&coff.mf, gpa, new_symbol_table_size);

        const opt_imp_name = import.name.toSlice(coff);
        const opt_import_hint_name_index = if (opt_imp_name) |imp_name| blk: {
            const import_hint_name_index = gop.value_ptr.hint_name_len;
            gop.value_ptr.hint_name_len = @intCast(
                import_hint_name_align.forward(import_hint_name_index + 2 + imp_name.len + 1),
            );
            try gop.value_ptr.import_hint_name_table_ni.resizeLeaf(&coff.mf, gpa, gop.value_ptr.hint_name_len);
            break :blk import_hint_name_index;
        } else null;

        const import_hint_name_rva = if (opt_import_hint_name_index) |import_hint_name_index| blk: {
            const import_hint_name_slice = gop.value_ptr.import_hint_name_table_ni.slice(&coff.mf);
            const ordinal_hint: *u16 = @ptrCast(@alignCast(import_hint_name_slice[import_hint_name_index..][0..2]));
            ordinal_hint.* = std.mem.nativeTo(u16, import.ordinal_hint, target_endian);
            @memcpy(import_hint_name_slice[import_hint_name_index + 2 ..][0..opt_imp_name.?.len], opt_imp_name.?);
            @memset(import_hint_name_slice[import_hint_name_index + 2 + opt_imp_name.?.len ..], 0);
            break :blk coff.computeNodeRva(gop.value_ptr.import_hint_name_table_ni) + import_hint_name_index;
        } else 0;

        const import_lookup_slice = gop.value_ptr.import_lookup_table_ni.slice(&coff.mf);
        const import_address_slice = import_address_table_ni.slice(&coff.mf);
        switch (addr_info.magic) {
            _ => unreachable,
            inline .PE32, .@"PE32+" => |ct_magic| {
                const Entry = std.coff.ImportLookupTableEntry(ct_magic);
                const import_lookup_table: []Entry = @ptrCast(@alignCast(import_lookup_slice));
                const import_address_table: []Entry = @ptrCast(@alignCast(import_address_slice));
                var import_hint_name_rvas: [2]Entry = .{
                    .{
                        .payload = if (import.name == .none)
                            .{ .ordinal = .{ .ordinal = import.ordinal_hint } }
                        else
                            .{ .hint_name_rva = @intCast(import_hint_name_rva) },
                        .is_ordinal = import.name == .none,
                    },
                    @bitCast(@as(@typeInfo(Entry).@"struct".backing_integer.?, 0)),
                };
                if (native_endian != target_endian)
                    for (&import_hint_name_rvas) |*v| std.mem.byteSwapAllFields(Entry, v);

                import_lookup_table[import_symbol_index..][0..2].* = import_hint_name_rvas;
                import_address_table[import_symbol_index..][0..2].* = import_hint_name_rvas;
            },
        }
    }

    const sym = si.get(coff);
    assert(sym.loc_relocs == .none);
    const iat_offset: u32 = @intCast(addr_info.size * iat_symbol_gop.value_ptr.*);
    switch (import.kind) {
        .iat_ptr => {
            const iat_sym = gop.value_ptr.import_address_table_si.get(coff);
            sym.section_number = iat_sym.section_number;
            sym.ni = iat_sym.ni;
            sym.setValue(.{ .node_offset = iat_offset });
            (try gop.value_ptr.import_address_table_symbols.addOne(gpa)).* = si;
        },
        .thunk => {
            sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));

            const target = &comp.root_mod.resolved_target.result;
            const alignment: Alignment = switch (comp.root_mod.optimize_mode) {
                .debug,
                .safe,
                .fast,
                => .fromIp(target_util.defaultFunctionAlignment(target)),
                .small => .fromIp(target_util.minFunctionAlignment(target)),
            };
            const parent_si = (try coff.pseudoSectionMapIndex(
                .@".thunks",
                alignment,
                .{ .execute = true, .read = true },
            )).symbol(coff);

            const parent_sym = parent_si.get(coff);
            sym.section_number = parent_sym.section_number;

            switch (coff.targetLoad(&coff.headerPtr().machine)) {
                else => |tag| @panic(@tagName(tag)),
                .AMD64 => {
                    const init = [_]u8{ 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
                    const ni = try parent_sym.ni.unwrap().?.addFloatingChild(&coff.mf, gpa, .{
                        .alignment = alignment,
                        .size = alignment.forward(init.len),
                    });
                    @memcpy(ni.slice(&coff.mf)[0..init.len], &init);
                    sym.ni = .wrap(ni);
                    sym.extra.size = init.len;
                    try coff.addReloc(
                        si,
                        init.len - 4,
                        gop.value_ptr.import_address_table_si,
                        .{ .known = iat_offset },
                        .{ .AMD64 = .REL32 },
                    );
                },
            }
            coff.nodes.appendAssumeCapacity(.{ .import_thunk = gmi });
        },
    }

    try si.flushMoved(coff);
    return true;
}

fn flushSpecialSymbol(coff: *Coff, pending: SpecialSymbol) !SpecialSymbol {
    const comp = coff.base.comp;

    if (!coff.isImage()) return .none;
    const gpa = comp.gpa;
    const machine = coff.targetLoad(&coff.headerPtr().machine);
    const target = &comp.root_mod.resolved_target.result;

    return next: switch (pending) {
        .entry => {
            // TODO: Use explicitly specified entry if set, add err if not found
            const entries: []const struct { ?[]const u8, []const u8 } = if (coff.isExe())
                if (comp.config.link_libc) switch (coff.optionalHeaderField(.subsystem)) {
                    .WINDOWS_CUI => &.{
                        .{ "main", "mainCRTStartup" },
                        .{ "wmain", "wmainCRTStartup" },
                    },
                    .WINDOWS_GUI => &.{
                        .{ "WinMain", "WinMainCRTStartup" },
                        .{ "wWinMain", "wWinMainCRTStartup" },
                    },
                    else => unreachable,
                } else &.{
                    .{ "wWinMainCRTStartup", "wWinMainCRTStartup" },
                }
            else
                &.{.{ null, if (target.abi.isGnu()) "DllMainCRTStartup" else "_DllMainCRTStartup" }};

            const entry_si = for (entries) |entry| {
                if (entry[0]) |required_name|
                    if (coff.getDefinedGlobal(required_name) == .null) continue;

                break try coff.globalSymbol(.{ .name = entry[1], .type = .code });
            } else .null;

            if (entry_si != .null) {
                log.debug(
                    "entry({s}, {d})",
                    .{ entry_si.get(coff).gmi.name(coff).toSlice(coff), entry_si },
                );

                try coff.symbols.ensureUnusedCapacity(gpa, 1);
                const optional_hdr_si = coff.addSymbolAssumeCapacity();
                const optional_hdr_sym = optional_hdr_si.get(coff);
                optional_hdr_sym.ni = .wrap(Node.known.optional_header);
                assert(optional_hdr_sym.loc_relocs == .none);
                optional_hdr_sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));

                const optional_hdr = coff.optionalHeaderStandardPtr();
                optional_hdr.address_of_entry_point = std.mem.nativeTo(
                    u32,
                    entry_si.get(coff).rva,
                    coff.targetEndian(),
                );

                try coff.addReloc(
                    optional_hdr_si,
                    @intFromPtr(&optional_hdr.address_of_entry_point) - @intFromPtr(optional_hdr),
                    entry_si,
                    .{ .known = 0 },
                    switch (machine) {
                        else => |tag| @panic(@tagName(tag)),
                        .AMD64 => .{ .AMD64 = .ADDR32NB },
                        .I386 => .{ .I386 = .DIR32NB },
                    },
                );
            }

            // Referencing the startup functions may trigger loading the object containing them,
            // we need to wait until that is done before looking for further symbols.
            break :next .tls;
        },
        .tls => {
            if (coff.getDefinedGlobal("_tls_used").unwrap()) |tls_used_si| {
                log.debug("tlsDir({d})", .{tls_used_si});

                const tls_directory = coff.dataDirectoryPtr(.TLS);
                tls_directory.* = .{
                    .virtual_address = tls_used_si.get(coff).rva,
                    .size = switch (coff.targetLoad(&coff.optionalHeaderStandardPtr().magic)) {
                        _ => unreachable,
                        .PE32 => 24,
                        .@"PE32+" => 40,
                    },
                };
                if (coff.targetEndian() != native_endian)
                    std.mem.byteSwapAllFields(std.coff.ImageDataDirectory, tls_directory);

                try coff.symbols.ensureUnusedCapacity(gpa, 1);
                const data_dir_si = coff.addSymbolAssumeCapacity();
                const data_dir_sym = data_dir_si.get(coff);
                data_dir_sym.ni = .wrap(Node.known.data_directories);
                assert(data_dir_sym.loc_relocs == .none);
                data_dir_sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));

                try coff.addReloc(
                    data_dir_si,
                    @intFromPtr(&tls_directory.virtual_address) - @intFromPtr(coff.dataDirectorySlice().ptr),
                    tls_used_si,
                    .{ .known = 0 },
                    switch (machine) {
                        else => |tag| @panic(@tagName(tag)),
                        .AMD64 => .{ .AMD64 = .ADDR32NB },
                        .I386 => .{ .I386 = .DIR32NB },
                    },
                );
            }

            break :next .none;
        },
        .none => unreachable,
    };
}

fn flushLazy(coff: *Coff, pt: Zcu.PerThread, lmr: Node.LazyMapRef) !void {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;

    const lazy = lmr.lazySymbol(coff);
    const si = lmr.symbol(coff);
    const ni = ni: {
        const sym = si.get(coff);
        switch (sym.ni) {
            .none => {
                try coff.nodes.ensureUnusedCapacity(gpa, 1);
                const sec_si: Symbol.Index = switch (lazy.kind) {
                    .code => .text,
                    .const_data => .rdata,
                };
                const ni = try sec_si.node(coff).addFloatingChild(&coff.mf, gpa, .{ .moved = true });
                coff.nodes.appendAssumeCapacity(switch (lazy.kind) {
                    .code => .{ .lazy_code = @fromBackingInt(@intCast(lmr.index)) },
                    .const_data => .{ .lazy_const_data = @fromBackingInt(@intCast(lmr.index)) },
                });
                sym.ni = .wrap(ni);
                sym.section_number = sec_si.get(coff).section_number;
            },
            else => si.deleteLocationRelocs(coff),
        }
        assert(sym.loc_relocs == .none);
        sym.loc_relocs = @fromBackingInt(@intCast(coff.relocs.items.len));
        if (!isImage(coff) and sym.target_relocs != .none)
            try coff.pendingSymbolTableEntry(si);

        break :ni sym.ni.unwrap().?;
    };

    var required_alignment: InternPool.Alignment = .none;
    const size: u32 = size: {
        var nw: MappedFile.Node.Writer = undefined;
        ni.writer(&coff.mf, gpa, &nw);
        defer nw.deinit();
        codegen.generateLazySymbol(
            &coff.base,
            pt,
            lazy,
            &required_alignment,
            &nw.interface,
            .none,
            .{ .atom_index = @fromBackingInt(@intCast(@backingInt(si))) },
        ) catch |err| switch (err) {
            error.WriteFailed => return nw.err.?,
            else => |e| return e,
        };
        const size: u32 = @intCast(nw.interface.end);
        si.setSize(coff, size);
        try si.applyLocationRelocs(coff);
        break :size size;
    };
    try coff.trimNode(ni, size);
}

fn flushMoved(coff: *Coff, ni: MappedFile.Node.Index) !void {
    log.debug("flushMoved({s}, n{d})", .{ @tagName(coff.getNode(ni)), ni });
    switch (coff.getNode(ni)) {
        .file,
        .header,
        .signature,
        => unreachable,
        .coff_header,
        .optional_header,
        .data_directories,
        .section_table,
        .placeholder,
        => assert(!coff.isImage()),
        .symbol_table,
        .string_table,
        => |_, tag| {
            // An image's string table, of long section names, leads its empty symbol table.
            if (coff.isImage()) return coff.targetStore(
                &coff.headerPtr().pointer_to_symbol_table,
                @intCast(ni.fileLocation(&coff.mf, false).offset),
            );
            if (tag == .symbol_table)
                coff.targetStore(
                    &coff.headerPtr().pointer_to_symbol_table,
                    @intCast(ni.location(&coff.mf).resolve(&coff.mf)[0]),
                );

            if (!coff.symbol_table.pending_shrink) {
                const symbol_table_loc, const symbol_table_size = coff.symbol_table.ni.location(&coff.mf).resolve(&coff.mf);
                const string_table_offset, _ = coff.symbol_table.strings_ni.location(&coff.mf).resolve(&coff.mf);
                coff.symbol_table.pending_shrink = string_table_offset - (symbol_table_loc + symbol_table_size) > 0;
            }
        },
        .relocation_table => |sn| {
            coff.targetStore(
                &sn.header(coff).pointer_to_relocations,
                @intCast(ni.location(&coff.mf).resolve(&coff.mf)[0]),
            );
        },
        .relocation_table_entry => {},
        .archive_member_header => |mi| {
            const member = mi.get(coff);
            switch (member.kind) {
                .first_linker, .second_linker, .longnames => {},
                else => coff.targetStore(
                    &coff.secondLinkerMemberOffsetsSlice()[@backingInt(mi) - Member.Index.known_count],
                    @intCast(ni.fileLocation(&coff.mf, false).offset),
                ),
            }

            if (member.kind == .coff)
                try coff.pending_members.put(coff.base.comp.gpa, mi, {});
        },
        .archive_member,
        => {},
        .image_section => |si| {
            const sym = si.get(coff);
            const flags = coff.targetLoad(&sym.section_number.header(coff).flags);
            if (!flags.CNT_UNINITIALIZED_DATA) {
                const file_offset = if (isArchive(coff))
                    sym.ni.unwrap().?.location(&coff.mf).resolve(&coff.mf)[0]
                else
                    ni.fileLocation(&coff.mf, false).offset;

                // The file of an image can take more than 4 GiB while it is linked (see `max_image_size`).
                return coff.targetStore(
                    &sym.section_number.header(coff).pointer_to_raw_data,
                    if (coff.isImage()) @truncate(file_offset) else @intCast(file_offset),
                );
            }
        },
        .input_section => |isi| {
            try isi.symbol(coff).flushMoved(coff);
            for (coff.input_symbols.items[@backingInt(isi.firstSymbol(coff))..]) |input_symbol| {
                if (input_symbol.si.get(coff).ni != ni.toOptional()) break;
                try input_symbol.si.flushMoved(coff);
            }
        },
        .import_directory_table => {
            _, const size = ni.location(&coff.mf).resolve(&coff.mf);
            if (size > 0)
                coff.targetStore(
                    &coff.dataDirectoryPtr(.IMPORT).virtual_address,
                    coff.computeNodeRva(ni),
                );
        },
        .import_lookup_table => |import_index| coff.targetStore(
            &coff.importDirectoryEntryPtr(import_index).import_lookup_table_rva,
            coff.computeNodeRva(ni),
        ),
        .import_address_table => |import_index| {
            const entry = import_index.get(coff);
            const import_address_table_si = entry.import_address_table_si;
            try import_address_table_si.flushMoved(coff);
            coff.targetStore(
                &coff.importDirectoryEntryPtr(import_index).import_address_table_rva,
                import_address_table_si.get(coff).rva,
            );

            for (entry.import_address_table_symbols.items) |iat_ptr_si|
                try iat_ptr_si.flushMoved(coff);
        },
        .import_hint_name_table => |import_index| {
            const magic = coff.targetLoad(&coff.optionalHeaderStandardPtr().magic);
            const import_hint_name_rva = coff.computeNodeRva(ni);
            coff.targetStore(
                &coff.importDirectoryEntryPtr(import_index).name_rva,
                import_hint_name_rva,
            );
            const import_entry = import_index.get(coff);
            const import_lookup_slice = import_entry.import_lookup_table_ni.slice(&coff.mf);
            const import_address_slice =
                import_entry.import_address_table_si.node(coff).slice(&coff.mf);
            const import_hint_name_slice = ni.slice(&coff.mf);
            const import_hint_name_align = ni.alignment(&coff.mf);

            var import_hint_name_index: u32 = 0;
            for (0..import_entry.len) |import_symbol_index| {
                switch (magic) {
                    _ => unreachable,
                    inline .PE32, .@"PE32+" => |ct_magic| {
                        const Entry = std.coff.ImportLookupTableEntry(ct_magic);
                        const import_lookup_table: []Entry = @ptrCast(@alignCast(import_lookup_slice));
                        const import_address_table: []Entry = @ptrCast(@alignCast(import_address_slice));

                        var entry = coff.targetLoad(&import_lookup_table[import_symbol_index]);
                        if (entry.is_ordinal)
                            continue;

                        import_hint_name_index = @intCast(import_hint_name_align.forward(
                            std.mem.findScalarPos(
                                u8,
                                import_hint_name_slice,
                                import_hint_name_index,
                                0,
                            ).? + 1,
                        ));

                        entry.payload.hint_name_rva = @intCast(import_hint_name_rva + import_hint_name_index);
                        import_hint_name_index += 2;

                        coff.targetStore(&import_lookup_table[import_symbol_index], entry);
                        coff.targetStore(&import_address_table[import_symbol_index], entry);
                    },
                }
            }
        },
        .export_directory_table => {
            const rva = coff.computeNodeRva(ni);
            coff.targetStore(&coff.dataDirectoryPtr(.EXPORT).virtual_address, rva);
            coff.targetStore(&coff.exportDirectoryTable().name_rva, rva + @sizeOf(std.coff.ExportDirectoryTable));
        },
        .export_address_table => {
            try coff.export_table.export_address_table_si.flushMoved(coff);

            // These relocs are applied directly here instead of via the above flushMoved call as
            // they are non-contiguous, and not tracked under export_address_table_si.
            for (coff.export_table.entries.values()) |entry|
                try entry.export_address_table_ri.get(coff).apply(coff);

            coff.targetStore(
                &coff.exportDirectoryTable().export_address_table_rva,
                coff.computeNodeRva(ni),
            );
        },
        .export_name_pointer_table => coff.targetStore(
            &coff.exportDirectoryTable().name_pointer_table_rva,
            coff.computeNodeRva(ni),
        ),
        .export_ordinal_table => coff.targetStore(
            &coff.exportDirectoryTable().ordinal_table_rva,
            coff.computeNodeRva(ni),
        ),
        .export_name_table => {
            const name_table_rva = coff.computeNodeRva(coff.export_table.name_table_ni);
            for (
                coff.exportNamePointerTableSlice(),
                coff.exportOrdinalTableSlice(),
            ) |*np, target_ord| {
                const ord: ExportTable.Ordinal = @fromBackingInt(@intCast(coff.targetLoad(&target_ord.unbiased_ordinal)));
                const entry = ord.get(coff);
                coff.targetStore(
                    &np.name_rva,
                    @intCast(name_table_rva + entry.name_index),
                );
            }
        },
        inline .pseudo_section,
        .object_section,
        .import_thunk,
        .nav,
        .uav,
        .lazy_code,
        .lazy_const_data,
        => |mi| try mi.symbol(coff).flushMoved(coff),
        .builtin => |si| try si.flushMoved(coff),
    }
    try ni.childrenMoved(coff.base.comp.gpa, &coff.mf);
}

fn flushResized(coff: *Coff, ni: MappedFile.Node.Index) !void {
    const offset, const size = ni.location(&coff.mf).resolve(&coff.mf);
    log.debug("flushResized({s}, n{d}, 0x{x})", .{ @tagName(coff.getNode(ni)), ni, size });

    switch (coff.getNode(ni)) {
        .file => {
            if (coff.isArchive() and coff.members.items.len > 0) {
                const last_member = coff.members.items[coff.members.items.len - 1];
                // See .archive_member branch for reasoning
                assert(Node.known.file.last(&coff.mf).unwrap().? == last_member.content_ni);
                try coff.flushResized(last_member.content_ni);
            }
        },
        .header => {
            if (coff.isImage()) {
                switch (coff.optionalHeaderPtr()) {
                    inline else => |optional_header| coff.targetStore(
                        &optional_header.size_of_headers,
                        @intCast(size),
                    ),
                }

                if (size > coff.section_table.values()[0].si.get(coff).rva) try coff.virtualSlide(
                    0,
                    std.mem.alignForward(
                        u32,
                        @intCast(size * 4),
                        coff.optionalHeaderField(.section_alignment),
                    ),
                );
            }
        },
        .signature,
        .archive_member_header,
        => unreachable,
        .archive_member => |mi| {
            const content_ni = mi.get(coff).content_ni;
            const content_offset, _ = content_ni.location(&coff.mf).resolve(&coff.mf);
            const next_offset = if (content_ni.next(&coff.mf).unwrap()) |next_ni| offset: {
                assert(coff.getNode(next_ni) == .archive_member_header);
                break :offset next_ni.location(&coff.mf).resolve(&coff.mf)[0];
            } else offset: {
                assert(content_ni.parent(&coff.mf) == Node.known.file.toOptional());
                // This must take into account the final file size. If there are trailing
                // bytes, they will be expected to contain another valid member header
                break :offset coff.mf.memory_map.memory.len;
            };

            // Not inserting IMAGE_ARCHIVE_PAD `\n` byte here, because we are expanding to full size
            Member.storeHeaderDecimalStr(&mi.get(coff).headerPtr(coff).size, next_offset - content_offset);
        },
        .coff_header,
        .optional_header,
        .data_directories,
        => unreachable,
        .section_table => {},
        .symbol_table => {
            assert(!coff.isImage());
            if (!coff.symbol_table.pending_shrink) {
                const string_table_offset, _ = coff.symbol_table.strings_ni.location(&coff.mf).resolve(&coff.mf);
                coff.symbol_table.pending_shrink =
                    size > coff.targetLoad(&coff.headerPtr().number_of_symbols) * std.coff.Symbol.sizeOf() or
                    string_table_offset - (offset + size) > 0;
            }
        },
        .string_table => coff.targetStore(coff.symbolTableStringLenPtr(), @intCast(size)),
        .relocation_table,
        .relocation_table_entry,
        => assert(!coff.isImage()),
        .image_section => |si| {
            const sym = si.get(coff);
            const section_index = sym.section_number.toIndex();
            const section = &coff.sectionTableSlice()[section_index];
            if (coff.isImage() and size > coff.targetLoad(&section.virtual_size)) {
                // Room for more, so that the sections after this one do not move each time.
                const virtual_size = std.mem.alignForward(
                    u64,
                    size + @min(size * 3, max_virtual_growth),
                    coff.optionalHeaderField(.section_alignment),
                );
                // Before anything moves: an address has 32 bits in the headers, and 31 in an import, which .rdata
                // holds. What Windows loads is less than what linking takes: `flush` looks at that.
                const grown_by = virtual_size - coff.targetLoad(&section.virtual_size);
                const image_size = coff.optionalHeaderField(.size_of_image) + grown_by;
                const rdata = Symbol.Index.rdata.get(coff);
                const rdata_index = rdata.section_number.toIndex();
                const imports_end = @as(u64, rdata.rva) + coff.targetLoad(&coff.sectionTableSlice()[rdata_index].virtual_size) +
                    if (section_index <= rdata_index) grown_by else 0;
                if (image_size > std.math.maxInt(u32) or imports_end > 1 << 31) return coff.base.comp.link_diags.fail(
                    "the image takes {Bi:.2} in memory while it is linked, more than an address in it reaches",
                    .{image_size},
                );
                coff.targetStore(&section.virtual_size, @intCast(virtual_size));
                try coff.virtualSlide(section_index + 1, @intCast(sym.rva + virtual_size));
            }
            coff.targetStore(&section.size_of_raw_data, @intCast(size));

            if (!coff.isImage()) {
                if (coff.symbolTableSectionAuxEntryPtr(si.sti(coff))) |aux_ptr|
                    coff.targetStore(&aux_ptr.length, @intCast(size));
            }
        },
        .input_section => {},
        .import_directory_table => {
            const prev_size = coff.targetLoad(&coff.dataDirectoryPtr(.IMPORT).size);
            coff.targetStore(
                &coff.dataDirectoryPtr(.IMPORT).size,
                @intCast(size),
            );
            if (prev_size == 0) try coff.flushMoved(ni);
        },
        .import_lookup_table,
        .import_address_table,
        .import_hint_name_table,
        => {},
        .export_directory_table => unreachable,
        .export_address_table,
        .export_name_pointer_table,
        .export_ordinal_table,
        .export_name_table,
        => {},
        inline .pseudo_section,
        .object_section,
        => |smi, tag| {
            if (tag == .pseudo_section and smi.name(coff) == .@".edata") {
                coff.targetStore(
                    &coff.dataDirectoryPtr(.EXPORT).size,
                    @intCast(size),
                );
            }

            smi.symbol(coff).setSize(coff, @intCast(size));
        },
        .import_thunk,
        .nav,
        .uav,
        .lazy_code,
        .lazy_const_data,
        .builtin,
        => {},
        .placeholder,
        => unreachable,
    }
}

fn flushMember(coff: *Coff, mi: Member.Index) !void {
    const member = mi.get(coff);
    switch (member.kind) {
        .first_linker,
        .longnames,
        .import,
        => unreachable,
        .second_linker => {
            const Context = struct {
                coff: *Coff,
                indices: []u16,
                strings: []String,

                pub fn lessThan(ctx: @This(), lhs: usize, rhs: usize) bool {
                    return std.mem.lessThan(
                        u8,
                        ctx.strings[lhs].toSlice(ctx.coff),
                        ctx.strings[rhs].toSlice(ctx.coff),
                    );
                }

                pub fn swap(ctx: @This(), lhs: usize, rhs: usize) void {
                    std.mem.swap(u16, &ctx.indices[lhs], &ctx.indices[rhs]);
                    std.mem.swap(String, &ctx.strings[lhs], &ctx.strings[rhs]);
                }
            };

            // TODO: Does this sort need to also sort by linker input order (if names equal)?
            std.sort.pdqContext(0, coff.lib_string_table.items.len, Context{
                .coff = coff,
                .indices = coff.secondLinkerMemberIndicesSlice(),
                .strings = coff.lib_string_table.items,
            });

            var offset: usize = 0;
            var string_table = coff.secondLinkerMemberStringsSlice();
            for (coff.lib_string_table.items) |string| {
                const str = string.toSlice(coff);
                @memcpy(string_table[offset..][0..str.len], str);
                string_table[offset + str.len] = 0;
                offset += str.len + 1;
            }
        },
        .coff => {
            const file_offset: u32 = @intCast(member.header_ni.fileLocation(&coff.mf, false).offset);
            const first_linker_offsets = coff.firstLinkerMemberOffsetsSlice();
            for (member.first_linker_indices.values()) |mfli|
                first_linker_offsets[@backingInt(mfli)] = std.mem.nativeTo(u32, file_offset, .big);
        },
    }
}

fn flushExportsSort(coff: *Coff) void {
    const Context = struct {
        coff: *Coff,
        np: []std.coff.ExportNamePointerTableEntry,
        ord: []std.coff.ExportOrdinalTableEntry,
        entries: []ExportTable.Entry,
        nt: []const u8,

        pub fn lessThan(ctx: *const @This(), lhs: usize, rhs: usize) bool {
            const lhs_entry = &ctx.entries[ctx.coff.targetLoad(&ctx.ord[lhs].unbiased_ordinal)];
            const rhs_entry = &ctx.entries[ctx.coff.targetLoad(&ctx.ord[rhs].unbiased_ordinal)];
            return std.mem.lessThan(
                u8,
                ctx.nt[lhs_entry.name_index..][0..lhs_entry.name_len],
                ctx.nt[rhs_entry.name_index..][0..rhs_entry.name_len],
            );
        }

        pub fn swap(ctx: @This(), lhs: usize, rhs: usize) void {
            std.mem.swap(std.coff.ExportNamePointerTableEntry, &ctx.np[lhs], &ctx.np[rhs]);
            std.mem.swap(std.coff.ExportOrdinalTableEntry, &ctx.ord[lhs], &ctx.ord[rhs]);
        }
    };

    std.sort.pdqContext(0, coff.export_table.entries.count(), &Context{
        .coff = coff,
        .np = coff.exportNamePointerTableSlice(),
        .ord = coff.exportOrdinalTableSlice(),
        .entries = coff.export_table.entries.values(),
        .nt = coff.export_table.name_table_ni.slice(&coff.mf),
    });
}

fn flushSectionMerges(coff: *Coff) !void {
    while (coff.section_merge_pending_index < coff.section_merges.count()) : (coff.section_merge_pending_index += 1)
        try coff.flushSectionMerge(coff.section_merge_pending_index);
}

fn flushSectionMerge(coff: *Coff, index: u32) !void {
    assert(coff.isImage());
    const from = coff.section_merges.keys()[index];
    const to = coff.section_merges.values()[index];
    assert(from != to);

    log.debug("flushSectionMerge({s}->{s})", .{ from.toSlice(coff), to.toSlice(coff) });

    const opt_to_sec = coff.section_table.getPtr(to);
    if (coff.section_table.getPtr(from)) |from_sec| {
        const from_sym = from_sec.si.get(coff);
        if (opt_to_sec) |to_sec| {
            const to_sym = to_sec.si.get(coff);

            // TODO: Create a pseudo-section named `from` in `to`, copy `from_sec` ni into that pseudo section
            // TODO: Update .section_number for all contained syms
            // TODO: Remove `from_sec` from section table (set size = 0 and can do it in flushResized?).
            //       This is non-trivial as we can't leave holes in the section table.
            // TODO: Merge section flags
            _ = to_sym;
            return coff.base.comp.link_diags.fail("TODO implement section to section merge", .{});
        } else if (coff.pseudo_section_table.get(to)) |to_ps_si| {
            const to_sym = to_ps_si.get(coff);
            if (from_sym.section_number == to_sym.section_number)
                return;

            // TODO: Same as above, except place `from` into a node in `to_psmi`'s parent
            return coff.base.comp.link_diags.fail("TODO implement section to pseudosection merge", .{});
        }

        // If `to` doesn't exist, /MERGE is defined as renaming `from` to `to`.
        // No other path will create image-level sections, so we can safely rename this now
        const from_name = &from_sec.si.get(coff).section_number.header(coff).name;
        const to_slice = to.toSlice(coff);
        @memcpy(from_name[0..to_slice.len], to_slice);
        @memset(from_name[to_slice.len..], 0);
    } else if (coff.pseudo_section_table.getIndex(from)) |from_index| {
        const from_psmi: Node.PseudoSectionMapIndex = @fromBackingInt(@intCast(from_index));
        const from_sym = from_psmi.symbol(coff).get(coff);
        if (opt_to_sec) |to_sec| {
            const to_sym = to_sec.si.get(coff);
            if (from_sym.section_number == to_sym.section_number)
                return;

            // TODO: Move from_psmi's node into to_sec
            // TODO: Update .section_number for all contained syms
            // TODO: Merge section flags
            return coff.base.comp.link_diags.fail("TODO implement pseudosection to section merge", .{});
        } else if (coff.pseudo_section_table.get(to)) |to_ps_si| {
            const to_sym = to_ps_si.get(coff);
            if (from_sym.section_number == to_sym.section_number)
                return;

            // TODO: Same as above, but move from_psmi's node after to_psmi's node in its parent
            return coff.base.comp.link_diags.fail("TODO implement pseudosection to pseudosection merge", .{});
        }

        // Renaming pseudo-sections have no effect on the output, so this is a no-op.
    }
}

/// Windows refuses to load an image that takes more in memory.
const max_image_size = 2 << 30;
/// How much memory a section claims at most beyond its size, to grow into.
const max_virtual_growth = 64 << 20;

fn virtualSlide(coff: *Coff, start_section_index: usize, start_rva: u32) !void {
    var rva = start_rva;
    for (
        coff.section_table.values()[start_section_index..],
        coff.sectionTableSlice()[start_section_index..],
    ) |*section, *header| {
        const section_sym = section.si.get(coff);
        section_sym.rva = rva;
        coff.targetStore(&header.virtual_address, rva);
        try section_sym.ni.unwrap().?.childrenMoved(coff.base.comp.gpa, &coff.mf);
        // A debug section's virtual size is its exact length (see `flushDwarf`).
        rva = std.mem.alignForward(
            u32,
            rva + coff.targetLoad(&header.virtual_size),
            coff.optionalHeaderField(.section_alignment),
        );
    }
    switch (coff.optionalHeaderPtr()) {
        inline else => |optional_header| coff.targetStore(
            &optional_header.size_of_image,
            @intCast(rva),
        ),
    }
}

pub fn updateExports(
    coff: *Coff,
    pt: Zcu.PerThread,
    export_indices: []const Zcu.Export.Index,
) link.Error!void {
    // TODO: delete old exports from first/second linker member table
    // TODO: delete old exports from symbol table inside section
    const diags = &coff.base.comp.link_diags;
    for (export_indices) |export_index| {
        coff.updateExportInner(pt, export_index) catch |err| switch (err) {
            error.MappedFileIo => return diags.fail(
                "failed to write output file: {t}",
                .{coff.mf.io_err.?},
            ),
            else => |e| return e,
        };
    }
    coff.exports_complete = true;
}
/// Takes an export of an earlier update out of the alias list it is in. It can come back in another
/// order, or be the export of something else.
fn unlinkAlias(coff: *Coff, export_si: Symbol.Index) void {
    const export_sym = export_si.get(coff);
    const old_ni = export_sym.ni.unwrap() orelse return;
    var alias_si = switch (coff.getNode(old_ni)) {
        inline .nav, .uav => |mi| mi.symbol(coff),
        else => return,
    };
    while (true) {
        const alias_sym = alias_si.get(coff);
        if (alias_sym.flags.extra_tag != .next_alias_si) return;
        alias_si = alias_sym.extra.next_alias_si;
        if (alias_si != export_si) continue;
        alias_sym.extra = export_sym.extra;
        alias_sym.flags.extra_tag = export_sym.flags.extra_tag;
        return;
    }
}
fn updateExportInner(
    coff: *Coff,
    pt: Zcu.PerThread,
    export_index: Zcu.Export.Index,
) !void {
    const zcu = pt.zcu;
    const gpa = zcu.gpa;
    const ip = &zcu.intern_pool;

    const exp = export_index.ptr(zcu);

    try coff.symbols.ensureUnusedCapacity(gpa, 1);
    const exported_si: Symbol.Index = switch (exp.exported) {
        .nav => |nav| try coff.navSymbol(zcu, nav),
        .uav => |uav| @fromBackingInt(@intCast(@backingInt(try coff.lowerUav(
            pt,
            uav,
            Type.fromInterned(ip.typeOf(uav)).abiAlignment(zcu),
        )))),
    };
    switch (exp.exported) {
        .nav => |nav| log.debug("updateExports({f}) = {d}", .{ ip.getNav(nav).fqn.fmt(ip), exported_si }),
        .uav => |uav| log.debug("updateExports(@as({f}, {f})) = {d}", .{
            Type.fromInterned(ip.typeOf(uav)).fmt(pt),
            Value.fromInterned(uav).fmtValue(pt),
            exported_si,
        }),
    }
    while (try coff.resolve(pt.tid)) {}
    while (try coff.idle(pt.tid)) {}

    const machine = coff.targetLoad(&coff.headerPtr().machine);
    const exported_ni = exported_si.node(coff);

    const @"export" = export_index.ptr(zcu);
    const name = @"export".opts.name.toSlice(ip);

    // TODO: add an errMsg if this conflicts with an existing symbol
    const export_si = try coff.globalSymbol(.{ .name = name });
    // Only now: `globalSymbol` can move the list of symbols.
    const exported_sym = exported_si.get(coff);
    const export_sym = export_si.get(coff);
    coff.unlinkAlias(export_si);
    export_sym.ni = .wrap(exported_ni);
    export_sym.rva = exported_sym.rva;
    export_sym.section_number = exported_sym.section_number;
    if (@"export".opts.linkage == .weak and !coff.isImage()) {
        // exported_si needs to be ahead of export_si in the symbol table,
        // so that its sti is known when creating the weak external aux entry
        try coff.pendingSymbolTableEntry(exported_si);
        export_sym.flags.weak_external_strat = .alias;
        export_sym.setValue(.{ .weak_alias_si = exported_si });
    }
    defer export_si.applyTargetRelocs(coff, .none) catch unreachable;

    // The last symbol in the alias list holds the size
    var last_alias_sym = exported_sym;
    while (last_alias_sym.flags.extra_tag == .next_alias_si)
        last_alias_sym = last_alias_sym.extra.next_alias_si.get(coff);
    export_sym.setExtra(.{ .size = last_alias_sym.extra.size });
    last_alias_sym.setExtra(.{ .next_alias_si = export_si });

    if (!coff.isImage()) return;

    const entries_ctx = ExportTable.Adapter{ .coff = coff };
    const gop = try coff.export_table.entries.getOrPutAdapted(
        gpa,
        name,
        entries_ctx,
    );

    if (!gop.found_existing) {
        errdefer _ = coff.export_table.entries.pop();

        const export_count = coff.export_table.entries.count();
        if (export_count > std.math.maxInt(@FieldType(std.coff.ExportDirectoryTable, "number_of_entries")))
            return coff.base.comp.link_diags.fail("exceeded maximum number of exports", .{});

        const name_index: u32 = @intCast(coff.export_table.name_table_ni.location(&coff.mf).resolve(&coff.mf)[1]);
        const new_name_table_size = name_index + name.len + 1;
        if (new_name_table_size > std.math.maxInt(@FieldType(ExportTable.Entry, "name_index")))
            return coff.base.comp.link_diags.fail("exports name table limit reached", .{});

        try coff.export_table.name_table_ni.resizeLeaf(&coff.mf, gpa, new_name_table_size);

        const name_table_slice = coff.export_table.name_table_ni.slice(&coff.mf);
        @memcpy(name_table_slice[name_index..][0 .. name.len + 1], name[0 .. name.len + 1]);

        // If the new name sorts after the current tail of the sorted list, we don't need to re-sort
        {
            const ordinal_table_slice = coff.exportOrdinalTableSlice();
            if (ordinal_table_slice.len > 0 and !coff.export_table.pending_sort) {
                const tail_index: ExportTable.Ordinal =
                    @fromBackingInt(@intCast(ordinal_table_slice[ordinal_table_slice.len - 1].unbiased_ordinal));
                const tail_entry = tail_index.get(coff);
                const tail_name = name_table_slice[tail_entry.name_index..][0..tail_entry.name_len];
                coff.export_table.pending_sort = std.mem.lessThan(u8, name, tail_name);
            }
        }

        const edt = coff.exportDirectoryTable();
        coff.targetStore(&edt.number_of_names, @intCast(export_count));
        edt.number_of_entries = edt.number_of_names;

        // TODO: These should all be resized ahead of time to fit all exports
        //       after https://github.com/ziglang/zig/issues/23616
        try coff.export_table.export_address_table_si.node(coff).resizeLeaf(
            &coff.mf,
            gpa,
            export_count * @sizeOf(std.coff.ExportAddressTableEntry),
        );

        try coff.export_table.name_pointer_table_ni.resizeLeaf(
            &coff.mf,
            gpa,
            export_count * @sizeOf(std.coff.ExportNamePointerTableEntry),
        );

        try coff.export_table.ordinal_table_ni.resizeLeaf(
            &coff.mf,
            gpa,
            export_count * @sizeOf(std.coff.ExportOrdinalTableEntry),
        );

        coff.targetStore(
            &coff.exportNamePointerTableSlice()[gop.index].name_rva,
            @intCast(coff.computeNodeRva(coff.export_table.name_table_ni) + name_index),
        );
        coff.targetStore(
            &coff.exportOrdinalTableSlice()[gop.index].unbiased_ordinal,
            @intCast(gop.index),
        );

        gop.value_ptr.* = .{
            .si = export_si,
            .name_index = @intCast(name_index),
            .name_len = @intCast(name.len),
            .export_address_table_ri = @fromBackingInt(@intCast(coff.relocs.items.len)),
        };

        try coff.addReloc(
            coff.export_table.export_address_table_si,
            @intCast(@sizeOf(std.coff.ExportAddressTableEntry) * gop.index),
            export_si,
            .{ .known = 0 },
            switch (machine) {
                else => |tag| @panic(@tagName(tag)),
                .AMD64 => .{ .AMD64 = .ADDR32NB },
                .I386 => .{ .I386 = .DIR32NB },
            },
        );
    } else {
        gop.value_ptr.si = export_si;
        const reloc = gop.value_ptr.*.export_address_table_ri.get(coff);
        reloc.target = export_si;
    }
}

fn dumpStderr(coff: *Coff, tid: Zcu.PerThread.Id) !void {
    const comp = coff.base.comp;
    const io = comp.io;
    var buffer: [512]u8 = undefined;
    const stderr = try io.lockStderr(&buffer, null);
    defer io.unlockStderr();
    const w = &stderr.file_writer.interface;
    _ = try coff.dump(w, tid);
}

pub fn dump(coff: *Coff, w: *Io.Writer, tid: Zcu.PerThread.Id) !link.File.DumpResult {
    if (coff.options.enable_link_snapshots) {
        try coff.printNode(tid, w, .root, 0);
        try w.writeAll("Section table:\n");
        for (coff.section_table.keys(), coff.section_table.values()) |name, sec|
            try coff.printSection(w, name, sec.si);
        try w.writeAll("Symbol table:\n");
        for (1..coff.symbols.items.len) |si|
            try coff.printSymbol(w, tid, @fromBackingInt(@intCast(si)));

        return .enabled;
    }
    return .disabled;
}

fn printSection(coff: *Coff, w: *Io.Writer, name: String, si: Symbol.Index) !void {
    const sym = si.get(coff);
    try w.print("{d:0>6}@{d:0>2} {x:08} n{d:0>8} | {s}\n", .{
        si,
        sym.section_number,
        if (sym.flags.extra_tag == .size) sym.extra.size else 0,
        sym.ni,
        name.toSlice(coff),
    });
}

fn printSymbol(
    coff: *Coff,
    w: *Io.Writer,
    tid: Zcu.PerThread.Id,
    si: Symbol.Index,
) !void {
    const sym = si.get(coff);
    try w.print("{d:0>6}@{d:0>2} {x:08} {s} {s} {s} n{d:0>8}+{x:08}:{s: <26} | {x:08} ", .{
        si,
        sym.section_number,
        if (sym.flags.extra_tag == .size)
            @as(u64, sym.extra.size)
        else if (sym.ni.unwrap()) |ni|
            ni.location(&coff.mf).resolve(&coff.mf)[1]
        else
            0,
        switch (sym.flags.value_tag) {
            .none => "xx",
            .weak_alias_name => "an",
            .weak_alias_si => "as",
            .node_offset => "no",
        },
        switch (sym.flags.extra_tag) {
            .size => "sz",
            .isli => "li",
            .next_alias_si => "na",
        },
        switch (sym.flags.type) {
            .unknown => "u",
            .code => "c",
            .data => "d",
        },
        sym.ni,
        if (sym.flags.value_tag == .node_offset) sym.value.node_offset else 0,
        if (sym.ni.unwrap()) |ni| @tagName(coff.getNode(ni)) else "",
        sym.rva,
    });

    if (sym.gmi != .none) {
        try w.print("G {f}\n", .{fmtGlobalName(coff, sym.gmi)});
    } else {
        try w.writeAll("| ");
        try coff.printNodeName(w, tid, coff.getNode(sym.ni.unwrap().?));
        if (sym.flags.extra_tag == .isli)
            try w.print(" | {s}", .{sym.extra.isli.name(coff).toSlice(coff)});
        try w.writeByte('\n');
    }
}

const FmtGlobalName = struct { coff: *Coff, gmi: Node.GlobalMapIndex };

fn fmtGlobalName(coff: *Coff, gmi: Node.GlobalMapIndex) std.fmt.Alt(FmtGlobalName, globalNameEscape) {
    return .{ .data = .{ .coff = coff, .gmi = gmi } };
}

fn globalNameEscape(data: FmtGlobalName, w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (data.gmi == .none) return;
    try w.writeAll(data.gmi.name(data.coff).toSlice(data.coff));
    if (data.gmi.libName(data.coff).unwrap()) |lib_name|
        try w.print("({s})", .{lib_name.toSlice(data.coff)});
}

fn printNodeName(
    coff: *Coff,
    w: *std.Io.Writer,
    tid: Zcu.PerThread.Id,
    node: Node,
) !void {
    switch (node) {
        else => {},
        .image_section => |si| try w.print("({s})", .{
            std.mem.sliceTo(&si.get(coff).section_number.header(coff).name, 0),
        }),
        .input_section => |isi| {
            const ioi = isi.input(coff);
            const is = isi.inputSection(coff);
            try w.print("({f}{f}, {s}", .{
                ioi.path(coff).fmtEscapeString(),
                fmtMemberNameString(ioi.memberName(coff)),
                coff.getNode(is.si.node(coff).parent(&coff.mf).unwrap().?).object_section.name(coff).toSlice(coff),
            });
            if (is.comdat_si != .null) {
                const comdat_sym = is.comdat_si.get(coff);
                const comdat_name = if (comdat_sym.gmi != .none)
                    comdat_sym.gmi.name(coff).toSlice(coff)
                else
                    coff.input_symbols.items[@backingInt(comdat_sym.extra.isli)].name.toSlice(coff);

                try w.print("={s}", .{comdat_name});
            }
            try w.writeAll(")");
        },
        .import_lookup_table,
        .import_address_table,
        .import_hint_name_table,
        => |import_index| try w.print("({s})", .{
            std.mem.sliceTo(import_index.get(coff).import_hint_name_table_ni.sliceConst(&coff.mf), 0),
        }),
        inline .pseudo_section, .object_section => |smi| try w.print("({s})", .{
            smi.name(coff).toSlice(coff),
        }),
        .import_thunk,
        => |gmi| {
            try w.writeByte('(');
            if (gmi.libName(coff).toSlice(coff)) |lib_name| try w.print("{s}.dll, ", .{lib_name});
            try w.print("{s})", .{gmi.name(coff).toSlice(coff)});
        },
        .nav => |nmi| {
            const zcu = coff.base.comp.zcu.?;
            const ip = &zcu.intern_pool;
            const nav = ip.getNav(nmi.navIndex(coff));
            try w.print("({f}, {f})", .{
                Type.fromInterned(ip.typeOf(nav.resolved.?.value)).fmt(.{ .zcu = zcu, .tid = tid }),
                nav.fqn.fmt(ip),
            });
        },
        .uav => |umi| {
            const zcu = coff.base.comp.zcu.?;
            const val: Value = .fromInterned(umi.uavValue(coff));
            try w.print("({f}, {f})", .{
                val.typeOf(zcu).fmt(.{ .zcu = zcu, .tid = tid }),
                val.fmtValue(.{ .zcu = zcu, .tid = tid }),
            });
        },
        inline .lazy_code, .lazy_const_data => |lmi| try w.print("({f})", .{
            Type.fromInterned(lmi.lazySymbol(coff).ty).fmt(.{
                .zcu = coff.base.comp.zcu.?,
                .tid = tid,
            }),
        }),
        .builtin => |si| {
            const sym = si.get(coff);
            if (sym.gmi != .none) {
                try w.writeByte('(');
                if (sym.gmi.libName(coff).toSlice(coff)) |lib_name| try w.print("{s}.dll, ", .{lib_name});
                try w.print("{s})", .{sym.gmi.name(coff).toSlice(coff)});
            }
        },
    }
}

pub fn printNode(
    coff: *Coff,
    tid: Zcu.PerThread.Id,
    w: *Io.Writer,
    ni: MappedFile.Node.Index,
    indent: usize,
) !void {
    const node = coff.getNode(ni);
    try w.splatByteAll(' ', indent);
    try w.writeAll(@tagName(node));
    try coff.printNodeName(w, tid, node);
    {
        const mf_node = &coff.mf.nodes.items[@backingInt(ni)];
        const off, const size = mf_node.location().resolve(&coff.mf);
        try w.print(" index={d} offset=0x{x} size=0x{x} align=0x{x} {t}{s}{s}{s}\n", .{
            @backingInt(ni),
            off,
            size,
            mf_node.flags.alignment.toByteUnits(),
            mf_node.flags.position,
            if (mf_node.flags.moved) " moved" else "",
            if (mf_node.flags.resized) " resized" else "",
            if (mf_node.flags.has_content) " has_content" else "",
        });
    }
    if (ni.first(&coff.mf).unwrap()) |first_ni| {
        // non-leaf, just print children
        var child_ni = first_ni;
        while (true) {
            try coff.printNode(tid, w, child_ni, indent + 1);
            child_ni = child_ni.next(&coff.mf).unwrap() orelse break;
        }
        return;
    }
    const file_loc = ni.fileLocation(&coff.mf, false);
    if (file_loc.size == 0) return;
    var address = file_loc.offset;
    const line_len = 0x10;
    var line_it = std.mem.window(
        u8,
        coff.mf.memory_map.memory[@intCast(file_loc.offset)..][0..@intCast(file_loc.size)],
        line_len,
        line_len,
    );
    while (line_it.next()) |line_bytes| : (address += line_len) {
        try w.splatByteAll(' ', indent + 1);
        try w.print("{x:0>8}  ", .{address});
        for (line_bytes) |byte| try w.print("{x:0>2} ", .{byte});
        try w.splatByteAll(' ', 3 * (line_len - line_bytes.len) + 1);
        for (line_bytes) |byte| try w.writeByte(if (std.ascii.isPrint(byte)) byte else '.');
        try w.writeByte('\n');
    }
}
