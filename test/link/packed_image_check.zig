//! Fails when an image keeps room it does not use: headers or a section whose raw data runs past
//! their size rounded up to the file alignment, a run of zeros in `.text`, `.debug_info` or
//! `.debug_line` longer than any alignment asks for, or more than a page after the sections. (A
//! section with no file offset, as `.bss` has, may still take its size in the file.) Fails too when
//! Windows would refuse to load it: the sections must lie end to end in memory, the first at the
//! headers' size rounded up to the section alignment, and the image must end with the last. A section
//! that claims more memory than it has data (one that cannot be written) counts as room kept too: a large image must stay below 2 GiB.
const std = @import("std");

const page = 4096;
/// Functions are aligned to at most 64 bytes, and DWARF entries to none.
const longest_zero_run = 1024;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) return error.BadUsage; // usage: 'packed_image_check <image>'

    const image = try std.Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(1 << 30));
    const pe = std.mem.readInt(u32, image[0x3c..][0..4], .little);
    const number_of_sections = std.mem.readInt(u16, image[pe + 6 ..][0..2], .little);
    const size_of_optional_header = std.mem.readInt(u16, image[pe + 20 ..][0..2], .little);
    const optional_header = pe + 24;
    const section_alignment = std.mem.readInt(u32, image[optional_header + 32 ..][0..4], .little);
    const file_alignment = std.mem.readInt(u32, image[optional_header + 36 ..][0..4], .little);
    const size_of_image = std.mem.readInt(u32, image[optional_header + 56 ..][0..4], .little);
    const size_of_headers = std.mem.readInt(u32, image[optional_header + 60 ..][0..4], .little);
    const section_table = optional_header + size_of_optional_header;
    // A name longer than 8 bytes is "/" and its offset in the string table, after the symbols.
    const pointer_to_symbol_table = std.mem.readInt(u32, image[pe + 12 ..][0..4], .little);
    const number_of_symbols = std.mem.readInt(u32, image[pe + 16 ..][0..4], .little);
    const strings = image[pointer_to_symbol_table + 18 * number_of_symbols ..];

    var failed = false;
    const headers_len: u32 = @intCast(section_table + 40 * number_of_sections);
    if (size_of_headers > std.mem.alignForward(u32, headers_len, file_alignment)) {
        std.debug.print("headers: {d} bytes in the file for {d}\n", .{ size_of_headers, headers_len });
        failed = true;
    }
    var next_rva = std.mem.alignForward(u32, size_of_headers, section_alignment);
    var end: usize = 0;
    var unplaced: usize = 0;
    for (0..number_of_sections) |i| {
        const header = image[section_table + 40 * i ..][0..40];
        const short_name = std.mem.sliceTo(header[0..8], 0);
        const name = if (std.mem.startsWith(u8, short_name, "/"))
            std.mem.sliceTo(strings[try std.fmt.parseInt(u32, short_name[1..], 10)..], 0)
        else
            short_name;
        const virtual_size = std.mem.readInt(u32, header[8..12], .little);
        const virtual_address = std.mem.readInt(u32, header[12..16], .little);
        if (virtual_address != next_rva) {
            std.debug.print("section {s}: at 0x{x} in memory, where the loader wants 0x{x}\n", .{ name, virtual_address, next_rva });
            failed = true;
        }
        next_rva = std.mem.alignForward(u32, virtual_address + virtual_size, section_alignment);
        const size_of_raw_data = std.mem.readInt(u32, header[16..20], .little);
        const pointer_to_raw_data = std.mem.readInt(u32, header[20..24], .little);
        const writable = std.mem.readInt(u32, header[36..40], .little) & 0x80000000 != 0;
        // What can be written may leave its zeros out of the file.
        if (!writable and virtual_size > std.mem.alignForward(u32, @max(size_of_raw_data, 1), section_alignment)) {
            std.debug.print("section {s}: {d} bytes in memory for {d} in the file\n", .{ name, virtual_size, size_of_raw_data });
            failed = true;
        }
        if (size_of_raw_data == 0) continue;
        if (pointer_to_raw_data == 0) {
            unplaced += size_of_raw_data;
            continue;
        }
        end = @max(end, pointer_to_raw_data + size_of_raw_data);

        if (size_of_raw_data > std.mem.alignForward(u32, virtual_size, file_alignment)) {
            std.debug.print("section {s}: {d} bytes in the file for {d} in memory\n", .{ name, size_of_raw_data, virtual_size });
            failed = true;
        }
        // Code, and the debug sections whose entries are packed, hold no long run of zeros.
        const dense = for ([_][]const u8{ ".text", ".debug_info", ".debug_line" }) |dense_name| {
            if (std.mem.eql(u8, name, dense_name)) break true;
        } else false;
        if (dense) {
            var longest: usize = 0;
            var run: usize = 0;
            for (image[pointer_to_raw_data..][0..@min(size_of_raw_data, virtual_size)]) |byte| {
                run = if (byte == 0) run + 1 else 0;
                longest = @max(longest, run);
            }
            if (longest > longest_zero_run) {
                std.debug.print("section {s}: a run of {d} zero bytes\n", .{ name, longest });
                failed = true;
            }
        }
    }
    if (size_of_image != next_rva) {
        std.debug.print("image: 0x{x} bytes in memory, where the sections end at 0x{x}\n", .{ size_of_image, next_rva });
        failed = true;
    }
    if (size_of_image > 2 << 30) {
        std.debug.print("image: {d} bytes in memory, and Windows loads at most 2 GiB\n", .{size_of_image});
        failed = true;
    }
    if (image.len > end + unplaced + page) {
        std.debug.print("file: {d} bytes after the sections\n", .{image.len - end - unplaced});
        failed = true;
    }
    if (failed) std.process.exit(1);
}
