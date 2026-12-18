//! Fails when an image keeps room it does not use: a section whose raw data runs more than a page
//! past its virtual size, a page of zeros in `.text`, `.debug_info` or `.debug_line`, or more than a
//! page after the sections. (A section with no file offset, as `.bss` has, may still take its size
//! in the file.)
const std = @import("std");

const page = 4096;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) return error.BadUsage; // usage: 'packed_image_check <image>'

    const image = try std.Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(1 << 30));
    const pe = std.mem.readInt(u32, image[0x3c..][0..4], .little);
    const number_of_sections = std.mem.readInt(u16, image[pe + 6 ..][0..2], .little);
    const size_of_optional_header = std.mem.readInt(u16, image[pe + 20 ..][0..2], .little);
    const section_table = pe + 24 + size_of_optional_header;
    // A name longer than 8 bytes is "/" and its offset in the string table, after the symbols.
    const pointer_to_symbol_table = std.mem.readInt(u32, image[pe + 12 ..][0..4], .little);
    const number_of_symbols = std.mem.readInt(u32, image[pe + 16 ..][0..4], .little);
    const strings = image[pointer_to_symbol_table + 18 * number_of_symbols ..];

    var failed = false;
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
        const size_of_raw_data = std.mem.readInt(u32, header[16..20], .little);
        const pointer_to_raw_data = std.mem.readInt(u32, header[20..24], .little);
        if (size_of_raw_data == 0) continue;
        if (pointer_to_raw_data == 0) {
            unplaced += size_of_raw_data;
            continue;
        }
        end = @max(end, pointer_to_raw_data + size_of_raw_data);

        if (size_of_raw_data > virtual_size + page) {
            std.debug.print("section {s}: {d} bytes in the file for {d} in memory\n", .{ name, size_of_raw_data, virtual_size });
            failed = true;
        }
        // Code, and the debug sections whose entries are packed, hold no page of zeros.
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
            if (longest >= page) {
                std.debug.print("section {s}: a run of {d} zero bytes\n", .{ name, longest });
                failed = true;
            }
        }
    }
    if (image.len > end + unplaced + page) {
        std.debug.print("file: {d} bytes after the sections\n", .{image.len - end - unplaced});
        failed = true;
    }
    if (failed) std.process.exit(1);
}
