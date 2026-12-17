pub fn addCases(ctx: *LinkContext) void {
    if (ctx.includeTest("many-long-section-names")) |case| {
        // Each long name grows the linker's string table; an object section's name must be read
        // again after that, not through a slice taken before it moved.
        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\const std = @import("std");
            \\const long_part: [200]u8 = @splat('l');
            \\fn Value(comptime index: u32) type {
            \\    return struct {
            \\        var value: u32 linksection(std.fmt.comptimePrint(".data${d}_{s}", .{ index, &long_part })) = index;
            \\    };
            \\}
            \\pub fn main() u8 {
            \\    var sum: u32 = 0;
            \\    inline for (0..64) |index| sum += Value(index).value;
            \\    return @intCast(sum % 256);
            \\}
            ,
        });

        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 2016 % 256 } });
    }
}

const LinkContext = @import("../tests.zig").LinkContext;
