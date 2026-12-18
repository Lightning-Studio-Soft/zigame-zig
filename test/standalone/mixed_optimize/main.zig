const std = @import("std");
const fast = @import("fast");

pub const panic = std.debug.FullPanic(onPanic);

fn onPanic(msg: []const u8, _: ?usize) noreturn {
    std.process.exit(if (std.mem.eql(u8, msg, "integer overflow")) 0 else 3);
}

/// Called by the optimized module with lanes that overflow.
pub fn scale(v: @Vector(16, u8), k: u8) @Vector(16, u8) {
    return v * @as(@Vector(16, u8), @splat(k));
}

var window: [std.compress.flate.max_window_len]u8 = undefined;
var out_buf: [1 << 12]u8 = undefined;

/// std is Debug code here too, and its flate compressor checks vector multiplications for
/// overflow: a module pass of the optimized pipeline that rewrote such a check left code that
/// x86's fast instruction selector cannot lower.
fn deflate(in: []const u8) !usize {
    var out: std.Io.Writer = .fixed(&out_buf);
    var c = try std.compress.flate.Compress.init(&out, &window, .raw, .default);
    try c.writer.writeAll(in);
    try c.finish();
    return out.end;
}

pub fn main() void {
    const len = deflate("a Debug function keeps its checks, and a Debug function keeps its checks") catch std.process.exit(6);
    if (len == 0 or fast.sum(10) != 45) std.process.exit(4);
    _ = fast.big(200);
    std.process.exit(5);
}
