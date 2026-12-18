const std = @import("std");

/// A Debug root module that imports a ReleaseFast one: LLVM optimizes the import, while the root's
/// functions keep a Debug build's code, their overflow checks included.
pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test it");
    b.default_step = test_step;

    const fast = b.createModule(.{
        .root_source_file = b.path("fast.zig"),
        .target = b.graph.host,
        .optimize = .fast,
    });
    const exe = b.addExecutable(.{
        .name = "mixed_optimize",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = b.graph.host,
            .optimize = .debug,
            .imports = &.{.{ .name = "fast", .module = fast }},
        }),
        .use_llvm = true,
    });

    // The program exits 0 only from its panic handler, on the Debug function's overflow.
    const run = b.addRunArtifact(exe);
    run.expectExitCode(0);
    test_step.dependOn(&run.step);
}
