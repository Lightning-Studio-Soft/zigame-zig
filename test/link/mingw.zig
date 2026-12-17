pub fn addCases(ctx: *LinkContext) void {
    // Before ctor-dtor, which returns from this function when there is no libc.
    addDrectveLongArgument(ctx);
    addImportNameExportas(ctx);
    addWeakAliasNoArchiveLoad(ctx);

    if (ctx.includeTest("ctor-dtor")) |case| {
        if (!ctx.link_libc) return;

        const obj = case.addObject(.{
            .name = "obj",
            .use_llvm = true,
            .use_lld = true,
            .c_source_bytes =
            \\#include <stdlib.h>
            \\int foo;
            \\__attribute__((constructor))
            \\static void init_foo() {
            \\    foo = 42;
            \\}
            \\__attribute__((destructor))
            \\static void deinit_foo() {
            \\    exit(42);
            \\}
            ,
        });

        const lib = case.addLibrary(.static, .{
            .name = "lib",
            .name_prefix = false,
            .name_target = false,
        });
        lib.root_module.addObject(obj);

        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\extern var foo: u32; 
            \\pub fn main() !u8 {
            \\    if (foo != 42) return 1;
            \\    return 2;
            \\}
            ,
        });
        exe.root_module.addObject(obj);

        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 42 } });
    }
}

fn addDrectveLongArgument(ctx: *LinkContext) void {
    const case = ctx.includeTest("drectve-long-argument") orelse return;

    // MinGW's libc++ objects carry `-exclude-symbols:` arguments longer than 128 bytes.
    const long_name = "long_name_" ++ @as([300]u8, @splat('x'));
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes = "__asm__(\".section .drectve,\\\"yni\\\"\\n\\t.ascii \\\" -exclude-symbols:" ++
            long_name ++ "\\\"\\n\\t.text\");\nint " ++ long_name ++ "(void) { return 42; }\n",
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes = "extern fn " ++ long_name ++ "() c_int;\n" ++
            "pub fn main() u8 {\n    return @intCast(" ++ long_name ++ "());\n}\n",
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 42 } });
}

fn addImportNameExportas(ctx: *LinkContext) void {
    if (!ctx.link_libc) return;
    const case = ctx.includeTest("import-name-exportas") orelse return;

    // In Debug C, assert() calls _assert, whose MinGW wrapper imports a function the DLL
    // exports under another name: an import header with the name type NAME_EXPORTAS.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#include <assert.h>
        \\int checked_value(int value) {
        \\    assert(value == 7);
        \\    return value * 6;
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn checked_value(value: c_int) c_int;
        \\pub fn main() u8 {
        \\    return @intCast(checked_value(7));
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 42 } });
}

fn addWeakAliasNoArchiveLoad(ctx: *LinkContext) void {
    const case = ctx.includeTest("weak-alias-no-archive-load") orelse return;

    // A weak definition is a weak external whose alias holds the definition. It never loads an
    // archive member: here the member that also defines it would clash with `other_value`.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\__attribute__((weak)) int shared_value(void) { return 42; }
        \\int obj_value(void) { return shared_value(); }
        ,
    });
    const member = case.addObject(.{
        .name = "member",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\__attribute__((weak)) int shared_value(void) { return 1; }
        \\int other_value = 1;
        ,
    });
    const lib = case.addLibrary(.static, .{
        .name = "lib",
        .use_llvm = true,
        .use_lld = true,
    });
    lib.root_module.addObject(member);

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn obj_value() c_int;
        \\export var other_value: c_int = 2;
        \\pub fn main() u8 {
        \\    return @intCast(obj_value());
        \\}
        ,
    });
    exe.root_module.addObject(obj);
    exe.root_module.linkLibrary(lib);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 42 } });
}

const LinkContext = @import("../tests.zig").LinkContext;
const std = @import("std");
