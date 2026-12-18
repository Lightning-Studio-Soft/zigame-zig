pub fn addCases(ctx: *LinkContext) void {
    // Before ctor-dtor, which returns from this function when there is no libc.
    addDrectveLongArgument(ctx);
    addImportNameExportas(ctx);
    addWeakAliasNoArchiveLoad(ctx);
    addObjectSectionAlignment(ctx);
    addCtorsDtorsPriority(ctx);
    addTlsCallbacks(ctx);
    addTlsCallbackReadOnly(ctx);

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

fn addObjectSectionAlignment(ctx: *LinkContext) void {
    const case = ctx.includeTest("object-section-alignment") orelse return;

    // With -fdata-sections each global is its own `.data$name` section, with its own alignment,
    // and these sort into `.data` by name: blob16, blob32, blob4, blob64, blob8, odd1, odd3, two.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_flags = &.{"-fdata-sections"},
        .c_source_bytes =
        \\_Alignas(4) char blob4[4] = {1};
        \\_Alignas(8) char blob8[8] = {1};
        \\_Alignas(16) char blob16[16] = {1};
        \\_Alignas(32) char blob32[32] = {1};
        \\_Alignas(64) char blob64[64] = {1};
        \\char odd1[1] = {1};
        \\char odd3[3] = {1};
        \\short two = 1;
        \\static int misaligned(const void *pointer, unsigned long long alignment) {
        \\    return (unsigned long long)pointer % alignment != 0;
        \\}
        \\int misaligned_count(void) {
        \\    return misaligned(blob4, 4) + misaligned(blob8, 8) + misaligned(blob16, 16) +
        \\        misaligned(blob32, 32) + misaligned(blob64, 64) + misaligned(&two, 2);
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn misaligned_count() c_int;
        \\pub fn main() u8 {
        \\    return @intCast(misaligned_count());
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

fn addCtorsDtorsPriority(ctx: *LinkContext) void {
    if (!ctx.link_libc) return;
    const case = ctx.includeTest("ctors-dtors-priority") orelse return;

    // GNU order: constructors by priority (`.ctors.NNNNN`), then the plain ones (`.ctors`);
    // destructors the other way round. The last destructor reports what it saw:
    // 42 when both orders hold, 1 for a wrong destructor order, 2 for a wrong constructor order.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#include <stdlib.h>
        \\static int order[3];
        \\static int count;
        \\static int constructors_in_order;
        \\static void note(int id) {
        \\    if (count < 3) order[count] = id;
        \\    count++;
        \\}
        \\static int seen(int first, int second, int third) {
        \\    return count == 3 && order[0] == first && order[1] == second && order[2] == third;
        \\}
        \\__attribute__((constructor(101))) static void construct_early(void) { note(1); }
        \\__attribute__((constructor)) static void construct_plain(void) { note(2); }
        \\__attribute__((constructor(60000))) static void construct_late(void) { note(3); }
        \\void check_constructors(void) {
        \\    constructors_in_order = seen(1, 3, 2);
        \\    count = 0;
        \\}
        \\__attribute__((destructor)) static void destroy_plain(void) { note(2); }
        \\__attribute__((destructor(60000))) static void destroy_late(void) { note(3); }
        \\__attribute__((destructor(101))) static void destroy_early(void) {
        \\    note(1);
        \\    exit(!constructors_in_order ? 2 : seen(2, 3, 1) ? 42 : 1);
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn check_constructors() void;
        \\pub fn main() void {
        \\    check_constructors();
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 42 } });
}

fn addTlsCallbackReadOnly(ctx: *LinkContext) void {
    if (!ctx.link_libc) return;
    const case = ctx.includeTest("tls-callback-read-only") orelse return;

    // Rust's std keeps its TLS callback in a read-only `.CRT$XLB`, while the MinGW CRT's `.CRT$X*`
    // sections are writable: one `.CRT` table holds both.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#include <windows.h>
        \\static int process_attach_calls;
        \\static void NTAPI on_tls(PVOID module, DWORD reason, PVOID reserved) {
        \\    (void)module;
        \\    (void)reserved;
        \\    if (reason == DLL_PROCESS_ATTACH) process_attach_calls++;
        \\}
        \\__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK tls_callback = on_tls;
        \\int process_attach_count(void) { return process_attach_calls; }
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn process_attach_count() c_int;
        \\pub fn main() u8 {
        \\    return @intCast(process_attach_count());
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 1 } });
}

fn addTlsCallbacks(ctx: *LinkContext) void {
    if (!ctx.link_libc) return;
    const case = ctx.includeTest("tls-callbacks") orelse return;

    // The loader calls the callbacks of the `.CRT$XL*` table, read up to its first null.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#include <windows.h>
        \\static int process_attach_calls;
        \\static void NTAPI on_tls(PVOID module, DWORD reason, PVOID reserved) {
        \\    (void)module;
        \\    (void)reserved;
        \\    if (reason == DLL_PROCESS_ATTACH) process_attach_calls++;
        \\}
        \\__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK tls_callback = on_tls;
        \\int process_attach_count(void) { return process_attach_calls; }
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn process_attach_count() c_int;
        \\pub fn main() u8 {
        \\    return @intCast(process_attach_count());
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 1 } });
}

const LinkContext = @import("../tests.zig").LinkContext;
const std = @import("std");
