pub fn addCases(ctx: *LinkContext) void {
    if (ctx.target.result.cpu.arch == .x86_64) {
        // The unwind tests build on the frame layout of the self-hosted backend.
        if (!ctx.use_llvm) {
            addUnwindZigFrames(ctx);
            addUnwindCFrames(ctx);
            addUnwindLongjmp(ctx);
        }
        addCalleeSavedXmm(ctx);
        addStackTraceLines(ctx);
    }

    if (ctx.includeTest("gnu-archive")) |case| {
        // MinGW's and Rust's `ar` write an archive whose only symbol table is the first linker
        // member, followed by the long names; the members' names are long enough to be there.
        const first = case.addObject(.{
            .name = "first-member-with-a-long-name",
            .use_llvm = true,
            .use_lld = true,
            .c_source_bytes = "int gnu_first(void) { return 40; }",
        });
        const second = case.addObject(.{
            .name = "second-member-with-a-long-name",
            .use_llvm = true,
            .use_lld = true,
            .c_source_bytes = "int gnu_second(void) { return 2; }",
        });
        const ar = ctx.b.addSystemCommand(&.{ ctx.b.graph.zig_exe, "ar", "--format=gnu", "rcs" });
        const archive = ar.addOutputFileArg("libgnu.a");
        ar.addFileArg(first.getEmittedBin());
        ar.addFileArg(second.getEmittedBin());

        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\extern fn gnu_first() c_int;
            \\extern fn gnu_second() c_int;
            \\pub fn main() u8 {
            \\    return @intCast(gnu_first() + gnu_second() - 42);
            \\}
            ,
        });
        exe.root_module.addObjectFile(archive);
        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 0 } });
    }

    if (ctx.includeTest("many-sections")) |case| {
        // A section per function, each with its unwind sections: 9000 sections, more than a u16
        // times nine can count.
        var source: @import("std").ArrayList(u8) = .empty;
        for (0..3000) |i| source.print(ctx.b.allocator, "int f{d}(void) {{ return {d}; }}\n", .{ i, i }) catch @panic("OOM");
        const obj = case.addObject(.{
            .name = "obj",
            .use_llvm = true,
            .use_lld = true,
            .c_source_bytes = source.items,
            .c_source_flags = &.{"-ffunction-sections"},
        });
        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\extern fn f2999() c_int;
            \\pub fn main() u8 {
            \\    return if (f2999() == 2999) 0 else 1;
            \\}
            ,
        });
        exe.root_module.addObject(obj);
        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 0 } });
    }

    if (ctx.includeTest("packed-image")) |case| {
        // A node grows a quarter ahead, and one that moves leaves its old range behind; an
        // image that is not updated again keeps none of that room in the file.
        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\const std = @import("std");
            \\pub fn main() void {
            \\    std.debug.print("{d} {s}\n", .{ 42, "packed" });
            \\}
            ,
        });
        const checker = ctx.b.addExecutable(.{
            .name = ctx.b.fmt("packed-image-check-{s}", .{ctx.target_desc}),
            .root_module = ctx.b.createModule(.{
                .root_source_file = ctx.sourcePath("packed_image_check.zig"),
                .target = ctx.b.graph.host,
            }),
        });
        const check = ctx.b.addRunArtifact(checker);
        check.addFileArg(exe.getEmittedBin());
        check.addCheck(.{ .expect_term = .{ .exited = 0 } });
        ctx.step.dependOn(&check.step);
        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_stderr_match = "42 packed" });
        run.addCheck(.{ .expect_term = .{ .exited = 0 } });
    }

    if (ctx.includeTest("many-relocations")) |case| {
        // More than 65535 relocations in one section: the header's count says 0xffff and the
        // first relocation holds the real one.
        var source: @import("std").ArrayList(u8) = .empty;
        source.appendSlice(ctx.b.allocator, "int target;\nint *const table[70000] = {\n") catch @panic("OOM");
        for (0..70000) |_| source.appendSlice(ctx.b.allocator, "&target,\n") catch @panic("OOM");
        source.appendSlice(ctx.b.allocator, "};\n") catch @panic("OOM");
        const obj = case.addObject(.{
            .name = "obj",
            .use_llvm = true,
            .use_lld = true,
            .c_source_bytes = source.items,
        });
        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\extern var target: c_int;
            \\extern const table: [70000]*c_int;
            \\pub fn main() u8 {
            \\    return if (table[0] == &target and table[69999] == &target) 0 else 1;
            \\}
            ,
        });
        exe.root_module.addObject(obj);
        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 0 } });
    }

    if (ctx.includeTest("dlltool-import")) |case| {
        // GNU dlltool writes an import as objects of `.idata$N` sections: a head with the DLL's
        // import directory entry, a member for each import, and a tail with the DLL's name. This
        // one imports kernel32's GetCurrentProcessId as `gnu_pid`.
        const head = case.addObject(.{
            .name = "head",
            .use_llvm = true,
            .use_lld = true,
            .asm_source_bytes =
            \\    .section .idata$2,"w"
            \\    .globl _head_gnu_lib
            \\_head_gnu_lib:
            \\    .rva hname
            \\    .long 0, 0
            \\    .rva __gnu_lib_iname
            \\    .rva fthunk
            \\    .section .idata$5,"w"
            \\fthunk:
            \\    .section .idata$4,"w"
            \\hname:
            \\
            ,
        });
        const import = case.addObject(.{
            .name = "import",
            .use_llvm = true,
            .use_lld = true,
            .asm_source_bytes =
            \\    .text
            \\    .globl gnu_pid
            \\gnu_pid:
            \\    jmp *__imp_gnu_pid(%rip)
            \\    .section .idata$7,"w"
            \\    .rva _head_gnu_lib
            \\    .section .idata$5,"w"
            \\    .globl __imp_gnu_pid
            \\__imp_gnu_pid:
            \\    .rva name_gnu_pid
            \\    .long 0
            \\    .section .idata$4,"w"
            \\    .rva name_gnu_pid
            \\    .long 0
            \\    .section .idata$6,"w"
            \\name_gnu_pid:
            \\    .short 0
            \\    .asciz "GetCurrentProcessId"
            \\
            ,
        });
        const tail = case.addObject(.{
            .name = "tail",
            .use_llvm = true,
            .use_lld = true,
            .asm_source_bytes =
            \\    .section .idata$4,"w"
            \\    .quad 0
            \\    .section .idata$5,"w"
            \\    .quad 0
            \\    .section .idata$7,"w"
            \\    .globl __gnu_lib_iname
            \\__gnu_lib_iname:
            \\    .asciz "kernel32.dll"
            \\
            ,
        });
        const ar = ctx.b.addSystemCommand(&.{ ctx.b.graph.zig_exe, "ar", "--format=coff", "rcs" });
        const archive = ar.addOutputFileArg("libgnu_pid.a");
        ar.addFileArg(head.getEmittedBin());
        ar.addFileArg(import.getEmittedBin());
        ar.addFileArg(tail.getEmittedBin());

        const exe = case.addExecutable(.{
            .name = "test",
            .zig_source_bytes =
            \\extern fn gnu_pid() u32;
            \\extern const __imp_gnu_pid: *const fn () callconv(.c) u32;
            \\extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
            \\pub fn main() u8 {
            \\    const pid = GetCurrentProcessId();
            \\    if (pid == 0) return 1;
            \\    if (gnu_pid() != pid) return 2;
            \\    if (__imp_gnu_pid() != pid) return 3;
            \\    return 0;
            \\}
            ,
        });
        exe.root_module.addObjectFile(archive);
        const run = case.addRunArtifact(exe);
        run.addCheck(.{ .expect_term = .{ .exited = 0 } });
    }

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

fn addUnwindZigFrames(ctx: *LinkContext) void {
    const case = ctx.includeTest("unwind-zig-frames") orelse return;

    // Windows walks a stack with the unwind tables (`.pdata` and `.xdata`). Each callee saves
    // some of the registers that its caller set, the last with a large aligned frame; unwinding
    // it twice must give back those registers and both callers' frames. One is exported, which
    // gives its symbol an alias. The exit code names the callee that failed, 5 being a function
    // that ends with a call, whose return address must still fall in its own entry.
    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\const windows = @import("std").os.windows;
        \\extern "ntdll" fn RtlCaptureContext(context: *windows.CONTEXT) callconv(.winapi) void;
        \\extern "ntdll" fn RtlLookupFunctionEntry(pc: usize, image_base: *usize, history: ?*anyopaque) callconv(.winapi) ?*windows.RUNTIME_FUNCTION;
        \\extern "ntdll" fn RtlVirtualUnwind(
        \\    handler_type: u32,
        \\    image_base: usize,
        \\    pc: usize,
        \\    entry: *windows.RUNTIME_FUNCTION,
        \\    context: *windows.CONTEXT,
        \\    handler_data: *?*anyopaque,
        \\    establisher_frame: *usize,
        \\    context_pointers: ?*anyopaque,
        \\) callconv(.winapi) ?*anyopaque;
        \\
        \\var unwound: [2]windows.CONTEXT = undefined;
        \\var unwound_ok: bool = false;
        \\var callee_result: usize = 0;
        \\
        \\fn unwind(context: *windows.CONTEXT) bool {
        \\    var image_base: usize = 0;
        \\    const entry = RtlLookupFunctionEntry(context.Rip, &image_base, null) orelse return false;
        \\    var handler_data: ?*anyopaque = null;
        \\    var establisher_frame: usize = 0;
        \\    _ = RtlVirtualUnwind(0, image_base, context.Rip, entry, context, &handler_data, &establisher_frame, null);
        \\    return true;
        \\}
        \\
        \\/// Inline, so that the context it captures is its caller's.
        \\inline fn captureAndUnwindTwice() void {
        \\    var context: windows.CONTEXT = undefined;
        \\    RtlCaptureContext(&context);
        \\    unwound_ok = unwind(&context);
        \\    unwound[0] = context;
        \\    unwound_ok = unwound_ok and unwind(&context);
        \\    unwound[1] = context;
        \\}
        \\
        \\fn saveNone() callconv(.c) void {
        \\    captureAndUnwindTwice();
        \\}
        \\export fn saveOne() void {
        \\    asm volatile ("" ::: .{ .rbx = true });
        \\    captureAndUnwindTwice();
        \\}
        \\fn saveSix() callconv(.c) void {
        \\    asm volatile ("" ::: .{ .rbx = true, .rsi = true, .rdi = true, .r12 = true, .r13 = true, .r14 = true });
        \\    captureAndUnwindTwice();
        \\}
        \\fn saveSeven() callconv(.c) void {
        \\    asm volatile ("" ::: .{ .rbx = true, .rsi = true, .rdi = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
        \\    var big: [3 * 4096]u8 align(64) = undefined;
        \\    @memset(@as(*volatile [big.len]u8, &big), 1);
        \\    captureAndUnwindTwice();
        \\}
        \\
        \\/// Calls `callee` with known values in the registers that a callee saves. The
        \\/// stack is aligned by hand: this function makes no call of its own, so it need not keep it so.
        \\noinline fn callWithKnownRegisters(callee: usize, caller_frame: usize) bool {
        \\    // The callee's result is kept: a discarded asm output crashes the x86_64 backend.
        \\    callee_result = asm volatile (
        \\        \\ movq $0x1111, %%rbx
        \\        \\ movq $0x2222, %%rsi
        \\        \\ movq $0x3333, %%rdi
        \\        \\ movq $0x4444, %%r12
        \\        \\ movq $0x5555, %%r13
        \\        \\ movq $0x6666, %%r14
        \\        \\ movq $0x7777, %%r15
        \\        \\ movq %%rsp, %%r11
        \\        \\ andq $-16, %%rsp
        \\        \\ pushq %%r11
        \\        \\ subq $40, %%rsp
        \\        \\ callq *%%rax
        \\        \\ addq $40, %%rsp
        \\        \\ popq %%rsp
        \\        : [ret] "={rax}" (-> usize),
        \\        : [callee] "{rax}" (callee),
        \\        : .{
        \\          .rcx = true, .rdx = true, .rbx = true, .rsi = true, .rdi = true,
        \\          .r8 = true, .r9 = true, .r10 = true, .r11 = true,
        \\          .r12 = true, .r13 = true, .r14 = true, .r15 = true,
        \\          .zmm0 = true, .zmm1 = true, .zmm2 = true, .zmm3 = true, .zmm4 = true, .zmm5 = true,
        \\          .zmm6 = true, .zmm7 = true, .zmm8 = true, .zmm9 = true, .zmm10 = true, .zmm11 = true,
        \\          .zmm12 = true, .zmm13 = true, .zmm14 = true, .zmm15 = true,
        \\          .memory = true,
        \\        });
        \\    const caller = &unwound[0];
        \\    return unwound_ok and
        \\        caller.Rbx == 0x1111 and caller.Rsi == 0x2222 and caller.Rdi == 0x3333 and
        \\        caller.R12 == 0x4444 and caller.R13 == 0x5555 and caller.R14 == 0x6666 and
        \\        caller.R15 == 0x7777 and caller.Rbp == @frameAddress() and
        \\        unwound[1].Rip == @returnAddress() and unwound[1].Rbp == caller_frame;
        \\}
        \\
        \\/// Ends with its call, as nothing follows a call that does not return, yet the return address
        \\/// it leaves must still find this function's unwind entry.
        \\noinline fn endsWithCall() noreturn {
        \\    exitWithEntryCheck(@intFromPtr(&endsWithCall));
        \\}
        \\noinline fn exitWithEntryCheck(caller: usize) noreturn {
        \\    var image_base: usize = 0;
        \\    const entry = RtlLookupFunctionEntry(@returnAddress(), &image_base, null);
        \\    const found = if (entry) |e| image_base + e.BeginAddress == caller else false;
        \\    windows.ntdll.RtlExitUserProcess(if (found) 0 else 5);
        \\}
        \\
        \\pub fn main() u8 {
        \\    const callees = [_]*const fn () callconv(.c) void{ &saveNone, &saveOne, &saveSix, &saveSeven };
        \\    for (callees, 1..) |callee, index| {
        \\        if (!callWithKnownRegisters(@intFromPtr(callee), @frameAddress())) return @intCast(index);
        \\    }
        \\    endsWithCall();
        \\}
        ,
    });

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

fn addUnwindCFrames(ctx: *LinkContext) void {
    const case = ctx.includeTest("unwind-c-frames") orelse return;

    // A C function's unwind entry comes from its object's `.pdata`. Here one saves and clears
    // the registers that its Zig caller set, then calls back into Zig, which unwinds through it.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\void c_call(void (*callback)(void)) {
        \\    __asm__ volatile(
        \\        "xorl %%ebx, %%ebx\n\txorl %%esi, %%esi\n\txorl %%edi, %%edi\n\t"
        \\        "xorl %%r12d, %%r12d\n\txorl %%r13d, %%r13d\n\txorl %%r14d, %%r14d\n\txorl %%r15d, %%r15d"
        \\        ::: "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15");
        \\    callback();
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\const windows = @import("std").os.windows;
        \\extern "ntdll" fn RtlCaptureContext(context: *windows.CONTEXT) callconv(.winapi) void;
        \\extern "ntdll" fn RtlLookupFunctionEntry(pc: usize, image_base: *usize, history: ?*anyopaque) callconv(.winapi) ?*windows.RUNTIME_FUNCTION;
        \\extern "ntdll" fn RtlVirtualUnwind(
        \\    handler_type: u32,
        \\    image_base: usize,
        \\    pc: usize,
        \\    entry: *windows.RUNTIME_FUNCTION,
        \\    context: *windows.CONTEXT,
        \\    handler_data: *?*anyopaque,
        \\    establisher_frame: *usize,
        \\    context_pointers: ?*anyopaque,
        \\) callconv(.winapi) ?*anyopaque;
        \\extern fn c_call(callback: *const fn () callconv(.c) void) void;
        \\
        \\var unwound: [3]windows.CONTEXT = undefined;
        \\var unwound_ok: bool = false;
        \\var callee_result: usize = 0;
        \\
        \\fn unwind(context: *windows.CONTEXT) bool {
        \\    var image_base: usize = 0;
        \\    const entry = RtlLookupFunctionEntry(context.Rip, &image_base, null) orelse return false;
        \\    var handler_data: ?*anyopaque = null;
        \\    var establisher_frame: usize = 0;
        \\    _ = RtlVirtualUnwind(0, image_base, context.Rip, entry, context, &handler_data, &establisher_frame, null);
        \\    return true;
        \\}
        \\
        \\fn callback() callconv(.c) void {
        \\    var context: windows.CONTEXT = undefined;
        \\    RtlCaptureContext(&context);
        \\    unwound_ok = true;
        \\    for (&unwound) |*caller| {
        \\        unwound_ok = unwound_ok and unwind(&context);
        \\        caller.* = context;
        \\    }
        \\}
        \\
        \\/// Calls `c_call(callback)` with known values in the registers that a callee saves. The
        \\/// stack is aligned by hand: this function makes no call of its own, so it need not keep it so.
        \\noinline fn callWithKnownRegisters(caller_frame: usize) bool {
        \\    // The result is kept: a discarded asm output crashes the x86_64 backend.
        \\    callee_result = asm volatile (
        \\        \\ movq $0x1111, %%rbx
        \\        \\ movq $0x2222, %%rsi
        \\        \\ movq $0x3333, %%rdi
        \\        \\ movq $0x4444, %%r12
        \\        \\ movq $0x5555, %%r13
        \\        \\ movq $0x6666, %%r14
        \\        \\ movq $0x7777, %%r15
        \\        \\ movq %%rsp, %%r11
        \\        \\ andq $-16, %%rsp
        \\        \\ pushq %%r11
        \\        \\ subq $40, %%rsp
        \\        \\ callq *%%rax
        \\        \\ addq $40, %%rsp
        \\        \\ popq %%rsp
        \\        : [ret] "={rax}" (-> usize),
        \\        : [callee] "{rax}" (@intFromPtr(&c_call)),
        \\          [callback] "{rcx}" (@intFromPtr(&callback)),
        \\        : .{
        \\          .rcx = true, .rdx = true, .rbx = true, .rsi = true, .rdi = true,
        \\          .r8 = true, .r9 = true, .r10 = true, .r11 = true,
        \\          .r12 = true, .r13 = true, .r14 = true, .r15 = true,
        \\          .zmm0 = true, .zmm1 = true, .zmm2 = true, .zmm3 = true, .zmm4 = true, .zmm5 = true,
        \\          .zmm6 = true, .zmm7 = true, .zmm8 = true, .zmm9 = true, .zmm10 = true, .zmm11 = true,
        \\          .zmm12 = true, .zmm13 = true, .zmm14 = true, .zmm15 = true,
        \\          .memory = true,
        \\        });
        \\    const in_c = &unwound[0];
        \\    const caller = &unwound[1];
        \\    return unwound_ok and in_c.Rbx == 0 and in_c.R15 == 0 and
        \\        caller.Rbx == 0x1111 and caller.Rsi == 0x2222 and caller.Rdi == 0x3333 and
        \\        caller.R12 == 0x4444 and caller.R13 == 0x5555 and caller.R14 == 0x6666 and
        \\        caller.R15 == 0x7777 and caller.Rbp == @frameAddress() and
        \\        unwound[2].Rip == @returnAddress() and unwound[2].Rbp == caller_frame;
        \\}
        \\
        \\pub fn main() u8 {
        \\    return if (callWithKnownRegisters(@frameAddress())) 0 else 1;
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

fn addCalleeSavedXmm(ctx: *LinkContext) void {
    const case = ctx.includeTest("callee-saved-xmm") orelse return;

    // Windows x64 functions keep xmm6 to xmm15 for their callers. Here a C function holds known
    // values in them across calls to Zig callbacks that write over them.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#define SET(n) \
        \\    "movq $" #n "1, %%rcx\n\tmovq %%rcx, %%xmm" #n "\n\t" \
        \\    "movq $" #n "2, %%rcx\n\tmovq %%rcx, %%xmm0\n\tpunpcklqdq %%xmm0, %%xmm" #n "\n\t"
        \\#define CHECK(n) \
        \\    "movq %%xmm" #n ", %%rcx\n\tcmpq $" #n "1, %%rcx\n\tjne 1f\n\t" \
        \\    "pshufd $0x4e, %%xmm" #n ", %%xmm0\n\tmovq %%xmm0, %%rcx\n\tcmpq $" #n "2, %%rcx\n\tje 2f\n" \
        \\    "1:\n\torl $(1 << (" #n " - 6)), %%eax\n" \
        \\    "2:\n\t"
        \\/* Calls `callback` with known values in xmm6 to xmm15, and returns a bit for each of them
        \\   the call did not keep. */
        \\int c_keep_xmm(void (*callback)(void)) {
        \\    int changed;
        \\    __asm__ volatile(
        \\        SET(6) SET(7) SET(8) SET(9) SET(10) SET(11) SET(12) SET(13) SET(14) SET(15)
        \\        "movq %%rsp, %%rbx\n\tandq $-16, %%rsp\n\tsubq $32, %%rsp\n\t"
        \\        "callq *%[callback]\n\t"
        \\        "movq %%rbx, %%rsp\n\txorl %%eax, %%eax\n\t"
        \\        CHECK(6) CHECK(7) CHECK(8) CHECK(9) CHECK(10) CHECK(11) CHECK(12) CHECK(13) CHECK(14) CHECK(15)
        \\        : "=&a"(changed)
        \\        : [callback] "r"(callback)
        \\        : "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4",
        \\          "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
        \\          "xmm15", "memory", "cc");
        \\    return changed;
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\const windows = @import("std").os.windows;
        \\extern "ntdll" fn RtlCaptureContext(context: *windows.CONTEXT) callconv(.winapi) void;
        \\extern "ntdll" fn RtlLookupFunctionEntry(pc: usize, image_base: *usize, history: ?*anyopaque) callconv(.winapi) ?*windows.RUNTIME_FUNCTION;
        \\extern "ntdll" fn RtlVirtualUnwind(
        \\    handler_type: u32,
        \\    image_base: usize,
        \\    pc: usize,
        \\    entry: *windows.RUNTIME_FUNCTION,
        \\    context: *windows.CONTEXT,
        \\    handler_data: *?*anyopaque,
        \\    establisher_frame: *usize,
        \\    context_pointers: ?*anyopaque,
        \\) callconv(.winapi) ?*anyopaque;
        \\extern fn c_keep_xmm(callback: *const fn () callconv(.c) void) c_int;
        \\
        \\/// Writes over xmm6 to xmm15, which a Windows x64 function keeps for its caller.
        \\inline fn writeXmm() void {
        \\    asm volatile (
        \\        \\ xorps %%xmm6, %%xmm6
        \\        \\ xorps %%xmm7, %%xmm7
        \\        \\ xorps %%xmm8, %%xmm8
        \\        \\ xorps %%xmm9, %%xmm9
        \\        \\ xorps %%xmm10, %%xmm10
        \\        \\ xorps %%xmm11, %%xmm11
        \\        \\ xorps %%xmm12, %%xmm12
        \\        \\ xorps %%xmm13, %%xmm13
        \\        \\ xorps %%xmm14, %%xmm14
        \\        \\ xorps %%xmm15, %%xmm15
        \\        ::: .{
        \\            .xmm6 = true, .xmm7 = true, .xmm8 = true, .xmm9 = true, .xmm10 = true,
        \\            .xmm11 = true, .xmm12 = true, .xmm13 = true, .xmm14 = true, .xmm15 = true,
        \\        });
        \\}
        \\
        \\fn writes() callconv(.c) void {
        \\    writeXmm();
        \\}
        \\
        \\/// Zig's own calling convention keeps no float register, so a C callback that calls Zig code
        \\/// keeps them itself.
        \\fn callsZig() callconv(.c) void {
        \\    usesFloats();
        \\}
        \\
        \\noinline fn usesFloats() void {
        \\    writeXmm();
        \\}
        \\
        \\var unwound_ok = false;
        \\
        \\/// Unwinding a frame restores the registers it saved.
        \\fn unwinds() callconv(.c) void {
        \\    writeXmm();
        \\    var context: windows.CONTEXT = undefined;
        \\    RtlCaptureContext(&context);
        \\    var image_base: usize = 0;
        \\    const entry = RtlLookupFunctionEntry(context.Rip, &image_base, null) orelse return;
        \\    var handler_data: ?*anyopaque = null;
        \\    var establisher_frame: usize = 0;
        \\    _ = RtlVirtualUnwind(0, image_base, context.Rip, entry, &context, &handler_data, &establisher_frame, null);
        \\    const xmm: *const [16]windows.M128A = @ptrCast(&context.DUMMYUNIONNAME.DUMMYSTRUCTNAME.Xmm0);
        \\    unwound_ok = true;
        \\    for (xmm[6..], 6..) |reg, n| unwound_ok = unwound_ok and
        \\        reg.Low == n * 10 + 1 and @as(u64, @bitCast(reg.High)) == n * 10 + 2;
        \\}
        \\
        \\pub fn main() u8 {
        \\    if (c_keep_xmm(&writes) != 0) return 1;
        \\    if (c_keep_xmm(&callsZig) != 0) return 2;
        \\    if (c_keep_xmm(&unwinds) != 0) return 3;
        \\    return if (unwound_ok) 0 else 4;
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

fn addUnwindLongjmp(ctx: *LinkContext) void {
    if (!ctx.link_libc) return;
    const case = ctx.includeTest("unwind-longjmp") orelse return;

    // MinGW's `longjmp` unwinds the stack to its `setjmp` (SEH), as Lua's errors do: every frame
    // in between, C and Zig, needs its unwind entry.
    const obj = case.addObject(.{
        .name = "obj",
        .use_llvm = true,
        .use_lld = true,
        .c_source_bytes =
        \\#include <setjmp.h>
        \\static jmp_buf env;
        \\void zig_frame(int value);
        \\void c_throw(int value) { longjmp(env, value); }
        \\int c_catch(int value) {
        \\    int caught = setjmp(env);
        \\    if (caught != 0) return caught;
        \\    zig_frame(value);
        \\    return 0;
        \\}
        ,
    });

    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\extern fn c_catch(value: c_int) c_int;
        \\extern fn c_throw(value: c_int) void;
        \\export fn zig_frame(value: c_int) void {
        \\    var frame: [64]c_int = undefined;
        \\    for (&frame, 0..) |*slot, index| slot.* = value + @as(c_int, @intCast(index));
        \\    c_throw(frame[1]);
        \\}
        \\pub fn main() u8 {
        \\    return if (c_catch(41) == 42) 0 else 1;
        \\}
        ,
    });
    exe.root_module.addObject(obj);

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

fn addStackTraceLines(ctx: *LinkContext) void {
    const case = ctx.includeTest("stack-trace-lines") orelse return;

    // `std.debug` names each frame's file and line from the image's debug info.
    const exe = case.addExecutable(.{
        .name = "test",
        .zig_source_bytes =
        \\const std = @import("std");
        \\noinline fn printTrace() void {
        \\    std.debug.dumpCurrentStackTrace(.{});
        \\}
        \\pub fn main() void {
        \\    printTrace();
        \\}
        ,
    });

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_stderr_match = "test.zig:3:" });
    run.addCheck(.{ .expect_stderr_match = " in printTrace (" });
    run.addCheck(.{ .expect_stderr_match = "test.zig:6:" });
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

const LinkContext = @import("../tests.zig").LinkContext;
