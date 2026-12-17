pub fn addCases(ctx: *LinkContext) void {
    // The unwind tests build on the frame layout of the self-hosted backend.
    if (ctx.target.result.cpu.arch == .x86_64 and !ctx.use_llvm) addUnwindZigFrames(ctx);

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
    // gives its symbol an alias. The exit code names the callee that failed.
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
        \\pub fn main() u8 {
        \\    const callees = [_]*const fn () callconv(.c) void{ &saveNone, &saveOne, &saveSix, &saveSeven };
        \\    for (callees, 1..) |callee, index| {
        \\        if (!callWithKnownRegisters(@intFromPtr(callee), @frameAddress())) return @intCast(index);
        \\    }
        \\    return 0;
        \\}
        ,
    });

    const run = case.addRunArtifact(exe);
    run.addCheck(.{ .expect_term = .{ .exited = 0 } });
}

const LinkContext = @import("../tests.zig").LinkContext;
