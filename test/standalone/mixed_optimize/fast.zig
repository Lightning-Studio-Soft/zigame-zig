const root = @import("root");

pub noinline fn sum(n: u32) u32 {
    var total: u32 = 0;
    var i: u32 = 0;
    while (i < n) : (i += 1) total +%= i;
    return total;
}

pub noinline fn big(x: u8) u8 {
    return @reduce(.Max, root.scale(@splat(x), 2));
}
