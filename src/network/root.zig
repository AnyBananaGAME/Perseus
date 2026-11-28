// Entry file for Perseus Network library sub-module

pub const Rtc = @import("./rtc/root.zig");
pub const NetherNet = @import("./nethernet/root.zig");

test {
    _ = Rtc;
    _ = NetherNet;
}
