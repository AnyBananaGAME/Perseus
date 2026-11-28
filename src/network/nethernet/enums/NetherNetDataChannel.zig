const std = @import("std");

pub const NetherNetDataChannel = enum {
    Reliable,
    Unreliable,

    pub fn fromLabel(label: []const u8) ?NetherNetDataChannel {
        if (std.mem.eql(u8, label, "ReliableDataChannel")) return .Reliable;
        if (std.mem.eql(u8, label, "UnreliableDataChannel")) return .Unreliable;
        return null;
    }
};
