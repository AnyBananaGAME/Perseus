const std = @import("std");
const net = std.Io.net;

pub const IcePair = struct {
    remoteAddress: net.IpAddress,
    priority: u64,
    state: PairState = .Waiting,
    nominated: bool = false,
    lastSentNs: i96 = 0,
    retransmitCount: u8 = 0,
    transactionId: [12]u8 = @splat(0),
    hasTransaction: bool = false,

    pub const PairState = enum {
        Waiting,
        InProgress,
        Succeeded,
        Failed,
    };

    pub fn computePriority(controllingPriority: u32, controlledPriority: u32) u64 {
        const g: u64 = controllingPriority;
        const d: u64 = controlledPriority;
        const minVal = @min(g, d);
        const maxVal = @max(g, d);

        return (minVal << 32) + (2 * maxVal) + @intFromBool(g > d);
    }
};
