const std = @import("std");

const rtc = @import("../../rtc/root.zig");

pub const NetherNetPeer = struct {
    rtcPeerId: rtc.PeerId = 0,
    remoteId: u64 = 0,
    connectionId: u64 = 0,
    address: ?std.Io.net.IpAddress = null,
    reliableStream: ?u16 = null,
    unreliableStream: ?u16 = null,
    active: bool = false,
    notifiedConnected: bool = false,
};
