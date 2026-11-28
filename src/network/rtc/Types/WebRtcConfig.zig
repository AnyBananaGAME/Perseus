const net = @import("std").Io.net;

const PeerId = @import("./PeerId.zig").PeerId;
const PeerEvent = @import("../Peer.zig").Event;

pub const EventCallback = *const fn (context: ?*anyopaque, peerId: PeerId, event: PeerEvent) void;

pub const WebRtcConfig = struct {
    bindAddress: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
    advertisedAddress: ?[4]u8 = null,
    eventCallback: ?EventCallback = null,
    eventContext: ?*anyopaque = null,
    maxPeers: usize = 256,
};
