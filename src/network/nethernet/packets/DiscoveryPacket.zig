const DiscoveryPacketType = @import("../enums/DiscoveryPacketType.zig").DiscoveryPacketType;

pub const ReliableAck = struct {
    senderId: u64,
    recipientId: u64,
    token: u64,
    seq: u64,
};

pub const DiscoveryPacket = struct {
    typ: DiscoveryPacketType,
    senderId: u64,
    recipientId: u64,
    data: []const u8,
    ack: ?ReliableAck = null,
};
