const DiscoveryPacketType = @import("../enums/DiscoveryPacketType.zig").DiscoveryPacketType;

pub const DiscoveryPacket = struct {
    typ: DiscoveryPacketType,
    senderId: u64,
    recipientId: u64,
    data: []const u8,
};
