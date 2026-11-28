const DcepChannelType = @import("../enums/DcepChannelType.zig").DcepChannelType;

pub const DataChannelConfig = struct {
    label: []const u8,
    channelType: DcepChannelType = .Reliable,
    reliabilityParameter: u32 = 0,
    priority: u16 = 0,
};
