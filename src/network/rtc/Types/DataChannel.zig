const DcepChannelType = @import("../enums/DcepChannelType.zig").DcepChannelType;
const ChannelState = @import("../enums/ChannelState.zig").ChannelState;

pub const DataChannel = struct {
    pub const maxLabelLen: usize = 64;

    streamId: u16 = 0,
    state: ChannelState = .Closed,
    channelType: DcepChannelType = .Reliable,
    reliabilityParameter: u32 = 0,
    labelBuf: [maxLabelLen]u8 = @splat(0),
    labelLen: u8 = 0,

    pub fn label(self: *const DataChannel) []const u8 {
        return self.labelBuf[0..self.labelLen];
    }

    pub inline fn unordered(self: *const DataChannel) bool {
        return self.channelType.unordered();
    }

    pub inline fn maxRetransmits(self: *const DataChannel) ?u16 {
        if (self.channelType.partialReliableRexmitMode()) {
            return @intCast(@min(self.reliabilityParameter, 65535));
        }
        return null;
    }
};
