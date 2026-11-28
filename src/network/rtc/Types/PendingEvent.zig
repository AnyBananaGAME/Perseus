const DataChannel = @import("./DataChannel.zig").DataChannel;

pub const PendingEvent = union(enum) {
    connected,
    disconnected,
    channelOpen: DataChannel,
    channelMessage: struct {
        channel: DataChannel,
        data: []const u8,
        isBinary: bool,
        heapOwned: bool = false,
    },
};
