const NetherNetDataChannel = @import("../enums/NetherNetDataChannel.zig").NetherNetDataChannel;

pub const NetherNetDataCallback = *const fn (
    remoteId: u64,
    connectionId: u64,
    channel: NetherNetDataChannel,
    data: []const u8,
    context: ?*anyopaque,
) void;
