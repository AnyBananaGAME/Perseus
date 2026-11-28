const NetherNetPeerEvent = @import("../enums/NetherNetPeerEvent.zig").NetherNetPeerEvent;

pub const NetherNetStateCallback = *const fn (
    remoteId: u64,
    connectionId: u64,
    event: NetherNetPeerEvent,
    context: ?*anyopaque,
) void;
