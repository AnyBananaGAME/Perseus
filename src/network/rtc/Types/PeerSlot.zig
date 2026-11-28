const Peer = @import("../Peer.zig").Peer;
const PeerId = @import("./PeerId.zig").PeerId;

pub const PeerSlot = struct {
    active: bool = false,
    id: PeerId = 0,
    peer: *Peer,
    cachedAddrKey: ?u64 = null,
    ufragKey: u64 = 0,
};
