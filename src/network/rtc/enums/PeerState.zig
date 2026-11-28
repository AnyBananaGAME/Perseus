pub const PeerState = enum {
    New,
    Connecting,
    Connected,
    Failed,
    Closed,
};
