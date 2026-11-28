pub const DtlsState = enum {
    New,
    Handshaking,
    Connected,
    Failed,
    Closed,
};
