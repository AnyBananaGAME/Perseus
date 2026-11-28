pub const DiscoveryPacketType = enum(u16) {
    Request = 0,
    Response = 1,
    Message = 2,
    _,
};
