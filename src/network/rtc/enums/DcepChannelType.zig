pub const DcepChannelType = enum(u8) {
    Reliable = 0x00,
    ReliableUnordered = 0x80,
    PartialReliableRexmit = 0x01,
    PartialReliableRexmitUnordered = 0x81,
    PartialReliableTimed = 0x02,
    PartialReliableTimedUnordered = 0x82,
    _,

    pub fn unordered(self: DcepChannelType) bool {
        return (@backingInt(self) & 0x80) != 0;
    }

    pub fn partialReliableRexmitMode(self: DcepChannelType) bool {
        return self == .PartialReliableRexmit or self == .PartialReliableRexmitUnordered;
    }
};
