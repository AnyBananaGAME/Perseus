pub const ReliableAck = struct {
    senderId: u64,
    recipientId: u64,
    token: u64,
    seq: u64,
};
