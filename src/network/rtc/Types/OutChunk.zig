const std = @import("std");

const Packet = @import("../packets/SctpPacket.zig");

pub const maxChunkPayload: usize = 1200;

pub const OutChunk = struct {
    active: bool = false,
    acked: bool = false,
    abandoned: bool = false,
    flags: u8 = 0,
    tsn: u32 = 0,
    streamId: u16 = 0,
    streamSeq: u16 = 0,
    ppid: u32 = 0,
    maxRetransmits: ?u16 = null,
    retransmitCount: u16 = 0,
    gapReports: u8 = 0,
    fastRetransmitted: bool = false,
    bundled: bool = false,
    inFlight: bool = false,
    sentAtNs: i96 = 0,
    wireBytes: u16 = 0,
    payloadLen: u16 = 0,
    payload: [maxChunkPayload]u8 = undefined,

    pub fn dataBytes(self: *const OutChunk) usize {
        return std.mem.alignForward(usize, Packet.dataHeaderLen + @as(usize, self.payloadLen), 4);
    }

    pub inline fn asDataChunk(self: *const OutChunk) Packet.DataChunk {
        return .{
            .flags = self.flags,
            .tsn = self.tsn,
            .streamId = self.streamId,
            .streamSeq = self.streamSeq,
            .ppid = self.ppid,
            .payload = self.payload[0..self.payloadLen],
        };
    }
};
