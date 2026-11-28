const maxChunkPayload = @import("./OutChunk.zig").maxChunkPayload;

pub const BufferedChunk = struct {
    occupied: bool = false,
    flags: u8 = 0,
    tsn: u32 = 0,
    streamId: u16 = 0,
    streamSeq: u16 = 0,
    ppid: u32 = 0,
    payloadLen: u16 = 0,
    payload: [maxChunkPayload]u8 = undefined,
};
