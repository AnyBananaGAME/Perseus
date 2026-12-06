const std = @import("std");
const Crc32c = std.hash.crc.@"CRC-32/ISCSI";

const SctpChunkType = @import("../enums/SctpChunkType.zig").SctpChunkType;

pub const commonHeaderLen: usize = 12;
pub const chunkHeaderLen: usize = 4;
pub const dataHeaderLen: usize = 16;

inline fn align4(len: usize) usize {
    return (len + 3) & ~@as(usize, 3);
}

pub const DataChunk = struct {
    flags: u8,
    tsn: u32,
    streamId: u16,
    streamSeq: u16,
    ppid: u32,
    payload: []const u8,

    pub inline fn immediateAck(self: DataChunk) bool {
        return (self.flags & 0x08) != 0;
    }

    pub inline fn unordered(self: DataChunk) bool {
        return (self.flags & 0x04) != 0;
    }

    pub inline fn beginning(self: DataChunk) bool {
        return (self.flags & 0x02) != 0;
    }

    pub inline fn ending(self: DataChunk) bool {
        return (self.flags & 0x01) != 0;
    }
};

pub const Chunk = struct {
    typ: SctpChunkType,
    flags: u8,
    value: []const u8,

    pub fn parseData(self: Chunk) !DataChunk {
        if (self.value.len < 12) return error.TruncatedDataChunk;

        return .{
            .flags = self.flags,
            .tsn = std.mem.readInt(u32, self.value[0..4], .big),
            .streamId = std.mem.readInt(u16, self.value[4..6], .big),
            .streamSeq = std.mem.readInt(u16, self.value[6..8], .big),
            .ppid = std.mem.readInt(u32, self.value[8..12], .big),
            .payload = self.value[12..],
        };
    }
};

pub const SctpPacket = struct {
    srcPort: u16,
    dstPort: u16,
    verificationTag: u32,
    chunks: []const u8,

    pub fn decode(bytes: []const u8) !SctpPacket {
        if (bytes.len < commonHeaderLen) return error.TruncatedSctpPacket;

        const expectedCrc = std.mem.readInt(u32, bytes[8..12], .little);
        if (computeChecksum(bytes) != expectedCrc) return error.InvalidSctpChecksum;

        return .{
            .srcPort = std.mem.readInt(u16, bytes[0..2], .big),
            .dstPort = std.mem.readInt(u16, bytes[2..4], .big),
            .verificationTag = std.mem.readInt(u32, bytes[4..8], .big),
            .chunks = bytes[commonHeaderLen..],
        };
    }

    pub fn nextChunk(self: *SctpPacket) !?Chunk {
        if (self.chunks.len == 0) return null;
        if (self.chunks.len < chunkHeaderLen) return error.TruncatedSctpChunk;

        const typ: SctpChunkType = @fromBackingInt(@intCast(self.chunks[0]));
        const flags = self.chunks[1];
        const length = std.mem.readInt(u16, self.chunks[2..4], .big);
        if (length < chunkHeaderLen or length > self.chunks.len) {
            return error.InvalidSctpChunkLength;
        }

        const value = self.chunks[chunkHeaderLen..length];
        const advance = @min(align4(length), self.chunks.len);
        self.chunks = self.chunks[advance..];

        return .{
            .typ = typ,
            .flags = flags,
            .value = value,
        };
    }

    pub fn computeChecksum(packet: []const u8) u32 {
        const zeros = [_]u8{ 0, 0, 0, 0 };

        var crc = Crc32c.init();
        crc.update(packet[0..8]);
        crc.update(&zeros);
        crc.update(packet[commonHeaderLen..]);

        return crc.final();
    }

    pub const Builder = struct {
        buffer: []u8,
        offset: usize,

        pub fn init(
            buffer: []u8,
            srcPort: u16,
            dstPort: u16,
            verificationTag: u32,
        ) !Builder {
            if (buffer.len < commonHeaderLen) return error.BufferTooSmall;

            std.mem.writeInt(u16, buffer[0..2], srcPort, .big);
            std.mem.writeInt(u16, buffer[2..4], dstPort, .big);
            std.mem.writeInt(u32, buffer[4..8], verificationTag, .big);
            @memset(buffer[8..12], 0);

            return .{
                .buffer = buffer,
                .offset = commonHeaderLen,
            };
        }

        pub inline fn reset(self: *Builder) void {
            self.offset = commonHeaderLen;
        }

        pub fn appendChunk(self: *Builder, typ: SctpChunkType, flags: u8, value: []const u8) !void {
            const dst = try self.reserveChunk(typ, flags, value.len);
            @memcpy(dst, value);
        }

        pub fn appendData(self: *Builder, data: DataChunk) !void {
            const dst = try self.reserveChunk(.Data, data.flags, 12 + data.payload.len);

            std.mem.writeInt(u32, dst[0..4], data.tsn, .big);
            std.mem.writeInt(u16, dst[4..6], data.streamId, .big);
            std.mem.writeInt(u16, dst[6..8], data.streamSeq, .big);
            std.mem.writeInt(u32, dst[8..12], data.ppid, .big);
            @memcpy(dst[12..], data.payload);
        }

        pub fn finish(self: *Builder) []u8 {
            const packet = self.buffer[0..self.offset];
            const checksum = computeChecksum(packet);
            std.mem.writeInt(u32, packet[8..12], checksum, .little);
            return packet;
        }

        inline fn reserveChunk(
            self: *Builder,
            typ: SctpChunkType,
            flags: u8,
            valueLen: usize,
        ) ![]u8 {
            const chunkLen = chunkHeaderLen + valueLen;
            const padded = align4(chunkLen);
            if (chunkLen > std.math.maxInt(u16) or self.offset + padded > self.buffer.len) {
                return error.BufferTooSmall;
            }

            const chunk = self.buffer[self.offset..];
            chunk[0] = @backingInt(typ);
            chunk[1] = flags;
            std.mem.writeInt(u16, chunk[2..4], @intCast(chunkLen), .big);

            if (padded > chunkLen) {
                @memset(chunk[chunkLen..padded], 0);
            }

            self.offset += padded;
            return chunk[chunkHeaderLen..chunkLen];
        }
    };
};
