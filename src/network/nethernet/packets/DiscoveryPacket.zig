const std = @import("std");

const BinaryStream = @import("../../../binarystream/root.zig").BinaryStream;
const DiscoveryPacketType = @import("../enums/DiscoveryPacketType.zig").DiscoveryPacketType;

pub const ReliableAck = @import("../Types/ReliableAck.zig").ReliableAck;

const hexUpper = "0123456789ABCDEF";
const maxDeclaredMessageData = 1140;

pub const DiscoveryPacket = struct {
    typ: DiscoveryPacketType,
    senderId: u64,
    recipientId: u64,
    data: []const u8,
    ack: ?ReliableAck = null,

    pub fn wireSize(self: DiscoveryPacket) !usize {
        if (self.typ == .Response and
            self.data.len > @as(usize, std.math.maxInt(u16) - 24) / 2)
            return error.PacketTooLarge;
        if (self.typ == .Message and
            self.data.len > @as(usize, std.math.maxInt(u16) - 32))
            return error.PacketTooLarge;

        return switch (self.typ) {
            .Request => 20,
            .Response => 24 + self.data.len * 2,
            .Message => 32 + self.data.len,
            .Ack => 44,
            else => return error.InvalidPacketType,
        };
    }

    pub fn write(self: DiscoveryPacket, buffer: []u8) !void {
        const length = try self.wireSize();
        if (buffer.len < length) return error.BufferTooSmall;
        const declaredLength: usize = switch (self.typ) {
            .Message => 32 + @min(self.data.len, maxDeclaredMessageData),
            else => length,
        };

        var stream = BinaryStream.init(buffer, 0);
        try stream.writeU16(@intCast(declaredLength), .little);
        try stream.writeU16(@backingInt(self.typ), .little);
        try stream.writeU64(self.senderId, .little);
        try stream.writeU64(if (self.typ == .Ack) 1 else 0, .little);

        switch (self.typ) {
            .Request => {},
            .Response => {
                try stream.writeU32(@intCast(self.data.len * 2), .little);
                const hexOut = stream.bytes[stream.offset..][0 .. self.data.len * 2];
                for (self.data, 0..) |byte, i| {
                    hexOut[i * 2] = hexUpper[byte >> 4];
                    hexOut[i * 2 + 1] = hexUpper[byte & 0x0f];
                }
            },
            .Message => {
                try stream.writeU64(self.recipientId, .little);
                try stream.writeU32(@intCast(@min(self.data.len, maxDeclaredMessageData)), .little);
                const target = stream.bytes[stream.offset..][0..self.data.len];
                if (target.ptr != self.data.ptr) {
                    @memmove(target, self.data);
                }
            },
            .Ack => {
                const ack = self.ack orelse return error.InvalidPacket;
                try stream.writeU64(self.recipientId, .little);
                try stream.writeU64(ack.token, .little);
                try stream.writeU64(ack.seq, .little);
            },
            else => unreachable,
        }
    }

    pub fn read(data: []u8) !?DiscoveryPacket {
        if (data.len < 20) return null;

        var stream = BinaryStream.init(data, 0);
        const declaredLen = try stream.readU16(.little);
        if (declaredLen < 20 or stream.bytes.len < declaredLen) return null;

        const rawTyp = try stream.readU16(.little);
        if (rawTyp == @backingInt(DiscoveryPacketType.Reliable) or
            rawTyp == @backingInt(DiscoveryPacketType.Ack))
        {
            if (data.len < 44) return null;
            const senderId = try stream.readU64(.little);
            _ = try stream.readU64(.little);
            const ack: ReliableAck = .{
                .senderId = senderId,
                .recipientId = try stream.readU64(.little),
                .token = try stream.readU64(.little),
                .seq = try stream.readU64(.little),
            };
            if (rawTyp == @backingInt(DiscoveryPacketType.Ack)) return .{
                .typ = .Ack,
                .senderId = ack.senderId,
                .recipientId = ack.recipientId,
                .data = &.{},
                .ack = ack,
            };

            const inner = data[stream.offset..];
            if (inner.len < 32) return null;

            var body = BinaryStream.init(inner, 0);
            const len = try body.readU16(.little);
            const typ = try body.readU16(.little);

            if (len < 32 or len > inner.len) return null;
            if (typ != @backingInt(DiscoveryPacketType.Message)) return null;

            return readMessage(&body, ack);
        }

        if (rawTyp > @backingInt(DiscoveryPacketType.Ack)) return null;

        const typ: DiscoveryPacketType = @fromBackingInt(rawTyp);
        if (typ == .Message) return readMessage(&stream, null);

        const senderId = try stream.readU64(.little);
        const recipientId = try stream.readU64(.little);

        return switch (typ) {
            .Request => .{
                .typ = typ,
                .senderId = senderId,
                .recipientId = recipientId,
                .data = try stream.readBytes(stream.bytes[stream.offset..].len),
            },
            .Response => blk: {
                const length = try stream.readU32(.little);
                const remaining = stream.bytes[stream.offset..].len;
                if (length != remaining or length % 2 != 0) return null;

                const packetData = try stream.readBytes(length);
                const decoded = std.fmt.hexToBytes(
                    packetData[0 .. packetData.len / 2],
                    packetData,
                ) catch return null;

                break :blk .{
                    .typ = typ,
                    .senderId = senderId,
                    .recipientId = recipientId,
                    .data = decoded,
                };
            },
            else => unreachable,
        };
    }

    fn readMessage(stream: *BinaryStream, ack: ?ReliableAck) !?DiscoveryPacket {
        if (stream.bytes[stream.offset..].len < 28) return null;

        const senderId = try stream.readU64(.little);
        _ = try stream.readU64(.little);
        const recipientId = try stream.readU64(.little);
        const len = try stream.readU32(.little);

        const data = stream.bytes[stream.offset..];
        if (data.len < len) return null;

        return .{
            .typ = .Message,
            .senderId = senderId,
            .recipientId = recipientId,
            .data = data,
            .ack = ack,
        };
    }
};
