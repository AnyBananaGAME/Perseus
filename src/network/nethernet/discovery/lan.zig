const std = @import("std");
const net = std.Io.net;
const Socket = net.Socket;
const Io = std.Io;
const Aes256 = std.crypto.core.aes.Aes256;
const AesEncryptCtx = std.crypto.core.aes.AesEncryptCtx;
const AesDecryptCtx = std.crypto.core.aes.AesDecryptCtx;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const BinaryStream = @import("../../../binarystream/root.zig").BinaryStream;
const NetherNet = @import("../nethernet.zig").NetherNet;
const NethernetSignal = @import("../Types/NethernetSignal.zig").NethernetSignal;
const NethernetSignalType = @import("../enums/NethernetSignalType.zig").NethernetSignalType;
const ServerAdvertisement = @import("../Types/ServerAdvertisement.zig").ServerAdvertisement;
const DiscoveryPacketType = @import("../enums/DiscoveryPacketType.zig").DiscoveryPacketType;
const DiscoveryPacket = @import("../packets/DiscoveryPacket.zig").DiscoveryPacket;

const hexUpper = "0123456789ABCDEF";

pub const LanDiscovery = struct {
    socket: Socket,
    io: Io,
    listening: std.atomic.Value(bool),
    key: [32]u8,
    encCtx: AesEncryptCtx(Aes256),
    decCtx: AesDecryptCtx(Aes256),

    pub fn init(io: Io, address: net.IpAddress) !LanDiscovery {
        const socket = try address.bind(io, .{
            .mode = .dgram,
            .allow_broadcast = true,
            .protocol = .udp,
        });

        const key = createKey(0xDEADBEEF);
        return .{
            .io = io,
            .socket = socket,
            .listening = .init(true),
            .key = key,
            .encCtx = Aes256.initEnc(key),
            .decCtx = Aes256.initDec(key),
        };
    }

    pub fn localPort(self: *const LanDiscovery) u16 {
        return self.socket.address.getPort();
    }

    pub fn listen(
        self: *LanDiscovery,
        nethernet: *NetherNet,
        networkId: u64,
        advertisement: ServerAdvertisement,
    ) !void {
        var buffer: [65507]u8 = undefined;

        while (self.listening.load(.acquire)) {
            const message = self.socket.receive(self.io, &buffer) catch |err| {
                if (!self.listening.load(.acquire) or err == error.Canceled) return;
                return err;
            };

            const packet = (self.decode(message.data) catch continue) orelse continue;

            switch (packet.typ) {
                .Request => {
                    const target = replyAddress(nethernet, message.from, self.localPort());
                    var adBuffer: [1024]u8 = undefined;
                    var stream = BinaryStream.init(&adBuffer, 0);
                    try advertisement.write(&stream);

                    try self.send(target, .{
                        .typ = .Response,
                        .senderId = networkId,
                        .recipientId = 0,
                        .data = stream.getBuffer(),
                    }, &buffer);
                },
                .Message => {
                    if (packet.senderId == networkId) continue;

                    const target = replyAddress(nethernet, message.from, self.localPort());
                    if (packet.ack) |ack| {
                        if (ack.recipientId == networkId and ack.senderId != networkId and ack.senderId != 0) {
                            self.sendAck(target, networkId, ack.senderId, ack.token, ack.seq) catch {};
                        }
                    }
                    nethernet.handleSignal(packet, target);
                },
                else => {},
            }
        }
    }

    fn replyAddress(nethernet: *const NetherNet, from: net.IpAddress, port: u16) net.IpAddress {
        const ip4 = switch (from) {
            .ip4 => |v| v,
            .ip6 => return from,
        };
        if (ip4.port != port) return from;

        for (nethernet.webrtc.localCandidates()) |cand| {
            if (cand.address == .ip4 and std.mem.eql(u8, &cand.address.ip4.bytes, &ip4.bytes)) {
                return .{ .ip4 = .{ .bytes = .{ 255, 255, 255, 255 }, .port = port } };
            }
        }

        return from;
    }

    pub fn stop(self: *LanDiscovery) void {
        self.listening.store(false, .release);
    }

    pub fn deinit(self: *LanDiscovery) void {
        self.stop();
        self.socket.close(self.io);
    }

    pub fn send(
        self: *const LanDiscovery,
        destination: net.IpAddress,
        packet: DiscoveryPacket,
        buffer: []u8,
    ) !void {
        const datagram = try self.encode(packet, buffer);
        try self.socket.send(self.io, &destination, datagram);
    }

    pub fn sendSignal(
        self: *const LanDiscovery,
        networkId: u64,
        remoteId: u64,
        connectionId: u64,
        address: net.IpAddress,
        typ: NethernetSignalType,
        data: []const u8,
    ) !void {
        var buffer: [65507]u8 = undefined;
        const signalData = try (NethernetSignal{
            .typ = typ,
            .connectionId = connectionId,
            .data = data,
        }).toString(buffer[64..]);

        try self.send(address, .{
            .typ = .Message,
            .senderId = networkId,
            .recipientId = remoteId,
            .data = signalData,
        }, &buffer);
    }

    pub fn sendAck(
        self: *const LanDiscovery,
        destination: net.IpAddress,
        networkId: u64,
        remoteId: u64,
        token: u64,
        seq: u64,
    ) !void {
        var buffer: [80]u8 = undefined;
        try self.send(destination, .{
            .typ = .Ack,
            .senderId = networkId,
            .recipientId = remoteId,
            .data = &.{},
            .ack = .{
                .senderId = networkId,
                .recipientId = remoteId,
                .token = token,
                .seq = seq,
            },
        }, &buffer);
    }

    const maxDeclaredMessageData: usize = 1140;

    pub fn encode(self: *const LanDiscovery, packet: DiscoveryPacket, buffer: []u8) ![]u8 {
        if (packet.typ == .Response and
            packet.data.len > @as(usize, std.math.maxInt(u16) - 24) / 2)
            return error.PacketTooLarge;
        if (packet.typ == .Message and
            packet.data.len > @as(usize, std.math.maxInt(u16) - 32))
            return error.PacketTooLarge;

        const length: usize = switch (packet.typ) {
            .Request => 20,
            .Response => 24 + packet.data.len * 2,
            .Message => 32 + packet.data.len,
            .Ack => 44,
            else => return error.InvalidPacketType,
        };
        const declaredLength: usize = switch (packet.typ) {
            .Message => 32 + @min(packet.data.len, maxDeclaredMessageData),
            else => length,
        };

        const padded = length + 16 - (length % 16);
        const datagramLength = 32 + padded;
        if (datagramLength > 65507) return error.PacketTooLarge;
        if (buffer.len < datagramLength) return error.BufferTooSmall;

        var stream = BinaryStream.init(buffer[32 .. 32 + length], 0);
        try stream.writeU16(@intCast(declaredLength), .little);
        try stream.writeU16(@backingInt(packet.typ), .little);
        try stream.writeU64(packet.senderId, .little);
        try stream.writeU64(if (packet.typ == .Ack) 1 else 0, .little);

        switch (packet.typ) {
            .Request => {},
            .Response => {
                try stream.writeU32(@intCast(packet.data.len * 2), .little);
                const hexOut = stream.bytes[stream.offset..][0 .. packet.data.len * 2];
                for (packet.data, 0..) |byte, i| {
                    hexOut[i * 2] = hexUpper[byte >> 4];
                    hexOut[i * 2 + 1] = hexUpper[byte & 0x0f];
                }
                stream.offset += packet.data.len * 2;
            },
            .Message => {
                try stream.writeU64(packet.recipientId, .little);
                try stream.writeU32(@intCast(@min(packet.data.len, maxDeclaredMessageData)), .little);
                const target = stream.bytes[stream.offset..][0..packet.data.len];
                if (target.ptr != packet.data.ptr) {
                    @memmove(target, packet.data);
                }
                stream.offset += packet.data.len;
            },
            .Ack => {
                const ack = packet.ack orelse return error.InvalidPacket;
                try stream.writeU64(packet.recipientId, .little);
                try stream.writeU64(ack.token, .little);
                try stream.writeU64(ack.seq, .little);
            },
            else => unreachable,
        }

        const payload = buffer[32 .. 32 + padded];
        @memset(payload[length..], @intCast(padded - length));
        HmacSha256.create(buffer[0..32], payload[0..length], &self.key);
        encryptBlocks(&self.encCtx, payload);
        return buffer[0..datagramLength];
    }

    pub fn decode(self: *const LanDiscovery, datagram: []u8) !?DiscoveryPacket {
        if (datagram.len < 48 or (datagram.len - 32) % 16 != 0) return null;

        const data = datagram[32..];
        decryptBlocks(&self.decCtx, data);

        const padding: usize = data[data.len - 1];
        if (padding == 0 or padding > 16 or padding > data.len) return null;

        const messageLength = data.len - padding;
        for (data[messageLength..]) |byte| {
            if (byte != padding) return null;
        }

        var mac: [HmacSha256.mac_length]u8 = undefined;
        HmacSha256.create(&mac, data[0..messageLength], &self.key);
        if (!std.crypto.timing_safe.eql(
            [HmacSha256.mac_length]u8,
            mac,
            datagram[0..HmacSha256.mac_length].*,
        )) return null;

        if (messageLength < 20) return null;

        var stream = BinaryStream.init(data[0..messageLength], 0);
        const declaredLen = try stream.readU16(.little);
        if (declaredLen < 20 or stream.bytes.len < declaredLen) return null;

        const rawTyp = try stream.readU16(.little);
        if (rawTyp == @backingInt(DiscoveryPacketType.Reliable)) {
            if (messageLength < 44) return null;
            const outerSenderId = try stream.readU64(.little);
            _ = try stream.readU64(.little);
            const outerRecipientId = try stream.readU64(.little);
            const token = try stream.readU64(.little);
            const seq = try stream.readU64(.little);
            const innerBytes = data[44..messageLength];
            if (innerBytes.len < 32) return null;

            var innerStream = BinaryStream.init(innerBytes, 0);
            const innerLen = try innerStream.readU16(.little);
            const innerTyp = try innerStream.readU16(.little);
            const innerSenderId = try innerStream.readU64(.little);
            _ = try innerStream.readU64(.little);

            if (innerTyp != @backingInt(DiscoveryPacketType.Message) or innerLen < 32 or innerBytes.len < innerLen) {
                return null;
            }

            const messageRecipientId = try innerStream.readU64(.little);
            const payloadLen = try innerStream.readU32(.little);
            const remaining = innerStream.bytes[innerStream.offset..].len;
            if (remaining < payloadLen) return null;

            return .{
                .typ = .Message,
                .senderId = innerSenderId,
                .recipientId = messageRecipientId,
                .data = try innerStream.readBytes(remaining),
                .ack = .{
                    .senderId = outerSenderId,
                    .recipientId = outerRecipientId,
                    .token = token,
                    .seq = seq,
                },
            };
        }

        if (rawTyp == @backingInt(DiscoveryPacketType.Ack)) {
            if (messageLength < 44) return null;
            const senderId = try stream.readU64(.little);
            _ = try stream.readU64(.little);
            const recipientId = try stream.readU64(.little);
            const token = try stream.readU64(.little);
            const seq = try stream.readU64(.little);
            return .{
                .typ = .Ack,
                .senderId = senderId,
                .recipientId = recipientId,
                .data = &.{},
                .ack = .{
                    .senderId = senderId,
                    .recipientId = recipientId,
                    .token = token,
                    .seq = seq,
                },
            };
        }

        if (rawTyp > @backingInt(DiscoveryPacketType.Ack)) return null;

        const typ: DiscoveryPacketType = @fromBackingInt(rawTyp);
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
            .Message => blk: {
                if (stream.bytes[stream.offset..].len < 12) return null;
                const messageRecipientId = try stream.readU64(.little);
                const length = try stream.readU32(.little);
                const remaining = stream.bytes[stream.offset..].len;
                if (remaining < length) return null;

                break :blk .{
                    .typ = typ,
                    .senderId = senderId,
                    .recipientId = messageRecipientId,
                    .data = try stream.readBytes(remaining),
                };
            },
            else => unreachable,
        };
    }

    fn encryptBlocks(ctx: *const AesEncryptCtx(Aes256), data: []u8) void {
        const parallelCount = Aes256.block.parallel.optimal_parallel_blocks;
        const wideLen = parallelCount * 16;
        var offset: usize = 0;

        while (offset + wideLen <= data.len) : (offset += wideLen) {
            const chunk: *[wideLen]u8 = data[offset..][0..wideLen];
            var encrypted: [wideLen]u8 = undefined;
            ctx.encryptWide(parallelCount, &encrypted, chunk);
            chunk.* = encrypted;
        }

        while (offset < data.len) : (offset += 16) {
            const block: *[16]u8 = data[offset..][0..16];
            var encrypted: [16]u8 = undefined;
            ctx.encrypt(&encrypted, block);
            block.* = encrypted;
        }
    }

    fn decryptBlocks(ctx: *const AesDecryptCtx(Aes256), data: []u8) void {
        const parallelCount = Aes256.block.parallel.optimal_parallel_blocks;
        const wideLen = parallelCount * 16;
        var offset: usize = 0;

        while (offset + wideLen <= data.len) : (offset += wideLen) {
            const chunk: *[wideLen]u8 = data[offset..][0..wideLen];
            var plain: [wideLen]u8 = undefined;
            ctx.decryptWide(parallelCount, &plain, chunk);
            chunk.* = plain;
        }

        while (offset < data.len) : (offset += 16) {
            const block: *[16]u8 = data[offset..][0..16];
            var plain: [16]u8 = undefined;
            ctx.decrypt(&plain, block);
            block.* = plain;
        }
    }

    fn createKey(applicationId: u64) [32]u8 {
        const id = std.mem.toBytes(std.mem.nativeToLittle(u64, applicationId));
        var key: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&id, &key, .{});
        return key;
    }
};

test "LanDiscovery encode and decode round-trips Request, Response, and Message" {
    const io = std.testing.io;
    var lan = try LanDiscovery.init(io, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } });
    defer lan.deinit();

    var buffer: [2048]u8 = undefined;

    // Request
    const reqWire = try lan.encode(.{
        .typ = .Request,
        .senderId = 42,
        .recipientId = 0,
        .data = &.{},
    }, &buffer);
    const req = (try lan.decode(reqWire)).?;
    try std.testing.expectEqual(DiscoveryPacketType.Request, req.typ);
    try std.testing.expectEqual(@as(u64, 42), req.senderId);

    // Response
    const adBytes = "\x07\x04Test";
    const respWire = try lan.encode(.{
        .typ = .Response,
        .senderId = 1001,
        .recipientId = 0,
        .data = adBytes,
    }, &buffer);
    const resp = (try lan.decode(respWire)).?;
    try std.testing.expectEqual(DiscoveryPacketType.Response, resp.typ);
    try std.testing.expectEqual(@as(u64, 1001), resp.senderId);
    try std.testing.expectEqualStrings(adBytes, resp.data);

    // Message
    const payload = "CONNECTREQUEST 77 v=0\r\n";
    const msgWire = try lan.encode(.{
        .typ = .Message,
        .senderId = 55,
        .recipientId = 99,
        .data = payload,
    }, &buffer);
    const msg = (try lan.decode(msgWire)).?;
    try std.testing.expectEqual(DiscoveryPacketType.Message, msg.typ);
    try std.testing.expectEqual(@as(u64, 55), msg.senderId);
    try std.testing.expectEqual(@as(u64, 99), msg.recipientId);
    try std.testing.expectEqualStrings(payload, msg.data);

    // Tampered HMAC must be rejected cleanly as null.
    const msgWire2 = try lan.encode(.{
        .typ = .Message,
        .senderId = 55,
        .recipientId = 99,
        .data = payload,
    }, &buffer);
    msgWire2[0] ^= 0xff;
    try std.testing.expect((try lan.decode(msgWire2)) == null);

    var largePayload: [1500]u8 = undefined;
    @memset(&largePayload, 'A');
    var largeBuf: [4096]u8 = undefined;
    const largeWire = try lan.encode(.{
        .typ = .Message,
        .senderId = 55,
        .recipientId = 99,
        .data = &largePayload,
    }, &largeBuf);
    const largeMsg = (try lan.decode(largeWire)).?;
    try std.testing.expectEqual(DiscoveryPacketType.Message, largeMsg.typ);
    try std.testing.expectEqualStrings(&largePayload, largeMsg.data);
}

test "LanDiscovery unwraps Bedrock Preview packet type 3" {
    const io = std.testing.io;
    var lan = try LanDiscovery.init(io, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } });
    defer lan.deinit();

    const payload = "CONNECTREQUEST 12345 v=0\r\n";
    const innerLen: usize = 32 + payload.len;
    const outerLen: usize = 44 + innerLen;
    const padded = outerLen + 16 - (outerLen % 16);

    var wire: [512]u8 = undefined;
    var stream = BinaryStream.init(wire[32 .. 32 + outerLen], 0);
    try stream.writeU16(@intCast(outerLen), .little);
    try stream.writeU16(3, .little);
    try stream.writeU64(1762829998740992769, .little);
    try stream.writeU64(1, .little);
    try stream.writeU64(1, .little);
    try stream.writeU64(0xaa0bdad0c72a1329, .little);
    try stream.writeU64(2, .little);
    try stream.writeU16(@intCast(innerLen), .little);
    try stream.writeU16(2, .little);
    try stream.writeU64(1762829998740992769, .little);
    try stream.writeU64(1, .little);
    try stream.writeU64(1, .little);
    try stream.writeU32(@intCast(payload.len), .little);
    @memcpy(stream.bytes[stream.offset..][0..payload.len], payload);
    stream.offset += payload.len;

    const encPayload = wire[32 .. 32 + padded];
    @memset(encPayload[outerLen..], @intCast(padded - outerLen));
    HmacSha256.create(wire[0..32], encPayload[0..outerLen], &lan.key);
    LanDiscovery.encryptBlocks(&lan.encCtx, encPayload);

    const decoded = (try lan.decode(wire[0 .. 32 + padded])).?;
    try std.testing.expectEqual(DiscoveryPacketType.Message, decoded.typ);
    try std.testing.expectEqual(@as(u64, 1762829998740992769), decoded.senderId);
    try std.testing.expectEqual(@as(u64, 1), decoded.recipientId);
    try std.testing.expectEqualStrings(payload, decoded.data);
    const ack = decoded.ack.?;
    try std.testing.expectEqual(@as(u64, 1762829998740992769), ack.senderId);
    try std.testing.expectEqual(@as(u64, 1), ack.recipientId);
    try std.testing.expectEqual(@as(u64, 0xaa0bdad0c72a1329), ack.token);
    try std.testing.expectEqual(@as(u64, 2), ack.seq);
}

test "LanDiscovery encodes and decodes Bedrock Preview packet type 4 Ack" {
    const io = std.testing.io;
    var lan = try LanDiscovery.init(io, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } });
    defer lan.deinit();

    var wire: [80]u8 = undefined;
    const encoded = try lan.encode(.{
        .typ = .Ack,
        .senderId = 15226641927100354484,
        .recipientId = 2363924020140226487,
        .data = &.{},
        .ack = .{
            .senderId = 15226641927100354484,
            .recipientId = 2363924020140226487,
            .token = 0x11ade53cbfd8109b,
            .seq = 1,
        },
    }, &wire);
    try std.testing.expectEqual(@as(usize, 80), encoded.len);

    var decrypted: [48]u8 = encoded[32..80].*;
    LanDiscovery.decryptBlocks(&lan.decCtx, &decrypted);
    var expectedPlain: [44]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &expectedPlain,
        "2c000400b4cfe29228e64fd30100000000000000b7b778285f58ce209b10d8bf3ce5ad110100000000000000",
    );
    try std.testing.expectEqualSlices(u8, &expectedPlain, decrypted[0..44]);
    try std.testing.expectEqualSlices(u8, &.{ 4, 4, 4, 4 }, decrypted[44..48]);

    const decoded = (try lan.decode(encoded)).?;
    try std.testing.expectEqual(DiscoveryPacketType.Ack, decoded.typ);
    try std.testing.expectEqual(@as(u64, 15226641927100354484), decoded.senderId);
    try std.testing.expectEqual(@as(u64, 2363924020140226487), decoded.recipientId);
    const ack = decoded.ack.?;
    try std.testing.expectEqual(@as(u64, 0x11ade53cbfd8109b), ack.token);
    try std.testing.expectEqual(@as(u64, 1), ack.seq);
}
