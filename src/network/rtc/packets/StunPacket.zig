const std = @import("std");
const HmacSha1 = std.crypto.auth.hmac.HmacSha1;
const Crc32 = std.hash.crc.@"CRC-32/ISO-HDLC";
const net = std.Io.net;

const StunMessageType = @import("../enums/StunMessageType.zig").StunMessageType;
const StunAttributeType = @import("../enums/StunAttributeType.zig").StunAttributeType;

pub const magicCookie: u32 = 0x2112A442;
pub const headerLen: usize = 20;
const fingerprintXor: u32 = 0x5354554E;

inline fn align4(len: usize) usize {
    return (len + 3) & ~@as(usize, 3);
}

pub const StunPacket = struct {
    transactionId: [12]u8,
    payload: Payload,
    integrity: ?Integrity = null,
    hasFingerprint: bool = false,

    pub const Role = union(enum) {
        controlling: u64,
        controlled: u64,
    };

    pub const BindingRequest = struct {
        username: ?[]const u8 = null,
        priority: ?u32 = null,
        role: ?Role = null,
        useCandidate: bool = false,
    };

    pub const BindingResponse = struct {
        mappedAddress: ?net.IpAddress = null,
    };

    pub const ErrorResponse = struct {
        code: u16 = 0,
        reason: []const u8 = &.{},
    };

    pub const Payload = union(enum) {
        bindingRequest: BindingRequest,
        bindingIndication: void,
        bindingResponse: BindingResponse,
        errorResponse: ErrorResponse,
    };

    pub const Integrity = struct {
        digest: [20]u8,
        raw: []const u8,
        offset: usize,
    };

    pub fn isStun(datagram: []const u8) bool {
        if (datagram.len < headerLen) return false;
        if ((datagram[0] & 0xC0) != 0) return false;

        return std.mem.readInt(u32, datagram[4..8], .big) == magicCookie;
    }

    pub fn decode(datagram: []const u8) !StunPacket {
        if (datagram.len < headerLen) return error.TruncatedStunPacket;
        if ((datagram[0] & 0xC0) != 0) return error.InvalidStunPacket;

        const msgType: StunMessageType = @fromBackingInt(@intCast(std.mem.readInt(u16, datagram[0..2], .big)));
        const payload: Payload = switch (msgType) {
            .BindingRequest => .{ .bindingRequest = .{} },
            .BindingIndication => .bindingIndication,
            .BindingSuccessResponse => .{ .bindingResponse = .{} },
            .BindingErrorResponse => .{ .errorResponse = .{} },
            _ => return error.UnsupportedStunType,
        };

        const bodyLen = std.mem.readInt(u16, datagram[2..4], .big);
        if ((bodyLen & 3) != 0 or headerLen + bodyLen > datagram.len) {
            return error.InvalidStunLength;
        }
        if (std.mem.readInt(u32, datagram[4..8], .big) != magicCookie) {
            return error.InvalidStunCookie;
        }

        var packet: StunPacket = .{
            .transactionId = datagram[8..20].*,
            .payload = payload,
        };

        const end = headerLen + bodyLen;
        var offset: usize = headerLen;

        while (offset + 4 <= end) {
            const attrStart = offset;
            const attrType: StunAttributeType = @fromBackingInt(@intCast(
                std.mem.readInt(u16, datagram[offset..][0..2], .big),
            ));
            const attrLen = std.mem.readInt(u16, datagram[offset + 2 ..][0..2], .big);
            offset += 4;

            const padded = align4(attrLen);
            if (offset + padded > end) return error.InvalidStunAttribute;
            const value = datagram[offset..][0..attrLen];
            offset += padded;

            switch (attrType) {
                .Username => if (packet.payload == .bindingRequest) {
                    packet.payload.bindingRequest.username = value;
                },
                .Priority => {
                    if (attrLen != 4) return error.InvalidStunAttribute;
                    if (packet.payload == .bindingRequest) {
                        packet.payload.bindingRequest.priority = std.mem.readInt(u32, value[0..4], .big);
                    }
                },
                .UseCandidate => if (packet.payload == .bindingRequest) {
                    packet.payload.bindingRequest.useCandidate = true;
                },
                .IceControlled => {
                    if (attrLen != 8) return error.InvalidStunAttribute;
                    if (packet.payload == .bindingRequest) {
                        packet.payload.bindingRequest.role = .{ .controlled = std.mem.readInt(u64, value[0..8], .big) };
                    }
                },
                .IceControlling => {
                    if (attrLen != 8) return error.InvalidStunAttribute;
                    if (packet.payload == .bindingRequest) {
                        packet.payload.bindingRequest.role = .{ .controlling = std.mem.readInt(u64, value[0..8], .big) };
                    }
                },
                .XorMappedAddress => {
                    const addr = try decodeXorAddress(value, packet.transactionId);
                    if (packet.payload == .bindingResponse) {
                        packet.payload.bindingResponse.mappedAddress = addr;
                    }
                },
                .ErrorCode => {
                    if (attrLen < 4) return error.InvalidStunAttribute;
                    if (packet.payload == .errorResponse) {
                        const class: u16 = value[2] & 0x07;
                        packet.payload.errorResponse = .{
                            .code = class * 100 + value[3],
                            .reason = value[4..],
                        };
                    }
                },
                .MessageIntegrity => {
                    if (attrLen != 20) return error.InvalidStunAttribute;
                    packet.integrity = .{
                        .digest = value[0..20].*,
                        .raw = datagram,
                        .offset = attrStart,
                    };
                },
                .Fingerprint => {
                    if (attrLen != 4) return error.InvalidStunAttribute;
                    const expected = std.mem.readInt(u32, value[0..4], .big);
                    if (computeFingerprint(datagram[0..attrStart]) != expected) {
                        return error.InvalidStunFingerprint;
                    }
                    packet.hasFingerprint = true;
                },
                else => {},
            }
        }

        if (offset != end) return error.InvalidStunAttribute;
        return packet;
    }

    pub fn verifyIntegrity(self: StunPacket, password: []const u8) bool {
        const integrity = self.integrity orelse return false;
        if (integrity.offset < headerLen or integrity.offset + 24 > integrity.raw.len) return false;

        var lenBytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &lenBytes, @intCast((integrity.offset - headerLen) + 24), .big);

        var mac = HmacSha1.init(password);
        mac.update(integrity.raw[0..2]);
        mac.update(&lenBytes);
        mac.update(integrity.raw[4..integrity.offset]);

        var actual: [20]u8 = undefined;
        mac.final(&actual);

        return std.crypto.timing_safe.eql([20]u8, actual, integrity.digest);
    }

    pub fn encode(self: StunPacket, password: ?[]const u8, output: []u8) ![]u8 {
        if (output.len < headerLen) return error.BufferTooSmall;
        var offset: usize = headerLen;

        const msgType: StunMessageType = switch (self.payload) {
            .bindingRequest => |req| blk: {
                if (req.username) |username| {
                    offset = try appendAttr(output, offset, .Username, username);
                }

                if (req.priority) |priority| {
                    var bytes: [4]u8 = undefined;
                    std.mem.writeInt(u32, &bytes, priority, .big);
                    offset = try appendAttr(output, offset, .Priority, &bytes);
                }

                if (req.role) |role| {
                    var bytes: [8]u8 = undefined;
                    switch (role) {
                        .controlling => |tie| {
                            std.mem.writeInt(u64, &bytes, tie, .big);
                            offset = try appendAttr(output, offset, .IceControlling, &bytes);
                        },
                        .controlled => |tie| {
                            std.mem.writeInt(u64, &bytes, tie, .big);
                            offset = try appendAttr(output, offset, .IceControlled, &bytes);
                        },
                    }
                }

                if (req.useCandidate) {
                    offset = try appendAttr(output, offset, .UseCandidate, &.{});
                }

                break :blk .BindingRequest;
            },
            .bindingIndication => .BindingIndication,
            .bindingResponse => |resp| blk: {
                if (resp.mappedAddress) |addr| {
                    var addrBuf: [20]u8 = undefined;
                    const value = encodeXorAddress(addr, self.transactionId, &addrBuf);
                    offset = try appendAttr(output, offset, .XorMappedAddress, value);
                }
                break :blk .BindingSuccessResponse;
            },
            .errorResponse => |err| blk: {
                var errBuf: [64]u8 = undefined;
                const reasonLen = @min(err.reason.len, errBuf.len - 4);
                errBuf[0] = 0;
                errBuf[1] = 0;
                errBuf[2] = @intCast((err.code / 100) & 0x07);
                errBuf[3] = @intCast(err.code % 100);
                @memcpy(errBuf[4..][0..reasonLen], err.reason[0..reasonLen]);

                offset = try appendAttr(output, offset, .ErrorCode, errBuf[0 .. 4 + reasonLen]);
                break :blk .BindingErrorResponse;
            },
        };

        std.mem.writeInt(u16, output[0..2], @backingInt(msgType), .big);
        std.mem.writeInt(u32, output[4..8], magicCookie, .big);
        @memcpy(output[8..20], &self.transactionId);

        if (password) |pwd| {
            std.mem.writeInt(u16, output[2..4], @intCast((offset - headerLen) + 24), .big);

            var digest: [20]u8 = undefined;
            HmacSha1.create(&digest, output[0..offset], pwd);
            offset = try appendAttr(output, offset, .MessageIntegrity, &digest);
        }

        std.mem.writeInt(u16, output[2..4], @intCast((offset - headerLen) + 8), .big);

        var fpBytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &fpBytes, computeFingerprint(output[0..offset]), .big);
        offset = try appendAttr(output, offset, .Fingerprint, &fpBytes);

        return output[0..offset];
    }

    fn computeFingerprint(data: []const u8) u32 {
        var crc = Crc32.init();
        crc.update(data);
        return crc.final() ^ fingerprintXor;
    }

    fn appendAttr(output: []u8, offset: usize, typ: StunAttributeType, value: []const u8) !usize {
        const padded = align4(value.len);
        if (offset + 4 + padded > output.len) return error.BufferTooSmall;

        std.mem.writeInt(u16, output[offset..][0..2], @backingInt(typ), .big);
        std.mem.writeInt(u16, output[offset + 2 ..][0..2], @intCast(value.len), .big);
        @memcpy(output[offset + 4 ..][0..value.len], value);

        if (padded > value.len) {
            @memset(output[offset + 4 + value.len ..][0 .. padded - value.len], 0);
        }

        return offset + 4 + padded;
    }

    fn xorAddrBytes(dst: []u8, src: []const u8, txId: [12]u8) void {
        const cookie = std.mem.toBytes(std.mem.nativeToBig(u32, magicCookie));
        for (0..4) |i| dst[i] = src[i] ^ cookie[i];
        for (4..src.len) |i| dst[i] = src[i] ^ txId[i - 4];
    }

    fn encodeXorAddress(address: net.IpAddress, txId: [12]u8, out: *[20]u8) []const u8 {
        const portXor: u16 = magicCookie >> 16;

        switch (address) {
            .ip4 => |ip4| {
                out[0] = 0;
                out[1] = 0x01;
                std.mem.writeInt(u16, out[2..4], ip4.port ^ portXor, .big);
                xorAddrBytes(out[4..8], &ip4.bytes, txId);
                return out[0..8];
            },
            .ip6 => |ip6| {
                out[0] = 0;
                out[1] = 0x02;
                std.mem.writeInt(u16, out[2..4], ip6.port ^ portXor, .big);
                xorAddrBytes(out[4..20], &ip6.bytes, txId);
                return out[0..20];
            },
        }
    }

    fn decodeXorAddress(value: []const u8, txId: [12]u8) !net.IpAddress {
        if (value.len < 4) return error.InvalidStunAttribute;

        const port = std.mem.readInt(u16, value[2..4], .big) ^ @as(u16, magicCookie >> 16);

        return switch (value[1]) {
            0x01 => blk: {
                if (value.len != 8) return error.InvalidStunAttribute;
                var bytes: [4]u8 = undefined;
                xorAddrBytes(&bytes, value[4..8], txId);
                break :blk .{ .ip4 = .{ .bytes = bytes, .port = port } };
            },
            0x02 => blk: {
                if (value.len != 20) return error.InvalidStunAttribute;
                var bytes: [16]u8 = undefined;
                xorAddrBytes(&bytes, value[4..20], txId);
                break :blk .{ .ip6 = .{ .bytes = bytes, .port = port } };
            },
            else => error.InvalidStunAttribute,
        };
    }
};
