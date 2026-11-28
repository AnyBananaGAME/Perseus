const std = @import("std");

const Record = @import("../Record.zig");
const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const NamedCurve = @import("../enums/NamedCurve.zig").NamedCurve;
const ExtensionType = @import("../enums/ExtensionType.zig").ExtensionType;

pub const ClientHelloPacket = struct {
    random: [32]u8,
    cookie: []const u8,
    suite: CipherSuite,
    curve: NamedCurve,
    extendedMasterSecret: bool,

    pub fn encode(random: [32]u8, cookie: []const u8, body: []u8) ![]u8 {
        const exts = comptime blk: {
            var bytes = [_]u8{
                0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0d, 0x00, 0x06,
                0x00, 0x04, 0x04, 0x03, 0x05, 0x03, 0x00, 0x17, 0x00, 0x00,
                0xff, 0x01, 0x00, 0x01, 0x00,
            };
            std.mem.writeInt(u16, bytes[6..8], @backingInt(NamedCurve.X25519), .big);
            std.mem.writeInt(u16, bytes[8..10], @backingInt(NamedCurve.Secp256r1), .big);
            break :blk bytes;
        };
        if (cookie.len > 255 or body.len < 48 + exts.len + cookie.len) return error.BufferTooSmall;
        var pos: usize = 0;

        std.mem.writeInt(u16, body[pos..][0..2], Record.dtls12Version, .big);
        pos += 2;
        @memcpy(body[pos..][0..32], &random);
        pos += 32;
        body[pos] = 0;
        pos += 1;
        body[pos] = @intCast(cookie.len);
        pos += 1;

        @memcpy(body[pos..][0..cookie.len], cookie);
        pos += cookie.len;

        const suites = [_]u16{
            @backingInt(CipherSuite.EcdheEcdsaAes128GcmSha256),
            @backingInt(CipherSuite.EcdheEcdsaChaCha20Poly1305Sha256),
            @backingInt(CipherSuite.EcdheEcdsaAes256GcmSha384),
        };
        std.mem.writeInt(u16, body[pos..][0..2], suites.len * 2, .big);
        pos += 2;

        for (suites) |s| {
            std.mem.writeInt(u16, body[pos..][0..2], s, .big);
            pos += 2;
        }

        body[pos] = 1;
        body[pos + 1] = 0;
        pos += 2;

        std.mem.writeInt(u16, body[pos..][0..2], exts.len, .big);
        pos += 2;
        @memcpy(body[pos..][0..exts.len], &exts);
        pos += exts.len;

        return body[0..pos];
    }

    pub fn decode(body: []const u8) !ClientHelloPacket {
        if (body.len < 38) return error.InvalidClientHello;
        const random = body[2..34].*;
        var pos: usize = 34;

        const sessionIdLen = body[pos];
        pos += 1;
        if (pos + sessionIdLen >= body.len) return error.InvalidClientHello;
        pos += sessionIdLen;

        const cookieLen = body[pos];
        pos += 1;
        if (pos + cookieLen + 2 > body.len) return error.InvalidClientHello;
        const cookie = body[pos..][0..cookieLen];
        pos += cookieLen;

        const suitesLen = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        if ((suitesLen & 1) != 0 or pos + suitesLen > body.len) return error.InvalidClientHello;

        var hasAes128 = false;
        var hasChaCha = false;
        var hasAes256 = false;
        var sPos: usize = 0;

        while (sPos < suitesLen) : (sPos += 2) {
            const val = std.mem.readInt(u16, body[pos + sPos ..][0..2], .big);
            if (std.enums.fromInt(CipherSuite, val)) |s| switch (s) {
                .EcdheEcdsaAes128GcmSha256 => hasAes128 = true,
                .EcdheEcdsaChaCha20Poly1305Sha256 => hasChaCha = true,
                .EcdheEcdsaAes256GcmSha384 => hasAes256 = true,
            };
        }
        pos += suitesLen;

        const selectedSuite: CipherSuite = if (hasAes128)
            .EcdheEcdsaAes128GcmSha256
        else if (hasChaCha)
            .EcdheEcdsaChaCha20Poly1305Sha256
        else if (hasAes256)
            .EcdheEcdsaAes256GcmSha384
        else
            return error.UnsupportedCipherSuite;

        if (pos >= body.len) return error.InvalidClientHello;
        const compLen = body[pos];
        pos += 1;
        if (pos + compLen > body.len) return error.InvalidClientHello;
        pos += compLen;

        var hasX25519 = false;
        var ems = false;

        if (pos + 2 <= body.len) {
            const extTotal = std.mem.readInt(u16, body[pos..][0..2], .big);
            pos += 2;
            const extEnd = @min(pos + extTotal, body.len);

            while (pos + 4 <= extEnd) {
                const extType: ExtensionType = @fromBackingInt(std.mem.readInt(u16, body[pos..][0..2], .big));
                const extLen = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
                pos += 4;
                if (pos + extLen > extEnd) break;

                const extData = body[pos..][0..extLen];
                pos += extLen;

                switch (extType) {
                    .ExtendedMasterSecret => ems = true,
                    .SupportedGroups => {
                        if (extData.len < 2) continue;
                        const listEnd = @min(2 + @as(usize, std.mem.readInt(u16, extData[0..2], .big)), extData.len);

                        var gPos: usize = 2;
                        while (gPos + 2 <= listEnd) : (gPos += 2) {
                            const group = std.mem.readInt(u16, extData[gPos..][0..2], .big);
                            if (group == @backingInt(NamedCurve.X25519)) hasX25519 = true;
                        }
                    },
                    else => {},
                }
            }
        }

        const curve: NamedCurve = if (hasX25519) .X25519 else .Secp256r1;
        return .{
            .random = random,
            .cookie = cookie,
            .suite = selectedSuite,
            .curve = curve,
            .extendedMasterSecret = ems,
        };
    }
};
