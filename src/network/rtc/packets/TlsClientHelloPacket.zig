const std = @import("std");

const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const Tls13CipherSuite = @import("../enums/Tls13CipherSuite.zig").Tls13CipherSuite;
const NamedCurve = @import("../enums/NamedCurve.zig").NamedCurve;
const ExtensionType = @import("../enums/ExtensionType.zig").ExtensionType;
const Record = @import("../Record.zig");

const renegotiationScsv: u16 = 0x00FF;

pub const TlsClientHelloPacket = struct {
    clientRandom: [32]u8,
    sessionId: [32]u8 = undefined,
    sessionIdLen: usize = 0,
    tls13Suite: ?Tls13CipherSuite = null,
    tls12Suite: ?CipherSuite = null,
    group: ?NamedCurve = null,
    keyShareGroup: ?NamedCurve = null,
    keyShareBuf: [65]u8 = undefined,
    keyShareLen: usize = 0,
    supportsTls13: bool = false,
    supportsTls12: bool = true,
    extendedMasterSecret: bool = false,
    renegotiationInfo: bool = false,
    ecPointFormats: bool = false,

    pub fn decode(body: []const u8) !TlsClientHelloPacket {
        if (body.len < 38) return error.TlsHandshakeFailed;

        const clientVersion = std.mem.readInt(u16, body[0..2], .big);
        if (clientVersion < Record.tls12Version) return error.TlsHandshakeFailed;

        var info: TlsClientHelloPacket = .{
            .clientRandom = body[2..34].*,
        };
        var pos: usize = 34;

        const sessionIdLen = body[pos];
        pos += 1;
        if (sessionIdLen > 32 or pos + sessionIdLen + 2 > body.len) return error.TlsHandshakeFailed;

        @memcpy(info.sessionId[0..sessionIdLen], body[pos..][0..sessionIdLen]);
        info.sessionIdLen = sessionIdLen;
        pos += sessionIdLen;

        const suitesLen = std.mem.readInt(u16, body[pos..][0..2], .big);
        pos += 2;
        if (suitesLen < 2 or suitesLen % 2 != 0 or pos + suitesLen > body.len)
            return error.TlsHandshakeFailed;

        var offered13: std.EnumSet(Tls13CipherSuite) = .empty;
        var offered12: std.EnumSet(CipherSuite) = .empty;
        var sOff: usize = 0;

        while (sOff < suitesLen) : (sOff += 2) {
            const id = std.mem.readInt(u16, body[pos + sOff ..][0..2], .big);
            if (id == renegotiationScsv) info.renegotiationInfo = true;
            if (std.enums.fromInt(Tls13CipherSuite, id)) |suite| offered13.insert(suite);
            if (std.enums.fromInt(CipherSuite, id)) |suite| offered12.insert(suite);
        }
        pos += suitesLen;

        info.tls13Suite = for ([_]Tls13CipherSuite{ .Aes128GcmSha256, .ChaCha20Poly1305Sha256, .Aes256GcmSha384 }) |suite| {
            if (offered13.contains(suite)) break suite;
        } else null;

        info.tls12Suite = for ([_]CipherSuite{ .EcdheEcdsaAes128GcmSha256, .EcdheEcdsaChaCha20Poly1305Sha256, .EcdheEcdsaAes256GcmSha384 }) |suite| {
            if (offered12.contains(suite)) break suite;
        } else null;

        if (pos + 1 > body.len) return error.TlsHandshakeFailed;
        const compLen = body[pos];
        pos += 1;
        if (compLen == 0 or pos + compLen > body.len) return error.TlsHandshakeFailed;
        pos += compLen;

        var hasX25519 = false;
        var hasP256 = false;
        var hasGroupsExt = false;

        if (pos + 2 <= body.len) {
            const extTotalLen = std.mem.readInt(u16, body[pos..][0..2], .big);
            pos += 2;
            if (pos + extTotalLen > body.len) return error.TlsHandshakeFailed;
            const extEnd = pos + extTotalLen;

            while (pos + 4 <= extEnd) {
                const extType: ExtensionType = @fromBackingInt(std.mem.readInt(u16, body[pos..][0..2], .big));
                const extLen = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
                pos += 4;
                if (pos + extLen > extEnd) return error.TlsHandshakeFailed;

                const extData = body[pos .. pos + extLen];
                pos += extLen;

                switch (extType) {
                    .SupportedGroups => {
                        if (extData.len < 2) continue;
                        const listLen = std.mem.readInt(u16, extData[0..2], .big);
                        const listEnd = 2 + @as(usize, listLen);
                        if (listEnd > extData.len or listLen % 2 != 0) continue;

                        hasGroupsExt = true;
                        var gOff: usize = 2;
                        while (gOff < listEnd) : (gOff += 2) {
                            const group = std.enums.fromInt(NamedCurve, std.mem.readInt(u16, extData[gOff..][0..2], .big)) orelse continue;
                            switch (group) {
                                .X25519 => hasX25519 = true,
                                .Secp256r1 => hasP256 = true,
                            }
                        }
                    },
                    .SupportedVersions => {
                        if (extData.len < 1) continue;
                        const listEnd = 1 + @as(usize, extData[0]);
                        if (listEnd > extData.len or extData[0] % 2 != 0) continue;

                        info.supportsTls12 = false;
                        info.supportsTls13 = false;
                        var vOff: usize = 1;
                        while (vOff < listEnd) : (vOff += 2) {
                            const version = std.mem.readInt(u16, extData[vOff..][0..2], .big);
                            if (version == Record.tls13Version) info.supportsTls13 = true;
                            if (version == Record.tls12Version) info.supportsTls12 = true;
                        }
                    },
                    .KeyShare => {
                        if (extData.len < 2) continue;
                        const listEnd = 2 + @as(usize, std.mem.readInt(u16, extData[0..2], .big));
                        if (listEnd > extData.len) continue;

                        var kOff: usize = 2;
                        while (kOff + 4 <= listEnd) {
                            const groupId = std.mem.readInt(u16, extData[kOff..][0..2], .big);
                            const keyLen = std.mem.readInt(u16, extData[kOff + 2 ..][0..2], .big);
                            kOff += 4;
                            if (kOff + keyLen > listEnd) break;

                            const key = extData[kOff..][0..keyLen];
                            kOff += keyLen;

                            const group = std.enums.fromInt(NamedCurve, groupId) orelse continue;
                            const usable = switch (group) {
                                .X25519 => keyLen == 32,
                                .Secp256r1 => keyLen == 65 and info.keyShareGroup == null,
                            };
                            if (!usable) continue;

                            info.keyShareGroup = group;
                            @memcpy(info.keyShareBuf[0..keyLen], key);
                            info.keyShareLen = keyLen;
                        }
                    },
                    .RenegotiationInfo => {
                        if (extData.len != 1 or extData[0] != 0) return error.TlsHandshakeFailed;
                        info.renegotiationInfo = true;
                    },
                    .EcPointFormats => info.ecPointFormats = true,
                    .ExtendedMasterSecret => info.extendedMasterSecret = true,
                    else => {},
                }
            }
        }

        info.group = if (hasX25519)
            .X25519
        else if (hasP256 or !hasGroupsExt)
            .Secp256r1
        else
            null;

        return info;
    }
};
