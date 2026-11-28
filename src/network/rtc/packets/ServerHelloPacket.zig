const std = @import("std");

const Record = @import("../Record.zig");
const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const ExtensionType = @import("../enums/ExtensionType.zig").ExtensionType;

pub const ServerHelloPacket = struct {
    random: [32]u8,
    suite: CipherSuite,
    extendedMasterSecret: bool,

    pub fn encode(self: ServerHelloPacket, body: []u8) ![]u8 {
        const baseExts = [_]u8{
            0xff, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x0b, 0x00, 0x02, 0x01,
            0x00,
        };
        const emsExt = [_]u8{ 0x00, 0x17, 0x00, 0x00 };
        const extLen: u16 = @as(u16, baseExts.len) + if (self.extendedMasterSecret) @as(u16, emsExt.len) else 0;

        if (body.len < 40 + @as(usize, extLen)) return error.BufferTooSmall;

        var pos: usize = 0;

        std.mem.writeInt(u16, body[pos..][0..2], Record.dtls12Version, .big);
        pos += 2;
        @memcpy(body[pos..][0..32], &self.random);
        pos += 32;
        body[pos] = 0;
        pos += 1;
        std.mem.writeInt(u16, body[pos..][0..2], @backingInt(self.suite), .big);
        pos += 2;
        body[pos] = 0;
        pos += 1;

        std.mem.writeInt(u16, body[pos..][0..2], extLen, .big);
        pos += 2;
        @memcpy(body[pos..][0..baseExts.len], &baseExts);
        pos += baseExts.len;

        if (self.extendedMasterSecret) {
            @memcpy(body[pos..][0..emsExt.len], &emsExt);
            pos += emsExt.len;
        }
        return body[0..pos];
    }

    pub fn decode(body: []const u8) !ServerHelloPacket {
        if (body.len < 38) return error.InvalidServerHello;
        if (std.mem.readInt(u16, body[0..2], .big) != Record.dtls12Version)
            return error.InvalidServerHello;

        const sessionIdLen = body[34];
        const suiteOffset = 35 + @as(usize, sessionIdLen);
        if (suiteOffset + 3 > body.len) return error.InvalidServerHello;

        const suiteInt = std.mem.readInt(u16, body[suiteOffset..][0..2], .big);
        const selectedSuite = std.enums.fromInt(CipherSuite, suiteInt) orelse return error.UnsupportedCipherSuite;
        if (body[suiteOffset + 2] != 0) return error.InvalidServerHello;

        var ems = false;
        var extPos = suiteOffset + 3;
        if (extPos + 2 <= body.len) {
            const extTotal = std.mem.readInt(u16, body[extPos..][0..2], .big);
            extPos += 2;
            const extEnd = @min(extPos + extTotal, body.len);

            while (extPos + 4 <= extEnd) {
                const extType: ExtensionType = @fromBackingInt(std.mem.readInt(u16, body[extPos..][0..2], .big));
                const extLen = std.mem.readInt(u16, body[extPos + 2 ..][0..2], .big);
                extPos += 4;
                if (extPos + extLen > extEnd) break;
                if (extType == .ExtendedMasterSecret) ems = true;
                extPos += extLen;
            }
        }

        return .{
            .random = body[2..34].*,
            .suite = selectedSuite,
            .extendedMasterSecret = ems,
        };
    }
};
