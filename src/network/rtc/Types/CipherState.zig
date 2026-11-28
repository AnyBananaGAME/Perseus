const std = @import("std");
const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;
const AesEncryptCtx = std.crypto.core.aes.AesEncryptCtx;
const Ghash = std.crypto.onetimeauth.Ghash;

const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;

pub const CipherState = struct {
    const PreparedKey = union(enum) {
        none,
        aes128Gcm: struct {
            aes: AesEncryptCtx(Aes128),
            ghash: Ghash,
        },
        aes256Gcm: struct {
            aes: AesEncryptCtx(Aes256),
            ghash: Ghash,
        },
        chaCha20Poly1305: [32]u8,
    };

    suite: CipherSuite = .EcdheEcdsaAes128GcmSha256,
    iv: [12]u8 = @splat(0),
    prepared: PreparedKey = .none,

    pub fn init(suite: CipherSuite, keyBytes: []const u8, ivBytes: []const u8) CipherState {
        var iv: [12]u8 = @splat(0);
        @memcpy(iv[0..ivBytes.len], ivBytes);
        const zeroBlock: [16]u8 = @splat(0);

        const prepared: PreparedKey = switch (suite) {
            .EcdheEcdsaAes128GcmSha256 => blk: {
                const aes = Aes128.initEnc(keyBytes[0..16].*);
                var h: [16]u8 = undefined;
                aes.encrypt(&h, &zeroBlock);
                break :blk .{ .aes128Gcm = .{
                    .aes = aes,
                    .ghash = Ghash.init(&h),
                } };
            },
            .EcdheEcdsaAes256GcmSha384 => blk: {
                const aes = Aes256.initEnc(keyBytes[0..32].*);
                var h: [16]u8 = undefined;
                aes.encrypt(&h, &zeroBlock);
                break :blk .{ .aes256Gcm = .{
                    .aes = aes,
                    .ghash = Ghash.init(&h),
                } };
            },
            .EcdheEcdsaChaCha20Poly1305Sha256 => .{ .chaCha20Poly1305 = keyBytes[0..32].* },
        };

        return .{
            .suite = suite,
            .iv = iv,
            .prepared = prepared,
        };
    }

    pub fn deinit(self: *CipherState) void {
        std.crypto.secureZero(u8, &self.iv);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.prepared));
        self.prepared = .none;
    }
};
