const std = @import("std");

const Curve = @import("../enums/NamedCurve.zig").NamedCurve;
const X25519 = std.crypto.dh.X25519;
const P256 = std.crypto.ecc.P256;

pub const Ecdhe = struct {
    curve: Curve = .X25519,
    secret: [32]u8 = @splat(0),
    pubBuf: [65]u8 = undefined,
    pubLen: u8 = 0,

    pub fn generate(io: std.Io, curve: Curve) !Ecdhe {
        switch (curve) {
            .X25519 => {
                var pair = X25519.KeyPair.generate(io);
                defer std.crypto.secureZero(u8, &pair.secret_key);
                var key: Ecdhe = .{ .curve = curve, .secret = pair.secret_key, .pubLen = 32 };
                key.pubBuf[0..32].* = pair.public_key;
                return key;
            },
            .Secp256r1 => {
                var secret: [32]u8 = undefined;
                defer std.crypto.secureZero(u8, &secret);
                while (true) {
                    try io.randomSecure(&secret);
                    P256.scalar.rejectNonCanonical(secret, .little) catch continue;
                    if (!std.mem.allEqual(u8, &secret, 0)) break;
                }
                const point = P256.basePoint.mul(secret, .little) catch return error.EcdheGenerationFailed;
                return .{
                    .curve = curve,
                    .secret = secret,
                    .pubBuf = point.toUncompressedSec1(),
                    .pubLen = 65,
                };
            },
        }
    }

    pub fn publicKey(self: *const Ecdhe) []const u8 {
        return self.pubBuf[0..self.pubLen];
    }

    pub fn shared(self: *const Ecdhe, peer: []const u8) ![32]u8 {
        switch (self.curve) {
            .X25519 => {
                if (peer.len != 32) return error.InvalidPeerKeyExchange;
                return X25519.scalarmult(self.secret, peer[0..32].*) catch error.EcdheSharedSecretFailed;
            },
            .Secp256r1 => {
                const point = P256.fromSec1(peer) catch return error.InvalidPeerKeyExchange;
                const secret = point.mul(self.secret, .little) catch return error.EcdheSharedSecretFailed;
                return secret.affineCoordinates().x.toBytes(.big);
            },
        }
    }

    pub fn deinit(self: *Ecdhe) void {
        std.crypto.secureZero(u8, &self.secret);
    }
};
