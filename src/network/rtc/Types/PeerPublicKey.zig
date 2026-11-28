const std = @import("std");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Sha256 = std.crypto.hash.sha2.Sha256;
const X509 = std.crypto.Certificate;

pub const PeerPublicKey = union(enum) {
    p256: EcdsaP256.PublicKey,
    p384: EcdsaP384.PublicKey,

    pub fn fromVerifiedDer(peerDer: []const u8, expectedDigest: [Sha256.digest_length]u8) !PeerPublicKey {
        var actual: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(peerDer, &actual, .{});
        if (!std.crypto.timing_safe.eql([Sha256.digest_length]u8, actual, expectedDigest)) {
            return error.FingerprintMismatch;
        }

        const cert: X509 = .{ .buffer = peerDer, .index = 0 };
        const parsed = cert.parse() catch return error.InvalidPeerCertificate;
        return fromCertificate(parsed);
    }

    fn fromCertificate(cert: X509.Parsed) !PeerPublicKey {
        return switch (cert.pub_key_algo) {
            .X9_62_id_ecPublicKey => |curve| switch (curve) {
                .X9_62_prime256v1 => .{
                    .p256 = EcdsaP256.PublicKey.fromSec1(cert.pubKey()) catch return error.InvalidPeerCertificate,
                },
                .secp384r1 => .{
                    .p384 = EcdsaP384.PublicKey.fromSec1(cert.pubKey()) catch return error.InvalidPeerCertificate,
                },
                .secp521r1 => error.UnsupportedSignatureAlgorithm,
            },
            else => error.UnsupportedSignatureAlgorithm,
        };
    }

    pub fn verify(self: PeerPublicKey, hashAlg: u8, sigAlg: u8, digest: []const u8, der: []const u8) !void {
        if (sigAlg != 3) return error.UnsupportedSignatureAlgorithm;

        switch (self) {
            inline else => |key, curve| {
                const scheme = if (curve == .p256) EcdsaP256 else EcdsaP384;
                const expectedHash: u8 = if (curve == .p256) 4 else 5;
                const digestLen = scheme.Hash.digest_length;

                if (hashAlg != expectedHash) return error.UnsupportedSignatureAlgorithm;
                if (digest.len != digestLen) return error.InvalidSignatureDigest;

                const signature = scheme.Signature.fromDer(der) catch return error.InvalidSignature;
                signature.verifyPrehashed(digest[0..digestLen].*, key) catch return error.SignatureVerificationFailed;
            },
        }
    }
};

test "PeerPublicKey verifies P-384 with SHA-384" {
    const pair = EcdsaP384.KeyPair.generate(std.testing.io);
    const key: PeerPublicKey = .{ .p384 = pair.public_key };

    var hash = std.crypto.hash.sha2.Sha384.init(.{});
    hash.update("handshake transcript");
    const digest = hash.finalResult();

    const signature = try pair.signPrehashed(digest, null);
    var derBuffer: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const der = signature.toDer(&derBuffer);

    try key.verify(5, 3, &digest, der);
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, key.verify(4, 3, digest[0..32], der));
    try std.testing.expectError(error.SignatureVerificationFailed, key.verify(5, 3, &@as([48]u8, @splat(0)), der));
}
