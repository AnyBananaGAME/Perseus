const std = @import("std");

pub fn signDer(
    comptime Ecdsa: type,
    io: std.Io,
    key: Ecdsa.KeyPair,
    digest: [Ecdsa.Hash.digest_length]u8,
    out: *[Ecdsa.Signature.der_encoded_length_max]u8,
) ![]u8 {
    var noise: [Ecdsa.noise_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try io.randomSecure(&noise);
    const sig = try key.signPrehashed(digest, noise);
    return sig.toDer(out);
}
