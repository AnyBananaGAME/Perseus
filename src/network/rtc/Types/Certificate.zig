const std = @import("std");
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Asn1 = std.crypto.codecs.asn1;

const sequenceTag = Asn1.Tag.universal(.sequence, true);
const Utf8String = Asn1.Opaque(Asn1.Tag.universal(.string_utf8, false));
const UtcTime = Asn1.Opaque(Asn1.Tag.universal(.utc_time, false));

const signatureAlgorithm = .{Asn1.Oid.fromDotComptime("1.2.840.10045.4.3.2")};
const publicKeyAlgorithm = .{
    Asn1.Oid.fromDotComptime("1.2.840.10045.2.1"),
    Asn1.Oid.fromDotComptime("1.2.840.10045.3.1.7"),
};

const Name = struct {
    relativeName: struct { struct { Asn1.Oid, Utf8String } },

    pub const asn1_tags = .{
        .relativeName = Asn1.FieldTag.initImplicit(@backingInt(Asn1.Tag.Number.set), .universal),
    };
};

const defaultName: Name = .{
    .relativeName = .{.{ Asn1.Oid.fromDotComptime("2.5.4.3"), .{ .bytes = "Perseus" } }},
};

const validity = .{
    UtcTime{ .bytes = "200101000000Z" },
    UtcTime{ .bytes = "400101000000Z" },
};

const TbsCertificate = struct {
    version: u8,
    serialNumber: u128,
    signature: @TypeOf(signatureAlgorithm),
    issuer: Name,
    validity: @TypeOf(validity),
    subject: Name,
    subjectPublicKey: struct { @TypeOf(publicKeyAlgorithm), Asn1.BitString },

    pub const asn1_tags = .{
        .version = Asn1.FieldTag.initExplicit(0, .context_specific),
    };
};

pub const Certificate = struct {
    pub const maxDerLen = 320;
    pub const fingerprintLen = Sha256.digest_length * 3 - 1;

    keyPair: EcdsaP256.KeyPair,
    derBuffer: [maxDerLen]u8,
    derLen: u16,
    digest: [Sha256.digest_length]u8,
    fingerprintText: [fingerprintLen]u8,

    pub fn generate(io: std.Io) !Certificate {
        return fromKeyPair(io, EcdsaP256.KeyPair.generate(io));
    }

    pub fn fromKeyPair(io: std.Io, keyPair: EcdsaP256.KeyPair) !Certificate {
        var serial: [16]u8 = undefined;
        try io.randomSecure(&serial);
        serial[0] = (serial[0] & 0x7f) | 0x01;

        const publicKey = keyPair.public_key.toUncompressedSec1();
        var tbsBuffer: [maxDerLen]u8 = undefined;
        var tbsMemory = std.heap.FixedBufferAllocator.init(&tbsBuffer);
        var tbs = Asn1.der.Encoder.init(tbsMemory.allocator());
        try tbs.buffer.ensureCapacity(tbsBuffer.len);

        try tbs.any(TbsCertificate{
            .version = 2,
            .serialNumber = std.mem.readInt(u128, &serial, .big),
            .signature = signatureAlgorithm,
            .issuer = defaultName,
            .validity = validity,
            .subject = defaultName,
            .subjectPublicKey = .{ publicKeyAlgorithm, .{ .bytes = &publicKey } },
        });

        var noise: [EcdsaP256.noise_length]u8 = undefined;
        try io.randomSecure(&noise);
        const signature = try keyPair.sign(tbs.buffer.data, noise);

        var sigDerBuffer: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
        const sigDer = signature.toDer(&sigDerBuffer);

        var derScratch: [maxDerLen]u8 = undefined;
        var certMemory = std.heap.FixedBufferAllocator.init(&derScratch);
        var encoder = Asn1.der.Encoder.init(certMemory.allocator());
        try encoder.buffer.ensureCapacity(derScratch.len);

        try encoder.any(Asn1.BitString{ .bytes = sigDer });
        try encoder.any(signatureAlgorithm);
        try encoder.prependBytes(tbs.buffer.data);
        try encoder.length(encoder.buffer.data.len);
        try encoder.tag(sequenceTag);

        var cert: Certificate = .{
            .keyPair = keyPair,
            .derBuffer = undefined,
            .derLen = @intCast(encoder.buffer.data.len),
            .digest = undefined,
            .fingerprintText = undefined,
        };

        @memcpy(cert.derBuffer[0..cert.derLen], encoder.buffer.data);
        Sha256.hash(cert.der(), &cert.digest, .{});
        formatFingerprint(cert.digest, &cert.fingerprintText);
        return cert;
    }

    pub fn deinit(self: *Certificate) void {
        std.crypto.secureZero(u8, &self.keyPair.secret_key.bytes);
    }

    pub fn der(self: *const Certificate) []const u8 {
        return self.derBuffer[0..self.derLen];
    }

    pub fn fingerprint(self: *const Certificate) []const u8 {
        return &self.fingerprintText;
    }

    pub fn signPrehashedDer(
        self: *const Certificate,
        io: std.Io,
        digest: [Sha256.digest_length]u8,
        output: *[EcdsaP256.Signature.der_encoded_length_max]u8,
    ) ![]u8 {
        var noise: [EcdsaP256.noise_length]u8 = undefined;
        try io.randomSecure(&noise);

        const signature = try self.keyPair.signPrehashed(digest, noise);
        return signature.toDer(output);
    }

    pub fn parseFingerprint(text: []const u8) ![Sha256.digest_length]u8 {
        if (text.len != fingerprintLen) return error.InvalidFingerprint;

        var digest: [Sha256.digest_length]u8 = undefined;
        for (0..Sha256.digest_length) |i| {
            const pos = i * 3;
            if (i != 0 and text[pos - 1] != ':') return error.InvalidFingerprint;

            _ = std.fmt.hexToBytes(digest[i..][0..1], text[pos..][0..2]) catch return error.InvalidFingerprint;
        }

        return digest;
    }

    fn formatFingerprint(digest: [Sha256.digest_length]u8, output: *[fingerprintLen]u8) void {
        const hex = std.fmt.bytesToHex(digest, .upper);

        for (0..digest.len) |i| {
            const offset = i * 3;
            output[offset..][0..2].* = hex[i * 2 ..][0..2].*;
            if (i + 1 < digest.len) output[offset + 2] = ':';
        }
    }
};

test "Self-signed certificate and fingerprint" {
    const PeerPublicKey = @import("./PeerPublicKey.zig").PeerPublicKey;

    var cert = try Certificate.generate(std.testing.io);
    defer cert.deinit();

    const parsed = try (std.crypto.Certificate{ .buffer = cert.der(), .index = 0 }).parse();
    try std.testing.expectEqualStrings("Perseus", parsed.commonName());
    try parsed.verify(parsed, 1735689600);

    const reparsed = try Certificate.parseFingerprint(cert.fingerprint());
    try std.testing.expectEqualSlices(u8, &cert.digest, &reparsed);

    var lowercase: [Certificate.fingerprintLen]u8 = undefined;
    for (cert.fingerprint(), &lowercase) |char, *out| out.* = std.ascii.toLower(char);
    try std.testing.expectEqual(cert.digest, try Certificate.parseFingerprint(&lowercase));

    lowercase[2] = '-';
    try std.testing.expectError(error.InvalidFingerprint, Certificate.parseFingerprint(&lowercase));
    lowercase[2] = ':';
    lowercase[0] = 'g';
    try std.testing.expectError(error.InvalidFingerprint, Certificate.parseFingerprint(&lowercase));

    var digest256: [Sha256.digest_length]u8 = undefined;
    Sha256.hash("handshake transcript", &digest256, .{});
    try std.testing.expectError(error.FingerprintMismatch, PeerPublicKey.fromVerifiedDer(cert.der(), digest256));

    const peerKey = try PeerPublicKey.fromVerifiedDer(cert.der(), cert.digest);
    var sigBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const sig = try cert.signPrehashedDer(std.testing.io, digest256, &sigBuf);
    try peerKey.verify(4, 3, &digest256, sig);
}
