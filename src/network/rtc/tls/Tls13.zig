const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(HmacSha384);
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;

const Tls13CipherSuite = @import("../enums/Tls13CipherSuite.zig").Tls13CipherSuite;
const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const ContentType = @import("../enums/ContentType.zig").ContentType;
const HandshakeType = @import("../enums/HandshakeType.zig").HandshakeType;
const NamedCurve = @import("../enums/NamedCurve.zig").NamedCurve;
const ExtensionType = @import("../enums/ExtensionType.zig").ExtensionType;
const Ecdhe = @import("../Types/Ecdhe.zig").Ecdhe;
const Record = @import("../Record.zig");
const Transcript = @import("../Types/Transcript.zig").Transcript;
const ClientHello = @import("../packets/TlsClientHelloPacket.zig").TlsClientHelloPacket;
const TlsServer = @import("./TlsServer.zig").TlsServer;
const TlsSession = @import("./TlsSession.zig").TlsSession;
const HandshakeRecord = @import("./HandshakeRecord.zig");

pub fn handshake(
    self: *TlsSession,
    hello: ClientHello,
    suite13: Tls13CipherSuite,
    group: NamedCurve,
    transcript: *Transcript,
) !void {
    self.tls13 = true;
    self.suite = switch (suite13) {
        .Aes128GcmSha256 => .EcdheEcdsaAes128GcmSha256,
        .Aes256GcmSha384 => .EcdheEcdsaAes256GcmSha384,
        .ChaCha20Poly1305Sha256 => .EcdheEcdsaChaCha20Poly1305Sha256,
    };

    var serverRandom: [32]u8 = undefined;
    try self.io.randomSecure(&serverRandom);

    var key = try Ecdhe.generate(self.io, group);
    var sharedSecret = blk: {
        defer key.deinit();
        break :blk key.shared(hello.keyShareBuf[0..hello.keyShareLen]) catch return error.TlsHandshakeFailed;
    };
    defer std.crypto.secureZero(u8, &sharedSecret);

    var flightBuf: [TlsServer.maxDerStorage + 1536]u8 = undefined;
    var flightOff: usize = 0;

    flightOff += try appendServerHello(
        flightBuf[flightOff..],
        serverRandom,
        hello.sessionId[0..hello.sessionIdLen],
        suite13,
        group,
        key.publicKey(),
        transcript,
    );

    if (hello.sessionIdLen > 0) {
        flightBuf[flightOff] = @backingInt(ContentType.ChangeCipherSpec);
        std.mem.writeInt(u16, flightBuf[flightOff + 1 ..][0..2], Record.tls12Version, .big);
        std.mem.writeInt(u16, flightBuf[flightOff + 3 ..][0..2], 1, .big);
        flightBuf[flightOff + 5] = 1;
        flightOff += 6;
    }

    const hashLen: usize = if (self.suite.usesSha384()) Sha384.digest_length else Sha256.digest_length;
    var emptyHashBuf: [Sha384.digest_length]u8 = undefined;
    if (self.suite.usesSha384()) {
        Sha384.hash(&.{}, emptyHashBuf[0..Sha384.digest_length], .{});
    } else {
        Sha256.hash(&.{}, emptyHashBuf[0..Sha256.digest_length], .{});
    }
    const emptyHash = emptyHashBuf[0..hashLen];

    var zeroIkm: [Sha384.digest_length]u8 = @splat(0);
    var earlySecretBuf: [Sha384.digest_length]u8 = undefined;
    var derivedEarlyBuf: [Sha384.digest_length]u8 = undefined;
    var hsSecretBuf: [Sha384.digest_length]u8 = undefined;
    var clientHsBuf: [Sha384.digest_length]u8 = undefined;
    var serverHsBuf: [Sha384.digest_length]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &earlySecretBuf);
        std.crypto.secureZero(u8, &derivedEarlyBuf);
        std.crypto.secureZero(u8, &hsSecretBuf);
        std.crypto.secureZero(u8, &clientHsBuf);
        std.crypto.secureZero(u8, &serverHsBuf);
    }

    var shHashBuf: [Sha384.digest_length]u8 = undefined;
    const shHash = transcript.digest(self.suite, &shHashBuf);

    hkdfExtract(self.suite, zeroIkm[0..hashLen], zeroIkm[0..hashLen], earlySecretBuf[0..hashLen]);
    hkdfExpandLabel(self.suite, earlySecretBuf[0..hashLen], "derived", emptyHash, derivedEarlyBuf[0..hashLen]);
    hkdfExtract(self.suite, derivedEarlyBuf[0..hashLen], &sharedSecret, hsSecretBuf[0..hashLen]);
    hkdfExpandLabel(self.suite, hsSecretBuf[0..hashLen], "c hs traffic", shHash, clientHsBuf[0..hashLen]);
    hkdfExpandLabel(self.suite, hsSecretBuf[0..hashLen], "s hs traffic", shHash, serverHsBuf[0..hashLen]);

    var serverHsCipher = deriveTls13Cipher(self.suite, serverHsBuf[0..hashLen]);
    defer serverHsCipher.deinit();
    const clientHsCipher = deriveTls13Cipher(self.suite, clientHsBuf[0..hashLen]);

    var encHsBuf: [TlsServer.maxDerStorage + 512]u8 = undefined;
    var encOff: usize = 0;

    const eeMsg = [_]u8{ @backingInt(HandshakeType.EncryptedExtensions), 0, 0, 2, 0, 0 };
    @memcpy(encHsBuf[encOff..][0..eeMsg.len], &eeMsg);
    transcript.update(&eeMsg);
    encOff += eeMsg.len;

    encOff += try appendCertificate(self, encHsBuf[encOff..], transcript);

    var cvHashBuf: [Sha384.digest_length]u8 = undefined;
    const cvHash = transcript.digest(self.suite, &cvHashBuf);
    var sigBuf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const sig = try self.server.signCertificateVerify(self.io, cvHash, &sigBuf);

    const cvBodyLen = 4 + sig.der.len;
    if (encOff + 4 + cvBodyLen > encHsBuf.len) return error.BufferTooSmall;

    const cvStart = encOff;
    encHsBuf[encOff] = @backingInt(HandshakeType.CertificateVerify);
    std.mem.writeInt(u24, encHsBuf[encOff + 1 ..][0..3], @intCast(cvBodyLen), .big);
    std.mem.writeInt(u16, encHsBuf[encOff + 4 ..][0..2], sig.scheme, .big);
    std.mem.writeInt(u16, encHsBuf[encOff + 6 ..][0..2], @intCast(sig.der.len), .big);
    @memcpy(encHsBuf[encOff + 8 ..][0..sig.der.len], sig.der);
    encOff += 4 + cvBodyLen;
    transcript.update(encHsBuf[cvStart..encOff]);

    var sfHashBuf: [Sha384.digest_length]u8 = undefined;
    const sfHash = transcript.digest(self.suite, &sfHashBuf);
    var serverFinKeyBuf: [Sha384.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &serverFinKeyBuf);
    hkdfExpandLabel(self.suite, serverHsBuf[0..hashLen], "finished", &.{}, serverFinKeyBuf[0..hashLen]);

    const sfStart = encOff;
    encHsBuf[encOff] = @backingInt(HandshakeType.Finished);
    std.mem.writeInt(u24, encHsBuf[encOff + 1 ..][0..3], @intCast(hashLen), .big);
    hmacHash(self.suite, serverFinKeyBuf[0..hashLen], sfHash, encHsBuf[encOff + 4 ..][0..hashLen]);
    encOff += 4 + hashLen;
    transcript.update(encHsBuf[sfStart..encOff]);

    const sealedHs = try Record.sealTls13Record(
        &serverHsCipher,
        .Handshake,
        0,
        encHsBuf[0..encOff],
        flightBuf[flightOff..],
    );
    flightOff += sealedHs.len;
    try self.writeAll(flightBuf[0..flightOff]);

    var appHashBuf: [Sha384.digest_length]u8 = undefined;
    const appHash = transcript.digest(self.suite, &appHashBuf);

    var derivedHsBuf: [Sha384.digest_length]u8 = undefined;
    var masterBuf: [Sha384.digest_length]u8 = undefined;
    var clientAppBuf: [Sha384.digest_length]u8 = undefined;
    var serverAppBuf: [Sha384.digest_length]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &derivedHsBuf);
        std.crypto.secureZero(u8, &masterBuf);
        std.crypto.secureZero(u8, &clientAppBuf);
        std.crypto.secureZero(u8, &serverAppBuf);
    }

    hkdfExpandLabel(self.suite, hsSecretBuf[0..hashLen], "derived", emptyHash, derivedHsBuf[0..hashLen]);
    hkdfExtract(self.suite, derivedHsBuf[0..hashLen], zeroIkm[0..hashLen], masterBuf[0..hashLen]);
    hkdfExpandLabel(self.suite, masterBuf[0..hashLen], "c ap traffic", appHash, clientAppBuf[0..hashLen]);
    hkdfExpandLabel(self.suite, masterBuf[0..hashLen], "s ap traffic", appHash, serverAppBuf[0..hashLen]);

    self.keys.clientWrite = clientHsCipher;
    self.readEncrypted = true;
    self.readSeq = 0;

    var clientFinPayload: []u8 = &.{};
    while (true) {
        const rec = try self.readRecord();
        if (rec.contentType == .ChangeCipherSpec) continue;
        if (rec.contentType != .Handshake) return error.TlsHandshakeFailed;
        clientFinPayload = rec.payload;
        break;
    }

    if (clientFinPayload.len != 4 + hashLen) return error.TlsHandshakeFailed;
    if (@as(HandshakeType, @fromBackingInt(clientFinPayload[0])) != .Finished or
        std.mem.readInt(u24, clientFinPayload[1..4], .big) != hashLen)
        return error.TlsHandshakeFailed;

    var clientFinKeyBuf: [Sha384.digest_length]u8 = undefined;
    var expectedFinBuf: [Sha384.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &clientFinKeyBuf);
    hkdfExpandLabel(self.suite, clientHsBuf[0..hashLen], "finished", &.{}, clientFinKeyBuf[0..hashLen]);
    hmacHash(self.suite, clientFinKeyBuf[0..hashLen], appHash, expectedFinBuf[0..hashLen]);

    const ok = if (self.suite.usesSha384())
        std.crypto.timing_safe.eql(
            [Sha384.digest_length]u8,
            expectedFinBuf[0..Sha384.digest_length].*,
            clientFinPayload[4..][0..Sha384.digest_length].*,
        )
    else
        std.crypto.timing_safe.eql(
            [Sha256.digest_length]u8,
            expectedFinBuf[0..Sha256.digest_length].*,
            clientFinPayload[4..][0..Sha256.digest_length].*,
        );
    if (!ok) return error.TlsHandshakeFailed;

    self.keys.deinit();
    self.keys = .{
        .clientWrite = deriveTls13Cipher(self.suite, clientAppBuf[0..hashLen]),
        .serverWrite = deriveTls13Cipher(self.suite, serverAppBuf[0..hashLen]),
    };
    self.readSeq = 0;
    self.writeSeq = 0;
    self.writeEncrypted = true;
}

fn appendServerHello(
    output: []u8,
    serverRandom: [32]u8,
    sessionId: []const u8,
    suite13: Tls13CipherSuite,
    group: NamedCurve,
    serverPub: []const u8,
    transcript: *Transcript,
) !usize {
    var body: [256]u8 = undefined;
    var pos: usize = 0;

    std.mem.writeInt(u16, body[pos..][0..2], Record.tls12Version, .big);
    pos += 2;
    @memcpy(body[pos..][0..32], &serverRandom);
    pos += 32;

    body[pos] = @intCast(sessionId.len);
    pos += 1;
    @memcpy(body[pos..][0..sessionId.len], sessionId);
    pos += sessionId.len;

    std.mem.writeInt(u16, body[pos..][0..2], @backingInt(suite13), .big);
    pos += 2;
    body[pos] = 0;
    pos += 1;

    const ksExtDataLen = 4 + serverPub.len;
    const extTotalLen = (4 + 2) + (4 + ksExtDataLen);
    std.mem.writeInt(u16, body[pos..][0..2], @intCast(extTotalLen), .big);
    pos += 2;

    std.mem.writeInt(u16, body[pos..][0..2], @backingInt(ExtensionType.SupportedVersions), .big);
    std.mem.writeInt(u16, body[pos + 2 ..][0..2], 2, .big);
    std.mem.writeInt(u16, body[pos + 4 ..][0..2], Record.tls13Version, .big);
    pos += 6;

    std.mem.writeInt(u16, body[pos..][0..2], @backingInt(ExtensionType.KeyShare), .big);
    std.mem.writeInt(u16, body[pos + 2 ..][0..2], @intCast(ksExtDataLen), .big);
    std.mem.writeInt(u16, body[pos + 4 ..][0..2], @backingInt(group), .big);
    std.mem.writeInt(u16, body[pos + 6 ..][0..2], @intCast(serverPub.len), .big);
    @memcpy(body[pos + 8 ..][0..serverPub.len], serverPub);
    pos += 8 + serverPub.len;

    return HandshakeRecord.write(output, .ServerHello, body[0..pos], transcript);
}

fn appendCertificate(
    self: *const TlsSession,
    output: []u8,
    transcript: *Transcript,
) !usize {
    var listLen: usize = 0;
    for (0..self.server.certCount) |i| {
        listLen += 3 + self.server.certDer(i).len + 2;
    }

    const bodyLen = 1 + 3 + listLen;
    const total = 4 + bodyLen;
    if (total > output.len) return error.BufferTooSmall;

    output[0] = @backingInt(HandshakeType.Certificate);
    std.mem.writeInt(u24, output[1..4], @intCast(bodyLen), .big);
    output[4] = 0;
    std.mem.writeInt(u24, output[5..8], @intCast(listLen), .big);

    var pos: usize = 8;
    for (0..self.server.certCount) |i| {
        const der = self.server.certDer(i);
        std.mem.writeInt(u24, output[pos..][0..3], @intCast(der.len), .big);
        pos += 3;
        @memcpy(output[pos..][0..der.len], der);
        pos += der.len;
        output[pos] = 0;
        output[pos + 1] = 0;
        pos += 2;
    }

    transcript.update(output[0..total]);
    return total;
}

fn hkdfExtract(suite: CipherSuite, salt: []const u8, ikm: []const u8, out: []u8) void {
    if (suite.usesSha384()) {
        const prk = HkdfSha384.extract(salt, ikm);
        @memcpy(out[0..Sha384.digest_length], &prk);
    } else {
        const prk = HkdfSha256.extract(salt, ikm);
        @memcpy(out[0..Sha256.digest_length], &prk);
    }
}

fn hkdfExpandLabel(
    suite: CipherSuite,
    secret: []const u8,
    label: []const u8,
    context: []const u8,
    out: []u8,
) void {
    var infoBuf: [128]u8 = undefined;
    std.mem.writeInt(u16, infoBuf[0..2], @intCast(out.len), .big);

    const fullLabelLen = 6 + label.len;
    infoBuf[2] = @intCast(fullLabelLen);
    @memcpy(infoBuf[3..9], "tls13 ");
    @memcpy(infoBuf[9..][0..label.len], label);

    const ctxPos = 9 + label.len;
    infoBuf[ctxPos] = @intCast(context.len);
    @memcpy(infoBuf[ctxPos + 1 ..][0..context.len], context);
    const info = infoBuf[0 .. ctxPos + 1 + context.len];

    if (suite.usesSha384()) {
        HkdfSha384.expand(out, info, secret[0..Sha384.digest_length].*);
    } else {
        HkdfSha256.expand(out, info, secret[0..Sha256.digest_length].*);
    }
}

fn hmacHash(suite: CipherSuite, key: []const u8, data: []const u8, out: []u8) void {
    if (suite.usesSha384()) {
        HmacSha384.create(out[0..Sha384.digest_length], data, key);
    } else {
        HmacSha256.create(out[0..Sha256.digest_length], data, key);
    }
}

fn deriveTls13Cipher(suite: CipherSuite, trafficSecret: []const u8) Record.CipherState {
    var keyBuf: [32]u8 = undefined;
    var ivBuf: [12]u8 = undefined;
    defer std.crypto.secureZero(u8, &keyBuf);
    defer std.crypto.secureZero(u8, &ivBuf);

    const keyLen = suite.keyLength();
    hkdfExpandLabel(suite, trafficSecret, "key", &.{}, keyBuf[0..keyLen]);
    hkdfExpandLabel(suite, trafficSecret, "iv", &.{}, &ivBuf);
    return Record.CipherState.init(suite, keyBuf[0..keyLen], &ivBuf);
}
