const std = @import("std");
const Sha384 = std.crypto.hash.sha2.Sha384;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;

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
    suite12: CipherSuite,
    group: NamedCurve,
    hsBuf: []u8,
    pendingStart: *usize,
    pendingEnd: *usize,
    transcript: *Transcript,
) !void {
    self.tls13 = false;
    self.suite = suite12;

    var serverRandom: [32]u8 = undefined;
    try self.io.randomSecure(&serverRandom);

    var key = try Ecdhe.generate(self.io, group);
    defer key.deinit();

    var flightBuf: [TlsServer.maxDerStorage + 1024]u8 = undefined;
    var flightOff: usize = 0;

    flightOff += try appendServerHello(
        self,
        flightBuf[flightOff..],
        serverRandom,
        hello.extendedMasterSecret,
        hello.renegotiationInfo,
        hello.ecPointFormats,
        transcript,
    );
    flightOff += try appendCertificate(self, flightBuf[flightOff..], transcript);
    flightOff += try appendServerKeyExchange(
        self,
        flightBuf[flightOff..],
        hello.clientRandom,
        serverRandom,
        group,
        key.publicKey(),
        transcript,
    );
    flightOff += try HandshakeRecord.write(flightBuf[flightOff..], .ServerHelloDone, &.{}, transcript);
    try self.writeAll(flightBuf[0..flightOff]);

    const ckeMsg = try self.readHandshakeMessage(
        hsBuf,
        pendingStart,
        pendingEnd,
        transcript,
    );
    if (@as(HandshakeType, @fromBackingInt(ckeMsg[0])) != .ClientKeyExchange)
        return error.TlsHandshakeFailed;

    const ckeBody = ckeMsg[4..];
    if (ckeBody.len < 2 or 1 + @as(usize, ckeBody[0]) != ckeBody.len)
        return error.TlsHandshakeFailed;
    const clientPub = ckeBody[1..];

    var pms = key.shared(clientPub) catch return error.TlsHandshakeFailed;
    defer std.crypto.secureZero(u8, &pms);

    var masterSecret: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &masterSecret);

    if (hello.extendedMasterSecret) {
        var digestBuf: [Sha384.digest_length]u8 = undefined;
        const digest = transcript.digest(self.suite, &digestBuf);
        masterSecret = Record.deriveExtendedMasterSecret(self.suite, &pms, digest);
    } else {
        masterSecret = Record.deriveMasterSecret(self.suite, &pms, hello.clientRandom, serverRandom);
    }

    self.keys = Record.deriveTrafficKeys(self.suite, masterSecret, hello.clientRandom, serverRandom);

    if (pendingStart.* != pendingEnd.*) return error.TlsHandshakeFailed;
    const ccs = try self.readRecord();
    if (ccs.contentType != .ChangeCipherSpec or ccs.payload.len != 1 or ccs.payload[0] != 1)
        return error.TlsHandshakeFailed;

    self.readEncrypted = true;
    self.readSeq = 0;

    const finRec = try self.readRecord();
    if (finRec.contentType != .Handshake or finRec.payload.len != 16)
        return error.TlsHandshakeFailed;
    if (@as(HandshakeType, @fromBackingInt(finRec.payload[0])) != .Finished or
        std.mem.readInt(u24, finRec.payload[1..4], .big) != 12)
        return error.TlsHandshakeFailed;

    var expectedClientVerify: [12]u8 = undefined;
    transcript.finished(self.suite, &masterSecret, "client finished", &expectedClientVerify);
    if (!std.crypto.timing_safe.eql([12]u8, expectedClientVerify, finRec.payload[4..16].*))
        return error.TlsHandshakeFailed;

    transcript.update(finRec.payload);

    var serverFinMsg: [16]u8 = undefined;
    serverFinMsg[0] = @backingInt(HandshakeType.Finished);
    std.mem.writeInt(u24, serverFinMsg[1..4], 12, .big);
    transcript.finished(self.suite, &masterSecret, "server finished", serverFinMsg[4..16]);

    var finishFlight: [6 + 64]u8 = undefined;
    finishFlight[0] = @backingInt(ContentType.ChangeCipherSpec);
    std.mem.writeInt(u16, finishFlight[1..3], Record.tls12Version, .big);
    std.mem.writeInt(u16, finishFlight[3..5], 1, .big);
    finishFlight[5] = 1;

    const sealedFin = try Record.sealTlsRecord(
        &self.keys.serverWrite,
        .Handshake,
        0,
        &serverFinMsg,
        finishFlight[6..],
    );
    self.writeEncrypted = true;
    self.writeSeq = 1;
    try self.writeAll(finishFlight[0 .. 6 + sealedFin.len]);
}

fn appendServerHello(
    self: *const TlsSession,
    output: []u8,
    serverRandom: [32]u8,
    extendedMasterSecret: bool,
    renegotiationInfo: bool,
    ecPointFormats: bool,
    transcript: *Transcript,
) !usize {
    var body: [128]u8 = undefined;
    var pos: usize = 0;

    std.mem.writeInt(u16, body[pos..][0..2], Record.tls12Version, .big);
    pos += 2;
    @memcpy(body[pos..][0..32], &serverRandom);
    pos += 32;
    body[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, body[pos..][0..2], @backingInt(self.suite), .big);
    pos += 2;
    body[pos] = 0;
    pos += 1;

    var extBuf: [32]u8 = undefined;
    var extLen: usize = 0;

    if (ecPointFormats) {
        std.mem.writeInt(u16, extBuf[extLen..][0..2], @backingInt(ExtensionType.EcPointFormats), .big);
        std.mem.writeInt(u16, extBuf[extLen + 2 ..][0..2], 2, .big);
        extBuf[extLen + 4] = 1;
        extBuf[extLen + 5] = 0;
        extLen += 6;
    }

    if (extendedMasterSecret) {
        std.mem.writeInt(u16, extBuf[extLen..][0..2], @backingInt(ExtensionType.ExtendedMasterSecret), .big);
        std.mem.writeInt(u16, extBuf[extLen + 2 ..][0..2], 0, .big);
        extLen += 4;
    }

    if (renegotiationInfo) {
        std.mem.writeInt(u16, extBuf[extLen..][0..2], @backingInt(ExtensionType.RenegotiationInfo), .big);
        std.mem.writeInt(u16, extBuf[extLen + 2 ..][0..2], 1, .big);
        extBuf[extLen + 4] = 0;
        extLen += 5;
    }

    if (extLen > 0) {
        std.mem.writeInt(u16, body[pos..][0..2], @intCast(extLen), .big);
        pos += 2;
        @memcpy(body[pos..][0..extLen], extBuf[0..extLen]);
        pos += extLen;
    }

    return HandshakeRecord.write(output, .ServerHello, body[0..pos], transcript);
}

fn appendCertificate(
    self: *const TlsSession,
    output: []u8,
    transcript: *Transcript,
) !usize {
    var listLen: usize = 0;
    for (0..self.server.certCount) |i| {
        listLen += 3 + self.server.certDer(i).len;
    }

    const bodyLen = 3 + listLen;
    const total = Record.tlsHeaderLen + 4 + bodyLen;
    if (total > output.len) return error.BufferTooSmall;

    output[0] = @backingInt(ContentType.Handshake);
    std.mem.writeInt(u16, output[1..3], Record.tls12Version, .big);
    std.mem.writeInt(u16, output[3..5], @intCast(4 + bodyLen), .big);

    const hs = output[Record.tlsHeaderLen..total];
    hs[0] = @backingInt(HandshakeType.Certificate);
    std.mem.writeInt(u24, hs[1..4], @intCast(bodyLen), .big);
    std.mem.writeInt(u24, hs[4..7], @intCast(listLen), .big);

    var pos: usize = 7;
    for (0..self.server.certCount) |i| {
        const der = self.server.certDer(i);
        std.mem.writeInt(u24, hs[pos..][0..3], @intCast(der.len), .big);
        pos += 3;
        @memcpy(hs[pos..][0..der.len], der);
        pos += der.len;
    }

    transcript.update(hs);
    return total;
}

fn appendServerKeyExchange(
    self: *const TlsSession,
    output: []u8,
    clientRandom: [32]u8,
    serverRandom: [32]u8,
    group: NamedCurve,
    serverPub: []const u8,
    transcript: *Transcript,
) !usize {
    var paramsBuf: [4 + 65]u8 = undefined;
    paramsBuf[0] = 3;
    std.mem.writeInt(u16, paramsBuf[1..3], @backingInt(group), .big);
    paramsBuf[3] = @intCast(serverPub.len);
    @memcpy(paramsBuf[4..][0..serverPub.len], serverPub);
    const serverParams = paramsBuf[0 .. 4 + serverPub.len];

    var sigBuf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const sig = try self.server.signServerKeyExchange(
        self.io,
        clientRandom,
        serverRandom,
        serverParams,
        &sigBuf,
    );

    var body: [4 + 65 + 4 + EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    var pos: usize = 0;

    @memcpy(body[pos..][0..serverParams.len], serverParams);
    pos += serverParams.len;
    body[pos] = sig.hashAlg;
    body[pos + 1] = sig.sigAlg;
    std.mem.writeInt(u16, body[pos + 2 ..][0..2], @intCast(sig.der.len), .big);
    pos += 4;
    @memcpy(body[pos..][0..sig.der.len], sig.der);
    pos += sig.der.len;

    return HandshakeRecord.write(output, .ServerKeyExchange, body[0..pos], transcript);
}
