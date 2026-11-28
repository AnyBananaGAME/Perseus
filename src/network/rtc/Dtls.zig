const std = @import("std");
const X25519 = std.crypto.dh.X25519;
const P256 = std.crypto.ecc.P256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const Flight = @import("./Types/Flight.zig").Flight;
const ClientHelloPacket = @import("./packets/ClientHelloPacket.zig").ClientHelloPacket;
const ServerHelloPacket = @import("./packets/ServerHelloPacket.zig").ServerHelloPacket;
pub const NamedCurve = @import("./enums/NamedCurve.zig").NamedCurve;
pub const DtlsState = @import("./enums/DtlsState.zig").DtlsState;

const Record = @import("./Record.zig");
const Certificate = @import("./Types/Certificate.zig").Certificate;
const PeerPublicKey = @import("./Types/PeerPublicKey.zig").PeerPublicKey;
const CipherSuite = @import("./enums/CipherSuite.zig").CipherSuite;
const ContentType = @import("./enums/ContentType.zig").ContentType;
const HandshakeType = @import("./enums/HandshakeType.zig").HandshakeType;
const DtlsRole = @import("./enums/DtlsRole.zig").DtlsRole;

const maxFragmentPayload: usize = 1140;
const maxHandshakeMsgLen: usize = 4096;
const maxPeerCertLen: usize = 2048;
const initialRetransmitNs: i96 = 500 * std.time.ns_per_ms;
const maxRetransmits: u8 = 6;

pub const ReceiveResult = union(enum) {
    none,
    applicationData: []u8,
    closed,
};

pub const SendFn = *const fn (context: ?*anyopaque, data: []const u8) void;

pub const Dtls = struct {
    role: DtlsRole,
    state: DtlsState = .New,
    certificate: *const Certificate,
    expectedFingerprint: [32]u8,
    hasExpectedFingerprint: bool = false,

    suite: CipherSuite = .EcdheEcdsaAes128GcmSha256,
    curve: NamedCurve = .X25519,
    extendedMasterSecret: bool = false,

    clientRandom: [32]u8 = @splat(0),
    serverRandom: [32]u8 = @splat(0),
    cookieSecret: [32]u8 = @splat(0),
    cookieBuf: [32]u8 = @splat(0),
    cookieLen: u8 = 0,

    // Ephemeral ECDHE secret (zeroed after key derivation).
    ecdheSecret: [32]u8 = @splat(0),
    ecdhePubBuf: [65]u8 = @splat(0),
    ecdhePubLen: u8 = 0,
    peerEcdhePubBuf: [65]u8 = @splat(0),
    peerEcdhePubLen: u8 = 0,

    masterSecret: [48]u8 = @splat(0),
    hasMasterSecret: bool = false,
    readCipher: Record.CipherState = .{ .suite = .EcdheEcdsaAes128GcmSha256 },
    writeCipher: Record.CipherState = .{ .suite = .EcdheEcdsaAes128GcmSha256 },

    // Record layer state.
    readEpoch: u16 = 0,
    writeEpoch: u16 = 0,
    writeSeqEpoch0: u48 = 0,
    writeSeqEpoch1: u48 = 0,
    replayEpoch0: Record.ReplayWindow = .{},
    replayEpoch1: Record.ReplayWindow = .{},

    // Handshake sequencing & streaming transcript hashes.
    nextSendMsgSeq: u16 = 0,
    nextRecvMsgSeq: u16 = 0,
    sha256Transcript: Sha256 = Sha256.init(.{}),
    sha384Transcript: Sha384 = Sha384.init(.{}),

    // Server/client handshake step tracking.
    sentServerHello: bool = false,
    receivedServerHello: bool = false,
    receivedServerHelloDone: bool = false,
    receivedPeerCert: bool = false,
    receivedPeerKex: bool = false,
    receivedPeerCertVerify: bool = false,
    receivedPeerCcs: bool = false,
    serverRequestedCert: bool = false,
    peerPublicKey: ?PeerPublicKey = null,

    // Incoming handshake message fragment reassembly.
    reasmBuf: [maxHandshakeMsgLen]u8 = undefined,
    reasmMsgSeq: u16 = 0,
    reasmMsgType: u8 = 0,
    reasmTotalLen: u24 = 0,
    reasmReceivedLen: usize = 0,
    reasmActive: bool = false,

    // Last sent flight for retransmission with fresh sequence numbers.
    flight: Flight = .{},

    pub const entropyLen: usize = 32;

    pub fn init(
        self: *Dtls,
        role: DtlsRole,
        certificate: *const Certificate,
        expectedFingerprint: ?[32]u8,
        cookieSecret: *const [entropyLen]u8,
    ) void {
        self.* = .{
            .role = role,
            .certificate = certificate,
            .expectedFingerprint = expectedFingerprint orelse @splat(0),
            .hasExpectedFingerprint = expectedFingerprint != null,
            .cookieSecret = cookieSecret.*,
        };
    }

    pub fn deinit(self: *Dtls) void {
        std.crypto.secureZero(u8, &self.ecdheSecret);
        std.crypto.secureZero(u8, &self.masterSecret);
        std.crypto.secureZero(u8, &self.cookieSecret);
        self.readCipher.deinit();
        self.writeCipher.deinit();
    }

    pub fn isDtls(datagram: []const u8) bool {
        return datagram.len >= Record.headerLen and datagram[0] >= @backingInt(ContentType.ChangeCipherSpec) and datagram[0] <= 63;
    }

    /// Starts the DTLS client handshake by sending the initial ClientHello.
    pub fn startHandshake(
        self: *Dtls,
        io: std.Io,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        if (self.role != .Client or self.state != .New) return;
        try io.randomSecure(&self.clientRandom);
        self.state = .Handshaking;
        self.resetTranscript();
        try self.sendClientHello(nowNs, sendFn, sendCtx);
    }

    /// Seals an application data payload (SCTP packet) directly into `output`.
    pub fn encrypt(
        self: *Dtls,
        plaintext: []const u8,
        output: []u8,
    ) ![]u8 {
        if (self.state != .Connected) return error.DtlsNotConnected;
        const seq = try nextWriteSeq(&self.writeSeqEpoch1);
        return Record.sealRecord(&self.writeCipher, .ApplicationData, 1, seq, plaintext, output);
    }

    pub inline fn decrypt(self: *Dtls, datagram: []u8) ?[]u8 {
        if (datagram.len < Record.headerLen) return null;
        const epoch = std.mem.readInt(u16, datagram[3..5], .big);
        const length = std.mem.readInt(u16, datagram[11..13], .big);
        if (epoch != 1 or Record.headerLen + length > datagram.len) return null;

        const seq = std.mem.readInt(u48, datagram[5..11], .big);
        if (!self.replayEpoch1.check(seq)) return null;

        const plain = Record.openRecordInPlace(
            &self.readCipher,
            .ApplicationData,
            1,
            seq,
            datagram[Record.headerLen..][0..length],
        ) catch return null;

        self.replayEpoch1.accept(seq);
        return plain;
    }

    /// Processes a received UDP datagram containing one or more DTLS records.
    /// Decrypts application data in-place with zero heap allocations.
    pub fn onDatagram(
        self: *Dtls,
        io: std.Io,
        datagram: []u8,
        peerAddr: ?std.Io.net.IpAddress,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !ReceiveResult {
        if (self.state == .Failed or self.state == .Closed) return .closed;
        if (datagram.len < Record.headerLen) return .none;

        if (self.state == .Connected and datagram[0] == @backingInt(ContentType.ApplicationData)) {
            if (self.decrypt(datagram)) |plain| {
                return .{ .applicationData = plain };
            }
            return .none;
        }

        var appResult: ReceiveResult = .none;
        var offset: usize = 0;
        while (offset + Record.headerLen <= datagram.len) {
            const ctype: ContentType = @fromBackingInt(@intCast(datagram[offset]));
            switch (ctype) {
                .ChangeCipherSpec, .Alert, .Handshake, .ApplicationData => {},
                _ => break,
            }
            const version = std.mem.readInt(u16, datagram[offset + 1 ..][0..2], .big);
            const epoch = std.mem.readInt(u16, datagram[offset + 3 ..][0..2], .big);
            const seq = std.mem.readInt(u48, datagram[offset + 5 ..][0..6], .big);
            const length = std.mem.readInt(u16, datagram[offset + 11 ..][0..2], .big);

            offset += Record.headerLen;
            if (offset + length > datagram.len) break;

            const frag = datagram[offset..][0..length];
            offset += length;

            if (version != Record.dtls12Version and version != 0xFEFF) continue;
            if (epoch != self.readEpoch) continue;

            // Check replay window per epoch.
            const window = if (epoch == 0)
                &self.replayEpoch0
            else if (epoch == 1)
                &self.replayEpoch1
            else
                continue;
            if (!window.check(seq)) continue;

            const payload: []u8 = if (epoch == 1) blk: {
                const plain = Record.openRecordInPlace(
                    &self.readCipher,
                    ctype,
                    1,
                    seq,
                    frag,
                ) catch continue;
                break :blk plain;
            } else frag;
            window.accept(seq);

            switch (ctype) {
                .ApplicationData => {
                    if (self.state == .Connected and epoch == 1) {
                        appResult = .{ .applicationData = payload };
                    }
                },
                .Alert => {
                    if (epoch == 0) continue;
                    if (payload.len >= 2 and (payload[0] == 2 or payload[1] == 0)) {
                        self.state = .Closed;
                        return .closed;
                    }
                },
                .ChangeCipherSpec => {
                    const readyForCcs = epoch == 0 and
                        self.readEpoch == 0 and
                        !self.receivedPeerCcs and
                        self.hasMasterSecret and
                        (self.role == .Client or self.receivedPeerCertVerify);
                    if (readyForCcs and payload.len == 1 and payload[0] == 1) {
                        self.receivedPeerCcs = true;
                        self.readEpoch = 1;
                        self.replayEpoch1 = .{};
                    }
                },
                .Handshake => {
                    self.handleHandshakeFragment(io, epoch, payload, peerAddr, nowNs, sendFn, sendCtx) catch |err| {
                        if (epoch == 0 and isIgnorableEpoch0Error(err)) continue;
                        self.sendFatalAlert(40, sendFn, sendCtx);
                        self.state = .Failed;
                        return err;
                    };
                },
                _ => {},
            }
        }
        return appResult;
    }

    /// Retransmits the last handshake flight if the backoff timer expired.
    pub fn pollRetransmit(
        self: *Dtls,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        if (self.state != .Handshaking or self.flight.count == 0) return;
        const shift: u5 = @intCast(@min(self.flight.retries, 4));
        const waitNs: i96 = initialRetransmitNs << shift;
        if (nowNs - self.flight.sentNs < waitNs) return;

        if (self.flight.retries >= maxRetransmits) {
            self.state = .Failed;
            return error.DtlsHandshakeTimedOut;
        }

        self.flight.retries += 1;
        self.flight.sentNs = nowNs;
        try self.transmitFlight(sendFn, sendCtx);
    }

    pub fn close(self: *Dtls, sendFn: SendFn, sendCtx: ?*anyopaque) void {
        if (self.state == .Closed) return;
        const canSend = self.state == .Connected or self.state == .Handshaking;
        self.state = .Closed;
        if (!canSend) return;

        const alert = [_]u8{ 1, 0 }; // warning, close_notify
        var recBuf: [64]u8 = undefined;
        if (self.writeEpoch == 1) {
            const seq = nextWriteSeq(&self.writeSeqEpoch1) catch return;
            const rec = Record.sealRecord(&self.writeCipher, .Alert, 1, seq, &alert, &recBuf) catch return;
            sendFn(sendCtx, rec);
        } else {
            const seq = nextWriteSeq(&self.writeSeqEpoch0) catch return;
            const rec = Record.writePlaintextRecord(.Alert, 0, seq, &alert, &recBuf) catch return;
            sendFn(sendCtx, rec);
        }
    }

    fn handleHandshakeFragment(
        self: *Dtls,
        io: std.Io,
        epoch: u16,
        recordPayload: []const u8,
        peerAddr: ?std.Io.net.IpAddress,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        var pos: usize = 0;
        while (pos + 12 <= recordPayload.len) {
            const msgTypeByte = recordPayload[pos];
            const totalLen = std.mem.readInt(u24, recordPayload[pos + 1 ..][0..3], .big);
            const msgSeq = std.mem.readInt(u16, recordPayload[pos + 4 ..][0..2], .big);
            const fragOffset = std.mem.readInt(u24, recordPayload[pos + 6 ..][0..3], .big);
            const fragLen = std.mem.readInt(u24, recordPayload[pos + 9 ..][0..3], .big);

            pos += 12;
            if (pos + fragLen > recordPayload.len) return error.InvalidHandshakeFragment;
            const fragBody = recordPayload[pos..][0..fragLen];
            pos += fragLen;

            const earlyHello = self.role == .Server and
                !self.sentServerHello and
                epoch == 0 and
                msgTypeByte == @backingInt(HandshakeType.ClientHello);

            if (!earlyHello) {
                // Retransmit our last flight if the peer retransmitted an older message.
                if (msgSeq < self.nextRecvMsgSeq) {
                    if (self.flight.count > 0 and
                        @as(u32, msgSeq) + 1 == self.nextRecvMsgSeq and
                        nowNs - self.flight.sentNs >= 50 * std.time.ns_per_ms)
                    {
                        self.flight.sentNs = nowNs;
                        try self.transmitFlight(sendFn, sendCtx);
                    }
                    continue;
                }
                if (msgSeq > self.nextRecvMsgSeq) continue;
            }

            var completeBuf: [maxHandshakeMsgLen]u8 = undefined;
            const body = if (fragOffset == 0 and fragLen == totalLen) frag: {
                if (totalLen > maxHandshakeMsgLen) return error.HandshakeMessageTooLarge;
                if (!earlyHello) self.reasmActive = false;
                break :frag fragBody;
            } else reassembled: {
                if (fragLen == 0) return error.InvalidHandshakeFragment;
                if (totalLen > maxHandshakeMsgLen or @as(usize, fragOffset) + @as(usize, fragLen) > totalLen)
                    return error.HandshakeMessageTooLarge;

                if (!self.reasmActive or self.reasmMsgSeq != msgSeq) {
                    if (fragOffset != 0) continue;
                    self.reasmActive = true;
                    self.reasmMsgSeq = msgSeq;
                    self.reasmMsgType = msgTypeByte;
                    self.reasmTotalLen = totalLen;
                    self.reasmReceivedLen = 0;
                } else if (self.reasmTotalLen != totalLen or self.reasmMsgType != msgTypeByte) {
                    return error.InvalidHandshakeFragment;
                }

                if (fragOffset != self.reasmReceivedLen) continue;
                if (self.reasmReceivedLen + fragLen > self.reasmTotalLen)
                    return error.InvalidHandshakeFragment;

                @memcpy(self.reasmBuf[fragOffset..][0..fragLen], fragBody);
                self.reasmReceivedLen += fragLen;
                if (self.reasmReceivedLen != self.reasmTotalLen) continue;

                self.reasmActive = false;
                const completeLen: usize = self.reasmTotalLen;
                @memcpy(completeBuf[0..completeLen], self.reasmBuf[0..completeLen]);
                break :reassembled completeBuf[0..completeLen];
            };

            const msgType: HandshakeType = @fromBackingInt(@intCast(msgTypeByte));
            if (self.role == .Server) {
                try self.handleServerHandshake(io, epoch, msgType, msgSeq, body, peerAddr, nowNs, sendFn, sendCtx);
            } else {
                try self.handleClientHandshake(io, epoch, msgType, msgSeq, body, nowNs, sendFn, sendCtx);
            }
        }
    }

    fn handleServerHandshake(
        self: *Dtls,
        io: std.Io,
        epoch: u16,
        msgType: HandshakeType,
        msgSeq: u16,
        body: []const u8,
        peerAddr: ?std.Io.net.IpAddress,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        switch (msgType) {
            .ClientHello => {
                if (epoch != 0 or self.state == .Connected or self.sentServerHello) return;
                if (msgSeq >= std.math.maxInt(u16) - 8) return error.InvalidClientHello;
                const parsed = try ClientHelloPacket.decode(body);

                var expectedCookie: [32]u8 = undefined;
                self.computeCookie(peerAddr, &parsed.random, &expectedCookie);

                if (parsed.cookie.len != 32 or
                    !std.crypto.timing_safe.eql([32]u8, parsed.cookie[0..32].*, expectedCookie))
                {
                    var hvrBody: [35]u8 = undefined;
                    std.mem.writeInt(u16, hvrBody[0..2], Record.dtls12Version, .big);
                    hvrBody[2] = 32;
                    @memcpy(hvrBody[3..35], &expectedCookie);

                    var msgBuf: [47]u8 = undefined;
                    const msg = buildHandshakeMessage(.HelloVerifyRequest, msgSeq, &hvrBody, &msgBuf);
                    var recBuf: [128]u8 = undefined;
                    const seq = try nextWriteSeq(&self.writeSeqEpoch0);
                    const rec = try Record.writePlaintextRecord(.Handshake, 0, seq, msg, &recBuf);
                    sendFn(sendCtx, rec);
                    return;
                }

                self.sentServerHello = true;
                self.state = .Handshaking;
                self.clientRandom = parsed.random;
                self.suite = parsed.suite;
                self.curve = parsed.curve;
                self.extendedMasterSecret = parsed.extendedMasterSecret;
                self.nextRecvMsgSeq = msgSeq + 1;
                self.nextSendMsgSeq = msgSeq;

                self.resetTranscript();
                self.updateTranscript(.ClientHello, msgSeq, body);

                try io.randomSecure(&self.serverRandom);
                try self.generateEcdhe(io);

                self.flight.clear();
                try self.queueServerFlight(io);
                try self.sendFlight(nowNs, sendFn, sendCtx);
            },
            .Certificate => {
                if (epoch != 0 or !self.sentServerHello or self.receivedPeerCert)
                    return error.UnexpectedHandshakeMessage;

                try self.readPeerCert(body);
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.Certificate, msgSeq, body);
                self.receivedPeerCert = true;
            },
            .ClientKeyExchange => {
                if (epoch != 0 or !self.sentServerHello or !self.receivedPeerCert or self.receivedPeerKex)
                    return error.UnexpectedHandshakeMessage;
                if (body.len < 2 or 1 + @as(usize, body[0]) != body.len)
                    return error.InvalidClientKeyExchange;

                const peerPub = body[1..];
                if (peerPub.len > self.peerEcdhePubBuf.len) return error.InvalidClientKeyExchange;

                @memcpy(self.peerEcdhePubBuf[0..peerPub.len], peerPub);
                self.peerEcdhePubLen = @intCast(peerPub.len);
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.ClientKeyExchange, msgSeq, body);
                self.receivedPeerKex = true;

                try self.deriveKeys();
            },
            .CertificateVerify => {
                if (epoch != 0 or !self.sentServerHello or !self.receivedPeerKex or self.receivedPeerCertVerify)
                    return error.UnexpectedHandshakeMessage;

                try self.verifyPeerSignature(body);
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.CertificateVerify, msgSeq, body);
                self.receivedPeerCertVerify = true;
            },
            .Finished => {
                if (epoch != 1 or !self.sentServerHello or !self.receivedPeerCcs or
                    !self.receivedPeerCertVerify or self.state == .Connected)
                    return error.UnexpectedHandshakeMessage;
                if (body.len != 12) return error.InvalidFinished;

                var expectedVerify: [12]u8 = undefined;
                self.computeVerifyData("client finished", &expectedVerify);
                if (!std.crypto.timing_safe.eql([12]u8, expectedVerify, body[0..12].*))
                    return error.FinishedVerifyFailed;

                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.Finished, msgSeq, body);

                self.flight.clear();
                const ccsByte = [_]u8{1};
                try self.flight.push(.ChangeCipherSpec, 0, &ccsByte);

                var serverVerify: [12]u8 = undefined;
                self.computeVerifyData("server finished", &serverVerify);

                var finBuf: [24]u8 = undefined;
                const finMsg = buildHandshakeMessage(.Finished, self.nextSendMsgSeq, &serverVerify, &finBuf);
                self.nextSendMsgSeq += 1;
                try self.flight.push(.Handshake, 1, finMsg);

                self.writeEpoch = 1;
                try self.sendFlight(nowNs, sendFn, sendCtx);
                self.state = .Connected;
            },
            else => return error.UnexpectedHandshakeMessage,
        }
    }

    fn handleClientHandshake(
        self: *Dtls,
        io: std.Io,
        epoch: u16,
        msgType: HandshakeType,
        msgSeq: u16,
        body: []const u8,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        switch (msgType) {
            .HelloVerifyRequest => {
                if (epoch != 0 or self.state != .Handshaking or self.receivedServerHello or body.len < 3)
                    return error.InvalidHelloVerifyRequest;
                if (msgSeq >= std.math.maxInt(u16) - 8 or self.nextSendMsgSeq >= std.math.maxInt(u16) - 8)
                    return error.InvalidHelloVerifyRequest;

                const cookieLen = body[2];
                if (3 + @as(usize, cookieLen) != body.len or cookieLen > self.cookieBuf.len)
                    return error.InvalidHelloVerifyRequest;

                @memcpy(self.cookieBuf[0..cookieLen], body[3..][0..cookieLen]);
                self.cookieLen = cookieLen;
                self.nextRecvMsgSeq = msgSeq + 1;
                self.resetTranscript();

                try self.sendClientHello(nowNs, sendFn, sendCtx);
            },
            .ServerHello => {
                if (epoch != 0 or self.state != .Handshaking or self.receivedServerHello)
                    return error.InvalidServerHello;
                const hello = try ServerHelloPacket.decode(body);

                self.receivedServerHello = true;
                self.serverRandom = hello.random;
                self.suite = hello.suite;
                self.extendedMasterSecret = hello.extendedMasterSecret;
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.ServerHello, msgSeq, body);
            },
            .Certificate => {
                if (epoch != 0 or !self.receivedServerHello or self.receivedPeerCert)
                    return error.UnexpectedHandshakeMessage;

                try self.readPeerCert(body);
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.Certificate, msgSeq, body);
                self.receivedPeerCert = true;
            },
            .ServerKeyExchange => {
                if (epoch != 0 or !self.receivedPeerCert or self.receivedPeerKex)
                    return error.UnexpectedHandshakeMessage;
                if (body.len < 8 or body[0] != 3) return error.InvalidServerKeyExchange;

                const curveInt = std.mem.readInt(u16, body[1..3], .big);
                const curve: NamedCurve = switch (curveInt) {
                    @backingInt(NamedCurve.X25519) => .X25519,
                    @backingInt(NamedCurve.Secp256r1) => .Secp256r1,
                    else => return error.UnsupportedCurve,
                };

                const pubLen = body[3];
                if (4 + @as(usize, pubLen) + 4 > body.len or pubLen > self.peerEcdhePubBuf.len)
                    return error.InvalidServerKeyExchange;
                const params = body[0 .. 4 + pubLen];

                const sigStart = 4 + @as(usize, pubLen);
                const hashAlg = body[sigStart];
                const sigAlg = body[sigStart + 1];
                const sigLen = std.mem.readInt(u16, body[sigStart + 2 ..][0..2], .big);
                if (sigStart + 4 + sigLen != body.len) return error.InvalidServerKeyExchange;
                const sigDer = body[sigStart + 4 ..][0..sigLen];

                const key = self.peerPublicKey orelse return error.InvalidPeerCertificate;
                switch (hashAlg) {
                    inline 4, 5 => |algorithm| {
                        const Hash = if (algorithm == 4) Sha256 else Sha384;
                        var hash = Hash.init(.{});
                        hash.update(&self.clientRandom);
                        hash.update(&self.serverRandom);
                        hash.update(params);
                        try key.verify(algorithm, sigAlg, &hash.finalResult(), sigDer);
                    },
                    else => return error.UnsupportedSignatureAlgorithm,
                }

                self.curve = curve;
                @memcpy(self.peerEcdhePubBuf[0..pubLen], body[4..][0..pubLen]);
                self.peerEcdhePubLen = pubLen;
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.ServerKeyExchange, msgSeq, body);
                self.receivedPeerKex = true;
            },
            .CertificateRequest => {
                if (epoch != 0 or !self.receivedPeerKex or self.serverRequestedCert)
                    return error.UnexpectedHandshakeMessage;

                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.CertificateRequest, msgSeq, body);
                self.serverRequestedCert = true;
            },
            .ServerHelloDone => {
                if (epoch != 0 or !self.receivedPeerKex or self.receivedServerHelloDone or body.len != 0)
                    return error.UnexpectedHandshakeMessage;

                self.receivedServerHelloDone = true;
                self.nextRecvMsgSeq = msgSeq + 1;
                self.updateTranscript(.ServerHelloDone, msgSeq, body);

                try self.generateEcdhe(io);
                self.flight.clear();

                if (self.serverRequestedCert) {
                    try self.queueCertificate();
                }

                var ckeBody: [66]u8 = undefined;
                ckeBody[0] = self.ecdhePubLen;
                @memcpy(ckeBody[1..][0..self.ecdhePubLen], self.ecdhePubBuf[0..self.ecdhePubLen]);
                try self.queueHandshake(.ClientKeyExchange, ckeBody[0 .. 1 + self.ecdhePubLen]);

                try self.deriveKeys();

                if (self.serverRequestedCert) {
                    var hashCopy = self.sha256Transcript;
                    var digest: [32]u8 = undefined;
                    hashCopy.final(&digest);

                    var sigDerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                    const sigDer = try self.certificate.signPrehashedDer(io, digest, &sigDerBuf);

                    var cvBody: [80]u8 = undefined;
                    cvBody[0] = 4;
                    cvBody[1] = 3;
                    std.mem.writeInt(u16, cvBody[2..4], @intCast(sigDer.len), .big);
                    @memcpy(cvBody[4..][0..sigDer.len], sigDer);
                    try self.queueHandshake(.CertificateVerify, cvBody[0 .. 4 + sigDer.len]);
                }

                const ccsByte = [_]u8{1};
                try self.flight.push(.ChangeCipherSpec, 0, &ccsByte);

                var clientVerify: [12]u8 = undefined;
                self.computeVerifyData("client finished", &clientVerify);

                var finBuf: [24]u8 = undefined;
                const finMsg = buildHandshakeMessage(.Finished, self.nextSendMsgSeq, &clientVerify, &finBuf);
                self.nextSendMsgSeq += 1;
                self.updateTranscript(.Finished, self.nextSendMsgSeq - 1, &clientVerify);
                try self.flight.push(.Handshake, 1, finMsg);

                self.writeEpoch = 1;
                try self.sendFlight(nowNs, sendFn, sendCtx);
            },
            .Finished => {
                if (epoch != 1 or !self.receivedServerHelloDone or !self.receivedPeerCcs or self.state == .Connected)
                    return error.UnexpectedHandshakeMessage;
                if (body.len != 12) return error.InvalidFinished;

                var expectedVerify: [12]u8 = undefined;
                self.computeVerifyData("server finished", &expectedVerify);
                if (!std.crypto.timing_safe.eql([12]u8, expectedVerify, body[0..12].*))
                    return error.FinishedVerifyFailed;

                self.nextRecvMsgSeq = msgSeq + 1;
                self.flight.clear();
                self.state = .Connected;
            },
            else => return error.UnexpectedHandshakeMessage,
        }
    }

    fn sendClientHello(self: *Dtls, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        var buffer: [256]u8 = undefined;
        const body = try ClientHelloPacket.encode(self.clientRandom, self.cookieBuf[0..self.cookieLen], &buffer);
        self.flight.clear();
        try self.queueHandshake(.ClientHello, body);
        try self.sendFlight(nowNs, sendFn, sendCtx);
    }

    fn queueServerFlight(self: *Dtls, io: std.Io) !void {
        var buffer: [96]u8 = undefined;
        const hello: ServerHelloPacket = .{
            .random = self.serverRandom,
            .suite = self.suite,
            .extendedMasterSecret = self.extendedMasterSecret,
        };
        try self.queueHandshake(.ServerHello, try hello.encode(&buffer));

        try self.queueCertificate();

        var skeBody: [160]u8 = undefined;
        skeBody[0] = 3;
        std.mem.writeInt(u16, skeBody[1..3], @backingInt(self.curve), .big);
        skeBody[3] = self.ecdhePubLen;
        @memcpy(skeBody[4..][0..self.ecdhePubLen], self.ecdhePubBuf[0..self.ecdhePubLen]);
        const paramsLen = 4 + @as(usize, self.ecdhePubLen);

        var sigHash = Sha256.init(.{});
        sigHash.update(&self.clientRandom);
        sigHash.update(&self.serverRandom);
        sigHash.update(skeBody[0..paramsLen]);
        var digest: [32]u8 = undefined;
        sigHash.final(&digest);

        var sigDerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
        const sigDer = try self.certificate.signPrehashedDer(io, digest, &sigDerBuf);
        skeBody[paramsLen] = 4;
        skeBody[paramsLen + 1] = 3;
        std.mem.writeInt(u16, skeBody[paramsLen + 2 ..][0..2], @intCast(sigDer.len), .big);
        @memcpy(skeBody[paramsLen + 4 ..][0..sigDer.len], sigDer);
        try self.queueHandshake(.ServerKeyExchange, skeBody[0 .. paramsLen + 4 + sigDer.len]);

        const certReq = [_]u8{
            1,    64,
            0x00, 0x04,
            0x04, 0x03,
            0x05, 0x03,
            0x00, 0x00,
        };
        try self.queueHandshake(.CertificateRequest, &certReq);

        try self.queueHandshake(.ServerHelloDone, &.{});
    }

    fn queueCertificate(self: *Dtls) !void {
        const der = self.certificate.der();
        var certBody: [6 + Certificate.maxDerLen]u8 = undefined;
        const listLen: u24 = @intCast(3 + der.len);

        std.mem.writeInt(u24, certBody[0..3], listLen, .big);
        std.mem.writeInt(u24, certBody[3..6], @intCast(der.len), .big);
        @memcpy(certBody[6..][0..der.len], der);

        try self.queueHandshake(.Certificate, certBody[0 .. 6 + der.len]);
    }

    fn queueHandshake(self: *Dtls, typ: HandshakeType, body: []const u8) !void {
        const msgSeq = self.nextSendMsgSeq;
        self.nextSendMsgSeq += 1;
        self.updateTranscript(typ, msgSeq, body);

        var fragOffset: usize = 0;
        while (true) {
            const remaining = body.len - fragOffset;
            const chunkLen = @min(remaining, maxFragmentPayload);

            var fragBuf: [12 + maxFragmentPayload]u8 = undefined;
            fragBuf[0] = @backingInt(typ);
            std.mem.writeInt(u24, fragBuf[1..4], @intCast(body.len), .big);
            std.mem.writeInt(u16, fragBuf[4..6], msgSeq, .big);
            std.mem.writeInt(u24, fragBuf[6..9], @intCast(fragOffset), .big);
            std.mem.writeInt(u24, fragBuf[9..12], @intCast(chunkLen), .big);
            @memcpy(fragBuf[12..][0..chunkLen], body[fragOffset..][0..chunkLen]);

            try self.flight.push(.Handshake, 0, fragBuf[0 .. 12 + chunkLen]);
            fragOffset += chunkLen;
            if (fragOffset >= body.len) break;
        }
    }

    fn sendFlight(self: *Dtls, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        self.flight.sentNs = nowNs;
        self.flight.retries = 0;
        try self.transmitFlight(sendFn, sendCtx);
    }

    fn transmitFlight(self: *Dtls, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        var datagram: [1220]u8 = undefined;
        var used: usize = 0;

        for (self.flight.items[0..self.flight.count]) |item| {
            const payload = self.flight.buffer[item.offset..][0..item.len];
            var recBuf: [1220]u8 = undefined;
            const rec = if (item.epoch == 0) blk: {
                const seq = try nextWriteSeq(&self.writeSeqEpoch0);
                break :blk try Record.writePlaintextRecord(item.contentType, 0, seq, payload, &recBuf);
            } else blk: {
                const seq = try nextWriteSeq(&self.writeSeqEpoch1);
                break :blk try Record.sealRecord(&self.writeCipher, item.contentType, 1, seq, payload, &recBuf);
            };

            if (used > 0 and used + rec.len > datagram.len) {
                sendFn(sendCtx, datagram[0..used]);
                used = 0;
            }

            @memcpy(datagram[used..][0..rec.len], rec);
            used += rec.len;
        }

        if (used > 0) {
            sendFn(sendCtx, datagram[0..used]);
        }
    }

    fn sendFatalAlert(self: *Dtls, description: u8, sendFn: SendFn, sendCtx: ?*anyopaque) void {
        const alert = [_]u8{ 2, description };
        var recBuf: [64]u8 = undefined;

        if (self.writeEpoch == 1) {
            const seq = nextWriteSeq(&self.writeSeqEpoch1) catch return;
            const rec = Record.sealRecord(&self.writeCipher, .Alert, 1, seq, &alert, &recBuf) catch return;
            sendFn(sendCtx, rec);
        } else {
            const seq = nextWriteSeq(&self.writeSeqEpoch0) catch return;
            const rec = Record.writePlaintextRecord(.Alert, 0, seq, &alert, &recBuf) catch return;
            sendFn(sendCtx, rec);
        }
    }

    fn readPeerCert(self: *Dtls, body: []const u8) !void {
        if (!self.hasExpectedFingerprint) return error.MissingExpectedFingerprint;
        if (body.len < 6) return error.InvalidPeerCertificate;

        const totalLen = std.mem.readInt(u24, body[0..3], .big);
        if (3 + @as(usize, totalLen) != body.len or totalLen < 3) return error.InvalidPeerCertificate;

        const leafLen = std.mem.readInt(u24, body[3..6], .big);
        if (6 + @as(usize, leafLen) > body.len or leafLen == 0 or leafLen > maxPeerCertLen)
            return error.InvalidPeerCertificate;

        const leafDer = body[6..][0..leafLen];
        self.peerPublicKey = try PeerPublicKey.fromVerifiedDer(leafDer, self.expectedFingerprint);
    }

    fn verifyPeerSignature(self: *Dtls, body: []const u8) !void {
        if (body.len < 4) return error.InvalidCertificateVerify;

        const hashAlg = body[0];
        const sigAlg = body[1];
        const sigLen = std.mem.readInt(u16, body[2..4], .big);
        if (4 + @as(usize, sigLen) != body.len) return error.InvalidCertificateVerify;

        const sigDer = body[4..][0..sigLen];
        const key = self.peerPublicKey orelse return error.InvalidPeerCertificate;

        switch (hashAlg) {
            4 => try key.verify(hashAlg, sigAlg, &self.sha256Transcript.peek(), sigDer),
            5 => try key.verify(hashAlg, sigAlg, &self.sha384Transcript.peek(), sigDer),
            else => return error.UnsupportedSignatureAlgorithm,
        }
    }

    fn generateEcdhe(self: *Dtls, io: std.Io) !void {
        switch (self.curve) {
            .X25519 => {
                const kp = X25519.KeyPair.generate(io);
                self.ecdheSecret = kp.secret_key;
                @memcpy(self.ecdhePubBuf[0..32], &kp.public_key);
                self.ecdhePubLen = 32;
            },
            .Secp256r1 => {
                const secret = P256.scalar.random(io, .little);
                const pubPoint = P256.basePoint.mul(secret, .little) catch {
                    return error.EcdheGenerationFailed;
                };
                self.ecdheSecret = secret;
                self.ecdhePubBuf = pubPoint.toUncompressedSec1();
                self.ecdhePubLen = 65;
            },
        }
    }

    fn deriveKeys(self: *Dtls) !void {
        var preMaster: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &preMaster);

        switch (self.curve) {
            .X25519 => {
                if (self.peerEcdhePubLen != 32) return error.InvalidPeerKeyExchange;
                preMaster = X25519.scalarmult(
                    self.ecdheSecret,
                    self.peerEcdhePubBuf[0..32].*,
                ) catch {
                    return error.EcdheSharedSecretFailed;
                };
            },
            .Secp256r1 => {
                if (self.peerEcdhePubLen != 65) return error.InvalidPeerKeyExchange;
                const peerPoint = P256.fromSec1(self.peerEcdhePubBuf[0..65]) catch {
                    return error.InvalidPeerKeyExchange;
                };
                const shared = peerPoint.mul(self.ecdheSecret, .little) catch {
                    return error.EcdheSharedSecretFailed;
                };
                preMaster = shared.affineCoordinates().x.toBytes(.big);
            },
        }
        std.crypto.secureZero(u8, &self.ecdheSecret);

        if (self.extendedMasterSecret) {
            if (self.suite.usesSha384()) {
                var copy384 = self.sha384Transcript;
                var sessionHash: [48]u8 = undefined;
                copy384.final(&sessionHash);
                self.masterSecret = Record.deriveExtendedMasterSecret(self.suite, &preMaster, &sessionHash);
            } else {
                var copy256 = self.sha256Transcript;
                var sessionHash: [32]u8 = undefined;
                copy256.final(&sessionHash);
                self.masterSecret = Record.deriveExtendedMasterSecret(self.suite, &preMaster, &sessionHash);
            }
        } else {
            self.masterSecret = Record.deriveMasterSecret(
                self.suite,
                &preMaster,
                self.clientRandom,
                self.serverRandom,
            );
        }
        self.hasMasterSecret = true;

        var keys = Record.deriveTrafficKeys(
            self.suite,
            self.masterSecret,
            self.clientRandom,
            self.serverRandom,
        );
        defer keys.deinit();

        if (self.role == .Server) {
            self.readCipher = keys.clientWrite;
            self.writeCipher = keys.serverWrite;
        } else {
            self.readCipher = keys.serverWrite;
            self.writeCipher = keys.clientWrite;
        }
    }

    fn computeVerifyData(self: *const Dtls, label: []const u8, output: *[12]u8) void {
        if (self.suite.usesSha384()) {
            var copy384 = self.sha384Transcript;
            var digest: [48]u8 = undefined;
            copy384.final(&digest);
            Record.prf(self.suite, &self.masterSecret, label, &digest, output);
        } else {
            var copy256 = self.sha256Transcript;
            var digest: [32]u8 = undefined;
            copy256.final(&digest);
            Record.prf(self.suite, &self.masterSecret, label, &digest, output);
        }
    }

    fn computeCookie(
        self: *const Dtls,
        peerAddr: ?std.Io.net.IpAddress,
        clientRandom: *const [32]u8,
        out: *[32]u8,
    ) void {
        var mac = HmacSha256.init(&self.cookieSecret);

        if (peerAddr) |addr| {
            switch (addr) {
                .ip4 => |ip4| {
                    var portBytes: [2]u8 = undefined;
                    std.mem.writeInt(u16, &portBytes, ip4.port, .big);
                    mac.update(&[_]u8{4});
                    mac.update(&ip4.bytes);
                    mac.update(&portBytes);
                },
                .ip6 => |ip6| {
                    var portBytes: [2]u8 = undefined;
                    std.mem.writeInt(u16, &portBytes, ip6.port, .big);
                    mac.update(&[_]u8{6});
                    mac.update(&ip6.bytes);
                    mac.update(&portBytes);
                },
            }
        }

        mac.update(clientRandom);
        mac.final(out);
    }

    fn nextWriteSeq(seq: *u48) !u48 {
        const current = seq.*;
        if (current == std.math.maxInt(u48)) return error.SequenceNumberOverflow;
        seq.* = current + 1;
        return current;
    }

    fn isIgnorableEpoch0Error(err: anyerror) bool {
        return switch (err) {
            error.InvalidHandshakeFragment,
            error.HandshakeMessageTooLarge,
            error.UnexpectedHandshakeMessage,
            error.InvalidClientHello,
            error.InvalidHelloVerifyRequest,
            error.InvalidServerHello,
            error.InvalidServerKeyExchange,
            error.InvalidClientKeyExchange,
            error.InvalidCertificateVerify,
            error.SequenceNumberOverflow,
            => true,
            else => false,
        };
    }

    fn resetTranscript(self: *Dtls) void {
        self.sha256Transcript = Sha256.init(.{});
        self.sha384Transcript = Sha384.init(.{});
    }

    fn updateTranscript(self: *Dtls, typ: HandshakeType, msgSeq: u16, body: []const u8) void {
        var header: [12]u8 = undefined;
        header[0] = @backingInt(typ);
        std.mem.writeInt(u24, header[1..4], @intCast(body.len), .big);
        std.mem.writeInt(u16, header[4..6], msgSeq, .big);
        std.mem.writeInt(u24, header[6..9], 0, .big);
        std.mem.writeInt(u24, header[9..12], @intCast(body.len), .big);

        self.sha256Transcript.update(&header);
        self.sha256Transcript.update(body);
        self.sha384Transcript.update(&header);
        self.sha384Transcript.update(body);
    }

    fn buildHandshakeMessage(typ: HandshakeType, msgSeq: u16, body: []const u8, output: []u8) []u8 {
        output[0] = @backingInt(typ);
        std.mem.writeInt(u24, output[1..4], @intCast(body.len), .big);
        std.mem.writeInt(u16, output[4..6], msgSeq, .big);
        std.mem.writeInt(u24, output[6..9], 0, .big);
        std.mem.writeInt(u24, output[9..12], @intCast(body.len), .big);
        @memcpy(output[12..][0..body.len], body);
        return output[0 .. 12 + body.len];
    }
};

test "DTLS handshake with packet loss" {
    const io = std.testing.io;
    var serverCert = try Certificate.generate(io);
    defer serverCert.deinit();
    var clientCert = try Certificate.generate(io);
    defer clientCert.deinit();

    var serverSecret: [Dtls.entropyLen]u8 = undefined;
    var clientSecret: [Dtls.entropyLen]u8 = undefined;
    try io.randomSecure(&serverSecret);
    try io.randomSecure(&clientSecret);

    var server: Dtls = undefined;
    server.init(.Server, &serverCert, clientCert.digest, &serverSecret);
    defer server.deinit();
    var client: Dtls = undefined;
    client.init(.Client, &clientCert, serverCert.digest, &clientSecret);
    defer client.deinit();

    const Queue = struct {
        packets: [16][1500]u8 = undefined,
        lens: [16]usize = @splat(0),
        head: usize = 0,
        tail: usize = 0,
        dropCounter: usize = 0,
        dropEvery: usize = 0,

        fn push(ctx: ?*anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.dropCounter += 1;
            if (self.dropEvery > 0 and (self.dropCounter % self.dropEvery) == 0) return;
            const slot = self.tail % self.packets.len;
            @memcpy(self.packets[slot][0..data.len], data);
            self.lens[slot] = data.len;
            self.tail += 1;
        }

        fn pop(self: *@This(), out: []u8) ?[]u8 {
            if (self.head == self.tail) return null;
            const slot = self.head % self.packets.len;
            const len = self.lens[slot];
            @memcpy(out[0..len], self.packets[slot][0..len]);
            self.head += 1;
            return out[0..len];
        }
    };

    const clientAddr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40001 } };
    const serverAddr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40002 } };

    var clientToServer: Queue = .{ .dropEvery = 4 };
    var serverToClient: Queue = .{ .dropEvery = 5 };
    var nowNs: i96 = 1 * std.time.ns_per_s;

    try client.startHandshake(io, nowNs, Queue.push, &clientToServer);

    var scratch: [1500]u8 = undefined;
    for (0..40) |_| {
        while (clientToServer.pop(&scratch)) |pkt| {
            _ = try server.onDatagram(io, pkt, clientAddr, nowNs, Queue.push, &serverToClient);
        }
        while (serverToClient.pop(&scratch)) |pkt| {
            _ = try client.onDatagram(io, pkt, serverAddr, nowNs, Queue.push, &clientToServer);
        }
        if (client.state == .Connected and server.state == .Connected) break;
        nowNs += 600 * std.time.ns_per_ms;
        try client.pollRetransmit(nowNs, Queue.push, &clientToServer);
        try server.pollRetransmit(nowNs, Queue.push, &serverToClient);
    }

    try std.testing.expectEqual(DtlsState.Connected, client.state);
    try std.testing.expectEqual(DtlsState.Connected, server.state);

    // Exchange encrypted application data in both directions.
    var wire: [1500]u8 = undefined;
    const encC = try client.encrypt("ping from client", &wire);
    const decS = try server.onDatagram(io, encC, clientAddr, nowNs, Queue.push, &serverToClient);
    try std.testing.expectEqualStrings("ping from client", decS.applicationData);

    const encS = try server.encrypt("pong from server", &wire);
    const decC = try client.onDatagram(io, encS, serverAddr, nowNs, Queue.push, &clientToServer);
    try std.testing.expectEqualStrings("pong from server", decC.applicationData);
}

test "DTLS rejects invalid records and replays" {
    const io = std.testing.io;
    var serverCert = try Certificate.generate(io);
    defer serverCert.deinit();
    var clientCert = try Certificate.generate(io);
    defer clientCert.deinit();

    const Sink = struct {
        fn send(_: ?*anyopaque, _: []const u8) void {}
    };
    const Queue = struct {
        packets: [16][1500]u8 = undefined,
        lens: [16]usize = @splat(0),
        head: usize = 0,
        tail: usize = 0,

        fn push(ctx: ?*anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const slot = self.tail % self.packets.len;
            @memcpy(self.packets[slot][0..data.len], data);
            self.lens[slot] = data.len;
            self.tail += 1;
        }

        fn pop(self: *@This(), out: []u8) ?[]u8 {
            if (self.head == self.tail) return null;
            const slot = self.head % self.packets.len;
            const len = self.lens[slot];
            @memcpy(out[0..len], self.packets[slot][0..len]);
            self.head += 1;
            return out[0..len];
        }
    };

    const clientAddr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 41001 } };
    const serverAddr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 41002 } };

    // 1. Server must ignore Certificate sent before ClientHello (prevents zero-secret ECDHE).
    var freshSecret: [Dtls.entropyLen]u8 = undefined;
    try io.randomSecure(&freshSecret);
    var freshServer: Dtls = undefined;
    freshServer.init(.Server, &serverCert, clientCert.digest, &freshSecret);
    defer freshServer.deinit();
    var certBody: [6 + 320]u8 = undefined;
    const der = clientCert.der();
    std.mem.writeInt(u24, certBody[0..3], @intCast(3 + der.len), .big);
    std.mem.writeInt(u24, certBody[3..6], @intCast(der.len), .big);
    @memcpy(certBody[6..][0..der.len], der);
    var hsMsg: [512]u8 = undefined;
    const builtCert = Dtls.buildHandshakeMessage(.Certificate, 0, certBody[0 .. 6 + der.len], &hsMsg);
    var recBuf: [600]u8 = undefined;
    const certRec = try Record.writePlaintextRecord(.Handshake, 0, 1, builtCert, &recBuf);
    _ = try freshServer.onDatagram(io, certRec, clientAddr, 1000, Sink.send, null);
    try std.testing.expect(!freshServer.receivedPeerCert);
    try std.testing.expectEqual(DtlsState.New, freshServer.state);

    // 2. Complete a real handshake, then attack the connected server with forged epoch-0 packets.
    var serverSecret: [Dtls.entropyLen]u8 = undefined;
    var clientSecret: [Dtls.entropyLen]u8 = undefined;
    try io.randomSecure(&serverSecret);
    try io.randomSecure(&clientSecret);
    var server: Dtls = undefined;
    server.init(.Server, &serverCert, clientCert.digest, &serverSecret);
    defer server.deinit();
    var client: Dtls = undefined;
    client.init(.Client, &clientCert, serverCert.digest, &clientSecret);
    defer client.deinit();

    var c2s: Queue = .{};
    var s2c: Queue = .{};
    var scratch: [1500]u8 = undefined;
    try client.startHandshake(io, 1000, Queue.push, &c2s);
    for (0..16) |_| {
        while (c2s.pop(&scratch)) |pkt| {
            _ = try server.onDatagram(io, pkt, clientAddr, 1000, Queue.push, &s2c);
        }
        while (s2c.pop(&scratch)) |pkt| {
            _ = try client.onDatagram(io, pkt, serverAddr, 1000, Queue.push, &c2s);
        }
        if (client.state == .Connected and server.state == .Connected) break;
    }
    try std.testing.expectEqual(DtlsState.Connected, server.state);

    // Send one authentic app packet and remember a copy to test replay protection.
    var appWire: [256]u8 = undefined;
    const encApp = try client.encrypt("authentic", &appWire);
    var replayCopy: [256]u8 = undefined;
    @memcpy(replayCopy[0..encApp.len], encApp);
    const firstDec = try server.onDatagram(io, encApp, clientAddr, 2000, Sink.send, null);
    try std.testing.expectEqualStrings("authentic", firstDec.applicationData);

    // 2a. Forged epoch-0 fatal Alert must NOT close the connected session.
    const alertPayload = [_]u8{ 2, 0 };
    const forgedAlert = try Record.writePlaintextRecord(.Alert, 0, 99, &alertPayload, &recBuf);
    const alertRes = try server.onDatagram(io, forgedAlert, clientAddr, 2000, Sink.send, null);
    try std.testing.expectEqual(ReceiveResult.none, alertRes);
    try std.testing.expectEqual(DtlsState.Connected, server.state);

    // 2b. Forged epoch-0 malformed Handshake must NOT fail the connected session.
    var badHs = [_]u8{ @backingInt(ContentType.Handshake), 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 100, 0, 12, @backingInt(HandshakeType.ClientHello), 0, 0, 99, 0, 0, 0, 0, 0, 0, 0, 99 };
    const badHsRes = try server.onDatagram(io, &badHs, clientAddr, 2000, Sink.send, null);
    try std.testing.expectEqual(ReceiveResult.none, badHsRes);
    try std.testing.expectEqual(DtlsState.Connected, server.state);

    // 2c. Forged epoch-0 ChangeCipherSpec must NOT wipe replayEpoch1.
    const ccsPayload = [_]u8{1};
    const forgedCcs = try Record.writePlaintextRecord(.ChangeCipherSpec, 0, 101, &ccsPayload, &recBuf);
    _ = try server.onDatagram(io, forgedCcs, clientAddr, 2000, Sink.send, null);
    const replayed = try server.onDatagram(io, replayCopy[0..encApp.len], clientAddr, 2000, Sink.send, null);
    try std.testing.expectEqual(ReceiveResult.none, replayed);
}
