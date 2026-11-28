const std = @import("std");
const net = std.Io.net;

const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const HandshakeType = @import("../enums/HandshakeType.zig").HandshakeType;
const ClientHello = @import("../packets/TlsClientHelloPacket.zig").TlsClientHelloPacket;
const Tls12 = @import("./Tls12.zig");
const Tls13 = @import("./Tls13.zig");
const ContentType = @import("../enums/ContentType.zig").ContentType;
const Record = @import("../Record.zig");
const Transcript = @import("../Types/Transcript.zig").Transcript;
const TlsServer = @import("./TlsServer.zig").TlsServer;
const SocketOperation = @import("./SocketOperation.zig");

const maxRecordCiphertext: usize = Record.tlsMaxPlaintext + 256;
const writeChunkSize: usize = 4096;

pub const TlsSession = struct {
    server: *const TlsServer,
    io: std.Io,
    stream: *net.Stream,
    deadline: std.Io.Clock.Timestamp,
    suite: CipherSuite = .EcdheEcdsaAes128GcmSha256,
    keys: Record.TrafficKeys = .{ .clientWrite = .{}, .serverWrite = .{} },
    tls13: bool = false,
    readEncrypted: bool = false,
    writeEncrypted: bool = false,
    closed: bool = false,
    readSeq: u64 = 0,
    writeSeq: u64 = 0,
    readBuf: [maxRecordCiphertext]u8 = undefined,
    plainStart: usize = 0,
    plainEnd: usize = 0,

    pub fn init(server: *const TlsServer, io: std.Io, stream: *net.Stream) TlsSession {
        return .{
            .server = server,
            .io = io,
            .stream = stream,
            .deadline = std.Io.Clock.Timestamp.fromNow(io, .{
                .raw = .fromSeconds(30),
                .clock = .awake,
            }),
        };
    }

    pub fn deinit(self: *TlsSession) void {
        if (self.writeEncrypted and !self.closed) {
            const closeNotify = [_]u8{ 1, 0 };
            var alertBuf: [64]u8 = undefined;
            const sealedResult = if (self.tls13)
                Record.sealTls13Record(&self.keys.serverWrite, .Alert, self.writeSeq, &closeNotify, &alertBuf)
            else
                Record.sealTlsRecord(&self.keys.serverWrite, .Alert, self.writeSeq, &closeNotify, &alertBuf);

            if (sealedResult) |sealed| {
                self.writeSeq += 1;
                self.writeAll(sealed) catch {};
            } else |_| {}

            self.closed = true;
        }

        self.keys.deinit();
    }

    pub fn handshake(self: *TlsSession) !void {
        var transcript: Transcript = .{};

        var hsBuf: [4096]u8 = undefined;
        var pendingStart: usize = 0;
        var pendingEnd: usize = 0;
        const clientHello = try self.readHandshakeMessage(
            &hsBuf,
            &pendingStart,
            &pendingEnd,
            &transcript,
        );
        if (@as(HandshakeType, @fromBackingInt(clientHello[0])) != .ClientHello)
            return error.TlsHandshakeFailed;

        const hello = try ClientHello.decode(clientHello[4..]);

        if (hello.supportsTls13) {
            if (hello.tls13Suite) |suite13| {
                if (hello.keyShareGroup) |ksGroup| {
                    return Tls13.handshake(self, hello, suite13, ksGroup, &transcript);
                }
            }
        }

        if (hello.supportsTls12) {
            if (hello.tls12Suite) |suite12| {
                const group = hello.group orelse return error.TlsNoSharedGroup;
                return Tls12.handshake(
                    self,
                    hello,
                    suite12,
                    group,
                    &hsBuf,
                    &pendingStart,
                    &pendingEnd,
                    &transcript,
                );
            }
        }

        return error.TlsNoSharedCipherSuite;
    }

    pub fn read(self: *TlsSession, buffer: []u8) !usize {
        if (buffer.len == 0) return 0;

        while (true) {
            if (self.plainStart < self.plainEnd) {
                const available = self.plainEnd - self.plainStart;
                const count = @min(buffer.len, available);
                @memcpy(buffer[0..count], self.readBuf[self.plainStart..][0..count]);
                self.plainStart += count;

                if (self.plainStart == self.plainEnd) {
                    self.plainStart = 0;
                    self.plainEnd = 0;
                }
                return count;
            }
            if (self.closed) return 0;

            const rec = try self.readRecord();
            switch (rec.contentType) {
                .ApplicationData => {
                    if (rec.payload.len == 0) continue;

                    const count = @min(buffer.len, rec.payload.len);
                    @memcpy(buffer[0..count], rec.payload[0..count]);

                    if (count < rec.payload.len) {
                        const base = @intFromPtr(rec.payload.ptr) - @intFromPtr(&self.readBuf);
                        self.plainStart = base + count;
                        self.plainEnd = base + rec.payload.len;
                    }
                    return count;
                },
                .Alert => {
                    if (rec.payload.len >= 2 and rec.payload[1] == 0) {
                        self.closed = true;
                        return 0;
                    }
                    return error.TlsAlertReceived;
                },
                .ChangeCipherSpec => if (self.tls13) continue else return error.TlsUnexpectedRecord,
                else => return error.TlsUnexpectedRecord,
            }
        }
    }

    pub fn write(self: *TlsSession, bytes: []const u8) !void {
        if (!self.writeEncrypted or self.closed) return error.TlsWriteFailed;

        var wireBuf: [Record.tlsHeaderLen + 8 + writeChunkSize + 1 + Record.tagLen]u8 = undefined;
        var offset: usize = 0;

        while (offset < bytes.len) {
            const chunkLen = @min(writeChunkSize, bytes.len - offset);
            const chunk = bytes[offset..][0..chunkLen];

            const sealed = if (self.tls13)
                try Record.sealTls13Record(
                    &self.keys.serverWrite,
                    .ApplicationData,
                    self.writeSeq,
                    chunk,
                    &wireBuf,
                )
            else
                try Record.sealTlsRecord(
                    &self.keys.serverWrite,
                    .ApplicationData,
                    self.writeSeq,
                    chunk,
                    &wireBuf,
                );

            self.writeSeq += 1;
            try self.writeAll(sealed);
            offset += chunkLen;
        }
    }

    pub fn readRecord(self: *TlsSession) !struct { contentType: ContentType, payload: []u8 } {
        var header: [Record.tlsHeaderLen]u8 = undefined;
        try self.readExact(&header);

        const outerType: ContentType = @fromBackingInt(header[0]);
        const length = std.mem.readInt(u16, header[3..5], .big);
        if (length > self.readBuf.len) return error.TlsRecordTooLarge;

        const fragment = self.readBuf[0..length];
        try self.readExact(fragment);

        if (!self.readEncrypted) {
            return .{ .contentType = outerType, .payload = fragment };
        }

        if (self.tls13) {
            if (outerType == .ChangeCipherSpec) {
                return .{ .contentType = .ChangeCipherSpec, .payload = fragment };
            }
            if (outerType == .Alert) {
                return .{ .contentType = .Alert, .payload = fragment };
            }
            if (outerType != .ApplicationData) return error.TlsUnexpectedRecord;

            const opened = Record.openTls13RecordInPlace(
                &self.keys.clientWrite,
                &header,
                self.readSeq,
                fragment,
            ) catch return error.TlsReadFailed;
            self.readSeq += 1;
            return .{ .contentType = opened.contentType, .payload = opened.payload };
        }

        const plain = Record.openTlsRecordInPlace(
            &self.keys.clientWrite,
            outerType,
            self.readSeq,
            fragment,
        ) catch return error.TlsReadFailed;
        self.readSeq += 1;
        return .{ .contentType = outerType, .payload = plain };
    }

    pub fn readHandshakeMessage(
        self: *TlsSession,
        outBuf: []u8,
        pendingStart: *usize,
        pendingEnd: *usize,
        transcript: *Transcript,
    ) ![]const u8 {
        var filled: usize = 0;
        var needed: usize = 4;

        while (filled < needed) {
            if (pendingStart.* == pendingEnd.*) {
                const rec = try self.readRecord();
                if (rec.contentType != .Handshake) return error.TlsHandshakeFailed;

                const base = @intFromPtr(rec.payload.ptr) - @intFromPtr(&self.readBuf);
                pendingStart.* = base;
                pendingEnd.* = base + rec.payload.len;
            }

            const take = @min(needed - filled, pendingEnd.* - pendingStart.*);
            if (filled + take > outBuf.len) return error.TlsHandshakeFailed;

            @memcpy(outBuf[filled..][0..take], self.readBuf[pendingStart.*..][0..take]);
            filled += take;
            pendingStart.* += take;

            if (filled == 4 and needed == 4) {
                const bodyLen = std.mem.readInt(u24, outBuf[1..4], .big);
                needed = 4 + bodyLen;
                if (needed > outBuf.len) return error.TlsHandshakeFailed;
            }
        }

        const msg = outBuf[0..needed];
        transcript.update(msg);
        return msg;
    }

    fn readExact(self: *TlsSession, dst: []u8) !void {
        var offset: usize = 0;

        while (offset < dst.len) {
            const remaining = std.Io.Clock.Timestamp.now(self.io, .awake)
                .durationTo(self.deadline)
                .raw.toMilliseconds();
            if (remaining <= 0) return error.TlsReadTimedOut;

            var buffers = [_][]u8{dst[offset..]};
            const operation: std.Io.Operation = .{ .net_read = .{
                .socket_handle = self.stream.socket.handle,
                .data = &buffers,
            } };

            const result = SocketOperation.run(self.io, operation, .{ .duration = .{
                .raw = .fromMilliseconds(@intCast(remaining)),
                .clock = .awake,
            } }) catch |err| {
                return if (err == error.Timeout) error.TlsReadTimedOut else error.TlsReadFailed;
            };

            const received = result.net_read catch |err| {
                return if (err == error.ConnectionTimedOut) error.TlsReadTimedOut else error.TlsReadFailed;
            };
            if (received.data_len == 0) return error.TlsUnexpectedEof;

            offset += received.data_len;
        }
    }

    pub fn writeAll(self: *TlsSession, bytes: []const u8) !void {
        var offset: usize = 0;

        while (offset < bytes.len) {
            const remaining = std.Io.Clock.Timestamp.now(self.io, .awake)
                .durationTo(self.deadline)
                .raw.toMilliseconds();
            if (remaining <= 0) return error.TlsWriteTimedOut;

            var buffers = [_][]const u8{bytes[offset..]};
            const operation: std.Io.Operation = .{ .net_write = .{
                .socket_handle = self.stream.socket.handle,
                .data = &buffers,
            } };

            const result = SocketOperation.run(self.io, operation, .{ .duration = .{
                .raw = .fromMilliseconds(@intCast(remaining)),
                .clock = .awake,
            } }) catch |err| {
                return if (err == error.Timeout) error.TlsWriteTimedOut else error.TlsWriteFailed;
            };

            const count = result.net_write catch |err| {
                return if (err == error.ConnectionTimedOut) error.TlsWriteTimedOut else error.TlsWriteFailed;
            };
            if (count == 0) return error.TlsWriteFailed;

            offset += count;
        }
    }
};

test "TlsSession interoperates with std.crypto.tls.Client over loopback TCP" {
    const io = std.testing.io;

    var tlsServer = try TlsServer.initEphemeral(io);
    defer tlsServer.deinit();

    const loopback: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try loopback.listen(io, .{ .reuse_address = true });
    defer listener.socket.close(io);

    var serverErr: ?anyerror = null;
    const ServerTask = struct {
        fn run(l: *net.Server, s: *const TlsServer, taskIo: std.Io, errOut: *?anyerror) void {
            inner(l, s, taskIo) catch |err| {
                errOut.* = err;
            };
        }
        fn inner(l: *net.Server, s: *const TlsServer, taskIo: std.Io) !void {
            var stream = try l.accept(taskIo);
            defer stream.close(taskIo);

            var session = TlsSession.init(s, taskIo, &stream);
            defer session.deinit();
            try session.handshake();

            var reqBuf: [256]u8 = undefined;
            const n = try session.read(&reqBuf);
            try session.write(reqBuf[0..n]);
        }
    };

    var serverFuture = try io.concurrent(ServerTask.run, .{ &listener, &tlsServer, io, &serverErr });
    var joined = false;
    defer if (!joined) serverFuture.await(io);

    var clientStream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer clientStream.close(io);

    var inBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var outBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var netReader = clientStream.reader(io, &inBuf);
    var netWriter = clientStream.writer(io, &outBuf);

    var tlsReadBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tlsWriteBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
    try io.randomSecure(&entropy);

    var tlsClient = try std.crypto.tls.Client.init(&netReader.interface, &netWriter.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &tlsReadBuf,
        .write_buffer = &tlsWriteBuf,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
    });

    const msg = "GET /v1/join HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try tlsClient.writer.writeAll(msg);
    try tlsClient.writer.flush();
    try netWriter.interface.flush();

    var respBuf: [128]u8 = undefined;
    const got = try tlsClient.reader.readSliceShort(&respBuf);
    try std.testing.expectEqualStrings(msg, respBuf[0..got]);

    try tlsClient.end();
    try netWriter.interface.flush();
    joined = true;
    serverFuture.await(io);
    if (serverErr) |se| return se;
}
