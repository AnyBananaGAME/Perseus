const std = @import("std");
const net = std.Io.net;

const rtc = @import("../../rtc/root.zig");
const TlsServer = rtc.TlsServer;
const TlsSession = rtc.TlsSession;

const NetherNet = @import("../nethernet.zig").NetherNet;
const NetherNetSignalingOptions = @import("../Types/NetherNetSignalingOptions.zig").NetherNetSignalingOptions;

const maxHeadersLength = 16 * 1024;
const maxSdpLength = 64 * 1024;
const maxConcurrentRequests: u32 = 128;

pub const HttpSignaling = struct {
    io: std.Io,
    server: net.Server,
    tls: bool,
    ephemeralTls: bool,
    certPath: ?[]const u8,
    keyPath: ?[]const u8,
    listening: std.atomic.Value(bool),
    activeRequests: std.atomic.Value(u32) = .init(0),

    pub fn init(io: std.Io, options: NetherNetSignalingOptions) !HttpSignaling {
        const listener = try options.httpAddress.listen(io, .{
            .reuse_address = true,
        });
        return .{
            .io = io,
            .server = listener,
            .listening = .init(true),
            .tls = options.tls,
            .ephemeralTls = options.ephemeralIdentity and options.tlsCertificatePath == null,
            .certPath = options.tlsCertificatePath,
            .keyPath = options.tlsPrivateKeyPath,
        };
    }

    pub fn localPort(self: *const HttpSignaling) u16 {
        return self.server.socket.address.getPort();
    }

    pub fn deinit(self: *HttpSignaling) void {
        self.stop();
        self.server.socket.close(self.io);
    }

    pub fn stop(self: *HttpSignaling) void {
        self.listening.store(false, .release);
    }

    pub fn listen(self: *HttpSignaling, nethernet: *NetherNet) !void {
        var tlsServer: ?TlsServer = null;
        if (self.tls) {
            tlsServer = if (self.ephemeralTls)
                try TlsServer.initEphemeral(self.io)
            else
                try TlsServer.init(self.io, self.certPath, self.keyPath);
        }
        defer if (tlsServer) |*server| server.deinit();

        const sharedTls: ?*const TlsServer = if (tlsServer) |*server| server else null;
        var tasks: std.Io.Group = .init;
        defer tasks.cancel(self.io);

        while (self.listening.load(.acquire)) {
            const stream = self.server.accept(self.io) catch |err| {
                if (!self.listening.load(.acquire) or err == error.Canceled) return;
                return err;
            };

            if (!self.listening.load(.acquire)) {
                stream.close(self.io);
                return;
            }

            const prev = self.activeRequests.fetchAdd(1, .acq_rel);
            if (prev >= maxConcurrentRequests) {
                _ = self.activeRequests.fetchSub(1, .release);
                stream.close(self.io);
                continue;
            }

            tasks.concurrent(self.io, serve, .{
                self, nethernet, stream, sharedTls,
            }) catch |err| {
                _ = self.activeRequests.fetchSub(1, .release);
                stream.close(self.io);
                if (err == error.ConcurrencyUnavailable) continue;
                return err;
            };
        }
    }

    fn serve(
        self: *HttpSignaling,
        nethernet: *NetherNet,
        connection: net.Stream,
        server: ?*const TlsServer,
    ) void {
        defer _ = self.activeRequests.fetchSub(1, .release);

        var stream = connection;
        defer stream.close(self.io);

        const Result = union(enum) {
            done: void,
            timeout: std.Io.Cancelable!void,
        };
        var selectBuf: [2]Result = undefined;
        var pending = std.Io.Select(Result).init(self.io, &selectBuf);
        defer pending.cancelDiscard();

        pending.concurrent(.done, handleTask, .{ self, &stream, nethernet, server }) catch return;
        pending.concurrent(.timeout, std.Io.Timeout.sleep, .{
            .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
            self.io,
        }) catch return;

        _ = pending.await() catch {};
    }

    fn handleTask(
        self: *HttpSignaling,
        stream: *net.Stream,
        nethernet: *NetherNet,
        server: ?*const TlsServer,
    ) void {
        self.handle(stream, nethernet, server) catch {};
    }

    fn handle(self: *HttpSignaling, stream: *net.Stream, nethernet: *NetherNet, server: ?*const TlsServer) !void {
        var session: TlsSession = undefined;
        var secure: ?*TlsSession = null;
        if (server) |tls| {
            session = TlsSession.init(tls, self.io, stream);
            secure = &session;
        }
        defer if (secure) |tls| tls.deinit();

        if (secure) |tls| try tls.handshake();

        var request: [maxHeadersLength + maxSdpLength + 4096]u8 = undefined;
        var used: usize = 0;
        var headerEnd: ?usize = null;

        while (used < maxHeadersLength) {
            const count = try self.read(stream, secure, request[used..]);
            if (count == 0) return error.InvalidHttpRequest;
            used += count;

            if (!self.tls and used >= 3 and request[0] == 0x16 and request[1] == 0x03) {
                const handshakeFailureAlert = [_]u8{ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
                self.writeParts(stream, &.{&handshakeFailureAlert}) catch {};
                return error.HttpsRequiresTls;
            }

            if (std.mem.indexOf(u8, request[0..used], "\r\n\r\n")) |end| {
                headerEnd = end;
                break;
            }
        }

        const end = headerEnd orelse {
            try self.respond(stream, secure, "413 Payload Too Large", "text/plain", "HTTP headers are too large");
            return;
        };

        const headerSize = end + 4;
        if (headerSize > maxHeadersLength) {
            try self.respond(stream, secure, "413 Payload Too Large", "text/plain", "HTTP headers are too large");
            return;
        }

        var lines = std.mem.splitSequence(u8, request[0..end], "\r\n");
        const requestLine = lines.next() orelse return error.InvalidHttpRequest;
        var requestParts = std.mem.tokenizeScalar(u8, requestLine, ' ');
        const method = requestParts.next() orelse return error.InvalidHttpRequest;
        const rawPath = requestParts.next() orelse return error.InvalidHttpRequest;
        const httpVersion = requestParts.next() orelse return error.InvalidHttpRequest;

        if ((!std.mem.eql(u8, httpVersion, "HTTP/1.0") and
            !std.mem.eql(u8, httpVersion, "HTTP/1.1")) or requestParts.next() != null)
        {
            try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP request");
            return;
        }

        const path = rawPath[0 .. std.mem.indexOfScalar(u8, rawPath, '?') orelse rawPath.len];

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/v1/join")) {
            var buffer: [4096]u8 = undefined;
            var writer = std.Io.Writer.fixed(&buffer);
            const ad = nethernet.advertisement;

            try std.json.Stringify.value(.{
                .name = ad.name,
                .protocol = ad.protocol,
                .version = ad.version,
                .level = ad.level,
                .players = ad.players,
                .maxPlayers = ad.maxPlayers,
                .gameType = ad.gameType,
            }, .{}, &writer);

            try self.respond(stream, secure, "200 OK", "application/json", writer.buffered());
            return;
        }

        const prefix = "/v1/join/";
        if (!std.mem.eql(u8, method, "POST") or !std.mem.startsWith(u8, path, prefix)) {
            try self.respond(stream, secure, "404 Not Found", "text/plain", "Not found");
            return;
        }

        const idText = path[prefix.len..];
        if (idText.len == 0 or std.mem.indexOfScalar(u8, idText, '/') != null) {
            try self.respond(stream, secure, "404 Not Found", "text/plain", "Not found");
            return;
        }

        const remoteId = std.fmt.parseInt(u64, idText, 10) catch {
            try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid network ID");
            return;
        };

        var length: ?usize = null;
        var contentType = false;
        var seenLength = false;
        var seenType = false;

        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
                try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP header");
                return;
            };
            const name = line[0..colon];
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");

            if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                if (seenLength) {
                    try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP request framing");
                    return;
                }
                seenLength = true;
                length = std.fmt.parseInt(usize, value, 10) catch null;
            } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
                if (seenType) {
                    try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP request framing");
                    return;
                }
                seenType = true;
                const mediaEnd = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
                contentType = std.ascii.eqlIgnoreCase(std.mem.trim(u8, value[0..mediaEnd], " \t"), "application/sdp");
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP request framing");
                return;
            }
        }

        const bodyLength = length orelse {
            try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid HTTP request framing");
            return;
        };
        if (!contentType or bodyLength == 0) {
            try self.respond(stream, secure, "400 Bad Request", "text/plain", "Expected application/sdp");
            return;
        }
        if (bodyLength > maxSdpLength) {
            try self.respond(stream, secure, "413 Payload Too Large", "text/plain", "SDP offer is too large");
            return;
        }

        const bodyStart = headerSize;
        var bodyRead = used - bodyStart;
        if (bodyRead > bodyLength) return error.InvalidHttpRequest;

        while (bodyRead < bodyLength) {
            const count = try self.read(stream, secure, request[bodyStart + bodyRead ..][0 .. bodyLength - bodyRead]);
            if (count == 0) return error.InvalidHttpRequest;
            bodyRead += count;
        }

        const offer = request[bodyStart..][0..bodyLength];
        if (!std.mem.startsWith(u8, offer, "v=0") or std.mem.indexOfScalar(u8, offer, 0) != null) {
            try self.respond(stream, secure, "400 Bad Request", "text/plain", "Invalid SDP offer");
            return;
        }

        var random: [8]u8 = undefined;
        try self.io.randomSecure(&random);
        const connectionId = std.mem.readInt(u64, &random, .little);

        var answer: [16 * 1024]u8 = undefined;
        const signedAnswer = nethernet.createAnswer(
            remoteId,
            connectionId,
            offer,
            &answer,
        ) catch |err| {
            if (err == error.IdentityAssertionFailed) {
                try self.respond(stream, secure, "500 Internal Server Error", "text/plain", "Could not sign SDP answer");
            } else {
                try self.respond(stream, secure, "400 Bad Request", "text/plain", "Could not process SDP offer");
            }
            return;
        };

        try self.respond(stream, secure, "200 OK", "application/sdp", signedAnswer);
    }

    fn read(
        self: *HttpSignaling,
        stream: *net.Stream,
        session: ?*TlsSession,
        buffer: []u8,
    ) !usize {
        if (session) |secure| return secure.read(buffer);

        var buffers = [_][]u8{buffer};
        const result = try std.Io.operate(self.io, .{
            .net_read = .{
                .socket_handle = stream.socket.handle,
                .data = &buffers,
            },
        });
        return (try result.net_read).data_len;
    }

    fn respond(
        self: *HttpSignaling,
        stream: *net.Stream,
        session: ?*TlsSession,
        status: []const u8,
        contentType: []const u8,
        body: []const u8,
    ) !void {
        var headers: [256]u8 = undefined;
        const header = try std.fmt.bufPrint(
            &headers,
            "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ status, contentType, body.len },
        );

        if (session) |secure| {
            try secure.write(header);
            try secure.write(body);
            return;
        }

        try self.writeParts(stream, &.{ header, body });
    }

    fn writeParts(self: *HttpSignaling, stream: *net.Stream, parts: []const []const u8) !void {
        var idx: usize = 0;
        var partOffset: usize = 0;

        while (idx < parts.len) {
            if (partOffset >= parts[idx].len) {
                idx += 1;
                partOffset = 0;
                continue;
            }

            var iovecs: [4][]const u8 = undefined;
            var vecCount: usize = 0;
            iovecs[vecCount] = parts[idx][partOffset..];
            vecCount += 1;

            var j = idx + 1;
            while (j < parts.len and vecCount < iovecs.len) : (j += 1) {
                if (parts[j].len > 0) {
                    iovecs[vecCount] = parts[j];
                    vecCount += 1;
                }
            }

            const result = try std.Io.operate(self.io, .{
                .net_write = .{
                    .socket_handle = stream.socket.handle,
                    .data = iovecs[0..vecCount],
                },
            });
            var written = try result.net_write;
            if (written == 0) return error.ConnectionClosed;

            while (written > 0 and idx < parts.len) {
                const rem = parts[idx].len - partOffset;
                if (written < rem) {
                    partOffset += written;
                    written = 0;
                } else {
                    written -= rem;
                    idx += 1;
                    partOffset = 0;
                }
            }
        }
    }
};
