const std = @import("std");
const net = std.Io.net;

const rtc = @import("../rtc/root.zig");
const LanDiscovery = @import("./discovery/lan.zig").LanDiscovery;
const HttpSignaling = @import("./signaling/http.zig").HttpSignaling;

const PeerMap = @import("./Types/PeerMap.zig").PeerMap;
const NethernetSignal = @import("./Types/NethernetSignal.zig").NethernetSignal;
const ServerIdentity = @import("./Types/ServerIdentity.zig").ServerIdentity;
const NetherNetSignalingOptions = @import("./Types/NetherNetSignalingOptions.zig").NetherNetSignalingOptions;
const ServerAdvertisement = @import("./Types/ServerAdvertisement.zig").ServerAdvertisement;
const NetherNetDataChannel = @import("./enums/NetherNetDataChannel.zig").NetherNetDataChannel;
const NetherNetPeerEvent = @import("./enums/NetherNetPeerEvent.zig").NetherNetPeerEvent;
const NetherNetDataCallback = @import("./Types/NetherNetDataCallback.zig").NetherNetDataCallback;
const NetherNetStateCallback = @import("./Types/NetherNetStateCallback.zig").NetherNetStateCallback;
const DiscoveryPacket = @import("./packets/DiscoveryPacket.zig").DiscoveryPacket;

pub const NetherNet = struct {
    io: std.Io,
    webrtc: rtc.WebRtc,
    lan: LanDiscovery,
    http: HttpSignaling,
    identity: ServerIdentity,
    networkId: u64,
    advertisement: ServerAdvertisement,
    peers: PeerMap,
    stopped: std.Io.Event = .unset,
    dataCallback: ?NetherNetDataCallback = null,
    callbackContext: ?*anyopaque = null,
    stateCallback: ?NetherNetStateCallback = null,
    stateContext: ?*anyopaque = null,

    pub fn init(
        io: std.Io,
        networkId: u64,
        advertisement: ServerAdvertisement,
        allocator: std.mem.Allocator,
        options: NetherNetSignalingOptions,
    ) !NetherNet {
        var webrtc = try rtc.WebRtc.init(allocator, io, .{
            .bindAddress = options.rtcAddress,
            .advertisedAddress = options.advertisedAddress,
            .maxPeers = options.maxPeers,
        });
        errdefer webrtc.deinit();

        var lan = try LanDiscovery.init(io, options.lanAddress);
        errdefer lan.deinit();

        var http = try HttpSignaling.init(io, options);
        errdefer http.deinit();

        const identity = if (options.ephemeralIdentity)
            ServerIdentity.initEphemeral(io)
        else
            try ServerIdentity.initAt(io, options.identityKeyPath);

        return .{
            .io = io,
            .webrtc = webrtc,
            .lan = lan,
            .http = http,
            .identity = identity,
            .networkId = networkId,
            .advertisement = advertisement,
            .peers = .init(allocator),
        };
    }

    pub fn listen(self: *NetherNet) !void {
        self.webrtc.setEventCallback(onRtcEvent, self);
        defer self.webrtc.setEventCallback(null, null);
        defer self.webrtc.closeAll();

        const Result = union(enum) {
            rtc: anyerror!void,
            http: anyerror!void,
            lan: anyerror!void,
            stopped: std.Io.Cancelable!void,
        };
        var buffer: [4]Result = undefined;
        var pending = std.Io.Select(Result).init(self.io, &buffer);
        defer pending.cancelDiscard();
        defer self.stop();

        try pending.concurrent(.rtc, rtc.WebRtc.run, .{&self.webrtc});
        try pending.concurrent(.http, HttpSignaling.listen, .{ &self.http, self });
        try pending.concurrent(.lan, LanDiscovery.listen, .{
            &self.lan, self, self.networkId, self.advertisement,
        });
        try pending.concurrent(.stopped, std.Io.Event.wait, .{ &self.stopped, self.io });

        return switch (try pending.await()) {
            .rtc => |res| res,
            .http => |res| res,
            .lan => |res| res,
            .stopped => |res| res,
        };
    }

    pub fn setDataCallback(self: *NetherNet, callback: ?NetherNetDataCallback, context: ?*anyopaque) void {
        self.dataCallback = callback;
        self.callbackContext = context;
    }

    pub fn setStateCallback(self: *NetherNet, callback: ?NetherNetStateCallback, context: ?*anyopaque) void {
        self.stateCallback = callback;
        self.stateContext = context;
    }

    pub fn disconnect(self: *NetherNet, remoteId: u64, connectionId: u64) bool {
        const removed = blk: {
            self.peers.mutex.lockUncancelable(self.io);
            defer self.peers.mutex.unlock(self.io);
            break :blk self.peers.removeBySession(remoteId, connectionId);
        } orelse return false;

        self.webrtc.closePeer(removed.rtcPeerId);
        if (removed.notifiedConnected) {
            if (self.stateCallback) |cb| cb(removed.remoteId, removed.connectionId, .Disconnected, self.stateContext);
        }
        return true;
    }

    pub fn send(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        channel: NetherNetDataChannel,
        data: []const u8,
    ) !void {
        const peerId, const stream = try self.channelTarget(remoteId, connectionId, channel);
        try self.webrtc.send(peerId, stream, data, true);
    }

    pub fn sendBatch(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        channel: NetherNetDataChannel,
        messages: []const []const u8,
    ) !usize {
        const peerId, const stream = try self.channelTarget(remoteId, connectionId, channel);
        return self.webrtc.sendBatch(peerId, stream, messages, true);
    }

    fn channelTarget(self: *NetherNet, remoteId: u64, connectionId: u64, channel: NetherNetDataChannel) !struct { rtc.PeerId, u16 } {
        self.peers.mutex.lockUncancelable(self.io);
        defer self.peers.mutex.unlock(self.io);

        const peer = self.peers.find(remoteId, connectionId) orelse return error.PeerNotFound;
        const stream = switch (channel) {
            .Reliable => peer.reliableStream,
            .Unreliable => peer.unreliableStream,
        };
        return .{ peer.rtcPeerId, stream orelse return error.ChannelNotOpen };
    }

    pub fn deinit(self: *NetherNet) void {
        self.stop();
        self.webrtc.setEventCallback(null, null);

        self.peers.mutex.lockUncancelable(self.io);
        self.peers.deinit();
        self.peers.mutex.unlock(self.io);

        self.webrtc.deinit();
        self.http.deinit();
        self.lan.deinit();
        self.identity.deinit();
    }

    pub fn stop(self: *NetherNet) void {
        self.webrtc.stop();
        self.http.stop();
        self.lan.stop();
        self.stopped.set(self.io);
    }

    pub fn handleSignal(self: *NetherNet, packet: DiscoveryPacket, address: net.IpAddress) void {
        if (packet.senderId == 0 or packet.senderId == self.networkId or std.mem.eql(u8, packet.data, "Ping"))
            return;

        if (packet.recipientId != self.networkId) return;

        const signal = NethernetSignal.fromString(packet.data) catch return;

        switch (signal.typ) {
            .ConnectRequest => self.acceptLanOffer(
                packet.senderId,
                signal.connectionId,
                address,
                signal.data,
            ) catch {
                self.lan.sendSignal(
                    self.networkId,
                    packet.senderId,
                    signal.connectionId,
                    address,
                    .ConnectError,
                    "1",
                ) catch {};
            },
            .CandidateAdd => self.addCandidate(packet.senderId, signal) catch {},
            .ConnectError => {
                const removed = blk: {
                    self.peers.mutex.lockUncancelable(self.io);
                    defer self.peers.mutex.unlock(self.io);
                    break :blk self.peers.removeBySession(packet.senderId, signal.connectionId);
                };

                if (removed) |peer| {
                    self.webrtc.closePeer(peer.rtcPeerId);
                    if (peer.notifiedConnected) {
                        if (self.stateCallback) |cb| cb(peer.remoteId, peer.connectionId, .Disconnected, self.stateContext);
                    }
                }
            },
            .ConnectResponse => {},
        }
    }

    pub fn createAnswer(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        offer: []const u8,
        output: []u8,
    ) ![]const u8 {
        _, const answer = try self.acceptOffer(remoteId, connectionId, null, offer, true, output);
        return answer;
    }

    fn acceptOffer(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        address: ?net.IpAddress,
        offer: []const u8,
        signIdentity: bool,
        output: []u8,
    ) !struct { rtc.PeerId, []const u8 } {
        if (offer.len == 0 or std.mem.indexOfScalar(u8, offer, 0) != null or
            !std.mem.startsWith(u8, offer, "v=0"))
            return error.InvalidOffer;

        var rawAnswer: [4 * 1024]u8 = undefined;
        const accepted = try self.webrtc.acceptOffer(offer, &rawAnswer);
        errdefer self.webrtc.closePeer(accepted.peerId);

        const answer = if (signIdentity)
            self.identity.addAssertion(accepted.answer, output) catch return error.IdentityAssertionFailed
        else blk: {
            if (accepted.answer.len > output.len) return error.BufferTooSmall;
            @memcpy(output[0..accepted.answer.len], accepted.answer);
            break :blk output[0..accepted.answer.len];
        };

        const replaced = blk: {
            self.peers.mutex.lockUncancelable(self.io);
            defer self.peers.mutex.unlock(self.io);
            break :blk try self.peers.put(accepted.peerId, remoteId, connectionId, address);
        };

        if (replaced) |peer| {
            self.webrtc.closePeer(peer.rtcPeerId);
            if (peer.notifiedConnected) {
                if (self.stateCallback) |cb| cb(peer.remoteId, peer.connectionId, .Disconnected, self.stateContext);
            }
        }
        return .{ accepted.peerId, answer };
    }

    fn acceptLanOffer(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        address: net.IpAddress,
        offer: []const u8,
    ) !void {
        var answerBuffer: [24 * 1024]u8 = undefined;
        const existingPeerId = blk: {
            self.peers.mutex.lockUncancelable(self.io);
            defer self.peers.mutex.unlock(self.io);
            const peer = self.peers.find(remoteId, connectionId) orelse break :blk null;
            break :blk peer.rtcPeerId;
        };

        if (existingPeerId) |existingId| {
            if (try self.webrtc.existingAnswer(existingId, &answerBuffer)) |existing| {
                if (existing.started) return;
                try self.sendLanAnswer(remoteId, connectionId, address, existing.answer);
                return;
            }
        }

        const peerId, const answer = try self.acceptOffer(remoteId, connectionId, address, offer, false, &answerBuffer);
        errdefer {
            self.peers.mutex.lockUncancelable(self.io);
            _ = self.peers.removeByRtcId(peerId);
            self.peers.mutex.unlock(self.io);
            self.webrtc.closePeer(peerId);
        }

        try self.sendLanAnswer(remoteId, connectionId, address, answer);
    }

    fn sendLanAnswer(
        self: *NetherNet,
        remoteId: u64,
        connectionId: u64,
        address: net.IpAddress,
        answer: []const u8,
    ) !void {
        try self.lan.sendSignal(
            self.networkId,
            remoteId,
            connectionId,
            address,
            .ConnectResponse,
            answer,
        );

        var candBuf: [128]u8 = undefined;
        for (self.webrtc.localCandidates()) |candidate| {
            const text = candidate.formatValue(&candBuf) catch continue;
            self.lan.sendSignal(
                self.networkId,
                remoteId,
                connectionId,
                address,
                .CandidateAdd,
                text,
            ) catch {};
        }
    }

    fn addCandidate(self: *NetherNet, remoteId: u64, signal: NethernetSignal) !void {
        const rtcPeerId = blk: {
            self.peers.mutex.lockUncancelable(self.io);
            defer self.peers.mutex.unlock(self.io);
            const peer = self.peers.find(remoteId, signal.connectionId) orelse return error.PeerNotFound;
            break :blk peer.rtcPeerId;
        };

        try self.webrtc.addRemoteCandidate(rtcPeerId, signal.data);
    }

    fn onRtcEvent(context: ?*anyopaque, peerId: rtc.PeerId, event: rtc.PeerEvent) void {
        const self: *NetherNet = @ptrCast(@alignCast(context orelse return));

        switch (event) {
            .connected => {},
            .disconnected => {
                const removed = blk: {
                    self.peers.mutex.lockUncancelable(self.io);
                    defer self.peers.mutex.unlock(self.io);
                    break :blk self.peers.removeByRtcId(peerId);
                };
                if (removed) |peer| {
                    if (peer.notifiedConnected) {
                        if (self.stateCallback) |cb| cb(peer.remoteId, peer.connectionId, .Disconnected, self.stateContext);
                    }
                }
            },
            .channelOpen => |channel| {
                const kind = NetherNetDataChannel.fromLabel(channel.label()) orelse return;
                var notifyConnected = false;
                var remoteId: u64 = 0;
                var connectionId: u64 = 0;

                {
                    self.peers.mutex.lockUncancelable(self.io);
                    defer self.peers.mutex.unlock(self.io);

                    const peer = self.peers.getByRtcId(peerId) orelse return;
                    switch (kind) {
                        .Reliable => peer.reliableStream = channel.streamId,
                        .Unreliable => peer.unreliableStream = channel.streamId,
                    }

                    if (!peer.notifiedConnected and peer.reliableStream != null and peer.unreliableStream != null) {
                        peer.notifiedConnected = true;
                        notifyConnected = true;
                        remoteId = peer.remoteId;
                        connectionId = peer.connectionId;
                    }
                }

                if (notifyConnected) {
                    if (self.stateCallback) |cb| cb(remoteId, connectionId, .Connected, self.stateContext);
                }
            },
            .channelMessage => |message| {
                if (message.data.len == 0) return;
                const callback = self.dataCallback orelse return;

                var remoteId: u64 = 0;
                var connectionId: u64 = 0;
                var channelType: NetherNetDataChannel = undefined;

                {
                    self.peers.mutex.lockUncancelable(self.io);
                    defer self.peers.mutex.unlock(self.io);

                    const peer = self.peers.getByRtcId(peerId) orelse return;
                    remoteId = peer.remoteId;
                    connectionId = peer.connectionId;

                    if (peer.reliableStream == message.channel.streamId) {
                        channelType = .Reliable;
                    } else if (peer.unreliableStream == message.channel.streamId) {
                        channelType = .Unreliable;
                    } else {
                        channelType = NetherNetDataChannel.fromLabel(message.channel.label()) orelse return;
                        switch (channelType) {
                            .Reliable => peer.reliableStream = message.channel.streamId,
                            .Unreliable => peer.unreliableStream = message.channel.streamId,
                        }
                    }
                }

                callback(remoteId, connectionId, channelType, message.data, self.callbackContext);
            },
        }
    }
};

test "NetherNet end-to-end HTTPS signaling, LAN discovery, and bidirectional DataChannel exchange" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const BinaryStream = @import("../../binarystream/root.zig").BinaryStream;

    const ServerEcho = struct {
        nn: *NetherNet = undefined,
        receivedCount: std.atomic.Value(usize) = .init(0),

        fn onData(
            remoteId: u64,
            connectionId: u64,
            channel: NetherNetDataChannel,
            data: []const u8,
            context: ?*anyopaque,
        ) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            _ = self.receivedCount.fetchAdd(1, .acq_rel);
            _ = self.nn.sendBatch(remoteId, connectionId, channel, &.{data}) catch 0;
        }
    };

    const ClientState = struct {
        opened: std.atomic.Value(usize) = .init(0),
        gotReliable: std.atomic.Value(bool) = .init(false),
        gotUnreliable: std.atomic.Value(bool) = .init(false),

        fn onEvent(context: ?*anyopaque, _: rtc.PeerId, event: rtc.PeerEvent) void {
            const s: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .channelOpen => _ = s.opened.fetchAdd(1, .acq_rel),
                .channelMessage => |msg| {
                    if (std.mem.eql(u8, msg.data, "\x00hello-reliable")) {
                        s.gotReliable.store(true, .release);
                    } else if (std.mem.eql(u8, msg.data, "\x00hello-unreliable")) {
                        s.gotUnreliable.store(true, .release);
                    }
                },
                else => {},
            }
        }
    };

    const loopback: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    const ad: ServerAdvertisement = .{
        .name = "Perseus",
        .protocol = 786,
        .version = "1.21.70",
        .level = "Overworld",
        .players = 1,
        .maxPlayers = 20,
    };

    var nn = try NetherNet.init(io, 123456789, ad, alloc, .{
        .tls = true,
        .lanAddress = loopback,
        .httpAddress = loopback,
        .rtcAddress = loopback,
        .ephemeralIdentity = true,
    });
    defer nn.deinit();

    var serverEcho: ServerEcho = .{ .nn = &nn };
    nn.setDataCallback(ServerEcho.onData, &serverEcho);

    const Runner = struct {
        fn runNetherNet(server: *NetherNet) void {
            server.listen() catch {};
        }
        fn runClientRtc(client: *rtc.WebRtc) void {
            client.run() catch {};
        }
    };

    var serverFuture = try io.concurrent(Runner.runNetherNet, .{&nn});
    defer {
        nn.stop();
        serverFuture.await(io);
    }

    try io.sleep(.fromMilliseconds(30), .awake);

    {
        var probe = try LanDiscovery.init(io, loopback);
        defer probe.deinit();

        var wireBuf: [4096]u8 = undefined;
        try probe.send(nn.lan.socket.address, .{
            .typ = .Request,
            .senderId = 99999,
            .recipientId = 0,
            .data = &.{},
        }, &wireBuf);

        const msg = try probe.socket.receive(io, &wireBuf);
        const resp = (try probe.decode(msg.data)).?;
        try std.testing.expectEqual(@as(u64, 123456789), resp.senderId);
        var stream = BinaryStream.init(@constCast(resp.data), 0);
        const decodedAd = try ServerAdvertisement.read(&stream);
        try std.testing.expectEqualStrings(ad.name, decodedAd.name);
        try std.testing.expectEqual(ad.protocol, decodedAd.protocol);
    }

    var clientState: ClientState = .{};
    var clientRtc = try rtc.WebRtc.init(alloc, io, .{
        .bindAddress = loopback,
        .eventCallback = ClientState.onEvent,
        .eventContext = &clientState,
    });
    defer clientRtc.deinit();

    var offerBuf: [4096]u8 = undefined;
    const offerRes = try clientRtc.createOfferPeer(&offerBuf);

    var answerSdpBuf: [16384]u8 = undefined;
    var answerSdpLen: usize = 0;
    {
        var tcp = try nn.http.server.socket.address.connect(io, .{ .mode = .stream });
        defer tcp.close(io);

        var inBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
        var outBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
        var netReader = tcp.reader(io, &inBuf);
        var netWriter = tcp.writer(io, &outBuf);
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

        var reqHeaderBuf: [256]u8 = undefined;
        const reqHeader = try std.fmt.bufPrint(
            &reqHeaderBuf,
            "POST /v1/join/777777 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/sdp\r\nContent-Length: {d}\r\n\r\n",
            .{offerRes.offer.len},
        );
        try tlsClient.writer.writeAll(reqHeader);
        try tlsClient.writer.writeAll(offerRes.offer);
        try tlsClient.writer.flush();
        try netWriter.interface.flush();

        var httpRespBuf: [24576]u8 = undefined;
        var totalRead: usize = 0;
        while (totalRead < httpRespBuf.len) {
            const n = tlsClient.reader.readSliceShort(httpRespBuf[totalRead..]) catch break;
            if (n == 0) break;
            totalRead += n;
        }
        const httpResp = httpRespBuf[0..totalRead];
        try std.testing.expect(std.mem.startsWith(u8, httpResp, "HTTP/1.1 200 OK\r\n"));
        const bodySep = std.mem.indexOf(u8, httpResp, "\r\n\r\n") orelse return error.TestInvalidHttp;
        const body = httpResp[bodySep + 4 ..];
        try std.testing.expect(std.mem.indexOf(u8, body, "a=identity:") != null);
        @memcpy(answerSdpBuf[0..body.len], body);
        answerSdpLen = body.len;
    }

    try clientRtc.acceptAnswer(offerRes.peerId, answerSdpBuf[0..answerSdpLen]);
    const reliableStream = try clientRtc.openDataChannel(offerRes.peerId, .{
        .label = "ReliableDataChannel",
        .channelType = .Reliable,
    });
    const unreliableStream = try clientRtc.openDataChannel(offerRes.peerId, .{
        .label = "UnreliableDataChannel",
        .channelType = .PartialReliableRexmitUnordered,
        .reliabilityParameter = 0,
    });

    var clientFuture = try io.concurrent(Runner.runClientRtc, .{&clientRtc});
    defer {
        clientRtc.stop();
        clientFuture.await(io);
    }

    var waits: usize = 0;
    while (waits < 300 and clientState.opened.load(.acquire) < 2) : (waits += 1) {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(@as(usize, 2), clientState.opened.load(.acquire));

    try clientRtc.send(offerRes.peerId, reliableStream, "\x00hello-reliable", true);
    try clientRtc.send(offerRes.peerId, unreliableStream, "\x00hello-unreliable", true);

    waits = 0;
    while (waits < 200 and
        (!clientState.gotReliable.load(.acquire) or !clientState.gotUnreliable.load(.acquire))) : (waits += 1)
    {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(clientState.gotReliable.load(.acquire));
    try std.testing.expect(clientState.gotUnreliable.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), serverEcho.receivedCount.load(.acquire));

    {
        var tcp = try nn.http.server.socket.address.connect(io, .{ .mode = .stream });
        defer tcp.close(io);

        var inBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
        var outBuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
        var netReader = tcp.reader(io, &inBuf);
        var netWriter = tcp.writer(io, &outBuf);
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

        try tlsClient.writer.writeAll("GET /v1/join HTTP/1.1\r\nHost: localhost\r\n\r\n");
        try tlsClient.writer.flush();
        try netWriter.interface.flush();

        var respBuf: [4096]u8 = undefined;
        var total: usize = 0;
        while (total < respBuf.len) {
            const n = tlsClient.reader.readSliceShort(respBuf[total..]) catch break;
            if (n == 0) break;
            total += n;
        }
        const resp = respBuf[0..total];
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        var nameBuf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&nameBuf, "\"name\":\"{s}\"", .{ad.name});
        try std.testing.expect(std.mem.indexOf(u8, resp, name) != null);
    }

    {
        var lanClientState: ClientState = .{};
        var lanClientRtc = try rtc.WebRtc.init(alloc, io, .{
            .bindAddress = loopback,
            .eventCallback = ClientState.onEvent,
            .eventContext = &lanClientState,
        });
        defer lanClientRtc.deinit();

        var lanOfferBuf: [4096]u8 = undefined;
        const lanOffer = try lanClientRtc.createOfferPeer(&lanOfferBuf);

        var lanSocket = try LanDiscovery.init(io, loopback);
        defer lanSocket.deinit();

        try lanSocket.sendSignal(
            888888,
            123456789,
            55555,
            nn.lan.socket.address,
            .ConnectRequest,
            lanOffer.offer,
        );

        var wireBuf: [65507]u8 = undefined;
        var gotResponse = false;
        while (!gotResponse) {
            const msg = try lanSocket.socket.receive(io, &wireBuf);
            const pkt = (try lanSocket.decode(msg.data)) orelse continue;
            if (pkt.typ != .Message) continue;
            const sig = try NethernetSignal.fromString(pkt.data);
            if (sig.typ == .ConnectResponse) {
                try std.testing.expectEqual(@as(u64, 55555), sig.connectionId);
                try std.testing.expect(std.mem.indexOf(u8, sig.data, "a=identity:") == null);
                try lanClientRtc.acceptAnswer(lanOffer.peerId, sig.data);
                gotResponse = true;
            }
        }

        const lanReliable = try lanClientRtc.openDataChannel(lanOffer.peerId, .{
            .label = "ReliableDataChannel",
            .channelType = .Reliable,
        });

        var lanClientFuture = try io.concurrent(Runner.runClientRtc, .{&lanClientRtc});
        defer {
            lanClientRtc.stop();
            lanClientFuture.await(io);
        }

        waits = 0;
        while (waits < 300 and lanClientState.opened.load(.acquire) < 1) : (waits += 1) {
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expectEqual(@as(usize, 1), lanClientState.opened.load(.acquire));

        try lanClientRtc.send(lanOffer.peerId, lanReliable, "\x00hello-reliable", true);
        waits = 0;
        while (waits < 200 and !lanClientState.gotReliable.load(.acquire)) : (waits += 1) {
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(lanClientState.gotReliable.load(.acquire));

        try lanSocket.sendSignal(
            888888,
            123456789,
            55555,
            nn.lan.socket.address,
            .ConnectRequest,
            lanOffer.offer,
        );
        try io.sleep(.fromMilliseconds(30), .awake);

        lanClientState.gotReliable.store(false, .release);
        try lanClientRtc.send(lanOffer.peerId, lanReliable, "\x00hello-reliable", true);
        waits = 0;
        while (waits < 200 and !lanClientState.gotReliable.load(.acquire)) : (waits += 1) {
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(lanClientState.gotReliable.load(.acquire));
    }
}
