const std = @import("std");
const Perseus = @import("Perseus");

const NetherNet = Perseus.Network.NetherNet.NetherNet;
const ServerAdvertisement = Perseus.Network.NetherNet.ServerAdvertisement;
const NetherNetSignalingOptions = Perseus.Network.NetherNet.NetherNetSignalingOptions;
const NetherNetDataChannel = Perseus.Network.NetherNet.NetherNetDataChannel;
const NetherNetPeerEvent = Perseus.Network.NetherNet.NetherNetPeerEvent;

const allocator = std.heap.smp_allocator;

pub const Status = enum(i32) {
    ok = 0,
    invalid_argument = -1,
    out_of_memory = -2,
    peer_not_found = -3,
    channel_not_open = -4,
    buffer_too_small = -5,
    invalid_offer = -6,
    failed = -7,
    send_queue_full = -8,
};

pub const DataCallback = *const fn (
    remote_id: u64,
    connection_id: u64,
    channel: u8,
    data: [*]const u8,
    len: usize,
    user_data: ?*anyopaque,
) callconv(.c) void;

pub const StateCallback = *const fn (
    remote_id: u64,
    connection_id: u64,
    event: u8,
    user_data: ?*anyopaque,
) callconv(.c) void;

pub const PerseusAdvertisement = extern struct {
    name: ?[*:0]const u8 = null,
    protocol: i32 = 0,
    version: ?[*:0]const u8 = null,
    level: ?[*:0]const u8 = null,
    players: i32 = 0,
    max_players: i32 = 0,
    game_type: i32 = 0,
    editor_world: u8 = 0,
    hardcore: u8 = 0,
    accepts_online_auth: u8 = 1,
    accepts_self_signed_auth: u8 = 0,
    nonce: ?[*:0]const u8 = null,
    connection_type: i32 = 4,
};

pub const PerseusOptions = extern struct {
    tls: u8 = 1,
    ephemeral_identity: u8 = 0,
    tls_certificate_path: ?[*:0]const u8 = null,
    tls_private_key_path: ?[*:0]const u8 = null,
    lan_address: ?[*:0]const u8 = null,
    http_address: ?[*:0]const u8 = null,
    rtc_address: ?[*:0]const u8 = null,
    advertised_address: ?[*:0]const u8 = null,
    max_peers: u32 = 0,
};

pub const PerseusPorts = extern struct {
    lan_port: u16,
    http_port: u16,
    rtc_port: u16,
};

pub const PerseusSlice = extern struct {
    ptr: ?[*]const u8,
    len: usize,
};

pub const NetherNetHandle = struct {
    threaded: std.Io.Threaded,
    lifecycle: std.Io.Mutex = .init,
    listenerDone: std.Io.Condition = .init,
    started: bool = false,
    listening: bool = false,
    nn: NetherNet,
    name: []u8,
    version: []u8,
    level: []u8,
    nonce: []u8,
    certPath: ?[]u8,
    keyPath: ?[]u8,
    callback: std.atomic.Value(?DataCallback) = .init(null),
    userData: std.atomic.Value(?*anyopaque) = .init(null),
    stateCallback: std.atomic.Value(?StateCallback) = .init(null),
    stateUserData: std.atomic.Value(?*anyopaque) = .init(null),

    fn freeOwnedStrings(self: *NetherNetHandle) void {
        allocator.free(self.name);
        allocator.free(self.version);
        allocator.free(self.level);
        allocator.free(self.nonce);
        if (self.certPath) |path| allocator.free(path);
        if (self.keyPath) |path| allocator.free(path);
    }
};

fn dupeCString(value: ?[*:0]const u8) ![]u8 {
    const slice = if (value) |ptr| std.mem.span(ptr) else "";
    return allocator.dupe(u8, slice);
}

fn dupeOptionalCString(value: ?[*:0]const u8) !?[]u8 {
    const ptr = value orelse return null;
    const slice = std.mem.span(ptr);
    if (slice.len == 0) return null;
    return try allocator.dupe(u8, slice);
}

fn parseOptionalAddress(value: ?[*:0]const u8, default: std.Io.net.IpAddress) !std.Io.net.IpAddress {
    const ptr = value orelse return default;
    const text = std.mem.span(ptr);
    if (text.len == 0) return default;
    return std.Io.net.IpAddress.parseLiteral(text);
}

fn parseOptionalIpv4(value: ?[*:0]const u8) !?[4]u8 {
    const ptr = value orelse return null;
    const raw = std.mem.span(ptr);
    if (raw.len == 0) return null;
    const text = if (std.mem.indexOfScalar(u8, raw, ':')) |colon| raw[0..colon] else raw;
    const addr = try std.Io.net.Ip4Address.parse(text, 0);
    return addr.bytes;
}

fn decodeChannel(channel: u8) ?NetherNetDataChannel {
    return switch (channel) {
        0 => .Reliable,
        1 => .Unreliable,
        else => null,
    };
}

fn mapError(err: anyerror) i32 {
    return @backingInt(switch (err) {
        error.OutOfMemory => Status.out_of_memory,
        error.PeerNotFound => Status.peer_not_found,
        error.ChannelNotOpen => Status.channel_not_open,
        error.BufferTooSmall, error.NoSpaceLeft => Status.buffer_too_small,
        error.InvalidOffer, error.InvalidSdp => Status.invalid_offer,
        error.InvalidIdentityPath => Status.invalid_argument,
        error.SendQueueFull => Status.send_queue_full,
        else => Status.failed,
    });
}

fn dataTrampoline(
    remoteId: u64,
    connectionId: u64,
    channel: NetherNetDataChannel,
    data: []const u8,
    context: ?*anyopaque,
) void {
    const handle: *NetherNetHandle = @ptrCast(@alignCast(context orelse return));
    const cb = handle.callback.load(.acquire) orelse return;
    const userData = handle.userData.load(.acquire);
    const ch: u8 = switch (channel) {
        .Reliable => 0,
        .Unreliable => 1,
    };

    cb(remoteId, connectionId, ch, data.ptr, data.len, userData);
}

fn stateTrampoline(
    remoteId: u64,
    connectionId: u64,
    event: NetherNetPeerEvent,
    context: ?*anyopaque,
) void {
    const handle: *NetherNetHandle = @ptrCast(@alignCast(context orelse return));
    const cb = handle.stateCallback.load(.acquire) orelse return;
    const userData = handle.stateUserData.load(.acquire);
    cb(remoteId, connectionId, @backingInt(event), userData);
}

pub export fn perseus_nethernet_create(
    network_id: u64,
    advertisement: ?*const PerseusAdvertisement,
    options: ?*const PerseusOptions,
    out_handle: ?*?*NetherNetHandle,
) callconv(.c) i32 {
    return perseus_nethernet_create_with_identity(network_id, advertisement, options, null, out_handle);
}

pub export fn perseus_nethernet_create_with_identity(
    network_id: u64,
    advertisement: ?*const PerseusAdvertisement,
    options: ?*const PerseusOptions,
    identity_key_path: ?[*:0]const u8,
    out_handle: ?*?*NetherNetHandle,
) callconv(.c) i32 {
    const adPtr = advertisement orelse return @backingInt(Status.invalid_argument);
    const outPtr = out_handle orelse return @backingInt(Status.invalid_argument);
    outPtr.* = null;

    const opts = if (options) |p| p.* else PerseusOptions{};
    const defaults: NetherNetSignalingOptions = .{};

    const lanAddress = parseOptionalAddress(opts.lan_address, defaults.lanAddress) catch {
        return @backingInt(Status.invalid_argument);
    };
    const httpAddress = parseOptionalAddress(opts.http_address, defaults.httpAddress) catch {
        return @backingInt(Status.invalid_argument);
    };
    const rtcAddress = parseOptionalAddress(opts.rtc_address, defaults.rtcAddress) catch {
        return @backingInt(Status.invalid_argument);
    };
    const advertisedAddress = parseOptionalIpv4(opts.advertised_address) catch {
        return @backingInt(Status.invalid_argument);
    };

    const handle = allocator.create(NetherNetHandle) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) allocator.destroy(handle);

    handle.name = dupeCString(adPtr.name) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) allocator.free(handle.name);

    handle.version = dupeCString(adPtr.version) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) allocator.free(handle.version);

    handle.level = dupeCString(adPtr.level) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) allocator.free(handle.level);

    handle.nonce = dupeCString(adPtr.nonce) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) allocator.free(handle.nonce);

    handle.certPath = dupeOptionalCString(opts.tls_certificate_path) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) if (handle.certPath) |p| allocator.free(p);

    handle.keyPath = dupeOptionalCString(opts.tls_private_key_path) catch return @backingInt(Status.out_of_memory);
    defer if (outPtr.* == null) if (handle.keyPath) |p| allocator.free(p);

    handle.lifecycle = .init;
    handle.listenerDone = .init;
    handle.started = false;
    handle.listening = false;
    handle.callback = .init(null);
    handle.userData = .init(null);
    handle.stateCallback = .init(null);
    handle.stateUserData = .init(null);
    handle.threaded = std.Io.Threaded.init(allocator, .{});
    defer if (outPtr.* == null) handle.threaded.deinit();

    const ad: ServerAdvertisement = .{
        .name = handle.name,
        .protocol = adPtr.protocol,
        .version = handle.version,
        .level = handle.level,
        .players = adPtr.players,
        .maxPlayers = adPtr.max_players,
        .gameType = adPtr.game_type,
        .editorWorld = adPtr.editor_world != 0,
        .hardcore = adPtr.hardcore != 0,
        .acceptsOnlineAuth = adPtr.accepts_online_auth != 0,
        .acceptsSelfSignedAuth = adPtr.accepts_self_signed_auth != 0,
        .nonce = handle.nonce,
        .connectionType = adPtr.connection_type,
    };

    const nnOptions: NetherNetSignalingOptions = .{
        .tls = opts.tls != 0,
        .tlsCertificatePath = handle.certPath,
        .tlsPrivateKeyPath = handle.keyPath,
        .lanAddress = lanAddress,
        .httpAddress = httpAddress,
        .rtcAddress = rtcAddress,
        .advertisedAddress = advertisedAddress,
        .maxPeers = if (opts.max_peers > 0) opts.max_peers else defaults.maxPeers,
        .ephemeralIdentity = opts.ephemeral_identity != 0,
        .identityKeyPath = if (identity_key_path) |path| std.mem.span(path) else defaults.identityKeyPath,
    };

    handle.nn = NetherNet.init(handle.threaded.io(), network_id, ad, allocator, nnOptions) catch |err| {
        return mapError(err);
    };

    outPtr.* = handle;
    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_destroy(handle: ?*NetherNetHandle) callconv(.c) void {
    const h = handle orelse return;
    const io = h.threaded.io();
    h.lifecycle.lockUncancelable(io);
    h.started = true;
    h.nn.stop();
    while (h.listening) h.listenerDone.waitUncancelable(io, &h.lifecycle);
    h.lifecycle.unlock(io);
    h.nn.deinit();
    h.threaded.deinit();
    h.freeOwnedStrings();
    allocator.destroy(h);
}

pub export fn perseus_nethernet_set_data_callback(
    handle: ?*NetherNetHandle,
    callback: ?DataCallback,
    user_data: ?*anyopaque,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);

    const io = h.threaded.io();
    h.lifecycle.lockUncancelable(io);
    defer h.lifecycle.unlock(io);
    if (h.started) return @backingInt(Status.invalid_argument);

    h.userData.store(user_data, .release);
    h.callback.store(callback, .release);

    if (callback != null) {
        h.nn.setDataCallback(dataTrampoline, h);
    } else {
        h.nn.setDataCallback(null, null);
    }

    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_set_state_callback(
    handle: ?*NetherNetHandle,
    callback: ?StateCallback,
    user_data: ?*anyopaque,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);

    const io = h.threaded.io();
    h.lifecycle.lockUncancelable(io);
    defer h.lifecycle.unlock(io);
    if (h.started) return @backingInt(Status.invalid_argument);

    h.stateUserData.store(user_data, .release);
    h.stateCallback.store(callback, .release);

    if (callback != null) {
        h.nn.setStateCallback(stateTrampoline, h);
    } else {
        h.nn.setStateCallback(null, null);
    }

    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_listen(handle: ?*NetherNetHandle) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    const io = h.threaded.io();
    h.lifecycle.lockUncancelable(io);
    if (h.started) {
        h.lifecycle.unlock(io);
        return @backingInt(Status.invalid_argument);
    }
    h.started = true;
    h.listening = true;
    h.lifecycle.unlock(io);
    defer {
        h.lifecycle.lockUncancelable(io);
        h.listening = false;
        h.listenerDone.signal(io);
        h.lifecycle.unlock(io);
    }

    h.nn.listen() catch |err| return mapError(err);
    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_stop(handle: ?*NetherNetHandle) callconv(.c) void {
    const h = handle orelse return;
    h.nn.stop();
}

pub export fn perseus_nethernet_disconnect(
    handle: ?*NetherNetHandle,
    remote_id: u64,
    connection_id: u64,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    return if (h.nn.disconnect(remote_id, connection_id))
        @backingInt(Status.ok)
    else
        @backingInt(Status.peer_not_found);
}

pub export fn perseus_nethernet_send(
    handle: ?*NetherNetHandle,
    remote_id: u64,
    connection_id: u64,
    channel: u8,
    data: ?[*]const u8,
    len: usize,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    const ch = decodeChannel(channel) orelse return @backingInt(Status.invalid_argument);
    if (len > 0 and data == null) return @backingInt(Status.invalid_argument);

    const payload: []const u8 = if (len == 0) &.{} else data.?[0..len];
    h.nn.send(remote_id, connection_id, ch, payload) catch |err| return mapError(err);
    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_send_batch(
    handle: ?*NetherNetHandle,
    remote_id: u64,
    connection_id: u64,
    channel: u8,
    slices: ?[*]const PerseusSlice,
    count: usize,
    sent_out: ?*usize,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    const ch = decodeChannel(channel) orelse return @backingInt(Status.invalid_argument);
    if (count > 0 and slices == null) return @backingInt(Status.invalid_argument);
    if (sent_out) |out| out.* = 0;
    if (count == 0) return @backingInt(Status.ok);

    var totalSent: usize = 0;
    var offset: usize = 0;
    var stackBuf: [64][]const u8 = undefined;

    while (offset < count) {
        const chunkLen = @min(stackBuf.len, count - offset);
        for (0..chunkLen) |i| {
            const item = slices.?[offset + i];
            if (item.len > 0 and item.ptr == null) return @backingInt(Status.invalid_argument);
            stackBuf[i] = if (item.len == 0) &.{} else item.ptr.?[0..item.len];
        }

        const sent = h.nn.sendBatch(remote_id, connection_id, ch, stackBuf[0..chunkLen]) catch |err| {
            if (sent_out) |out| out.* = totalSent;
            return mapError(err);
        };
        totalSent += sent;
        if (sent < chunkLen) break;
        offset += chunkLen;
    }

    if (sent_out) |out| out.* = totalSent;
    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_create_answer(
    handle: ?*NetherNetHandle,
    remote_id: u64,
    connection_id: u64,
    offer: ?[*]const u8,
    offer_len: usize,
    out_buf: ?[*]u8,
    out_cap: usize,
    out_len: ?*usize,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    const offerPtr = offer orelse return @backingInt(Status.invalid_argument);
    const bufPtr = out_buf orelse return @backingInt(Status.invalid_argument);
    const lenPtr = out_len orelse return @backingInt(Status.invalid_argument);
    lenPtr.* = 0;

    const answer = h.nn.createAnswer(
        remote_id,
        connection_id,
        offerPtr[0..offer_len],
        bufPtr[0..out_cap],
    ) catch |err| return mapError(err);

    lenPtr.* = answer.len;
    return @backingInt(Status.ok);
}

pub export fn perseus_nethernet_get_ports(
    handle: ?*const NetherNetHandle,
    out_ports: ?*PerseusPorts,
) callconv(.c) i32 {
    const h = handle orelse return @backingInt(Status.invalid_argument);
    const out = out_ports orelse return @backingInt(Status.invalid_argument);

    out.* = .{
        .lan_port = h.nn.lan.localPort(),
        .http_port = h.nn.http.localPort(),
        .rtc_port = h.nn.webrtc.localPort(),
    };
    return @backingInt(Status.ok);
}

test "C API creates server, queries ports, validates send, and stops cleanly" {
    const ad: PerseusAdvertisement = .{
        .name = "Perseus CAPI",
        .protocol = 2225,
        .version = "1.26.60",
        .level = "Perseus",
        .max_players = 20,
    };
    const opts: PerseusOptions = .{
        .tls = 1,
        .ephemeral_identity = 1,
        .lan_address = "127.0.0.1:0",
        .http_address = "127.0.0.1:0",
        .rtc_address = "127.0.0.1:0",
    };

    var handle: ?*NetherNetHandle = null;
    try std.testing.expectEqual(@backingInt(Status.ok), perseus_nethernet_create(42, &ad, &opts, &handle));
    defer perseus_nethernet_destroy(handle);

    var ports: PerseusPorts = undefined;
    try std.testing.expectEqual(@backingInt(Status.ok), perseus_nethernet_get_ports(handle, &ports));
    try std.testing.expect(ports.lan_port != 0);
    try std.testing.expect(ports.http_port != 0);
    try std.testing.expect(ports.rtc_port != 0);

    const payload = "ping";
    try std.testing.expectEqual(
        @backingInt(Status.peer_not_found),
        perseus_nethernet_send(handle, 999, 1, 0, payload.ptr, payload.len),
    );

    perseus_nethernet_stop(handle);
    try std.testing.expectEqual(@backingInt(Status.ok), perseus_nethernet_listen(handle));
}

test "C API handles full WebRTC DataChannel echo through C callback, send, and send_batch" {
    const rtc = Perseus.Network.Rtc;
    const io = std.testing.io;

    const ad: PerseusAdvertisement = .{
        .name = "Perseus CAPI Echo",
        .protocol = 2225,
        .version = "1.26.60",
        .level = "Perseus",
        .max_players = 20,
    };
    const opts: PerseusOptions = .{
        .tls = 0,
        .ephemeral_identity = 1,
        .lan_address = "127.0.0.1:0",
        .http_address = "127.0.0.1:0",
        .rtc_address = "127.0.0.1:0",
    };

    var handle: ?*NetherNetHandle = null;
    try std.testing.expectEqual(@backingInt(Status.ok), perseus_nethernet_create(77, &ad, &opts, &handle));
    defer perseus_nethernet_destroy(handle);

    const EchoState = struct {
        handle: *NetherNetHandle,
        received: std.atomic.Value(usize) = .init(0),

        fn onData(
            remote_id: u64,
            connection_id: u64,
            channel: u8,
            data: [*]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(user_data.?));
            const idx = self.received.fetchAdd(1, .acq_rel);
            if (idx == 0) {
                _ = perseus_nethernet_send(self.handle, remote_id, connection_id, channel, data, len);
            } else {
                const slices = [_]PerseusSlice{.{ .ptr = data, .len = len }};
                var sent: usize = 0;
                _ = perseus_nethernet_send_batch(self.handle, remote_id, connection_id, channel, &slices, slices.len, &sent);
            }
        }
    };

    var echo: EchoState = .{ .handle = handle.? };
    try std.testing.expectEqual(
        @backingInt(Status.ok),
        perseus_nethernet_set_data_callback(handle, EchoState.onData, &echo),
    );

    const ClientState = struct {
        opened: std.atomic.Value(usize) = .init(0),
        gotFirst: std.atomic.Value(bool) = .init(false),
        gotSecond: std.atomic.Value(bool) = .init(false),
        disconnected: std.atomic.Value(bool) = .init(false),

        fn onEvent(ctx: ?*anyopaque, _: rtc.PeerId, event: rtc.PeerEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (event) {
                .channelOpen => _ = self.opened.fetchAdd(1, .release),
                .channelMessage => |msg| {
                    if (std.mem.eql(u8, msg.data, "\x00first")) self.gotFirst.store(true, .release);
                    if (std.mem.eql(u8, msg.data, "\x00second")) self.gotSecond.store(true, .release);
                },
                .disconnected => self.disconnected.store(true, .release),
                else => {},
            }
        }
    };

    var clientState: ClientState = .{};
    const loopback = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var client = try rtc.WebRtc.init(std.testing.allocator, io, .{
        .bindAddress = loopback,
        .eventCallback = ClientState.onEvent,
        .eventContext = &clientState,
    });
    defer client.deinit();

    var offerBuf: [2048]u8 = undefined;
    const req = try client.createOfferPeer(&offerBuf);

    var answerBuf: [16 * 1024]u8 = undefined;
    var answerLen: usize = 0;
    try std.testing.expectEqual(
        @backingInt(Status.ok),
        perseus_nethernet_create_answer(
            handle,
            500,
            1,
            req.offer.ptr,
            req.offer.len,
            &answerBuf,
            answerBuf.len,
            &answerLen,
        ),
    );
    try client.acceptAnswer(req.peerId, answerBuf[0..answerLen]);

    const stream = try client.openDataChannel(req.peerId, .{
        .label = "ReliableDataChannel",
        .channelType = .Reliable,
    });

    const Runners = struct {
        fn runServer(h: *NetherNetHandle) void {
            _ = perseus_nethernet_listen(h);
        }
        fn runClient(c: *rtc.WebRtc) void {
            c.run() catch {};
        }
    };

    var serverFuture = try io.concurrent(Runners.runServer, .{handle.?});
    defer {
        perseus_nethernet_stop(handle);
        serverFuture.await(io);
    }

    var clientFuture = try io.concurrent(Runners.runClient, .{&client});
    defer {
        client.stop();
        clientFuture.await(io);
    }

    for (0..200) |_| {
        if (clientState.opened.load(.acquire) >= 1) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(clientState.opened.load(.acquire) >= 1);

    const invalid = @backingInt(Status.invalid_argument);
    try std.testing.expectEqual(invalid, perseus_nethernet_listen(handle));
    try std.testing.expectEqual(invalid, perseus_nethernet_set_data_callback(handle, null, null));
    try std.testing.expectEqual(invalid, perseus_nethernet_set_state_callback(handle, null, null));

    try client.send(req.peerId, stream, "\x00first", true);
    try client.send(req.peerId, stream, "\x00second", true);

    for (0..200) |_| {
        if (clientState.gotFirst.load(.acquire) and clientState.gotSecond.load(.acquire)) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }

    try std.testing.expect(clientState.gotFirst.load(.acquire));
    try std.testing.expect(clientState.gotSecond.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), echo.received.load(.acquire));

    perseus_nethernet_stop(handle);
    for (0..200) |_| {
        if (clientState.disconnected.load(.acquire)) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(clientState.disconnected.load(.acquire));
}
