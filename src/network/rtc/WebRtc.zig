const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;

const Certificate = @import("./Types/Certificate.zig").Certificate;
const DataChannel = @import("./Types/DataChannel.zig").DataChannel;
const DataChannelConfig = @import("./Types/DataChannelConfig.zig").DataChannelConfig;
const IceCandidate = @import("./Types/IceCandidate.zig").IceCandidate;
const Ice = @import("./Ice.zig").Ice;
const Peer = @import("./Peer.zig").Peer;
const PeerEvent = @import("./Peer.zig").Event;
const Sdp = @import("./Sdp.zig").Sdp;
const StunPacket = @import("./packets/StunPacket.zig").StunPacket;

const Slot = @import("./Types/PeerSlot.zig").PeerSlot;
const EventBatch = @import("./Types/EventBatch.zig").EventBatch;
const TxBatch = @import("./Types/TxBatch.zig").TxBatch;

pub const PeerId = @import("./Types/PeerId.zig").PeerId;
pub const EventCallback = @import("./Types/WebRtcConfig.zig").EventCallback;
pub const Config = @import("./Types/WebRtcConfig.zig").WebRtcConfig;

pub const WebRtc = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: net.Socket,
    socketClosed: std.atomic.Value(bool) = .init(false),
    running: std.atomic.Value(bool) = .init(true),
    stopped: std.Io.Event = .unset,
    certificate: Certificate,
    hostCandidates: [Ice.maxHostCandidates]IceCandidate = undefined,
    hostCandidateCount: usize = 0,
    mutex: std.Io.Mutex = .init,
    slots: std.ArrayListUnmanaged(Slot) = .empty,
    idToSlot: std.AutoHashMapUnmanaged(PeerId, usize) = .empty,
    addrToSlot: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    ufragToSlot: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    lastAddrKey: ?u64 = null,
    lastAddrSlot: usize = 0,
    lastPeerId: PeerId = 0,
    lastPeerSlot: usize = 0,
    maxPeers: usize = 256,
    activePeerCount: usize = 0,
    unroutedPeerCount: usize = 0,
    nextPeerId: PeerId = 1,
    eventCallback: ?EventCallback = null,
    eventContext: ?*anyopaque = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, config: Config) !WebRtc {
        const socket = try config.bindAddress.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
        });
        errdefer socket.close(io);

        // All peers share this socket, so their UDP bursts can arrive together.
        if (builtin.os.tag == .windows) {
            const win = std.os.windows;
            const result = try io.operate(.{ .device_io_control = .{
                .file = .{ .handle = socket.handle, .flags = .{ .nonblocking = false } },
                .code = win.IOCTL.AFD.SET_INFORMATION,
                .in = std.mem.asBytes(&win.AFD.INFORMATION{
                    .InformationType = .RECEIVE_WINDOW_SIZE,
                    .Information = .{ .Ulong = 1024 * 1024 },
                }),
            } });
            if (result.device_io_control.u.Status != .SUCCESS)
                std.log.debug("UDP receive window: {t}", .{result.device_io_control.u.Status});
        } else if (builtin.os.tag == .linux) {
            const linux = std.os.linux;
            const bufSize: u32 = 1024 * 1024;
            _ = linux.setsockopt(socket.handle, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&bufSize), @sizeOf(u32));
            _ = linux.setsockopt(socket.handle, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&bufSize), @sizeOf(u32));
        }

        var cert = try Certificate.generate(io);
        errdefer cert.deinit();

        var rtc: WebRtc = .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .certificate = cert,
            .maxPeers = config.maxPeers,
            .eventCallback = config.eventCallback,
            .eventContext = config.eventContext,
        };

        const boundPort = rtc.localPort();
        const isLoopbackBind = switch (config.bindAddress) {
            .ip4 => |ip4| ip4.bytes[0] == 127,
            .ip6 => false,
        };
        if (config.advertisedAddress) |advBytes| {
            rtc.hostCandidates[0] = .{
                .foundation = 1,
                .component = 1,
                .priority = IceCandidate.hostPriority(65535),
                .address = .{ .ip4 = .{ .bytes = advBytes, .port = boundPort } },
                .typ = .Host,
            };
            rtc.hostCandidateCount = 1;
        }
        if (isLoopbackBind) {
            if (rtc.hostCandidateCount == 0) {
                rtc.hostCandidates[0] = .{
                    .foundation = 1,
                    .component = 1,
                    .priority = IceCandidate.hostPriority(65535),
                    .address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = boundPort } },
                    .typ = .Host,
                };
                rtc.hostCandidateCount = 1;
            }
        } else {
            var gathered: [Ice.maxHostCandidates]IceCandidate = undefined;
            const gatheredCount = Ice.gatherHostCandidates(socket, boundPort, &gathered);
            for (gathered[0..gatheredCount]) |cand| {
                if (rtc.hostCandidateCount >= Ice.maxHostCandidates) break;
                if (config.advertisedAddress) |advBytes| {
                    if (cand.address == .ip4 and std.mem.eql(u8, &cand.address.ip4.bytes, &advBytes))
                        continue;
                }
                var copy = cand;
                copy.foundation = @intCast(rtc.hostCandidateCount + 1);
                if (rtc.hostCandidateCount > 0 and copy.priority == IceCandidate.hostPriority(65535)) {
                    copy.priority = IceCandidate.hostPriority(@intCast(65535 - rtc.hostCandidateCount));
                }
                rtc.hostCandidates[rtc.hostCandidateCount] = copy;
                rtc.hostCandidateCount += 1;
            }
            if (rtc.hostCandidateCount == 0) {
                rtc.hostCandidates[0] = .{
                    .foundation = 1,
                    .component = 1,
                    .priority = IceCandidate.hostPriority(65535),
                    .address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = boundPort } },
                    .typ = .Host,
                };
                rtc.hostCandidateCount = 1;
            }
        }
        return rtc;
    }

    pub fn deinit(self: *WebRtc) void {
        self.stop();
        if (!self.socketClosed.swap(true, .acq_rel)) {
            self.socket.close(self.io);
        }

        self.mutex.lockUncancelable(self.io);
        for (self.slots.items) |*slot| {
            if (slot.active) {
                slot.peer.deinit();
            }
            self.allocator.destroy(slot.peer);
        }

        self.slots.deinit(self.allocator);
        self.idToSlot.deinit(self.allocator);
        self.addrToSlot.deinit(self.allocator);
        self.ufragToSlot.deinit(self.allocator);
        self.mutex.unlock(self.io);
        self.certificate.deinit();
    }

    pub fn localPort(self: *const WebRtc) u16 {
        return switch (self.socket.address) {
            .ip4 => |ip4| ip4.port,
            .ip6 => |ip6| ip6.port,
        };
    }

    pub fn localCandidates(self: *const WebRtc) []const IceCandidate {
        return self.hostCandidates[0..self.hostCandidateCount];
    }

    pub fn setEventCallback(self: *WebRtc, callback: ?EventCallback, context: ?*anyopaque) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        self.eventCallback = callback;
        self.eventContext = context;
    }

    pub fn createOfferPeer(
        self: *WebRtc,
        offerOut: []u8,
    ) !struct { peerId: PeerId, offer: []const u8 } {
        var entropy: [Peer.initEntropyLen]u8 = undefined;
        try self.io.randomSecure(&entropy);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const slotIdx = try self.acquireSlot(.Client, true, &entropy);
        errdefer self.releaseSlot(slotIdx);

        const slot = &self.slots.items[slotIdx];
        const offer = try slot.peer.createOffer(self.localCandidates(), offerOut);
        return .{ .peerId = slot.id, .offer = offer };
    }

    pub fn acceptOffer(
        self: *WebRtc,
        offerSdp: []const u8,
        answerOut: []u8,
    ) !struct { peerId: PeerId, answer: []const u8 } {
        const parsedOffer = try Sdp.parseOffer(offerSdp);
        var entropy: [Peer.initEntropyLen]u8 = undefined;
        try self.io.randomSecure(&entropy);

        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();
        var peerId: PeerId = 0;
        var answer: []const u8 = &.{};

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slotIdx = try self.acquireSlot(.Server, false, &entropy);
            errdefer self.releaseSlot(slotIdx);

            const slot = &self.slots.items[slotIdx];
            answer = try slot.peer.acceptParsedOffer(parsedOffer, self.localCandidates(), answerOut);
            peerId = slot.id;

            if (slot.peer.ice.pairCount > 0) {
                slot.peer.poll(self.io, self.nowNs(), TxBatch.capture, &txBatch, null, null) catch {};
            }
        }

        txBatch.flush();
        return .{ .peerId = peerId, .answer = answer };
    }

    pub const ExistingAnswer = struct {
        started: bool,
        answer: []const u8,
    };

    pub fn existingAnswer(
        self: *WebRtc,
        peerId: PeerId,
        answerOut: []u8,
    ) !?ExistingAnswer {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const slot = self.findSlotById(peerId) orelse return null;
        if (slot.peer.state == .Closed or slot.peer.state == .Failed) return null;

        const started = slot.peer.ice.state == .Connected or
            slot.peer.ice.lastRecvNs != 0 or
            slot.peer.dtlsStarted or
            slot.peer.sctpStarted or
            slot.peer.state == .Connected;
        if (started) {
            return .{ .started = true, .answer = &.{} };
        }

        const answer = try slot.peer.writeAnswer(self.localCandidates(), answerOut);
        return .{ .started = false, .answer = answer };
    }

    pub fn acceptAnswer(self: *WebRtc, peerId: PeerId, answerSdp: []const u8) !void {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slot = self.findSlotById(peerId) orelse return error.PeerNotFound;
            try slot.peer.acceptAnswer(answerSdp);

            if (slot.peer.ice.pairCount > 0) {
                slot.peer.poll(self.io, self.nowNs(), TxBatch.capture, &txBatch, null, null) catch {};
            }
        }

        txBatch.flush();
    }

    pub fn addRemoteCandidate(self: *WebRtc, peerId: PeerId, candidateLine: []const u8) !void {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slot = self.findSlotById(peerId) orelse return error.PeerNotFound;
            try slot.peer.addRemoteCandidate(candidateLine);
            slot.peer.poll(self.io, self.nowNs(), TxBatch.capture, &txBatch, null, null) catch {};
        }

        txBatch.flush();
    }

    pub fn openDataChannel(self: *WebRtc, peerId: PeerId, config: DataChannelConfig) !u16 {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();
        var streamId: u16 = 0;

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slot = self.findSlotById(peerId) orelse return error.PeerNotFound;
            streamId = try slot.peer.openDataChannel(config, self.nowNs(), TxBatch.capture, &txBatch);
        }

        txBatch.flush();
        return streamId;
    }

    pub fn send(
        self: *WebRtc,
        peerId: PeerId,
        streamId: u16,
        data: []const u8,
        isBinary: bool,
    ) !void {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slot = self.findSlotById(peerId) orelse return error.PeerNotFound;
            try slot.peer.send(streamId, data, isBinary, self.nowNs(), TxBatch.capture, &txBatch);
        }

        txBatch.flush();
    }

    pub fn sendBatch(
        self: *WebRtc,
        peerId: PeerId,
        streamId: u16,
        messages: []const []const u8,
        isBinary: bool,
    ) !usize {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();
        defer txBatch.flush();

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const slot = self.findSlotById(peerId) orelse return error.PeerNotFound;
        return slot.peer.sendBatch(streamId, messages, isBinary, self.nowNs(), TxBatch.capture, &txBatch);
    }

    pub fn closePeer(self: *WebRtc, peerId: PeerId) void {
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slotIdx = self.findSlotIndexById(peerId) orelse return;
            self.slots.items[slotIdx].peer.close(TxBatch.capture, &txBatch);
            self.releaseSlot(slotIdx);
        }

        txBatch.flush();
    }

    pub fn closeAll(self: *WebRtc) void {
        var batch: TxBatch = .{ .rtc = self };
        defer batch.deinit();
        var idx: usize = 0;
        while (true) : (idx += 1) {
            const id, const cb, const ctx = blk: {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);

                if (idx >= self.slots.items.len) return;
                const slot = &self.slots.items[idx];
                if (!slot.active) continue;
                const id = slot.id;
                slot.peer.close(TxBatch.capture, &batch);
                self.releaseSlot(idx);
                break :blk .{ id, self.eventCallback, self.eventContext };
            };

            batch.flush();
            if (cb) |callback| callback(ctx, id, .disconnected);
        }
    }

    pub fn stop(self: *WebRtc) void {
        self.running.store(false, .release);
        self.stopped.set(self.io);
    }

    pub fn run(self: *WebRtc) !void {
        const Result = union(enum) {
            receiver: void,
            timers: void,
            stopped: std.Io.Cancelable!void,
        };

        var selectBuf: [3]Result = undefined;
        var pending = std.Io.Select(Result).init(self.io, &selectBuf);
        defer pending.cancelDiscard();

        try pending.concurrent(.receiver, receiveLoop, .{self});
        try pending.concurrent(.timers, timerLoop, .{self});
        try pending.concurrent(.stopped, std.Io.Event.wait, .{ &self.stopped, self.io });

        switch (try pending.await()) {
            .receiver, .timers, .stopped => {
                self.stop();
            },
        }
    }

    fn receiveLoop(self: *WebRtc) void {
        var recvBuf: [2048]u8 = undefined;
        var eventScratch: [65536]u8 = undefined;
        var txBatch: TxBatch = .{ .rtc = self };
        defer txBatch.deinit();

        while (self.running.load(.acquire)) {
            const msg = self.socket.receive(self.io, &recvBuf) catch |err| {
                if (err == error.Canceled or !self.running.load(.acquire)) return;
                continue;
            };

            const mutableData = recvBuf[0..msg.data.len];
            self.handleDatagram(mutableData, msg.from, &txBatch, &eventScratch);
        }
    }

    fn timerLoop(self: *WebRtc) void {
        while (self.running.load(.acquire)) {
            self.io.sleep(.fromMilliseconds(10), .awake) catch return;
            if (!self.running.load(.acquire)) return;
            const now = self.nowNs();
            var txBatch: TxBatch = .{ .rtc = self };
            defer txBatch.deinit();
            var eventScratch: [2048]u8 = undefined;

            var idx: usize = 0;
            while (true) : (idx += 1) {
                var batch: EventBatch = .{
                    .allocator = self.allocator,
                    .inlineBuf = &eventScratch,
                };
                defer batch.deinit();

                var peerId: PeerId = 0;
                var callback: ?EventCallback = null;
                var cbCtx: ?*anyopaque = null;

                {
                    self.mutex.lockUncancelable(self.io);
                    defer self.mutex.unlock(self.io);

                    if (self.activePeerCount == 0) break;
                    while (idx < self.slots.items.len and !self.slots.items[idx].active) {
                        idx += 1;
                    }
                    if (idx >= self.slots.items.len) break;

                    const slot = &self.slots.items[idx];
                    peerId = slot.id;
                    callback = self.eventCallback;
                    cbCtx = self.eventContext;

                    slot.peer.poll(
                        self.io,
                        now,
                        TxBatch.capture,
                        &txBatch,
                        EventBatch.capture,
                        &batch,
                    ) catch {};

                    if (batch.failed) slot.peer.close(TxBatch.capture, &txBatch);
                    self.syncAddrLocked(idx);
                    if (slot.peer.state == .Closed or slot.peer.state == .Failed) {
                        self.releaseSlot(idx);
                    }
                }

                txBatch.flush();
                batch.flush(callback, cbCtx, peerId);
            }
        }
    }

    fn handleDatagram(
        self: *WebRtc,
        datagram: []u8,
        from: net.IpAddress,
        txBatch: *TxBatch,
        eventScratch: []u8,
    ) void {
        if (datagram.len == 0) return;

        var batch: EventBatch = .{
            .allocator = self.allocator,
            .datagram = datagram,
            .inlineBuf = eventScratch,
        };
        defer batch.deinit();

        var peerId: PeerId = 0;
        var callback: ?EventCallback = null;
        var cbCtx: ?*anyopaque = null;

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const slotIdx = self.routeLocked(datagram, from) orelse return;
            const slot = &self.slots.items[slotIdx];
            peerId = slot.id;
            callback = self.eventCallback;
            cbCtx = self.eventContext;

            const now = self.nowNs();
            slot.peer.onDatagram(
                self.io,
                datagram,
                from,
                now,
                TxBatch.capture,
                txBatch,
                EventBatch.capture,
                &batch,
            ) catch {};

            if (batch.failed) slot.peer.close(TxBatch.capture, txBatch);
            self.syncAddrLocked(slotIdx);
            if (slot.peer.state == .Closed or slot.peer.state == .Failed) {
                self.releaseSlot(slotIdx);
            }
        }

        txBatch.flush();
        batch.flush(callback, cbCtx, peerId);
    }

    fn routeLocked(self: *WebRtc, datagram: []const u8, from: net.IpAddress) ?usize {
        const stun = datagram[0] <= 3;
        if (stun) {
            const pkt = StunPacket.decode(datagram) catch return null;

            switch (pkt.payload) {
                .bindingRequest => |req| if (req.username) |username| {
                    if (ufragFromUsername(username)) |key| {
                        if (self.ufragToSlot.get(key)) |slotIdx| {
                            if (slotIdx < self.slots.items.len) {
                                const slot = &self.slots.items[slotIdx];
                                if (slot.active and slot.peer.ice.matchesUsername(username)) {
                                    return slotIdx;
                                }
                            }
                        }
                    }
                    return null;
                },
                .bindingResponse, .errorResponse => {
                    if (addrKey(from)) |key| {
                        if (self.addrToSlot.get(key)) |slotIdx| {
                            if (slotIdx < self.slots.items.len and self.slots.items[slotIdx].active) {
                                const slot = &self.slots.items[slotIdx];
                                for (slot.peer.ice.pairs[0..slot.peer.ice.pairCount]) |pair| {
                                    if (pair.hasTransaction and std.mem.eql(u8, &pair.transactionId, &pkt.transactionId)) {
                                        return slotIdx;
                                    }
                                }
                            }
                        }
                    }
                    for (self.slots.items, 0..) |*slot, i| {
                        if (!slot.active) continue;
                        for (slot.peer.ice.pairs[0..slot.peer.ice.pairCount]) |pair| {
                            if (pair.hasTransaction and std.mem.eql(u8, &pair.transactionId, &pkt.transactionId)) {
                                return i;
                            }
                        }
                    }
                    return null;
                },
                .bindingIndication => {},
            }
        }

        if (addrKey(from)) |key| {
            if (!stun and self.lastAddrKey == key and self.lastAddrSlot < self.slots.items.len) {
                const slot = &self.slots.items[self.lastAddrSlot];
                if (slot.active and slot.cachedAddrKey == key) return self.lastAddrSlot;
            }

            if (self.addrToSlot.get(key)) |slotIdx| {
                if (slotIdx < self.slots.items.len and self.slots.items[slotIdx].active) {
                    if (!stun) {
                        self.lastAddrKey = key;
                        self.lastAddrSlot = slotIdx;
                    }
                    return slotIdx;
                }
            }
        }

        if (stun or self.unroutedPeerCount == 0) return null;

        for (self.slots.items, 0..) |*slot, i| {
            if (!slot.active or slot.cachedAddrKey != null) continue;
            if (slot.peer.ice.selectedAddress) |selected| {
                if (selected.eql(&from)) return i;
            }
            for (slot.peer.ice.pairs[0..slot.peer.ice.pairCount]) |pair| {
                if (pair.remoteAddress.eql(&from)) return i;
            }
        }
        return null;
    }

    fn syncAddrLocked(self: *WebRtc, slotIdx: usize) void {
        const slot = &self.slots.items[slotIdx];
        const newKey = if (slot.peer.ice.selectedAddress) |addr| addrKey(addr) else null;
        if (slot.cachedAddrKey == newKey) return;

        if (slot.cachedAddrKey) |oldKey| {
            if (self.lastAddrKey == oldKey) self.lastAddrKey = null;
            if (self.addrToSlot.get(oldKey) == slotIdx) {
                _ = self.addrToSlot.remove(oldKey);
            }
            self.unroutedPeerCount += 1;
            slot.cachedAddrKey = null;
        }

        if (newKey) |key| {
            self.addrToSlot.put(self.allocator, key, slotIdx) catch return;
            self.lastAddrKey = key;
            self.lastAddrSlot = slotIdx;
            slot.cachedAddrKey = key;
            self.unroutedPeerCount -= 1;
        }
    }

    fn acquireSlot(
        self: *WebRtc,
        role: @import("./enums/DtlsRole.zig").DtlsRole,
        controlling: bool,
        entropy: *const [Peer.initEntropyLen]u8,
    ) !usize {
        if (!self.running.load(.acquire)) return error.WebRtcStopped;
        if (self.activePeerCount >= self.maxPeers) return error.TooManyPeers;

        for (self.slots.items, 0..) |*slot, i| {
            if (!slot.active) {
                const id = self.nextPeerId;
                try self.idToSlot.put(self.allocator, id, i);
                errdefer _ = self.idToSlot.remove(id);

                slot.peer.init(role, &self.certificate, controlling, entropy);
                errdefer slot.peer.deinit();
                slot.peer.sctp.reasmAllocator = self.allocator;

                const uKey = ufragToKey(slot.peer.ice.localUfrag());
                try self.ufragToSlot.put(self.allocator, uKey, i);

                slot.id = id;
                slot.active = true;
                slot.cachedAddrKey = null;
                slot.ufragKey = uKey;

                self.nextPeerId += 1;
                self.activePeerCount += 1;
                self.unroutedPeerCount += 1;
                return i;
            }
        }

        const peer = try self.allocator.create(Peer);
        errdefer self.allocator.destroy(peer);
        peer.init(role, &self.certificate, controlling, entropy);
        errdefer peer.deinit();
        peer.sctp.reasmAllocator = self.allocator;

        const id = self.nextPeerId;
        const slotIdx = self.slots.items.len;
        try self.idToSlot.put(self.allocator, id, slotIdx);
        errdefer _ = self.idToSlot.remove(id);

        const uKey = ufragToKey(peer.ice.localUfrag());
        try self.ufragToSlot.put(self.allocator, uKey, slotIdx);
        errdefer _ = self.ufragToSlot.remove(uKey);

        try self.slots.append(self.allocator, .{
            .active = true,
            .id = id,
            .peer = peer,
            .cachedAddrKey = null,
            .ufragKey = uKey,
        });
        self.nextPeerId += 1;
        self.activePeerCount += 1;
        self.unroutedPeerCount += 1;
        return slotIdx;
    }

    fn releaseSlot(self: *WebRtc, slotIdx: usize) void {
        if (slotIdx >= self.slots.items.len) return;
        const slot = &self.slots.items[slotIdx];
        if (!slot.active) return;

        if (self.lastPeerId == slot.id) self.lastPeerId = 0;
        _ = self.idToSlot.remove(slot.id);
        if (self.ufragToSlot.get(slot.ufragKey) == slotIdx) {
            _ = self.ufragToSlot.remove(slot.ufragKey);
        }

        if (slot.cachedAddrKey) |key| {
            if (self.lastAddrKey == key) self.lastAddrKey = null;
            if (self.addrToSlot.get(key) == slotIdx) {
                _ = self.addrToSlot.remove(key);
            }
            slot.cachedAddrKey = null;
        } else {
            self.unroutedPeerCount -= 1;
        }

        slot.peer.deinit();
        slot.active = false;
        slot.ufragKey = 0;
        self.activePeerCount -= 1;
    }

    fn findSlotIndexById(self: *WebRtc, peerId: PeerId) ?usize {
        if (peerId != 0 and self.lastPeerId == peerId and self.lastPeerSlot < self.slots.items.len) {
            const slot = &self.slots.items[self.lastPeerSlot];
            if (slot.active and slot.id == peerId) return self.lastPeerSlot;
        }

        const idx = self.idToSlot.get(peerId) orelse return null;
        if (idx >= self.slots.items.len) return null;

        const slot = &self.slots.items[idx];
        if (slot.active and slot.id == peerId) {
            self.lastPeerId = peerId;
            self.lastPeerSlot = idx;
            return idx;
        }
        return null;
    }

    fn findSlotById(self: *WebRtc, peerId: PeerId) ?*Slot {
        const idx = self.findSlotIndexById(peerId) orelse return null;
        return &self.slots.items[idx];
    }

    fn nowNs(self: *const WebRtc) i96 {
        return std.Io.Clock.awake.now(self.io).nanoseconds;
    }

    inline fn addrKey(addr: net.IpAddress) ?u64 {
        return switch (addr) {
            .ip4 => |ip4| (@as(u64, std.mem.readInt(u32, &ip4.bytes, .big)) << 16) | @as(u64, ip4.port),
            .ip6 => null,
        };
    }

    inline fn ufragToKey(ufrag: []const u8) u64 {
        var bytes: [8]u8 = @splat(0);
        const len = @min(ufrag.len, 8);
        @memcpy(bytes[0..len], ufrag[0..len]);
        return std.mem.readInt(u64, &bytes, .little);
    }

    inline fn ufragFromUsername(username: []const u8) ?u64 {
        const colon = std.mem.indexOfScalar(u8, username, ':') orelse return null;
        if (colon == 0 or colon > 8) return null;
        return ufragToKey(username[0..colon]);
    }
};

test "WebRTC over UDP loopback" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const State = struct {
        rtc: *WebRtc = undefined,
        peerId: PeerId = 0,
        connected: std.atomic.Value(bool) = .init(false),
        openedChannels: std.atomic.Value(usize) = .init(0),
        gotEcho: std.atomic.Value(bool) = .init(false),
        echoCount: std.atomic.Value(usize) = .init(0),
        isServer: bool = false,

        fn onEvent(ctx: ?*anyopaque, peerId: PeerId, event: PeerEvent) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.peerId = peerId;
            switch (event) {
                .connected => s.connected.store(true, .release),
                .channelOpen => _ = s.openedChannels.fetchAdd(1, .acq_rel),
                .channelMessage => |m| {
                    if (s.isServer) {
                        // Echo back from inside callback to verify deadlock-free locking!
                        s.rtc.send(peerId, m.channel.streamId, m.data, m.isBinary) catch {};
                        _ = s.echoCount.fetchAdd(1, .acq_rel);
                    } else {
                        if (std.mem.eql(u8, m.data, "ping-reliable") or
                            std.mem.eql(u8, m.data, "ping-second") or
                            std.mem.eql(u8, m.data, "ping-unreliable") or m.data.len == 0)
                        {
                            _ = s.echoCount.fetchAdd(1, .acq_rel);
                            if (s.echoCount.load(.acquire) >= 4) {
                                s.gotEcho.store(true, .release);
                            }
                        }
                    }
                },
                .disconnected => {},
            }
        }
    };

    var serverState: State = .{ .isServer = true };
    var clientState: State = .{ .isServer = false };

    const loopback: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var serverRtc = try WebRtc.init(alloc, io, .{
        .bindAddress = loopback,
        .eventCallback = State.onEvent,
        .eventContext = &serverState,
    });
    defer serverRtc.deinit();
    serverState.rtc = &serverRtc;

    var clientRtc = try WebRtc.init(alloc, io, .{
        .bindAddress = loopback,
        .eventCallback = State.onEvent,
        .eventContext = &clientState,
    });
    defer clientRtc.deinit();
    clientState.rtc = &clientRtc;

    var offerBuf: [2048]u8 = undefined;
    const offerRes = try clientRtc.createOfferPeer(&offerBuf);

    var answerBuf: [2048]u8 = undefined;
    const answerRes = try serverRtc.acceptOffer(offerRes.offer, &answerBuf);
    try clientRtc.acceptAnswer(offerRes.peerId, answerRes.answer);

    const reliableStream = try clientRtc.openDataChannel(offerRes.peerId, .{
        .label = "ReliableDataChannel",
        .channelType = .Reliable,
    });
    const unreliableStream = try clientRtc.openDataChannel(offerRes.peerId, .{
        .label = "UnreliableDataChannel",
        .channelType = .PartialReliableRexmitUnordered,
        .reliabilityParameter = 0,
    });

    const Runner = struct {
        fn runRtc(rtc: *WebRtc) void {
            rtc.run() catch {};
        }
    };

    var serverFuture = try io.concurrent(Runner.runRtc, .{&serverRtc});
    defer {
        serverRtc.stop();
        serverFuture.await(io);
    }
    var clientFuture = try io.concurrent(Runner.runRtc, .{&clientRtc});
    defer {
        clientRtc.stop();
        clientFuture.await(io);
    }

    // Wait up to 3 seconds for ICE + DTLS 1.2 + SCTP + DCEP to open both channels.
    var waits: usize = 0;
    while (waits < 300 and
        (clientState.openedChannels.load(.acquire) < 2 or
            serverState.openedChannels.load(.acquire) < 2)) : (waits += 1)
    {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(clientState.connected.load(.acquire));
    try std.testing.expect(serverState.connected.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), clientState.openedChannels.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), serverState.openedChannels.load(.acquire));

    try std.testing.expectEqual(@as(usize, 3), try clientRtc.sendBatch(
        offerRes.peerId,
        reliableStream,
        &.{ "ping-reliable", "", "ping-second" },
        true,
    ));
    try clientRtc.send(offerRes.peerId, unreliableStream, "ping-unreliable", true);

    waits = 0;
    while (waits < 200 and !clientState.gotEcho.load(.acquire)) : (waits += 1) {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(clientState.gotEcho.load(.acquire));
    try std.testing.expectEqual(@as(usize, 4), serverState.echoCount.load(.acquire));
}

test "WebRTC peer limit" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const loopback: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };

    var rtc = try WebRtc.init(alloc, io, .{
        .bindAddress = loopback,
        .maxPeers = 1,
    });
    defer rtc.deinit();

    var offerBuf1: [2048]u8 = undefined;
    const first = try rtc.createOfferPeer(&offerBuf1);

    var offerBuf2: [2048]u8 = undefined;
    try std.testing.expectError(error.TooManyPeers, rtc.createOfferPeer(&offerBuf2));

    rtc.closePeer(first.peerId);

    const second = try rtc.createOfferPeer(&offerBuf2);
    try std.testing.expect(second.peerId != first.peerId);
}

test "EventBatch copies transient messages" {
    const alloc = std.testing.allocator;
    var datagram = [_]u8{ 1, 2, 3, 4 };
    var external = [_]u8{ 'h', 'e', 'l', 'l', 'o' };

    var batch: EventBatch = .{ .allocator = alloc, .datagram = &datagram };
    defer batch.deinit();

    const ch: DataChannel = .{ .state = .Open };

    EventBatch.capture(&batch, .{
        .channelMessage = .{
            .channel = &ch,
            .data = &external,
            .isBinary = true,
        },
    });

    // Mutate external buffer (simulating SCTP OOO/reasmBuf overwrite or peer release before flush).
    @memset(&external, 'X');

    const Check = struct {
        matched: bool = false,
        disconnected: bool = false,
        fn cb(ctx: ?*anyopaque, _: PeerId, ev: PeerEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (ev) {
                .channelMessage => |m| self.matched = std.mem.eql(u8, m.data, "hello"),
                .disconnected => self.disconnected = true,
                else => {},
            }
        }
    };

    var check: Check = .{};
    batch.flush(Check.cb, &check, 1);
    try std.testing.expect(check.matched);

    while (batch.count < batch.items.len) EventBatch.capture(&batch, .connected);
    EventBatch.capture(&batch, .connected);

    check = .{};
    batch.flush(Check.cb, &check, 1);
    try std.testing.expect(check.disconnected);
    try std.testing.expect(!check.matched);
}
