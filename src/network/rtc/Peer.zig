const std = @import("std");
const net = std.Io.net;

const Dtls = @import("./Dtls.zig").Dtls;
const Ice = @import("./Ice.zig").Ice;
const Sctp = @import("./Sctp.zig").Sctp;
const maxSctpStreams = @import("./Sctp.zig").maxStreams;
const Sdp = @import("./Sdp.zig").Sdp;
const Certificate = @import("./Types/Certificate.zig").Certificate;
const DataChannel = @import("./Types/DataChannel.zig").DataChannel;
const DataChannelConfig = @import("./Types/DataChannelConfig.zig").DataChannelConfig;
const IceCandidate = @import("./Types/IceCandidate.zig").IceCandidate;
const SdpDescription = @import("./Types/SdpDescription.zig").SdpDescription;
const DcepOpenPacket = @import("./packets/DcepOpenPacket.zig").DcepOpenPacket;
const ChannelState = @import("./enums/ChannelState.zig").ChannelState;
const ContentType = @import("./enums/ContentType.zig").ContentType;
const DtlsRole = @import("./enums/DtlsRole.zig").DtlsRole;
const PayloadProtocolId = @import("./enums/PayloadProtocolId.zig").PayloadProtocolId;
const PeerState = @import("./enums/PeerState.zig").PeerState;

pub const maxChannels: usize = 16;
pub const defaultSctpPort: u16 = 5000;
pub const defaultMaxMessageSize: u32 = 262144;

pub const Event = union(enum) {
    connected,
    disconnected,
    channelOpen: *const DataChannel,
    channelMessage: struct {
        channel: *const DataChannel,
        data: []const u8,
        isBinary: bool,
    },
};

pub const EventCallback = *const fn (context: ?*anyopaque, event: Event) void;
pub const DatagramSendFn = *const fn (context: ?*anyopaque, to: net.IpAddress, data: []const u8) void;

pub const Peer = struct {
    state: PeerState = .New,
    role: DtlsRole,
    sessionId: u64,
    ice: Ice,
    dtls: Dtls,
    sctp: Sctp,
    channels: [maxChannels]DataChannel = @splat(.{}),
    streamToSlot: [maxSctpStreams]u8 = @splat(noChannelSlot),
    nextStreamId: u16 = 0,
    pendingOpenMask: u16 = 0,
    dtlsStarted: bool = false,
    sctpStarted: bool = false,
    disconnectedNotified: bool = false,
    midBuf: [16]u8 = .{ '0', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    midLen: u8 = 1,
    maxMessageSize: u32 = defaultMaxMessageSize,

    const noChannelSlot: u8 = 0xFF;

    const TxContext = struct {
        peer: *Peer,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
    };

    const DeliverContext = struct {
        peer: *Peer,
        nowNs: i96,
        tx: *TxContext,
        eventCallback: ?EventCallback,
        eventCtx: ?*anyopaque,
    };

    pub const initEntropyLen: usize = 8 + Ice.entropyLen + Dtls.entropyLen + Sctp.entropyLen;

    pub fn init(
        self: *Peer,
        role: DtlsRole,
        certificate: *const Certificate,
        controlling: bool,
        entropy: *const [initEntropyLen]u8,
    ) void {
        self.* = .{
            .role = role,
            .sessionId = std.mem.readInt(u64, entropy[0..8], .little) & 0x7FFF_FFFF_FFFF_FFFF,
            .ice = undefined,
            .dtls = undefined,
            .sctp = undefined,
            .nextStreamId = if (role == .Client) 0 else 1,
        };

        self.ice.init(controlling, entropy[8..48]);
        self.dtls.init(role, certificate, null, entropy[48..80]);
        self.sctp.init(defaultSctpPort, defaultSctpPort, entropy[80..120]);
    }

    pub fn deinit(self: *Peer) void {
        self.dtls.deinit();
        self.sctp.deinit();
    }

    pub fn remoteAddress(self: *const Peer) ?net.IpAddress {
        return self.ice.selectedAddress;
    }

    pub fn createOffer(
        self: *Peer,
        localCandidates: []const IceCandidate,
        output: []u8,
    ) ![]const u8 {
        if (self.state == .New) self.state = .Connecting;
        return Sdp.writeOffer(
            self.sessionId,
            self.ice.localUfrag(),
            self.ice.localPwd(),
            self.dtls.certificate.fingerprint(),
            self.midBuf[0..self.midLen],
            self.sctp.localPort,
            self.maxMessageSize,
            localCandidates,
            true,
            output,
        );
    }

    pub fn acceptOffer(
        self: *Peer,
        offerSdp: []const u8,
        localCandidates: []const IceCandidate,
        answerOut: []u8,
    ) ![]const u8 {
        if (self.dtls.hasExpectedFingerprint) return error.RemoteDescriptionAlreadySet;
        const offer = try Sdp.parseOffer(offerSdp);
        return self.acceptParsedOffer(offer, localCandidates, answerOut);
    }

    pub fn acceptParsedOffer(
        self: *Peer,
        offer: SdpDescription,
        localCandidates: []const IceCandidate,
        answerOut: []u8,
    ) ![]const u8 {
        if (self.dtls.hasExpectedFingerprint) return error.RemoteDescriptionAlreadySet;

        const localRole: DtlsRole = switch (offer.setup) {
            .Passive => .Client,
            .Active, .Actpass => .Server,
        };

        self.applyRemoteDescription(offer, localRole);
        try self.ice.setRemoteCredentials(offer.iceUfrag, offer.icePwd);
        for (offer.candidates[0..offer.candidateCount]) |candidate| {
            self.ice.addRemoteCandidate(candidate);
        }
        if (self.state == .New) self.state = .Connecting;

        return self.writeAnswer(localCandidates, answerOut);
    }

    pub fn writeAnswer(
        self: *const Peer,
        localCandidates: []const IceCandidate,
        answerOut: []u8,
    ) ![]const u8 {
        return Sdp.writeAnswer(
            self.sessionId,
            self.ice.localUfrag(),
            self.ice.localPwd(),
            self.dtls.certificate.fingerprint(),
            self.role,
            self.midBuf[0..self.midLen],
            self.sctp.localPort,
            self.maxMessageSize,
            localCandidates,
            true,
            answerOut,
        );
    }

    pub fn acceptAnswer(self: *Peer, answerSdp: []const u8) !void {
        if (self.dtls.hasExpectedFingerprint) return error.RemoteDescriptionAlreadySet;

        const answer = try Sdp.parseOffer(answerSdp);
        const localRole: DtlsRole = switch (answer.setup) {
            .Active => .Server,
            .Passive, .Actpass => .Client,
        };

        self.applyRemoteDescription(answer, localRole);
        try self.ice.setRemoteCredentials(answer.iceUfrag, answer.icePwd);
        for (answer.candidates[0..answer.candidateCount]) |candidate| {
            self.ice.addRemoteCandidate(candidate);
        }
        if (self.state == .New) self.state = .Connecting;
    }

    pub fn addRemoteCandidate(self: *Peer, candidateLine: []const u8) !void {
        if (try IceCandidate.parse(candidateLine)) |candidate| {
            self.ice.addRemoteCandidate(candidate);
        }
    }

    pub fn openDataChannel(
        self: *Peer,
        config: DataChannelConfig,
        nowNs: i96,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
    ) !u16 {
        if (config.label.len > DataChannel.maxLabelLen) return error.LabelTooLong;
        const slotIdx = self.findFreeChannelSlot() orelse return error.TooManyChannels;

        const streamId = self.nextStreamId;
        if (streamId >= maxSctpStreams) return error.InvalidStreamId;
        self.nextStreamId +%= 2;

        var ch = &self.channels[slotIdx];
        ch.* = .{
            .streamId = streamId,
            .state = .Opening,
            .channelType = config.channelType,
            .reliabilityParameter = config.reliabilityParameter,
            .labelLen = @intCast(config.label.len),
        };
        @memcpy(ch.labelBuf[0..config.label.len], config.label);
        self.streamToSlot[streamId] = @intCast(slotIdx);

        if (self.sctp.state == .Established) {
            var tx: TxContext = .{
                .peer = self,
                .sendDatagram = sendDatagram,
                .sendCtx = sendCtx,
            };
            try self.sendChannelOpen(ch, config.priority, nowNs, &tx);
        } else {
            self.pendingOpenMask |= @as(u16, 1) << @intCast(slotIdx);
        }

        return streamId;
    }

    pub inline fn findChannel(self: *const Peer, streamId: u16) ?*const DataChannel {
        if (streamId < maxSctpStreams) {
            const slotIdx = self.streamToSlot[streamId];
            if (slotIdx != noChannelSlot) {
                const ch = &self.channels[slotIdx];
                if (ch.state != .Closed) return ch;
            }
            return null;
        }
        return null;
    }

    pub fn findChannelByLabel(self: *const Peer, label: []const u8) ?u16 {
        for (&self.channels) |*ch| {
            if (ch.state != .Closed and std.mem.eql(u8, ch.label(), label)) {
                return ch.streamId;
            }
        }
        return null;
    }

    pub fn send(
        self: *Peer,
        streamId: u16,
        data: []const u8,
        isBinary: bool,
        nowNs: i96,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        if (self.sctp.state != .Established) return error.PeerNotConnected;
        const channel = self.findChannel(streamId) orelse return error.ChannelNotFound;
        if (channel.state != .Open and channel.state != .Opening) return error.ChannelClosed;

        var tx: TxContext = .{
            .peer = self,
            .sendDatagram = sendDatagram,
            .sendCtx = sendCtx,
        };

        const zeroByte = [_]u8{0};
        const ppid: PayloadProtocolId = if (data.len == 0)
            (if (isBinary) .BinaryEmpty else .StringEmpty)
        else
            (if (isBinary) .Binary else .String);
        const wirePayload: []const u8 = if (data.len == 0) &zeroByte else data;

        try self.sctp.send(
            streamId,
            @backingInt(ppid),
            wirePayload,
            channel.unordered(),
            channel.maxRetransmits(),
            nowNs,
            sctpSendTrampoline,
            &tx,
        );
    }

    pub fn sendBatch(
        self: *Peer,
        streamId: u16,
        messages: []const []const u8,
        isBinary: bool,
        nowNs: i96,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
    ) !usize {
        if (self.sctp.state != .Established) return error.PeerNotConnected;
        const channel = self.findChannel(streamId) orelse return error.ChannelNotFound;
        if (channel.state != .Open and channel.state != .Opening) return error.ChannelClosed;

        var tx: TxContext = .{ .peer = self, .sendDatagram = sendDatagram, .sendCtx = sendCtx };
        const ppid: PayloadProtocolId = if (isBinary) .Binary else .String;
        const emptyPpid: PayloadProtocolId = if (isBinary) .BinaryEmpty else .StringEmpty;

        return self.sctp.sendBatch(
            streamId,
            @backingInt(ppid),
            @backingInt(emptyPpid),
            messages,
            channel.unordered(),
            channel.maxRetransmits(),
            nowNs,
            sctpSendTrampoline,
            &tx,
        );
    }

    pub fn onDatagram(
        self: *Peer,
        io: std.Io,
        datagram: []u8,
        from: net.IpAddress,
        nowNs: i96,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
        eventCallback: ?EventCallback,
        eventCtx: ?*anyopaque,
    ) !void {
        if (datagram.len == 0 or self.state == .Closed or self.state == .Failed) return;

        var tx: TxContext = .{
            .peer = self,
            .sendDatagram = sendDatagram,
            .sendCtx = sendCtx,
        };

        const first = datagram[0];
        if (self.state == .Connected and first == @backingInt(ContentType.ApplicationData)) {
            const sctpBytes = self.dtls.decrypt(datagram) orelse return;
            self.ice.lastRecvNs = nowNs;

            var deliverCtx: DeliverContext = .{
                .peer = self,
                .nowNs = nowNs,
                .tx = &tx,
                .eventCallback = eventCallback,
                .eventCtx = eventCtx,
            };

            self.sctp.onPacket(
                sctpBytes,
                nowNs,
                sctpSendTrampoline,
                &tx,
                sctpDeliverTrampoline,
                &deliverCtx,
            ) catch return;

            if (self.sctp.state == .Closed) {
                self.markClosed(eventCallback, eventCtx);
            }
            return;
        }

        if (first <= 3) {
            var stunRespBuf: [256]u8 = undefined;
            if (try self.ice.onStunDatagram(datagram, from, nowNs, &stunRespBuf)) |out| {
                sendDatagram(sendCtx, out.to, out.data);
            }

            if (self.ice.needNominationSend) {
                if (try self.ice.pollOutbound(io, nowNs, &stunRespBuf)) |nom| {
                    sendDatagram(sendCtx, nom.to, nom.data);
                }
            }

            try self.advanceTransport(io, nowNs, &tx, eventCallback, eventCtx);
            return;
        }

        if (first >= @backingInt(ContentType.ChangeCipherSpec) and first <= 63) {
            if (!self.dtls.hasExpectedFingerprint) return;

            const wasConnected = self.dtls.state == .Connected;
            const prevMsgSeq = self.dtls.nextRecvMsgSeq;
            const result = self.dtls.onDatagram(
                io,
                datagram,
                from,
                nowNs,
                dtlsSendTrampoline,
                &tx,
            ) catch {
                self.markFailed(eventCallback, eventCtx);
                return;
            };

            const authenticActivity = switch (result) {
                .applicationData => true,
                .closed => true,
                .none => (!wasConnected and self.dtls.state == .Connected) or
                    (!wasConnected and self.ice.selectedAddress != null and
                        (self.dtls.sentServerHello or self.dtls.receivedServerHello) and
                        self.dtls.nextRecvMsgSeq != prevMsgSeq),
            };
            if (authenticActivity) {
                self.ice.notifyRemoteActive(from, nowNs);
            }

            try self.advanceTransport(io, nowNs, &tx, eventCallback, eventCtx);

            switch (result) {
                .none => {},
                .closed => {
                    self.markClosed(eventCallback, eventCtx);
                },
                .applicationData => |sctpBytes| {
                    var deliverCtx: DeliverContext = .{
                        .peer = self,
                        .nowNs = nowNs,
                        .tx = &tx,
                        .eventCallback = eventCallback,
                        .eventCtx = eventCtx,
                    };

                    self.sctp.onPacket(
                        sctpBytes,
                        nowNs,
                        sctpSendTrampoline,
                        &tx,
                        sctpDeliverTrampoline,
                        &deliverCtx,
                    ) catch return;

                    try self.advanceTransport(io, nowNs, &tx, eventCallback, eventCtx);
                },
            }
        }
    }

    pub fn poll(
        self: *Peer,
        io: std.Io,
        nowNs: i96,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
        eventCallback: ?EventCallback,
        eventCtx: ?*anyopaque,
    ) !void {
        if (self.state == .Closed or self.state == .Failed) return;

        var tx: TxContext = .{
            .peer = self,
            .sendDatagram = sendDatagram,
            .sendCtx = sendCtx,
        };

        var stunOutBuf: [256]u8 = undefined;
        var sentCount: usize = 0;
        while (sentCount < 4) : (sentCount += 1) {
            const out = (try self.ice.pollOutbound(io, nowNs, &stunOutBuf)) orelse break;
            sendDatagram(sendCtx, out.to, out.data);
        }

        if (self.ice.state == .Failed) {
            self.markFailed(eventCallback, eventCtx);
            return;
        }

        try self.advanceTransport(io, nowNs, &tx, eventCallback, eventCtx);

        if (self.dtlsStarted and self.dtls.state == .Handshaking) {
            self.dtls.pollRetransmit(nowNs, dtlsSendTrampoline, &tx) catch {
                self.markFailed(eventCallback, eventCtx);
                return;
            };
        }

        if (self.sctpStarted and self.sctp.state != .Closed) {
            self.sctp.poll(nowNs, sctpSendTrampoline, &tx) catch {
                self.markFailed(eventCallback, eventCtx);
                return;
            };
        }

        try self.advanceTransport(io, nowNs, &tx, eventCallback, eventCtx);
    }

    pub fn close(
        self: *Peer,
        sendDatagram: DatagramSendFn,
        sendCtx: ?*anyopaque,
    ) void {
        if (self.state == .Closed) return;

        var tx: TxContext = .{
            .peer = self,
            .sendDatagram = sendDatagram,
            .sendCtx = sendCtx,
        };

        if (self.sctp.state == .Established) {
            self.sctp.shutdown(sctpSendTrampoline, &tx);
        }
        if (self.dtls.state == .Connected or self.dtls.state == .Handshaking) {
            self.dtls.close(dtlsSendTrampoline, &tx);
        }

        self.ice.state = .Closed;
        self.state = .Closed;
    }

    fn applyRemoteDescription(self: *Peer, desc: SdpDescription, localRole: DtlsRole) void {
        self.role = localRole;
        self.dtls.role = localRole;
        self.dtls.expectedFingerprint = desc.fingerprint;
        self.dtls.hasExpectedFingerprint = true;
        self.nextStreamId = if (localRole == .Client) 0 else 1;

        if (self.pendingOpenMask != 0) {
            self.streamToSlot = @splat(noChannelSlot);
            for (&self.channels, 0..) |*ch, idx| {
                const bit = @as(u16, 1) << @intCast(idx);
                if ((self.pendingOpenMask & bit) != 0 and ch.state == .Opening) {
                    ch.streamId = self.nextStreamId;
                    self.nextStreamId +%= 2;
                    if (ch.streamId < maxSctpStreams) {
                        self.streamToSlot[ch.streamId] = @intCast(idx);
                    }
                } else if (ch.state != .Closed and ch.streamId < maxSctpStreams) {
                    self.streamToSlot[ch.streamId] = @intCast(idx);
                }
            }
        }

        self.sctp.remotePort = desc.sctpPort;
        self.maxMessageSize = @min(self.maxMessageSize, desc.maxMessageSize);

        const copyLen = @min(desc.mid.len, self.midBuf.len);
        if (copyLen > 0) {
            @memcpy(self.midBuf[0..copyLen], desc.mid[0..copyLen]);
            self.midLen = @intCast(copyLen);
        }
    }

    fn advanceTransport(
        self: *Peer,
        io: std.Io,
        nowNs: i96,
        tx: *TxContext,
        eventCallback: ?EventCallback,
        eventCtx: ?*anyopaque,
    ) !void {
        if (self.dtls.state == .Failed or self.ice.state == .Failed) {
            self.markFailed(eventCallback, eventCtx);
            return;
        }

        if (self.ice.state == .Connected and self.dtls.hasExpectedFingerprint and !self.dtlsStarted) {
            self.dtlsStarted = true;
            if (self.role == .Client) {
                try self.dtls.startHandshake(io, nowNs, dtlsSendTrampoline, tx);
            }
        }

        if (self.dtls.state == .Connected and !self.sctpStarted) {
            self.sctpStarted = true;
            if (self.role == .Client) {
                try self.sctp.startConnect(nowNs, sctpSendTrampoline, tx);
            }
        }

        if (self.sctp.state == .Established and self.state != .Connected) {
            self.state = .Connected;
            if (eventCallback) |cb| cb(eventCtx, .connected);
            try self.flushPendingChannelOpens(nowNs, tx);
        } else if (self.sctpStarted and self.sctp.state == .Closed and self.state == .Connected) {
            self.markClosed(eventCallback, eventCtx);
        }
    }

    fn flushPendingChannelOpens(self: *Peer, nowNs: i96, tx: *TxContext) !void {
        if (self.pendingOpenMask == 0) return;

        for (&self.channels, 0..) |*ch, idx| {
            const bit = @as(u16, 1) << @intCast(idx);
            if ((self.pendingOpenMask & bit) == 0) continue;

            self.pendingOpenMask &= ~bit;
            if (ch.state == .Opening) {
                try self.sendChannelOpen(ch, 0, nowNs, tx);
            }
        }
    }

    fn sendChannelOpen(
        self: *Peer,
        channel: *const DataChannel,
        priority: u16,
        nowNs: i96,
        tx: *TxContext,
    ) !void {
        var openBuf: [128]u8 = undefined;
        const packet: DcepOpenPacket = .{
            .channelType = channel.channelType,
            .priority = priority,
            .reliabilityParameter = channel.reliabilityParameter,
            .label = channel.label(),
            .protocol = "",
        };

        const encoded = try packet.encode(&openBuf);
        try self.sctp.send(
            channel.streamId,
            @backingInt(PayloadProtocolId.Dcep),
            encoded,
            false,
            null,
            nowNs,
            sctpSendTrampoline,
            tx,
        );
    }

    fn handleSctpMessage(
        self: *Peer,
        streamId: u16,
        ppid: u32,
        payload: []const u8,
        nowNs: i96,
        tx: *TxContext,
        eventCallback: ?EventCallback,
        eventCtx: ?*anyopaque,
    ) void {
        if (ppid == @backingInt(PayloadProtocolId.Dcep)) {
            if (DcepOpenPacket.isOpen(payload)) {
                const open = DcepOpenPacket.decode(payload) catch return;
                const ch = self.upsertChannel(
                    streamId,
                    open.label,
                    open.channelType,
                    open.reliabilityParameter,
                    .Open,
                ) orelse return;

                var ackBuf: [1]u8 = undefined;
                const ack = DcepOpenPacket.encodeAck(&ackBuf);
                self.sctp.send(
                    streamId,
                    @backingInt(PayloadProtocolId.Dcep),
                    ack,
                    false,
                    null,
                    nowNs,
                    sctpSendTrampoline,
                    tx,
                ) catch {};

                if (eventCallback) |cb| cb(eventCtx, .{ .channelOpen = ch });
                return;
            }

            if (DcepOpenPacket.isAck(payload)) {
                for (&self.channels) |*ch| {
                    if (ch.state == .Opening and ch.streamId == streamId) {
                        ch.state = .Open;
                        if (eventCallback) |cb| cb(eventCtx, .{ .channelOpen = ch });
                        break;
                    }
                }
                return;
            }
            return;
        }

        const isBinary = ppid == @backingInt(PayloadProtocolId.Binary) or
            ppid == @backingInt(PayloadProtocolId.BinaryEmpty);
        const isEmpty = ppid == @backingInt(PayloadProtocolId.BinaryEmpty) or
            ppid == @backingInt(PayloadProtocolId.StringEmpty);

        const channel = self.findChannel(streamId) orelse
            self.upsertChannel(streamId, "", .Reliable, 0, .Open) orelse return;

        if (eventCallback) |cb| {
            cb(eventCtx, .{ .channelMessage = .{
                .channel = channel,
                .data = if (isEmpty) &.{} else payload,
                .isBinary = isBinary,
            } });
        }
    }

    fn upsertChannel(
        self: *Peer,
        streamId: u16,
        label: []const u8,
        channelType: @import("./enums/DcepChannelType.zig").DcepChannelType,
        reliabilityParameter: u32,
        state: ChannelState,
    ) ?*DataChannel {
        if (streamId >= maxSctpStreams) return null;

        const existingSlot = self.streamToSlot[streamId];
        if (existingSlot != noChannelSlot) {
            const ch = &self.channels[existingSlot];
            if (ch.state != .Closed) {
                ch.state = state;
                return ch;
            }
        }

        const idx = self.findFreeChannelSlot() orelse return null;
        const copyLen = @min(label.len, DataChannel.maxLabelLen);

        var ch = &self.channels[idx];
        ch.* = .{
            .streamId = streamId,
            .state = state,
            .channelType = channelType,
            .reliabilityParameter = reliabilityParameter,
            .labelLen = @intCast(copyLen),
        };
        @memcpy(ch.labelBuf[0..copyLen], label[0..copyLen]);
        self.streamToSlot[streamId] = @intCast(idx);
        return ch;
    }

    fn findFreeChannelSlot(self: *const Peer) ?usize {
        for (&self.channels, 0..) |*ch, idx| {
            if (ch.state == .Closed) return idx;
        }
        return null;
    }

    fn markFailed(self: *Peer, eventCallback: ?EventCallback, eventCtx: ?*anyopaque) void {
        self.state = .Failed;
        if (!self.disconnectedNotified) {
            self.disconnectedNotified = true;
            if (eventCallback) |cb| cb(eventCtx, .disconnected);
        }
    }

    fn markClosed(self: *Peer, eventCallback: ?EventCallback, eventCtx: ?*anyopaque) void {
        self.state = .Closed;
        if (!self.disconnectedNotified) {
            self.disconnectedNotified = true;
            if (eventCallback) |cb| cb(eventCtx, .disconnected);
        }
    }

    fn dtlsSendTrampoline(context: ?*anyopaque, data: []const u8) void {
        const tx: *TxContext = @ptrCast(@alignCast(context.?));
        const remote = tx.peer.ice.selectedAddress orelse return;
        tx.sendDatagram(tx.sendCtx, remote, data);
    }

    fn sctpSendTrampoline(context: ?*anyopaque, sctpPacket: []const u8) void {
        const tx: *TxContext = @ptrCast(@alignCast(context.?));
        const remote = tx.peer.ice.selectedAddress orelse return;
        var cipherBuf: [1500]u8 = undefined;
        const record = tx.peer.dtls.encrypt(sctpPacket, &cipherBuf) catch return;
        tx.sendDatagram(tx.sendCtx, remote, record);
    }

    fn sctpDeliverTrampoline(context: ?*anyopaque, streamId: u16, ppid: u32, payload: []const u8) void {
        const d: *DeliverContext = @ptrCast(@alignCast(context.?));
        d.peer.handleSctpMessage(streamId, ppid, payload, d.nowNs, d.tx, d.eventCallback, d.eventCtx);
    }
};

test "Peer handshake and data channels" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var clientCert = try Certificate.generate(io);
    defer clientCert.deinit();
    var serverCert = try Certificate.generate(io);
    defer serverCert.deinit();

    const clientAddr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40001 } };
    const serverAddr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40002 } };

    var clientEntropy: [Peer.initEntropyLen]u8 = undefined;
    var serverEntropy: [Peer.initEntropyLen]u8 = undefined;
    try io.randomSecure(&clientEntropy);
    try io.randomSecure(&serverEntropy);

    const clientPeer = try alloc.create(Peer);
    defer alloc.destroy(clientPeer);
    clientPeer.init(.Client, &clientCert, true, &clientEntropy);
    defer clientPeer.deinit();

    const serverPeer = try alloc.create(Peer);
    defer alloc.destroy(serverPeer);
    serverPeer.init(.Server, &serverCert, false, &serverEntropy);
    defer serverPeer.deinit();

    const clientCand: IceCandidate = .{
        .foundation = 1,
        .component = 1,
        .priority = IceCandidate.hostPriority(65535),
        .address = clientAddr,
        .typ = .Host,
    };
    const serverCand: IceCandidate = .{
        .foundation = 1,
        .component = 1,
        .priority = IceCandidate.hostPriority(65535),
        .address = serverAddr,
        .typ = .Host,
    };

    var offerBuf: [2048]u8 = undefined;
    const offer = try clientPeer.createOffer(&.{clientCand}, &offerBuf);

    var answerBuf: [2048]u8 = undefined;
    const answer = try serverPeer.acceptOffer(offer, &.{serverCand}, &answerBuf);
    try clientPeer.acceptAnswer(answer);

    const Queue = struct {
        bufs: [32][1500]u8 = undefined,
        lens: [32]usize = @splat(0),
        head: usize = 0,
        tail: usize = 0,

        fn push(q: *@This(), data: []const u8) void {
            const idx = q.tail % q.bufs.len;
            @memcpy(q.bufs[idx][0..data.len], data);
            q.lens[idx] = data.len;
            q.tail += 1;
        }

        fn sendCb(ctx: ?*anyopaque, _: net.IpAddress, data: []const u8) void {
            const q: *@This() = @ptrCast(@alignCast(ctx.?));
            q.push(data);
        }
    };

    const Recorder = struct {
        connected: bool = false,
        openedCount: usize = 0,
        lastMsgBuf: [256]u8 = undefined,
        lastMsgLen: usize = 0,
        msgCount: usize = 0,

        fn onEvent(ctx: ?*anyopaque, event: Event) void {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (event) {
                .connected => r.connected = true,
                .channelOpen => r.openedCount += 1,
                .channelMessage => |m| {
                    @memcpy(r.lastMsgBuf[0..m.data.len], m.data);
                    r.lastMsgLen = m.data.len;
                    r.msgCount += 1;
                },
                .disconnected => {},
            }
        }
    };

    const toServer = try alloc.create(Queue);
    defer alloc.destroy(toServer);
    toServer.* = .{};
    const toClient = try alloc.create(Queue);
    defer alloc.destroy(toClient);
    toClient.* = .{};

    var clientRec: Recorder = .{};
    var serverRec: Recorder = .{};

    const reliableId = try clientPeer.openDataChannel(.{
        .label = "ReliableDataChannel",
        .channelType = .Reliable,
    }, 100, Queue.sendCb, toServer);
    const unreliableId = try clientPeer.openDataChannel(.{
        .label = "UnreliableDataChannel",
        .channelType = .PartialReliableRexmitUnordered,
        .reliabilityParameter = 0,
    }, 100, Queue.sendCb, toServer);

    var nowNs: i96 = 100 * std.time.ns_per_ms;
    var step: usize = 0;
    while (step < 64 and (clientRec.openedCount < 2 or serverRec.openedCount < 2)) : (step += 1) {
        try clientPeer.poll(io, nowNs, Queue.sendCb, toServer, Recorder.onEvent, &clientRec);
        try serverPeer.poll(io, nowNs, Queue.sendCb, toClient, Recorder.onEvent, &serverRec);

        while (toServer.head < toServer.tail) {
            const idx = toServer.head % toServer.bufs.len;
            toServer.head += 1;
            try serverPeer.onDatagram(
                io,
                toServer.bufs[idx][0..toServer.lens[idx]],
                clientAddr,
                nowNs,
                Queue.sendCb,
                toClient,
                Recorder.onEvent,
                &serverRec,
            );
        }
        while (toClient.head < toClient.tail) {
            const idx = toClient.head % toClient.bufs.len;
            toClient.head += 1;
            try clientPeer.onDatagram(
                io,
                toClient.bufs[idx][0..toClient.lens[idx]],
                serverAddr,
                nowNs,
                Queue.sendCb,
                toServer,
                Recorder.onEvent,
                &clientRec,
            );
        }
        nowNs += 60 * std.time.ns_per_ms;
    }

    try std.testing.expect(clientRec.connected);
    try std.testing.expect(serverRec.connected);
    try std.testing.expectEqual(@as(usize, 2), clientRec.openedCount);
    try std.testing.expectEqual(@as(usize, 2), serverRec.openedCount);
    try std.testing.expectEqual(reliableId, serverPeer.findChannelByLabel("ReliableDataChannel").?);
    try std.testing.expectEqual(unreliableId, serverPeer.findChannelByLabel("UnreliableDataChannel").?);

    // Send bidirectional messages on both channels.
    try clientPeer.send(reliableId, "hello reliable", true, nowNs, Queue.sendCb, toServer);
    while (toServer.head < toServer.tail) {
        const idx = toServer.head % toServer.bufs.len;
        toServer.head += 1;
        try serverPeer.onDatagram(
            io,
            toServer.bufs[idx][0..toServer.lens[idx]],
            clientAddr,
            nowNs,
            Queue.sendCb,
            toClient,
            Recorder.onEvent,
            &serverRec,
        );
    }
    try std.testing.expectEqualStrings("hello reliable", serverRec.lastMsgBuf[0..serverRec.lastMsgLen]);

    try serverPeer.send(unreliableId, "hello unreliable", true, nowNs, Queue.sendCb, toClient);
    while (toClient.head < toClient.tail) {
        const idx = toClient.head % toClient.bufs.len;
        toClient.head += 1;
        try clientPeer.onDatagram(
            io,
            toClient.bufs[idx][0..toClient.lens[idx]],
            serverAddr,
            nowNs,
            Queue.sendCb,
            toServer,
            Recorder.onEvent,
            &clientRec,
        );
    }
    try std.testing.expectEqualStrings("hello unreliable", clientRec.lastMsgBuf[0..clientRec.lastMsgLen]);
}

test "Peer rejects DTLS before SDP answer" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const StunPacket = @import("./packets/StunPacket.zig").StunPacket;

    var offererCert = try Certificate.generate(io);
    defer offererCert.deinit();

    const offererAddr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 42001 } };
    const attackerAddr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 42002 } };

    var offererEntropy: [Peer.initEntropyLen]u8 = undefined;
    try io.randomSecure(&offererEntropy);
    const offerer = try alloc.create(Peer);
    defer alloc.destroy(offerer);
    offerer.init(.Client, &offererCert, true, &offererEntropy);
    defer offerer.deinit();

    const offererCand: IceCandidate = .{
        .foundation = 1,
        .component = 1,
        .priority = IceCandidate.hostPriority(65535),
        .address = offererAddr,
        .typ = .Host,
    };
    var offerBuf: [2048]u8 = undefined;
    const offer = try offerer.createOffer(&.{offererCand}, &offerBuf);
    const parsedOffer = try Sdp.parseOffer(offer);

    const Counter = struct {
        dtlsSent: usize = 0,
        fn send(ctx: ?*anyopaque, _: net.IpAddress, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (data.len > 0 and data[0] >= @backingInt(ContentType.ChangeCipherSpec) and data[0] <= 63) self.dtlsSent += 1;
        }
    };
    var counter: Counter = .{};

    // Attacker sends a valid STUN BindingRequest using offer credentials before acceptAnswer.
    var userBuf: [64]u8 = undefined;
    const username = try std.fmt.bufPrint(&userBuf, "{s}:attacker", .{parsedOffer.iceUfrag});
    var stunBuf: [256]u8 = undefined;
    const stunReqPacket: StunPacket = .{
        .transactionId = @splat(1),
        .payload = .{ .bindingRequest = .{
            .username = username,
            .priority = IceCandidate.hostPriority(1),
            .role = .{ .controlled = 99 },
            .useCandidate = false,
        } },
    };
    const stunReq = try stunReqPacket.encode(parsedOffer.icePwd, &stunBuf);
    try offerer.onDatagram(io, stunReq, attackerAddr, 1000, Counter.send, &counter, null, null);

    // Attacker sends a DTLS record trying to force ICE Connected + unverified DTLS start.
    var fakeDtls = [_]u8{ @backingInt(ContentType.Handshake), 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 };
    try offerer.onDatagram(io, &fakeDtls, attackerAddr, 2000, Counter.send, &counter, null, null);
    try offerer.poll(io, 2000, Counter.send, &counter, null, null);

    try std.testing.expect(!offerer.dtlsStarted);
    try std.testing.expectEqual(@as(usize, 0), counter.dtlsSent);
}
