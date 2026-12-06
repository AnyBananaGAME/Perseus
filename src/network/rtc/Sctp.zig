const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const Packet = @import("./packets/SctpPacket.zig");
const SctpPacket = Packet.SctpPacket;
const DataChunk = @import("./packets/SctpPacket.zig").DataChunk;
const SctpChunkType = @import("./enums/SctpChunkType.zig").SctpChunkType;

const Out = @import("./Types/OutChunk.zig");
const OutChunk = Out.OutChunk;
const BufferedChunk = @import("./Types/BufferedChunk.zig").BufferedChunk;

pub const SctpState = @import("./enums/SctpState.zig").SctpState;
pub const maxChunkPayload = Out.maxChunkPayload;
pub const maxInFlight: usize = 128;
pub const maxInFlightBytes: usize = 128 * 1024;
pub const maxOutOfOrderSlots: usize = 64;
pub const maxStreams: usize = 32;
pub const inlineReassemblySize: usize = 65536;
pub const maxReassemblySize: usize = 262144;

const maxBundledPacketSize = 1180;
const maxBundledDataChunks = 8;
const bundledChunkPayload = maxBundledPacketSize - Packet.commonHeaderLen - Packet.dataHeaderLen - 16;

const congestionMtu: usize = 1220;
const initialCwnd: usize = 10 * congestionMtu;
const maxCwnd: usize = maxInFlightBytes;
const initialRtoNs: i96 = 300 * std.time.ns_per_ms;
const minRtoNs: i96 = 100 * std.time.ns_per_ms;
const maxRtoNs: i96 = 5 * std.time.ns_per_s;
const delayedSackNs: i96 = 10 * std.time.ns_per_ms;
const heartbeatIntervalNs: i96 = 10 * std.time.ns_per_s;
const maxConsecutiveRetransmits: u8 = 10;

pub const SendFn = *const fn (context: ?*anyopaque, packet: []const u8) void;
pub const MessageFn = *const fn (
    context: ?*anyopaque,
    streamId: u16,
    ppid: u32,
    payload: []const u8,
) void;

pub const Sctp = struct {
    state: SctpState = .Closed,
    localPort: u16 = 5000,
    remotePort: u16 = 5000,
    localTag: u32 = 0,
    remoteTag: u32 = 0,
    cookieSecret: [32]u8 = @splat(0),

    nextTsn: u32 = 1,
    nextSendTsn: u32 = 1,
    lastCumAck: u32 = 0,
    cwnd: usize = initialCwnd,
    ssthresh: usize = maxInFlightBytes,
    partialBytesAcked: usize = 0,
    recoveryEnd: ?u32 = null,
    peerWindow: usize = maxInFlightBytes,
    flightBytes: usize = 0,
    abandonedCount: usize = 0,
    retransmitTimerNs: ?i96 = null,
    lastSentNs: ?i96 = null,
    windowProbe: ?u32 = null,
    windowProbeRetries: u8 = 0,
    advancedPeerAckPoint: u32 = 0,
    forwardPacket: [192]u8 = undefined,
    forwardLen: usize = 0,
    forwardSentNs: i96 = 0,
    forwardRetries: u8 = 0,
    outStreamSeq: [maxStreams]u16 = @splat(0),
    inStreamSeq: [maxStreams]u16 = @splat(0),

    // Inbound TSN tracking (128-TSN sliding bitmask).
    hasPeerTsn: bool = false,
    cumTsnAck: u32 = 0,
    recvMask: u128 = 0,
    unackedDataCount: u8 = 0,
    sackDueNs: i96 = 0,
    needSack: bool = false,

    // RTT / RTO estimator.
    rtoNs: i96 = initialRtoNs,
    srttNs: i96 = 0,
    rttvarNs: i96 = 0,
    hasRtt: bool = false,
    lastActivityNs: i96 = 0,
    lastHeartbeatNs: i96 = 0,

    // Client handshake retransmit state.
    handshakeSentNs: i96 = 0,
    handshakeRetries: u8 = 0,
    peerCookieBuf: [256]u8 = undefined,
    peerCookieLen: u16 = 0,

    // Bounded fixed-capacity queues (occupancy tracked by queuedMask / oooMask).
    sendQueue: [maxInFlight]OutChunk = undefined,
    queuedMask: u128 = 0,
    retxMask: u128 = 0,
    gapAckMask: u128 = 0,
    queuedCount: usize = 0,
    queuedBytes: usize = 0,
    oooChunks: [maxOutOfOrderSlots]BufferedChunk = undefined,
    oooMask: u64 = 0,

    // Fragmented message reassembly buffer
    reasmActive: bool = false,
    reasmStreamId: u16 = 0,
    reasmPpid: u32 = 0,
    reasmNextTsn: u32 = 0,
    reasmLen: usize = 0,
    reasmBuf: [inlineReassemblySize]u8 = undefined,
    reasmAllocator: ?std.mem.Allocator = null,
    reasmHeap: ?[]u8 = null,

    pub const entropyLen: usize = 40;

    pub fn init(self: *Sctp, localPort: u16, remotePort: u16, entropy: *const [entropyLen]u8) void {
        var localTag = std.mem.readInt(u32, entropy[0..4], .little);
        if (localTag == 0) localTag = 1;
        const initialTsn = std.mem.readInt(u32, entropy[4..8], .little);

        self.* = .{
            .localPort = localPort,
            .remotePort = remotePort,
            .localTag = localTag,
            .cookieSecret = entropy[8..40].*,
            .nextTsn = initialTsn,
            .nextSendTsn = initialTsn,
            .lastCumAck = initialTsn -% 1,
            .advancedPeerAckPoint = initialTsn -% 1,
        };
    }

    pub fn deinit(self: *Sctp) void {
        self.freeReasmHeap();
        std.crypto.secureZero(u8, &self.cookieSecret);
    }

    fn freeReasmHeap(self: *Sctp) void {
        if (self.reasmHeap) |heap| {
            if (self.reasmAllocator) |alloc| alloc.free(heap);
            self.reasmHeap = null;
        }
    }

    pub fn startConnect(self: *Sctp, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (self.state != .Closed) return;
        self.state = .CookieWait;
        self.handshakeSentNs = nowNs;
        self.handshakeRetries = 0;
        self.lastActivityNs = nowNs;
        try self.sendInit(sendFn, sendCtx);
    }

    pub fn send(
        self: *Sctp,
        streamId: u16,
        ppid: u32,
        payload: []const u8,
        unordered: bool,
        maxRetransmits: ?u16,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !void {
        if (self.state != .Established) return error.SctpNotEstablished;
        if (streamId >= maxStreams) return error.InvalidStreamId;

        try self.queueMessage(streamId, ppid, payload, unordered, maxRetransmits, false);
        try self.flushQueued(nowNs, sendFn, sendCtx);
    }

    pub fn sendBatch(
        self: *Sctp,
        streamId: u16,
        ppid: u32,
        emptyPpid: u32,
        messages: []const []const u8,
        unordered: bool,
        maxRetransmits: ?u16,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
    ) !usize {
        if (self.state != .Established) return error.SctpNotEstablished;
        if (streamId >= maxStreams) return error.InvalidStreamId;

        var accepted: usize = 0;
        for (messages) |message| {
            const payload = if (message.len == 0) &[_]u8{0} else message;
            const messagePpid = if (message.len == 0) emptyPpid else ppid;
            self.queueMessage(streamId, messagePpid, payload, unordered, maxRetransmits, true) catch break;
            accepted += 1;
        }

        try self.flushQueued(nowNs, sendFn, sendCtx);
        return accepted;
    }

    fn queueMessage(
        self: *Sctp,
        streamId: u16,
        ppid: u32,
        payload: []const u8,
        unordered: bool,
        maxRetransmits: ?u16,
        comptime bundle: bool,
    ) error{SendQueueFull}!void {
        const chunkPayloadLimit = if (bundle) bundledChunkPayload else maxChunkPayload;
        const chunksNeeded: usize = if (payload.len == 0) 1 else 1 + (payload.len - 1) / chunkPayloadLimit;
        if (chunksNeeded > maxInFlight - self.queuedCount) return error.SendQueueFull;
        if (self.queuedCount > 0 and self.queuedBytes + payload.len + chunksNeeded * 64 > maxInFlightBytes)
            return error.SendQueueFull;

        for (0..chunksNeeded) |c| {
            const checkIdx: u7 = @truncate(self.nextTsn +% @as(u32, @intCast(c)));
            if ((self.queuedMask & (@as(u128, 1) << checkIdx)) != 0) return error.SendQueueFull;
        }

        const ssn: u16 = if (unordered) 0 else blk: {
            const current = self.outStreamSeq[streamId];
            self.outStreamSeq[streamId] +%= 1;
            break :blk current;
        };

        var offset: usize = 0;
        var chunkIdx: usize = 0;
        while (chunkIdx < chunksNeeded) : (chunkIdx += 1) {
            const chunkLen = @min(payload.len - offset, chunkPayloadLimit);
            var flags: u8 = 0;
            if (unordered) flags |= 0x04;
            if (chunkIdx == 0) flags |= 0x02;
            if (chunkIdx + 1 == chunksNeeded) flags |= 0x01;

            const tsn = self.nextTsn;
            self.nextTsn +%= 1;

            const slotIdx: u7 = @truncate(tsn);
            const slot = &self.sendQueue[slotIdx];
            slot.active = true;
            slot.acked = false;
            slot.abandoned = false;
            slot.flags = flags;
            slot.tsn = tsn;
            slot.streamId = streamId;
            slot.streamSeq = ssn;
            slot.ppid = ppid;
            slot.maxRetransmits = maxRetransmits;
            slot.retransmitCount = 0;
            slot.gapReports = 0;
            slot.fastRetransmitted = false;
            slot.bundled = chunksNeeded == 1 and chunkLen <= bundledChunkPayload;
            slot.inFlight = false;
            slot.wireBytes = @intCast(chunkLen + 64);
            slot.payloadLen = @intCast(chunkLen);
            @memcpy(slot.payload[0..chunkLen], payload[offset..][0..chunkLen]);

            const bit = @as(u128, 1) << slotIdx;
            self.queuedMask |= bit;
            self.retxMask &= ~bit;
            self.gapAckMask &= ~bit;
            self.queuedCount += 1;
            self.queuedBytes += slot.wireBytes;
            offset += chunkLen;
        }
    }

    fn flushQueued(self: *Sctp, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (self.retxMask == 0 and self.nextSendTsn == self.nextTsn) return;

        if (self.flightBytes == 0) {
            if (self.lastSentNs) |lastSent| {
                if (nowNs - lastSent >= self.rtoNs) self.cwnd = @min(initialCwnd, self.cwnd);
            }
        }

        var wire: [1500]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
        var forward = false;

        while (self.retxMask != 0) {
            const base: u7 = @truncate(self.lastCumAck +% 1);
            const delta: u7 = @intCast(@ctz(std.math.rotr(u128, self.retxMask, base)));
            const idx: u7 = base +% delta;
            const bit = @as(u128, 1) << idx;
            const chunk = &self.sendQueue[idx];

            if (!chunk.active or chunk.acked or chunk.abandoned) {
                self.retxMask &= ~bit;
                continue;
            }

            const bytes = chunk.dataBytes();
            if (bytes + self.flightBytes > self.cwnd) break;
            if (bytes + self.flightBytes > self.peerWindow and self.flightBytes != 0) break;

            self.retxMask &= ~bit;

            if (chunk.maxRetransmits) |limit| {
                if (chunk.retransmitCount >= limit) {
                    self.abandon(chunk);
                    forward = true;
                    continue;
                }
            }

            if (chunk.retransmitCount >= maxConsecutiveRetransmits) {
                self.state = .Closed;
                return error.SctpRetransmitLimitExceeded;
            }

            chunk.retransmitCount +|= 1;
            self.markSent(chunk, nowNs);

            builder.reset();
            try builder.appendData(chunk.asDataChunk());
            sendFn(sendCtx, builder.finish());
        }

        if (forward) {
            try self.sendForwardTsn(nowNs, sendFn, sendCtx);
        }

        builder.reset();
        var packetChunks: usize = 0;

        while (self.nextSendTsn != self.nextTsn) {
            const idx: u7 = @truncate(self.nextSendTsn);
            const chunk = &self.sendQueue[idx];
            const bytes = chunk.dataBytes();

            if (bytes + self.flightBytes > self.cwnd) break;
            if (bytes + self.flightBytes > self.peerWindow) {
                if (self.flightBytes != 0 or self.lastCumAck != self.nextSendTsn -% 1) break;
                if (self.lastSentNs) |lastSent| {
                    if (nowNs - lastSent < self.rtoNs) break;
                }
                self.windowProbe = chunk.tsn;
                self.windowProbeRetries = 0;
            }

            if (packetChunks > 0 and (!chunk.bundled or packetChunks == maxBundledDataChunks or
                builder.offset + bytes > maxBundledPacketSize))
            {
                sendFn(sendCtx, builder.finish());
                builder.reset();
                packetChunks = 0;
            }

            if (packetChunks == 0 and (chunk.flags & 0x02) != 0 and
                self.unackedDataCount > 0 and self.hasPeerTsn and self.recvMask == 0)
            {
                try self.appendSack(&builder);
                self.unackedDataCount = 0;
                self.needSack = false;
            }

            try builder.appendData(chunk.asDataChunk());
            self.markSent(chunk, nowNs);
            self.nextSendTsn +%= 1;

            if (chunk.bundled) {
                packetChunks += 1;
            } else {
                sendFn(sendCtx, builder.finish());
                builder.reset();
            }
        }

        if (packetChunks > 0) sendFn(sendCtx, builder.finish());
    }

    pub fn onPacket(
        self: *Sctp,
        bytes: []const u8,
        nowNs: i96,
        sendFn: SendFn,
        sendCtx: ?*anyopaque,
        onMessage: MessageFn,
        msgCtx: ?*anyopaque,
    ) !void {
        var packet = try SctpPacket.decode(bytes);
        self.lastActivityNs = nowNs;

        var receivedData = false;
        var needImmediateSack = false;

        while (try packet.nextChunk()) |chunk| {
            switch (chunk.typ) {
                .Init => {
                    if (packet.verificationTag != 0) continue;
                    try self.handleInit(chunk.value, sendFn, sendCtx);
                },
                .InitAck => {
                    if (self.state != .CookieWait or packet.verificationTag != self.localTag) continue;
                    try self.handleInitAck(chunk.value, nowNs, sendFn, sendCtx);
                },
                .CookieEcho => {
                    if (packet.verificationTag != self.localTag) continue;
                    try self.handleCookieEcho(chunk.value, sendFn, sendCtx);
                },
                .CookieAck => {
                    if (self.state == .CookieEchoed and packet.verificationTag == self.localTag) {
                        self.state = .Established;
                    }
                },
                .Data => {
                    if (self.state != .Established or packet.verificationTag != self.localTag) continue;
                    const data = try chunk.parseData();
                    receivedData = true;
                    const gap = self.handleDataChunk(data, onMessage, msgCtx);
                    if (gap or data.immediateAck()) needImmediateSack = true;
                },
                .Sack => {
                    if (self.state != .Established or packet.verificationTag != self.localTag) continue;
                    try self.handleSack(chunk.value, nowNs, sendFn, sendCtx);
                },
                .ForwardTsn => {
                    if (self.state != .Established or packet.verificationTag != self.localTag) continue;
                    self.handleForwardTsn(chunk.value, onMessage, msgCtx);
                    needImmediateSack = true;
                },
                .Heartbeat => {
                    if (packet.verificationTag != self.localTag) continue;
                    var wire: [1500]u8 = undefined;
                    var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
                    try builder.appendChunk(.HeartbeatAck, 0, chunk.value);
                    sendFn(sendCtx, builder.finish());
                },
                .HeartbeatAck => {},
                .Shutdown => {
                    if (packet.verificationTag != self.localTag) continue;
                    self.state = .Closed;
                    var wire: [64]u8 = undefined;
                    var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
                    try builder.appendChunk(.ShutdownAck, 0, &.{});
                    sendFn(sendCtx, builder.finish());
                },
                .ShutdownAck => {
                    if (packet.verificationTag != self.localTag) continue;
                    self.state = .Closed;
                    var wire: [64]u8 = undefined;
                    var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
                    try builder.appendChunk(.ShutdownComplete, 0, &.{});
                    sendFn(sendCtx, builder.finish());
                },
                .ShutdownComplete, .Abort => {
                    const validTag = packet.verificationTag == self.localTag or
                        ((chunk.flags & 0x01) != 0 and self.remoteTag != 0 and packet.verificationTag == self.remoteTag);
                    if (!validTag) continue;
                    self.state = .Closed;
                    return;
                },
                else => {},
            }
        }

        if (receivedData) {
            self.unackedDataCount +|= 1;
            if (needImmediateSack or self.unackedDataCount >= 2 or self.recvMask != 0) {
                try self.sendSack(sendFn, sendCtx);
                self.unackedDataCount = 0;
                self.needSack = false;
            } else if (!self.needSack) {
                self.needSack = true;
                self.sackDueNs = nowNs + delayedSackNs;
            }
        } else if (needImmediateSack and self.state == .Established) {
            try self.sendSack(sendFn, sendCtx);
            self.unackedDataCount = 0;
            self.needSack = false;
        }
    }

    pub fn poll(self: *Sctp, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (self.state == .CookieWait or self.state == .CookieEchoed) {
            if (nowNs - self.handshakeSentNs >= self.rtoNs) {
                if (self.handshakeRetries >= maxConsecutiveRetransmits) {
                    self.state = .Closed;
                    return error.SctpHandshakeTimedOut;
                }

                self.handshakeRetries += 1;
                self.handshakeSentNs = nowNs;
                if (self.state == .CookieWait) {
                    try self.sendInit(sendFn, sendCtx);
                } else {
                    try self.sendCookieEcho(sendFn, sendCtx);
                }
            }
            return;
        }

        if (self.state != .Established) return;

        if (self.needSack and nowNs >= self.sackDueNs) {
            try self.sendSack(sendFn, sendCtx);
            self.unackedDataCount = 0;
            self.needSack = false;
        }

        var wire: [1500]u8 = undefined;
        var oldest: ?*OutChunk = null;
        var mask = self.queuedMask;

        while (mask != 0) {
            const idx: u7 = @intCast(@ctz(mask));
            mask &= mask - 1;
            const chunk = &self.sendQueue[idx];
            if (chunk.acked or chunk.abandoned or tsnDiff(chunk.tsn, self.nextSendTsn) >= 0) continue;
            if (oldest == null or tsnDiff(chunk.tsn, oldest.?.tsn) < 0) oldest = chunk;
        }

        if (oldest) |chunk| {
            const timerStart = @max(chunk.sentAtNs, self.retransmitTimerNs orelse chunk.sentAtNs);
            if (nowNs - timerStart >= self.rtoNs) {
                self.retransmitTimerNs = nowNs;
                const blockedProbe = self.windowProbe == chunk.tsn and self.peerWindow < chunk.dataBytes();

                if (!blockedProbe) {
                    self.recoveryEnd = null;
                    self.ssthresh = @max(self.cwnd / 2, 4 * congestionMtu);
                    self.cwnd = congestionMtu;
                    self.partialBytesAcked = 0;

                    var markMask = self.queuedMask;
                    while (markMask != 0) {
                        const idx: u7 = @intCast(@ctz(markMask));
                        markMask &= markMask - 1;
                        const c = &self.sendQueue[idx];
                        if (c.acked or c.abandoned or tsnDiff(c.tsn, self.nextSendTsn) >= 0) continue;

                        c.fastRetransmitted = false;
                        c.gapReports = 0;
                        if (c.inFlight) {
                            c.inFlight = false;
                            self.flightBytes -= c.dataBytes();
                        }
                        self.retxMask |= @as(u128, 1) << idx;
                    }
                }

                self.rtoNs = @min(self.rtoNs * 2, maxRtoNs);
                const oldestBit = @as(u128, 1) << @as(u7, @truncate(chunk.tsn));
                self.retxMask &= ~oldestBit;

                if (chunk.maxRetransmits != null and chunk.retransmitCount >= chunk.maxRetransmits.?) {
                    self.abandon(chunk);
                    try self.sendForwardTsn(nowNs, sendFn, sendCtx);
                } else {
                    const retransmits = if (blockedProbe) self.windowProbeRetries else chunk.retransmitCount;
                    if (retransmits >= maxConsecutiveRetransmits) {
                        self.state = .Closed;
                        return error.SctpRetransmitLimitExceeded;
                    }

                    if (blockedProbe) self.windowProbeRetries += 1;
                    if (blockedProbe and chunk.maxRetransmits == null) {
                        chunk.retransmitCount = @max(1, chunk.retransmitCount);
                    } else {
                        chunk.retransmitCount +|= 1;
                    }

                    self.markSent(chunk, nowNs);

                    var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
                    try builder.appendData(chunk.asDataChunk());
                    sendFn(sendCtx, builder.finish());
                }
            }
        }

        if (self.forwardLen != 0 and nowNs - self.forwardSentNs >= self.rtoNs) {
            if (self.forwardRetries >= maxConsecutiveRetransmits) {
                self.state = .Closed;
                return error.SctpRetransmitLimitExceeded;
            }
            self.forwardRetries += 1;
            self.forwardSentNs = nowNs;
            sendFn(sendCtx, self.forwardPacket[0..self.forwardLen]);
        }

        try self.flushQueued(nowNs, sendFn, sendCtx);

        if (self.queuedCount == 0 and nowNs - self.lastActivityNs >= heartbeatIntervalNs and
            nowNs - self.lastHeartbeatNs >= heartbeatIntervalNs)
        {
            self.lastHeartbeatNs = nowNs;
            var hbParam: [12]u8 = undefined;
            std.mem.writeInt(u16, hbParam[0..2], 1, .big);
            std.mem.writeInt(u16, hbParam[2..4], 12, .big);
            std.mem.writeInt(i64, hbParam[4..12], @truncate(nowNs), .big);

            var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
            try builder.appendChunk(.Heartbeat, 0, &hbParam);
            sendFn(sendCtx, builder.finish());
        }
    }

    pub fn shutdown(self: *Sctp, sendFn: SendFn, sendCtx: ?*anyopaque) void {
        if (self.state == .Closed) return;
        const wasEstablished = self.state == .Established;
        self.state = .Closed;
        if (!wasEstablished) return;

        var body: [4]u8 = undefined;
        std.mem.writeInt(u32, &body, self.cumTsnAck, .big);

        var wire: [64]u8 = undefined;
        var builder = SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag) catch return;
        builder.appendChunk(.Shutdown, 0, &body) catch return;
        sendFn(sendCtx, builder.finish());
    }

    fn sendInit(self: *Sctp, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        var initBody: [20]u8 = undefined;
        std.mem.writeInt(u32, initBody[0..4], self.localTag, .big);
        std.mem.writeInt(u32, initBody[4..8], maxReassemblySize * 2, .big);
        std.mem.writeInt(u16, initBody[8..10], maxStreams, .big);
        std.mem.writeInt(u16, initBody[10..12], maxStreams, .big);
        std.mem.writeInt(u32, initBody[12..16], self.nextTsn, .big);
        std.mem.writeInt(u16, initBody[16..18], 0xC000, .big);
        std.mem.writeInt(u16, initBody[18..20], 4, .big);

        var wire: [128]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, 0);
        try builder.appendChunk(.Init, 0, &initBody);
        sendFn(sendCtx, builder.finish());
    }

    fn handleInit(self: *Sctp, value: []const u8, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (value.len < 16) return error.InvalidSctpInit;
        const peerTag = std.mem.readInt(u32, value[0..4], .big);
        if (peerTag == 0) return error.InvalidSctpInit;
        const peerInitialTsn = std.mem.readInt(u32, value[12..16], .big);

        var cookie: [52]u8 = undefined;
        std.mem.writeInt(u32, cookie[0..4], self.localTag, .big);
        std.mem.writeInt(u32, cookie[4..8], peerTag, .big);
        std.mem.writeInt(u32, cookie[8..12], self.nextTsn, .big);
        std.mem.writeInt(u32, cookie[12..16], peerInitialTsn, .big);
        @memcpy(cookie[16..20], value[4..8]);
        HmacSha256.create(cookie[20..52], cookie[0..20], &self.cookieSecret);

        var ackBody: [76]u8 = undefined;
        std.mem.writeInt(u32, ackBody[0..4], self.localTag, .big);
        std.mem.writeInt(u32, ackBody[4..8], maxReassemblySize * 2, .big);
        std.mem.writeInt(u16, ackBody[8..10], maxStreams, .big);
        std.mem.writeInt(u16, ackBody[10..12], maxStreams, .big);
        std.mem.writeInt(u32, ackBody[12..16], self.nextTsn, .big);
        std.mem.writeInt(u16, ackBody[16..18], 0xC000, .big);
        std.mem.writeInt(u16, ackBody[18..20], 4, .big);
        std.mem.writeInt(u16, ackBody[20..22], 0x0007, .big);
        std.mem.writeInt(u16, ackBody[22..24], 4 + cookie.len, .big);
        @memcpy(ackBody[24..76], &cookie);

        var wire: [160]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, peerTag);
        try builder.appendChunk(.InitAck, 0, &ackBody);
        sendFn(sendCtx, builder.finish());
    }

    fn handleInitAck(self: *Sctp, value: []const u8, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (value.len < 16) return error.InvalidSctpInitAck;
        const peerTag = std.mem.readInt(u32, value[0..4], .big);
        if (peerTag == 0) return error.InvalidSctpInitAck;
        const peerInitialTsn = std.mem.readInt(u32, value[12..16], .big);

        var pos: usize = 16;
        var cookie: ?[]const u8 = null;
        while (pos + 4 <= value.len) {
            const pType = std.mem.readInt(u16, value[pos..][0..2], .big);
            const pLen = std.mem.readInt(u16, value[pos + 2 ..][0..2], .big);
            if (pLen < 4 or pos + pLen > value.len) break;

            if (pType == 0x0007) {
                cookie = value[pos + 4 .. pos + pLen];
                break;
            }
            pos += (pLen + 3) & ~@as(usize, 3);
        }

        const cookieBytes = cookie orelse return error.MissingSctpCookie;
        if (cookieBytes.len > self.peerCookieBuf.len) return error.SctpCookieTooLarge;

        self.remoteTag = peerTag;
        self.peerWindow = std.mem.readInt(u32, value[4..8], .big);
        self.ssthresh = self.peerWindow;
        self.cumTsnAck = peerInitialTsn -% 1;
        self.hasPeerTsn = true;
        @memcpy(self.peerCookieBuf[0..cookieBytes.len], cookieBytes);
        self.peerCookieLen = @intCast(cookieBytes.len);
        self.state = .CookieEchoed;
        self.handshakeSentNs = nowNs;
        self.handshakeRetries = 0;

        try self.sendCookieEcho(sendFn, sendCtx);
    }

    fn sendCookieEcho(self: *Sctp, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        var wire: [512]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
        try builder.appendChunk(.CookieEcho, 0, self.peerCookieBuf[0..self.peerCookieLen]);
        sendFn(sendCtx, builder.finish());
    }

    fn handleCookieEcho(self: *Sctp, value: []const u8, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (value.len != 52) return error.InvalidSctpCookie;

        var expectedMac: [32]u8 = undefined;
        HmacSha256.create(&expectedMac, value[0..20], &self.cookieSecret);
        if (!std.crypto.timing_safe.eql([32]u8, expectedMac, value[20..52].*))
            return error.InvalidSctpCookie;

        const cookieLocalTag = std.mem.readInt(u32, value[0..4], .big);
        if (cookieLocalTag != self.localTag) return error.InvalidSctpCookie;

        const peerTag = std.mem.readInt(u32, value[4..8], .big);
        const peerInitialTsn = std.mem.readInt(u32, value[12..16], .big);

        if (self.state != .Established) {
            self.remoteTag = peerTag;
            self.peerWindow = std.mem.readInt(u32, value[16..20], .big);
            self.ssthresh = self.peerWindow;
            self.cumTsnAck = peerInitialTsn -% 1;
            self.hasPeerTsn = true;
            self.state = .Established;
        }

        var wire: [64]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
        try builder.appendChunk(.CookieAck, 0, &.{});
        sendFn(sendCtx, builder.finish());
    }

    fn handleDataChunk(self: *Sctp, data: DataChunk, onMessage: MessageFn, msgCtx: ?*anyopaque) bool {
        if (!self.hasPeerTsn) {
            self.cumTsnAck = data.tsn -% 1;
            self.hasPeerTsn = true;
        }

        const delta = tsnDiff(data.tsn, self.cumTsnAck);
        if (delta <= 0) return true;

        if (delta == 1) {
            self.cumTsnAck +%= 1;
            self.recvMask >>= 1;
            self.deliverInSequenceChunk(data, onMessage, msgCtx);

            while ((self.recvMask & 1) != 0) {
                self.cumTsnAck +%= 1;
                self.recvMask >>= 1;

                if (self.takeBufferedChunk(self.cumTsnAck)) |buffered| {
                    self.deliverInSequenceChunk(.{
                        .flags = buffered.flags,
                        .tsn = buffered.tsn,
                        .streamId = buffered.streamId,
                        .streamSeq = buffered.streamSeq,
                        .ppid = buffered.ppid,
                        .payload = buffered.payload[0..buffered.payloadLen],
                    }, onMessage, msgCtx);
                }
            }

            return self.recvMask != 0;
        }

        const bitIdx: usize = @intCast(delta - 1);
        if (bitIdx >= 128) return true;

        const bit = @as(u128, 1) << @intCast(bitIdx);
        if ((self.recvMask & bit) != 0) return true;

        if (data.unordered() and data.beginning() and data.ending()) {
            self.recvMask |= bit;
            onMessage(msgCtx, data.streamId, data.ppid, data.payload);
            return true;
        }

        if (self.storeOutOfOrderChunk(data)) {
            self.recvMask |= bit;
        }

        return true;
    }

    fn deliverInSequenceChunk(self: *Sctp, data: DataChunk, onMessage: MessageFn, msgCtx: ?*anyopaque) void {
        if (data.beginning() and data.ending()) {
            if (!data.unordered() and data.streamId < maxStreams) {
                self.inStreamSeq[data.streamId] = data.streamSeq +% 1;
            }
            onMessage(msgCtx, data.streamId, data.ppid, data.payload);
            return;
        }

        if (data.beginning()) {
            self.freeReasmHeap();
            if (data.payload.len > self.reasmBuf.len) {
                self.reasmActive = false;
                return;
            }

            self.reasmActive = true;
            self.reasmStreamId = data.streamId;
            self.reasmPpid = data.ppid;
            self.reasmNextTsn = data.tsn +% 1;

            @memcpy(self.reasmBuf[0..data.payload.len], data.payload);
            self.reasmLen = data.payload.len;
            return;
        }

        if (!self.reasmActive or data.streamId != self.reasmStreamId or data.tsn != self.reasmNextTsn) {
            self.freeReasmHeap();
            self.reasmActive = false;
            return;
        }

        const newLen = self.reasmLen + data.payload.len;
        if (newLen > maxReassemblySize) {
            self.freeReasmHeap();
            self.reasmActive = false;
            return;
        }

        if (self.reasmHeap == null and newLen <= self.reasmBuf.len) {
            @memcpy(self.reasmBuf[self.reasmLen..][0..data.payload.len], data.payload);
        } else {
            const heap = self.reasmHeap orelse blk: {
                const alloc = self.reasmAllocator orelse {
                    self.reasmActive = false;
                    return;
                };
                const buf = alloc.alloc(u8, maxReassemblySize) catch {
                    self.reasmActive = false;
                    return;
                };
                @memcpy(buf[0..self.reasmLen], self.reasmBuf[0..self.reasmLen]);
                self.reasmHeap = buf;
                break :blk buf;
            };
            @memcpy(heap[self.reasmLen..][0..data.payload.len], data.payload);
        }

        self.reasmLen = newLen;
        self.reasmNextTsn = data.tsn +% 1;

        if (data.ending()) {
            self.reasmActive = false;
            defer self.freeReasmHeap();
            if (!data.unordered() and data.streamId < maxStreams) {
                self.inStreamSeq[data.streamId] = data.streamSeq +% 1;
            }
            const assembled = if (self.reasmHeap) |heap| heap[0..self.reasmLen] else self.reasmBuf[0..self.reasmLen];
            onMessage(msgCtx, self.reasmStreamId, self.reasmPpid, assembled);
        }
    }

    fn storeOutOfOrderChunk(self: *Sctp, data: DataChunk) bool {
        if (data.payload.len > maxChunkPayload) return false;

        const freeMask = ~self.oooMask;
        if (freeMask == 0) return false;

        const idx: u6 = @intCast(@ctz(freeMask));
        const slot = &self.oooChunks[idx];
        slot.occupied = true;
        slot.flags = data.flags;
        slot.tsn = data.tsn;
        slot.streamId = data.streamId;
        slot.streamSeq = data.streamSeq;
        slot.ppid = data.ppid;
        slot.payloadLen = @intCast(data.payload.len);

        @memcpy(slot.payload[0..data.payload.len], data.payload);
        self.oooMask |= @as(u64, 1) << idx;
        return true;
    }

    fn takeBufferedChunk(self: *Sctp, tsn: u32) ?*BufferedChunk {
        var mask = self.oooMask;
        while (mask != 0) {
            const idx: u6 = @intCast(@ctz(mask));
            mask &= mask - 1;

            const slot = &self.oooChunks[idx];
            if (slot.tsn == tsn) {
                slot.occupied = false;
                self.oooMask &= ~(@as(u64, 1) << idx);
                return slot;
            }
        }
        return null;
    }

    fn sendSack(self: *Sctp, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        var wire: [320]u8 = undefined;
        var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
        try self.appendSack(&builder);
        sendFn(sendCtx, builder.finish());
    }

    fn appendSack(self: *const Sctp, builder: *SctpPacket.Builder) !void {
        var sackBuf: [256]u8 = undefined;
        std.mem.writeInt(u32, sackBuf[0..4], self.cumTsnAck, .big);
        std.mem.writeInt(u32, sackBuf[4..8], maxReassemblySize * 2, .big);

        var gapCount: u16 = 0;
        var pos: usize = 12;
        var mask = self.recvMask;
        var baseOffset: u16 = 1;

        while (mask != 0 and pos + 4 <= sackBuf.len) {
            const leadingZeros: u16 = @intCast(@ctz(mask));
            const startOff: u16 = baseOffset + leadingZeros;
            mask >>= @intCast(leadingZeros);

            const ones: u16 = @intCast(@ctz(~mask));
            const endOff: u16 = startOff + ones - 1;

            std.mem.writeInt(u16, sackBuf[pos..][0..2], startOff, .big);
            std.mem.writeInt(u16, sackBuf[pos + 2 ..][0..2], endOff, .big);
            pos += 4;
            gapCount += 1;

            if (ones >= 128) break;
            mask >>= @intCast(ones);
            baseOffset = endOff + 1;
        }

        std.mem.writeInt(u16, sackBuf[8..10], gapCount, .big);
        std.mem.writeInt(u16, sackBuf[10..12], 0, .big);

        try builder.appendChunk(.Sack, 0, sackBuf[0..pos]);
    }

    fn markSent(self: *Sctp, chunk: *OutChunk, nowNs: i96) void {
        chunk.sentAtNs = nowNs;
        self.lastSentNs = nowNs;
        if (!chunk.inFlight) {
            chunk.inFlight = true;
            self.flightBytes += chunk.dataBytes();
        }
    }

    fn abandon(self: *Sctp, chunk: *OutChunk) void {
        chunk.abandoned = true;
        self.abandonedCount += 1;
        if (self.windowProbe == chunk.tsn) self.windowProbe = null;
        if (chunk.inFlight) {
            chunk.inFlight = false;
            self.flightBytes -= chunk.dataBytes();
        }
    }

    fn handleSack(self: *Sctp, value: []const u8, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (value.len < 12) return error.InvalidSack;

        const cumAck = std.mem.readInt(u32, value[0..4], .big);
        const gapCount = std.mem.readInt(u16, value[8..10], .big);
        if (12 + @as(usize, gapCount) * 4 > value.len) return error.InvalidSack;
        if (tsnDiff(cumAck, self.lastCumAck) < 0 or tsnDiff(cumAck, self.nextSendTsn) >= 0) return;

        var lastGap: u16 = 0;
        for (0..gapCount) |g| {
            const off = 12 + g * 4;
            const start = std.mem.readInt(u16, value[off..][0..2], .big);
            const end = std.mem.readInt(u16, value[off + 2 ..][0..2], .big);
            if (start <= lastGap or end < start or tsnDiff(cumAck +% end, self.nextSendTsn) >= 0) return error.InvalidSack;
            lastGap = end;
        }

        self.peerWindow = std.mem.readInt(u32, value[4..8], .big);
        if (self.windowProbe) |tsn| {
            if (tsnDiff(cumAck, tsn) >= 0) {
                self.windowProbe = null;
            } else if (self.peerWindow < self.sendQueue[@as(u7, @truncate(tsn))].dataBytes()) {
                self.windowProbeRetries = 0;
            }
        }

        const forwardAcknowledged = self.forwardLen != 0 and tsnDiff(cumAck, self.advancedPeerAckPoint) >= 0;
        if (forwardAcknowledged) self.forwardLen = 0;

        const previousFlight = self.flightBytes;
        const prevCumAck = self.lastCumAck;
        const advanced = tsnDiff(cumAck, prevCumAck) > 0;
        self.lastCumAck = cumAck;
        if (advanced) self.retransmitTimerNs = nowNs;

        const recovering = self.recoveryEnd != null;
        if (self.recoveryEnd) |end| {
            if (tsnDiff(cumAck, end) >= 0) self.recoveryEnd = null;
        }

        var newlyAcked: usize = 0;
        var highestNewAck = cumAck;

        if (gapCount == 0 and self.gapAckMask == 0) {
            if (advanced) {
                var tsn = prevCumAck +% 1;
                while (tsnDiff(tsn, cumAck) <= 0) : (tsn +%= 1) {
                    const idx: u7 = @truncate(tsn);
                    const bit = @as(u128, 1) << idx;
                    if ((self.queuedMask & bit) == 0) continue;

                    const chunk = &self.sendQueue[idx];
                    if (tsnDiff(chunk.tsn, self.nextSendTsn) >= 0) break;

                    if (!chunk.acked and !chunk.abandoned) {
                        if (chunk.inFlight) {
                            chunk.inFlight = false;
                            self.flightBytes -= chunk.dataBytes();
                        }
                        newlyAcked += chunk.dataBytes();
                        if (tsnDiff(chunk.tsn, highestNewAck) > 0) highestNewAck = chunk.tsn;
                        if (chunk.retransmitCount == 0) self.updateRtt(nowNs - chunk.sentAtNs);
                    }

                    if (chunk.abandoned) self.abandonedCount -= 1;
                    chunk.acked = true;
                    chunk.active = false;
                    self.queuedMask &= ~bit;
                    self.retxMask &= ~bit;
                    self.queuedCount -= 1;
                    self.queuedBytes -= chunk.wireBytes;
                }
            }
        } else {
            var mask = self.queuedMask;
            while (mask != 0) {
                const idx: u7 = @intCast(@ctz(mask));
                mask &= mask - 1;
                const bit = @as(u128, 1) << idx;
                const chunk = &self.sendQueue[idx];
                if (tsnDiff(chunk.tsn, self.nextSendTsn) >= 0) continue;

                const cumulative = tsnDiff(chunk.tsn, cumAck) <= 0;
                var acknowledged = cumulative;

                if (!cumulative) {
                    const delta = tsnDiff(chunk.tsn, cumAck);
                    for (0..gapCount) |g| {
                        const off = 12 + g * 4;
                        const start = std.mem.readInt(u16, value[off..][0..2], .big);
                        const end = std.mem.readInt(u16, value[off + 2 ..][0..2], .big);
                        if (delta >= start and delta <= end) {
                            acknowledged = true;
                            break;
                        }
                    }
                }

                if (acknowledged and !chunk.acked and !chunk.abandoned) {
                    if (chunk.inFlight) {
                        chunk.inFlight = false;
                        self.flightBytes -= chunk.dataBytes();
                    }
                    self.retxMask &= ~bit;
                    newlyAcked += chunk.dataBytes();
                    if (tsnDiff(chunk.tsn, highestNewAck) > 0) highestNewAck = chunk.tsn;
                    if (chunk.retransmitCount == 0) self.updateRtt(nowNs - chunk.sentAtNs);
                } else if (!acknowledged and chunk.acked and !chunk.abandoned) {
                    self.gapAckMask &= ~bit;
                    if (!chunk.inFlight) {
                        chunk.inFlight = true;
                        self.flightBytes += chunk.dataBytes();
                    }
                    chunk.gapReports = 0;
                }

                chunk.acked = acknowledged;

                if (cumulative) {
                    if (chunk.abandoned) self.abandonedCount -= 1;
                    chunk.active = false;
                    chunk.inFlight = false;
                    self.queuedMask &= ~bit;
                    self.retxMask &= ~bit;
                    self.gapAckMask &= ~bit;
                    self.queuedCount -= 1;
                    self.queuedBytes -= chunk.wireBytes;
                } else if (acknowledged) {
                    self.gapAckMask |= bit;
                }
            }
        }

        if (advanced and !recovering and previousFlight + congestionMtu > self.cwnd) {
            if (self.cwnd <= self.ssthresh) {
                self.cwnd = @min(maxCwnd, self.cwnd + @min(newlyAcked, congestionMtu));
            } else {
                self.partialBytesAcked += newlyAcked;
                if (self.partialBytesAcked >= self.cwnd) {
                    self.partialBytesAcked -= self.cwnd;
                    self.cwnd = @min(maxCwnd, self.cwnd + congestionMtu);
                }
            }
        }

        if (self.flightBytes == 0) self.partialBytesAcked = 0;

        var forward = false;
        if (gapCount != 0) {
            var retransmitted = false;
            var wire: [1500]u8 = undefined;
            var retxScan = self.queuedMask;

            while (retxScan != 0) {
                const idx: u7 = @intCast(@ctz(retxScan));
                retxScan &= retxScan - 1;
                const bit = @as(u128, 1) << idx;
                const chunk = &self.sendQueue[idx];

                if (chunk.acked or chunk.abandoned or chunk.fastRetransmitted) continue;
                if (tsnDiff(chunk.tsn, highestNewAck) >= 0) continue;

                chunk.gapReports +|= 1;
                if (chunk.gapReports < 3) continue;

                if (self.recoveryEnd == null) {
                    self.ssthresh = @max(self.cwnd / 2, 4 * congestionMtu);
                    self.cwnd = @min(self.cwnd, self.ssthresh);
                    self.partialBytesAcked = 0;
                    self.recoveryEnd = self.nextSendTsn -% 1;
                }

                if (chunk.maxRetransmits) |limit| {
                    if (chunk.retransmitCount >= limit) {
                        self.abandon(chunk);
                        self.retxMask &= ~bit;
                        forward = true;
                        continue;
                    }
                }

                if (!retransmitted and chunk.retransmitCount < maxConsecutiveRetransmits) {
                    retransmitted = true;
                    chunk.fastRetransmitted = true;
                    chunk.retransmitCount += 1;
                    self.retxMask &= ~bit;
                    self.markSent(chunk, nowNs);

                    var builder = try SctpPacket.Builder.init(&wire, self.localPort, self.remotePort, self.remoteTag);
                    try builder.appendData(chunk.asDataChunk());
                    sendFn(sendCtx, builder.finish());
                }
            }
        }

        if (forward or advanced) {
            try self.sendForwardTsn(nowNs, sendFn, sendCtx);
        }

        try self.flushQueued(nowNs, sendFn, sendCtx);
    }

    fn sendForwardTsn(self: *Sctp, nowNs: i96, sendFn: SendFn, sendCtx: ?*anyopaque) !void {
        if (self.forwardLen != 0 or self.abandonedCount == 0) return;

        var oldestNeeded: ?u32 = null;
        var oldestAbandoned: ?u32 = null;
        var scanMask = self.queuedMask;

        while (scanMask != 0) {
            const idx: u7 = @intCast(@ctz(scanMask));
            scanMask &= scanMask - 1;
            const chunk = &self.sendQueue[idx];

            if (chunk.abandoned) {
                if (oldestAbandoned == null or tsnDiff(chunk.tsn, oldestAbandoned.?) < 0) {
                    oldestAbandoned = chunk.tsn;
                }
                continue;
            }
            if (chunk.acked) continue;

            if (oldestNeeded == null or tsnDiff(chunk.tsn, oldestNeeded.?) < 0) {
                oldestNeeded = chunk.tsn;
            }
        }

        const newCumTsn = if (oldestNeeded) |oldest| oldest -% 1 else self.nextSendTsn -% 1;
        if (tsnDiff(oldestAbandoned orelse return, newCumTsn) > 0) return;

        var ftsnBuf: [132]u8 = undefined;
        var skipped: [maxStreams]?u16 = @splat(null);
        std.mem.writeInt(u32, ftsnBuf[0..4], newCumTsn, .big);
        var pos: usize = 4;

        var freeMask = self.queuedMask;
        while (freeMask != 0) {
            const idx: u7 = @intCast(@ctz(freeMask));
            freeMask &= freeMask - 1;
            const chunk = &self.sendQueue[idx];
            if (tsnDiff(chunk.tsn, newCumTsn) > 0) continue;

            if (chunk.abandoned and (chunk.flags & 0x04) == 0) {
                const sequence = &skipped[chunk.streamId];
                if (sequence.* == null or @as(i16, @bitCast(chunk.streamSeq -% sequence.*.?)) > 0) {
                    sequence.* = chunk.streamSeq;
                }
            }

            if (chunk.abandoned) self.abandonedCount -= 1;
            chunk.active = false;
            self.queuedMask &= ~(@as(u128, 1) << idx);
            self.queuedCount -= 1;
            self.queuedBytes -|= chunk.wireBytes;
        }

        for (skipped, 0..) |sequence, stream| {
            const ssn = sequence orelse continue;
            std.mem.writeInt(u16, ftsnBuf[pos..][0..2], @intCast(stream), .big);
            std.mem.writeInt(u16, ftsnBuf[pos + 2 ..][0..2], ssn, .big);
            pos += 4;
        }

        var builder = try SctpPacket.Builder.init(&self.forwardPacket, self.localPort, self.remotePort, self.remoteTag);
        try builder.appendChunk(.ForwardTsn, 0, ftsnBuf[0..pos]);
        self.forwardLen = builder.finish().len;
        self.advancedPeerAckPoint = newCumTsn;
        self.forwardSentNs = nowNs;
        self.forwardRetries = 0;
        sendFn(sendCtx, self.forwardPacket[0..self.forwardLen]);
    }

    fn handleForwardTsn(self: *Sctp, value: []const u8, onMessage: MessageFn, msgCtx: ?*anyopaque) void {
        if (value.len < 4 or !self.hasPeerTsn) return;

        const newCumTsn = std.mem.readInt(u32, value[0..4], .big);
        const advance = tsnDiff(newCumTsn, self.cumTsnAck);
        if (advance <= 0) return;

        self.cumTsnAck = newCumTsn;
        if (advance >= 128) {
            self.recvMask = 0;
        } else {
            self.recvMask >>= @intCast(advance);
        }

        if (self.reasmActive and tsnDiff(self.reasmNextTsn, newCumTsn) <= 0) {
            self.reasmActive = false;
        }

        var oooScan = self.oooMask;
        while (oooScan != 0) {
            const idx: u6 = @intCast(@ctz(oooScan));
            oooScan &= oooScan - 1;

            const slot = &self.oooChunks[idx];
            if (tsnDiff(slot.tsn, self.cumTsnAck) <= 0) {
                slot.occupied = false;
                self.oooMask &= ~(@as(u64, 1) << idx);
            }
        }

        while ((self.recvMask & 1) != 0) {
            self.cumTsnAck +%= 1;
            self.recvMask >>= 1;

            if (self.takeBufferedChunk(self.cumTsnAck)) |buffered| {
                self.deliverInSequenceChunk(.{
                    .flags = buffered.flags,
                    .tsn = buffered.tsn,
                    .streamId = buffered.streamId,
                    .streamSeq = buffered.streamSeq,
                    .ppid = buffered.ppid,
                    .payload = buffered.payload[0..buffered.payloadLen],
                }, onMessage, msgCtx);
            }
        }
    }

    fn updateRtt(self: *Sctp, sampleNs: i96) void {
        const clamped = @max(sampleNs, 1 * std.time.ns_per_ms);
        if (!self.hasRtt) {
            self.srttNs = clamped;
            self.rttvarNs = @divTrunc(clamped, 2);
            self.hasRtt = true;
        } else {
            const diff = if (self.srttNs > clamped) self.srttNs - clamped else clamped - self.srttNs;
            self.rttvarNs = @divTrunc(self.rttvarNs * 3 + diff, 4);
            self.srttNs = @divTrunc(self.srttNs * 7 + clamped, 8);
        }

        self.rtoNs = std.math.clamp(self.srttNs + 4 * self.rttvarNs, minRtoNs, maxRtoNs);
    }

    inline fn tsnDiff(a: u32, b: u32) i32 {
        return @bitCast(a -% b);
    }
};

test "SCTP delivery with packet loss" {
    const io = std.testing.io;
    var clientEntropy: [Sctp.entropyLen]u8 = undefined;
    var serverEntropy: [Sctp.entropyLen]u8 = undefined;
    try io.randomSecure(&clientEntropy);
    try io.randomSecure(&serverEntropy);

    var client: Sctp = undefined;
    client.init(5000, 5000, &clientEntropy);
    var server: Sctp = undefined;
    server.init(5000, 5000, &serverEntropy);

    const Harness = struct {
        packets: [32][1500]u8 = undefined,
        lens: [32]usize = @splat(0),
        head: usize = 0,
        tail: usize = 0,
        dropNext: bool = false,
        dropForward: bool = false,
        receivedCount: usize = 0,
        lastLen: usize = 0,
        lastStream: u16 = 0,
        lastPayload: [8192]u8 = undefined,

        fn send(ctx: ?*anyopaque, pkt: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.dropNext) {
                self.dropNext = false;
                return;
            }
            if (self.dropForward and pkt[Packet.commonHeaderLen] == @backingInt(SctpChunkType.ForwardTsn)) {
                self.dropForward = false;
                return;
            }
            const slot = self.tail % self.packets.len;
            @memcpy(self.packets[slot][0..pkt.len], pkt);
            self.lens[slot] = pkt.len;
            self.tail += 1;
        }

        fn onMsg(ctx: ?*anyopaque, streamId: u16, _: u32, payload: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.receivedCount += 1;
            self.lastStream = streamId;
            self.lastLen = payload.len;
            @memcpy(self.lastPayload[0..payload.len], payload);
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

    var c2s: Harness = .{};
    var s2c: Harness = .{};
    var nowNs: i96 = 1 * std.time.ns_per_s;
    var scratch: [1500]u8 = undefined;

    try client.startConnect(nowNs, Harness.send, &c2s);
    for (0..8) |_| {
        while (c2s.pop(&scratch)) |pkt| {
            try server.onPacket(pkt, nowNs, Harness.send, &s2c, Harness.onMsg, &c2s);
        }
        while (s2c.pop(&scratch)) |pkt| {
            try client.onPacket(pkt, nowNs, Harness.send, &c2s, Harness.onMsg, &s2c);
        }
    }
    try std.testing.expectEqual(SctpState.Established, client.state);
    try std.testing.expectEqual(SctpState.Established, server.state);

    var bigMsg: [4096]u8 = undefined;
    for (&bigMsg, 0..) |*b, i| b.* = @truncate(i *% 17 +% 3);

    c2s.dropNext = true;
    try client.send(0, 53, &bigMsg, false, null, nowNs, Harness.send, &c2s);

    for (0..8) |_| {
        while (c2s.pop(&scratch)) |pkt| {
            try server.onPacket(pkt, nowNs, Harness.send, &s2c, Harness.onMsg, &c2s);
        }
        while (s2c.pop(&scratch)) |pkt| {
            try client.onPacket(pkt, nowNs, Harness.send, &c2s, Harness.onMsg, &s2c);
        }
        nowNs += 350 * std.time.ns_per_ms;
        try client.poll(nowNs, Harness.send, &c2s);
        try server.poll(nowNs, Harness.send, &s2c);
    }

    try std.testing.expectEqual(@as(usize, 1), c2s.receivedCount);
    try std.testing.expectEqual(@as(usize, 4096), c2s.lastLen);
    try std.testing.expectEqualSlices(u8, &bigMsg, c2s.lastPayload[0..4096]);

    c2s.dropNext = true;
    c2s.dropForward = true;
    try client.send(2, 53, "dropped-unreliable", true, 0, nowNs, Harness.send, &c2s);
    try client.send(2, 53, "arrived-unreliable", true, 0, nowNs, Harness.send, &c2s);

    for (0..16) |_| {
        while (c2s.pop(&scratch)) |pkt| {
            try server.onPacket(pkt, nowNs, Harness.send, &s2c, Harness.onMsg, &c2s);
        }
        while (s2c.pop(&scratch)) |pkt| {
            try client.onPacket(pkt, nowNs, Harness.send, &c2s, Harness.onMsg, &s2c);
        }
        nowNs += 100 * std.time.ns_per_ms;
        try client.poll(nowNs, Harness.send, &c2s);
    }

    try std.testing.expectEqual(@as(usize, 2), c2s.receivedCount);
    try std.testing.expectEqualStrings("arrived-unreliable", c2s.lastPayload[0..c2s.lastLen]);
    try std.testing.expectEqual(@as(usize, 0), client.queuedCount);
}

test "SCTP batching and queue limits" {
    const Capture = struct {
        bytes: [32][maxBundledPacketSize]u8 = undefined,
        lengths: [32]usize = undefined,
        count: usize = 0,

        fn send(context: ?*anyopaque, bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            @memcpy(self.bytes[self.count][0..bytes.len], bytes);
            self.lengths[self.count] = bytes.len;
            self.count += 1;
        }
    };

    var sent: Capture = .{};
    var entropy: [Sctp.entropyLen]u8 = undefined;
    try std.testing.io.randomSecure(&entropy);
    var sctp: Sctp = undefined;
    sctp.init(5000, 5000, &entropy);
    sctp.state = .Established;
    const firstTsn = sctp.nextTsn;
    const messages = [_][]const u8{ "first", "", "last" };
    try std.testing.expectEqual(messages.len, try sctp.sendBatch(0, 53, 57, &messages, false, null, 0, Capture.send, &sent));
    try std.testing.expectEqual(@as(usize, 1), sent.count);

    var bundled = try SctpPacket.decode(sent.bytes[0][0..sent.lengths[0]]);
    for (messages, 0..) |message, index| {
        const data = try ((try bundled.nextChunk()) orelse return error.MissingDataChunk).parseData();
        try std.testing.expectEqual(firstTsn +% @as(u32, @intCast(index)), data.tsn);
        try std.testing.expectEqual(@as(u16, @intCast(index)), data.streamSeq);
        try std.testing.expect(data.beginning() and data.ending());
        try std.testing.expectEqual(@as(u32, if (message.len == 0) 57 else 53), data.ppid);
        try std.testing.expectEqualSlices(u8, if (message.len == 0) &.{0} else message, data.payload);
    }
    try std.testing.expect((try bundled.nextChunk()) == null);

    const payload: [512]u8 = @splat(0xab);
    const larger = [_][]const u8{ &payload, &payload, &payload };
    try std.testing.expectEqual(larger.len, try sctp.sendBatch(0, 53, 57, &larger, false, null, 0, Capture.send, &sent));
    try std.testing.expectEqual(@as(usize, 3), sent.count);
    for ([_]usize{ 2, 1 }, 1..) |expectedCount, index| {
        var received = try SctpPacket.decode(sent.bytes[index][0..sent.lengths[index]]);
        var count: usize = 0;
        while (try received.nextChunk()) |chunk| : (count += 1) {
            try std.testing.expectEqualSlices(u8, &payload, (try chunk.parseData()).payload);
        }
        try std.testing.expectEqual(expectedCount, count);
    }

    const full: [maxInFlight][]const u8 = @splat("data");
    try std.testing.expectEqual(maxInFlight - messages.len - larger.len, try sctp.sendBatch(0, 53, 57, &full, false, null, 0, Capture.send, &sent));
    try std.testing.expectEqual(maxInFlight, sctp.queuedCount);
    try std.testing.expectEqual(@as(usize, 0), try sctp.sendBatch(0, 53, 57, &messages, false, null, 0, Capture.send, &sent));
}

test "SCTP congestion and retransmission" {
    const Capture = struct {
        packets: usize = 0,
        lastTsn: u32 = 0,

        fn send(context: ?*anyopaque, bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            var packet = SctpPacket.decode(bytes) catch unreachable;
            while (packet.nextChunk() catch unreachable) |chunk| {
                if (chunk.typ == .Data) self.lastTsn = (chunk.parseData() catch unreachable).tsn;
            }
            self.packets += 1;
        }
    };
    var sent: Capture = .{};
    var entropy: [Sctp.entropyLen]u8 = undefined;
    try std.testing.io.randomSecure(&entropy);
    var sctp: Sctp = undefined;
    sctp.init(5000, 5000, &entropy);
    sctp.state = .Established;
    const first = sctp.nextTsn;
    const payload: [maxChunkPayload * 12]u8 = @splat(0xab);
    try sctp.send(0, 53, &payload, false, null, 0, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 10), sent.packets);
    try std.testing.expectEqual(first +% 10, sctp.nextSendTsn);
    try std.testing.expectEqual(first +% 12, sctp.nextTsn);

    var sack: [12]u8 = @splat(0);
    std.mem.writeInt(u32, sack[0..4], first +% 11, .big);
    std.mem.writeInt(u32, sack[4..8], 32 * 1024, .big);
    try sctp.handleSack(&sack, 10 * std.time.ns_per_ms, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 10), sent.packets);

    std.mem.writeInt(u32, sack[0..4], first, .big);
    try sctp.handleSack(&sack, 10 * std.time.ns_per_ms, Capture.send, &sent);
    try std.testing.expect(sctp.cwnd > initialCwnd);
    try std.testing.expectEqual(first +% 12, sctp.nextSendTsn);

    const rto = sctp.rtoNs;
    const now = rto + 10 * std.time.ns_per_ms;
    try sctp.poll(now, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 13), sent.packets);
    try std.testing.expectEqual(first +% 1, sent.lastTsn);
    try std.testing.expectEqual(congestionMtu, sctp.cwnd);
    try std.testing.expectEqual(rto * 2, sctp.rtoNs);
    try sctp.poll(now + 1, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 13), sent.packets);

    std.mem.writeInt(u32, sack[0..4], first +% 11, .big);
    std.mem.writeInt(u32, sack[4..8], 0, .big);
    try sctp.handleSack(&sack, now + 1, Capture.send, &sent);
    try sctp.send(0, 53, "queued", false, null, now + 2, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 13), sent.packets);
    try sctp.poll(now + sctp.rtoNs, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 14), sent.packets);
    try std.testing.expectEqual(first +% 12, sent.lastTsn);
    try sctp.send(0, 53, "still queued", false, null, now + sctp.rtoNs + 1, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 14), sent.packets);
    std.mem.writeInt(u32, sack[4..8], 4096, .big);
    try sctp.handleSack(&sack, now + sctp.rtoNs + 2, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 15), sent.packets);
}

test "SCTP fast recovery after three gap ACKs" {
    const Capture = struct {
        count: usize = 0,

        fn send(context: ?*anyopaque, _: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.count += 1;
        }
    };
    var sent: Capture = .{};
    var entropy: [Sctp.entropyLen]u8 = undefined;
    try std.testing.io.randomSecure(&entropy);
    var sctp: Sctp = undefined;
    sctp.init(5000, 5000, &entropy);
    sctp.state = .Established;
    sctp.cwnd = 10000;
    const first = sctp.nextTsn;
    const payload: [1000]u8 = @splat(0xab);
    const messages: [6][]const u8 = @splat(&payload);
    try std.testing.expectEqual(messages.len, try sctp.sendBatch(0, 53, 57, &messages, false, null, 0, Capture.send, &sent));
    try std.testing.expectEqual(@as(usize, 6), sent.count);

    var sack: [16]u8 = @splat(0);
    std.mem.writeInt(u32, sack[0..4], first -% 1, .big);
    std.mem.writeInt(u32, sack[4..8], 32 * 1024, .big);
    std.mem.writeInt(u16, sack[8..10], 1, .big);
    std.mem.writeInt(u16, sack[12..14], 2, .big);
    std.mem.writeInt(u16, sack[14..16], 2, .big);
    const now = 10 * std.time.ns_per_ms;
    for (0..3) |_| try sctp.handleSack(&sack, now, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 6), sent.count);
    try std.testing.expectEqual(@as(usize, 10000), sctp.cwnd);

    std.mem.writeInt(u16, sack[14..16], 3, .big);
    try sctp.handleSack(&sack, now, Capture.send, &sent);
    std.mem.writeInt(u16, sack[14..16], 4, .big);
    try sctp.handleSack(&sack, now, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 7), sent.count);
    try std.testing.expectEqual(@as(usize, 5000), sctp.cwnd);
    try std.testing.expectEqual(first +% 5, sctp.recoveryEnd.?);

    std.mem.writeInt(u32, sack[0..4], first +% 5, .big);
    std.mem.writeInt(u16, sack[8..10], 0, .big);
    try sctp.handleSack(sack[0..12], now, Capture.send, &sent);
    try std.testing.expectEqual(@as(?u32, null), sctp.recoveryEnd);
    try std.testing.expectEqual(@as(usize, 0), sctp.flightBytes);
}

test "SCTP recovers after retransmit timeout" {
    const Capture = struct {
        tsns: [32]u32 = undefined,
        count: usize = 0,

        fn send(context: ?*anyopaque, bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            var packet = SctpPacket.decode(bytes) catch unreachable;
            while (packet.nextChunk() catch unreachable) |chunk| {
                if (chunk.typ == .Data) {
                    self.tsns[self.count] = (chunk.parseData() catch unreachable).tsn;
                    self.count += 1;
                }
            }
        }
    };
    var sent: Capture = .{};
    var entropy: [Sctp.entropyLen]u8 = undefined;
    try std.testing.io.randomSecure(&entropy);
    var sctp: Sctp = undefined;
    sctp.init(5000, 5000, &entropy);
    sctp.state = .Established;
    sctp.cwnd = 16000;
    const first = sctp.nextTsn;
    const payload: [1000]u8 = @splat(0xcd);
    const messages: [6][]const u8 = @splat(&payload);
    try std.testing.expectEqual(messages.len, try sctp.sendBatch(0, 53, 57, &messages, false, null, 0, Capture.send, &sent));
    try std.testing.expectEqual(@as(usize, 6), sent.count);
    try std.testing.expect(sctp.flightBytes >= 6000);

    const t1 = sctp.rtoNs;
    try sctp.poll(t1, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 7), sent.count);
    try std.testing.expectEqual(first, sent.tsns[6]);
    try std.testing.expectEqual(congestionMtu, sctp.cwnd);
    try std.testing.expect(sctp.flightBytes <= congestionMtu);

    var sack: [12]u8 = @splat(0);
    std.mem.writeInt(u32, sack[0..4], first, .big);
    std.mem.writeInt(u32, sack[4..8], 64 * 1024, .big);
    try sctp.handleSack(&sack, t1 + std.time.ns_per_ms, Capture.send, &sent);
    try std.testing.expect(sent.count >= 9);
    try std.testing.expectEqual(first +% 1, sent.tsns[7]);
    try std.testing.expectEqual(first +% 2, sent.tsns[8]);

    std.mem.writeInt(u32, sack[0..4], first +% 5, .big);
    try sctp.handleSack(&sack, t1 + 2 * std.time.ns_per_ms, Capture.send, &sent);
    try std.testing.expectEqual(@as(usize, 0), sctp.flightBytes);
    try std.testing.expectEqual(@as(usize, 0), sctp.queuedCount);
    try std.testing.expectEqual(@as(u128, 0), sctp.retxMask);
}
