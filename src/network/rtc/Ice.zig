const std = @import("std");
const net = std.Io.net;

const IceState = @import("./enums/IceState.zig").IceState;
const IceCandidate = @import("./Types/IceCandidate.zig").IceCandidate;
const IcePair = @import("./Types/IcePair.zig").IcePair;
const StunPacket = @import("./packets/StunPacket.zig").StunPacket;

pub const maxPairs: usize = 32;
const hostLimit: usize = 16;
pub const maxHostCandidates = hostLimit;

const checkPacingNs: i96 = 50 * std.time.ns_per_ms;
const keepaliveIntervalNs: i96 = 5 * std.time.ns_per_s;
const idleTimeoutNs: i96 = 30 * std.time.ns_per_s;
const maxCheckRetries: u8 = 7;

pub const Ice = struct {
    pub const maxHostCandidates: usize = hostLimit;
    pub const gatherHostCandidates = @import("./HostCandidates.zig").gather;

    localUfragBuf: [16]u8 = @splat(0),
    localUfragLen: u8 = 0,
    localPwdBuf: [32]u8 = @splat(0),
    localPwdLen: u8 = 0,
    remoteUfragBuf: [64]u8 = @splat(0),
    remoteUfragLen: u8 = 0,
    remotePwdBuf: [64]u8 = @splat(0),
    remotePwdLen: u8 = 0,
    controlling: bool = false,
    tieBreaker: u64 = 0,
    state: IceState = .New,
    pairs: [maxPairs]IcePair = undefined,
    pairCount: usize = 0,
    selectedAddress: ?net.IpAddress = null,
    nominated: bool = false,
    needNominationSend: bool = false,
    startedNs: i96 = 0,
    lastRecvNs: i96 = 0,
    lastKeepaliveNs: i96 = 0,
    lastCheckPollNs: i96 = 0,

    pub const Outbound = struct {
        data: []u8,
        to: net.IpAddress,
    };

    pub const entropyLen: usize = 40;

    pub fn init(self: *Ice, controlling: bool, entropy: *const [entropyLen]u8) void {
        var ufragBuf: [16]u8 = @splat(0);
        fillToken(ufragBuf[0..8], entropy[0..8]);

        var pwdBuf: [32]u8 = @splat(0);
        fillToken(pwdBuf[0..24], entropy[8..32]);

        self.* = .{
            .localUfragBuf = ufragBuf,
            .localUfragLen = 8,
            .localPwdBuf = pwdBuf,
            .localPwdLen = 24,
            .controlling = controlling,
            .tieBreaker = std.mem.readInt(u64, entropy[32..40], .little),
        };
    }

    pub fn localUfrag(self: *const Ice) []const u8 {
        return self.localUfragBuf[0..self.localUfragLen];
    }

    pub fn localPwd(self: *const Ice) []const u8 {
        return self.localPwdBuf[0..self.localPwdLen];
    }

    pub fn remoteUfrag(self: *const Ice) []const u8 {
        return self.remoteUfragBuf[0..self.remoteUfragLen];
    }

    pub fn remotePwd(self: *const Ice) []const u8 {
        return self.remotePwdBuf[0..self.remotePwdLen];
    }

    pub fn setRemoteCredentials(self: *Ice, ufrag: []const u8, pwd: []const u8) !void {
        if (ufrag.len == 0 or ufrag.len > self.remoteUfragBuf.len or
            pwd.len == 0 or pwd.len > self.remotePwdBuf.len)
            return error.InvalidIceCredentials;

        @memcpy(self.remoteUfragBuf[0..ufrag.len], ufrag);
        self.remoteUfragLen = @intCast(ufrag.len);
        @memcpy(self.remotePwdBuf[0..pwd.len], pwd);
        self.remotePwdLen = @intCast(pwd.len);
        if (self.state == .New) self.state = .Checking;
    }

    pub fn addRemoteCandidate(self: *Ice, candidate: IceCandidate) void {
        if (candidate.address == .ip6) return;
        _ = self.insertPair(candidate.address, candidate.priority);
    }

    pub fn matchesUsername(self: *const Ice, username: []const u8) bool {
        const local = self.localUfrag();
        if (username.len <= local.len or !std.mem.startsWith(u8, username, local))
            return false;
        if (username[local.len] != ':') return false;

        const remote = self.remoteUfrag();
        if (remote.len == 0) return true;
        return std.mem.eql(u8, username[local.len + 1 ..], remote);
    }

    pub fn onStunDatagram(
        self: *Ice,
        datagram: []const u8,
        from: net.IpAddress,
        nowNs: i96,
        responseBuf: []u8,
    ) !?Outbound {
        const packet = try StunPacket.decode(datagram);
        if (self.startedNs == 0) self.startedNs = nowNs;

        switch (packet.payload) {
            .bindingRequest => |req| {
                const username = req.username orelse return null;
                if (!self.matchesUsername(username)) return null;
                if (!packet.verifyIntegrity(self.localPwd())) return null;
                self.lastRecvNs = nowNs;

                if (req.role) |role| {
                    const conflict = switch (role) {
                        .controlling => |tie| self.controlling and self.tieBreaker >= tie,
                        .controlled => |tie| !self.controlling and self.tieBreaker < tie,
                    };
                    if (conflict) {
                        const response: StunPacket = .{
                            .transactionId = packet.transactionId,
                            .payload = .{ .errorResponse = .{ .code = 487, .reason = "Role Conflict" } },
                        };
                        return .{ .data = try response.encode(self.localPwd(), responseBuf), .to = from };
                    }
                    self.controlling = role == .controlled;
                }

                const peerPrio = req.priority orelse IceCandidate.peerReflexivePriority(65535);
                if (self.insertPair(from, peerPrio)) |pair| {
                    if (pair.state == .Waiting) {
                        pair.lastSentNs = 0;
                    }

                    if (req.useCandidate and !self.controlling) {
                        pair.nominated = true;
                        pair.state = .Succeeded;
                        self.nominated = true;
                        self.selectedAddress = from;
                        self.state = .Connected;
                    }
                }

                if (self.selectedAddress == null) {
                    self.selectedAddress = from;
                }
                if (self.state == .New) self.state = .Checking;

                const response: StunPacket = .{
                    .transactionId = packet.transactionId,
                    .payload = .{ .bindingResponse = .{ .mappedAddress = from } },
                };
                return .{ .data = try response.encode(self.localPwd(), responseBuf), .to = from };
            },
            .bindingResponse => {
                if (self.remotePwdLen == 0) return null;
                if (!packet.verifyIntegrity(self.remotePwd())) return null;
                self.lastRecvNs = nowNs;

                const pair = self.findCheck(&packet.transactionId) orelse return null;
                pair.state = .Succeeded;
                pair.hasTransaction = false;

                if (self.controlling and !self.nominated) {
                    pair.nominated = true;
                    self.nominated = true;
                    self.selectedAddress = pair.remoteAddress;
                    self.needNominationSend = true;
                    self.state = .Connected;
                } else if (!self.controlling) {
                    if (self.selectedAddress == null) self.selectedAddress = pair.remoteAddress;
                    if (self.nominated) self.state = .Connected;
                }
                return null;
            },
            .errorResponse => |err| {
                if (self.remotePwdLen == 0) return null;
                if (!packet.verifyIntegrity(self.remotePwd())) return null;

                if (err.code != 487) return null;
                const pair = self.findCheck(&packet.transactionId) orelse return null;
                self.lastRecvNs = nowNs;
                self.controlling = !self.controlling;
                pair.state = .Waiting;
                pair.hasTransaction = false;
                pair.retransmitCount = 0;
                pair.lastSentNs = 0;
                return null;
            },
            .bindingIndication => return null,
        }
    }

    pub fn pollOutbound(self: *Ice, io: std.Io, nowNs: i96, outBuf: []u8) !?Outbound {
        if (self.state == .Failed or self.state == .Closed) return null;
        if (self.remoteUfragLen == 0 or self.remotePwdLen == 0) return null;
        if (self.startedNs == 0) self.startedNs = nowNs;

        const refTime = if (self.lastRecvNs != 0) self.lastRecvNs else self.startedNs;
        if (nowNs - refTime > idleTimeoutNs) {
            self.state = .Failed;
            return null;
        }

        if (self.needNominationSend) {
            self.needNominationSend = false;
            if (self.selectedAddress) |selected| {
                return try self.buildCheck(io, selected, true, outBuf, null);
            }
        }

        if (self.state == .Connected) {
            if (self.selectedAddress) |selected| {
                if (nowNs - self.lastKeepaliveNs >= keepaliveIntervalNs) {
                    self.lastKeepaliveNs = nowNs;
                    return try self.buildCheck(io, selected, self.controlling, outBuf, null);
                }
            }
            return null;
        }

        if (nowNs - self.lastCheckPollNs < checkPacingNs) return null;
        self.lastCheckPollNs = nowNs;

        for (self.pairs[0..self.pairCount]) |*pair| {
            switch (pair.state) {
                .Waiting => {
                    pair.state = .InProgress;
                    pair.retransmitCount = 1;
                    pair.lastSentNs = nowNs;
                    return try self.buildCheck(io, pair.remoteAddress, false, outBuf, pair);
                },
                .InProgress => {
                    const shift: u5 = @intCast(@min(pair.retransmitCount, 4));
                    const backoffNs: i96 = (@as(i96, 100) << shift) * std.time.ns_per_ms;
                    if (nowNs - pair.lastSentNs < backoffNs) continue;

                    if (pair.retransmitCount >= maxCheckRetries) {
                        pair.state = .Failed;
                        continue;
                    }

                    pair.retransmitCount += 1;
                    pair.lastSentNs = nowNs;
                    return try self.buildCheck(io, pair.remoteAddress, false, outBuf, pair);
                },
                .Succeeded, .Failed => {},
            }
        }

        return null;
    }

    pub fn notifyRemoteActive(self: *Ice, from: net.IpAddress, nowNs: i96) void {
        self.lastRecvNs = nowNs;

        if (self.selectedAddress == null) {
            self.selectedAddress = from;
        }
        if (self.state == .Checking) {
            self.state = .Connected;
        }
    }

    fn buildCheck(
        self: *Ice,
        io: std.Io,
        target: net.IpAddress,
        useCandidate: bool,
        outBuf: []u8,
        pair: ?*IcePair,
    ) !Outbound {
        var txId: [12]u8 = undefined;
        try io.randomSecure(&txId);

        if (pair) |p| {
            p.transactionId = txId;
            p.hasTransaction = true;
        }

        var userBuf: [96]u8 = undefined;
        const username = try std.fmt.bufPrint(
            &userBuf,
            "{s}:{s}",
            .{ self.remoteUfrag(), self.localUfrag() },
        );

        const packet: StunPacket = .{
            .transactionId = txId,
            .payload = .{ .bindingRequest = .{
                .username = username,
                .priority = IceCandidate.peerReflexivePriority(65535),
                .role = if (self.controlling) .{ .controlling = self.tieBreaker } else .{ .controlled = self.tieBreaker },
                .useCandidate = useCandidate,
            } },
        };
        const data = try packet.encode(self.remotePwd(), outBuf);
        return .{ .data = data, .to = target };
    }

    fn findCheck(self: *Ice, txId: *const [12]u8) ?*IcePair {
        for (self.pairs[0..self.pairCount]) |*pair| {
            if (pair.hasTransaction and std.mem.eql(u8, &pair.transactionId, txId)) return pair;
        }
        return null;
    }

    fn insertPair(self: *Ice, address: net.IpAddress, remotePrio: u32) ?*IcePair {
        for (self.pairs[0..self.pairCount]) |*pair| {
            if (pair.remoteAddress.eql(&address)) return pair;
        }
        if (self.pairCount >= maxPairs) return null;

        const localPrio = IceCandidate.hostPriority(65535);
        const prio = if (self.controlling)
            IcePair.computePriority(localPrio, remotePrio)
        else
            IcePair.computePriority(remotePrio, localPrio);

        var insertAt = self.pairCount;
        while (insertAt > 0 and self.pairs[insertAt - 1].priority < prio) {
            self.pairs[insertAt] = self.pairs[insertAt - 1];
            insertAt -= 1;
        }

        self.pairs[insertAt] = .{
            .remoteAddress = address,
            .priority = prio,
        };
        self.pairCount += 1;
        return &self.pairs[insertAt];
    }

    fn fillToken(output: []u8, raw: []const u8) void {
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for (output, raw) |*dst, b| {
            dst.* = alphabet[b % alphabet.len];
        }
    }
};

test "ICE checks and nomination" {
    const io = std.testing.io;
    var clientEntropy: [Ice.entropyLen]u8 = undefined;
    var serverEntropy: [Ice.entropyLen]u8 = undefined;
    try io.randomSecure(&clientEntropy);
    try io.randomSecure(&serverEntropy);

    var client: Ice = undefined;
    client.init(true, &clientEntropy);
    var server: Ice = undefined;
    server.init(false, &serverEntropy);

    try client.setRemoteCredentials(server.localUfrag(), server.localPwd());
    try server.setRemoteCredentials(client.localUfrag(), client.localPwd());

    const clientAddr = try net.IpAddress.parse("127.0.0.1", 40001);
    const serverAddr = try net.IpAddress.parse("127.0.0.1", 40002);
    client.addRemoteCandidate(.{
        .foundation = 1,
        .priority = IceCandidate.hostPriority(1),
        .address = serverAddr,
    });
    server.addRemoteCandidate(.{
        .foundation = 1,
        .priority = IceCandidate.hostPriority(1),
        .address = clientAddr,
    });

    var wire: [256]u8 = undefined;
    var respWire: [256]u8 = undefined;
    var nowNs: i96 = 1 * std.time.ns_per_s;

    // Run up to 10 simulated ticks (50ms each) until both agents connect.
    for (0..10) |_| {
        if (try client.pollOutbound(io, nowNs, &wire)) |out| {
            if (try server.onStunDatagram(out.data, clientAddr, nowNs, &respWire)) |resp| {
                _ = try client.onStunDatagram(resp.data, serverAddr, nowNs, &wire);
            }
        }
        if (try server.pollOutbound(io, nowNs, &wire)) |out| {
            if (try client.onStunDatagram(out.data, serverAddr, nowNs, &respWire)) |resp| {
                _ = try server.onStunDatagram(resp.data, clientAddr, nowNs, &wire);
            }
        }
        if (client.state == .Connected and server.state == .Connected) break;
        nowNs += 60 * std.time.ns_per_ms;
    }

    try std.testing.expectEqual(IceState.Connected, client.state);
    try std.testing.expectEqual(IceState.Connected, server.state);
    try std.testing.expect(client.selectedAddress.?.eql(&serverAddr));
    try std.testing.expect(server.selectedAddress.?.eql(&clientAddr));
}

test "ICE rejects invalid role conflicts" {
    const io = std.testing.io;
    var clientEntropy: [Ice.entropyLen]u8 = undefined;
    var serverEntropy: [Ice.entropyLen]u8 = undefined;
    try io.randomSecure(&clientEntropy);
    try io.randomSecure(&serverEntropy);

    var client: Ice = undefined;
    client.init(true, &clientEntropy);
    var server: Ice = undefined;
    server.init(false, &serverEntropy);
    try client.setRemoteCredentials(server.localUfrag(), server.localPwd());

    const serverAddr = try net.IpAddress.parse("127.0.0.1", 40002);
    client.addRemoteCandidate(.{
        .foundation = 1,
        .priority = IceCandidate.hostPriority(1),
        .address = serverAddr,
    });

    var wire: [256]u8 = undefined;
    var respWire: [256]u8 = undefined;
    const t1: i96 = 1 * std.time.ns_per_s;
    const t2: i96 = 2 * std.time.ns_per_s;
    _ = (try client.pollOutbound(io, t1, &wire)).?;
    const txId = client.pairs[0].transactionId;

    const roleConflict = StunPacket.Payload{ .errorResponse = .{ .code = 487, .reason = "Role Conflict" } };

    // Unsigned 487 error with matching txId must be ignored.
    const unsigned487 = try (StunPacket{ .transactionId = txId, .payload = roleConflict }).encode(null, &wire);
    _ = try client.onStunDatagram(unsigned487, serverAddr, t2, &respWire);
    try std.testing.expect(client.controlling);

    // Wrong password 487 error must be ignored.
    const wrongPwd487 = try (StunPacket{ .transactionId = txId, .payload = roleConflict }).encode("wrongPassword1234567890", &wire);
    _ = try client.onStunDatagram(wrongPwd487, serverAddr, t2, &respWire);
    try std.testing.expect(client.controlling);

    // Valid password but wrong transactionId must be ignored.
    var badTx = txId;
    badTx[0] ^= 0xff;
    const badTx487 = try (StunPacket{ .transactionId = badTx, .payload = roleConflict }).encode(server.localPwd(), &wire);
    _ = try client.onStunDatagram(badTx487, serverAddr, t2, &respWire);
    try std.testing.expect(client.controlling);

    // Properly authenticated 487 with matching txId flips role.
    const valid487 = try (StunPacket{ .transactionId = txId, .payload = roleConflict }).encode(server.localPwd(), &wire);
    _ = try client.onStunDatagram(valid487, serverAddr, t2, &respWire);
    try std.testing.expect(!client.controlling);
}
