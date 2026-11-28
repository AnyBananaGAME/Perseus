const std = @import("std");

const Certificate = @import("./Types/Certificate.zig").Certificate;
const IceCandidate = @import("./Types/IceCandidate.zig").IceCandidate;
const SdpDescription = @import("./Types/SdpDescription.zig").SdpDescription;
const DtlsRole = @import("./enums/DtlsRole.zig").DtlsRole;

pub const Sdp = struct {
    pub fn parseOffer(sdp: []const u8) !SdpDescription {
        if (!std.mem.startsWith(u8, sdp, "v=0")) return error.InvalidSdp;

        var ufrag: ?[]const u8 = null;
        var pwd: ?[]const u8 = null;
        var fingerprint: ?[32]u8 = null;
        var setup: SdpDescription.Setup = .Actpass;
        var mid: []const u8 = "0";
        var sctpPort: u16 = 5000;
        var maxMessageSize: u32 = 262144;
        var trickle = false;
        var foundApp = false;
        var inApp = false;
        var candidates: [32]IceCandidate = undefined;
        var candidateCount: usize = 0;

        var lines = std.mem.splitScalar(u8, sdp, '\n');
        while (lines.next()) |rawLine| {
            const line = std.mem.trimEnd(u8, rawLine, "\r");
            if (line.len == 0) continue;

            if (std.mem.startsWith(u8, line, "m=")) {
                inApp = std.mem.startsWith(u8, line, "m=application ");
                if (inApp) foundApp = true;
                continue;
            }
            if (!std.mem.startsWith(u8, line, "a=")) continue;

            // Session-level attributes apply before the first m= line.
            if (foundApp and !inApp) continue;
            const attr = line[2..];
            const colon = std.mem.indexOfScalar(u8, attr, ':') orelse continue;
            const name = attr[0..colon];
            const value = std.mem.trim(u8, attr[colon + 1 ..], " \t");

            if (std.mem.eql(u8, name, "ice-ufrag")) {
                ufrag = value;
            } else if (std.mem.eql(u8, name, "ice-pwd")) {
                pwd = value;
            } else if (std.mem.eql(u8, name, "fingerprint")) {
                const sep = std.mem.indexOfScalar(u8, value, ' ') orelse return error.InvalidFingerprint;
                if (std.ascii.eqlIgnoreCase(value[0..sep], "sha-256")) {
                    const hex = std.mem.trim(u8, value[sep + 1 ..], " \t");
                    fingerprint = try Certificate.parseFingerprint(hex);
                }
            } else if (std.mem.eql(u8, name, "setup")) {
                if (std.mem.eql(u8, value, "actpass")) {
                    setup = .Actpass;
                } else if (std.mem.eql(u8, value, "active")) {
                    setup = .Active;
                } else if (std.mem.eql(u8, value, "passive")) {
                    setup = .Passive;
                } else {
                    return error.InvalidSdp;
                }
            } else if (std.mem.eql(u8, name, "mid")) {
                mid = value;
            } else if (std.mem.eql(u8, name, "sctp-port")) {
                sctpPort = std.fmt.parseInt(u16, value, 10) catch {
                    return error.InvalidSdp;
                };
            } else if (std.mem.eql(u8, name, "max-message-size")) {
                maxMessageSize = std.fmt.parseInt(u32, value, 10) catch {
                    return error.InvalidSdp;
                };
            } else if (std.mem.eql(u8, name, "ice-options")) {
                if (std.mem.indexOf(u8, value, "trickle") != null) trickle = true;
            } else if (std.mem.eql(u8, name, "candidate")) {
                if (candidateCount < candidates.len) {
                    if (try IceCandidate.parse(attr)) |candidate| {
                        candidates[candidateCount] = candidate;
                        candidateCount += 1;
                    }
                }
            }
        }

        if (!foundApp) return error.MissingDataChannelMedia;
        const iceUfrag = ufrag orelse return error.MissingIceCredentials;
        const icePwd = pwd orelse return error.MissingIceCredentials;
        if (iceUfrag.len == 0 or icePwd.len == 0) return error.MissingIceCredentials;

        return .{
            .iceUfrag = iceUfrag,
            .icePwd = icePwd,
            .fingerprint = fingerprint orelse return error.MissingFingerprint,
            .setup = setup,
            .mid = mid,
            .sctpPort = sctpPort,
            .maxMessageSize = maxMessageSize,
            .trickle = trickle,
            .candidates = candidates,
            .candidateCount = candidateCount,
        };
    }

    pub fn writeOffer(
        sessionId: u64,
        localUfrag: []const u8,
        localPwd: []const u8,
        fingerprint: []const u8,
        mid: []const u8,
        sctpPort: u16,
        maxMessageSize: u32,
        candidates: []const IceCandidate,
        includeEndOfCandidates: bool,
        output: []u8,
    ) ![]const u8 {
        return writeDescription(
            sessionId,
            localUfrag,
            localPwd,
            fingerprint,
            "actpass",
            mid,
            sctpPort,
            maxMessageSize,
            candidates,
            includeEndOfCandidates,
            output,
        );
    }

    pub fn writeAnswer(
        sessionId: u64,
        localUfrag: []const u8,
        localPwd: []const u8,
        fingerprint: []const u8,
        role: DtlsRole,
        mid: []const u8,
        sctpPort: u16,
        maxMessageSize: u32,
        candidates: []const IceCandidate,
        includeEndOfCandidates: bool,
        output: []u8,
    ) ![]const u8 {
        const setupText = switch (role) {
            .Server => "passive",
            .Client => "active",
        };
        return writeDescription(
            sessionId,
            localUfrag,
            localPwd,
            fingerprint,
            setupText,
            mid,
            sctpPort,
            maxMessageSize,
            candidates,
            includeEndOfCandidates,
            output,
        );
    }

    fn writeDescription(
        sessionId: u64,
        localUfrag: []const u8,
        localPwd: []const u8,
        fingerprint: []const u8,
        setupText: []const u8,
        mid: []const u8,
        sctpPort: u16,
        maxMessageSize: u32,
        candidates: []const IceCandidate,
        includeEndOfCandidates: bool,
        output: []u8,
    ) ![]const u8 {
        var writer: std.Io.Writer = .fixed(output);
        try writer.print(
            "v=0\r\n" ++
                "o=- {d} 2 IN IP4 127.0.0.1\r\n" ++
                "s=-\r\n" ++
                "t=0 0\r\n" ++
                "a=group:BUNDLE {s}\r\n" ++
                "a=msid-semantic: WMS\r\n" ++
                "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
                "c=IN IP4 0.0.0.0\r\n" ++
                "a=ice-ufrag:{s}\r\n" ++
                "a=ice-pwd:{s}\r\n" ++
                "a=ice-options:trickle\r\n" ++
                "a=fingerprint:sha-256 {s}\r\n" ++
                "a=setup:{s}\r\n" ++
                "a=mid:{s}\r\n" ++
                "a=sctp-port:{d}\r\n" ++
                "a=max-message-size:{d}\r\n",
            .{
                sessionId,
                mid,
                localUfrag,
                localPwd,
                fingerprint,
                setupText,
                mid,
                sctpPort,
                maxMessageSize,
            },
        );

        for (candidates) |candidate| {
            try writer.writeAll("a=");
            try candidate.write(&writer);
            try writer.writeAll("\r\n");
        }
        if (includeEndOfCandidates) {
            try writer.writeAll("a=end-of-candidates\r\n");
        }
        return writer.buffered();
    }
};

test "Sdp parses offer and writes valid answer" {
    var cert = try Certificate.generate(std.testing.io);
    defer cert.deinit();

    var offerBuf: [2048]u8 = undefined;
    const candidate = (try IceCandidate.parse(
        "candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host",
    )).?;
    const offer = try Sdp.writeAnswer(
        123456789,
        "ufrag1234",
        "password1234567890abcdef",
        cert.fingerprint(),
        .Server,
        "0",
        5000,
        262144,
        &.{candidate},
        true,
        &offerBuf,
    );

    const parsed = try Sdp.parseOffer(offer);
    try std.testing.expectEqualStrings("ufrag1234", parsed.iceUfrag);
    try std.testing.expectEqualStrings("password1234567890abcdef", parsed.icePwd);
    try std.testing.expectEqualSlices(u8, &cert.digest, &parsed.fingerprint);
    try std.testing.expectEqual(SdpDescription.Setup.Passive, parsed.setup);
    try std.testing.expectEqualStrings("0", parsed.mid);
    try std.testing.expectEqual(@as(u16, 5000), parsed.sctpPort);
    try std.testing.expectEqual(@as(usize, 1), parsed.candidateCount);
}
