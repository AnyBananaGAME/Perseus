const IceCandidate = @import("./IceCandidate.zig").IceCandidate;

pub const maxSdpCandidates: usize = 32;

pub const SdpDescription = struct {
    pub const Setup = enum {
        Actpass,
        Active,
        Passive,
    };

    iceUfrag: []const u8,
    icePwd: []const u8,
    fingerprint: [32]u8,
    setup: Setup,
    mid: []const u8,
    sctpPort: u16,
    maxMessageSize: u32,
    trickle: bool,
    candidates: [maxSdpCandidates]IceCandidate,
    candidateCount: usize,
};
