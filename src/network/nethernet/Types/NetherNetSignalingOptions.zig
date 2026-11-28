const std = @import("std");

pub const NetherNetSignalingOptions = struct {
    tls: bool = true,
    tlsCertificatePath: ?[]const u8 = null,
    tlsPrivateKeyPath: ?[]const u8 = null,
    lanAddress: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 7551 } },
    httpAddress: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 19132 } },
    rtcAddress: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
    advertisedAddress: ?[4]u8 = null,
    maxPeers: usize = 256,
    ephemeralIdentity: bool = false,
    identityKeyPath: []const u8 = ".nethernet/nethernet.key",
};
