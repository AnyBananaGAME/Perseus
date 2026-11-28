const std = @import("std");
const Perseus = @import("Perseus");

const log = std.log.scoped(.nethernet);

pub fn main(init: std.process.Init) !void {
    const advertisement: Perseus.Network.NetherNet.ServerAdvertisement = .{
        .name = "Perseus",
        .protocol = 2225,
        .version = "1.26.60",
        .level = "Perseus",
        .maxPlayers = 256,
    };

    var nethernet = try Perseus.Network.NetherNet.NetherNet.init(
        init.io,
        1,
        advertisement,
        init.gpa,
        .{},
    );
    defer nethernet.deinit();

    log.info("Listening on LAN UDP :{d}, {s} TCP :{d}, WebRTC UDP :{d}", .{
        nethernet.lan.localPort(),
        if (nethernet.http.tls) "HTTPS" else "HTTP",
        nethernet.http.localPort(),
        nethernet.webrtc.localPort(),
    });

    nethernet.setDataCallback(onData, null);
    try nethernet.listen();
}

fn onData(
    remoteId: u64,
    connectionId: u64,
    channel: Perseus.Network.NetherNet.NetherNetDataChannel,
    data: []const u8,
    _: ?*anyopaque,
) void {
    log.info("Peer {d} connection {d} {s}: {d} bytes: {x}", .{
        remoteId,
        connectionId,
        @tagName(channel),
        data.len,
        data,
    });
}
