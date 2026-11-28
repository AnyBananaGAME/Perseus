const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;

const IceCandidate = @import("./Types/IceCandidate.zig").IceCandidate;

pub fn gather(socket: net.Socket, port: u16, output: []IceCandidate) usize {
    var count: usize = 0;
    var loopback = false;

    if (builtin.os.tag == .windows) {
        count = gatherWindowsIpv4(socket, port, output, &loopback);
    } else if (builtin.os.tag == .linux) {
        count = gatherLinuxIpv4(port, output, &loopback);
    }

    if (!loopback and count < output.len) {
        output[count] = .{
            .foundation = @intCast(count + 1),
            .priority = IceCandidate.hostPriority(1),
            .address = .{ .ip4 = net.Ip4Address.loopback(port) },
            .typ = .Host,
        };
        count += 1;
    }

    return count;
}

const iphlpapi = if (builtin.os.tag == .windows) struct {
    const mibIpAddrDisconnected: u16 = 0x0008;
    const mibIpAddrDeleted: u16 = 0x0040;
    const mibIpAddrTransient: u16 = 0x0080;
    const skipMask: u16 = mibIpAddrDisconnected | mibIpAddrDeleted | mibIpAddrTransient;

    const MibIpAddrRow = extern struct {
        addr: [4]u8,
        index: u32,
        mask: [4]u8,
        bcastAddr: u32,
        reasmSize: u32,
        unused1: u16,
        wType: u16,
    };

    extern "iphlpapi" fn GetIpAddrTable(
        pIpAddrTable: ?*anyopaque,
        pdwSize: *u32,
        bOrder: i32,
    ) callconv(.winapi) u32;
} else struct {};

fn gatherWindowsIpv4(
    socket: net.Socket,
    port: u16,
    output: []IceCandidate,
    seenLoopback: *bool,
) usize {
    _ = socket;
    if (builtin.os.tag != .windows) return 0;

    var buf: [4096]u8 align(4) = undefined;
    var size: u32 = buf.len;
    if (iphlpapi.GetIpAddrTable(&buf, &size, 0) != 0) return 0;

    const totalEntries = std.mem.readInt(u32, buf[0..4], .little);
    const maxEntries = (buf.len - 4) / @sizeOf(iphlpapi.MibIpAddrRow);
    const total = @min(@as(usize, totalEntries), maxEntries);
    const rows: [*]const iphlpapi.MibIpAddrRow = @ptrCast(@alignCast(&buf[4]));

    var count: usize = 0;
    for (rows[0..total]) |row| {
        if (count >= output.len) break;
        if ((row.wType & iphlpapi.skipMask) != 0) continue;

        const ip = row.addr;
        if (ip[0] == 0 or ip[0] >= 224) continue;
        if (ip[0] == 169 and ip[1] == 254) continue;

        const loopback = ip[0] == 127;
        if (loopback) {
            if (seenLoopback.*) continue;
            seenLoopback.* = true;
        }

        const localPref: u16 = if (loopback) 1 else @intCast(65535 - count);
        output[count] = .{
            .foundation = @intCast(count + 1),
            .priority = IceCandidate.hostPriority(localPref),
            .address = .{ .ip4 = .{ .bytes = ip, .port = port } },
            .typ = .Host,
        };
        count += 1;
    }

    return count;
}

fn gatherLinuxIpv4(port: u16, output: []IceCandidate, seenLoopback: *bool) usize {
    if (builtin.os.tag != .linux) return 0;
    const linux = std.os.linux;

    const fdRaw = linux.socket(linux.AF.NETLINK, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.NETLINK.ROUTE);
    if (linux.errno(fdRaw) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(fdRaw);
    defer _ = linux.close(fd);

    const NlMsgHdr = extern struct {
        len: u32,
        typ: u16,
        flags: u16,
        seq: u32,
        pid: u32,
    };
    const IfAddrMsg = extern struct {
        family: u8,
        prefixlen: u8,
        flags: u8,
        scope: u8,
        index: u32,
    };
    const RtAttr = extern struct {
        len: u16,
        typ: u16,
    };
    const Req = extern struct {
        hdr: NlMsgHdr,
        ifa: IfAddrMsg,
    };

    var req: Req = .{
        .hdr = .{
            .len = @sizeOf(Req),
            .typ = 22,
            .flags = 0x0001 | 0x0300,
            .seq = 1,
            .pid = 0,
        },
        .ifa = .{
            .family = linux.AF.INET,
            .prefixlen = 0,
            .flags = 0,
            .scope = 0,
            .index = 0,
        },
    };

    const sent = linux.sendto(fd, @ptrCast(&req), @sizeOf(Req), 0, null, 0);
    if (linux.errno(sent) != .SUCCESS) return 0;

    var buf: [8192]u8 align(4) = undefined;
    var count: usize = 0;

    while (count < output.len) {
        const recvd = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
        if (linux.errno(recvd) != .SUCCESS or recvd == 0) break;

        var offset: usize = 0;
        var done = false;

        while (offset + @sizeOf(NlMsgHdr) <= recvd) {
            const hdr: *const NlMsgHdr = @ptrCast(@alignCast(&buf[offset]));
            if (hdr.len < @sizeOf(NlMsgHdr) or offset + hdr.len > recvd) break;

            if (hdr.typ == 3) {
                done = true;
                break;
            }

            if (hdr.typ == 20 and hdr.len >= @sizeOf(NlMsgHdr) + @sizeOf(IfAddrMsg)) {
                var attrOff = offset + @sizeOf(NlMsgHdr) + @sizeOf(IfAddrMsg);
                const msgEnd = offset + hdr.len;
                var localIp: ?[4]u8 = null;

                while (attrOff + @sizeOf(RtAttr) <= msgEnd) {
                    const rta: *const RtAttr = @ptrCast(@alignCast(&buf[attrOff]));
                    if (rta.len < @sizeOf(RtAttr) or attrOff + rta.len > msgEnd) break;

                    if ((rta.typ == 2 or rta.typ == 1) and rta.len == @sizeOf(RtAttr) + 4) {
                        localIp = buf[attrOff + @sizeOf(RtAttr) ..][0..4].*;
                        if (rta.typ == 2) break;
                    }

                    attrOff += (rta.len + 3) & ~@as(usize, 3);
                }

                if (localIp) |ip| {
                    if (ip[0] != 0 and ip[0] < 224 and count < output.len) {
                        const loopback = ip[0] == 127;
                        if (!loopback or !seenLoopback.*) {
                            if (loopback) seenLoopback.* = true;

                            const localPref: u16 = if (loopback) 1 else @intCast(65535 - count);
                            output[count] = .{
                                .foundation = @intCast(count + 1),
                                .priority = IceCandidate.hostPriority(localPref),
                                .address = .{ .ip4 = .{ .bytes = ip, .port = port } },
                                .typ = .Host,
                            };
                            count += 1;
                        }
                    }
                }
            }

            offset += (hdr.len + 3) & ~@as(usize, 3);
        }

        if (done) break;
    }

    return count;
}
