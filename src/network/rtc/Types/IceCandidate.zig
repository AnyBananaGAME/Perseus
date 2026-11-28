const std = @import("std");
const net = std.Io.net;

pub const IceCandidate = struct {
    foundation: u32,
    component: u8 = 1,
    priority: u32,
    address: net.IpAddress,
    typ: CandidateType = .Host,

    pub const CandidateType = @import("../enums/CandidateType.zig").CandidateType;

    pub fn hostPriority(localPreference: u16) u32 {
        return (@as(u32, 126) << 24) | (@as(u32, localPreference) << 8) | 255;
    }

    pub fn peerReflexivePriority(localPreference: u16) u32 {
        return (@as(u32, 110) << 24) | (@as(u32, localPreference) << 8) | 255;
    }

    pub fn parse(line: []const u8) !?IceCandidate {
        var text = std.mem.trim(u8, line, " \t\r\n");
        if (std.mem.startsWith(u8, text, "a=")) text = text[2..];
        if (!std.mem.startsWith(u8, text, "candidate:")) return null;
        text = text["candidate:".len..];

        var parts = std.mem.tokenizeScalar(u8, text, ' ');
        var fields: [8][]const u8 = undefined;
        for (&fields) |*field| field.* = parts.next() orelse return error.InvalidCandidate;
        const foundationText, const componentText, const protocol, const priorityText, const ipText, const portText, const typTag, const typText = fields;

        if (!std.ascii.eqlIgnoreCase(protocol, "udp")) return null;
        const component = std.fmt.parseInt(u8, componentText, 10) catch return error.InvalidCandidate;
        if (component != 1) return null;
        if (!std.mem.eql(u8, typTag, "typ")) return error.InvalidCandidate;

        const port = std.fmt.parseInt(u16, portText, 10) catch return error.InvalidCandidate;
        if (port == 0) return null;

        const address = net.IpAddress.parse(ipText, port) catch return null;
        const priority = std.fmt.parseInt(u32, priorityText, 10) catch return error.InvalidCandidate;
        const foundation = std.fmt.parseInt(u32, foundationText, 10) catch
            @as(u32, @truncate(std.hash.Wyhash.hash(0, foundationText)));
        const typ = CandidateType.parse(typText) orelse return null;

        return .{
            .foundation = foundation,
            .component = component,
            .priority = priority,
            .address = address,
            .typ = typ,
        };
    }

    pub fn formatValue(self: IceCandidate, output: []u8) ![]const u8 {
        var writer = std.Io.Writer.fixed(output);
        self.write(&writer) catch return error.NoSpaceLeft;
        return writer.buffered();
    }

    pub fn write(self: IceCandidate, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("candidate:{d} {d} udp {d} ", .{
            self.foundation,
            self.component,
            self.priority,
        });

        switch (self.address) {
            .ip4 => |address| try writer.print("{d}.{d}.{d}.{d}", .{
                address.bytes[0],
                address.bytes[1],
                address.bytes[2],
                address.bytes[3],
            }),
            .ip6 => |address| {
                const ip: net.Ip6Address.Unresolved = .{ .bytes = address.bytes, .interface_name = null };
                try ip.format(writer);
            },
        }

        try writer.print(" {d} typ {s} generation 0", .{ self.address.getPort(), self.typ.toString() });
    }
};

test "ICE candidate round trip" {
    const line = "a=candidate:1 1 UDP 2122260223 192.168.1.15 48123 typ host generation 0";
    const parsed = (try IceCandidate.parse(line)).?;
    try std.testing.expectEqual(@as(u32, 1), parsed.foundation);
    try std.testing.expectEqual(@as(u32, 2122260223), parsed.priority);
    try std.testing.expectEqual(IceCandidate.CandidateType.Host, parsed.typ);

    const expected = try net.IpAddress.parse("192.168.1.15", 48123);
    try std.testing.expect(parsed.address.eql(&expected));

    var out: [128]u8 = undefined;
    const formatted = try parsed.formatValue(&out);
    try std.testing.expectEqualStrings(
        "candidate:1 1 udp 2122260223 192.168.1.15 48123 typ host generation 0",
        formatted,
    );

    try std.testing.expect((try IceCandidate.parse(
        "candidate:2 1 tcp 1518280447 192.168.1.15 9 typ host tcptype active",
    )) == null);
}

test "ICE IPv6 address and port" {
    const line = "candidate:7 1 udp 2122260223 2001:db8::1 48123 typ host generation 0";
    const parsed = (try IceCandidate.parse(line)).?;

    var output: [128]u8 = undefined;
    const formatted = try parsed.formatValue(&output);
    try std.testing.expectEqualStrings(line, formatted);

    const reparsed = (try IceCandidate.parse(formatted)).?;
    try std.testing.expect(parsed.address.eql(&reparsed.address));
}
