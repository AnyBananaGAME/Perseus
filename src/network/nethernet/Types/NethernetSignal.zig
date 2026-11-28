const std = @import("std");

const NethernetSignalType = @import("../enums/NethernetSignalType.zig").NethernetSignalType;

pub const NethernetSignal = struct {
    typ: NethernetSignalType,
    connectionId: u64,
    data: []const u8,

    pub fn toString(self: NethernetSignal, buffer: []u8) ![]const u8 {
        const prefix = try std.fmt.bufPrint(buffer, "{s} {d} ", .{ self.typ.toString(), self.connectionId });
        if (self.data.len > buffer.len - prefix.len) return error.BufferTooSmall;
        @memcpy(buffer[prefix.len .. prefix.len + self.data.len], self.data);
        return buffer[0 .. prefix.len + self.data.len];
    }

    pub fn fromString(value: []const u8) !NethernetSignal {
        const firstSpace = std.mem.indexOfScalar(u8, value, ' ') orelse return error.InvalidSignal;
        if (firstSpace == 0) return error.InvalidSignal;

        const idStart = firstSpace + 1;
        const secondSpaceOffset = std.mem.indexOfScalar(u8, value[idStart..], ' ') orelse return error.InvalidSignal;
        if (secondSpaceOffset == 0) return error.InvalidSignal;
        const secondSpace = idStart + secondSpaceOffset;

        return .{
            .typ = try NethernetSignalType.fromString(value[0..firstSpace]),
            .connectionId = try std.fmt.parseInt(u64, value[idStart..secondSpace], 10),
            .data = value[secondSpace + 1 ..],
        };
    }
};
