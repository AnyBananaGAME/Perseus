const std = @import("std");

const DcepChannelType = @import("../enums/DcepChannelType.zig").DcepChannelType;

pub const ackMessageType: u8 = 0x02;
pub const openMessageType: u8 = 0x03;

pub const DcepOpenPacket = struct {
    channelType: DcepChannelType,
    priority: u16,
    reliabilityParameter: u32,
    label: []const u8,
    protocol: []const u8,

    pub inline fn isOpen(bytes: []const u8) bool {
        return bytes.len >= 12 and bytes[0] == openMessageType;
    }

    pub inline fn isAck(bytes: []const u8) bool {
        return bytes.len >= 1 and bytes[0] == ackMessageType;
    }

    pub fn decode(bytes: []const u8) !DcepOpenPacket {
        if (bytes.len < 12 or bytes[0] != openMessageType) return error.InvalidDcepPacket;

        const channelType: DcepChannelType = @fromBackingInt(@intCast(bytes[1]));
        switch (channelType) {
            .Reliable,
            .ReliableUnordered,
            .PartialReliableRexmit,
            .PartialReliableRexmitUnordered,
            .PartialReliableTimed,
            .PartialReliableTimedUnordered,
            => {},
            _ => return error.UnsupportedDcepChannelType,
        }

        const priority = std.mem.readInt(u16, bytes[2..4], .big);
        const reliabilityParameter = std.mem.readInt(u32, bytes[4..8], .big);
        const labelLen = std.mem.readInt(u16, bytes[8..10], .big);
        const protocolLen = std.mem.readInt(u16, bytes[10..12], .big);
        if (12 + @as(usize, labelLen) + @as(usize, protocolLen) != bytes.len) {
            return error.InvalidDcepPacket;
        }

        return .{
            .channelType = channelType,
            .priority = priority,
            .reliabilityParameter = reliabilityParameter,
            .label = bytes[12..][0..labelLen],
            .protocol = bytes[12 + labelLen ..][0..protocolLen],
        };
    }

    pub fn encode(self: DcepOpenPacket, output: []u8) ![]u8 {
        const total = 12 + self.label.len + self.protocol.len;
        if (total > output.len or
            self.label.len > std.math.maxInt(u16) or
            self.protocol.len > std.math.maxInt(u16))
        {
            return error.BufferTooSmall;
        }

        output[0] = openMessageType;
        output[1] = @backingInt(self.channelType);
        std.mem.writeInt(u16, output[2..4], self.priority, .big);
        std.mem.writeInt(u32, output[4..8], self.reliabilityParameter, .big);
        std.mem.writeInt(u16, output[8..10], @intCast(self.label.len), .big);
        std.mem.writeInt(u16, output[10..12], @intCast(self.protocol.len), .big);

        @memcpy(output[12..][0..self.label.len], self.label);
        @memcpy(output[12 + self.label.len ..][0..self.protocol.len], self.protocol);

        return output[0..total];
    }

    pub fn encodeAck(output: *[1]u8) []const u8 {
        output[0] = ackMessageType;
        return output[0..1];
    }
};
