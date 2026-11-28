const ContentType = @import("../enums/ContentType.zig").ContentType;

pub const Flight = struct {
    buffer: [4096]u8 = undefined,
    used: usize = 0,
    items: [8]Item = undefined,
    count: u8 = 0,
    sentNs: i96 = 0,
    retries: u8 = 0,

    const Item = struct {
        contentType: ContentType,
        epoch: u16,
        offset: u16,
        len: u16,
    };

    pub fn clear(self: *Flight) void {
        self.used = 0;
        self.count = 0;
    }

    pub fn push(self: *Flight, contentType: ContentType, epoch: u16, payload: []const u8) !void {
        if (self.count >= self.items.len or self.used + payload.len > self.buffer.len)
            return error.FlightBufferFull;

        const offset: u16 = @intCast(self.used);
        @memcpy(self.buffer[offset..][0..payload.len], payload);

        self.items[self.count] = .{
            .contentType = contentType,
            .epoch = epoch,
            .offset = offset,
            .len = @intCast(payload.len),
        };
        self.used += payload.len;
        self.count += 1;
    }
};
