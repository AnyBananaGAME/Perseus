const std = @import("std");
const net = std.Io.net;

const WebRtc = @import("../WebRtc.zig").WebRtc;

pub const TxBatch = struct {
    rtc: *WebRtc,
    addrs: [16]net.IpAddress = undefined,
    lens: [16]u16 = undefined,
    bufs: [16][1500]u8 = undefined,
    count: usize = 0,
    overflow: std.ArrayList(struct { address: net.IpAddress, data: []u8 }) = .empty,

    pub fn deinit(self: *TxBatch) void {
        self.clear();
        self.overflow.deinit(self.rtc.allocator);
    }

    fn clear(self: *TxBatch) void {
        for (self.overflow.items) |message| self.rtc.allocator.free(message.data);
        self.overflow.clearRetainingCapacity();
        self.count = 0;
    }

    pub fn capture(context: ?*anyopaque, to: net.IpAddress, data: []const u8) void {
        const batch: *TxBatch = @ptrCast(@alignCast(context.?));
        if (batch.count < batch.bufs.len and batch.overflow.items.len == 0 and data.len <= batch.bufs[0].len) {
            const idx = batch.count;
            batch.addrs[idx] = to;
            batch.lens[idx] = @intCast(data.len);
            @memcpy(batch.bufs[idx][0..data.len], data);
            batch.count = idx + 1;
            return;
        }
        const owned = batch.rtc.allocator.dupe(u8, data) catch return;
        batch.overflow.append(batch.rtc.allocator, .{ .address = to, .data = owned }) catch
            batch.rtc.allocator.free(owned);
    }

    pub fn flush(self: *TxBatch) void {
        defer self.clear();
        if (self.rtc.socketClosed.load(.acquire)) return;

        var msgs: [16]net.OutgoingMessage = undefined;
        for (0..self.count) |i| {
            msgs[i] = .{
                .address = &self.addrs[i],
                .data_ptr = &self.bufs[i],
                .data_len = self.lens[i],
            };
        }
        if (self.count != 0) self.rtc.socket.sendMany(self.rtc.io, msgs[0..self.count], .{}) catch {};

        var remaining = self.overflow.items;
        while (remaining.len != 0) {
            const count = @min(remaining.len, msgs.len);
            for (remaining[0..count], 0..) |*message, index| {
                msgs[index] = .{
                    .address = &message.address,
                    .data_ptr = message.data.ptr,
                    .data_len = message.data.len,
                };
            }
            self.rtc.socket.sendMany(self.rtc.io, msgs[0..count], .{}) catch {};
            remaining = remaining[count..];
        }
    }
};
