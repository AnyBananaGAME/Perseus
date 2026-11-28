const net = @import("std").Io.net;

const WebRtc = @import("../WebRtc.zig").WebRtc;

pub const TxBatch = struct {
    rtc: *WebRtc,
    addrs: [16]net.IpAddress = undefined,
    lens: [16]u16 = undefined,
    bufs: [16][1500]u8 = undefined,
    count: usize = 0,

    pub fn capture(context: ?*anyopaque, to: net.IpAddress, data: []const u8) void {
        const batch: *TxBatch = @ptrCast(@alignCast(context.?));
        if (batch.count == batch.bufs.len or data.len > batch.bufs[0].len) {
            batch.flush();
            batch.count = 0;
        }
        if (data.len <= batch.bufs[0].len) {
            const idx = batch.count;
            batch.addrs[idx] = to;
            batch.lens[idx] = @intCast(data.len);
            @memcpy(batch.bufs[idx][0..data.len], data);
            batch.count = idx + 1;
            return;
        }
        if (!batch.rtc.socketClosed.load(.acquire)) {
            batch.rtc.socket.send(batch.rtc.io, &to, data) catch {};
        }
    }

    pub fn flush(self: *const TxBatch) void {
        if (self.count == 0 or self.rtc.socketClosed.load(.acquire)) return;

        if (self.count == 1) {
            self.rtc.socket.send(self.rtc.io, &self.addrs[0], self.bufs[0][0..self.lens[0]]) catch {};
            return;
        }

        var msgs: [16]net.OutgoingMessage = undefined;
        for (0..self.count) |i| {
            msgs[i] = .{
                .address = &self.addrs[i],
                .data_ptr = &self.bufs[i],
                .data_len = self.lens[i],
            };
        }
        self.rtc.socket.sendMany(self.rtc.io, msgs[0..self.count], .{}) catch {};
    }
};
