const std = @import("std");

const PeerEvent = @import("../Peer.zig").Event;
const PeerId = @import("./PeerId.zig").PeerId;
const EventCallback = @import("./WebRtcConfig.zig").EventCallback;
const PendingEvent = @import("./PendingEvent.zig").PendingEvent;

pub const EventBatch = struct {
    allocator: std.mem.Allocator,
    datagram: []const u8 = &.{},
    items: [16]PendingEvent = undefined,
    count: usize = 0,
    failed: bool = false,
    inlineBuf: []u8 = &.{},
    inlineUsed: usize = 0,

    pub fn deinit(self: *EventBatch) void {
        for (self.items[0..self.count]) |item| {
            switch (item) {
                .channelMessage => |m| if (m.heapOwned) self.allocator.free(m.data),
                else => {},
            }
        }
        self.count = 0;
        self.failed = false;
        self.inlineUsed = 0;
    }

    fn sliceInside(outer: []const u8, inner: []const u8) bool {
        if (inner.len == 0) return true;
        if (outer.len == 0) return false;
        const outerStart = @intFromPtr(outer.ptr);
        const outerEnd = outerStart + outer.len;
        const innerStart = @intFromPtr(inner.ptr);
        const innerEnd = innerStart + inner.len;
        return innerStart >= outerStart and innerEnd <= outerEnd;
    }

    pub fn capture(context: ?*anyopaque, event: PeerEvent) void {
        const batch: *EventBatch = @ptrCast(@alignCast(context.?));
        if (batch.failed) return;
        if (batch.count >= batch.items.len) {
            batch.failed = true;
            return;
        }
        batch.items[batch.count] = switch (event) {
            .connected => .connected,
            .disconnected => .disconnected,
            .channelOpen => |ch| .{ .channelOpen = ch.* },
            .channelMessage => |m| blk: {
                if (sliceInside(batch.datagram, m.data)) {
                    break :blk .{ .channelMessage = .{
                        .channel = m.channel.*,
                        .data = m.data,
                        .isBinary = m.isBinary,
                        .heapOwned = false,
                    } };
                }

                if (batch.inlineUsed + m.data.len <= batch.inlineBuf.len) {
                    const dst = batch.inlineBuf[batch.inlineUsed..][0..m.data.len];
                    @memcpy(dst, m.data);
                    batch.inlineUsed += m.data.len;
                    break :blk .{ .channelMessage = .{
                        .channel = m.channel.*,
                        .data = dst,
                        .isBinary = m.isBinary,
                        .heapOwned = false,
                    } };
                }

                const duped = batch.allocator.dupe(u8, m.data) catch {
                    batch.failed = true;
                    return;
                };
                break :blk .{ .channelMessage = .{
                    .channel = m.channel.*,
                    .data = duped,
                    .isBinary = m.isBinary,
                    .heapOwned = true,
                } };
            },
        };
        batch.count += 1;
    }

    pub fn flush(self: *const EventBatch, callback: ?EventCallback, ctx: ?*anyopaque, peerId: PeerId) void {
        const cb = callback orelse return;
        if (self.failed) {
            cb(ctx, peerId, .disconnected);
            return;
        }
        for (self.items[0..self.count]) |*item| {
            switch (item.*) {
                .connected => cb(ctx, peerId, .connected),
                .disconnected => cb(ctx, peerId, .disconnected),
                .channelOpen => |*ch| cb(ctx, peerId, .{ .channelOpen = ch }),
                .channelMessage => |*m| cb(ctx, peerId, .{ .channelMessage = .{
                    .channel = &m.channel,
                    .data = m.data,
                    .isBinary = m.isBinary,
                } }),
            }
        }
    }
};
