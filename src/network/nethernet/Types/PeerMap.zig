const std = @import("std");

const rtc = @import("../../rtc/root.zig");
const NetherNetPeer = @import("./NetherNetPeer.zig").NetherNetPeer;

const SessionKey = struct {
    remoteId: u64,
    connectionId: u64,
};

pub const PeerMap = struct {
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex = .init,
    byRtcId: std.AutoHashMapUnmanaged(rtc.PeerId, NetherNetPeer) = .empty,
    bySession: std.AutoHashMapUnmanaged(SessionKey, rtc.PeerId) = .empty,
    lastPeer: ?*NetherNetPeer = null,

    pub fn init(allocator: std.mem.Allocator) PeerMap {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PeerMap) void {
        self.lastPeer = null;
        self.byRtcId.deinit(self.allocator);
        self.bySession.deinit(self.allocator);
        self.byRtcId = .empty;
        self.bySession = .empty;
    }

    pub fn find(self: *PeerMap, remoteId: u64, connectionId: u64) ?*NetherNetPeer {
        if (self.lastPeer) |peer| {
            if (peer.remoteId == remoteId and peer.connectionId == connectionId) return peer;
        }

        const id = self.bySession.get(.{ .remoteId = remoteId, .connectionId = connectionId }) orelse return null;
        const peer = self.byRtcId.getPtr(id) orelse return null;
        self.lastPeer = peer;
        return peer;
    }

    pub fn getByRtcId(self: *PeerMap, rtcPeerId: rtc.PeerId) ?*NetherNetPeer {
        if (self.lastPeer) |peer| {
            if (peer.rtcPeerId == rtcPeerId) return peer;
        }

        const peer = self.byRtcId.getPtr(rtcPeerId) orelse return null;
        self.lastPeer = peer;
        return peer;
    }

    /// Returns the old peer if this session already existed.
    pub fn put(
        self: *PeerMap,
        rtcPeerId: rtc.PeerId,
        remoteId: u64,
        connectionId: u64,
        address: ?std.Io.net.IpAddress,
    ) !?NetherNetPeer {
        self.lastPeer = null;
        const session: SessionKey = .{ .remoteId = remoteId, .connectionId = connectionId };
        const replacedId = self.bySession.get(session);

        if (replacedId != rtcPeerId) {
            if (self.byRtcId.contains(rtcPeerId)) return error.DuplicateRtcPeer;
            try self.byRtcId.ensureUnusedCapacity(self.allocator, 1);
        }

        if (replacedId == null) try self.bySession.ensureUnusedCapacity(self.allocator, 1);
        const replaced = if (replacedId) |oldId|
            if (self.byRtcId.fetchRemove(oldId)) |kv| kv.value else null
        else
            null;

        self.byRtcId.putAssumeCapacityNoClobber(rtcPeerId, .{
            .rtcPeerId = rtcPeerId,
            .remoteId = remoteId,
            .connectionId = connectionId,
            .address = address,
            .active = true,
        });
        self.bySession.putAssumeCapacity(session, rtcPeerId);
        return replaced;
    }

    pub fn removeBySession(self: *PeerMap, remoteId: u64, connectionId: u64) ?NetherNetPeer {
        self.lastPeer = null;
        const removed = self.bySession.fetchRemove(.{ .remoteId = remoteId, .connectionId = connectionId }) orelse return null;
        return if (self.byRtcId.fetchRemove(removed.value)) |kv| kv.value else null;
    }

    pub fn removeByRtcId(self: *PeerMap, rtcPeerId: rtc.PeerId) ?NetherNetPeer {
        self.lastPeer = null;
        const removed = self.byRtcId.fetchRemove(rtcPeerId) orelse return null;
        _ = self.bySession.remove(.{ .remoteId = removed.value.remoteId, .connectionId = removed.value.connectionId });
        return removed.value;
    }
};
