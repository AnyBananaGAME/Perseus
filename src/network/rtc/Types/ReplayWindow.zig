const std = @import("std");

pub const ReplayWindow = struct {
    maxSeq: u64 = 0,
    mask: u64 = 0,
    initialized: bool = false,

    pub inline fn check(self: *const ReplayWindow, seq: u64) bool {
        if (!self.initialized) return true;
        if (seq > self.maxSeq) return true;
        const diff = self.maxSeq - seq;
        if (diff >= 64) return false;
        return (self.mask & (@as(u64, 1) << @intCast(diff))) == 0;
    }

    pub inline fn accept(self: *ReplayWindow, seq: u64) void {
        if (!self.initialized) {
            self.maxSeq = seq;
            self.mask = 1;
            self.initialized = true;
            return;
        }
        if (seq > self.maxSeq) {
            const diff = seq - self.maxSeq;
            self.mask = if (diff >= 64) 1 else (self.mask << @intCast(diff)) | 1;
            self.maxSeq = seq;
            return;
        }
        const diff = self.maxSeq - seq;
        if (diff < 64) {
            self.mask |= @as(u64, 1) << @intCast(diff);
        }
    }
};
