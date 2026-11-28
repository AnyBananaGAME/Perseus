const CipherState = @import("./CipherState.zig").CipherState;

pub const TrafficKeys = struct {
    clientWrite: CipherState,
    serverWrite: CipherState,

    pub fn deinit(self: *TrafficKeys) void {
        self.clientWrite.deinit();
        self.serverWrite.deinit();
    }
};
