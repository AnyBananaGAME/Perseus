const std = @import("std");

const Record = @import("../Record.zig");
const CipherSuite = @import("../enums/CipherSuite.zig").CipherSuite;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

pub const Transcript = struct {
    sha256: Sha256 = Sha256.init(.{}),
    sha384: Sha384 = Sha384.init(.{}),

    pub fn update(self: *Transcript, bytes: []const u8) void {
        self.sha256.update(bytes);
        self.sha384.update(bytes);
    }

    pub fn digest(self: *const Transcript, suite: CipherSuite, out: *[Sha384.digest_length]u8) []const u8 {
        if (suite.usesSha384()) {
            out.* = self.sha384.peek();
            return out;
        }
        out[0..Sha256.digest_length].* = self.sha256.peek();
        return out[0..Sha256.digest_length];
    }

    pub fn finished(self: *const Transcript, suite: CipherSuite, master: *const [48]u8, label: []const u8, out: *[12]u8) void {
        var buffer: [Sha384.digest_length]u8 = undefined;
        Record.prf(suite, master, label, self.digest(suite, &buffer), out);
    }
};
