const std = @import("std");

pub const CandidateType = enum {
    Host,
    Srflx,
    Prflx,
    Relay,

    pub fn parse(text: []const u8) ?CandidateType {
        inline for (std.enums.values(CandidateType)) |value| {
            if (std.mem.eql(u8, text, value.toString())) return value;
        }
        return null;
    }

    pub fn toString(self: CandidateType) []const u8 {
        return switch (self) {
            .Host => "host",
            .Srflx => "srflx",
            .Prflx => "prflx",
            .Relay => "relay",
        };
    }
};
