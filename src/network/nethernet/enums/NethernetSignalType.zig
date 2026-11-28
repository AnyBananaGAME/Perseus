const std = @import("std");

pub const NethernetSignalType = enum {
    ConnectRequest,
    ConnectResponse,
    CandidateAdd,
    ConnectError,

    pub fn toString(self: NethernetSignalType) []const u8 {
        return switch (self) {
            .ConnectRequest => "CONNECTREQUEST",
            .ConnectResponse => "CONNECTRESPONSE",
            .CandidateAdd => "CANDIDATEADD",
            .ConnectError => "CONNECTERROR",
        };
    }

    pub fn fromString(value: []const u8) !NethernetSignalType {
        if (std.mem.eql(u8, value, "CONNECTREQUEST")) return .ConnectRequest;
        if (std.mem.eql(u8, value, "CONNECTRESPONSE")) return .ConnectResponse;
        if (std.mem.eql(u8, value, "CANDIDATEADD")) return .CandidateAdd;
        if (std.mem.eql(u8, value, "CONNECTERROR")) return .ConnectError;
        return error.InvalidSignalType;
    }
};
