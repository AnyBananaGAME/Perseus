const std = @import("std");

const ContentType = @import("../enums/ContentType.zig").ContentType;
const HandshakeType = @import("../enums/HandshakeType.zig").HandshakeType;
const Record = @import("../Record.zig");
const Transcript = @import("../Types/Transcript.zig").Transcript;

pub fn write(
    output: []u8,
    msgType: HandshakeType,
    body: []const u8,
    transcript: *Transcript,
) !usize {
    const hsLen = 4 + body.len;
    const total = Record.tlsHeaderLen + hsLen;
    if (total > output.len or hsLen > Record.tlsMaxPlaintext) return error.BufferTooSmall;

    output[0] = @backingInt(ContentType.Handshake);
    std.mem.writeInt(u16, output[1..3], Record.tls12Version, .big);
    std.mem.writeInt(u16, output[3..5], @intCast(hsLen), .big);

    const hs = output[Record.tlsHeaderLen..total];
    hs[0] = @backingInt(msgType);
    std.mem.writeInt(u24, hs[1..4], @intCast(body.len), .big);
    @memcpy(hs[4..], body);

    transcript.update(hs);
    return total;
}
