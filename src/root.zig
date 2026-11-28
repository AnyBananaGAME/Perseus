pub const Network = @import("./network/root.zig");

pub const BinaryStream = @import("./binarystream/root.zig").BinaryStream;
pub const BinaryStreamError = @import("./binarystream/root.zig").BinaryStreamError;

test {
    _ = Network;
}
