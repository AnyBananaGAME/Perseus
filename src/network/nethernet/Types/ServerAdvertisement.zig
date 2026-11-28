const std = @import("std");

const BinaryStream = @import("../../../binarystream/root.zig").BinaryStream;

pub const ServerAdvertisement = struct {
    name: []const u8,
    protocol: i32,
    version: []const u8,
    level: []const u8,
    players: i32 = 0,
    maxPlayers: i32 = 0,
    gameType: i32 = 0,
    editorWorld: bool = false,
    hardcore: bool = false,
    acceptsOnlineAuth: bool = true,
    acceptsSelfSignedAuth: bool = false,
    nonce: []const u8 = "",
    connectionType: i32 = 4,

    /// Writes an advertisement to a BinaryStream.
    pub fn write(self: ServerAdvertisement, stream: *BinaryStream) !void {
        try stream.writeU8(7);
        try stream.writeVarString(self.name);
        try stream.writeZigZag(self.protocol);
        try stream.writeVarString(self.version);
        try stream.writeVarString(self.level);
        try stream.writeZigZag(self.players);
        try stream.writeZigZag(self.maxPlayers);
        try stream.writeZigZag(self.gameType);
        try stream.writeBool(self.editorWorld);
        try stream.writeBool(self.hardcore);
        try stream.writeBool(self.acceptsOnlineAuth);
        try stream.writeBool(self.acceptsSelfSignedAuth);
        try stream.writeVarString(self.nonce);
        try stream.writeZigZag(self.connectionType);
    }

    /// Reads an advertisement from a BinaryStream.
    pub fn read(stream: *BinaryStream) !ServerAdvertisement {
        const formatVersion = try stream.readU8();
        if (formatVersion != 7) return error.UnsupportedAdvertisementVersion;

        return .{
            .name = try stream.readVarString(),
            .protocol = try stream.readZigZag(),
            .version = try stream.readVarString(),
            .level = try stream.readVarString(),
            .players = try stream.readZigZag(),
            .maxPlayers = try stream.readZigZag(),
            .gameType = try stream.readZigZag(),
            .editorWorld = try stream.readBool(),
            .hardcore = try stream.readBool(),
            .acceptsOnlineAuth = try stream.readBool(),
            .acceptsSelfSignedAuth = try stream.readBool(),
            .nonce = try stream.readVarString(),
            .connectionType = try stream.readZigZag(),
        };
    }
};
