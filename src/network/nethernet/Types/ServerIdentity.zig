const std = @import("std");
const builtin = @import("builtin");

const NetherNetSignalingOptions = @import("NetherNetSignalingOptions.zig").NetherNetSignalingOptions;

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Base64 = std.base64.url_safe_no_pad.Encoder;
const Sha256 = std.crypto.hash.sha2.Sha256;
const assertionRefreshSeconds = 24 * 60 * 60;

pub const ServerIdentity = struct {
    io: std.Io,
    keyPair: Ecdsa.KeyPair,
    assertionMutex: std.Io.Mutex = .init,
    assertionPublicKey: Ecdsa.PublicKey = undefined,
    assertionFingerprintHash: [Sha256.digest_length]u8 = undefined,
    assertionIssuedAt: i64 = 0,
    assertionBuffer: [5464]u8 = undefined,
    assertionLen: usize = 0,

    pub fn init(io: std.Io) !ServerIdentity {
        const options: NetherNetSignalingOptions = .{};
        return initAt(io, options.identityKeyPath);
    }

    pub fn initAt(io: std.Io, path: []const u8) !ServerIdentity {
        const name = std.fs.path.basename(path);
        if (name.len == 0 or !std.mem.endsWith(u8, path, name) or
            std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or
            std.ascii.endsWithIgnoreCase(name, ".lock"))
            return error.InvalidIdentityPath;

        var lockBuf: [std.Io.Dir.max_name_bytes]u8 = undefined;
        const lockName = std.fmt.bufPrint(&lockBuf, "{s}.lock", .{name}) catch return error.NameTooLong;

        const cwd = std.Io.Dir.cwd();
        const parent = std.fs.path.dirname(path);
        const dir = if (parent) |folder| try cwd.createDirPathOpen(io, folder, .{}) else cwd;
        defer if (parent != null) dir.close(io);

        var lock = try dir.createFile(io, lockName, .{
            .truncate = false,
            .lock = .exclusive,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        });
        defer lock.close(io);

        var secret: [Ecdsa.SecretKey.encoded_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);

        var file = dir.openFile(io, name, .{}) catch |err| switch (err) {
            error.FileNotFound => {
                const keyPair = Ecdsa.KeyPair.generate(io);
                secret = keyPair.secret_key.toBytes();

                var key = try dir.createFileAtomic(io, name, .{
                    .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
                });
                defer key.deinit(io);
                try key.file.writeStreamingAll(io, &secret);
                try key.link(io);
                return .{ .io = io, .keyPair = keyPair };
            },
            else => |openErr| return openErr,
        };
        defer file.close(io);

        const stat = try file.stat(io);
        if (stat.size != secret.len or try file.readPositionalAll(io, &secret, 0) != secret.len)
            return error.InvalidIdentityKey;

        return .{
            .io = io,
            .keyPair = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(secret)),
        };
    }

    pub fn initEphemeral(io: std.Io) ServerIdentity {
        return .{
            .io = io,
            .keyPair = Ecdsa.KeyPair.generate(io),
        };
    }

    pub fn deinit(self: *ServerIdentity) void {
        std.crypto.secureZero(u8, &self.keyPair.secret_key.bytes);
        self.* = undefined;
    }

    pub fn addAssertion(self: *ServerIdentity, sdp: []const u8, output: []u8) ![]const u8 {
        var fingerprintBuffer: [8192]u8 = undefined;
        var fingerprints = std.Io.Writer.fixed(&fingerprintBuffer);
        try fingerprints.writeAll("{\"fingerprint\":[");

        var count: usize = 0;
        var lines = std.mem.splitScalar(u8, sdp, '\n');

        while (lines.next()) |line| {
            const value = std.mem.trimEnd(u8, line, "\r");
            if (!std.mem.startsWith(u8, value, "a=fingerprint:")) continue;

            const fingerprint = value[14..];
            const separator = std.mem.indexOfScalar(u8, fingerprint, ' ') orelse return error.InvalidFingerprint;
            const algorithm = fingerprint[0..separator];
            const digest = std.mem.trim(u8, fingerprint[separator + 1 ..], " \t");
            if (algorithm.len == 0 or digest.len == 0) return error.InvalidFingerprint;

            if (count != 0) try fingerprints.writeByte(',');
            const fingerprintValue = .{ .algorithm = algorithm, .digest = digest };
            try std.json.Stringify.value(fingerprintValue, .{}, &fingerprints);
            count += 1;
        }

        if (count == 0) return error.MissingFingerprint;
        try fingerprints.writeByte(']');
        try fingerprints.writeByte('}');
        const fingerprintJson = fingerprints.buffered();

        const media = std.mem.indexOf(u8, sdp, "m=") orelse return error.MissingMediaSection;
        const lineStart = if (media == 0 or sdp[media - 1] == '\n')
            media
        else
            (std.mem.lastIndexOfScalar(u8, sdp[0..media], '\n') orelse return error.InvalidSdp) + 1;

        var fingerprintHash: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(fingerprintJson, &fingerprintHash, .{});

        self.assertionMutex.lockUncancelable(self.io);
        defer self.assertionMutex.unlock(self.io);

        const now = std.Io.Clock.real.now(self.io).toSeconds();
        if (self.assertionLen == 0 or
            !std.meta.eql(self.assertionPublicKey, self.keyPair.public_key) or
            !std.mem.eql(u8, &self.assertionFingerprintHash, &fingerprintHash) or
            now < self.assertionIssuedAt or now -| self.assertionIssuedAt >= assertionRefreshSeconds)
        {
            self.assertionLen = try self.encodeAssertion(fingerprintJson, now);
            self.assertionPublicKey = self.keyPair.public_key;
            self.assertionFingerprintHash = fingerprintHash;
            self.assertionIssuedAt = now;
        }

        const encodedEnvelope = self.assertionBuffer[0..self.assertionLen];
        const lineLength = 11 + encodedEnvelope.len + 2;
        if (sdp.len + lineLength > output.len) return error.BufferTooSmall;

        @memcpy(output[0..lineStart], sdp[0..lineStart]);
        @memcpy(output[lineStart..][0..11], "a=identity:");
        @memcpy(output[lineStart + 11 ..][0..encodedEnvelope.len], encodedEnvelope);
        @memcpy(output[lineStart + 11 + encodedEnvelope.len ..][0..2], "\r\n");
        @memcpy(output[lineStart + lineLength ..][0 .. sdp.len - lineStart], sdp[lineStart..]);
        return output[0 .. sdp.len + lineLength];
    }

    fn encodeAssertion(self: *ServerIdentity, fingerprintJson: []const u8, now: i64) !usize {
        const publicKey = self.keyPair.public_key.toUncompressedSec1();
        var x: [64]u8 = undefined;
        var y: [64]u8 = undefined;
        const encodedX = Base64.encode(&x, publicKey[1..49]);
        const encodedY = Base64.encode(&y, publicKey[49..97]);

        var payloadBuffer: [512]u8 = undefined;
        var payloadWriter = std.Io.Writer.fixed(&payloadBuffer);
        const payload = .{
            .cpk = .{ .kty = "EC", .crv = "P-384", .x = encodedX, .y = encodedY },
            .iat = now,
            .exp = now + 315360000,
        };
        try std.json.Stringify.value(payload, .{}, &payloadWriter);

        const jwtHeader = "{\"alg\":\"ES384\",\"typ\":\"JWT\"}";
        var headerBuffer: [48]u8 = undefined;
        const encodedHeader = Base64.encode(&headerBuffer, jwtHeader);
        const payloadJson = payloadWriter.buffered();
        var encodedPayloadBuffer: [768]u8 = undefined;
        const encodedPayload = Base64.encode(&encodedPayloadBuffer, payloadJson);

        var signedBuffer: [12 * 1024]u8 = undefined;
        var signed = std.Io.Writer.fixed(&signedBuffer);
        try signed.writeAll(encodedHeader);
        try signed.writeByte('.');
        try signed.writeAll(encodedPayload);

        var noise: [Ecdsa.noise_length]u8 = undefined;
        try self.io.randomSecure(&noise);
        const jwtSignature = try self.keyPair.sign(signed.buffered(), noise);
        const jwtSignatureBytes = jwtSignature.toBytes();
        var signatureBuffer: [128]u8 = undefined;
        const encodedJwtSignature = Base64.encode(&signatureBuffer, &jwtSignatureBytes);

        var tokenBuffer: [2048]u8 = undefined;
        var token = std.Io.Writer.fixed(&tokenBuffer);
        try token.writeAll(signed.buffered());
        try token.writeByte('.');
        try token.writeAll(encodedJwtSignature);

        const detachedHeaderJson = "{\"alg\":\"ES384\"}";
        var detachedHeaderBuffer: [32]u8 = undefined;
        const detachedHeader = Base64.encode(&detachedHeaderBuffer, detachedHeaderJson);
        var encodedFingerprintsBuffer: [10924]u8 = undefined;
        const encodedFingerprints = Base64.encode(&encodedFingerprintsBuffer, fingerprintJson);

        signed = std.Io.Writer.fixed(&signedBuffer);
        try signed.writeAll(detachedHeader);
        try signed.writeByte('.');
        try signed.writeAll(encodedFingerprints);

        try self.io.randomSecure(&noise);
        const fingerprintSignature = try self.keyPair.sign(signed.buffered(), noise);
        const fingerprintSignatureBytes = fingerprintSignature.toBytes();
        const encodedFingerprintSignature = Base64.encode(&signatureBuffer, &fingerprintSignatureBytes);

        var detachedBuffer: [192]u8 = undefined;
        var detached = std.Io.Writer.fixed(&detachedBuffer);
        try detached.writeAll(detachedHeader);
        try detached.writeAll("..");
        try detached.writeAll(encodedFingerprintSignature);

        var assertionBuffer: [2048]u8 = undefined;
        var assertion = std.Io.Writer.fixed(&assertionBuffer);
        const assertionValue = .{
            .token = token.buffered(),
            .fingerprints = detached.buffered(),
        };
        try std.json.Stringify.value(assertionValue, .{}, &assertion);

        var envelopeBuffer: [4096]u8 = undefined;
        var envelope = std.Io.Writer.fixed(&envelopeBuffer);
        const envelopeValue = .{
            .idp = .{ .domain = "self", .protocol = "default" },
            .assertion = assertion.buffered(),
        };
        try std.json.Stringify.value(envelopeValue, .{}, &envelope);

        return std.base64.standard.Encoder.encode(&self.assertionBuffer, envelope.buffered()).len;
    }
};
