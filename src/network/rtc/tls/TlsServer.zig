const std = @import("std");
const builtin = @import("builtin");
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const X509 = std.crypto.Certificate;

const Ecdsa = @import("../Ecdsa.zig");
const RtcCertificate = @import("../Types/Certificate.zig").Certificate;

const oidEcPublicKey = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
const oidPrime256v1 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
const oidSecp384r1 = [_]u8{ 0x2b, 0x81, 0x04, 0x00, 0x22 };

pub const SigningKey = union(enum) {
    P256: EcdsaP256.KeyPair,
    P384: EcdsaP384.KeyPair,

    pub fn deinit(self: *SigningKey) void {
        switch (self.*) {
            .P256 => |*kp| std.crypto.secureZero(u8, &kp.secret_key.bytes),
            .P384 => |*kp| std.crypto.secureZero(u8, &kp.secret_key.bytes),
        }
    }
};

pub const TlsServer = struct {
    pub const maxCerts = 4;
    pub const maxDerStorage = 8192;

    const CertSlice = struct {
        offset: u16,
        len: u16,
    };

    derStorage: [maxDerStorage]u8 = undefined,
    certs: [maxCerts]CertSlice = undefined,
    certCount: usize = 0,
    key: SigningKey,

    pub fn init(
        io: std.Io,
        certPath: ?[]const u8,
        keyPath: ?[]const u8,
    ) !TlsServer {
        if ((certPath == null) != (keyPath == null)) return error.IncompleteTlsConfiguration;

        if (certPath) |certificate| {
            return loadFromFiles(io, certificate, keyPath.?);
        }

        const cwd = std.Io.Dir.cwd();
        try cwd.createDirPath(io, ".perseus");

        const certExists = fileExists(io, cwd, ".perseus/tls/cert.pem") catch |err| return err;
        const keyExists = fileExists(io, cwd, ".perseus/tls/key.pem") catch |err| return err;
        if (certExists != keyExists) return error.IncompleteTlsConfiguration;
        if (!certExists) try generateDefaultFiles(io);

        return loadFromFiles(io, ".perseus/tls/cert.pem", ".perseus/tls/key.pem");
    }

    pub fn initEphemeral(io: std.Io) !TlsServer {
        var cert = try RtcCertificate.generate(io);
        const keyPair = cert.keyPair;
        var server: TlsServer = .{
            .key = .{ .P256 = keyPair },
        };

        const der = cert.der();
        @memcpy(server.derStorage[0..der.len], der);
        server.certs[0] = .{ .offset = 0, .len = @intCast(der.len) };
        server.certCount = 1;
        cert.deinit();
        return server;
    }

    pub fn deinit(self: *TlsServer) void {
        self.key.deinit();
    }

    pub fn certDer(self: *const TlsServer, index: usize) []const u8 {
        const range = self.certs[index];
        return self.derStorage[range.offset..][0..range.len];
    }

    pub fn signServerKeyExchange(
        self: *const TlsServer,
        io: std.Io,
        clientRandom: [32]u8,
        serverRandom: [32]u8,
        serverParams: []const u8,
        sigOut: *[EcdsaP384.Signature.der_encoded_length_max]u8,
    ) !struct { hashAlg: u8, sigAlg: u8, der: []const u8 } {
        switch (self.key) {
            .P256 => |kp| {
                var hasher = Sha256.init(.{});
                hasher.update(&clientRandom);
                hasher.update(&serverRandom);
                hasher.update(serverParams);
                var digest: [Sha256.digest_length]u8 = undefined;
                hasher.final(&digest);

                const der = try Ecdsa.signDer(EcdsaP256, io, kp, digest, sigOut[0..EcdsaP256.Signature.der_encoded_length_max]);
                return .{ .hashAlg = 4, .sigAlg = 3, .der = der };
            },
            .P384 => |kp| {
                var hasher = Sha384.init(.{});
                hasher.update(&clientRandom);
                hasher.update(&serverRandom);
                hasher.update(serverParams);
                var digest: [Sha384.digest_length]u8 = undefined;
                hasher.final(&digest);

                const der = try Ecdsa.signDer(EcdsaP384, io, kp, digest, sigOut);
                return .{ .hashAlg = 5, .sigAlg = 3, .der = der };
            },
        }
    }

    pub fn signCertificateVerify(
        self: *const TlsServer,
        io: std.Io,
        transcriptHash: []const u8,
        sigOut: *[EcdsaP384.Signature.der_encoded_length_max]u8,
    ) !struct { scheme: u16, der: []const u8 } {
        const spaces: [64]u8 = @splat(0x20);
        const label = "TLS 1.3, server CertificateVerify\x00";

        switch (self.key) {
            .P256 => |kp| {
                var hasher = Sha256.init(.{});
                hasher.update(&spaces);
                hasher.update(label);
                hasher.update(transcriptHash);
                var digest: [Sha256.digest_length]u8 = undefined;
                hasher.final(&digest);

                const der = try Ecdsa.signDer(EcdsaP256, io, kp, digest, sigOut[0..EcdsaP256.Signature.der_encoded_length_max]);
                return .{ .scheme = 0x0403, .der = der };
            },
            .P384 => |kp| {
                var hasher = Sha384.init(.{});
                hasher.update(&spaces);
                hasher.update(label);
                hasher.update(transcriptHash);
                var digest: [Sha384.digest_length]u8 = undefined;
                hasher.final(&digest);

                const der = try Ecdsa.signDer(EcdsaP384, io, kp, digest, sigOut);
                return .{ .scheme = 0x0503, .der = der };
            },
        }
    }

    fn loadFromFiles(io: std.Io, certPath: []const u8, keyPath: []const u8) !TlsServer {
        const cwd = std.Io.Dir.cwd();

        var certPemBuf: [16384]u8 = undefined;
        const certPem = readFileInto(io, cwd, certPath, &certPemBuf) catch {
            return error.TlsCertificateLoadFailed;
        };

        var keyPemBuf: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &keyPemBuf);
        const keyPem = readFileInto(io, cwd, keyPath, &keyPemBuf) catch {
            return error.TlsPrivateKeyLoadFailed;
        };

        return fromPem(certPem, keyPem);
    }

    pub fn fromPem(certPem: []const u8, keyPem: []const u8) !TlsServer {
        var server: TlsServer = .{
            .key = undefined,
        };

        const certBegin = "-----BEGIN CERTIFICATE-----";
        const certEnd = "-----END CERTIFICATE-----";
        var searchPos: usize = 0;
        var derOffset: usize = 0;

        while (std.mem.indexOfPos(u8, certPem, searchPos, certBegin)) |start| {
            if (server.certCount >= maxCerts) return error.TlsCertificateLoadFailed;

            const bodyStart = start + certBegin.len;
            const end = std.mem.indexOfPos(u8, certPem, bodyStart, certEnd) orelse
                return error.TlsCertificateLoadFailed;

            const decoded = decodePemBase64(certPem[bodyStart..end], server.derStorage[derOffset..]) catch {
                return error.TlsCertificateLoadFailed;
            };

            server.certs[server.certCount] = .{
                .offset = @intCast(derOffset),
                .len = @intCast(decoded.len),
            };
            derOffset += decoded.len;
            server.certCount += 1;
            searchPos = end + certEnd.len;
        }

        if (server.certCount == 0) return error.TlsCertificateLoadFailed;

        const leafCert: X509 = .{ .buffer = server.certDer(0), .index = 0 };
        const parsedLeaf = leafCert.parse() catch return error.TlsCertificateLoadFailed;

        var key = parsePrivateKeyPem(keyPem) catch return error.TlsPrivateKeyLoadFailed;
        errdefer key.deinit();

        const certPubKey = parsedLeaf.pubKey();
        const matches = switch (key) {
            .P256 => |kp| blk: {
                const pubBytes = kp.public_key.toUncompressedSec1();
                break :blk std.mem.eql(u8, &pubBytes, certPubKey);
            },
            .P384 => |kp| blk: {
                const pubBytes = kp.public_key.toUncompressedSec1();
                break :blk std.mem.eql(u8, &pubBytes, certPubKey);
            },
        };
        if (!matches) return error.TlsCertificateKeyMismatch;

        server.key = key;
        return server;
    }

    fn generateDefaultFiles(io: std.Io) !void {
        const cwd = std.Io.Dir.cwd();
        var lock = try cwd.createFile(io, ".perseus/tls.lock", .{
            .truncate = false,
            .lock = .exclusive,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        });
        defer lock.close(io);

        const certExists = try fileExists(io, cwd, ".perseus/tls/cert.pem");
        const keyExists = try fileExists(io, cwd, ".perseus/tls/key.pem");
        if (certExists and keyExists) return;
        if (certExists != keyExists) return error.IncompleteTlsConfiguration;

        const stage = ".perseus/tls-stage";
        cwd.deleteTree(io, stage) catch {};
        try cwd.createDir(io, stage, .default_dir);
        defer cwd.deleteTree(io, stage) catch {};

        var cert = try RtcCertificate.generate(io);
        defer cert.deinit();

        var certPemBuf: [2048]u8 = undefined;
        const certPem = try encodePem("CERTIFICATE", cert.der(), &certPemBuf);

        var pkcs8Der: [67]u8 = undefined;
        defer std.crypto.secureZero(u8, &pkcs8Der);
        encodePkcs8P256(cert.keyPair.secret_key.toBytes(), &pkcs8Der);

        var keyPemBuf: [512]u8 = undefined;
        defer std.crypto.secureZero(u8, &keyPemBuf);
        const keyPem = try encodePem("PRIVATE KEY", &pkcs8Der, &keyPemBuf);

        try cwd.writeFile(io, .{
            .sub_path = stage ++ "/cert.pem",
            .data = certPem,
            .flags = .{ .exclusive = true },
        });

        {
            var keyFile = try cwd.createFile(io, stage ++ "/key.pem", .{
                .exclusive = true,
                .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
            });
            defer keyFile.close(io);
            try keyFile.writeStreamingAll(io, keyPem);
        }

        cwd.deleteDir(io, ".perseus/tls") catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
        try cwd.rename(stage, cwd, ".perseus/tls", io);
    }

    fn encodePkcs8P256(secret: [32]u8, out: *[67]u8) void {
        const prefix = [_]u8{
            0x30, 0x41,
            0x02, 0x01,
            0x00, 0x30,
            0x13, 0x06,
            0x07, 0x2a,
            0x86, 0x48,
            0xce, 0x3d,
            0x02, 0x01,
            0x06, 0x08,
            0x2a, 0x86,
            0x48, 0xce,
            0x3d, 0x03,
            0x01, 0x07,
            0x04, 0x27,
            0x30, 0x25,
            0x02, 0x01,
            0x01, 0x04,
            0x20,
        };
        @memcpy(out[0..prefix.len], &prefix);
        @memcpy(out[prefix.len..67], &secret);
    }

    fn encodePem(label: []const u8, der: []const u8, output: []u8) ![]const u8 {
        var writer = std.Io.Writer.fixed(output);
        try writer.print("-----BEGIN {s}-----\n", .{label});

        var b64Buf: [2048]u8 = undefined;
        const encoded = std.base64.standard.Encoder.encode(&b64Buf, der);
        var pos: usize = 0;

        while (pos < encoded.len) {
            const lineLen = @min(64, encoded.len - pos);
            try writer.writeAll(encoded[pos..][0..lineLen]);
            try writer.writeByte('\n');
            pos += lineLen;
        }

        try writer.print("-----END {s}-----\n", .{label});
        return writer.buffered();
    }

    fn parsePrivateKeyPem(pem: []const u8) !SigningKey {
        var derBuf: [1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &derBuf);

        if (extractPemBlock(pem, "PRIVATE KEY", &derBuf)) |der| {
            return parsePkcs8Key(der);
        }
        if (extractPemBlock(pem, "EC PRIVATE KEY", &derBuf)) |der| {
            return parseSec1EcKey(der, null);
        }

        return error.InvalidPrivateKey;
    }

    const Curve = enum { P256, P384 };

    fn parsePkcs8Key(der: []const u8) !SigningKey {
        const outer = try readDerTlv(der, 0x30);
        var pos: usize = 0;

        const ver = try readDerTlv(outer.value[pos..], 0x02);
        pos += ver.totalLen;

        const algSeq = try readDerTlv(outer.value[pos..], 0x30);
        pos += algSeq.totalLen;

        const algOid = try readDerTlv(algSeq.value, 0x06);
        if (!std.mem.eql(u8, algOid.value, &oidEcPublicKey)) return error.UnsupportedKeyType;

        const curveOid = try readDerTlv(algSeq.value[algOid.totalLen..], 0x06);
        const curve: Curve = if (std.mem.eql(u8, curveOid.value, &oidPrime256v1))
            .P256
        else if (std.mem.eql(u8, curveOid.value, &oidSecp384r1))
            .P384
        else
            return error.UnsupportedCurve;

        const keyOctet = try readDerTlv(outer.value[pos..], 0x04);
        return parseSec1EcKey(keyOctet.value, curve);
    }

    fn parseSec1EcKey(der: []const u8, hintCurve: ?Curve) !SigningKey {
        const seq = try readDerTlv(der, 0x30);
        var pos: usize = 0;

        const ver = try readDerTlv(seq.value[pos..], 0x02);
        if (ver.value.len != 1 or ver.value[0] != 1) return error.InvalidPrivateKey;
        pos += ver.totalLen;

        const privOctet = try readDerTlv(seq.value[pos..], 0x04);
        pos += privOctet.totalLen;

        var resolvedCurve = hintCurve;
        while (pos < seq.value.len) {
            const tag = seq.value[pos];
            const elem = try readDerTlv(seq.value[pos..], tag);
            pos += elem.totalLen;

            if (tag == 0xa0) {
                const oid = try readDerTlv(elem.value, 0x06);
                if (std.mem.eql(u8, oid.value, &oidPrime256v1)) {
                    resolvedCurve = .P256;
                } else if (std.mem.eql(u8, oid.value, &oidSecp384r1)) {
                    resolvedCurve = .P384;
                } else {
                    return error.UnsupportedCurve;
                }
            }
        }

        const curve: Curve = resolvedCurve orelse switch (privOctet.value.len) {
            32 => .P256,
            48 => .P384,
            else => return error.UnsupportedCurve,
        };

        switch (curve) {
            .P256 => {
                if (privOctet.value.len > 32) return error.InvalidPrivateKey;
                var secret: [32]u8 = @splat(0);
                defer std.crypto.secureZero(u8, &secret);
                @memcpy(secret[32 - privOctet.value.len ..], privOctet.value);

                const sk = try EcdsaP256.SecretKey.fromBytes(secret);
                return .{ .P256 = try EcdsaP256.KeyPair.fromSecretKey(sk) };
            },
            .P384 => {
                if (privOctet.value.len > 48) return error.InvalidPrivateKey;
                var secret: [48]u8 = @splat(0);
                defer std.crypto.secureZero(u8, &secret);
                @memcpy(secret[48 - privOctet.value.len ..], privOctet.value);

                const sk = try EcdsaP384.SecretKey.fromBytes(secret);
                return .{ .P384 = try EcdsaP384.KeyPair.fromSecretKey(sk) };
            },
        }
    }

    fn readDerTlv(input: []const u8, expectedTag: u8) !struct { value: []const u8, totalLen: usize } {
        if (input.len < 2 or input[0] != expectedTag) return error.InvalidDer;

        var headerLen: usize = 2;
        var valueLen: usize = input[1];
        if (valueLen & 0x80 != 0) {
            const lenBytes = valueLen & 0x7f;
            if (lenBytes == 0 or lenBytes > 2 or input.len < 2 + lenBytes) return error.InvalidDer;

            valueLen = 0;
            for (input[2 .. 2 + lenBytes]) |b| {
                valueLen = (valueLen << 8) | b;
            }
            headerLen = 2 + lenBytes;
        }

        if (headerLen + valueLen > input.len) return error.InvalidDer;
        return .{
            .value = input[headerLen .. headerLen + valueLen],
            .totalLen = headerLen + valueLen,
        };
    }

    fn extractPemBlock(pem: []const u8, label: []const u8, output: []u8) ?[]u8 {
        var beginBuf: [64]u8 = undefined;
        var endBuf: [64]u8 = undefined;
        const beginMarker = std.fmt.bufPrint(&beginBuf, "-----BEGIN {s}-----", .{label}) catch return null;
        const endMarker = std.fmt.bufPrint(&endBuf, "-----END {s}-----", .{label}) catch return null;

        const start = std.mem.indexOf(u8, pem, beginMarker) orelse return null;
        const bodyStart = start + beginMarker.len;
        const end = std.mem.indexOfPos(u8, pem, bodyStart, endMarker) orelse return null;
        return decodePemBase64(pem[bodyStart..end], output) catch null;
    }

    fn decodePemBase64(body: []const u8, output: []u8) ![]u8 {
        var clean: [8192]u8 = undefined;
        var cleanLen: usize = 0;

        for (body) |ch| {
            if (ch == '\r' or ch == '\n' or ch == ' ' or ch == '\t') continue;
            if (cleanLen >= clean.len) return error.BufferTooSmall;
            clean[cleanLen] = ch;
            cleanLen += 1;
        }

        const decodedLen = try std.base64.standard.Decoder.calcSizeForSlice(clean[0..cleanLen]);
        if (decodedLen > output.len) return error.BufferTooSmall;

        try std.base64.standard.Decoder.decode(output[0..decodedLen], clean[0..cleanLen]);
        return output[0..decodedLen];
    }

    fn fileExists(io: std.Io, dir: std.Io.Dir, subPath: []const u8) !bool {
        var file = dir.openFile(io, subPath, .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        file.close(io);
        return true;
    }

    fn readFileInto(io: std.Io, dir: std.Io.Dir, subPath: []const u8, buffer: []u8) ![]u8 {
        var file = if (std.fs.path.isAbsolute(subPath))
            try std.Io.Dir.openFileAbsolute(io, subPath, .{})
        else
            try dir.openFile(io, subPath, .{});
        defer file.close(io);

        const stat = try file.stat(io);
        if (stat.size == 0 or stat.size > buffer.len) return error.FileTooLarge;

        const size: usize = @intCast(stat.size);
        const readLen = try file.readPositionalAll(io, buffer[0..size], 0);
        if (readLen != size) return error.UnexpectedEof;
        return buffer[0..size];
    }
};
