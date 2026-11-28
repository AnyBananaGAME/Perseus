const std = @import("std");
const Ghash = std.crypto.onetimeauth.Ghash;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;

const CipherSuite = @import("./enums/CipherSuite.zig").CipherSuite;
const ContentType = @import("./enums/ContentType.zig").ContentType;

pub const CipherState = @import("./Types/CipherState.zig").CipherState;
pub const ReplayWindow = @import("./Types/ReplayWindow.zig").ReplayWindow;
pub const TrafficKeys = @import("./Types/TrafficKeys.zig").TrafficKeys;

pub const dtls12Version: u16 = 0xFEFD;
pub const tls12Version: u16 = 0x0303;
pub const tls13Version: u16 = 0x0304;
pub const headerLen: usize = 13;
pub const tlsHeaderLen: usize = 5;
pub const tlsMaxPlaintext: usize = 16384;
pub const tagLen: usize = 16;
pub const maxRecordOverhead: usize = headerLen + 8 + tagLen;

/// TLS 1.2 / DTLS 1.2 PRF
pub fn prf(
    suite: CipherSuite,
    secret: []const u8,
    label: []const u8,
    seed: []const u8,
    output: []u8,
) void {
    if (suite.usesSha384()) {
        pHash(HmacSha384, secret, label, seed, output);
    } else {
        pHash(HmacSha256, secret, label, seed, output);
    }
}

fn pHash(
    comptime Hmac: type,
    secret: []const u8,
    label: []const u8,
    seed: []const u8,
    output: []u8,
) void {
    var a: [Hmac.mac_length]u8 = undefined;
    var first = Hmac.init(secret);
    first.update(label);
    first.update(seed);
    first.final(&a);

    var offset: usize = 0;
    while (offset < output.len) {
        var block: [Hmac.mac_length]u8 = undefined;
        var mac = Hmac.init(secret);
        mac.update(&a);
        mac.update(label);
        mac.update(seed);
        mac.final(&block);

        const copyLen = @min(block.len, output.len - offset);
        @memcpy(output[offset..][0..copyLen], block[0..copyLen]);
        offset += copyLen;

        if (offset < output.len) {
            var nextA: [Hmac.mac_length]u8 = undefined;
            Hmac.create(&nextA, &a, secret);
            a = nextA;
        }
    }
}

pub fn deriveMasterSecret(
    suite: CipherSuite,
    preMasterSecret: []const u8,
    clientRandom: [32]u8,
    serverRandom: [32]u8,
) [48]u8 {
    var seed: [64]u8 = undefined;
    @memcpy(seed[0..32], &clientRandom);
    @memcpy(seed[32..64], &serverRandom);

    var master: [48]u8 = undefined;
    prf(suite, preMasterSecret, "master secret", &seed, &master);
    return master;
}

pub fn deriveExtendedMasterSecret(
    suite: CipherSuite,
    preMasterSecret: []const u8,
    sessionHash: []const u8,
) [48]u8 {
    var master: [48]u8 = undefined;
    prf(suite, preMasterSecret, "extended master secret", sessionHash, &master);
    return master;
}

pub fn deriveTrafficKeys(
    suite: CipherSuite,
    masterSecret: [48]u8,
    clientRandom: [32]u8,
    serverRandom: [32]u8,
) TrafficKeys {
    var seed: [64]u8 = undefined;
    @memcpy(seed[0..32], &serverRandom);
    @memcpy(seed[32..64], &clientRandom);

    const keyLen = suite.keyLength();
    const ivLen = suite.ivLength();
    var keyBlock: [96]u8 = undefined;
    defer std.crypto.secureZero(u8, &keyBlock);

    const needed = 2 * keyLen + 2 * ivLen;
    prf(suite, &masterSecret, "key expansion", &seed, keyBlock[0..needed]);

    const clientKey = keyBlock[0..keyLen];
    const serverKey = keyBlock[keyLen .. 2 * keyLen];
    const clientIv = keyBlock[2 * keyLen .. 2 * keyLen + ivLen];
    const serverIv = keyBlock[2 * keyLen + ivLen .. needed];
    return .{
        .clientWrite = CipherState.init(suite, clientKey, clientIv),
        .serverWrite = CipherState.init(suite, serverKey, serverIv),
    };
}

pub fn writePlaintextRecord(
    contentType: ContentType,
    epoch: u16,
    seq: u48,
    payload: []const u8,
    output: []u8,
) ![]u8 {
    const total = headerLen + payload.len;
    if (total > output.len or payload.len > std.math.maxInt(u16))
        return error.BufferTooSmall;

    writeHeader(output[0..headerLen], contentType, epoch, seq, @intCast(payload.len));
    @memcpy(output[headerLen..total], payload);
    return output[0..total];
}

/// Seals a DTLS 1.2 AEAD record directly into `output`.
pub fn sealRecord(
    state: *CipherState,
    contentType: ContentType,
    epoch: u16,
    seq: u48,
    payload: []const u8,
    output: []u8,
) ![]u8 {
    const explicitLen = state.suite.explicitNonceLength();
    const fragLen = explicitLen + payload.len + tagLen;
    const total = headerLen + fragLen;
    if (total > output.len or fragLen > std.math.maxInt(u16))
        return error.BufferTooSmall;

    writeHeader(output[0..headerLen], contentType, epoch, seq, @intCast(fragLen));

    var aad: [13]u8 = undefined;
    buildAad(&aad, epoch, seq, contentType, @intCast(payload.len));

    var nonce: [12]u8 = undefined;
    buildNonce(state, epoch, seq, &nonce);

    if (explicitLen == 8) {
        @memcpy(output[headerLen..][0..8], aad[0..8]);
    }

    const cipher = output[headerLen + explicitLen ..][0..payload.len];
    const tag = output[headerLen + explicitLen + payload.len ..][0..tagLen];

    try seal(state, cipher, tag, payload, &aad, nonce);

    return output[0..total];
}

/// Opens a DTLS 1.2 AEAD record fragment in-place and returns the plaintext slice.
pub fn openRecordInPlace(
    state: *CipherState,
    contentType: ContentType,
    epoch: u16,
    seq: u48,
    fragment: []u8,
) ![]u8 {
    const explicitLen = state.suite.explicitNonceLength();
    if (fragment.len < explicitLen + tagLen) return error.RecordTooShort;

    const plainLen = fragment.len - explicitLen - tagLen;
    var aad: [13]u8 = undefined;
    buildAad(&aad, epoch, seq, contentType, @intCast(plainLen));

    var nonce: [12]u8 = undefined;
    if (explicitLen == 8) {
        @memcpy(nonce[0..4], state.iv[0..4]);
        @memcpy(nonce[4..12], fragment[0..8]);
    } else {
        buildNonce(state, epoch, seq, &nonce);
    }

    const cipher = fragment[explicitLen..][0..plainLen];
    const tag = fragment[explicitLen + plainLen ..][0..tagLen].*;

    try open(state, cipher, tag, &aad, nonce);

    return cipher;
}

/// Seals a TLS 1.2 AEAD record directly into `output`.
pub fn sealTlsRecord(
    state: *CipherState,
    contentType: ContentType,
    seq: u64,
    payload: []const u8,
    output: []u8,
) ![]u8 {
    const explicitLen = state.suite.explicitNonceLength();
    const fragLen = explicitLen + payload.len + tagLen;
    const total = tlsHeaderLen + fragLen;
    if (total > output.len or fragLen > std.math.maxInt(u16))
        return error.BufferTooSmall;

    output[0] = @backingInt(contentType);
    std.mem.writeInt(u16, output[1..3], tls12Version, .big);
    std.mem.writeInt(u16, output[3..5], @intCast(fragLen), .big);

    var aad: [13]u8 = undefined;
    std.mem.writeInt(u64, aad[0..8], seq, .big);
    aad[8] = @backingInt(contentType);
    std.mem.writeInt(u16, aad[9..11], tls12Version, .big);
    std.mem.writeInt(u16, aad[11..13], @intCast(payload.len), .big);

    var nonce: [12]u8 = undefined;
    buildSeqNonce(state, seq, &nonce);

    if (explicitLen == 8) {
        @memcpy(output[tlsHeaderLen..][0..8], aad[0..8]);
    }

    const cipher = output[tlsHeaderLen + explicitLen ..][0..payload.len];
    const tag = output[tlsHeaderLen + explicitLen + payload.len ..][0..tagLen];

    try seal(state, cipher, tag, payload, &aad, nonce);

    return output[0..total];
}

/// Opens a TLS 1.2 AEAD record fragment in-place and returns the plaintext slice.
pub fn openTlsRecordInPlace(
    state: *CipherState,
    contentType: ContentType,
    seq: u64,
    fragment: []u8,
) ![]u8 {
    const explicitLen = state.suite.explicitNonceLength();
    if (fragment.len < explicitLen + tagLen) return error.RecordTooShort;

    const plainLen = fragment.len - explicitLen - tagLen;
    var aad: [13]u8 = undefined;
    std.mem.writeInt(u64, aad[0..8], seq, .big);
    aad[8] = @backingInt(contentType);
    std.mem.writeInt(u16, aad[9..11], tls12Version, .big);
    std.mem.writeInt(u16, aad[11..13], @intCast(plainLen), .big);

    var nonce: [12]u8 = undefined;
    if (explicitLen == 8) {
        @memcpy(nonce[0..4], state.iv[0..4]);
        @memcpy(nonce[4..12], fragment[0..8]);
    } else {
        buildSeqNonce(state, seq, &nonce);
    }

    const cipher = fragment[explicitLen..][0..plainLen];
    const tag = fragment[explicitLen + plainLen ..][0..tagLen].*;

    try open(state, cipher, tag, &aad, nonce);

    return cipher;
}

/// Seals a TLS 1.3 AEAD record directly into `output` with inner content type appended.
pub fn sealTls13Record(
    state: *CipherState,
    innerContentType: ContentType,
    seq: u64,
    payload: []const u8,
    output: []u8,
) ![]u8 {
    const innerLen = payload.len + 1;
    const fragLen = innerLen + tagLen;
    const total = tlsHeaderLen + fragLen;
    if (total > output.len or fragLen > std.math.maxInt(u16))
        return error.BufferTooSmall;

    output[0] = @backingInt(ContentType.ApplicationData);
    std.mem.writeInt(u16, output[1..3], tls12Version, .big);
    std.mem.writeInt(u16, output[3..5], @intCast(fragLen), .big);

    const aad = output[0..tlsHeaderLen];
    var nonce: [12]u8 = state.iv;
    var seqBytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &seqBytes, seq, .big);
    for (0..8) |i| {
        nonce[4 + i] ^= seqBytes[i];
    }

    const cipher = output[tlsHeaderLen..][0..innerLen];
    @memcpy(cipher[0..payload.len], payload);
    cipher[payload.len] = @backingInt(innerContentType);
    const tag = output[tlsHeaderLen + innerLen ..][0..tagLen];

    try seal(state, cipher, tag, cipher, aad, nonce);

    return output[0..total];
}

/// Opens a TLS 1.3 AEAD record fragment in-place and returns the inner content type and plaintext.
pub fn openTls13RecordInPlace(
    state: *CipherState,
    header: *const [tlsHeaderLen]u8,
    seq: u64,
    fragment: []u8,
) !struct { contentType: ContentType, payload: []u8 } {
    if (fragment.len < 1 + tagLen) return error.RecordTooShort;

    const innerLen = fragment.len - tagLen;
    var nonce: [12]u8 = state.iv;
    var seqBytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &seqBytes, seq, .big);
    for (0..8) |i| {
        nonce[4 + i] ^= seqBytes[i];
    }

    const cipher = fragment[0..innerLen];
    const tag = fragment[innerLen..][0..tagLen].*;

    try open(state, cipher, tag, header, nonce);

    // Strip trailing zero padding to locate the inner content type byte
    var end = cipher.len;
    while (end > 0 and cipher[end - 1] == 0) {
        end -= 1;
    }
    if (end == 0) return error.InvalidRecord;
    return .{
        .contentType = @fromBackingInt(cipher[end - 1]),
        .payload = cipher[0 .. end - 1],
    };
}

inline fn seal(
    state: *CipherState,
    cipher: []u8,
    tag: *[tagLen]u8,
    plain: []const u8,
    aad: []const u8,
    nonce: [12]u8,
) !void {
    switch (state.prepared) {
        inline .aes128Gcm, .aes256Gcm => |*ctx| gcmEncryptPrepared(
            @TypeOf(ctx.aes),
            &ctx.aes,
            &ctx.ghash,
            cipher,
            tag,
            plain,
            aad,
            nonce,
        ),
        .chaCha20Poly1305 => |key| ChaCha20Poly1305.encrypt(cipher, tag, plain, aad, nonce, key),
        .none => return error.CipherNotInitialized,
    }
}

inline fn open(
    state: *CipherState,
    cipher: []u8,
    tag: [tagLen]u8,
    aad: []const u8,
    nonce: [12]u8,
) !void {
    switch (state.prepared) {
        inline .aes128Gcm, .aes256Gcm => |*ctx| try gcmDecryptPrepared(
            @TypeOf(ctx.aes),
            &ctx.aes,
            &ctx.ghash,
            cipher,
            tag,
            aad,
            nonce,
        ),
        .chaCha20Poly1305 => |key| ChaCha20Poly1305.decrypt(cipher, cipher, tag, aad, nonce, key) catch {
            return error.AuthenticationFailed;
        },
        .none => return error.CipherNotInitialized,
    }
}

inline fn ctrFast(
    comptime AesCtx: type,
    aes: *const AesCtx,
    dst: []u8,
    src: []const u8,
    counterBlock: [16]u8,
) void {
    const parallelCount = AesCtx.block.parallel.optimal_parallel_blocks;
    const wideLen = parallelCount * 16;
    var i: usize = 0;
    var cnt: u32 = std.mem.readInt(u32, counterBlock[12..16], .big);

    if (src.len >= wideLen) {
        var counters: [wideLen]u8 = undefined;
        inline for (0..parallelCount) |j| {
            counters[j * 16 ..][0..16].* = counterBlock;
        }
        while (i + wideLen <= src.len) : (i += wideLen) {
            inline for (0..parallelCount) |j| {
                std.mem.writeInt(u32, counters[j * 16 + 12 ..][0..4], cnt +% @as(u32, j), .big);
            }
            cnt +%= parallelCount;
            aes.xorWide(parallelCount, dst[i..][0..wideLen], src[i..][0..wideLen], counters);
        }
    }

    const rem = src.len - i;
    if (rem == 0) return;

    if (rem <= 16) {
        var ctr = counterBlock;
        std.mem.writeInt(u32, ctr[12..16], cnt, .big);
        var ks: [16]u8 = undefined;
        aes.encrypt(&ks, &ctr);
        for (dst[i..], src[i..], ks[0..rem]) |*d, s, k| d.* = s ^ k;
        return;
    }

    if (rem <= 64 and parallelCount >= 4) {
        var counters4: [64]u8 = undefined;
        inline for (0..4) |j| {
            counters4[j * 16 ..][0..16].* = counterBlock;
            std.mem.writeInt(u32, counters4[j * 16 + 12 ..][0..4], cnt +% @as(u32, j), .big);
        }
        var ks4: [64]u8 = undefined;
        aes.encryptWide(4, &ks4, &counters4);
        for (dst[i..], src[i..], ks4[0..rem]) |*d, s, k| d.* = s ^ k;
        return;
    }

    var counters: [wideLen]u8 = undefined;
    inline for (0..parallelCount) |j| {
        counters[j * 16 ..][0..16].* = counterBlock;
        std.mem.writeInt(u32, counters[j * 16 + 12 ..][0..4], cnt +% @as(u32, j), .big);
    }
    var ks: [wideLen]u8 = undefined;
    aes.encryptWide(parallelCount, &ks, &counters);
    for (dst[i..], src[i..], ks[0..rem]) |*d, s, k| d.* = s ^ k;
}

inline fn gcmEncryptPrepared(
    comptime AesCtx: type,
    aes: *const AesCtx,
    ghash: *Ghash,
    cipher: []u8,
    tagOut: *[tagLen]u8,
    plainSlice: []const u8,
    aad: []const u8,
    nonce: [12]u8,
) void {
    var j: [16]u8 = undefined;
    j[0..12].* = nonce;
    std.mem.writeInt(u32, j[12..16], 1, .big);

    var tagMask: [16]u8 = undefined;
    aes.encrypt(&tagMask, &j);

    std.mem.writeInt(u32, j[12..16], 2, .big);
    ctrFast(AesCtx, aes, cipher, plainSlice, j);

    var aadBlock: [16]u8 = @splat(0);
    @memcpy(aadBlock[0..aad.len], aad);

    ghash.acc = 0;
    ghash.leftover = 0;
    ghash.update(&aadBlock);
    ghash.update(cipher);
    ghash.pad();

    var lengthsBlock: [16]u8 = undefined;
    std.mem.writeInt(u64, lengthsBlock[0..8], @as(u64, aad.len) * 8, .big);
    std.mem.writeInt(u64, lengthsBlock[8..16], @as(u64, plainSlice.len) * 8, .big);
    ghash.update(&lengthsBlock);
    std.mem.writeInt(u128, tagOut, ghash.acc, .big);
    ghash.acc = 0;
    for (tagMask, 0..) |x, i| {
        tagOut[i] ^= x;
    }
}

inline fn gcmDecryptPrepared(
    comptime AesCtx: type,
    aes: *const AesCtx,
    ghash: *Ghash,
    inPlaceBuf: []u8,
    tag: [tagLen]u8,
    aad: []const u8,
    nonce: [12]u8,
) !void {
    var j: [16]u8 = undefined;
    j[0..12].* = nonce;
    std.mem.writeInt(u32, j[12..16], 1, .big);

    var tagMask: [16]u8 = undefined;
    aes.encrypt(&tagMask, &j);

    var aadBlock: [16]u8 = @splat(0);
    @memcpy(aadBlock[0..aad.len], aad);

    ghash.acc = 0;
    ghash.leftover = 0;
    ghash.update(&aadBlock);
    ghash.update(inPlaceBuf);
    ghash.pad();

    var lengthsBlock: [16]u8 = undefined;
    std.mem.writeInt(u64, lengthsBlock[0..8], @as(u64, aad.len) * 8, .big);
    std.mem.writeInt(u64, lengthsBlock[8..16], @as(u64, inPlaceBuf.len) * 8, .big);
    ghash.update(&lengthsBlock);

    var computedTag: [tagLen]u8 = undefined;
    std.mem.writeInt(u128, &computedTag, ghash.acc, .big);
    ghash.acc = 0;
    for (tagMask, 0..) |x, i| {
        computedTag[i] ^= x;
    }

    if (!std.crypto.timing_safe.eql([tagLen]u8, computedTag, tag)) {
        std.crypto.secureZero(u8, &computedTag);
        return error.AuthenticationFailed;
    }

    std.mem.writeInt(u32, j[12..16], 2, .big);
    ctrFast(AesCtx, aes, inPlaceBuf, inPlaceBuf, j);
}

inline fn writeHeader(
    out: *[headerLen]u8,
    contentType: ContentType,
    epoch: u16,
    seq: u48,
    length: u16,
) void {
    out[0] = @backingInt(contentType);
    std.mem.writeInt(u16, out[1..3], dtls12Version, .big);
    std.mem.writeInt(u16, out[3..5], epoch, .big);
    std.mem.writeInt(u48, out[5..11], seq, .big);
    std.mem.writeInt(u16, out[11..13], length, .big);
}

inline fn buildAad(
    aad: *[13]u8,
    epoch: u16,
    seq: u48,
    contentType: ContentType,
    plainLen: u16,
) void {
    std.mem.writeInt(u16, aad[0..2], epoch, .big);
    std.mem.writeInt(u48, aad[2..8], seq, .big);
    aad[8] = @backingInt(contentType);
    std.mem.writeInt(u16, aad[9..11], dtls12Version, .big);
    std.mem.writeInt(u16, aad[11..13], plainLen, .big);
}

inline fn buildNonce(state: *const CipherState, epoch: u16, seq: u48, nonce: *[12]u8) void {
    if (state.suite == .EcdheEcdsaChaCha20Poly1305Sha256) {
        nonce.* = state.iv;
        var seqBytes: [8]u8 = undefined;
        std.mem.writeInt(u16, seqBytes[0..2], epoch, .big);
        std.mem.writeInt(u48, seqBytes[2..8], seq, .big);
        for (0..8) |i| {
            nonce[4 + i] ^= seqBytes[i];
        }
    } else {
        @memcpy(nonce[0..4], state.iv[0..4]);
        std.mem.writeInt(u16, nonce[4..6], epoch, .big);
        std.mem.writeInt(u48, nonce[6..12], seq, .big);
    }
}

inline fn buildSeqNonce(state: *const CipherState, seq: u64, nonce: *[12]u8) void {
    if (state.suite == .EcdheEcdsaChaCha20Poly1305Sha256) {
        nonce.* = state.iv;
        var seqBytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &seqBytes, seq, .big);
        for (0..8) |i| {
            nonce[4 + i] ^= seqBytes[i];
        }
    } else {
        @memcpy(nonce[0..4], state.iv[0..4]);
        std.mem.writeInt(u64, nonce[4..12], seq, .big);
    }
}

test "TLS and DTLS record round trips" {
    const suites = [_]CipherSuite{
        .EcdheEcdsaAes128GcmSha256,
        .EcdheEcdsaAes256GcmSha384,
        .EcdheEcdsaChaCha20Poly1305Sha256,
    };
    const clientRandom: [32]u8 = @splat(0x11);
    const serverRandom: [32]u8 = @splat(0x22);
    const pms: [32]u8 = @splat(0x33);
    const payload = "Perseus Tiny WebRTC zero-alloc DTLS record payload";

    for (suites) |suite| {
        const master = deriveMasterSecret(suite, &pms, clientRandom, serverRandom);
        var keys = deriveTrafficKeys(suite, master, clientRandom, serverRandom);
        defer keys.deinit();

        var wire: [256]u8 = undefined;
        const sealed = try sealRecord(&keys.serverWrite, .ApplicationData, 1, 42, payload, &wire);
        const opened = try openRecordInPlace(
            &keys.serverWrite,
            .ApplicationData,
            1,
            42,
            sealed[headerLen..],
        );
        try std.testing.expectEqualStrings(payload, opened);

        // Tampering with ciphertext must fail authentication.
        const sealed2 = try sealRecord(&keys.serverWrite, .ApplicationData, 1, 43, payload, &wire);
        sealed2[sealed2.len - 1] ^= 0x01;
        try std.testing.expectError(
            error.AuthenticationFailed,
            openRecordInPlace(&keys.serverWrite, .ApplicationData, 1, 43, sealed2[headerLen..]),
        );

        const tlsSealed = try sealTlsRecord(&keys.serverWrite, .ApplicationData, 7, payload, &wire);
        const tlsOpened = try openTlsRecordInPlace(
            &keys.serverWrite,
            .ApplicationData,
            7,
            tlsSealed[tlsHeaderLen..],
        );
        try std.testing.expectEqualStrings(payload, tlsOpened);

        const tls13Sealed = try sealTls13Record(&keys.serverWrite, .ApplicationData, 9, payload, &wire);
        const tls13Opened = try openTls13RecordInPlace(
            &keys.serverWrite,
            tls13Sealed[0..tlsHeaderLen],
            9,
            tls13Sealed[tlsHeaderLen..],
        );
        try std.testing.expectEqual(ContentType.ApplicationData, tls13Opened.contentType);
        try std.testing.expectEqualStrings(payload, tls13Opened.payload);
    }
}
