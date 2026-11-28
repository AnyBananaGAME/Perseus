pub const CipherSuite = enum(u16) {
    EcdheEcdsaAes128GcmSha256 = 0xC02B,
    EcdheEcdsaAes256GcmSha384 = 0xC02C,
    EcdheEcdsaChaCha20Poly1305Sha256 = 0xCCA9,

    pub fn keyLength(self: CipherSuite) usize {
        return switch (self) {
            .EcdheEcdsaAes128GcmSha256 => 16,
            .EcdheEcdsaAes256GcmSha384, .EcdheEcdsaChaCha20Poly1305Sha256 => 32,
        };
    }

    pub fn ivLength(self: CipherSuite) usize {
        return switch (self) {
            .EcdheEcdsaAes128GcmSha256, .EcdheEcdsaAes256GcmSha384 => 4,
            .EcdheEcdsaChaCha20Poly1305Sha256 => 12,
        };
    }

    pub fn explicitNonceLength(self: CipherSuite) usize {
        return switch (self) {
            .EcdheEcdsaAes128GcmSha256, .EcdheEcdsaAes256GcmSha384 => 8,
            .EcdheEcdsaChaCha20Poly1305Sha256 => 0,
        };
    }

    pub fn usesSha384(self: CipherSuite) bool {
        return self == .EcdheEcdsaAes256GcmSha384;
    }
};
