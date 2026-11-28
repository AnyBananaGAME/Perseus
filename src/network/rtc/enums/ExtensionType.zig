pub const ExtensionType = enum(u16) {
    SupportedGroups = 0x000A,
    EcPointFormats = 0x000B,
    SignatureAlgorithms = 0x000D,
    ExtendedMasterSecret = 0x0017,
    SupportedVersions = 0x002B,
    KeyShare = 0x0033,
    RenegotiationInfo = 0xFF01,
    _,
};
