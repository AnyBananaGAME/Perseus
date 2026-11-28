pub const SctpState = enum {
    Closed,
    CookieWait,
    CookieEchoed,
    Established,
    ShutdownPending,
};
