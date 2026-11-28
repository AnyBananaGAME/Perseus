pub const NetherNet = @import("./nethernet.zig").NetherNet;
pub const LanDiscovery = @import("./discovery/lan.zig").LanDiscovery;
pub const HttpSignaling = @import("./signaling/http.zig").HttpSignaling;

pub const DiscoveryPacketType = @import("./enums/DiscoveryPacketType.zig").DiscoveryPacketType;
pub const NethernetSignalType = @import("./enums/NethernetSignalType.zig").NethernetSignalType;
pub const NetherNetDataChannel = @import("./enums/NetherNetDataChannel.zig").NetherNetDataChannel;
pub const NetherNetPeerEvent = @import("./enums/NetherNetPeerEvent.zig").NetherNetPeerEvent;

pub const DiscoveryPacket = @import("./packets/DiscoveryPacket.zig").DiscoveryPacket;

pub const ServerAdvertisement = @import("./Types/ServerAdvertisement.zig").ServerAdvertisement;
pub const ServerIdentity = @import("./Types/ServerIdentity.zig").ServerIdentity;
pub const NetherNetSignalingOptions = @import("./Types/NetherNetSignalingOptions.zig").NetherNetSignalingOptions;
pub const NethernetSignal = @import("./Types/NethernetSignal.zig").NethernetSignal;
pub const NetherNetDataCallback = @import("./Types/NetherNetDataCallback.zig").NetherNetDataCallback;
pub const NetherNetStateCallback = @import("./Types/NetherNetStateCallback.zig").NetherNetStateCallback;
pub const PeerMap = @import("./Types/PeerMap.zig").PeerMap;

test {
    _ = NetherNet;
    _ = LanDiscovery;
    _ = ServerAdvertisement;
    _ = ServerIdentity;
    _ = NethernetSignal;
    _ = PeerMap;
}
