//! Centralised security and resource limits for network sessions and tables.

/// Maximum time an unauthenticated client has to attach to a blind relay.
pub const RELAY_LOGIN_TIMEOUT_SECS: u64 = 10;

/// Maximum concurrent client connections on a standalone blind relay.
pub const RELAY_MAX_CONNECTIONS: usize = 4096;

/// Maximum concurrent client connections from a single IP (or IPv6 /64) on a standalone blind relay.
pub const RELAY_MAX_CONNECTIONS_PER_IP: usize = 64;

/// Maximum blind-relay frame body length (relay packets are at most 1500 bytes).
pub const RELAY_MAX_FRAME_BYTES: usize = 4096;

/// Maximum queued outbound bytes before dropping new relayed WireGuard packets
/// (applied on both blind relays and nodes without disconnecting the session).
pub const RELAY_PACKET_DROP_QUEUE_BYTES: usize = 256 * 1024;

/// Maximum queued outbound bytes per control or relay session for control frames
/// before closing it (a single `Synced` frame can be up to 4 MiB).
pub const SESSION_MAX_QUEUED_TX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum tracked flows per peer in `PacketFilter` (oldest evicted first).
pub const MAX_FLOWS_PER_PEER: usize = 16_384;

/// Maximum WireGuard local receiver indexes retained per peer (oldest pruned first).
pub const WG_MAX_INDEXES_PER_PEER: usize = 16;
