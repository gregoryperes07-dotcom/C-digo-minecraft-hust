//! Minestom-RS: an incremental Rust reimplementation of the Minestom server framework.
//!
//! This is not Mojang's closed-source Minecraft client/server implementation. The
//! code is a clean Rust port of public Minestom behavior, validated against the
//! supplied upstream source archive where parity tests are available.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Coordinate and geometric primitives.
pub mod coordinate;
/// Coordinate conversions and packed index formats from Minestom.
pub mod coord_conversion;
/// Minecraft protocol states and packet serialization primitives.
pub mod network;
/// Basic TCP server and protocol status/ping implementation.
pub mod server;
/// World/chunk addressing primitives.
pub mod world;

/// Upstream Minestom source archive used as the porting baseline.
pub const UPSTREAM_SOURCE: &str = "Minestom-2026.12.17a-26.4.1";
/// Upstream Minecraft data version represented by the source archive.
pub const MINECRAFT_VERSION: &str = "26.4.1";
/// Protocol number copied from upstream `MinecraftConstants.PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: i32 = 779;
/// Version of this Rust port.
pub const PORT_VERSION: &str = env!("CARGO_PKG_VERSION");
