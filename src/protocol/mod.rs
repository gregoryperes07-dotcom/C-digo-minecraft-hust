//! Minecraft network protocol subsystem.
//!
//! Public APIs in this module are being stabilized against the upstream packet
//! model; individual field-level API documentation is tracked with each codec.
#![allow(missing_docs)]
pub mod compression;
pub mod connection;
pub mod crypto;
pub mod frame;
pub mod registry;
mod vanilla_registry;
pub use compression::{CompressionConfig, CompressionError};
pub use connection::{ConnectionMachine, Handshake, HandshakeIntent, StateError};
pub use crypto::{Aes128Cfb8, CryptoError, X25519KeyPair};
pub use frame::{FrameDecoder, FrameError, FrameIo};
pub use registry::{PacketDescriptor, PacketDirection, PacketRegistry, RegistryError};
