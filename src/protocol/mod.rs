//! Minecraft network protocol subsystem.
//!
//! Public APIs in this module are being stabilized against the upstream packet
//! model; individual field-level API documentation is tracked with each codec.
#![allow(missing_docs)]
pub mod compression;
pub mod configuration;
pub mod connection;
pub mod crypto;
pub mod frame;
pub mod packets;
pub mod registry;
pub mod transport;
mod vanilla_registry;
pub use compression::{CompressionConfig, CompressionError};
pub use configuration::{
    ClientSelectKnownPacksPacket, KnownPackEntry, KnownPacksPacket, RegistryDataEntry,
    RegistryDataPacket, RegistryTag, RegistryTags, SelectKnownPacksPacket, TagsPacket,
    UpdateEnabledFeaturesPacket,
};
pub use connection::{ConnectionMachine, Handshake, HandshakeIntent, StateError};
pub use crypto::{
    derive_session_keys, x25519_public_key_from_x509, Aes128Cfb8, CryptoError, SessionKeys,
    X25519KeyPair,
};
pub use frame::{FrameDecoder, FrameError, FrameIo};
pub use packets::{
    ApplyOptionsPacket, ClientConfigurationAckPacket, ClientEncryptionResponsePacket,
    ClientFinishConfigurationPacket, ClientLoginAcknowledgedPacket, ClientLoginStartPacket,
    ClientOptionsAppliedPacket, ConfigurationDisconnectPacket, ConnectionOptions,
    EncryptionRequestPacket, FinishConfigurationPacket, GameProfile, LoginDisconnectPacket,
    LoginSuccessPacket, PacketCodecError, PingPacket, ProfileProperty, SetCompressionPacket,
    StartConfigurationPacket, StatusResponsePacket,
};
pub use registry::{PacketDescriptor, PacketDirection, PacketRegistry, RegistryError};
pub use transport::{DecodedPacket, ProtocolConnection, ProtocolRole, TransportError};
