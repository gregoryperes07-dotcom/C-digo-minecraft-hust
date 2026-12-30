//! Integrated protocol connection pipeline: encryption → framing → compression → packet registry.
use super::{
    Aes128Cfb8, CompressionConfig, CompressionError, ConnectionMachine, FrameDecoder, FrameError,
    FrameIo, PacketDescriptor, PacketDirection, PacketRegistry, StateError,
};
use crate::network::{ConnectionState, PacketBuffer, ProtocolError};

/// Local endpoint role determines inbound and outbound packet directions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolRole {
    Client,
    Server,
}

/// Errors raised by the integrated packet pipeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportError {
    Frame(FrameError),
    Compression(CompressionError),
    Protocol(ProtocolError),
    State(StateError),
    UnknownPacket {
        state: ConnectionState,
        direction: PacketDirection,
        id: i32,
    },
    UnknownPacketName {
        state: ConnectionState,
        direction: PacketDirection,
        name: String,
    },
    CompressionAlreadyEnabled,
    EncryptionAlreadyEnabled,
    Io(String),
}
impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for TransportError {}
impl From<FrameError> for TransportError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}
impl From<CompressionError> for TransportError {
    fn from(value: CompressionError) -> Self {
        Self::Compression(value)
    }
}
impl From<ProtocolError> for TransportError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}
impl From<StateError> for TransportError {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

/// One decoded packet after framing, decryption, optional decompression, and ID lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedPacket {
    /// Packet descriptor resolved in the active protocol state.
    pub descriptor: PacketDescriptor,
    /// Packet payload bytes after the VarInt packet ID.
    pub body: Vec<u8>,
}

/// Stateful Minecraft protocol pipeline for one TCP connection.
pub struct ProtocolConnection {
    role: ProtocolRole,
    inbound_state: ConnectionMachine,
    outbound_state: ConnectionMachine,
    registry: PacketRegistry,
    frames: FrameDecoder,
    maximum_frame: usize,
    compression: Option<CompressionConfig>,
    decryptor: Option<Aes128Cfb8>,
    encryptor: Option<Aes128Cfb8>,
}
impl ProtocolConnection {
    /// Creates a connection using the complete Minestom 26.4.1 packet registry.
    pub fn vanilla(role: ProtocolRole, maximum_frame: usize) -> Self {
        Self::new(role, maximum_frame, PacketRegistry::vanilla_26_4_1())
    }

    /// Creates a connection with a caller-provided packet registry.
    pub fn new(role: ProtocolRole, maximum_frame: usize, registry: PacketRegistry) -> Self {
        Self {
            role,
            inbound_state: ConnectionMachine::new(),
            outbound_state: ConnectionMachine::new(),
            registry,
            frames: FrameDecoder::new(maximum_frame),
            maximum_frame,
            compression: None,
            decryptor: None,
            encryptor: None,
        }
    }

    /// Current protocol state.
    pub fn state(&self) -> ConnectionState {
        self.inbound_state.state()
    }

    /// Current protocol state for packets sent by this endpoint.
    pub fn outbound_state(&self) -> ConnectionState {
        self.outbound_state.state()
    }

    /// Accepts the initial handshake and enters status or login.
    pub fn accept_handshake(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        self.inbound_state.accept_handshake(payload)?;
        self.outbound_state.accept_handshake(payload)?;
        Ok(())
    }

    /// Applies a state transition triggered by a decoded serverbound packet.
    pub fn apply_client_packet_state(&mut self, packet_name: &str) -> Result<(), TransportError> {
        match self.role {
            ProtocolRole::Server => self.inbound_state.apply_client_packet_state(packet_name)?,
            ProtocolRole::Client => self.outbound_state.apply_client_packet_state(packet_name)?,
        }
        Ok(())
    }

    /// Applies a state transition triggered by a decoded clientbound packet.
    pub fn apply_server_packet_state(&mut self, packet_name: &str) -> Result<(), TransportError> {
        match self.role {
            ProtocolRole::Server => self.outbound_state.apply_server_packet_state(packet_name)?,
            ProtocolRole::Client => self.inbound_state.apply_server_packet_state(packet_name)?,
        }
        Ok(())
    }

    /// Enables the negotiated compression envelope exactly once.
    pub fn set_compression(&mut self, config: CompressionConfig) -> Result<(), TransportError> {
        if self.compression.is_some() {
            return Err(TransportError::CompressionAlreadyEnabled);
        }
        self.compression = Some(config);
        Ok(())
    }

    /// Enables persistent inbound decryption and outbound encryption streams exactly once.
    pub fn enable_encryption(
        &mut self,
        decryptor: Aes128Cfb8,
        encryptor: Aes128Cfb8,
    ) -> Result<(), TransportError> {
        if self.decryptor.is_some() || self.encryptor.is_some() {
            return Err(TransportError::EncryptionAlreadyEnabled);
        }
        self.decryptor = Some(decryptor);
        self.encryptor = Some(encryptor);
        Ok(())
    }

    /// Feeds raw TCP bytes. Encryption is removed before frame decoding, as in upstream.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        if let Some(cipher) = &mut self.decryptor {
            let mut decrypted = bytes.to_vec();
            cipher.apply(&mut decrypted);
            self.frames.feed(&decrypted)?;
        } else {
            self.frames.feed(bytes)?;
        }
        Ok(())
    }

    /// Returns the next complete packet from the inbound direction, if available.
    pub fn next_packet(&mut self) -> Result<Option<DecodedPacket>, TransportError> {
        let Some(frame) = self.frames.next_frame()? else {
            return Ok(None);
        };
        let payload = match &self.compression {
            Some(config) => config.decode(&frame)?,
            None => frame,
        };
        let mut buffer = PacketBuffer::from_bytes(payload);
        let id = buffer.read_varint()?;
        if id < 0 {
            return Err(TransportError::UnknownPacket {
                state: self.inbound_state.state(),
                direction: self.inbound_direction(),
                id,
            });
        }
        let direction = self.inbound_direction();
        let descriptor = self
            .registry
            .by_id(self.inbound_state.state(), direction, id)
            .cloned()
            .ok_or(TransportError::UnknownPacket {
                state: self.inbound_state.state(),
                direction,
                id,
            })?;
        let body = buffer.as_bytes()[buffer.read_index()..].to_vec();
        match self.role {
            ProtocolRole::Server if descriptor.name == "ClientHandshakePacket" => {
                self.inbound_state.accept_handshake(&body)?;
                self.outbound_state.accept_handshake(&body)?;
            }
            ProtocolRole::Server => self
                .inbound_state
                .apply_client_packet_state(&descriptor.name)?,
            ProtocolRole::Client => self
                .inbound_state
                .apply_server_packet_state(&descriptor.name)?,
        }
        Ok(Some(DecodedPacket { descriptor, body }))
    }

    /// Encodes a named packet, applies optional compression, frames it, then encrypts the full frame.
    pub fn encode_packet(
        &mut self,
        packet_name: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let state = self.outbound_state.state();
        let direction = self.outbound_direction();
        let id = self
            .registry
            .by_name(state, direction, packet_name)
            .ok_or_else(|| TransportError::UnknownPacketName {
                state,
                direction,
                name: packet_name.to_owned(),
            })?;
        let mut packet = PacketBuffer::new();
        packet.write_varint(id);
        packet.write_bytes(body);
        let payload = match &self.compression {
            Some(config) => config.encode(packet.as_bytes())?,
            None => packet.as_bytes().to_vec(),
        };
        let mut frame = Vec::new();
        FrameIo::write(&mut frame, &payload, self.maximum_frame)
            .map_err(|error| TransportError::Io(error.to_string()))?;
        if let Some(cipher) = &mut self.encryptor {
            cipher.apply(&mut frame);
        }
        match self.role {
            ProtocolRole::Client if packet_name == "ClientHandshakePacket" => {
                self.inbound_state.accept_handshake(body)?;
                self.outbound_state.accept_handshake(body)?;
            }
            ProtocolRole::Client => self.outbound_state.apply_client_packet_state(packet_name)?,
            ProtocolRole::Server => self.outbound_state.apply_server_packet_state(packet_name)?,
        }
        Ok(frame)
    }

    fn inbound_direction(&self) -> PacketDirection {
        match self.role {
            ProtocolRole::Server => PacketDirection::Serverbound,
            ProtocolRole::Client => PacketDirection::Clientbound,
        }
    }
    fn outbound_direction(&self) -> PacketDirection {
        match self.role {
            ProtocolRole::Server => PacketDirection::Clientbound,
            ProtocolRole::Client => PacketDirection::Serverbound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::PacketBuffer;

    fn handshake_payload(intent: i32) -> Vec<u8> {
        let mut b = PacketBuffer::new();
        b.write_varint(779);
        b.write_string("localhost");
        b.write_u16(25565);
        b.write_varint(intent);
        b.as_bytes().to_vec()
    }

    #[test]
    fn client_server_pipeline_handles_handshake_and_status_packets() {
        let mut client = ProtocolConnection::vanilla(ProtocolRole::Client, 8192);
        let mut server = ProtocolConnection::vanilla(ProtocolRole::Server, 8192);
        let handshake = handshake_payload(1);
        let frame = client
            .encode_packet("ClientHandshakePacket", &handshake)
            .unwrap();
        server.feed(&frame).unwrap();
        let decoded = server.next_packet().unwrap().unwrap();
        assert_eq!(decoded.descriptor.name, "ClientHandshakePacket");
        assert_eq!(server.state(), ConnectionState::Status);
        assert_eq!(client.state(), ConnectionState::Status);

        let request = client.encode_packet("StatusRequestPacket", &[]).unwrap();
        server.feed(&request).unwrap();
        let decoded = server.next_packet().unwrap().unwrap();
        assert_eq!(decoded.descriptor.name, "StatusRequestPacket");
        let status_body = crate::protocol::StatusResponsePacket {
            json_response: r#"{"version":{"name":"26.4.1","protocol":779}}"#.into(),
        }
        .encode()
        .unwrap();
        let response = server
            .encode_packet("ResponsePacket", &status_body)
            .unwrap();
        client.feed(&response).unwrap();
        let decoded = client.next_packet().unwrap().unwrap();
        assert_eq!(decoded.descriptor.name, "ResponsePacket");
        assert_eq!(decoded.body, status_body);
    }

    #[test]
    fn encryption_and_compression_wrap_the_whole_frame_and_survive_fragmentation() {
        let mut client = ProtocolConnection::vanilla(ProtocolRole::Client, 8192);
        let mut server = ProtocolConnection::vanilla(ProtocolRole::Server, 8192);
        let handshake = handshake_payload(1);
        let frame = client
            .encode_packet("ClientHandshakePacket", &handshake)
            .unwrap();
        server.feed(&frame).unwrap();
        let _packet = server.next_packet().unwrap().unwrap();
        assert_eq!(server.state(), ConnectionState::Status);
        assert_eq!(client.state(), ConnectionState::Status);

        let key = [0x44; 16];
        let iv = [0x22; 16];
        client
            .enable_encryption(
                Aes128Cfb8::new(&key, iv, true).unwrap(),
                Aes128Cfb8::new(&key, iv, false).unwrap(),
            )
            .unwrap();
        server
            .enable_encryption(
                Aes128Cfb8::new(&key, iv, true).unwrap(),
                Aes128Cfb8::new(&key, iv, false).unwrap(),
            )
            .unwrap();
        let compression = CompressionConfig::new(4, 4096).unwrap();
        client.set_compression(compression).unwrap();
        server.set_compression(compression).unwrap();

        let payload = 123456_i64.to_be_bytes();
        let encrypted = client
            .encode_packet("ClientPingRequestPacket", &payload)
            .unwrap();
        server.feed(&encrypted[..2]).unwrap();
        assert_eq!(server.next_packet().unwrap(), None);
        server.feed(&encrypted[2..]).unwrap();
        let decoded = server.next_packet().unwrap().unwrap();
        assert_eq!(decoded.descriptor.name, "ClientPingRequestPacket");
        assert_eq!(decoded.body, payload);
    }

    #[test]
    fn login_and_reconfiguration_use_independent_inbound_outbound_states() {
        let mut client = ProtocolConnection::vanilla(ProtocolRole::Client, 8192);
        let mut server = ProtocolConnection::vanilla(ProtocolRole::Server, 8192);

        let handshake = handshake_payload(2);
        let frame = client
            .encode_packet("ClientHandshakePacket", &handshake)
            .unwrap();
        server.feed(&frame).unwrap();
        assert_eq!(
            server.next_packet().unwrap().unwrap().descriptor.name,
            "ClientHandshakePacket"
        );
        assert_eq!(client.state(), ConnectionState::Login);
        assert_eq!(server.state(), ConnectionState::Login);

        let login_success = crate::protocol::LoginSuccessPacket {
            profile: crate::protocol::GameProfile {
                uuid: [1; 16],
                name: "Player".into(),
                properties: vec![],
            },
            session_id: [2; 16],
            options: crate::protocol::ConnectionOptions::new(0).unwrap(),
        }
        .encode()
        .unwrap();
        let frame = server
            .encode_packet("LoginSuccessPacket", &login_success)
            .unwrap();
        assert_eq!(server.state(), ConnectionState::Login);
        assert_eq!(server.outbound_state(), ConnectionState::Configuration);
        client.feed(&frame).unwrap();
        assert_eq!(
            client.next_packet().unwrap().unwrap().descriptor.name,
            "LoginSuccessPacket"
        );
        assert_eq!(client.state(), ConnectionState::Configuration);
        assert_eq!(client.outbound_state(), ConnectionState::Login);

        let frame = client
            .encode_packet("ClientLoginAcknowledgedPacket", &[])
            .unwrap();
        assert_eq!(client.outbound_state(), ConnectionState::Configuration);
        server.feed(&frame).unwrap();
        assert_eq!(
            server.next_packet().unwrap().unwrap().descriptor.name,
            "ClientLoginAcknowledgedPacket"
        );
        assert_eq!(server.state(), ConnectionState::Configuration);

        let frame = client
            .encode_packet("ClientFinishConfigurationPacket", &[])
            .unwrap();
        assert_eq!(client.outbound_state(), ConnectionState::Play);
        server.feed(&frame).unwrap();
        assert_eq!(
            server.next_packet().unwrap().unwrap().descriptor.name,
            "ClientFinishConfigurationPacket"
        );
        assert_eq!(server.state(), ConnectionState::Play);

        let frame = server
            .encode_packet("FinishConfigurationPacket", &[])
            .unwrap();
        assert_eq!(server.outbound_state(), ConnectionState::Play);
        client.feed(&frame).unwrap();
        assert_eq!(
            client.next_packet().unwrap().unwrap().descriptor.name,
            "FinishConfigurationPacket"
        );
        assert_eq!(client.state(), ConnectionState::Play);

        let frame = server
            .encode_packet("StartConfigurationPacket", &[])
            .unwrap();
        assert_eq!(server.outbound_state(), ConnectionState::Configuration);
        client.feed(&frame).unwrap();
        assert_eq!(
            client.next_packet().unwrap().unwrap().descriptor.name,
            "StartConfigurationPacket"
        );
        assert_eq!(client.state(), ConnectionState::Configuration);
        assert_eq!(client.outbound_state(), ConnectionState::Play);

        let frame = client
            .encode_packet("ClientConfigurationAckPacket", &[])
            .unwrap();
        assert_eq!(client.outbound_state(), ConnectionState::Configuration);
        server.feed(&frame).unwrap();
        assert_eq!(
            server.next_packet().unwrap().unwrap().descriptor.name,
            "ClientConfigurationAckPacket"
        );
        assert_eq!(server.state(), ConnectionState::Configuration);
    }

    #[test]
    fn rejects_packets_unknown_in_current_state_and_duplicate_crypto_activation() {
        let mut server = ProtocolConnection::vanilla(ProtocolRole::Server, 8192);
        assert!(matches!(
            server.encode_packet("LoginSuccessPacket", &[]),
            Err(TransportError::UnknownPacketName { .. })
        ));
        let compression = CompressionConfig::new(1, 1024).unwrap();
        server.set_compression(compression).unwrap();
        assert_eq!(
            server.set_compression(compression),
            Err(TransportError::CompressionAlreadyEnabled)
        );
        let key = [1; 16];
        let iv = [2; 16];
        server
            .enable_encryption(
                Aes128Cfb8::new(&key, iv, true).unwrap(),
                Aes128Cfb8::new(&key, iv, false).unwrap(),
            )
            .unwrap();
        assert_eq!(
            server.enable_encryption(
                Aes128Cfb8::new(&key, iv, true).unwrap(),
                Aes128Cfb8::new(&key, iv, false).unwrap()
            ),
            Err(TransportError::EncryptionAlreadyEnabled)
        );
    }
}
