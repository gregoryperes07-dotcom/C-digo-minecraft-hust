//! Typed codecs for the core handshake, status and 26.4 login packets.
use crate::network::{PacketBuffer, ProtocolError};

/// Codec errors for typed protocol packets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketCodecError {
    /// A primitive field failed to decode.
    Protocol(ProtocolError),
    /// The packet contained unconsumed trailing bytes.
    TrailingBytes,
    /// A packet field violated the upstream size or value constraints.
    InvalidField,
    /// The option bitfield contained unsupported flags.
    InvalidOptions,
    /// The profile contained more properties than the upstream maximum.
    TooManyProperties,
}
impl std::fmt::Display for PacketCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PacketCodecError {}
impl From<ProtocolError> for PacketCodecError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}
fn finish<T>(buffer: &PacketBuffer, value: T) -> Result<T, PacketCodecError> {
    if buffer.remaining() == 0 {
        Ok(value)
    } else {
        Err(PacketCodecError::TrailingBytes)
    }
}

/// Serverbound login-start packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientLoginStartPacket {
    pub username: String,
    pub profile_id: [u8; 16],
}
impl ClientLoginStartPacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if self.username.is_empty() || self.username.len() > 16 {
            return Err(PacketCodecError::InvalidField);
        }
        let mut b = PacketBuffer::new();
        b.try_write_string(&self.username)?;
        b.write_uuid(self.profile_id);
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let username = b.read_string(16)?;
        let profile_id = b.read_uuid()?;
        if username.is_empty() {
            return Err(PacketCodecError::InvalidField);
        }
        finish(
            &b,
            Self {
                username,
                profile_id,
            },
        )
    }
}

/// Clientbound X25519 key-exchange request from the 26.4 login protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptionRequestPacket {
    pub salt: i64,
    pub server_id: String,
    /// X.509 SubjectPublicKeyInfo encoding of the server X25519 public key.
    pub public_key: Vec<u8>,
    pub should_authenticate: bool,
}
impl EncryptionRequestPacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if self.server_id.len() > 20 || self.public_key.is_empty() || self.public_key.len() > 512 {
            return Err(PacketCodecError::InvalidField);
        }
        let mut b = PacketBuffer::new();
        b.write_i64(self.salt);
        b.try_write_string(&self.server_id)?;
        b.write_byte_array(&self.public_key)?;
        b.write_bool(self.should_authenticate);
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let salt = b.read_i64()?;
        let server_id = b.read_string(20)?;
        let public_key = b.read_byte_array(512)?;
        let should_authenticate = b.read_bool()?;
        if public_key.is_empty() {
            return Err(PacketCodecError::InvalidField);
        }
        finish(
            &b,
            Self {
                salt,
                server_id,
                public_key,
                should_authenticate,
            },
        )
    }
}

/// Serverbound 26.4 key-exchange response. The signature is exactly 32 raw bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientEncryptionResponsePacket {
    /// X.509 SubjectPublicKeyInfo encoding of the client X25519 public key.
    pub public_key: Vec<u8>,
    /// 32-byte HMAC proving the client derived the same exchange parameters.
    pub signature: [u8; 32],
}
impl ClientEncryptionResponsePacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if self.public_key.is_empty() || self.public_key.len() > 512 {
            return Err(PacketCodecError::InvalidField);
        }
        let mut b = PacketBuffer::new();
        b.write_byte_array(&self.public_key)?;
        b.write_bytes(&self.signature);
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let public_key = b.read_byte_array(512)?;
        let signature = b.read_exact::<32>()?;
        if public_key.is_empty() {
            return Err(PacketCodecError::InvalidField);
        }
        finish(
            &b,
            Self {
                public_key,
                signature,
            },
        )
    }
}

/// Flags carried by ApplyOptionsPacket and LoginSuccessPacket in protocol 26.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionOptions(u8);
impl ConnectionOptions {
    pub const ENCRYPTION: u8 = 0x01;
    pub const COMPRESSION: u8 = 0x02;
    pub fn new(bits: u8) -> Result<Self, PacketCodecError> {
        if bits & !(Self::ENCRYPTION | Self::COMPRESSION) != 0 {
            Err(PacketCodecError::InvalidOptions)
        } else {
            Ok(Self(bits))
        }
    }
    pub fn bits(self) -> u8 {
        self.0
    }
    pub fn encryption(self) -> bool {
        self.0 & Self::ENCRYPTION != 0
    }
    pub fn compression(self) -> bool {
        self.0 & Self::COMPRESSION != 0
    }
}

/// Clientbound ApplyOptions login packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplyOptionsPacket {
    pub options: ConnectionOptions,
}
impl ApplyOptionsPacket {
    pub fn encode(self) -> Vec<u8> {
        vec![self.options.0]
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let options = ConnectionOptions::new(b.read_u8()?)?;
        finish(&b, Self { options })
    }
}

/// Empty serverbound response confirming that the client enabled ApplyOptions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientOptionsAppliedPacket;
impl ClientOptionsAppliedPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Profile property encoded as name, value, and optional signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileProperty {
    pub name: String,
    pub value: String,
    pub signature: Option<String>,
}

/// Game profile used by the upstream LoginSuccessPacket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GameProfile {
    pub uuid: [u8; 16],
    pub name: String,
    pub properties: Vec<ProfileProperty>,
}

/// Clientbound LoginSuccess packet, including the 26.4 connection-option flags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginSuccessPacket {
    pub profile: GameProfile,
    pub session_id: [u8; 16],
    pub options: ConnectionOptions,
}
impl LoginSuccessPacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if self.profile.name.is_empty()
            || self.profile.name.len() > 16
            || self.profile.properties.len() > 1024
        {
            return Err(PacketCodecError::InvalidField);
        }
        let mut b = PacketBuffer::new();
        b.write_uuid(self.profile.uuid);
        b.try_write_string(&self.profile.name)?;
        b.write_varint(self.profile.properties.len() as i32);
        for p in &self.profile.properties {
            b.try_write_string(&p.name)?;
            b.try_write_string(&p.value)?;
            b.write_bool(p.signature.is_some());
            if let Some(signature) = &p.signature {
                b.try_write_string(signature)?;
            }
        }
        b.write_uuid(self.session_id);
        b.write_u8(self.options.0);
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let uuid = b.read_uuid()?;
        let name = b.read_string(16)?;
        if name.is_empty() {
            return Err(PacketCodecError::InvalidField);
        }
        let count = b.read_varint()?;
        if !(0..=1024).contains(&count) {
            return Err(PacketCodecError::TooManyProperties);
        }
        let mut properties = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let property_name = b.read_string(32767)?;
            let value = b.read_string(32767)?;
            let signature = if b.read_bool()? {
                Some(b.read_string(32767)?)
            } else {
                None
            };
            properties.push(ProfileProperty {
                name: property_name,
                value,
                signature,
            });
        }
        let session_id = b.read_uuid()?;
        let options = ConnectionOptions::new(b.read_u8()?)?;
        finish(
            &b,
            Self {
                profile: GameProfile {
                    uuid,
                    name,
                    properties,
                },
                session_id,
                options,
            },
        )
    }
}

/// Clientbound SetCompression login packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetCompressionPacket {
    pub threshold: i32,
}
impl SetCompressionPacket {
    pub fn encode(self) -> Result<Vec<u8>, PacketCodecError> {
        if self.threshold < 0 {
            return Err(PacketCodecError::InvalidField);
        }
        let mut b = PacketBuffer::new();
        b.write_varint(self.threshold);
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let threshold = b.read_varint()?;
        if threshold < 0 {
            return Err(PacketCodecError::InvalidField);
        }
        finish(&b, Self { threshold })
    }
}

/// Clientbound status response payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusResponsePacket {
    pub json_response: String,
}
impl StatusResponsePacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        let mut b = PacketBuffer::new();
        b.try_write_string(&self.json_response)?;
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let json_response = b.read_string(32767)?;
        finish(&b, Self { json_response })
    }
}

/// Empty serverbound acknowledgement of LoginSuccess.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientLoginAcknowledgedPacket;
impl ClientLoginAcknowledgedPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Empty serverbound acknowledgement that configuration is complete.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientFinishConfigurationPacket;
impl ClientFinishConfigurationPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Empty clientbound packet ending the configuration phase.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FinishConfigurationPacket;
impl FinishConfigurationPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Serverbound acknowledgement to enter the configuration state from play.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientConfigurationAckPacket;
impl ClientConfigurationAckPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Clientbound packet that starts a new configuration phase from play.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StartConfigurationPacket;
impl StartConfigurationPacket {
    pub fn encode(self) -> Vec<u8> {
        Vec::new()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.is_empty() {
            Ok(Self)
        } else {
            Err(PacketCodecError::TrailingBytes)
        }
    }
}

/// Clientbound login disconnect packet containing a JSON text component.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginDisconnectPacket {
    pub json_component: String,
}
impl LoginDisconnectPacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        let mut b = PacketBuffer::new();
        b.try_write_string(&self.json_component)?;
        Ok(b.as_bytes().to_vec())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let json_component = b.read_string(32767)?;
        finish(&b, Self { json_component })
    }
}

/// Configuration-state disconnect using Minestom's binary component/NBT wire format.
///
/// This deliberately supports plain ASCII text only; it is used for server-owned
/// shutdown/configuration notices. LoginDisconnectPacket remains JSON_COMPONENT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigurationDisconnectPacket {
    pub text: String,
}

impl ConfigurationDisconnectPacket {
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if !self.text.is_ascii() || self.text.len() > u16::MAX as usize {
            return Err(PacketCodecError::InvalidField);
        }

        let mut buffer = PacketBuffer::new();
        // COMPONENT root: TAG_COMPOUND, then a text component's named NBT fields.
        buffer.write_u8(10);
        buffer.write_u8(8);
        write_io_utf8(&mut buffer, "type")?;
        write_io_utf8(&mut buffer, "text")?;
        buffer.write_u8(8);
        write_io_utf8(&mut buffer, "text")?;
        write_io_utf8(&mut buffer, &self.text)?;
        buffer.write_u8(0);
        Ok(buffer.as_bytes().to_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut buffer = PacketBuffer::from_bytes(bytes.to_vec());
        if buffer.read_u8()? != 10 || buffer.read_u8()? != 8 {
            return Err(PacketCodecError::InvalidField);
        }
        let type_key = read_io_utf8(&mut buffer)?;
        let component_type = read_io_utf8(&mut buffer)?;
        if type_key != "type" || component_type != "text" || buffer.read_u8()? != 8 {
            return Err(PacketCodecError::InvalidField);
        }
        let text_key = read_io_utf8(&mut buffer)?;
        if text_key != "text" {
            return Err(PacketCodecError::InvalidField);
        }
        let text = read_io_utf8(&mut buffer)?;
        if buffer.read_u8()? != 0 {
            return Err(PacketCodecError::InvalidField);
        }
        finish(&buffer, Self { text })
    }
}

fn write_io_utf8(buffer: &mut PacketBuffer, value: &str) -> Result<(), PacketCodecError> {
    if !value.is_ascii() || value.len() > u16::MAX as usize {
        return Err(PacketCodecError::InvalidField);
    }
    buffer.write_u16(value.len() as u16);
    buffer.write_bytes(value.as_bytes());
    Ok(())
}

fn read_io_utf8(buffer: &mut PacketBuffer) -> Result<String, PacketCodecError> {
    let length = buffer.read_u16()? as usize;
    let start = buffer.read_index();
    let end = start
        .checked_add(length)
        .ok_or(PacketCodecError::InvalidField)?;
    let bytes = buffer
        .as_bytes()
        .get(start..end)
        .ok_or(PacketCodecError::Protocol(ProtocolError::UnexpectedEof))?;
    if !bytes.is_ascii() {
        return Err(PacketCodecError::InvalidField);
    }
    let value = std::str::from_utf8(bytes)
        .map_err(|_| PacketCodecError::Protocol(ProtocolError::InvalidUtf8))?
        .to_owned();
    for _ in 0..length {
        buffer.read_u8()?;
    }
    Ok(value)
}

/// Eight-byte ping payload used by status and play ping packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PingPacket {
    pub number: i64,
}
impl PingPacket {
    pub fn encode(self) -> Vec<u8> {
        let mut b = PacketBuffer::new();
        b.write_i64(self.number);
        b.as_bytes().to_vec()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        let mut b = PacketBuffer::from_bytes(bytes.to_vec());
        let number = b.read_i64()?;
        finish(&b, Self { number })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encryption_request_and_response_match_upstream_wire_order() {
        let request = EncryptionRequestPacket {
            salt: 0x0102030405060708,
            server_id: "".into(),
            public_key: vec![1, 2, 3, 4],
            should_authenticate: true,
        };
        assert_eq!(
            EncryptionRequestPacket::decode(&request.encode().unwrap()).unwrap(),
            request
        );
        let response = ClientEncryptionResponsePacket {
            public_key: vec![9, 8, 7],
            signature: [0x55; 32],
        };
        assert_eq!(
            ClientEncryptionResponsePacket::decode(&response.encode().unwrap()).unwrap(),
            response
        );
    }
    #[test]
    fn option_bits_reject_unknown_flags() {
        assert_eq!(ConnectionOptions::new(0x03), Ok(ConnectionOptions(0x03)));
        assert_eq!(
            ConnectionOptions::new(0x80),
            Err(PacketCodecError::InvalidOptions)
        );
        assert!(ApplyOptionsPacket::decode(&[0x03])
            .unwrap()
            .options
            .compression());
        assert_eq!(
            ApplyOptionsPacket::decode(&[0x80]),
            Err(PacketCodecError::InvalidOptions)
        );
    }
    #[test]
    fn login_success_profile_round_trips_with_optional_signatures() {
        let packet = LoginSuccessPacket {
            profile: GameProfile {
                uuid: [1; 16],
                name: "Minestom".into(),
                properties: vec![
                    ProfileProperty {
                        name: "textures".into(),
                        value: "base64".into(),
                        signature: Some("signed".into()),
                    },
                    ProfileProperty {
                        name: "cape".into(),
                        value: "none".into(),
                        signature: None,
                    },
                ],
            },
            session_id: [2; 16],
            options: ConnectionOptions(3),
        };
        assert_eq!(
            LoginSuccessPacket::decode(&packet.encode().unwrap()).unwrap(),
            packet
        );
    }
    #[test]
    fn login_and_configuration_empty_packets_reject_payload_bytes() {
        assert_eq!(
            ClientLoginAcknowledgedPacket::decode(&[]),
            Ok(ClientLoginAcknowledgedPacket)
        );
        assert_eq!(
            ClientFinishConfigurationPacket::decode(&[]),
            Ok(ClientFinishConfigurationPacket)
        );
        assert_eq!(
            FinishConfigurationPacket::decode(&[]),
            Ok(FinishConfigurationPacket)
        );
        assert_eq!(
            ClientLoginAcknowledgedPacket::decode(&[0]),
            Err(PacketCodecError::TrailingBytes)
        );
        assert_eq!(
            ClientConfigurationAckPacket::decode(&[]),
            Ok(ClientConfigurationAckPacket)
        );
        assert_eq!(
            StartConfigurationPacket::decode(&[]),
            Ok(StartConfigurationPacket)
        );
    }

    #[test]
    fn configuration_disconnect_uses_binary_component_nbt_not_json_string() {
        let packet = ConfigurationDisconnectPacket {
            text: "Configuration unavailable".to_owned(),
        };
        let encoded = packet.encode().unwrap();
        assert_eq!(encoded[0], 10);
        assert_eq!(encoded[1], 8);
        assert_eq!(
            ConfigurationDisconnectPacket::decode(&encoded).unwrap(),
            packet
        );
        assert_eq!(
            ConfigurationDisconnectPacket { text: "é".into() }.encode(),
            Err(PacketCodecError::InvalidField)
        );
    }

    #[test]
    fn login_disconnect_component_round_trips() {
        let packet = LoginDisconnectPacket {
            json_component: r#"{"text":"Login denied"}"#.into(),
        };
        assert_eq!(
            LoginDisconnectPacket::decode(&packet.encode().unwrap()).unwrap(),
            packet
        );
    }

    #[test]
    fn rejects_trailing_data_invalid_options_and_too_many_properties() {
        let mut empty = ClientOptionsAppliedPacket.encode();
        empty.push(0);
        assert_eq!(
            ClientOptionsAppliedPacket::decode(&empty),
            Err(PacketCodecError::TrailingBytes)
        );
        let mut invalid = SetCompressionPacket { threshold: 32 }.encode().unwrap();
        invalid.push(0);
        assert_eq!(
            SetCompressionPacket::decode(&invalid),
            Err(PacketCodecError::TrailingBytes)
        );
        let mut too_many = PacketBuffer::new();
        too_many.write_uuid([0; 16]);
        too_many.write_string("Player");
        too_many.write_varint(1025);
        assert_eq!(
            LoginSuccessPacket::decode(too_many.as_bytes()),
            Err(PacketCodecError::TooManyProperties)
        );
    }
}
