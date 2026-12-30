//! Validated Minecraft connection handshake and protocol-state transitions.
use crate::network::{ConnectionState, PacketBuffer, ProtocolError};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeIntent {
    Status,
    Login,
    Transfer,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Handshake {
    pub protocol_version: i32,
    pub server_address: String,
    pub server_port: u16,
    pub properties: BTreeMap<String, String>,
    pub intent: HandshakeIntent,
}
impl Handshake {
    /// Parses handshake packet payload bytes (packet ID excluded).
    pub fn decode(payload: &[u8]) -> Result<Self, StateError> {
        let mut b = PacketBuffer::from_bytes(payload.to_vec());
        let protocol_version = b.read_varint().map_err(StateError::Protocol)?;
        if protocol_version < 0 {
            return Err(StateError::InvalidHandshake);
        }
        let server_address = b.read_string(1024).map_err(StateError::Protocol)?;
        if server_address.is_empty() {
            return Err(StateError::InvalidHandshake);
        }
        let server_port = b.read_u16().map_err(StateError::Protocol)?;
        let intent = match b.read_varint().map_err(StateError::Protocol)? {
            1 => HandshakeIntent::Status,
            2 => HandshakeIntent::Login,
            3 => HandshakeIntent::Transfer,
            _ => return Err(StateError::InvalidHandshake),
        };
        if b.remaining() != 0 {
            return Err(StateError::TrailingHandshakeBytes);
        }
        let properties = parse_properties(&server_address)?;
        Ok(Self {
            protocol_version,
            server_address,
            server_port,
            properties,
            intent,
        })
    }
}
fn parse_properties(address: &str) -> Result<BTreeMap<String, String>, StateError> {
    let Some((_, query)) = address.split_once('?') else {
        return Ok(BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    if query.is_empty() {
        return Ok(map);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(StateError::InvalidProperties);
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key.is_empty() || key.len() > 128 || value.len() > 512 || map.contains_key(key) {
            return Err(StateError::InvalidProperties);
        }
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateError {
    Protocol(ProtocolError),
    InvalidHandshake,
    TrailingHandshakeBytes,
    InvalidProperties,
    InvalidTransition {
        from: ConnectionState,
        to: ConnectionState,
    },
    HandshakeAlreadyReceived,
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StateError {}

#[derive(Clone, Debug)]
pub struct ConnectionMachine {
    state: ConnectionState,
    handshake: Option<Handshake>,
}
impl Default for ConnectionMachine {
    fn default() -> Self {
        Self::new()
    }
}
impl ConnectionMachine {
    pub fn new() -> Self {
        Self {
            state: ConnectionState::Handshake,
            handshake: None,
        }
    }
    pub fn state(&self) -> ConnectionState {
        self.state
    }
    pub fn handshake(&self) -> Option<&Handshake> {
        self.handshake.as_ref()
    }
    pub fn accept_handshake(&mut self, payload: &[u8]) -> Result<&Handshake, StateError> {
        if self.state != ConnectionState::Handshake || self.handshake.is_some() {
            return Err(StateError::HandshakeAlreadyReceived);
        }
        let h = Handshake::decode(payload)?;
        self.state = match h.intent {
            HandshakeIntent::Status => ConnectionState::Status,
            HandshakeIntent::Login | HandshakeIntent::Transfer => ConnectionState::Login,
        };
        self.handshake = Some(h);
        Ok(self.handshake.as_ref().expect("handshake assigned"))
    }
    pub fn transition(&mut self, next: ConnectionState) -> Result<(), StateError> {
        let valid = matches!(
            (self.state, next),
            (ConnectionState::Status, ConnectionState::Closed)
                | (ConnectionState::Login, ConnectionState::Configuration)
                | (ConnectionState::Login, ConnectionState::Closed)
                | (ConnectionState::Configuration, ConnectionState::Play)
                | (ConnectionState::Play, ConnectionState::Configuration)
                | (ConnectionState::Configuration, ConnectionState::Closed)
                | (ConnectionState::Play, ConnectionState::Closed)
        );
        if !valid {
            return Err(StateError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        Ok(())
    }
    /// Applies the state transition associated with an upstream client packet type.
    pub fn apply_client_packet_state(&mut self, packet_name: &str) -> Result<(), StateError> {
        let next = match (self.state, packet_name) {
            (ConnectionState::Login, "ClientLoginAcknowledgedPacket") => {
                Some(ConnectionState::Configuration)
            }
            (ConnectionState::Play, "ClientConfigurationAckPacket") => {
                Some(ConnectionState::Configuration)
            }
            (ConnectionState::Configuration, "ClientFinishConfigurationPacket") => {
                Some(ConnectionState::Play)
            }
            _ => None,
        };
        if let Some(next) = next {
            self.transition(next)?;
        }
        Ok(())
    }

    /// Applies the state transition associated with an upstream server packet type.
    pub fn apply_server_packet_state(&mut self, packet_name: &str) -> Result<(), StateError> {
        let next = match (self.state, packet_name) {
            (ConnectionState::Login, "LoginSuccessPacket") => Some(ConnectionState::Configuration),
            (ConnectionState::Play, "StartConfigurationPacket") => {
                Some(ConnectionState::Configuration)
            }
            (ConnectionState::Configuration, "FinishConfigurationPacket") => {
                Some(ConnectionState::Play)
            }
            _ => None,
        };
        if let Some(next) = next {
            self.transition(next)?;
        }
        Ok(())
    }

    pub fn close(&mut self) {
        self.state = ConnectionState::Closed;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn packet(intent: i32, address: &str) -> Vec<u8> {
        let mut b = PacketBuffer::new();
        b.write_varint(779);
        b.write_string(address);
        b.write_u16(25565);
        b.write_varint(intent);
        b.as_bytes().to_vec()
    }
    #[test]
    fn parses_handshake_properties() {
        let h = Handshake::decode(&packet(1, "play.example?_id=beta&_o=host%3A25565")).unwrap();
        assert_eq!(h.protocol_version, 779);
        assert_eq!(h.intent, HandshakeIntent::Status);
        assert_eq!(h.properties.get("_id").map(String::as_str), Some("beta"));
    }
    #[test]
    fn rejects_duplicate_properties_and_trailing_bytes() {
        assert_eq!(
            Handshake::decode(&packet(2, "host?a=1&a=2")),
            Err(StateError::InvalidProperties)
        );
        let mut p = packet(1, "host");
        p.push(0);
        assert_eq!(
            Handshake::decode(&p),
            Err(StateError::TrailingHandshakeBytes)
        );
    }
    #[test]
    fn upstream_packet_types_drive_login_and_reconfiguration_transitions() {
        let mut client = ConnectionMachine::new();
        client.accept_handshake(&packet(2, "host")).unwrap();
        client
            .apply_client_packet_state("ClientLoginAcknowledgedPacket")
            .unwrap();
        assert_eq!(client.state(), ConnectionState::Configuration);
        client
            .apply_client_packet_state("ClientFinishConfigurationPacket")
            .unwrap();
        assert_eq!(client.state(), ConnectionState::Play);
        client
            .apply_client_packet_state("ClientConfigurationAckPacket")
            .unwrap();
        assert_eq!(client.state(), ConnectionState::Configuration);

        let mut server = ConnectionMachine::new();
        server.accept_handshake(&packet(2, "host")).unwrap();
        server
            .apply_server_packet_state("LoginSuccessPacket")
            .unwrap();
        assert_eq!(server.state(), ConnectionState::Configuration);
        server
            .apply_server_packet_state("FinishConfigurationPacket")
            .unwrap();
        assert_eq!(server.state(), ConnectionState::Play);
        server
            .apply_server_packet_state("StartConfigurationPacket")
            .unwrap();
        assert_eq!(server.state(), ConnectionState::Configuration);
    }

    #[test]
    fn enforces_state_machine_order_and_single_handshake() {
        let mut m = ConnectionMachine::new();
        assert!(m.transition(ConnectionState::Play).is_err());
        m.accept_handshake(&packet(2, "host")).unwrap();
        assert_eq!(m.state(), ConnectionState::Login);
        assert_eq!(
            m.accept_handshake(&packet(2, "host")),
            Err(StateError::HandshakeAlreadyReceived)
        );
        m.transition(ConnectionState::Configuration).unwrap();
        m.transition(ConnectionState::Play).unwrap();
        m.transition(ConnectionState::Closed).unwrap();
    }
}
