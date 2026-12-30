//! State- and direction-aware packet registry.
use crate::network::ConnectionState;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PacketDirection {
    Serverbound,
    Clientbound,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketDescriptor {
    pub state: ConnectionState,
    pub direction: PacketDirection,
    pub id: i32,
    pub name: String,
}
impl PacketDescriptor {
    pub fn new(
        state: ConnectionState,
        direction: PacketDirection,
        id: i32,
        name: impl Into<String>,
    ) -> Self {
        Self {
            state,
            direction,
            id,
            name: name.into(),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct PacketKey {
    state: ConnectionState,
    direction: PacketDirection,
    id: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryError {
    NegativeId,
    EmptyName,
    DuplicateId,
    DuplicateName,
}

#[derive(Clone, Debug, Default)]
pub struct PacketRegistry {
    by_key: HashMap<PacketKey, PacketDescriptor>,
    by_name: HashMap<(ConnectionState, PacketDirection, String), i32>,
}
impl PacketRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the complete packet ID registry from Minestom 2026.12.17a / Minecraft 26.4.1.
    ///
    /// IDs are copied from PacketVanilla.java and assigned by PacketRegistryImpl
    /// in declaration order, exactly as the upstream implementation does.
    pub fn vanilla_26_4_1() -> Self {
        let mut registry = Self::new();
        super::vanilla_registry::register_vanilla_26_4_1(&mut registry);
        registry
    }
    /// Packet identifiers verified for the first status/login milestone.
    pub fn status_protocol() -> Self {
        let mut r = Self::new();
        for p in [
            PacketDescriptor::new(
                ConnectionState::Handshake,
                PacketDirection::Serverbound,
                0,
                "handshake",
            ),
            PacketDescriptor::new(
                ConnectionState::Status,
                PacketDirection::Serverbound,
                0,
                "status_request",
            ),
            PacketDescriptor::new(
                ConnectionState::Status,
                PacketDirection::Serverbound,
                1,
                "ping_request",
            ),
            PacketDescriptor::new(
                ConnectionState::Status,
                PacketDirection::Clientbound,
                0,
                "status_response",
            ),
            PacketDescriptor::new(
                ConnectionState::Status,
                PacketDirection::Clientbound,
                1,
                "pong_response",
            ),
            PacketDescriptor::new(
                ConnectionState::Login,
                PacketDirection::Clientbound,
                0,
                "login_disconnect",
            ),
        ] {
            r.register(p).expect("built-in packet IDs are unique");
        }
        r
    }
    pub fn register(&mut self, descriptor: PacketDescriptor) -> Result<(), RegistryError> {
        if descriptor.id < 0 {
            return Err(RegistryError::NegativeId);
        }
        if descriptor.name.trim().is_empty() {
            return Err(RegistryError::EmptyName);
        }
        let key = PacketKey {
            state: descriptor.state,
            direction: descriptor.direction,
            id: descriptor.id,
        };
        let name_key = (
            descriptor.state,
            descriptor.direction,
            descriptor.name.clone(),
        );
        if self.by_key.contains_key(&key) {
            return Err(RegistryError::DuplicateId);
        }
        if self.by_name.contains_key(&name_key) {
            return Err(RegistryError::DuplicateName);
        }
        self.by_name.insert(name_key, descriptor.id);
        self.by_key.insert(key, descriptor);
        Ok(())
    }
    pub fn by_id(
        &self,
        state: ConnectionState,
        direction: PacketDirection,
        id: i32,
    ) -> Option<&PacketDescriptor> {
        self.by_key.get(&PacketKey {
            state,
            direction,
            id,
        })
    }
    pub fn by_name(
        &self,
        state: ConnectionState,
        direction: PacketDirection,
        name: &str,
    ) -> Option<i32> {
        self.by_name
            .get(&(state, direction, name.to_owned()))
            .copied()
    }
    pub fn len(&self) -> usize {
        self.by_key.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_ids_are_scoped_by_state_and_direction() {
        let r = PacketRegistry::status_protocol();
        assert_eq!(
            r.by_name(
                ConnectionState::Handshake,
                PacketDirection::Serverbound,
                "handshake"
            ),
            Some(0)
        );
        assert_eq!(
            r.by_name(
                ConnectionState::Status,
                PacketDirection::Clientbound,
                "status_response"
            ),
            Some(0)
        );
        assert_eq!(
            r.by_id(ConnectionState::Status, PacketDirection::Serverbound, 1)
                .unwrap()
                .name,
            "ping_request"
        );
        assert!(r
            .by_id(ConnectionState::Login, PacketDirection::Serverbound, 1)
            .is_none());
    }
    #[test]
    fn full_vanilla_2641_registry_matches_upstream_packet_order() {
        let r = PacketRegistry::vanilla_26_4_1();
        assert_eq!(r.len(), 264);
        let cases = [
            (
                ConnectionState::Handshake,
                PacketDirection::Serverbound,
                0,
                "ClientHandshakePacket",
            ),
            (
                ConnectionState::Login,
                PacketDirection::Serverbound,
                0,
                "ClientLoginStartPacket",
            ),
            (
                ConnectionState::Login,
                PacketDirection::Serverbound,
                5,
                "ClientOptionsAppliedPacket",
            ),
            (
                ConnectionState::Login,
                PacketDirection::Clientbound,
                1,
                "EncryptionRequestPacket",
            ),
            (
                ConnectionState::Login,
                PacketDirection::Clientbound,
                6,
                "ApplyOptionsPacket",
            ),
            (
                ConnectionState::Configuration,
                PacketDirection::Serverbound,
                3,
                "ClientFinishConfigurationPacket",
            ),
            (
                ConnectionState::Configuration,
                PacketDirection::Clientbound,
                21,
                "DeclareCommandsPacket",
            ),
            (
                ConnectionState::Play,
                PacketDirection::Serverbound,
                68,
                "ClientCustomClickActionPacket",
            ),
            (
                ConnectionState::Play,
                PacketDirection::Clientbound,
                144,
                "ShowDialogPacket",
            ),
        ];
        for (state, direction, id, name) in cases {
            assert_eq!(
                r.by_id(state, direction, id).map(|p| p.name.as_str()),
                Some(name)
            );
            assert_eq!(r.by_name(state, direction, name), Some(id));
        }
        assert!(r
            .by_id(ConnectionState::Handshake, PacketDirection::Clientbound, 0)
            .is_none());
    }

    #[test]
    fn duplicate_ids_names_and_invalid_descriptors_are_rejected() {
        let mut r = PacketRegistry::new();
        let p = PacketDescriptor::new(
            ConnectionState::Login,
            PacketDirection::Serverbound,
            1,
            "hello",
        );
        r.register(p.clone()).unwrap();
        assert_eq!(r.register(p), Err(RegistryError::DuplicateId));
        assert_eq!(
            r.register(PacketDescriptor::new(
                ConnectionState::Login,
                PacketDirection::Serverbound,
                2,
                "hello"
            )),
            Err(RegistryError::DuplicateName)
        );
        assert_eq!(
            r.register(PacketDescriptor::new(
                ConnectionState::Play,
                PacketDirection::Clientbound,
                -1,
                "bad"
            )),
            Err(RegistryError::NegativeId)
        );
        assert_eq!(
            r.register(PacketDescriptor::new(
                ConnectionState::Play,
                PacketDirection::Clientbound,
                3,
                " "
            )),
            Err(RegistryError::EmptyName)
        );
    }
}
