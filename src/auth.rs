//! Online/offline identity verification and bounded player-session registry.
//!
//! Network authentication is deliberately separated from the TCP listener so
//! it can be tested without live Mojang requests and without blocking protocol
//! state-machine tests. The listener must only promote a connection after this
//! module returns a validated profile.

use crate::coordinate::Pos;
use crate::protocol::{ProfileProperty, SessionKeys};
use reqwest::blocking::Client;
use reqwest::StatusCode;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const SESSION_SERVER_HAS_JOINED: &str =
    "https://sessionserver.mojang.com/session/minecraft/hasJoined";
const MAX_PROFILE_PROPERTIES: usize = 1024;
const MAX_PROPERTY_FIELD_BYTES: usize = 32_767;
const MAX_SESSION_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Authentication and player-session errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// The requested player name is not a printable ASCII username of 1..=16 bytes.
    InvalidUsername,
    /// The client did not prove possession of the expected key-exchange parameters.
    InvalidSignature,
    /// Mojang has no active authenticated session for this username and digest.
    Unauthenticated,
    /// Mojang throttled the request.
    RateLimited,
    /// The authentication service returned a server-side error.
    ServiceUnavailable,
    /// The authentication service returned an unexpected HTTP status.
    HttpStatus(u16),
    /// The response was not a valid Minecraft profile.
    InvalidProfile,
    /// The profile contains more than the protocol maximum number of properties.
    TooManyProperties,
    /// A profile property is empty or exceeds the protocol's field bound.
    InvalidProperty,
    /// The configured player limit has been reached.
    ServerFull,
    /// A player with the same UUID is already registered.
    DuplicateUuid,
    /// A player with the same case-insensitive name is already registered.
    DuplicateUsername,
    /// A player registry lock was poisoned by a panicking thread.
    RegistryPoisoned,
    /// A player runtime-state lock was poisoned by a panicking thread.
    SessionStatePoisoned,
    /// The HTTP client could not be constructed.
    ClientConfiguration(String),
    /// The HTTP request failed before a valid response was received.
    RequestFailed(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpStatus(status) => write!(f, "session server returned HTTP {status}"),
            Self::ClientConfiguration(message) => {
                write!(f, "could not configure session HTTP client: {message}")
            }
            Self::RequestFailed(message) => write!(f, "session request failed: {message}"),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// A validated authenticated or offline player identity.
///
/// UUID bytes use the same network byte order as the protocol UUID codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedProfile {
    /// Player UUID in network byte order.
    pub uuid: [u8; 16],
    /// Player's in-game name, not their Microsoft account name.
    pub name: String,
    /// Signed and unsigned properties returned by the session service.
    pub properties: Vec<ProfileProperty>,
}

impl AuthenticatedProfile {
    /// Builds an offline profile from the UUID supplied in ClientLoginStart.
    ///
    /// This mirrors Minestom's offline login path. Offline identity is not proof
    /// of ownership: operators must only enable it on trusted/private networks.
    pub fn offline(
        username: impl Into<String>,
        client_profile_id: [u8; 16],
    ) -> Result<Self, AuthError> {
        let name = username.into();
        validate_username(&name)?;
        Ok(Self {
            uuid: client_profile_id,
            name,
            properties: Vec::new(),
        })
    }

    /// Converts the validated identity to the typed LoginSuccess profile.
    pub fn to_game_profile(&self) -> crate::protocol::GameProfile {
        crate::protocol::GameProfile {
            uuid: self.uuid,
            name: self.name.clone(),
            properties: self.properties.clone(),
        }
    }
}

/// Applies Minestom's username rule: 1..=16 printable ASCII characters.
pub fn validate_username(username: &str) -> Result<(), AuthError> {
    if username.is_empty()
        || username.len() > 16
        || !username.bytes().all(|byte| (33..=126).contains(&byte))
    {
        return Err(AuthError::InvalidUsername);
    }
    Ok(())
}

/// Converts a compact or dashed hexadecimal UUID from Mojang to protocol bytes.
pub fn parse_profile_uuid(value: &str) -> Result<[u8; 16], AuthError> {
    let bytes = value.as_bytes();
    let compact_format = bytes.len() == 32 && bytes.iter().all(u8::is_ascii_hexdigit);
    let dashed_format = bytes.len() == 36
        && [8, 13, 18, 23].iter().all(|index| bytes[*index] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit());
    if !compact_format && !dashed_format {
        return Err(AuthError::InvalidProfile);
    }
    let compact: Vec<u8> = bytes.iter().copied().filter(|byte| *byte != b'-').collect();

    let mut uuid = [0_u8; 16];
    let (chunks, remainder) = compact.as_chunks::<2>();
    if !remainder.is_empty() || chunks.len() != 16 {
        return Err(AuthError::InvalidProfile);
    }
    for (index, chunk) in chunks.iter().enumerate() {
        let high = (chunk[0] as char)
            .to_digit(16)
            .ok_or(AuthError::InvalidProfile)?;
        let low = (chunk[1] as char)
            .to_digit(16)
            .ok_or(AuthError::InvalidProfile)?;
        uuid[index] = ((high << 4) | low) as u8;
    }
    Ok(uuid)
}

/// A pluggable verifier for Mojang's hasJoined endpoint.
///
/// Implementations must return only profiles that have passed the session
/// service's verification. This trait also allows deterministic tests without
/// external network access.
pub trait SessionVerifier: Send + Sync {
    /// Verifies the player's session digest and returns the Mojang profile.
    fn has_joined(
        &self,
        username: &str,
        server_digest: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<AuthenticatedProfile, AuthError>;
}

/// Blocking HTTP client for Mojang's Minecraft session service.
#[derive(Clone)]
pub struct MojangSessionServer {
    client: Client,
}

impl MojangSessionServer {
    /// Creates a session client with a bounded request timeout.
    pub fn new(timeout: Duration) -> Result<Self, AuthError> {
        if timeout.is_zero() {
            return Err(AuthError::ClientConfiguration(
                "timeout must be greater than zero".to_owned(),
            ));
        }
        let client = Client::builder()
            .timeout(timeout)
            .user_agent(concat!("Minestom-RS/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| AuthError::ClientConfiguration(error.to_string()))?;
        Ok(Self { client })
    }
}

impl Default for MojangSessionServer {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
            .expect("the fixed session HTTP client configuration must be valid")
    }
}

#[derive(Deserialize)]
struct MojangJoinedProfile {
    id: String,
    name: String,
    #[serde(default)]
    properties: Vec<MojangProfileProperty>,
}

#[derive(Deserialize)]
struct MojangProfileProperty {
    name: String,
    value: String,
    #[serde(default)]
    signature: Option<String>,
}

impl SessionVerifier for MojangSessionServer {
    fn has_joined(
        &self,
        username: &str,
        server_digest: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<AuthenticatedProfile, AuthError> {
        validate_username(username)?;
        if server_digest.len() != 40
            || !server_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'V').contains(&byte))
        {
            return Err(AuthError::InvalidProfile);
        }

        let mut request = self
            .client
            .get(SESSION_SERVER_HAS_JOINED)
            .query(&[("username", username), ("serverId", server_digest)]);
        if let Some(ip) = client_ip {
            request = request.query(&[("ip", ip.to_string())]);
        }

        let response = request
            .send()
            .map_err(|error| AuthError::RequestFailed(error.to_string()))?;
        match response.status() {
            StatusCode::OK => {
                let mut response = response;
                if response
                    .content_length()
                    .is_some_and(|length| length > MAX_SESSION_RESPONSE_BYTES)
                {
                    return Err(AuthError::InvalidProfile);
                }
                let mut body = Vec::new();
                response
                    .by_ref()
                    .take(MAX_SESSION_RESPONSE_BYTES + 1)
                    .read_to_end(&mut body)
                    .map_err(|error| AuthError::RequestFailed(error.to_string()))?;
                if body.len() as u64 > MAX_SESSION_RESPONSE_BYTES {
                    return Err(AuthError::InvalidProfile);
                }
                let profile: MojangJoinedProfile =
                    serde_json::from_slice(&body).map_err(|_| AuthError::InvalidProfile)?;
                profile_from_response(username, profile)
            }
            StatusCode::NO_CONTENT => Err(AuthError::Unauthenticated),
            StatusCode::TOO_MANY_REQUESTS => Err(AuthError::RateLimited),
            status if status.is_server_error() => Err(AuthError::ServiceUnavailable),
            status => Err(AuthError::HttpStatus(status.as_u16())),
        }
    }
}

fn validate_profile(
    profile: &AuthenticatedProfile,
    expected_username: Option<&str>,
) -> Result<(), AuthError> {
    validate_username(&profile.name)?;
    if expected_username.is_some_and(|expected| !profile.name.eq_ignore_ascii_case(expected)) {
        return Err(AuthError::InvalidProfile);
    }
    if profile.properties.len() > MAX_PROFILE_PROPERTIES {
        return Err(AuthError::TooManyProperties);
    }
    for property in &profile.properties {
        if property.name.is_empty()
            || property.name.len() > MAX_PROPERTY_FIELD_BYTES
            || property.value.len() > MAX_PROPERTY_FIELD_BYTES
            || property
                .signature
                .as_ref()
                .is_some_and(|signature| signature.len() > MAX_PROPERTY_FIELD_BYTES)
        {
            return Err(AuthError::InvalidProperty);
        }
    }
    Ok(())
}

fn profile_from_response(
    requested_username: &str,
    response: MojangJoinedProfile,
) -> Result<AuthenticatedProfile, AuthError> {
    validate_username(&response.name)?;
    if !response.name.eq_ignore_ascii_case(requested_username) {
        return Err(AuthError::InvalidProfile);
    }
    if response.properties.len() > MAX_PROFILE_PROPERTIES {
        return Err(AuthError::TooManyProperties);
    }

    let mut properties = Vec::with_capacity(response.properties.len());
    for property in response.properties {
        if property.name.is_empty()
            || property.name.len() > MAX_PROPERTY_FIELD_BYTES
            || property.value.len() > MAX_PROPERTY_FIELD_BYTES
            || property
                .signature
                .as_ref()
                .is_some_and(|signature| signature.len() > MAX_PROPERTY_FIELD_BYTES)
        {
            return Err(AuthError::InvalidProperty);
        }
        properties.push(ProfileProperty {
            name: property.name,
            value: property.value,
            signature: property.signature,
        });
    }

    let profile = AuthenticatedProfile {
        uuid: parse_profile_uuid(&response.id)?,
        name: response.name,
        properties,
    };
    validate_profile(&profile, Some(requested_username))?;
    Ok(profile)
}

/// Verifies the 26.4 key-exchange signature and then checks the Mojang session.
///
/// The signature check happens before the network request so an invalid client
/// cannot use this function to generate unnecessary session-server traffic.
pub fn authenticate_online(
    verifier: &dyn SessionVerifier,
    username: &str,
    keys: &SessionKeys,
    received_signature: &[u8],
    client_ip: Option<IpAddr>,
) -> Result<AuthenticatedProfile, AuthError> {
    validate_username(username)?;
    if !keys.verify_client_signature(received_signature) {
        return Err(AuthError::InvalidSignature);
    }

    let profile = verifier.has_joined(username, &keys.authentication_digest, client_ip)?;
    validate_profile(&profile, Some(username))?;
    Ok(profile)
}

struct RegistryState {
    by_uuid: HashMap<[u8; 16], Arc<PlayerSession>>,
    by_name: HashMap<String, [u8; 16]>,
}

/// A registered player session, retained until the connection is removed.
#[derive(Debug)]
pub struct PlayerSession {
    profile: AuthenticatedProfile,
    connected_at: Instant,
    position: RwLock<Pos>,
}

impl PlayerSession {
    /// Returns the immutable player profile.
    pub fn profile(&self) -> &AuthenticatedProfile {
        &self.profile
    }

    /// Returns when this session was registered on this process.
    pub fn connected_at(&self) -> Instant {
        self.connected_at
    }

    /// Returns the last accepted server-side position.
    pub fn position(&self) -> Result<Pos, AuthError> {
        self.position
            .read()
            .map(|position| *position)
            .map_err(|_| AuthError::SessionStatePoisoned)
    }

    /// Updates the last accepted server-side position.
    pub fn update_position(&self, position: Pos) -> Result<(), AuthError> {
        *self
            .position
            .write()
            .map_err(|_| AuthError::SessionStatePoisoned)? = position;
        Ok(())
    }
}

/// Thread-safe registry for authenticated player sessions.
pub struct PlayerRegistry {
    maximum_players: usize,
    state: RwLock<RegistryState>,
}

impl PlayerRegistry {
    /// Creates an empty player registry with a hard maximum session count.
    pub fn new(maximum_players: usize) -> Self {
        Self {
            maximum_players,
            state: RwLock::new(RegistryState {
                by_uuid: HashMap::new(),
                by_name: HashMap::new(),
            }),
        }
    }

    /// Atomically registers a profile, rejecting duplicate identities and overflow.
    pub fn register(&self, profile: AuthenticatedProfile) -> Result<Arc<PlayerSession>, AuthError> {
        validate_profile(&profile, None)?;

        let normalized_name = profile.name.to_ascii_lowercase();
        let mut state = self
            .state
            .write()
            .map_err(|_| AuthError::RegistryPoisoned)?;
        if state.by_uuid.contains_key(&profile.uuid) {
            return Err(AuthError::DuplicateUuid);
        }
        if state.by_name.contains_key(&normalized_name) {
            return Err(AuthError::DuplicateUsername);
        }
        if state.by_uuid.len() >= self.maximum_players {
            return Err(AuthError::ServerFull);
        }

        let session = Arc::new(PlayerSession {
            profile,
            connected_at: Instant::now(),
            position: RwLock::new(Pos::ZERO),
        });
        state.by_name.insert(normalized_name, session.profile.uuid);
        state
            .by_uuid
            .insert(session.profile.uuid, Arc::clone(&session));
        Ok(session)
    }

    /// Removes a session by UUID and returns the removed session, if present.
    pub fn remove(&self, uuid: &[u8; 16]) -> Result<Option<Arc<PlayerSession>>, AuthError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| AuthError::RegistryPoisoned)?;
        let Some(session) = state.by_uuid.remove(uuid) else {
            return Ok(None);
        };
        state
            .by_name
            .remove(&session.profile.name.to_ascii_lowercase());
        Ok(Some(session))
    }

    /// Looks up a session by UUID.
    pub fn get_by_uuid(&self, uuid: &[u8; 16]) -> Result<Option<Arc<PlayerSession>>, AuthError> {
        let state = self.state.read().map_err(|_| AuthError::RegistryPoisoned)?;
        Ok(state.by_uuid.get(uuid).cloned())
    }

    /// Looks up a session by case-insensitive player name.
    pub fn get_by_username(&self, username: &str) -> Result<Option<Arc<PlayerSession>>, AuthError> {
        validate_username(username)?;
        let state = self.state.read().map_err(|_| AuthError::RegistryPoisoned)?;
        let Some(uuid) = state.by_name.get(&username.to_ascii_lowercase()) else {
            return Ok(None);
        };
        Ok(state.by_uuid.get(uuid).cloned())
    }

    /// Returns the number of authenticated sessions currently registered.
    pub fn len(&self) -> Result<usize, AuthError> {
        let state = self.state.read().map_err(|_| AuthError::RegistryPoisoned)?;
        Ok(state.by_uuid.len())
    }

    /// Returns whether there are no registered sessions.
    pub fn is_empty(&self) -> Result<bool, AuthError> {
        self.len().map(|length| length == 0)
    }

    /// Returns the configured maximum player count.
    pub fn maximum_players(&self) -> usize {
        self.maximum_players
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{derive_session_keys, X25519KeyPair};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    fn profile(uuid_byte: u8, name: &str) -> AuthenticatedProfile {
        AuthenticatedProfile {
            uuid: [uuid_byte; 16],
            name: name.to_owned(),
            properties: Vec::new(),
        }
    }

    struct MockVerifier {
        calls: AtomicUsize,
        profile: AuthenticatedProfile,
    }

    impl SessionVerifier for MockVerifier {
        fn has_joined(
            &self,
            _username: &str,
            _server_digest: &str,
            _client_ip: Option<IpAddr>,
        ) -> Result<AuthenticatedProfile, AuthError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.profile.clone())
        }
    }

    #[test]
    fn username_rule_matches_upstream_printable_ascii_bounds() {
        assert!(validate_username("A").is_ok());
        assert!(validate_username("Player_123").is_ok());
        assert!(validate_username("1234567890123456").is_ok());
        assert_eq!(validate_username(""), Err(AuthError::InvalidUsername));
        assert_eq!(
            validate_username("12345678901234567"),
            Err(AuthError::InvalidUsername)
        );
        assert_eq!(
            validate_username("has space"),
            Err(AuthError::InvalidUsername)
        );
        assert_eq!(validate_username("é"), Err(AuthError::InvalidUsername));
        assert_eq!(
            validate_username("line\nbreak"),
            Err(AuthError::InvalidUsername)
        );
    }

    #[test]
    fn compact_and_dashed_uuids_parse_to_identical_network_bytes() {
        let compact = "00112233445566778899aabbccddeeff";
        let dashed = "00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(
            parse_profile_uuid(compact).unwrap(),
            parse_profile_uuid(dashed).unwrap()
        );
        assert_eq!(
            parse_profile_uuid(compact).unwrap(),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]
        );
        assert_eq!(
            parse_profile_uuid("not-a-uuid"),
            Err(AuthError::InvalidProfile)
        );
    }

    #[test]
    fn offline_profile_uses_client_uuid_and_rejects_invalid_names() {
        let uuid = [0xAB; 16];
        let offline = AuthenticatedProfile::offline("LocalPlayer", uuid).unwrap();
        assert_eq!(offline.uuid, uuid);
        assert_eq!(offline.name, "LocalPlayer");
        assert!(offline.properties.is_empty());
        assert_eq!(
            AuthenticatedProfile::offline("bad name", uuid),
            Err(AuthError::InvalidUsername)
        );
    }

    #[test]
    fn registry_enforces_capacity_duplicate_uuid_and_case_insensitive_names() {
        let registry = PlayerRegistry::new(2);
        registry.register(profile(1, "Alex")).unwrap();
        assert_eq!(
            registry.register(profile(2, "aLeX")).unwrap_err(),
            AuthError::DuplicateUsername
        );
        assert_eq!(
            registry.register(profile(1, "Other")).unwrap_err(),
            AuthError::DuplicateUuid
        );
        registry.register(profile(2, "Steve")).unwrap();
        assert_eq!(
            registry.register(profile(3, "Third")).unwrap_err(),
            AuthError::ServerFull
        );
        assert_eq!(
            registry
                .get_by_username("ALEX")
                .unwrap()
                .unwrap()
                .profile()
                .name,
            "Alex"
        );
        assert_eq!(registry.len(), Ok(2));
        assert_eq!(
            registry.remove(&[1; 16]).unwrap().unwrap().profile().name,
            "Alex"
        );
        assert_eq!(registry.len(), Ok(1));
        assert!(registry.get_by_uuid(&[1; 16]).unwrap().is_none());
    }

    #[test]
    fn concurrent_duplicate_logins_cannot_both_claim_the_same_name() {
        let registry = Arc::new(PlayerRegistry::new(32));
        let workers: Vec<_> = (0..16_u8)
            .map(|index| {
                let registry = Arc::clone(&registry);
                thread::spawn(move || registry.register(profile(index + 1, "SameName")).is_ok())
            })
            .collect();
        let successes = workers
            .into_iter()
            .map(|worker| worker.join().expect("worker must not panic"))
            .filter(|success| *success)
            .count();
        assert_eq!(successes, 1);
        assert_eq!(registry.len(), Ok(1));
    }

    #[test]
    fn online_auth_checks_integrity_before_calling_session_service() {
        let server = X25519KeyPair::generate();
        let client = X25519KeyPair::generate();
        let keys = derive_session_keys(
            &server,
            "",
            "Player",
            &client.public_key_x509(),
            crate::PROTOCOL_VERSION,
            12345,
            true,
        )
        .unwrap();
        let verifier = MockVerifier {
            calls: AtomicUsize::new(0),
            profile: profile(7, "Player"),
        };
        let mut invalid_signature = keys.signature;
        invalid_signature[0] ^= 0x80;
        assert_eq!(
            authenticate_online(
                &verifier,
                "Player",
                &keys,
                &invalid_signature,
                Some("127.0.0.1".parse().unwrap())
            ),
            Err(AuthError::InvalidSignature)
        );
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);

        let authenticated =
            authenticate_online(&verifier, "Player", &keys, &keys.signature, None).unwrap();
        assert_eq!(authenticated.name, "Player");
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn online_auth_rejects_a_profile_for_a_different_username() {
        let server = X25519KeyPair::generate();
        let client = X25519KeyPair::generate();
        let keys = derive_session_keys(
            &server,
            "",
            "Player",
            &client.public_key_x509(),
            crate::PROTOCOL_VERSION,
            12345,
            true,
        )
        .unwrap();
        let verifier = MockVerifier {
            calls: AtomicUsize::new(0),
            profile: profile(8, "Impostor"),
        };
        assert_eq!(
            authenticate_online(&verifier, "Player", &keys, &keys.signature, None),
            Err(AuthError::InvalidProfile)
        );
    }

    #[test]
    fn session_server_rejects_zero_timeout_configuration() {
        assert!(matches!(
            MojangSessionServer::new(Duration::ZERO),
            Err(AuthError::ClientConfiguration(_))
        ));
        assert!(MojangSessionServer::new(Duration::from_secs(1)).is_ok());
    }
}
