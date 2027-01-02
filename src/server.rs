//! Minecraft TCP status, login, authentication, and connection-session lifecycle.
//!
//! The login path implements the 26.4.1 handshake, optional X25519/Mojang online
//! authentication, offline profiles when explicitly enabled, and the negotiated
//! encryption-option activation. Configuration sends the upstream brand,
//! known-pack and feature negotiation, the pinned vanilla registries/tags,
//! and a minimal flat-world chunk bootstrap. Gameplay handlers remain separate.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rand_core::{OsRng, RngCore};

use crate::auth::{
    authenticate_online, AuthError, AuthenticatedProfile, MojangSessionServer, PlayerRegistry,
    SessionVerifier,
};
use crate::bootstrap::BootstrapAssets;
use crate::network::PacketBuffer;
use crate::player::{
    decode_chunk_batch_received, decode_movement_packet, decode_teleport_confirm, PlayerPlayState,
};
#[cfg(test)]
use crate::protocol::FrameIo;
use crate::protocol::{
    derive_session_keys, ApplyOptionsPacket, ClientEncryptionResponsePacket,
    ClientLoginAcknowledgedPacket, ClientLoginStartPacket, ClientOptionsAppliedPacket,
    ClientSelectKnownPacksPacket, ConfigurationDisconnectPacket, ConnectionOptions,
    EncryptionRequestPacket, Handshake, HandshakeIntent, KnownPackEntry, LoginDisconnectPacket,
    LoginSuccessPacket, PingPacket, ProtocolConnection, ProtocolRole, SelectKnownPacksPacket,
    StatusResponsePacket, TransportError, UpdateEnabledFeaturesPacket, X25519KeyPair,
};
use crate::{MINECRAFT_VERSION, PROTOCOL_VERSION};

/// Conservative upper bound for a single Minecraft packet frame (including its packet ID).
pub const DEFAULT_MAX_PACKET_SIZE: usize = 256 * 1024;
/// Reference pre-authentication frame limit; status/login clients are normally far below this.
pub const DEFAULT_MAX_PRE_AUTH_PACKET_SIZE: usize = 8_192;

/// Runtime configuration for the TCP server.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Address on which the server listens.
    pub bind_address: SocketAddr,
    /// Server-list description shown in the multiplayer screen.
    pub motd: String,
    /// Maximum number of players advertised in status responses.
    pub max_players: u32,
    /// Maximum number of simultaneous TCP clients accepted.
    pub max_connections: usize,
    /// Maximum permitted packet frame size, including large configuration registry packets.
    pub max_packet_size: usize,
    /// Read and write timeout for a connected socket.
    pub socket_timeout: Duration,
    /// Require a verified Microsoft/Mojang session and encrypted connection.
    ///
    /// This defaults to true. Set false only for trusted/private networks.
    pub online_mode: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: SocketAddr::from(([0, 0, 0, 0], 25565)),
            motd: "Minestom-RS".to_owned(),
            max_players: 20,
            max_connections: 64,
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            socket_timeout: Duration::from_secs(15),
            online_mode: true,
        }
    }
}

#[derive(Clone)]
struct ServerRuntime {
    online_mode: bool,
    server_key_pair: Arc<X25519KeyPair>,
    session_verifier: Arc<dyn SessionVerifier>,
    sessions: Arc<PlayerRegistry>,
    bootstrap: Arc<BootstrapAssets>,
    next_entity_id: Arc<AtomicU32>,
}

impl ServerRuntime {
    fn new(config: &ServerConfig) -> io::Result<Self> {
        let session_verifier = MojangSessionServer::new(Duration::from_secs(5))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let bootstrap = Arc::new(BootstrapAssets::load_embedded()?);
        let minimum_packet_size = bootstrap.minimum_packet_size();
        if config.max_packet_size < minimum_packet_size.saturating_add(5) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_packet_size must be at least {} bytes for the pinned 26.4.1 registry snapshot",
                    minimum_packet_size.saturating_add(5)
                ),
            ));
        }
        Ok(Self {
            online_mode: config.online_mode,
            server_key_pair: Arc::new(X25519KeyPair::generate()),
            session_verifier: Arc::new(session_verifier),
            sessions: Arc::new(PlayerRegistry::new(config.max_players as usize)),
            bootstrap,
            next_entity_id: Arc::new(AtomicU32::new(1)),
        })
    }
}

/// Bound Minestom-RS listener.
pub struct Server {
    listener: TcpListener,
    config: ServerConfig,
    runtime: ServerRuntime,
}

impl Server {
    /// Binds the configured TCP address.
    pub fn bind(config: ServerConfig) -> io::Result<Self> {
        if config.max_connections == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_connections must be greater than zero",
            ));
        }
        if config.max_players == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_players must be greater than zero",
            ));
        }
        if !(1..=i32::MAX as usize).contains(&config.max_packet_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_packet_size must be in 1..=i32::MAX",
            ));
        }
        if config.socket_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket_timeout must be greater than zero",
            ));
        }

        let listener = TcpListener::bind(config.bind_address)?;
        let runtime = ServerRuntime::new(&config)?;
        Ok(Self {
            listener,
            config,
            runtime,
        })
    }

    /// Returns the actual bound address (useful when binding to port zero in tests).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Runs the accept loop. Each accepted client is handled on a bounded worker thread.
    pub fn run(self) -> io::Result<()> {
        let config = Arc::new(self.config);
        let runtime = Arc::new(self.runtime);
        let active = Arc::new(AtomicUsize::new(0));

        for incoming in self.listener.incoming() {
            let mut stream = match incoming {
                Ok(stream) => stream,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };

            let current = active.fetch_add(1, Ordering::AcqRel);
            if current >= config.max_connections {
                active.fetch_sub(1, Ordering::AcqRel);
                let _ = stream.shutdown(std::net::Shutdown::Both);
                continue;
            }

            let worker_config = Arc::clone(&config);
            let worker_runtime = Arc::clone(&runtime);
            let worker_active = Arc::clone(&active);
            let spawn = thread::Builder::new()
                .name("minestom-rs-client".to_owned())
                .spawn(move || {
                    let _guard = ConnectionGuard(worker_active);
                    if let Err(error) =
                        handle_connection(&mut stream, &worker_config, &worker_runtime)
                    {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::TimedOut
                        ) {
                            eprintln!(
                                "Rejected client {}: {error}",
                                stream.peer_addr().map_or_else(
                                    |_| "<unknown>".to_owned(),
                                    |address| address.to_string(),
                                )
                            );
                        }
                    }
                });

            if let Err(error) = spawn {
                active.fetch_sub(1, Ordering::AcqRel);
                return Err(error);
            }
        }
        Ok(())
    }
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SessionRegistrationGuard {
    sessions: Arc<PlayerRegistry>,
    uuid: [u8; 16],
}

impl SessionRegistrationGuard {
    fn new(sessions: Arc<PlayerRegistry>, uuid: [u8; 16]) -> Self {
        Self { sessions, uuid }
    }
}

impl Drop for SessionRegistrationGuard {
    fn drop(&mut self) {
        let _ = self.sessions.remove(&self.uuid);
    }
}

enum LoginPhase {
    AwaitingHandshake,
    Status,
    AwaitingLoginStart,
    AwaitingEncryption {
        username: String,
        protocol_version: i32,
        salt: i64,
    },
    AwaitingOptionsApplied {
        profile: AuthenticatedProfile,
        keys: Box<crate::protocol::SessionKeys>,
    },
    AwaitingConfiguration,
    AwaitingKnownPacks,
    AwaitingFinishConfiguration,
    AwaitingPlayTeleportConfirm,
    Playing,
    Closed,
}

fn handle_connection(
    stream: &mut TcpStream,
    config: &ServerConfig,
    runtime: &ServerRuntime,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(config.socket_timeout))?;
    stream.set_write_timeout(Some(config.socket_timeout))?;

    let mut connection = ProtocolConnection::vanilla(ProtocolRole::Server, config.max_packet_size);
    let mut incoming = [0_u8; 4096];
    let mut phase = LoginPhase::AwaitingHandshake;
    let mut login_protocol_version = None;
    let mut _registered_session: Option<SessionRegistrationGuard> = None;
    let mut registered_player: Option<Arc<crate::auth::PlayerSession>> = None;
    let mut play_state: Option<PlayerPlayState> = None;

    loop {
        let count = stream.read(&mut incoming)?;
        if count == 0 {
            return Ok(());
        }
        connection
            .feed(&incoming[..count])
            .map_err(transport_io_error)?;

        while let Some(packet) = connection.next_packet().map_err(transport_io_error)? {
            if matches!(
                &phase,
                LoginPhase::AwaitingHandshake
                    | LoginPhase::Status
                    | LoginPhase::AwaitingLoginStart
                    | LoginPhase::AwaitingEncryption { .. }
                    | LoginPhase::AwaitingOptionsApplied { .. }
            ) && packet.body.len() > DEFAULT_MAX_PRE_AUTH_PACKET_SIZE
            {
                return invalid_data(
                    "pre-authentication packet exceeds the 8192-byte safety limit",
                );
            }

            match packet.descriptor.name.as_str() {
                "ClientHandshakePacket" => {
                    if !matches!(&phase, LoginPhase::AwaitingHandshake) {
                        return invalid_data("duplicate or out-of-order handshake");
                    }
                    let handshake = Handshake::decode(&packet.body)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                    login_protocol_version = Some(handshake.protocol_version);
                    phase = match handshake.intent {
                        HandshakeIntent::Status => LoginPhase::Status,
                        HandshakeIntent::Login => LoginPhase::AwaitingLoginStart,
                        HandshakeIntent::Transfer => {
                            send_login_disconnect(
                                &mut connection,
                                stream,
                                "Server transfers are not supported yet.",
                            )?;
                            LoginPhase::Closed
                        }
                    };
                    if matches!(&phase, LoginPhase::Closed) {
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        return Ok(());
                    }
                }
                "StatusRequestPacket" => {
                    if !matches!(&phase, LoginPhase::Status) || !packet.body.is_empty() {
                        return invalid_data("status request is invalid in this connection state");
                    }
                    let online_players = runtime
                        .sessions
                        .len()
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    let body = StatusResponsePacket {
                        json_response: status_json(
                            &config.motd,
                            config.max_players,
                            online_players.min(u32::MAX as usize) as u32,
                        ),
                    }
                    .encode()
                    .map_err(codec_io_error)?;
                    write_named_packet(&mut connection, stream, "ResponsePacket", &body)?;
                }
                "ClientPingRequestPacket" => {
                    if !matches!(&phase, LoginPhase::Status) {
                        return invalid_data("ping is invalid in this connection state");
                    }
                    let ping = PingPacket::decode(&packet.body).map_err(codec_io_error)?;
                    write_named_packet(
                        &mut connection,
                        stream,
                        "PingResponsePacket",
                        &ping.encode(),
                    )?;
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    return Ok(());
                }
                "ClientLoginStartPacket" => {
                    if !matches!(&phase, LoginPhase::AwaitingLoginStart) {
                        return invalid_data("login start is invalid in this connection state");
                    }
                    let protocol_version = login_protocol_version
                        .ok_or_else(|| io::Error::other("login handshake was not recorded"))?;
                    if protocol_version != PROTOCOL_VERSION {
                        send_login_disconnect(
                            &mut connection,
                            stream,
                            "This server requires Minecraft 26.4.1.",
                        )?;
                        return Ok(());
                    }

                    let login =
                        ClientLoginStartPacket::decode(&packet.body).map_err(codec_io_error)?;
                    if crate::auth::validate_username(&login.username).is_err() {
                        send_login_disconnect(&mut connection, stream, "Invalid player name.")?;
                        return Ok(());
                    }

                    if runtime.online_mode {
                        let salt = OsRng.next_u64() as i64;
                        let request = EncryptionRequestPacket {
                            salt,
                            server_id: String::new(),
                            public_key: runtime.server_key_pair.public_key_x509(),
                            should_authenticate: true,
                        }
                        .encode()
                        .map_err(codec_io_error)?;
                        write_named_packet(
                            &mut connection,
                            stream,
                            "EncryptionRequestPacket",
                            &request,
                        )?;
                        phase = LoginPhase::AwaitingEncryption {
                            username: login.username,
                            protocol_version,
                            salt,
                        };
                    } else {
                        let profile =
                            AuthenticatedProfile::offline(login.username, login.profile_id)
                                .map_err(auth_io_error)?;
                        let (guard, player) = match register_session(&runtime.sessions, &profile) {
                            Ok(guard) => guard,
                            Err(message) => {
                                send_login_disconnect(&mut connection, stream, message)?;
                                return Ok(());
                            }
                        };
                        _registered_session = Some(guard);
                        registered_player = Some(player);
                        send_login_success(&mut connection, stream, &profile)?;
                        phase = LoginPhase::AwaitingConfiguration;
                    }
                }
                "ClientEncryptionResponsePacket" => {
                    let (username, protocol_version, salt) = match &phase {
                        LoginPhase::AwaitingEncryption {
                            username,
                            protocol_version,
                            salt,
                        } => (username.clone(), *protocol_version, *salt),
                        _ => return invalid_data("encryption response was not requested"),
                    };

                    let response = ClientEncryptionResponsePacket::decode(&packet.body)
                        .map_err(codec_io_error)?;
                    let keys = match derive_session_keys(
                        &runtime.server_key_pair,
                        "",
                        &username,
                        &response.public_key,
                        protocol_version,
                        salt,
                        true,
                    ) {
                        Ok(keys) => keys,
                        Err(_) => {
                            send_login_disconnect(
                                &mut connection,
                                stream,
                                "Encryption key exchange failed.",
                            )?;
                            return Ok(());
                        }
                    };

                    let client_ip = stream.peer_addr().ok().map(|address| address.ip());
                    let profile = match authenticate_online(
                        runtime.session_verifier.as_ref(),
                        &username,
                        &keys,
                        &response.signature,
                        client_ip,
                    ) {
                        Ok(profile) => profile,
                        Err(error) => {
                            send_login_disconnect(
                                &mut connection,
                                stream,
                                auth_error_message(&error),
                            )?;
                            return Ok(());
                        }
                    };

                    let apply_options = ApplyOptionsPacket {
                        options: ConnectionOptions::new(ConnectionOptions::ENCRYPTION)
                            .map_err(codec_io_error)?,
                    }
                    .encode();
                    write_named_packet(
                        &mut connection,
                        stream,
                        "ApplyOptionsPacket",
                        &apply_options,
                    )?;
                    phase = LoginPhase::AwaitingOptionsApplied {
                        profile,
                        keys: Box::new(keys),
                    };
                }
                "ClientOptionsAppliedPacket" => {
                    ClientOptionsAppliedPacket::decode(&packet.body).map_err(codec_io_error)?;
                    let previous = std::mem::replace(&mut phase, LoginPhase::Closed);
                    let (profile, keys) = match previous {
                        LoginPhase::AwaitingOptionsApplied { profile, keys } => (profile, keys),
                        _ => {
                            return invalid_data(
                                "client applied options before they were requested",
                            );
                        }
                    };

                    let crate::protocol::SessionKeys {
                        encrypt, decrypt, ..
                    } = *keys;
                    if let Err(error) = connection.enable_encryption(decrypt, encrypt) {
                        return Err(transport_io_error(error));
                    }

                    let (guard, player) = match register_session(&runtime.sessions, &profile) {
                        Ok(session) => session,
                        Err(message) => {
                            send_login_disconnect(&mut connection, stream, message)?;
                            return Ok(());
                        }
                    };
                    _registered_session = Some(guard);
                    registered_player = Some(player);
                    send_login_success(&mut connection, stream, &profile)?;
                    phase = LoginPhase::AwaitingConfiguration;
                }
                "ClientLoginAcknowledgedPacket" => {
                    ClientLoginAcknowledgedPacket::decode(&packet.body).map_err(codec_io_error)?;
                    if !matches!(&phase, LoginPhase::AwaitingConfiguration) {
                        return invalid_data("login acknowledgement arrived before LoginSuccess");
                    }
                    send_configuration_start(&mut connection, stream)?;
                    phase = LoginPhase::AwaitingKnownPacks;
                }
                "ClientSelectKnownPacksPacket" => {
                    if !matches!(&phase, LoginPhase::AwaitingKnownPacks) {
                        return invalid_data(
                            "known-pack response arrived before the server request",
                        );
                    }
                    let known_packs = ClientSelectKnownPacksPacket::decode(&packet.body)
                        .map_err(codec_io_error)?;
                    let requested_pack = KnownPackEntry {
                        namespace: "minecraft".to_owned(),
                        id: "core".to_owned(),
                        version: MINECRAFT_VERSION.to_owned(),
                    };
                    if known_packs
                        .entries
                        .iter()
                        .any(|entry| entry != &requested_pack)
                    {
                        send_configuration_disconnect(
                            &mut connection,
                            stream,
                            "The client returned a known pack that the server did not request.",
                        )?;
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        return Ok(());
                    }
                    send_configuration_payloads(
                        &mut connection,
                        stream,
                        &runtime.bootstrap.registries,
                    )?;
                    phase = LoginPhase::AwaitingFinishConfiguration;
                }
                "ClientFinishConfigurationPacket" => {
                    if !matches!(&phase, LoginPhase::AwaitingFinishConfiguration)
                        || !packet.body.is_empty()
                    {
                        return invalid_data(
                            "client finished configuration before registry transfer completed",
                        );
                    }
                    let (teleport_id, spawn_position) = send_play_bootstrap(
                        &mut connection,
                        stream,
                        &runtime.bootstrap,
                        runtime.online_mode,
                        &runtime.next_entity_id,
                    )?;
                    if let Some(player) = registered_player.as_ref() {
                        player
                            .update_position(spawn_position)
                            .map_err(auth_io_error)?;
                    }
                    play_state = Some(
                        PlayerPlayState::new(spawn_position, teleport_id)
                            .map_err(codec_io_error)?,
                    );
                    stream.set_read_timeout(None)?;
                    phase = LoginPhase::AwaitingPlayTeleportConfirm;
                }
                "ClientTeleportConfirmPacket" => {
                    if !matches!(&phase, LoginPhase::AwaitingPlayTeleportConfirm) {
                        return invalid_data(
                            "teleport confirmation arrived without a pending initial teleport",
                        );
                    }
                    let (teleport_id, reported_position) =
                        decode_teleport_confirm(&packet.body).map_err(codec_io_error)?;
                    let state = play_state.as_mut().ok_or_else(|| {
                        io::Error::other(
                            "player Play state is missing during teleport confirmation",
                        )
                    })?;
                    let position = state
                        .confirm_teleport(teleport_id, reported_position)
                        .map_err(codec_io_error)?;
                    if let Some(player) = registered_player.as_ref() {
                        player.update_position(position).map_err(auth_io_error)?;
                    }
                    phase = LoginPhase::Playing;
                }
                "ClientPlayerPositionPacket"
                | "ClientPlayerPositionAndRotationPacket"
                | "ClientPlayerRotationPacket"
                | "ClientPlayerPositionStatusPacket" => {
                    if !matches!(&phase, LoginPhase::Playing) {
                        return invalid_data(
                            "player movement arrived before initial teleport confirmation",
                        );
                    }
                    let update = decode_movement_packet(&packet.descriptor.name, &packet.body)
                        .map_err(codec_io_error)?;
                    let state = play_state.as_mut().ok_or_else(|| {
                        io::Error::other("player Play state is missing during movement")
                    })?;
                    let position = state.apply_movement(update).map_err(codec_io_error)?;
                    if let Some(player) = registered_player.as_ref() {
                        player.update_position(position).map_err(auth_io_error)?;
                    }
                }
                "ClientPlayerLoadedPacket" => {
                    if !matches!(
                        &phase,
                        LoginPhase::AwaitingPlayTeleportConfirm | LoginPhase::Playing
                    ) {
                        return invalid_data("player-loaded acknowledgement arrived outside Play");
                    }
                    let state = play_state.as_mut().ok_or_else(|| {
                        io::Error::other(
                            "player Play state is missing during loaded acknowledgement",
                        )
                    })?;
                    state.mark_loaded(&packet.body).map_err(codec_io_error)?;
                }
                "ClientChunkBatchReceivedPacket" => {
                    if !matches!(&phase, LoginPhase::Playing) {
                        return invalid_data(
                            "chunk batch acknowledgement arrived before teleport confirmation",
                        );
                    }
                    let _target_chunks_per_tick =
                        decode_chunk_batch_received(&packet.body).map_err(codec_io_error)?;
                }
                "ClientSettingsPacket" | "ClientPluginMessagePacket" => {
                    if !matches!(
                        &phase,
                        LoginPhase::AwaitingKnownPacks
                            | LoginPhase::AwaitingFinishConfiguration
                            | LoginPhase::AwaitingPlayTeleportConfirm
                            | LoginPhase::Playing
                    ) {
                        return invalid_data(
                            "client settings/plugin message arrived outside configuration or play",
                        );
                    }
                }
                _ if matches!(
                    &phase,
                    LoginPhase::Playing | LoginPhase::AwaitingPlayTeleportConfirm
                ) =>
                {
                    // Other registered Play packet schemas are reserved for later modules.
                }
                _ => {
                    return invalid_data("packet is not supported by the current server milestone");
                }
            }
        }
    }
}

fn send_configuration_start(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
) -> io::Result<()> {
    // PluginMessage brand payload: channel string followed by a VarInt byte array.
    let mut brand = PacketBuffer::new();
    brand
        .try_write_string("minecraft:brand")
        .map_err(codec_io_error)?;
    brand
        .write_byte_array(b"Minestom-RS")
        .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "PluginMessagePacket", brand.as_bytes())?;

    let known_packs = SelectKnownPacksPacket {
        entries: vec![KnownPackEntry {
            namespace: "minecraft".to_owned(),
            id: "core".to_owned(),
            version: MINECRAFT_VERSION.to_owned(),
        }],
    }
    .encode()
    .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "SelectKnownPacksPacket", &known_packs)?;

    let features = UpdateEnabledFeaturesPacket {
        features: vec!["minecraft:vanilla".to_owned()],
    }
    .encode()
    .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "UpdateEnabledFeaturesPacket", &features)
}
fn send_configuration_payloads(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    registries: &crate::bootstrap::RegistrySnapshot,
) -> io::Result<()> {
    for registry in &registries.registries {
        write_named_packet(connection, stream, "RegistryDataPacket", &registry.body)?;
    }
    write_named_packet(connection, stream, "TagsPacket", &registries.tags_body)?;
    write_named_packet(connection, stream, "FinishConfigurationPacket", &[])
}

fn send_play_bootstrap(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    assets: &BootstrapAssets,
    online_mode: bool,
    next_entity_id: &AtomicU32,
) -> io::Result<(i32, crate::coordinate::Pos)> {
    let next_id = next_entity_id
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            (current > 0 && current < i32::MAX as u32).then_some(current + 1)
        })
        .map_err(|_| io::Error::other("entity ID space is exhausted"))?;
    let teleport_id = next_id as i32;
    let mut spawn_position = None;
    let join_name = if online_mode {
        "JoinGamePacket"
    } else {
        "JoinGamePacketOffline"
    };
    let mut join_game = assets
        .play
        .packet(join_name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "join-game template is missing"))?
        .to_vec();
    if join_game.len() < 4 {
        return invalid_data("join-game template is truncated");
    }
    join_game[..4].copy_from_slice(&(next_id as i32).to_be_bytes());
    write_named_packet(connection, stream, "JoinGamePacket", &join_game)?;

    for name in [
        "ServerDifficultyPacket",
        "SpawnPositionPacket",
        "PlayerAbilitiesPacket",
        "UpdateViewDistancePacket",
        "PlayerPositionAndLookPacket",
        "ChangeGameStatePacket",
        "UpdateViewPositionPacket",
        "ChunkBatchStartPacket",
    ] {
        let body = assets.play.packet(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "play bootstrap template is missing",
            )
        })?;
        if name == "PlayerPositionAndLookPacket" {
            let (patched, position) = patch_player_teleport_packet(body, teleport_id)?;
            write_named_packet(connection, stream, name, &patched)?;
            spawn_position = Some(position);
        } else {
            write_named_packet(connection, stream, name, body)?;
        }
    }

    let chunk_template = assets
        .play
        .packet("ChunkDataPacket")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk template is missing"))?;
    if chunk_template.len() < 8 {
        return invalid_data("chunk data template is truncated");
    }
    for chunk_x in -3_i32..=3 {
        for chunk_z in -3_i32..=3 {
            let mut chunk = chunk_template.to_vec();
            chunk[..4].copy_from_slice(&chunk_x.to_be_bytes());
            chunk[4..8].copy_from_slice(&chunk_z.to_be_bytes());
            write_named_packet(connection, stream, "ChunkDataPacket", &chunk)?;
        }
    }

    let batch_finished = assets
        .play
        .packet("ChunkBatchFinishedPacket")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk-batch template is missing",
            )
        })?;
    write_named_packet(
        connection,
        stream,
        "ChunkBatchFinishedPacket",
        batch_finished,
    )?;
    let spawn = spawn_position.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "initial player teleport template is missing",
        )
    })?;
    Ok((teleport_id, spawn))
}

fn patch_player_teleport_packet(
    body: &[u8],
    teleport_id: i32,
) -> io::Result<(Vec<u8>, crate::coordinate::Pos)> {
    if teleport_id <= 0 {
        return invalid_data("initial teleport ID must be positive");
    }
    let mut source = PacketBuffer::from_bytes(body.to_vec());
    let _template_id = source.read_varint().map_err(codec_io_error)?;
    let payload_start = source.read_index();
    let x = source.read_f64().map_err(codec_io_error)?;
    let y = source.read_f64().map_err(codec_io_error)?;
    let z = source.read_f64().map_err(codec_io_error)?;
    let _delta_x = source.read_f64().map_err(codec_io_error)?;
    let _delta_y = source.read_f64().map_err(codec_io_error)?;
    let _delta_z = source.read_f64().map_err(codec_io_error)?;
    let yaw = source.read_f32().map_err(codec_io_error)?;
    let pitch = source.read_f32().map_err(codec_io_error)?;
    let _relative_flags = source.read_i32().map_err(codec_io_error)?;
    if source.remaining() != 0 {
        return invalid_data("initial player teleport template has trailing bytes");
    }
    let position = crate::coordinate::Pos::new(x, y, z, yaw, pitch);
    let mut patched = PacketBuffer::new();
    patched.write_varint(teleport_id);
    patched.write_bytes(&body[payload_start..]);
    Ok((patched.as_bytes().to_vec(), position))
}

fn register_session(
    sessions: &Arc<PlayerRegistry>,
    profile: &AuthenticatedProfile,
) -> Result<(SessionRegistrationGuard, Arc<crate::auth::PlayerSession>), &'static str> {
    let player = sessions
        .register(profile.clone())
        .map_err(|error| match error {
            AuthError::ServerFull => "The server is full.",
            AuthError::DuplicateUuid | AuthError::DuplicateUsername => {
                "This player is already connected."
            }
            _ => "Could not register player session.",
        })?;
    let guard = SessionRegistrationGuard::new(Arc::clone(sessions), profile.uuid);
    Ok((guard, player))
}

fn send_login_success(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    profile: &AuthenticatedProfile,
) -> io::Result<()> {
    // Minestom uses an all-zero telemetry session UUID when no telemetry session is present.
    let body = LoginSuccessPacket {
        profile: profile.to_game_profile(),
        session_id: [0; 16],
        options: ConnectionOptions::new(0).map_err(codec_io_error)?,
    }
    .encode()
    .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "LoginSuccessPacket", &body)
}

fn send_login_disconnect(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    message: &str,
) -> io::Result<()> {
    let body = LoginDisconnectPacket {
        json_component: text_component_json(message),
    }
    .encode()
    .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "LoginDisconnectPacket", &body)
}

fn send_configuration_disconnect(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    message: &str,
) -> io::Result<()> {
    let body = ConfigurationDisconnectPacket {
        text: message.to_owned(),
    }
    .encode()
    .map_err(codec_io_error)?;
    write_named_packet(connection, stream, "DisconnectPacket", &body)
}

fn text_component_json(message: &str) -> String {
    serde_json::json!({ "text": message }).to_string()
}

fn write_named_packet(
    connection: &mut ProtocolConnection,
    stream: &mut TcpStream,
    packet_name: &str,
    body: &[u8],
) -> io::Result<()> {
    let frame = connection
        .encode_packet(packet_name, body)
        .map_err(transport_io_error)?;
    stream.write_all(&frame)?;
    stream.flush()
}

fn auth_error_message(error: &AuthError) -> &'static str {
    match error {
        AuthError::InvalidSignature => "Encryption key exchange failed.",
        AuthError::Unauthenticated | AuthError::InvalidUsername | AuthError::InvalidProfile => {
            "Could not verify your Minecraft account session."
        }
        AuthError::RateLimited | AuthError::ServiceUnavailable | AuthError::RequestFailed(_) => {
            "The Minecraft session service is temporarily unavailable."
        }
        AuthError::DuplicateUuid | AuthError::DuplicateUsername => {
            "This player is already connected."
        }
        AuthError::ServerFull => "The server is full.",
        _ => "Authentication failed.",
    }
}

fn transport_io_error(error: TransportError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn codec_io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn auth_io_error(error: AuthError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn status_json(motd: &str, max_players: u32, online_players: u32) -> String {
    format!(
        "{{\"version\":{{\"name\":\"{}\",\"protocol\":{}}},\"players\":{{\"max\":{},\"online\":{},\"sample\":[]}},\"description\":{{\"text\":\"{}\"}},\"enforcesSecureChat\":false}}",
        json_escape(MINECRAFT_VERSION),
        PROTOCOL_VERSION,
        max_players,
        online_players,
        json_escape(motd),
    )
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\u{08}' => escaped.push_str("\\b"),
            '\u{0c}' => escaped.push_str("\\f"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c <= '\u{1f}' => {
                use std::fmt::Write as _;
                let _ = write!(escaped, "\\u{:04x}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
}

fn invalid_data<T>(message: &'static str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ConnectionState;
    use crate::protocol::{
        derive_session_keys, ClientLoginStartPacket, EncryptionRequestPacket, LoginSuccessPacket,
        PacketDirection, PacketRegistry,
    };
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    struct MockVerifier {
        calls: AtomicUsize,
        profile: AuthenticatedProfile,
    }

    impl SessionVerifier for MockVerifier {
        fn has_joined(
            &self,
            username: &str,
            _server_digest: &str,
            _client_ip: Option<IpAddr>,
        ) -> Result<AuthenticatedProfile, AuthError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.profile.name.eq_ignore_ascii_case(username) {
                return Err(AuthError::InvalidProfile);
            }
            Ok(self.profile.clone())
        }
    }

    fn runtime(
        online_mode: bool,
        key_pair: Arc<X25519KeyPair>,
        verifier: Arc<MockVerifier>,
    ) -> ServerRuntime {
        ServerRuntime {
            online_mode,
            server_key_pair: key_pair,
            session_verifier: verifier,
            sessions: Arc::new(PlayerRegistry::new(4)),
            bootstrap: Arc::new(
                BootstrapAssets::load_embedded().expect("pinned bootstrap snapshot"),
            ),
            next_entity_id: Arc::new(AtomicU32::new(1)),
        }
    }

    fn send_packet(stream: &mut TcpStream, packet_id: i32, body: &[u8]) -> io::Result<()> {
        let mut packet = PacketBuffer::new();
        packet.write_varint(packet_id);
        packet.write_bytes(body);
        FrameIo::write(stream, packet.as_bytes(), DEFAULT_MAX_PACKET_SIZE)
    }

    fn read_packet(stream: &mut TcpStream) -> io::Result<(i32, Vec<u8>)> {
        let frame = FrameIo::read(stream, DEFAULT_MAX_PACKET_SIZE)?;
        let mut packet = PacketBuffer::from_bytes(frame);
        let packet_id = packet.read_varint().map_err(codec_io_error)?;
        let body = packet.as_bytes()[packet.read_index()..].to_vec();
        Ok((packet_id, body))
    }

    fn start_server(
        config: ServerConfig,
        runtime: ServerRuntime,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            handle_connection(&mut stream, &config, &runtime).expect("handle client");
        });
        (address, worker)
    }

    fn send_handshake(stream: &mut TcpStream, intent: i32) {
        let mut handshake = PacketBuffer::new();
        handshake.write_varint(PROTOCOL_VERSION);
        handshake.write_string("localhost");
        handshake.write_u16(25565);
        handshake.write_varint(intent);
        send_packet(stream, 0, handshake.as_bytes()).expect("send handshake");
    }

    fn login_start(username: &str, uuid: [u8; 16]) -> Vec<u8> {
        ClientLoginStartPacket {
            username: username.to_owned(),
            profile_id: uuid,
        }
        .encode()
        .expect("encode login start")
    }

    #[test]
    fn status_and_ping_round_trip_over_tcp() {
        let verifier = Arc::new(MockVerifier {
            calls: AtomicUsize::new(0),
            profile: AuthenticatedProfile::offline("TestPlayer", [1; 16]).unwrap(),
        });
        let runtime = runtime(false, Arc::new(X25519KeyPair::generate()), verifier);
        let config = ServerConfig {
            motd: "Rust \"server\" ✓".to_owned(),
            ..ServerConfig::default()
        };
        let (address, worker) = start_server(config, runtime);

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(TEST_TIMEOUT))
            .expect("set timeout");
        send_handshake(&mut client, 1);
        send_packet(&mut client, 0, &[]).expect("send status request");

        let (status_id, status_body) = read_packet(&mut client).expect("read status response");
        assert_eq!(status_id, 0);
        let status = StatusResponsePacket::decode(&status_body).expect("status JSON");
        assert!(status.json_response.contains("\"protocol\":779"));
        assert!(status.json_response.contains("\"online\":0"));
        assert!(status.json_response.contains("Rust \\\"server\\\" ✓"));

        let ping_payload = 0x0123_4567_89ab_cdef_i64;
        send_packet(&mut client, 1, &ping_payload.to_be_bytes()).expect("send ping");
        let (pong_id, pong_body) = read_packet(&mut client).expect("read pong");
        assert_eq!(pong_id, 1);
        assert_eq!(PingPacket::decode(&pong_body).unwrap().number, ping_payload);
        worker.join().expect("server worker");
    }

    #[test]
    fn offline_login_transfers_vanilla_registries_and_joins_flat_world() {
        let verifier = Arc::new(MockVerifier {
            calls: AtomicUsize::new(0),
            profile: AuthenticatedProfile::offline("LocalPlayer", [1; 16]).unwrap(),
        });
        let runtime = runtime(false, Arc::new(X25519KeyPair::generate()), verifier.clone());
        let sessions = Arc::clone(&runtime.sessions);
        let bootstrap = Arc::clone(&runtime.bootstrap);
        let config = ServerConfig {
            online_mode: false,
            ..ServerConfig::default()
        };
        let (address, worker) = start_server(config, runtime);

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(TEST_TIMEOUT))
            .expect("set timeout");
        send_handshake(&mut client, 2);
        send_packet(&mut client, 0, &login_start("LocalPlayer", [0x44; 16]))
            .expect("send login start");

        let (login_success_id, body) = read_packet(&mut client).expect("read login success");
        assert_eq!(login_success_id, 2);
        let success = LoginSuccessPacket::decode(&body).expect("decode login success");
        assert_eq!(success.profile.name, "LocalPlayer");
        assert_eq!(success.profile.uuid, [0x44; 16]);
        assert_eq!(success.options.bits(), 0);
        assert_eq!(sessions.len(), Ok(1));
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);

        send_packet(&mut client, 3, &[]).expect("send login acknowledgement");

        let (brand_id, body) = read_packet(&mut client).expect("read brand plugin message");
        assert_eq!(brand_id, 1);
        let mut brand = PacketBuffer::from_bytes(body);
        assert_eq!(brand.read_string(64).unwrap(), "minecraft:brand");
        assert_eq!(
            brand.read_byte_array(64).unwrap().as_slice(),
            b"Minestom-RS"
        );
        assert_eq!(brand.remaining(), 0);

        let (packs_id, body) = read_packet(&mut client).expect("read known packs request");
        assert_eq!(packs_id, 15);
        let packs = SelectKnownPacksPacket::decode(&body).unwrap();

        let (features_id, body) = read_packet(&mut client).expect("read enabled features");
        assert_eq!(features_id, 13);
        let features = UpdateEnabledFeaturesPacket::decode(&body).unwrap();
        assert_eq!(features.features, vec!["minecraft:vanilla"]);
        assert_eq!(
            packs.entries,
            vec![KnownPackEntry {
                namespace: "minecraft".to_owned(),
                id: "core".to_owned(),
                version: MINECRAFT_VERSION.to_owned(),
            }]
        );

        let response = ClientSelectKnownPacksPacket {
            entries: packs.entries,
        }
        .encode()
        .expect("encode known packs response");
        send_packet(&mut client, 7, &response).expect("send known packs response");

        assert_eq!(bootstrap.registries.registries.len(), 32);
        for expected in &bootstrap.registries.registries {
            let (packet_id, body) = read_packet(&mut client).expect("read registry data");
            assert_eq!(packet_id, 7);
            let mut registry = PacketBuffer::from_bytes(body);
            assert_eq!(registry.read_string(32_767).unwrap(), expected.registry_id);
            let entries = registry.read_varint().unwrap();
            assert_eq!(entries as usize, expected.entry_count);
            assert!(registry.remaining() > 0 || entries == 0);
        }

        let (tags_id, tags_body) = read_packet(&mut client).expect("read tags packet");
        assert_eq!(tags_id, 14);
        assert_eq!(tags_body, bootstrap.registries.tags_body);

        let (finish_id, finish_body) = read_packet(&mut client).expect("read finish configuration");
        assert_eq!(finish_id, 3);
        assert!(finish_body.is_empty());

        send_packet(&mut client, 3, &[]).expect("send client finish configuration");

        let registry = PacketRegistry::vanilla_26_4_1();
        let expected_id = |name: &str| {
            registry
                .by_name(ConnectionState::Play, PacketDirection::Clientbound, name)
                .expect("known play packet ID")
        };
        let initial_play_packets = [
            "JoinGamePacket",
            "ServerDifficultyPacket",
            "SpawnPositionPacket",
            "PlayerAbilitiesPacket",
            "UpdateViewDistancePacket",
            "PlayerPositionAndLookPacket",
            "ChangeGameStatePacket",
            "UpdateViewPositionPacket",
            "ChunkBatchStartPacket",
        ];
        let mut initial_teleport = None;
        for name in initial_play_packets {
            let (packet_id, body) = read_packet(&mut client).expect("read play bootstrap packet");
            assert_eq!(packet_id, expected_id(name), "wrong packet ID for {name}");
            if name == "JoinGamePacket" {
                let mut join = PacketBuffer::from_bytes(body);
                assert_eq!(join.read_i32().unwrap(), 1, "entity ID is assigned");
            } else if name == "PlayerPositionAndLookPacket" {
                let mut teleport = PacketBuffer::from_bytes(body);
                let teleport_id = teleport.read_varint().unwrap();
                let x = teleport.read_f64().unwrap();
                let y = teleport.read_f64().unwrap();
                let z = teleport.read_f64().unwrap();
                let _delta_x = teleport.read_f64().unwrap();
                let _delta_y = teleport.read_f64().unwrap();
                let _delta_z = teleport.read_f64().unwrap();
                let yaw = teleport.read_f32().unwrap();
                let pitch = teleport.read_f32().unwrap();
                let _relative_flags = teleport.read_i32().unwrap();
                assert_eq!(teleport.remaining(), 0, "teleport template schema is exact");
                initial_teleport = Some((
                    teleport_id,
                    crate::coordinate::Pos::new(x, y, z, yaw, pitch),
                ));
            }
        }

        let chunk_id = expected_id("ChunkDataPacket");
        let mut seen_chunks = std::collections::HashSet::new();
        for _ in 0..49 {
            let (packet_id, body) = read_packet(&mut client).expect("read flat-world chunk");
            assert_eq!(packet_id, chunk_id);
            assert!(
                body.len() > 8_000,
                "chunk packet contains section and lighting data"
            );
            let mut chunk = PacketBuffer::from_bytes(body);
            let x = chunk.read_i32().unwrap();
            let z = chunk.read_i32().unwrap();
            assert!((-3..=3).contains(&x));
            assert!((-3..=3).contains(&z));
            assert!(seen_chunks.insert((x, z)), "duplicate chunk ({x}, {z})");
        }
        assert_eq!(seen_chunks.len(), 49);

        let (batch_id, batch_body) = read_packet(&mut client).expect("read chunk batch completion");
        assert_eq!(batch_id, expected_id("ChunkBatchFinishedPacket"));
        let mut batch = PacketBuffer::from_bytes(batch_body);
        assert_eq!(batch.read_varint().unwrap(), 49);
        assert_eq!(batch.remaining(), 0);

        // The 26.4.1 client confirms the exact teleport ID and its reported POS.
        let (teleport_id, spawn) = initial_teleport.expect("initial teleport packet was sent");
        let mut teleport_ack = PacketBuffer::new();
        teleport_ack.write_varint(teleport_id);
        teleport_ack.write_f64(spawn.point.x);
        teleport_ack.write_f64(spawn.point.y);
        teleport_ack.write_f64(spawn.point.z);
        teleport_ack.write_f32(spawn.yaw);
        teleport_ack.write_f32(spawn.pitch);
        let clientbound_id = |name: &str| {
            registry
                .by_name(ConnectionState::Play, PacketDirection::Serverbound, name)
                .expect("known serverbound Play packet ID")
        };
        send_packet(
            &mut client,
            clientbound_id("ClientTeleportConfirmPacket"),
            teleport_ack.as_bytes(),
        )
        .expect("send initial teleport confirmation");

        let mut movement = PacketBuffer::new();
        movement.write_f64(spawn.point.x + 1.0);
        movement.write_f64(spawn.point.y);
        movement.write_f64(spawn.point.z);
        movement.write_f32(30.0);
        movement.write_f32(10.0);
        movement.write_u8(1);
        send_packet(
            &mut client,
            clientbound_id("ClientPlayerPositionAndRotationPacket"),
            movement.as_bytes(),
        )
        .expect("send validated player movement");

        send_packet(&mut client, clientbound_id("ClientPlayerLoadedPacket"), &[])
            .expect("send player-loaded acknowledgement");
        let mut batch_feedback = PacketBuffer::new();
        batch_feedback.write_f32(7.0);
        send_packet(
            &mut client,
            clientbound_id("ClientChunkBatchReceivedPacket"),
            batch_feedback.as_bytes(),
        )
        .expect("send chunk-batch feedback");

        drop(client);
        worker.join().expect("server worker");
        assert_eq!(sessions.len(), Ok(0));
    }

    #[test]
    fn configuration_rejects_a_known_pack_the_server_did_not_request() {
        let verifier = Arc::new(MockVerifier {
            calls: AtomicUsize::new(0),
            profile: AuthenticatedProfile::offline("PackPlayer", [3; 16]).unwrap(),
        });
        let runtime = runtime(false, Arc::new(X25519KeyPair::generate()), verifier);
        let sessions = Arc::clone(&runtime.sessions);
        let config = ServerConfig {
            online_mode: false,
            ..ServerConfig::default()
        };
        let (address, worker) = start_server(config, runtime);

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(TEST_TIMEOUT))
            .expect("set timeout");
        send_handshake(&mut client, 2);
        send_packet(&mut client, 0, &login_start("PackPlayer", [3; 16])).expect("send login start");

        let (login_success_id, body) = read_packet(&mut client).expect("read login success");
        assert_eq!(login_success_id, 2);
        let success = LoginSuccessPacket::decode(&body).expect("decode login success");
        assert_eq!(success.profile.name, "PackPlayer");

        send_packet(&mut client, 3, &[]).expect("send login acknowledgement");
        assert_eq!(read_packet(&mut client).unwrap().0, 1);

        let (packs_id, packs_body) = read_packet(&mut client).expect("read requested known packs");
        assert_eq!(packs_id, 15);
        let packs = SelectKnownPacksPacket::decode(&packs_body).unwrap();
        assert_eq!(
            packs.entries,
            vec![KnownPackEntry {
                namespace: "minecraft".to_owned(),
                id: "core".to_owned(),
                version: MINECRAFT_VERSION.to_owned(),
            }]
        );

        let (features_id, features_body) = read_packet(&mut client).expect("read enabled features");
        assert_eq!(features_id, 13);
        assert_eq!(
            UpdateEnabledFeaturesPacket::decode(&features_body)
                .unwrap()
                .features,
            vec!["minecraft:vanilla"]
        );

        let unrequested = ClientSelectKnownPacksPacket {
            entries: vec![KnownPackEntry {
                namespace: "minecraft".to_owned(),
                id: "unrequested".to_owned(),
                version: MINECRAFT_VERSION.to_owned(),
            }],
        }
        .encode()
        .expect("encode unrequested pack response");
        send_packet(&mut client, 7, &unrequested).expect("send unrequested pack response");

        let (disconnect_id, body) = read_packet(&mut client).expect("read config disconnect");
        assert_eq!(disconnect_id, 2);
        let disconnect =
            ConfigurationDisconnectPacket::decode(&body).expect("decode config disconnect");
        assert!(disconnect.text.contains("server did not request"));

        worker.join().expect("server worker");
        assert_eq!(sessions.len(), Ok(0));
    }

    #[test]
    fn online_login_requests_key_exchange_and_rejects_bad_signature_before_mojang() {
        let verifier = Arc::new(MockVerifier {
            calls: AtomicUsize::new(0),
            profile: AuthenticatedProfile::offline("OnlinePlayer", [2; 16]).unwrap(),
        });
        let runtime = runtime(true, Arc::new(X25519KeyPair::generate()), verifier.clone());
        let sessions = Arc::clone(&runtime.sessions);
        let config = ServerConfig {
            online_mode: true,
            ..ServerConfig::default()
        };
        let (address, worker) = start_server(config, runtime);

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(TEST_TIMEOUT))
            .expect("set timeout");
        send_handshake(&mut client, 2);
        send_packet(&mut client, 0, &login_start("OnlinePlayer", [0; 16]))
            .expect("send login start");

        let (request_id, body) = read_packet(&mut client).expect("read encryption request");
        assert_eq!(request_id, 1);
        let request = EncryptionRequestPacket::decode(&body).expect("decode encryption request");
        assert!(request.should_authenticate);
        assert_eq!(request.public_key.len(), 44);

        let client_key_pair = X25519KeyPair::generate();
        let response = ClientEncryptionResponsePacket {
            public_key: client_key_pair.public_key_x509(),
            signature: [0xA5; 32],
        }
        .encode()
        .expect("encode invalid encryption response");
        send_packet(&mut client, 1, &response).expect("send encryption response");

        let (disconnect_id, body) = read_packet(&mut client).expect("read auth disconnect");
        assert_eq!(disconnect_id, 0);
        let disconnect = LoginDisconnectPacket::decode(&body).expect("decode login disconnect");
        assert!(disconnect
            .json_component
            .contains("Encryption key exchange failed"));
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);
        worker.join().expect("server worker");
        assert_eq!(sessions.len(), Ok(0));
    }

    #[test]
    fn valid_online_signature_activates_encryption_and_checks_mojang_session() {
        let server_key_pair = Arc::new(X25519KeyPair::generate());
        let verifier = Arc::new(MockVerifier {
            calls: AtomicUsize::new(0),
            profile: AuthenticatedProfile {
                uuid: [0x77; 16],
                name: "OnlinePlayer".to_owned(),
                properties: Vec::new(),
            },
        });
        let runtime = runtime(true, Arc::clone(&server_key_pair), verifier.clone());
        let sessions = Arc::clone(&runtime.sessions);
        let config = ServerConfig {
            online_mode: true,
            ..ServerConfig::default()
        };
        let (address, worker) = start_server(config, runtime);

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(TEST_TIMEOUT))
            .expect("set timeout");
        send_handshake(&mut client, 2);
        send_packet(&mut client, 0, &login_start("OnlinePlayer", [0; 16]))
            .expect("send login start");

        let (request_id, body) = read_packet(&mut client).expect("read encryption request");
        assert_eq!(request_id, 1);
        let request = EncryptionRequestPacket::decode(&body).expect("decode encryption request");
        let client_key_pair = X25519KeyPair::generate();
        let keys = derive_session_keys(
            &server_key_pair,
            "",
            "OnlinePlayer",
            &client_key_pair.public_key_x509(),
            PROTOCOL_VERSION,
            request.salt,
            true,
        )
        .expect("derive valid exchange keys");
        let response = ClientEncryptionResponsePacket {
            public_key: client_key_pair.public_key_x509(),
            signature: keys.signature,
        }
        .encode()
        .expect("encode valid encryption response");
        send_packet(&mut client, 1, &response).expect("send encryption response");

        let (options_id, body) = read_packet(&mut client).expect("read apply-options");
        assert_eq!(options_id, 6);
        let options = ApplyOptionsPacket::decode(&body).expect("decode apply-options");
        assert!(options.options.encryption());

        send_packet(&mut client, 5, &[]).expect("confirm applied options");
        let mut encrypted_login_success = [0_u8; 256];
        let count = client
            .read(&mut encrypted_login_success)
            .expect("read encrypted login success");
        assert!(
            count > 0,
            "server must send encrypted LoginSuccess after options ack"
        );
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
        assert_eq!(sessions.len(), Ok(1));

        drop(client);
        worker.join().expect("server worker");
        assert_eq!(sessions.len(), Ok(0));
    }

    #[test]
    fn rejects_invalid_server_configuration() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind address");
        let address = listener.local_addr().unwrap();
        drop(listener);

        assert_eq!(
            Server::bind(ServerConfig {
                bind_address: address,
                max_connections: 0,
                ..ServerConfig::default()
            })
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            Server::bind(ServerConfig {
                bind_address: address,
                max_players: 0,
                ..ServerConfig::default()
            })
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            Server::bind(ServerConfig {
                bind_address: address,
                max_packet_size: 0,
                ..ServerConfig::default()
            })
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            Server::bind(ServerConfig {
                bind_address: address,
                socket_timeout: Duration::ZERO,
                ..ServerConfig::default()
            })
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn status_description_json_escapes_controls_and_quotes() {
        let json = status_json("line 1\nline \"2\"", 10, 3);
        assert!(json.contains("line 1\\nline \\\"2\\\""));
        assert!(json.contains("\"online\":3"));
    }

    #[test]
    fn oversized_packet_is_rejected_before_reading_its_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            FrameIo::read(&mut stream, DEFAULT_MAX_PRE_AUTH_PACKET_SIZE)
        });

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .write_all(&[0x81, 0x40])
            .expect("write oversized frame prefix");
        let error = worker
            .join()
            .expect("frame reader")
            .expect_err("frame must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    #[test]
    fn initial_teleport_patch_preserves_the_full_26_4_1_payload() {
        let mut template = PacketBuffer::new();
        template.write_varint(5);
        template.write_f64(0.5);
        template.write_f64(65.0);
        template.write_f64(0.5);
        template.write_f64(0.0);
        template.write_f64(0.0);
        template.write_f64(0.0);
        template.write_f32(90.0);
        template.write_f32(15.0);
        template.write_i32(0);
        let original = template.as_bytes().to_vec();

        let (patched, spawn) =
            patch_player_teleport_packet(&original, 77).expect("patch teleport ID");
        let mut decoded = PacketBuffer::from_bytes(patched);
        assert_eq!(decoded.read_varint().unwrap(), 77);
        assert_eq!(decoded.read_f64().unwrap(), 0.5);
        assert_eq!(decoded.read_f64().unwrap(), 65.0);
        assert_eq!(decoded.read_f64().unwrap(), 0.5);
        assert_eq!(decoded.read_f64().unwrap(), 0.0);
        assert_eq!(decoded.read_f64().unwrap(), 0.0);
        assert_eq!(decoded.read_f64().unwrap(), 0.0);
        assert_eq!(decoded.read_f32().unwrap(), 90.0);
        assert_eq!(decoded.read_f32().unwrap(), 15.0);
        assert_eq!(decoded.read_i32().unwrap(), 0);
        assert_eq!(decoded.remaining(), 0);
        assert_eq!(
            spawn,
            crate::coordinate::Pos::new(0.5, 65.0, 0.5, 90.0, 15.0)
        );

        let mut malformed = original;
        malformed.push(0);
        assert_eq!(
            patch_player_teleport_packet(&malformed, 77)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
