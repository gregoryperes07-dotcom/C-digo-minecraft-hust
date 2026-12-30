//! A small TCP server implementing the Minecraft handshake and server-list status flow.
//!
//! Packet identifiers and fields here are based on Minestom 26.4.1 source:
//! PacketVanilla, ClientHandshakePacket, StatusRequestPacket,
//! ClientPingRequestPacket, ResponsePacket, PingResponsePacket, and
//! LoginDisconnectPacket. Login is rejected until its state machine is ported.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::network::{PacketBuffer, ProtocolError};
use crate::{MINECRAFT_VERSION, PROTOCOL_VERSION};

/// Default maximum frame size before authentication, matching Minestom's 8192-byte default.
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
    /// Maximum permitted pre-authentication packet frame size.
    pub max_packet_size: usize,
    /// Read and write timeout for a connected socket.
    pub socket_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: SocketAddr::from(([0, 0, 0, 0], 25565)),
            motd: "Minestom-RS".to_owned(),
            max_players: 20,
            max_connections: 256,
            max_packet_size: DEFAULT_MAX_PRE_AUTH_PACKET_SIZE,
            socket_timeout: Duration::from_secs(15),
        }
    }
}

/// Bound Minestom-RS listener.
pub struct Server {
    listener: TcpListener,
    config: ServerConfig,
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
        if !(1..=i32::MAX as usize).contains(&config.max_packet_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_packet_size must be in 1..=i32::MAX",
            ));
        }
        let listener = TcpListener::bind(config.bind_address)?;
        Ok(Self { listener, config })
    }

    /// Returns the actual bound address (useful when binding to port zero in tests).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Runs the accept loop. Each accepted client is handled on a bounded worker thread.
    pub fn run(self) -> io::Result<()> {
        let config = Arc::new(self.config);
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
            let worker_active = Arc::clone(&active);
            let spawn = thread::Builder::new()
                .name("minestom-rs-client".to_owned())
                .spawn(move || {
                    let _guard = ConnectionGuard(worker_active);
                    if let Err(error) = handle_connection(&mut stream, &worker_config) {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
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

fn handle_connection(stream: &mut TcpStream, config: &ServerConfig) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(config.socket_timeout))?;
    stream.set_write_timeout(Some(config.socket_timeout))?;

    let handshake_bytes = read_frame(stream, config.max_packet_size)?;
    let mut handshake = PacketBuffer::from_bytes(handshake_bytes);
    let handshake_id = read_packet_id(&mut handshake)?;
    if handshake_id != 0 {
        return invalid_data("first client packet must be handshake packet 0x00");
    }

    let _client_protocol = handshake.read_varint().map_err(protocol_io_error)?;
    let _server_address = handshake.read_string(1024).map_err(protocol_io_error)?;
    let _server_port = handshake.read_u16().map_err(protocol_io_error)?;
    let intent = handshake.read_varint().map_err(protocol_io_error)?;
    if handshake.remaining() != 0 {
        return invalid_data("unexpected trailing bytes in handshake packet");
    }

    match intent {
        1 => handle_status(stream, config),
        2 | 3 => send_login_disconnect(stream, config.max_packet_size),
        _ => invalid_data("unknown handshake intent"),
    }
}

fn handle_status(stream: &mut TcpStream, config: &ServerConfig) -> io::Result<()> {
    let request_bytes = read_frame(stream, config.max_packet_size)?;
    let mut request = PacketBuffer::from_bytes(request_bytes);
    let packet_id = read_packet_id(&mut request)?;
    if packet_id != 0 || request.remaining() != 0 {
        return invalid_data("expected an empty status request packet 0x00");
    }

    let json = status_json(&config.motd, config.max_players);
    let mut response = PacketBuffer::new();
    response.write_varint(0); // Server STATUS response packet ID in PacketVanilla.
    response.write_string(&json);
    write_frame(stream, response.as_bytes(), config.max_packet_size)?;

    let ping_bytes = read_frame(stream, config.max_packet_size)?;
    let mut ping = PacketBuffer::from_bytes(ping_bytes);
    let packet_id = read_packet_id(&mut ping)?;
    if packet_id != 1 {
        return invalid_data("expected a ping request packet 0x01 after status response");
    }
    let payload = ping.read_i64().map_err(protocol_io_error)?;
    if ping.remaining() != 0 {
        return invalid_data("unexpected trailing bytes in ping request packet");
    }

    let mut pong = PacketBuffer::new();
    pong.write_varint(1); // Server STATUS ping response packet ID in PacketVanilla.
    pong.write_i64(payload);
    write_frame(stream, pong.as_bytes(), config.max_packet_size)?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn send_login_disconnect(stream: &mut TcpStream, maximum: usize) -> io::Result<()> {
    let component = "{\"text\":\"Minestom-RS: login/gameplay is not implemented yet.\"}";
    let mut packet = PacketBuffer::new();
    packet.write_varint(0); // LoginDisconnectPacket is LOGIN packet ID 0 in PacketVanilla.
    packet.write_string(component);
    write_frame(stream, packet.as_bytes(), maximum)
}

fn status_json(motd: &str, max_players: u32) -> String {
    format!(
        "{{\"version\":{{\"name\":\"{}\",\"protocol\":{}}},\"players\":{{\"max\":{},\"online\":0,\"sample\":[]}},\"description\":{{\"text\":\"{}\"}},\"enforcesSecureChat\":false}}",
        json_escape(MINECRAFT_VERSION),
        PROTOCOL_VERSION,
        max_players,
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

fn read_packet_id(packet: &mut PacketBuffer) -> io::Result<i32> {
    packet.read_varint().map_err(protocol_io_error)
}

fn read_frame(stream: &mut TcpStream, maximum: usize) -> io::Result<Vec<u8>> {
    let length = read_stream_varint(stream)?;
    if length < 0 || length as usize > maximum {
        return invalid_data("packet frame length is negative or exceeds configured maximum");
    }
    let mut packet = vec![0; length as usize];
    stream.read_exact(&mut packet)?;
    Ok(packet)
}

fn write_frame(stream: &mut TcpStream, packet: &[u8], maximum: usize) -> io::Result<()> {
    if packet.len() > maximum || packet.len() > i32::MAX as usize {
        return invalid_data("outgoing packet exceeds configured maximum");
    }
    let mut frame = PacketBuffer::new();
    frame.write_varint(packet.len() as i32);
    frame.write_bytes(packet);
    stream.write_all(frame.as_bytes())?;
    stream.flush()
}

fn read_stream_varint(stream: &mut TcpStream) -> io::Result<i32> {
    let mut result = 0_u32;
    for shift in (0..=28).step_by(7) {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte)?;
        if shift == 28 && (byte[0] & 0xf0) != 0 {
            return invalid_data("VarInt frame length overflows 32 bits");
        }
        result |= ((byte[0] & 0x7f) as u32) << shift;
        if (byte[0] & 0x80) == 0 {
            return Ok(result as i32);
        }
    }
    invalid_data("VarInt frame length uses more than five bytes")
}

fn protocol_io_error(error: ProtocolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn invalid_data<T>(message: &'static str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_packet(stream: &mut TcpStream, packet: &PacketBuffer) -> io::Result<()> {
        write_frame(stream, packet.as_bytes(), DEFAULT_MAX_PRE_AUTH_PACKET_SIZE)
    }

    fn read_test_frame(stream: &mut TcpStream) -> io::Result<PacketBuffer> {
        let length = read_stream_varint(stream)?;
        if length < 0 || length as usize > DEFAULT_MAX_PRE_AUTH_PACKET_SIZE {
            return invalid_data("bad test frame");
        }
        let mut bytes = vec![0; length as usize];
        stream.read_exact(&mut bytes)?;
        Ok(PacketBuffer::from_bytes(bytes))
    }

    #[test]
    fn status_and_ping_round_trip_over_tcp() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let config = ServerConfig {
            bind_address: address,
            motd: "Rust \"server\" ✓".to_owned(),
            ..ServerConfig::default()
        };

        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            handle_connection(&mut stream, &config).expect("handle status client");
        });

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set test read timeout");

        let mut handshake = PacketBuffer::new();
        handshake.write_varint(0);
        handshake.write_varint(PROTOCOL_VERSION);
        handshake.write_string("localhost");
        handshake.write_u16(25565);
        handshake.write_varint(1);
        send_packet(&mut client, &handshake).expect("send handshake");

        let mut status_request = PacketBuffer::new();
        status_request.write_varint(0);
        send_packet(&mut client, &status_request).expect("send status request");

        let mut status_response = read_test_frame(&mut client).expect("read status response");
        assert_eq!(status_response.read_varint(), Ok(0));
        let json = status_response
            .read_string(DEFAULT_MAX_PRE_AUTH_PACKET_SIZE)
            .expect("status JSON");
        assert!(json.contains("\"protocol\":779"));
        assert!(json.contains("Rust \\\"server\\\" ✓"));

        let ping_payload = 0x0123_4567_89ab_cdef_i64;
        let mut ping = PacketBuffer::new();
        ping.write_varint(1);
        ping.write_i64(ping_payload);
        send_packet(&mut client, &ping).expect("send ping");

        let mut pong = read_test_frame(&mut client).expect("read pong");
        assert_eq!(pong.read_varint(), Ok(1));
        assert_eq!(pong.read_i64(), Ok(ping_payload));
        assert_eq!(pong.remaining(), 0);
        worker.join().expect("server worker");
    }

    #[test]
    fn status_description_json_escapes_controls_and_quotes() {
        let json = status_json("line 1\nline \"2\"", 10);
        assert!(json.contains("line 1\\nline \\\"2\\\""));
    }

    #[test]
    fn oversized_packet_is_rejected_before_reading_its_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            read_frame(&mut stream, DEFAULT_MAX_PRE_AUTH_PACKET_SIZE)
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
    fn login_intent_returns_a_protocol_disconnect_instead_of_fake_success() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let config = ServerConfig {
            bind_address: address,
            ..ServerConfig::default()
        };

        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            handle_connection(&mut stream, &config).expect("send login disconnect");
        });

        let mut client = TcpStream::connect(address).expect("connect test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set test read timeout");

        let mut handshake = PacketBuffer::new();
        handshake.write_varint(0);
        handshake.write_varint(PROTOCOL_VERSION);
        handshake.write_string("localhost");
        handshake.write_u16(25565);
        handshake.write_varint(2);
        send_packet(&mut client, &handshake).expect("send login handshake");

        let mut disconnect = read_test_frame(&mut client).expect("read login disconnect");
        assert_eq!(disconnect.read_varint(), Ok(0));
        let component = disconnect
            .read_string(DEFAULT_MAX_PRE_AUTH_PACKET_SIZE)
            .expect("disconnect component");
        assert!(component.contains("login/gameplay is not implemented yet"));
        assert_eq!(disconnect.remaining(), 0);
        worker.join().expect("server worker");
    }
}
