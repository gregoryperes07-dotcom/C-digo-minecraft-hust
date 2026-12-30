# Alignment with the upstream Minestom source

The implementation baseline is the user-supplied `Minestom-2026.12.17a-26.4.1`
archive. The upstream project is
[Minestom/Minestom](https://github.com/Minestom/Minestom), licensed under
Apache-2.0. This repository is an independent Rust implementation; it does not
copy Mojang's Minecraft source code.

## Source-to-port map

| Upstream Java source | Rust port | Current coverage |
|---|---|---|
| `net/minestom/server/coordinate/CoordConversion.java` | `src/coord_conversion.rs` | Coordinate conversions, packed chunk/region/section indices, block-index layouts, section alignment, fixed-point entity deltas, and hash functions. |
| `net/minestom/server/coordinate/Pos.java`, `Vec.java`, `Point.java` | `src/coordinate.rs` | Basic 3D vector, position/yaw/pitch, block/chunk/region coordinates. Full Point/Vec interface hierarchy and Area APIs are not yet ported. |
| `net/minestom/server/network/NetworkBuffer.java` | `src/network.rs` | A small checked packet buffer with primitive values, VarInt/VarLong and UTF-8 strings. The original typed NetworkBuffer system is much larger. |
| `net/minestom/server/network/packet/PacketVanilla.java` | `src/server.rs` | The handshake and status/login packet IDs used by this milestone. The full packet registries are not ported. |
| `net/minestom/server/listener/preplay/StatusListener.java` | `src/server.rs` | Status request and ping/pong behavior. Event dispatch and configurable delayed ping handling are not ported. |
| `net/minestom/server/ping/Status.java`, `ServerListPingType.java` | `src/server.rs` | Basic modern status JSON. Legacy ping formats, favicon, rich components and event-driven status customization are not ported. |
| `net/minestom/server/property/ServerProperties.java` | `src/server.rs` | Uses the upstream default pre-authentication frame limit of 8192 bytes. Full property loading is not ported. |

## Protocol facts checked against the archive

- Minecraft/Minestom version string: `26.4.1`.
- Protocol number: `779`, read from the generated `MinecraftConstants.PROTOCOL_VERSION`.
- Handshake packet: client packet ID `0`.
- In STATUS: client status request ID `0`, client ping request ID `1`, server response ID `0`, and server ping response ID `1`.
- In LOGIN: server login-disconnect packet ID `0`.
- Default pre-authentication packet frame maximum: `8192` bytes.

The IDs above follow the order and contents of the corresponding registries in
`PacketVanilla.java`; the status payload fields were checked against
`Status.CODEC` and the modern response encoder.

## Validation

GitHub Actions runs `cargo fmt`, `cargo test --all-targets --all-features`,
and `cargo clippy --all-targets --all-features -- -D warnings`. Tests in this
milestone cover negative coordinates, packing/unpacking, Java-compatible hash
golden vectors, protocol buffer boundaries, TCP status/ping, malformed frame
lengths, and the explicit login disconnect.

Passing these checks validates the currently implemented slice only. It does
not imply feature parity with Minestom or compatibility with joining and playing
on a Minecraft server.

## Module 2: network and protocol foundation

The Rust implementation adds a reusable protocol layer under `src/protocol/`:

- `frame.rs`: Minecraft VarInt frame prefixes, stream helpers, incremental TCP reads, malformed/overflow length rejection, and bounded incomplete-frame buffering.
- `compression.rs`: the protocol data-length prefix and zlib compression threshold rules, including exact output-length checks and rejection of trailing or truncated zlib streams.
- `registry.rs` and `vanilla_registry.rs`: state/direction-scoped registry containing all 264 packet IDs copied in declaration order from the pinned upstream `PacketVanilla.java`. The assignment rule was verified in upstream `PacketRegistryImpl.java`, which assigns each packet its zero-based index in the registry list.
- `connection.rs`: handshake parser, 26.4 server-address bound, connection properties, and the client/server packet-driven login/configuration/play state transitions from upstream `PacketVanilla.nextClientState` and `nextServerState`.
- `crypto.rs`: X25519 key agreement and AES-128-CFB8 streaming primitive. These are cryptographic building blocks, not a completed Mojang online-authentication flow.

The upstream 26.4 release notes specify X25519 instead of the older RSA key exchange, introduce ApplyOptions/ClientOptionsApplied, and state that compression begins after LoginSuccess. The Rust code intentionally does not claim online login compatibility until those packet codecs, session authentication, and exact option activation flow are implemented and tested.
