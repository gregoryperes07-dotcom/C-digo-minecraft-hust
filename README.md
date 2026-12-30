# Minestom-RS

A clean, incremental Rust reimplementation of the public **Minestom** Minecraft
server framework, using the supplied `Minestom-2026.12.17a-26.4.1` source archive
as the first parity baseline.

> **Current state: early development.** This is not a complete Minecraft server
> and is not Mojang's Minecraft source code. The executable supports status/ping,
> the 26.4.1 login/authentication handshake, and the first configuration
> negotiation. It still disconnects after known-pack negotiation because the
> vanilla registry snapshot, instances, and gameplay are not implemented.

## Version baseline

- Minestom source: `2026.12.17a`
- Minecraft data/version name: `26.4.1`
- Upstream protocol number: `779` (from the archive's generated
  `MinecraftConstants.PROTOCOL_VERSION`)
- Upstream license: Apache-2.0; see `LICENSE` and `NOTICE`.

## Implemented in this milestone

- Coordinate primitives, negative-coordinate chunk/region addressing, and view-angle normalization.
- Minestom-compatible packed chunk/region/section indices and coordinate hashing.
- Checked packet buffer primitives: VarInt/VarLong with overflow rejection, big-endian numbers, UTF-8 strings, and bounds checks.
- Integrated client/server protocol pipeline: independent inbound/outbound state machines, bounded TCP framing for fragmented/coalesced reads, strict frame validation, and stream helpers.
- Minecraft zlib compression envelope with threshold enforcement and decompression-size limits.
- Complete 264-entry state/direction-aware packet ID registry from Minestom 26.4.1 and packet-driven handshake/login/configuration/play state machine.
- Complete 264-entry vanilla packet ID table, typed core login/status codecs, and the 26.4 X25519/HKDF/HMAC/AES-128-CFB8 session-key derivation primitives.
- Online login: X25519/HKDF/HMAC exchange, signature verification before Mojang `hasJoined`, bounded HTTPS response handling, strict profile validation, and post-ack AES-128-CFB8 activation.
- Offline login is available only when explicitly enabled; it accepts client-provided offline identity and does not verify account ownership.
- Thread-safe player-session registry with case-insensitive name and UUID uniqueness, atomic capacity checks, and automatic cleanup when the connection closes.
- Configuration negotiation: sends the server brand, the vanilla feature flag and the 26.4.1 core known-pack request; parses and validates the client's response before reporting the missing registry snapshot.
- CI workflow for formatting, unit/integration tests, and Clippy.

## Run

Requires Rust and Cargo (stable toolchain).

```sh
cargo fmt --all -- --check
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo run --release -- 0.0.0.0:25565
# Offline mode for a private/trusted network only:
cargo run --release -- 0.0.0.0:25565 --offline
```

The default listen address is `0.0.0.0:25565`; a different `IP:PORT` can be
provided as the first argument. Authentication defaults to **online mode**.
Use `--offline` only on a private/trusted network; offline names/UUIDs are not
proof of account ownership. `--online` explicitly restores online mode.

The exact upstream registry-data artifact pinned by Minestom 26.4.1 is
`net.minestom:data:26.4.1-rv1` (Apache-2.0). Its payload still needs to be
extracted, validated, and ported into the Rust runtime; this repository does not
yet bundle that registry snapshot.

The server completes login, negotiates known packs and enabled features, then
disconnects with an explicit message because the complete 26.4.1 vanilla
registry snapshot, tags, spawning instance, and play-state systems are still
missing. Registry and tag packet codecs are implemented, but no synthetic
catalog is sent. It is not yet a playable server.

## Porting plan

1. Finish coordinate/geometry parity and foundational binary codecs.
2. Complete network packet tables, framing, compression, cryptographic primitives, and protocol state machine. Online/offline login, Mojang session verification, encryption-option activation, LoginSuccess, and connection-scoped player sessions are integrated. Configuration registry transfer and play-state activation remain incomplete.
3. Port registries, data codecs, NBT, block/item data, and generated data tables.
4. Port instances, chunks, palettes, lighting, collision, and world generation.
5. Port entities, metadata, movement, attributes, damage, and AI.
6. Port items, components, inventories, recipes, loot, and advancements.
7. Port events, commands, permissions, scheduler, tick system, snapshots, and
   threading.
8. Add persistence, demos, load tests, compatibility tests, and performance
   benchmarks.

A module is not considered complete merely because it compiles. It needs tests
against upstream behavior and Minecraft protocol compatibility checks. Until the
login/configuration/play and world systems are implemented, this project must not
be advertised as a playable Minecraft server.
