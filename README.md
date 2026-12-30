# Minestom-RS

A clean, incremental Rust reimplementation of the public **Minestom** Minecraft
server framework, using the supplied `Minestom-2026.12.17a-26.4.1` source archive
as the first parity baseline.

> **Current state: early development.** This is not a complete Minecraft server
> and is not Mojang's Minecraft source code. The executable currently serves
> multiplayer-list status/ping; player login and gameplay are not implemented.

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
- Authentication foundation: bounded Mojang `hasJoined` client, signature-before-session verification, strict profile/UUID/property validation, and offline profile construction.
- Thread-safe player-session registry with case-insensitive name and UUID uniqueness, atomic admission, and a hard maximum player count.
- TCP accept loop with connection caps, socket timeouts, status response, ping/pong, and explicit login rejection.
- CI workflow for formatting, unit/integration tests, and Clippy.

## Run

Requires Rust and Cargo (stable toolchain).

```sh
cargo fmt --all -- --check
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo run --release -- 0.0.0.0:25565
```

The default listen address is `0.0.0.0:25565`. A different `IP:PORT` can be
provided as the first argument.

The authentication API is currently a tested foundation and is not yet wired
into the TCP login listener. The executable still rejects login attempts.

## Porting plan

1. Finish coordinate/geometry parity and foundational binary codecs.
2. Complete network packet tables, framing, compression, cryptographic primitives, and the protocol state machine. The 26.4 session-verification and player-registry foundation is now being ported; live login-handler integration and encryption-option activation remain incomplete.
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
