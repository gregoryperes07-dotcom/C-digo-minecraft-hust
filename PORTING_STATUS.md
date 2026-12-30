# Porting status

Reference archive: `Minestom-2026.12.17a-26.4.1.zip`.

The archive contains 1,969 Java files overall, including 1,450 main-source Java
files and 288 Java test files. The main Java source tree contains 117,942 lines.
It is a Java server framework, not Mojang's Minecraft game source.

## Implemented / verified in source

| Area | Status | Notes |
|---|---|---|
| Coordinates | Partial | Position primitives, block/chunk/region addressing, packing, section alignment, and coordinate hashes. Full `Point`, `Vec`, `Area`, and `BlockVec` APIs remain incomplete. |
| Packet buffer | Partial | Primitive codecs, UUIDs, length-prefixed byte arrays, strict VarInt/VarLong overflow checks, strings, and bounds checking. NBT, components, and the complete typed `NetworkBuffer` API remain unported. |
| TCP framing | Implemented foundation | Bounded length-prefixed frames, incremental fragmented/coalesced TCP decoder, strict frame-length validation, and synchronous stream helpers. |
| Compression | Implemented foundation | Minecraft zlib envelope, compression threshold rules, maximum uncompressed size, exact decompressed-length and trailing-data validation. |
| Packet registry | Implemented table | All 264 clientbound/serverbound packet IDs from the pinned Minestom 26.4.1 PacketVanilla registries are ported in exact declaration order across handshake, status, login, configuration, and play. Payload codecs/handlers remain separate work. |
| Connection state | Integrated base flow | The server drives handshake, status, online/offline login, encryption activation, and initial configuration negotiation. The Play transition and gameplay packet handlers still need registry/world bootstrap. |
| Cryptography / authentication | Integrated login foundation | Server performs 26.4 X25519/HKDF/HMAC exchange, verifies client signature before Mojang `hasJoined`, validates returned profile, sends ApplyOptions, activates AES-128-CFB8 after ClientOptionsApplied, and sends LoginSuccess. Online mode is the default; offline mode is opt-in. |
| Player sessions | Integrated login foundation | Successful identities are atomically registered before LoginSuccess, with name/UUID uniqueness and max-player enforcement. An RAII connection guard removes the session when the socket handler exits. Players are not yet promoted into a playable world. |
| TCP server | Integrated status/login/config negotiation | The listener handles status/ping, online/offline login, key exchange, session verification, encryption activation, LoginSuccess, brand/features/known-pack negotiation, and session cleanup. It deliberately stops after known-pack negotiation because the vanilla registry snapshot and world bootstrap are not yet bundled. |
| World / instance | Bootstrap only | Block-to-chunk/section/region addressing only. No chunks, block palettes, lighting, generators, instances, or Anvil persistence. |
| Entity, event, command | Not started | Full APIs and behavior remain. |
| Item, inventory, recipe, loot | Not started | Full gameplay behavior remains. |
| Configuration packet codecs | Partial | Known-pack request/response, enabled features, registry-data NBT envelopes, and registry tags have bounded codecs and tests. The actual 26.4.1 vanilla registry contents, entry order, and tag catalog are not bundled yet. |
| Threading, timer, snapshot | Not started | Scheduler, tick loop, concurrency model, and snapshots remain. |
| Tests and benchmarks | Partial | Rust unit/integration tests and GitHub Actions CI are present; upstream parity and Minecraft-client compatibility suites remain. |

## Verification

The development container does not have `rustc` or `cargo`, so validation is
performed by GitHub Actions. The CI workflow generates and commits
`Cargo.lock`, runs rustfmt, executes debug and optimized release test suites,
and runs Clippy with warnings denied. A module milestone is accepted only after
the final pull-request head has a green run.

## Registry data source

The upstream Minestom 26.4.1 version catalog pins
`net.minestom:data:26.4.1-rv1` from Maven Central (Apache-2.0). This identifies
the matching game-data artifact for the next extraction step. The artifact has
not yet been unpacked into Rust registry constants or integrated into runtime
registry serialization. Do not send empty or fabricated registry payloads.

## Known intentional limitation

The TCP server supports status/ping, online/offline login, encrypted online
session activation, and configuration negotiation through the client known-pack
response. It does not send synthetic or empty registry catalogs: the complete
26.4.1 vanilla registry snapshot and tags are required before sending
FinishConfigurationPacket. World bootstrap, chunk data, player spawning, and
the Play packet loop also remain incomplete, so no client can join a playable
world in this milestone.
