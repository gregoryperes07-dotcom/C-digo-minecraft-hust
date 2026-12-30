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
| Connection state | Foundation | Handshake parsing, status/login/transfer intent, connection properties, and validated Login → Configuration → Play transitions. Full login handlers and packet dispatch remain unported. |
| Cryptography / authentication | Partial | X25519/HKDF/HMAC/AES-128-CFB8 primitives, client-signature gate, bounded Mojang `hasJoined` HTTP client, strict UUID/profile/property validation, and offline profile construction. This authentication API is not yet wired into the TCP login state machine; encryption-option activation remains to be integrated. |
| Player sessions | Foundation | Thread-safe registry with atomic admission, max-player enforcement, case-insensitive duplicate-name checks, UUID uniqueness, lookups, and disconnect removal API. The listener does not yet register live connections. |
| TCP server | Integrated foundation | The live TCP listener now uses the same ProtocolConnection pipeline as tests: independent inbound/outbound states, incremental frame decoding, status/ping, and an explicit login disconnect. Authentication utilities exist but login remains deliberately rejected until the full login/configuration flow is integrated. |
| World / instance | Bootstrap only | Block-to-chunk/section/region addressing only. No chunks, block palettes, lighting, generators, instances, or Anvil persistence. |
| Entity, event, command | Not started | Full APIs and behavior remain. |
| Item, inventory, recipe, loot | Not started | Full gameplay behavior remains. |
| Registry, codec, game data, tag | Not started | Generated registries, data codecs, NBT, and data tables remain. |
| Threading, timer, snapshot | Not started | Scheduler, tick loop, concurrency model, and snapshots remain. |
| Tests and benchmarks | Partial | Rust unit/integration tests and GitHub Actions CI are present; upstream parity and Minecraft-client compatibility suites remain. |

## Verification

The development container does not have `rustc` or `cargo`, so validation is
performed by GitHub Actions. The CI workflow generates and commits
`Cargo.lock`, runs rustfmt, executes debug and optimized release test suites,
and runs Clippy with warnings denied. A module milestone is accepted only after
the final pull-request head has a green run.

## Known intentional limitation

The current TCP server only supports the Minecraft multiplayer-list query
(handshake intent `STATUS`, status request, and ping). Login/transfer attempts are
rejected with a login-disconnect packet. No client can join the world in this
milestone.
