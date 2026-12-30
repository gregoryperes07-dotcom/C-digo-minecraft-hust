# Porting status

Reference archive: `Minestom-2026.12.17a-26.4.1.zip`.

The archive contains 1,969 Java files overall, including 1,450 main-source Java
files and 288 Java test files. The main Java source tree contains 117,942 lines.
It is a Java server framework, not Mojang's Minecraft game source.

## Implemented / verified in source

| Area | Status | Notes |
|---|---|---|
| Coordinates | Partial | Position primitives, block/chunk/region addressing, packing, section alignment, and coordinate hashes. Full `Point`, `Vec`, `Area`, and `BlockVec` APIs remain incomplete. |
| Packet buffer | Partial | Primitive codecs, UUIDs, length-prefixed byte arrays, strict VarInt/VarLong overflow checks, strings, bounds checks, and a bounded Network-NBT validator for the bundled registries. General-purpose NBT/components remain unported. |
| TCP framing | Implemented foundation | Bounded length-prefixed frames, incremental fragmented/coalesced TCP decoder, strict frame-length validation, and synchronous stream helpers. |
| Compression | Implemented foundation | Minecraft zlib envelope, compression threshold rules, maximum uncompressed size, exact decompressed-length and trailing-data validation. |
| Packet registry | Implemented table | All 264 clientbound/serverbound packet IDs from the pinned Minestom 26.4.1 PacketVanilla registries are ported in exact declaration order across handshake, status, login, configuration, and play. Payload codecs/handlers remain separate work. |
| Connection state | Integrated bootstrap | The server drives handshake, status, online/offline login, encryption activation, full configuration transfer, FinishConfiguration, and initial Play bootstrap. General gameplay handlers remain incomplete. |
| Cryptography / authentication | Integrated login foundation | Server performs 26.4 X25519/HKDF/HMAC exchange, verifies client signature before Mojang `hasJoined`, validates returned profile, sends ApplyOptions, activates AES-128-CFB8 after ClientOptionsApplied, and sends LoginSuccess. Online mode is the default; offline mode is opt-in. |
| Player sessions | Integrated login foundation | Successful identities are atomically registered before LoginSuccess, with name/UUID uniqueness and max-player enforcement. An RAII connection guard removes the session when the socket handler exits. Players are not yet promoted into a playable world. |
| TCP server | Initial join/world bootstrap | Handles status, online/offline login, Mojang authentication, encryption, 32 dynamic registries, 37 tag registries, FinishConfiguration, JoinGame, player position, view settings, 49 initial chunks, chunk-batch completion, and session cleanup. Gameplay handling after join is incomplete. |
| World / instance | Minimal flat-world bootstrap | Exact upstream Overworld/Plains dimension and biome data, plus a flat Bedrock/Dirt/Grass 7×7 chunk batch with heightmaps and lighting. No ticking, movement/collision, edits, chunk streaming, instances, or Anvil persistence. |
| Entity, event, command | Not started | Full APIs and behavior remain. |
| Item, inventory, recipe, loot | Not started | Full gameplay behavior remains. |
| Configuration packet codecs | Integrated snapshot | 32 exact Minestom 26.4.1 dynamic registry packets and 37 tag registries are embedded, hash-pinned in the manifest, validated for NBT structure/order/counts/duplicates/size, and transferred before FinishConfiguration. |
| Threading, timer, snapshot | Not started | Scheduler, tick loop, concurrency model, and snapshots remain. |
| Tests and benchmarks | Partial | Rust unit/integration tests and GitHub Actions CI are present; upstream parity and Minecraft-client compatibility suites remain. |

## Verification

The development container does not have `rustc` or `cargo`, so validation is
performed by GitHub Actions. The CI workflow generates and commits
`Cargo.lock`, runs rustfmt, executes debug and optimized release test suites,
and runs Clippy with warnings denied. A module milestone is accepted only after
the final pull-request head has a green run.

## Registry data source

The exact upstream source tag is `Minestom/Minestom@2026.12.17a-26.4.1`, which
pins `net.minestom:data:26.4.1-rv1` (Apache-2.0). Its serializers generate the
committed snapshots in `src/data/`. The manifest records 32 dynamic registries,
37 tag registries, 12 play templates, and 49 chunks per initial batch. Before
the listener binds, the loader checks protocol ID, registry order/counts,
dimensions, biomes, NBT depth/node limits, duplicate IDs, frame sizes, magic,
and trailing bytes.

## Known intentional limitation

The server sends the exact pinned configuration snapshot and the first 49
chunks of a flat test world. It currently does not process player movement,
chat, interactions, entity updates, inventories, block changes, or keep the
world ticking. It has no chunk streaming beyond the initial view and no Anvil
world persistence. A retail Minecraft client has not yet been used in an
end-to-end compatibility test, so the socket tests are not a substitute for
that final client check.
