# Porting status

Reference archive: `Minestom-2026.12.17a-26.4.1.zip`.

The archive contains 1,969 Java files overall, including 1,450 main-source Java
files and 288 Java test files. The main Java source tree contains 117,942 lines.
It is a Java server framework, not Mojang's Minecraft game source.

## Implemented / verified in source

| Area | Status | Notes |
|---|---|---|
| Coordinates | Partial | Position primitives, block/chunk/region addressing, packing, section alignment, and coordinate hashes. Full `Point`, `Vec`, `Area`, and `BlockVec` APIs remain incomplete. |
| Packet buffer | Partial | VarInt/VarLong, primitive big-endian values, strings, bounds checking. NBT, components, and the full `NetworkBuffer` type system remain unported. |
| TCP and handshake | Initial | TCP accept loop, handshake parsing, status response, ping/pong, configured frame cap and timeouts. Compression, encryption, full packet registries, and all login/play packet flows remain unported. |
| World / instance | Bootstrap only | Block-to-chunk/section/region addressing only. No chunks, block palettes, lighting, generators, instances, or Anvil persistence. |
| Entity, event, command | Not started | Full APIs and behavior remain. |
| Item, inventory, recipe, loot | Not started | Full gameplay behavior remains. |
| Registry, codec, game data, tag | Not started | Generated registries, data codecs, NBT, and data tables remain. |
| Threading, timer, snapshot | Not started | Scheduler, tick loop, concurrency model, and snapshots remain. |
| Tests and benchmarks | Partial | Rust unit/integration tests and GitHub Actions CI are present; upstream parity and Minecraft-client compatibility suites remain. |

## Verification limitations

The development container does not have `rustc` or `cargo`, so the Rust code has
not been compiled locally. GitHub Actions is configured to run `cargo fmt`,
`cargo test`, and `cargo clippy` on pushes. The first successful Actions run is
still required before claiming a green CI build.

## Known intentional limitation

The current TCP server only supports the Minecraft multiplayer-list query
(handshake intent `STATUS`, status request, and ping). Login/transfer attempts are
rejected with a login-disconnect packet. No client can join the world in this
milestone.
