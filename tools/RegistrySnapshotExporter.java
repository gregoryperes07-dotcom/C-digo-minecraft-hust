package net.minestom.demo;

import net.minestom.server.coordinate.ChunkRange;
import net.minestom.server.coordinate.Vec;
import net.minestom.server.entity.GameMode;
import net.minestom.server.entity.RelativeFlags;
import net.minestom.server.instance.Section;
import net.minestom.server.instance.block.Block;
import net.minestom.server.instance.generator.Generator;
import net.minestom.server.instance.generator.GeneratorImpl;
import net.minestom.server.instance.heightmap.Heightmap;
import net.minestom.server.network.ConnectionState;
import net.minestom.server.network.NetworkBuffer;
import net.minestom.server.network.packet.server.SendablePacket;
import net.minestom.server.network.packet.server.ServerPacket;
import net.minestom.server.network.packet.server.common.TagsPacket;
import net.minestom.server.network.packet.server.configuration.RegistryDataPacket;
import net.minestom.server.network.packet.server.play.ChangeGameStatePacket;
import net.minestom.server.network.packet.server.play.ChunkBatchFinishedPacket;
import net.minestom.server.network.packet.server.play.ChunkBatchStartPacket;
import net.minestom.server.network.packet.server.play.ChunkDataPacket;
import net.minestom.server.network.packet.server.play.JoinGamePacket;
import net.minestom.server.network.packet.server.play.PlayerAbilitiesPacket;
import net.minestom.server.network.packet.server.play.PlayerPositionAndLookPacket;
import net.minestom.server.network.packet.server.play.ServerDifficultyPacket;
import net.minestom.server.network.packet.server.play.SpawnPositionPacket;
import net.minestom.server.network.packet.server.play.UpdateViewDistancePacket;
import net.minestom.server.network.packet.server.play.UpdateViewPositionPacket;
import net.minestom.server.network.packet.server.play.data.ChunkData;
import net.minestom.server.network.packet.server.play.data.LightData;
import net.minestom.server.network.packet.server.play.data.PlayerSpawnInfo;
import net.minestom.server.network.packet.server.play.data.WorldPos;
import net.minestom.server.registry.Registries;
import net.minestom.server.utils.MathUtils;
import net.minestom.server.world.Difficulty;
import net.minestom.server.world.DimensionType;
import net.minestom.server.world.biome.Biome;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class RegistrySnapshotExporter {
    private static final int PROTOCOL = 779;
    private static final String VERSION = "26.4.1";
    private static final String WORLD = "minecraft:overworld";
    private static final int VIEW_DISTANCE = 3;
    private static final int ENTITY_ID = 1;
    private static final int SEA_LEVEL = 63;
    private static final int MIN_Y = DimensionType.VANILLA_MIN_Y;
    private static final int MAX_Y = DimensionType.VANILLA_MAX_Y;
    private static final int HEIGHT = MAX_Y - MIN_Y + 1;
    private static final int SECTION_COUNT = HEIGHT / 16;
    private static final int GROUND_Y = 0;

    private static final List<String> EXPECTED_REGISTRIES = List.of(
            "minecraft:chat_type", "minecraft:worldgen/biome", "minecraft:dialog",
            "minecraft:damage_type", "minecraft:trim_material", "minecraft:trim_pattern",
            "minecraft:banner_pattern", "minecraft:enchantment", "minecraft:painting_variant",
            "minecraft:jukebox_song", "minecraft:instrument", "minecraft:wolf_variant",
            "minecraft:wolf_sound_variant", "minecraft:cat_variant", "minecraft:cat_sound_variant",
            "minecraft:chicken_variant", "minecraft:chicken_sound_variant", "minecraft:cow_variant",
            "minecraft:cow_sound_variant", "minecraft:frog_variant", "minecraft:pig_variant",
            "minecraft:pig_sound_variant", "minecraft:zombie_nautilus_variant",
            "minecraft:world_clock", "minecraft:timeline", "minecraft:dimension_type",
            "minecraft:sulfur_cube_archetype", "minecraft:decorated_pot_pattern",
            "minecraft:block_transformer", "minecraft:worldgen/block_state_provider",
            "minecraft:block_sound_set", "minecraft:dispense_behavior"
    );

    private RegistrySnapshotExporter() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Usage: RegistrySnapshotExporter <output-dir>");
        Path output = Path.of(args[0]).toAbsolutePath();
        Files.createDirectories(output);

        Registries registries = Registries.vanilla();
        verifyRegistryContents(registries);

        List<SendablePacket> sendablePackets = Registries.registryDataPackets(registries, false);
        if (sendablePackets.size() != EXPECTED_REGISTRIES.size()) {
            throw new IllegalStateException("Expected " + EXPECTED_REGISTRIES.size()
                    + " registry packets, got " + sendablePackets.size());
        }

        List<RegistryBody> registryBodies = new ArrayList<>();
        for (int i = 0; i < sendablePackets.size(); i++) {
            ServerPacket packet = SendablePacket.extractServerPacket(ConnectionState.CONFIGURATION, sendablePackets.get(i));
            if (!(packet instanceof RegistryDataPacket registryPacket)) {
                throw new IllegalStateException("Unexpected configuration packet: " + packet);
            }
            String actualId = registryPacket.registryId();
            String expectedId = EXPECTED_REGISTRIES.get(i);
            if (!expectedId.equals(actualId)) {
                throw new IllegalStateException("Registry order mismatch at " + i + ": expected "
                        + expectedId + ", got " + actualId);
            }
            byte[] body = NetworkBuffer.makeArray(RegistryDataPacket.SERIALIZER, registryPacket, registries);
            if (body.length == 0 || body.length > 4 * 1024 * 1024) {
                throw new IllegalStateException("Registry payload outside size bounds: " + actualId + " " + body.length);
            }
            registryBodies.add(new RegistryBody(actualId, body, registryPacket.entries().size()));
        }

        TagsPacket tagsPacket = Registries.tagsPacket(registries);
        byte[] tagsBody = NetworkBuffer.makeArray(TagsPacket.SERIALIZER, tagsPacket, registries);
        if (tagsBody.length == 0 || tagsBody.length > 4 * 1024 * 1024) {
            throw new IllegalStateException("Tag payload outside size bounds: " + tagsBody.length);
        }

        byte[] registrySnapshot = encodeRegistrySnapshot(registryBodies, tagsBody);
        Path registryPath = output.resolve("registry-snapshot-26.4.1.bin");
        Files.write(registryPath, registrySnapshot);

        FlatWorld world = FlatWorld.create(registries);
        Map<String, byte[]> playPackets = createPlayPackets(registries, world);
        byte[] playSnapshot = encodePlaySnapshot(playPackets);
        Path playPath = output.resolve("flat-world-bootstrap-26.4.1.bin");
        Files.write(playPath, playSnapshot);

        String manifest = createManifest(registryBodies, tagsPacket, tagsBody, registryPath, playPackets, playPath);
        Files.writeString(output.resolve("snapshot-manifest.json"), manifest + "\n", StandardCharsets.UTF_8);

        System.out.println("Registry snapshot bytes: " + registrySnapshot.length);
        System.out.println("Registry snapshot SHA-256: " + sha256(registrySnapshot));
        System.out.println("Dynamic registries: " + registryBodies.size());
        System.out.println("Tags: " + tagsPacket.registries().size());
        System.out.println("Flat world bootstrap bytes: " + playSnapshot.length);
        System.out.println("Flat world bootstrap SHA-256: " + sha256(playSnapshot));
    }

    private static void verifyRegistryContents(Registries registries) {
        int overworldId = registries.dimensionType().getId(DimensionType.OVERWORLD);
        int plainsId = registries.biome().getId(Biome.PLAINS);
        if (overworldId < 0 || plainsId < 0) {
            throw new IllegalStateException("Vanilla dimension or plains biome is missing");
        }
        if (registries.dimensionType().size() < 3 || registries.biome().size() < 50) {
            throw new IllegalStateException("Unexpectedly small vanilla dimension or biome registry");
        }
    }

    private static byte[] encodeRegistrySnapshot(List<RegistryBody> registries, byte[] tagsBody) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write("MSTREG26".getBytes(StandardCharsets.US_ASCII));
            out.writeInt(PROTOCOL);
            out.writeInt(registries.size());
            for (RegistryBody registry : registries) {
                writeString(out, registry.id);
                out.writeInt(registry.entryCount);
                writeBytes(out, registry.body);
            }
            writeBytes(out, tagsBody);
        }
        return bytes.toByteArray();
    }

    private static Map<String, byte[]> createPlayPackets(Registries registries, FlatWorld world) {
        Map<String, byte[]> packets = new LinkedHashMap<>();
        int dimensionTypeId = registries.dimensionType().getId(DimensionType.OVERWORLD);
        Vec spawn = new Vec(8.5, GROUND_Y + 2, 8.5);

        add(packets, "JoinGamePacket", JoinGamePacket.SERIALIZER,
                new JoinGamePacket(ENTITY_ID, false, List.of(WORLD), 20,
                        VIEW_DISTANCE, VIEW_DISTANCE, false, true, false,
                        new PlayerSpawnInfo(dimensionTypeId, WORLD, GameMode.CREATIVE, null,
                                true, null, 0, SEA_LEVEL),
                        true, false), registries);
        add(packets, "JoinGamePacketOffline", JoinGamePacket.SERIALIZER,
                new JoinGamePacket(ENTITY_ID, false, List.of(WORLD), 20,
                        VIEW_DISTANCE, VIEW_DISTANCE, false, true, false,
                        new PlayerSpawnInfo(dimensionTypeId, WORLD, GameMode.CREATIVE, null,
                                true, null, 0, SEA_LEVEL),
                        false, false), registries);
        add(packets, "ServerDifficultyPacket", ServerDifficultyPacket.SERIALIZER,
                new ServerDifficultyPacket(Difficulty.PEACEFUL, true), registries);
        add(packets, "SpawnPositionPacket", SpawnPositionPacket.SERIALIZER,
                new SpawnPositionPacket(new WorldPos(WORLD, spawn), 0f, 0f), registries);
        add(packets, "PlayerAbilitiesPacket", PlayerAbilitiesPacket.SERIALIZER,
                new PlayerAbilitiesPacket((byte) (PlayerAbilitiesPacket.FLAG_INVULNERABLE
                        | PlayerAbilitiesPacket.FLAG_ALLOW_FLYING
                        | PlayerAbilitiesPacket.FLAG_INSTANT_BREAK), 0.05f, 0.1f), registries);
        add(packets, "UpdateViewDistancePacket", UpdateViewDistancePacket.SERIALIZER,
                new UpdateViewDistancePacket(VIEW_DISTANCE), registries);
        add(packets, "PlayerPositionAndLookPacket", PlayerPositionAndLookPacket.SERIALIZER,
                new PlayerPositionAndLookPacket(1, spawn, Vec.ZERO, 0f, 0f, RelativeFlags.NONE), registries);
        add(packets, "ChangeGameStatePacket", ChangeGameStatePacket.SERIALIZER,
                new ChangeGameStatePacket(ChangeGameStatePacket.Reason.LEVEL_CHUNKS_LOAD_START, 0), registries);
        add(packets, "UpdateViewPositionPacket", UpdateViewPositionPacket.SERIALIZER,
                new UpdateViewPositionPacket(0, 0), registries);
        add(packets, "ChunkBatchStartPacket", ChunkBatchStartPacket.SERIALIZER,
                new ChunkBatchStartPacket(), registries);
        add(packets, "ChunkDataPacket", ChunkDataPacket.SERIALIZER,
                world.chunk(0, 0), registries);
        add(packets, "ChunkBatchFinishedPacket", ChunkBatchFinishedPacket.SERIALIZER,
                new ChunkBatchFinishedPacket(ChunkRange.chunksCount(VIEW_DISTANCE)), registries);
        return packets;
    }

    private static <T> void add(Map<String, byte[]> packets, String name,
                                NetworkBuffer.Type<T> serializer, T packet, Registries registries) {
        byte[] body = NetworkBuffer.makeArray(serializer, packet, registries);
        if (body.length > 4 * 1024 * 1024) {
            throw new IllegalStateException("Play packet outside size bound: " + name + " " + body.length);
        }
        packets.put(name, body);
    }

    private static byte[] encodePlaySnapshot(Map<String, byte[]> packets) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write("MSTPLY26".getBytes(StandardCharsets.US_ASCII));
            out.writeInt(PROTOCOL);
            out.writeInt(packets.size());
            for (Map.Entry<String, byte[]> entry : packets.entrySet()) {
                writeString(out, entry.getKey());
                writeBytes(out, entry.getValue());
            }
        }
        return bytes.toByteArray();
    }

    private static void writeString(DataOutputStream out, String value) throws IOException {
        writeBytes(out, value.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeBytes(DataOutputStream out, byte[] value) throws IOException {
        out.writeInt(value.length);
        out.write(value);
    }

    private static String createManifest(List<RegistryBody> registryBodies, TagsPacket tags,
                                         byte[] tagsBody, Path registryFile,
                                         Map<String, byte[]> playPackets, Path playFile) throws Exception {
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"minecraft_version\": \"").append(VERSION).append("\",\n");
        json.append("  \"protocol\": ").append(PROTOCOL).append(",\n");
        json.append("  \"upstream\": \"Minestom/Minestom@2026.12.17a-26.4.1\",\n");
        json.append("  \"data_artifact\": \"net.minestom:data:26.4.1-rv1\",\n");
        json.append("  \"data_artifact_sha256\": \"accf9c622532e11c8ac16a76cb1b2e12da8d923135b403bd8121d02ee4198665\",\n");
        json.append("  \"registry_snapshot\": {\n");
        json.append("    \"file\": \"").append(registryFile.getFileName()).append("\",\n");
        json.append("    \"bytes\": ").append(Files.size(registryFile)).append(",\n");
        json.append("    \"sha256\": \"").append(sha256(Files.readAllBytes(registryFile))).append("\",\n");
        json.append("    \"dynamic_registry_count\": ").append(registryBodies.size()).append(",\n");
        json.append("    \"tag_registry_count\": ").append(tags.registries().size()).append(",\n");
        json.append("    \"tag_payload_bytes\": ").append(tagsBody.length).append(",\n");
        json.append("    \"registries\": [\n");
        for (int i = 0; i < registryBodies.size(); i++) {
            RegistryBody registry = registryBodies.get(i);
            json.append("      {\"id\":\"").append(registry.id).append("\",\"entries\":")
                    .append(registry.entryCount).append(",\"payload_bytes\":")
                    .append(registry.body.length).append("}");
            json.append(i + 1 == registryBodies.size() ? "\n" : ",\n");
        }
        json.append("    ]\n");
        json.append("  },\n");
        json.append("  \"flat_world\": {\n");
        json.append("    \"file\": \"").append(playFile.getFileName()).append("\",\n");
        json.append("    \"bytes\": ").append(Files.size(playFile)).append(",\n");
        json.append("    \"sha256\": \"").append(sha256(Files.readAllBytes(playFile))).append("\",\n");
        json.append("    \"world\": \"").append(WORLD).append("\",\n");
        json.append("    \"min_y\": ").append(MIN_Y).append(",\n");
        json.append("    \"max_y\": ").append(MAX_Y).append(",\n");
        json.append("    \"chunk_view_distance\": ").append(VIEW_DISTANCE).append(",\n");
        json.append("    \"chunk_batch_count\": ").append(ChunkRange.chunksCount(VIEW_DISTANCE)).append(",\n");
        json.append("    \"play_packet_templates\": ").append(playPackets.size()).append("\n");
        json.append("  }\n");
        json.append("}");
        return json.toString();
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private record RegistryBody(String id, byte[] body, int entryCount) {}

    private record FlatWorld(byte[] chunkData, Map<Heightmap.Type, long[]> heightmaps, LightData lightData) {
        private static final Generator GENERATOR = unit -> {
            unit.modifier().fillBiome(Biome.PLAINS);
            unit.modifier().fillHeight(MIN_Y, GROUND_Y, Block.DIRT);
            unit.modifier().fillHeight(MIN_Y, MIN_Y + 1, Block.BEDROCK);
            unit.modifier().fillHeight(GROUND_Y, GROUND_Y + 1, Block.GRASS_BLOCK);
        };

        private static FlatWorld create(Registries registries) {
            GeneratorImpl.GenSection[] sections = new GeneratorImpl.GenSection[SECTION_COUNT];
            for (int i = 0; i < SECTION_COUNT; i++) {
                Section section = new Section();
                sections[i] = new GeneratorImpl.GenSection(section.blockPalette(), section.biomePalette());
            }
            GENERATOR.generate(GeneratorImpl.chunk(registries.biome(), sections, 0, MIN_Y / 16, 0));

            NetworkBuffer.Type<ChunkData.Section> sectionType =
                    ChunkData.Section.networkType(registries.biome().size());
            byte[] encodedSections = NetworkBuffer.makeArray(buffer -> {
                for (GeneratorImpl.GenSection section : sections) {
                    int blockCount = section.blocks().count();
                    buffer.write(sectionType, new ChunkData.Section(
                            (short) blockCount,
                            (short) (blockCount > 0 ? 1 : 0),
                            section.blocks(),
                            section.biomes()));
                }
            }, registries);

            return new FlatWorld(encodedSections, createHeightmaps(), fullBrightLight());
        }

        private ChunkDataPacket chunk(int x, int z) {
            return new ChunkDataPacket(x, z, new ChunkData(heightmaps, chunkData, Map.of()), lightData);
        }

        private static Map<Heightmap.Type, long[]> createHeightmaps() {
            short[] heights = new short[16 * 16];
            Arrays.fill(heights, (short) (GROUND_Y - (MIN_Y - 1)));
            long[] packed = Heightmap.encode(heights, MathUtils.bitsToRepresent(HEIGHT));
            return Map.of(Heightmap.Type.MOTION_BLOCKING, packed, Heightmap.Type.WORLD_SURFACE, packed);
        }

        private static LightData fullBrightLight() {
            BitSet mask = new BitSet();
            mask.set(1, SECTION_COUNT + 1);
            byte[] full = new byte[2048];
            Arrays.fill(full, (byte) 0xFF);
            return new LightData(mask, new BitSet(), new BitSet(), mask,
                    Collections.nCopies(SECTION_COUNT, full), List.of());
        }
    }
}
