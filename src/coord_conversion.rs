//! Coordinate conversions ported from Minestom's CoordConversion utility.
//!
//! Bit layouts and signed shifts follow the upstream implementation. These
//! helpers are kept separate from the higher-level coordinate types so their
//! behavior can be tested as protocol/storage primitives.

use crate::coordinate::{BlockPos, Vec3, REGION_SIZE, SECTION_SIZE};

const SECTION_BOUND: i32 = SECTION_SIZE - 1;

/// Converts a global floating-point coordinate to its containing block.
pub fn global_to_block(value: f64) -> i32 {
    value.floor() as i32
}

/// Converts a global block coordinate to an Anvil region coordinate.
pub const fn global_to_region(block: i32) -> i32 {
    block >> 9
}

/// Converts a global floating-point coordinate to its region coordinate.
pub fn global_to_region_f64(value: f64) -> i32 {
    global_to_region(global_to_block(value))
}

/// Converts a global block coordinate to a chunk coordinate (same as section X/Z).
pub const fn global_to_chunk(block: i32) -> i32 {
    global_to_section(block)
}

/// Converts a global block coordinate to a section coordinate.
pub const fn global_to_section(block: i32) -> i32 {
    block >> 4
}

/// Converts a global floating-point coordinate to its chunk coordinate.
pub fn global_to_chunk_f64(value: f64) -> i32 {
    global_to_section(global_to_block(value))
}

/// Returns a block coordinate relative to its containing section (0..15).
pub const fn global_to_section_relative(block: i32) -> i32 {
    block & SECTION_BOUND
}

/// Returns whether a block coordinate is aligned to a section boundary.
pub const fn section_aligned(block: i32) -> bool {
    global_to_section_relative(block) == 0
}

/// Returns whether all three block coordinates are section-aligned.
pub const fn section_aligned_xyz(x: i32, y: i32, z: i32) -> bool {
    section_aligned(x) && section_aligned(y) && section_aligned(z)
}

/// Matches Minestom's two-corner section-alignment check for a block-aligned cuboid.
pub const fn section_aligned_bounds(first: BlockPos, second: BlockPos) -> bool {
    let min_x = if first.x < second.x {
        first.x
    } else {
        second.x
    };
    let min_y = if first.y < second.y {
        first.y
    } else {
        second.y
    };
    let min_z = if first.z < second.z {
        first.z
    } else {
        second.z
    };
    let max_x = if first.x > second.x {
        first.x
    } else {
        second.x
    };
    let max_y = if first.y > second.y {
        first.y
    } else {
        second.y
    };
    let max_z = if first.z > second.z {
        first.z
    } else {
        second.z
    };
    ((min_x | min_y | min_z) & SECTION_BOUND) == 0
        && ((max_x | max_y | max_z) & SECTION_BOUND) == SECTION_BOUND
}

/// Converts a chunk coordinate to its region coordinate.
pub const fn chunk_to_region(chunk: i32) -> i32 {
    chunk >> 5
}

/// Returns a chunk coordinate relative to its region (0..31).
pub const fn chunk_to_region_local(chunk: i32) -> i32 {
    chunk & 0x1f
}

/// Rounds a block coordinate down to the beginning of its section.
pub const fn floor_section(block: i32) -> i32 {
    block & !SECTION_BOUND
}

/// Rounds a block coordinate up to the next section boundary, or keeps it if aligned.
pub const fn ceil_section(block: i32) -> i32 {
    block.wrapping_add(SECTION_BOUND) & !SECTION_BOUND
}

/// Packs a region coordinate pair into one signed 64-bit value.
pub const fn region_index(region_x: i32, region_z: i32) -> i64 {
    ((region_x as i64) << 32) | (region_z as u32 as i64)
}

/// Extracts the X coordinate from a packed region index.
pub const fn region_index_get_x(index: i64) -> i32 {
    (index >> 32) as i32
}

/// Extracts the Z coordinate from a packed region index.
pub const fn region_index_get_z(index: i64) -> i32 {
    index as i32
}

/// Packs a chunk coordinate pair into one signed 64-bit value.
pub const fn chunk_index(chunk_x: i32, chunk_z: i32) -> i64 {
    ((chunk_x as i64) << 32) | (chunk_z as u32 as i64)
}

/// Extracts the X coordinate from a packed chunk index.
pub const fn chunk_index_get_x(index: i64) -> i32 {
    (index >> 32) as i32
}

/// Extracts the Z coordinate from a packed chunk index.
pub const fn chunk_index_get_z(index: i64) -> i32 {
    index as i32
}

/// Packs local X/Z and absolute Y block coordinates into Minestom's chunk-block key.
pub const fn chunk_block_index(x: i32, y: i32, z: i32) -> u32 {
    let x = global_to_section_relative(x) as u32;
    let z = global_to_section_relative(z) as u32;
    let sign = ((y as u32) & 0x8000_0000) >> 4;
    let abs_y = y.wrapping_abs() as u32 & 0x007f_ffff;
    (z << 28) | sign | (abs_y << 4) | x
}

/// Extracts local X from a chunk-block key.
pub const fn chunk_block_index_get_x(index: u32) -> i32 {
    (index & 0x0f) as i32
}

/// Extracts signed absolute Y from a chunk-block key.
pub const fn chunk_block_index_get_y(index: u32) -> i32 {
    let y = ((index & 0x07ff_fff0) >> 4) as i32;
    if (index & 0x0800_0000) != 0 {
        -y
    } else {
        y
    }
}

/// Extracts local Z from a chunk-block key.
pub const fn chunk_block_index_get_z(index: u32) -> i32 {
    ((index >> 28) & 0x0f) as i32
}

/// Converts a packed chunk-block key to global block coordinates.
pub const fn chunk_block_index_get_global(index: u32, chunk_x: i32, chunk_z: i32) -> BlockPos {
    BlockPos::new(
        chunk_block_index_get_x(index) + SECTION_SIZE * chunk_x,
        chunk_block_index_get_y(index),
        chunk_block_index_get_z(index) + SECTION_SIZE * chunk_z,
    )
}

/// Converts section-relative X/Z and absolute Y to global block coordinates.
pub const fn chunk_block_relative_get_global(
    section_relative_x: i32,
    y: i32,
    section_relative_z: i32,
    chunk_x: i32,
    chunk_z: i32,
) -> BlockPos {
    BlockPos::new(
        section_relative_x + SECTION_SIZE * chunk_x,
        y,
        section_relative_z + SECTION_SIZE * chunk_z,
    )
}

/// Packs three signed 21-bit section coordinates into one 64-bit index.
pub const fn section_index(section_x: i32, section_y: i32, section_z: i32) -> i64 {
    let x = (section_x as i64) & 0x1f_ffff;
    let y = (section_y as i64) & 0x1f_ffff;
    let z = (section_z as i64) & 0x1f_ffff;
    (x << 42) | (y << 21) | z
}

const fn sign_extend_21(value: i32) -> i32 {
    if (value & 0x10_0000) != 0 {
        value | !0x1f_ffff
    } else {
        value
    }
}

/// Extracts signed section X from a packed section index.
pub const fn section_index_get_x(index: i64) -> i32 {
    sign_extend_21(((index >> 42) as i32) & 0x1f_ffff)
}

/// Extracts signed section Y from a packed section index.
pub const fn section_index_get_y(index: i64) -> i32 {
    sign_extend_21(((index >> 21) as i32) & 0x1f_ffff)
}

/// Extracts signed section Z from a packed section index.
pub const fn section_index_get_z(index: i64) -> i32 {
    sign_extend_21((index as i32) & 0x1f_ffff)
}

/// Packs the section containing a global block coordinate.
pub const fn section_index_global(block_x: i32, block_y: i32, block_z: i32) -> i64 {
    section_index(
        global_to_section(block_x),
        global_to_section(block_y),
        global_to_section(block_z),
    )
}

/// Packs local section block coordinates with the bit layout used by Minestom.
pub const fn section_block_index(x: i32, y: i32, z: i32) -> i32 {
    (x << 8) | (z << 4) | y
}

/// Extracts local X from a section-block index.
pub const fn section_block_index_get_x(index: i32) -> i32 {
    (index >> 8) & SECTION_BOUND
}

/// Extracts local Y from a section-block index.
pub const fn section_block_index_get_y(index: i32) -> i32 {
    index & SECTION_BOUND
}

/// Extracts local Z from a section-block index.
pub const fn section_block_index_get_z(index: i32) -> i32 {
    (index >> 4) & SECTION_BOUND
}

/// Encodes a section block change for a multi-block-change packet.
pub const fn encode_section_block_change(section_block: i32, block_state: i64) -> i64 {
    (block_state << 12) | section_block as i64
}

/// Encodes a section block change from local X/Y/Z and a block-state value.
pub const fn encode_section_block_change_at(x: i32, y: i32, z: i32, block_state: i64) -> i64 {
    encode_section_block_change(section_block_index(x, y, z), block_state)
}

/// Converts a world-coordinate delta to Minecraft's signed fixed-point 1/4096 unit.
pub fn delta_short_4096(new_coordinate: f64, old_coordinate: f64) -> i16 {
    (((new_coordinate - old_coordinate) * 4096.0) as i32) as i16
}

const PRIME_X: u64 = 0x9e37_79b9_7f4a_7c15;
const PRIME_Y: u64 = 0xf9f9_f9f9_ecec_ecec;
const PRIME_Z: u64 = 0xa5a5_a5a5_a5a5_a5a5;
const AVALANCHE_1: u64 = 0xff51_afd7_ed55_8ccd;
const AVALANCHE_2: u64 = 0xc4ce_b9fe_1a85_ec53;
const INT_SEED: u64 = 0xcafe_babe_dead_beef;
const DOUBLE_SEED: u64 = 0xdead_beef_cafe_babe;

/// Hashes integer block coordinates using Minestom's 64-bit mixing function.
pub fn hash_block_coord(x: i32, y: i32, z: i32) -> u64 {
    let mut h = INT_SEED;
    h ^= (x as u32 as u64).wrapping_mul(PRIME_X).rotate_left(31);
    h ^= (y as u32 as u64).wrapping_mul(PRIME_Y).rotate_left(37);
    h ^= (z as u32 as u64).wrapping_mul(PRIME_Z).rotate_left(41);
    h = h.rotate_left(23) ^ (h >> 17);
    h ^= h >> 33;
    h = h.wrapping_mul(AVALANCHE_1);
    h ^= h >> 33;
    h = h.wrapping_mul(AVALANCHE_2);
    h ^ (h >> 33)
}

/// Hashes floating-point global coordinates using Minestom's 64-bit mixing function.
pub fn hash_global_coord(x: f64, y: f64, z: f64) -> u64 {
    fn java_double_bits(value: f64) -> u64 {
        if value.is_nan() {
            f64::NAN.to_bits()
        } else {
            value.to_bits()
        }
    }
    let ix = java_double_bits(x);
    let iy = java_double_bits(y);
    let iz = java_double_bits(z);
    let ex = (ix >> 52) & 0x7ff;
    let ey = (iy >> 52) & 0x7ff;
    let ez = (iz >> 52) & 0x7ff;
    let mx = ix & 0x000f_ffff_ffff_ffff;
    let my = iy & 0x000f_ffff_ffff_ffff;
    let mz = iz & 0x000f_ffff_ffff_ffff;

    let mut h = DOUBLE_SEED;
    h ^= ix.wrapping_mul(PRIME_X).rotate_left(31);
    h ^= iy.wrapping_mul(PRIME_Y).rotate_left(37);
    h ^= iz.wrapping_mul(PRIME_Z).rotate_left(41);
    h ^= ((ex << 32) | (ey << 16) | ez).rotate_left(19);
    h ^= (mx ^ my ^ mz).rotate_left(43);
    h = h.rotate_left(29) ^ (h >> 13);
    h ^= h >> 33;
    h = h.wrapping_mul(AVALANCHE_1);
    h ^= h >> 33;
    h = h.wrapping_mul(AVALANCHE_2);
    h ^ (h >> 33)
}

/// Formats global coordinates with three decimal places.
pub fn format_global_coord(x: f64, y: f64, z: f64) -> String {
    format!("({x:.3}, {y:.3}, {z:.3})")
}

/// Formats integer block coordinates.
pub fn format_block_coord(x: i32, y: i32, z: i32) -> String {
    format!("({x}, {y}, {z})")
}

/// Converts a block position to global floating-point coordinates.
pub const fn block_pos_to_vec3(block: BlockPos) -> Vec3 {
    Vec3::new(block.x as f64, block.y as f64, block.z as f64)
}

/// Returns the size of a region in blocks.
pub const fn region_size() -> i32 {
    REGION_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_functions_keep_negative_floor_behavior() {
        assert_eq!(global_to_block(-0.01), -1);
        assert_eq!(global_to_region(-1), -1);
        assert_eq!(global_to_section(-1), -1);
        assert_eq!(global_to_section_relative(-1), 15);
        assert_eq!(chunk_to_region(-1), -1);
        assert_eq!(chunk_to_region_local(-1), 31);
        assert_eq!(floor_section(-1), -16);
        assert_eq!(ceil_section(-1), 0);
    }

    #[test]
    fn packed_chunk_and_region_indices_round_trip() {
        for (x, z) in [(0, 0), (1, -1), (-123456, 654321), (i32::MIN, i32::MAX)] {
            let packed_chunk = chunk_index(x, z);
            assert_eq!(
                (
                    chunk_index_get_x(packed_chunk),
                    chunk_index_get_z(packed_chunk)
                ),
                (x, z)
            );
            let packed_region = region_index(x, z);
            assert_eq!(
                (
                    region_index_get_x(packed_region),
                    region_index_get_z(packed_region)
                ),
                (x, z)
            );
        }
    }

    #[test]
    fn section_index_round_trips_signed_21_bit_coordinates() {
        for (x, y, z) in [(0, 0, 0), (1, -1, 2), (-1_048_576, 1_048_575, -77)] {
            let packed = section_index(x, y, z);
            assert_eq!(
                (
                    section_index_get_x(packed),
                    section_index_get_y(packed),
                    section_index_get_z(packed)
                ),
                (x, y, z)
            );
        }
    }

    #[test]
    fn chunk_block_index_round_trips_regular_positive_and_negative_y() {
        for (x, y, z) in [(0, 0, 0), (15, 320, 14), (3, -64, 12)] {
            let packed = chunk_block_index(x, y, z);
            assert_eq!(
                (
                    chunk_block_index_get_x(packed),
                    chunk_block_index_get_y(packed),
                    chunk_block_index_get_z(packed)
                ),
                (x & 15, y, z & 15)
            );
        }
    }

    #[test]
    fn section_block_index_round_trips_local_coordinates() {
        let packed = section_block_index(12, 7, 3);
        assert_eq!(section_block_index_get_x(packed), 12);
        assert_eq!(section_block_index_get_y(packed), 7);
        assert_eq!(section_block_index_get_z(packed), 3);
        assert_eq!(encode_section_block_change(packed, 42) >> 12, 42);
        assert_eq!(
            encode_section_block_change(packed, 42) & 0xfff,
            packed as i64
        );
    }

    #[test]
    fn formatting_matches_expected_shape() {
        assert_eq!(
            format_global_coord(1.2, -2.0, 3.4567),
            "(1.200, -2.000, 3.457)"
        );
        assert_eq!(format_block_coord(1, -2, 3), "(1, -2, 3)");
    }

    #[test]
    fn section_alignment_matches_upstream_two_corner_rule() {
        assert!(section_aligned_xyz(-16, 0, 32));
        assert!(!section_aligned_xyz(-15, 0, 32));
        assert!(section_aligned_bounds(
            BlockPos::new(0, -16, 32),
            BlockPos::new(15, -1, 47),
        ));
        assert!(!section_aligned_bounds(
            BlockPos::new(1, -16, 32),
            BlockPos::new(15, -1, 47),
        ));
    }

    #[test]
    fn hash_functions_match_upstream_golden_vectors() {
        assert_eq!(hash_block_coord(0, 0, 0), 0x7c6c_fbb0_00b2_690a);
        assert_eq!(hash_block_coord(1, 2, 3), 0xeeb1_f2fe_bac2_a718);
        assert_eq!(hash_block_coord(-1, -1, -1), 0xb5e6_f90a_81cb_6f1e);
        assert_eq!(
            hash_block_coord(i32::MIN, i32::MAX, 0),
            0x2f5a_6a9f_a91f_e67b
        );
        assert_eq!(hash_global_coord(0.0, 0.0, 0.0), 0x1efe_f761_ed6b_5d9a);
        assert_eq!(hash_global_coord(1.25, -2.5, 3.75), 0x8bc8_d8ac_8908_d1fa);
        assert_eq!(
            hash_global_coord(-0.0, f64::INFINITY, f64::NEG_INFINITY),
            0x1041_48b9_4e47_00f8
        );
    }
}
