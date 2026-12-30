//! Coordinate primitives ported from net.minestom.server.coordinate.

use std::fmt;

/// Minecraft's block/section side length.
pub const SECTION_SIZE: i32 = 16;
/// Number of blocks along one edge of an Anvil region.
pub const REGION_SIZE: i32 = 512;

/// A double-precision point in world space.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vec3 {
    /// World X coordinate.
    pub x: f64,
    /// World Y coordinate.
    pub y: f64,
    /// World Z coordinate.
    pub z: f64,
}

impl Vec3 {
    /// Creates a vector.
    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }

    /// Returns the Euclidean length.
    pub fn length(self) -> f64 {
        (self.x * self.x + self.y * self.y + self.z * self.z).sqrt()
    }

    /// Returns the normalized vector using Minestom's direct division semantics.
    /// A zero-length vector therefore produces IEEE-754 NaN components, as in Java.
    pub fn normalized(self) -> Self {
        let length = self.length();
        Self::new(self.x / length, self.y / length, self.z / length)
    }

    /// Computes the scalar product with another vector.
    pub const fn dot(self, other: Self) -> f64 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    /// Computes the vector product with another vector.
    pub const fn cross(self, other: Self) -> Self {
        Self::new(
            self.y * other.z - other.y * self.z,
            self.z * other.x - other.z * self.x,
            self.x * other.y - other.x * self.y,
        )
    }

    /// Rotates this vector around the X axis by radians.
    pub fn rotate_around_x(self, angle: f64) -> Self {
        let (sin, cos) = angle.sin_cos();
        Self::new(
            self.x,
            cos * self.y - sin * self.z,
            sin * self.y + cos * self.z,
        )
    }

    /// Rotates this vector around the Y axis by radians.
    pub fn rotate_around_y(self, angle: f64) -> Self {
        let (sin, cos) = angle.sin_cos();
        Self::new(
            cos * self.x + sin * self.z,
            self.y,
            -sin * self.x + cos * self.z,
        )
    }

    /// Rotates this vector around the Z axis by radians.
    pub fn rotate_around_z(self, angle: f64) -> Self {
        let (sin, cos) = angle.sin_cos();
        Self::new(
            cos * self.x - sin * self.y,
            sin * self.x + cos * self.y,
            self.z,
        )
    }

    /// Adds another vector.
    pub const fn add(self, other: Self) -> Self {
        Self::new(self.x + other.x, self.y + other.y, self.z + other.z)
    }

    /// Subtracts another vector.
    pub const fn sub(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y, self.z - other.z)
    }
}

/// An immutable position with Minecraft yaw and pitch angles.
///
/// Yaw is normalized to (-180, 180]; pitch is clamped to [-90, 90],
/// matching Minestom's Pos constructor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pos {
    /// World coordinates.
    pub point: Vec3,
    /// Horizontal view angle in degrees.
    pub yaw: f32,
    /// Vertical view angle in degrees.
    pub pitch: f32,
}

impl Pos {
    /// The origin with zero view angles.
    pub const ZERO: Self = Self {
        point: Vec3::new(0.0, 0.0, 0.0),
        yaw: 0.0,
        pitch: 0.0,
    };

    /// Creates a position and normalizes its view angles.
    pub fn new(x: f64, y: f64, z: f64, yaw: f32, pitch: f32) -> Self {
        Self {
            point: Vec3::new(x, y, z),
            yaw: fix_yaw(yaw),
            pitch: fix_pitch(pitch),
        }
    }

    /// Creates a position with zero yaw and pitch.
    pub fn at(x: f64, y: f64, z: f64) -> Self {
        Self::new(x, y, z, 0.0, 0.0)
    }

    /// Returns a copy with new world coordinates.
    pub fn with_coord(self, point: Vec3) -> Self {
        Self { point, ..self }
    }

    /// Returns a copy with a new view direction.
    pub fn with_view(self, yaw: f32, pitch: f32) -> Self {
        Self::new(self.point.x, self.point.y, self.point.z, yaw, pitch)
    }

    /// Returns a copy with a new yaw.
    pub fn with_yaw(self, yaw: f32) -> Self {
        self.with_view(yaw, self.pitch)
    }

    /// Returns a copy with a new pitch.
    pub fn with_pitch(self, pitch: f32) -> Self {
        self.with_view(self.yaw, pitch)
    }

    /// Returns the block coordinates, flooring each component.
    pub fn block_pos(self) -> BlockPos {
        BlockPos::new(
            floor_to_i32(self.point.x),
            floor_to_i32(self.point.y),
            floor_to_i32(self.point.z),
        )
    }

    /// Returns the direction from this position to target as yaw/pitch.
    pub fn looking_at(self, target: Vec3) -> Self {
        let delta = target.sub(self.point);
        if delta.x == 0.0 && delta.z == 0.0 {
            return self.with_pitch(if delta.y > 0.0 { -90.0 } else { 90.0 });
        }
        let theta = (-delta.x).atan2(delta.z);
        let horizontal = (delta.x * delta.x + delta.z * delta.z).sqrt();
        let yaw = theta.to_degrees();
        let pitch = (-delta.y / horizontal).atan().to_degrees();
        self.with_view(yaw as f32, pitch as f32)
    }
}

/// Normalizes yaw into the interval (-180, 180] using Minestom's formula.
pub fn fix_yaw(yaw: f32) -> f32 {
    yaw - 360.0 * (((yaw - 180.0) / 360.0).ceil())
}

/// Clamps pitch to [-90, 90].
pub fn fix_pitch(pitch: f32) -> f32 {
    pitch.clamp(-90.0, 90.0)
}

fn floor_to_i32(value: f64) -> i32 {
    // Rust's float-to-int cast saturates at the integer bounds and maps NaN to zero.
    value.floor() as i32
}

/// Integer-aligned world block coordinates.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct BlockPos {
    /// Global block X coordinate.
    pub x: i32,
    /// Global block Y coordinate.
    pub y: i32,
    /// Global block Z coordinate.
    pub z: i32,
}

impl BlockPos {
    /// Creates a block position.
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }

    /// Returns the chunk containing this block.
    pub const fn chunk(self) -> ChunkPos {
        ChunkPos::new(self.x >> 4, self.z >> 4)
    }

    /// Returns the section-relative X coordinate in 0..16.
    pub const fn local_x(self) -> u8 {
        (self.x & 15) as u8
    }

    /// Returns the section-relative Y coordinate in 0..16.
    pub const fn local_y(self) -> u8 {
        (self.y & 15) as u8
    }

    /// Returns the section-relative Z coordinate in 0..16.
    pub const fn local_z(self) -> u8 {
        (self.z & 15) as u8
    }
}

/// Horizontal chunk coordinates.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ChunkPos {
    /// Chunk X coordinate.
    pub x: i32,
    /// Chunk Z coordinate.
    pub z: i32,
}

impl ChunkPos {
    /// Creates a chunk coordinate pair.
    pub const fn new(x: i32, z: i32) -> Self {
        Self { x, z }
    }

    /// Returns the containing Anvil region coordinate.
    pub const fn region(self) -> RegionPos {
        RegionPos::new(self.x >> 5, self.z >> 5)
    }

    /// Returns the chunk's local X coordinate inside its region (0..32).
    pub const fn region_local_x(self) -> u8 {
        (self.x & 31) as u8
    }

    /// Returns the chunk's local Z coordinate inside its region (0..32).
    pub const fn region_local_z(self) -> u8 {
        (self.z & 31) as u8
    }
}

/// Anvil region coordinates.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct RegionPos {
    /// Region X coordinate.
    pub x: i32,
    /// Region Z coordinate.
    pub z: i32,
}

impl RegionPos {
    /// Creates a region coordinate pair.
    pub const fn new(x: i32, z: i32) -> Self {
        Self { x, z }
    }
}

/// Errors from chunk-range helpers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinateError {
    /// A chunk view range cannot be negative.
    NegativeRange,
    /// The computed number of chunks overflowed the result type.
    RangeOverflow,
}

impl fmt::Display for CoordinateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NegativeRange => f.write_str("range cannot be negative"),
            Self::RangeOverflow => f.write_str("chunk count overflow"),
        }
    }
}

impl std::error::Error for CoordinateError {}

/// Helpers for square chunk-view ranges.
pub struct ChunkRange;

impl ChunkRange {
    /// Returns the number of chunks in a square view range.
    pub fn chunks_count(range: i32) -> Result<u64, CoordinateError> {
        if range < 0 {
            return Err(CoordinateError::NegativeRange);
        }
        let side = (range as u64)
            .checked_mul(2)
            .and_then(|v| v.checked_add(1))
            .ok_or(CoordinateError::RangeOverflow)?;
        side.checked_mul(side).ok_or(CoordinateError::RangeOverflow)
    }

    /// Calls callback for chunks in the new square range that were not in the old range.
    pub fn for_each_differing<F>(
        new_center: ChunkPos,
        old_center: ChunkPos,
        range: i32,
        mut callback: F,
    ) -> Result<(), CoordinateError>
    where
        F: FnMut(ChunkPos),
    {
        if range < 0 {
            return Err(CoordinateError::NegativeRange);
        }
        for x in new_center.x.saturating_sub(range)..=new_center.x.saturating_add(range) {
            for z in new_center.z.saturating_sub(range)..=new_center.z.saturating_add(range) {
                if (x as i64 - old_center.x as i64).abs() > range as i64
                    || (z as i64 - old_center.z as i64).abs() > range as i64
                {
                    callback(ChunkPos::new(x, z));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaw_and_pitch_match_minestom_ranges() {
        assert_eq!(fix_yaw(225.0), -135.0);
        assert_eq!(fix_yaw(-1355.0), 85.0);
        assert_eq!(fix_yaw(-180.0), 180.0);
        assert_eq!(fix_pitch(120.0), 90.0);
        assert_eq!(fix_pitch(-120.0), -90.0);
    }

    #[test]
    fn negative_world_coordinates_floor_into_negative_chunks() {
        let position = Pos::at(-0.1, 64.0, -16.01);
        let block = position.block_pos();
        assert_eq!(block, BlockPos::new(-1, 64, -17));
        assert_eq!(block.chunk(), ChunkPos::new(-1, -2));
        assert_eq!(block.local_x(), 15);
        assert_eq!(block.local_z(), 15);
    }

    #[test]
    fn chunk_region_coordinates_use_floor_semantics() {
        let chunk = ChunkPos::new(-1, -33);
        assert_eq!(chunk.region(), RegionPos::new(-1, -2));
        assert_eq!(chunk.region_local_x(), 31);
        assert_eq!(chunk.region_local_z(), 31);
    }

    #[test]
    fn chunk_range_count_is_square() {
        assert_eq!(ChunkRange::chunks_count(0), Ok(1));
        assert_eq!(ChunkRange::chunks_count(2), Ok(25));
        assert_eq!(
            ChunkRange::chunks_count(-1),
            Err(CoordinateError::NegativeRange)
        );
    }
}
