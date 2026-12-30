//! World-address helpers. Chunk storage, block palettes, lighting and persistence
//! are scheduled for later porting milestones.

use crate::coordinate::{BlockPos, ChunkPos, RegionPos};

/// The address of a world chunk, independent of any particular world instance.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ChunkAddress {
    /// Horizontal chunk coordinate.
    pub chunk: ChunkPos,
    /// Vertical section coordinate for the requested sub-area.
    pub section_y: i32,
}

impl ChunkAddress {
    /// Creates an address from global block coordinates.
    pub const fn from_block(block: BlockPos) -> Self {
        Self {
            chunk: block.chunk(),
            section_y: block.y >> 4,
        }
    }

    /// Returns the containing Anvil region.
    pub const fn region(self) -> RegionPos {
        self.chunk.region()
    }

    /// Returns the local block X/Z coordinates inside the chunk.
    pub const fn local_xz(self) -> (u8, u8) {
        (self.chunk_local_x(), self.chunk_local_z())
    }

    const fn chunk_local_x(self) -> u8 {
        (self.chunk.x & 15) as u8
    }

    const fn chunk_local_z(self) -> u8 {
        (self.chunk.z & 15) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_address_works_for_negative_coordinates() {
        let address = ChunkAddress::from_block(BlockPos::new(-1, -17, -33));
        assert_eq!(address.chunk, ChunkPos::new(-1, -3));
        assert_eq!(address.section_y, -2);
        assert_eq!(address.region(), RegionPos::new(-1, -1));
        assert_eq!(address.local_xz(), (15, 13));
    }
}
