//! Strict 26.4.1 player movement decoders and initial Play-state validation.
//! Collision, gravity, tick-based speed checks and entity replication are intentionally out of scope.

use crate::coordinate::{Pos, Vec3};
use crate::network::{PacketBuffer, ProtocolError};
use std::fmt;

/// Vanilla horizontal world-border coordinate limit.
pub const MAX_HORIZONTAL_COORDINATE: f64 = 29_999_984.0;
/// Conservative vertical safety range until collision/physics exists.
pub const MIN_VERTICAL_COORDINATE: f64 = -2_048.0;
/// Conservative vertical safety range until collision/physics exists.
pub const MAX_VERTICAL_COORDINATE: f64 = 4_096.0;
const TELEPORT_ACK_TOLERANCE: f64 = 2.0;

/// Errors raised by strict player packet codecs and Play state.
#[derive(Clone, Debug, PartialEq)]
pub enum PlayerError {
    /// A field was truncated or malformed.
    Protocol(ProtocolError),
    /// Trailing bytes remained after decoding a packet.
    TrailingBytes(usize),
    /// The requested packet name is not a supported movement packet.
    UnsupportedPacket(String),
    /// Unknown bits were set in the movement flags byte.
    InvalidMovementFlags(u8),
    /// Coordinates or view angles were non-finite or outside the safety range.
    InvalidPosition,
    /// Teleport ID was not positive.
    InvalidTeleportId(i32),
    /// A teleport acknowledgement arrived without a pending teleport.
    NoPendingTeleport,
    /// The acknowledgement used a different teleport ID.
    TeleportIdMismatch {
        /// Teleport ID issued by the server.
        expected: i32,
        /// Teleport ID acknowledged by the client.
        received: i32,
    },
    /// Acknowledgement position differed too far from the server's target.
    TeleportPositionMismatch,
    /// Movement arrived before the initial teleport was confirmed.
    MovementBeforeTeleportConfirmation,
    /// Chunk batch feedback was not a finite rate in the accepted range.
    InvalidChunkBatchRate,
}

impl fmt::Display for PlayerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => write!(f, "invalid player packet: {error}"),
            Self::TrailingBytes(count) => write!(f, "player packet has {count} trailing bytes"),
            Self::UnsupportedPacket(name) => write!(f, "unsupported movement packet {name}"),
            Self::InvalidMovementFlags(flags) => write!(f, "invalid movement flags 0x{flags:02x}"),
            Self::InvalidPosition => f.write_str("player position or view angle is invalid"),
            Self::InvalidTeleportId(id) => write!(f, "invalid teleport ID {id}"),
            Self::NoPendingTeleport => f.write_str("there is no pending teleport"),
            Self::TeleportIdMismatch { expected, received } => write!(
                f,
                "teleport ID mismatch: expected {expected}, received {received}"
            ),
            Self::TeleportPositionMismatch => {
                f.write_str("teleport acknowledgement differs from server target")
            }
            Self::MovementBeforeTeleportConfirmation => {
                f.write_str("movement arrived before teleport confirmation")
            }
            Self::InvalidChunkBatchRate => f.write_str("invalid chunk batch rate"),
        }
    }
}
impl std::error::Error for PlayerError {}
impl From<ProtocolError> for PlayerError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Ground and horizontal-collision bits from the 26.4.1 movement packets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MovementFlags {
    /// Client reports the player is on the ground.
    pub on_ground: bool,
    /// Client reports horizontal collision.
    pub horizontal_collision: bool,
}
impl MovementFlags {
    fn decode(value: u8) -> Result<Self, PlayerError> {
        if value & !0b11 != 0 {
            return Err(PlayerError::InvalidMovementFlags(value));
        }
        Ok(Self {
            on_ground: value & 1 != 0,
            horizontal_collision: value & 2 != 0,
        })
    }
}

/// One of the four absolute position/view update forms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MovementUpdate {
    /// Three f64 coordinates and one flags byte.
    Position {
        /// Absolute position reported by the client.
        position: Vec3,
        /// Ground and horizontal-collision state reported by the client.
        flags: MovementFlags,
    },
    /// Three f64 coordinates, two f32 angles and one flags byte.
    PositionAndRotation {
        /// Absolute position and view angles reported by the client.
        position: Pos,
        /// Ground and horizontal-collision state reported by the client.
        flags: MovementFlags,
    },
    /// Two f32 angles and one flags byte.
    Rotation {
        /// Horizontal view angle in degrees.
        yaw: f32,
        /// Vertical view angle in degrees.
        pitch: f32,
        /// Ground and horizontal-collision state reported by the client.
        flags: MovementFlags,
    },
    /// One flags byte only.
    Status {
        /// Ground and horizontal-collision state reported by the client.
        flags: MovementFlags,
    },
}

/// Validates finite, bounded coordinates and normalizes finite yaw/pitch values.
pub fn validate_position(position: Pos) -> Result<Pos, PlayerError> {
    let p = position.point;
    if !p.x.is_finite()
        || !p.y.is_finite()
        || !p.z.is_finite()
        || !position.yaw.is_finite()
        || !position.pitch.is_finite()
        || p.x.abs() > MAX_HORIZONTAL_COORDINATE
        || p.z.abs() > MAX_HORIZONTAL_COORDINATE
        || !(MIN_VERTICAL_COORDINATE..=MAX_VERTICAL_COORDINATE).contains(&p.y)
        || position.yaw.abs() > 1_000_000.0
        || position.pitch.abs() > 1_000_000.0
    {
        return Err(PlayerError::InvalidPosition);
    }
    Ok(Pos::new(p.x, p.y, p.z, position.yaw, position.pitch))
}
fn read_vec3(b: &mut PacketBuffer) -> Result<Vec3, PlayerError> {
    let position = Vec3::new(b.read_f64()?, b.read_f64()?, b.read_f64()?);
    validate_position(Pos::new(position.x, position.y, position.z, 0.0, 0.0))?;
    Ok(position)
}
fn read_pos(b: &mut PacketBuffer) -> Result<Pos, PlayerError> {
    let p = read_vec3(b)?;
    validate_position(Pos::new(p.x, p.y, p.z, b.read_f32()?, b.read_f32()?))
}
fn finished(b: &PacketBuffer) -> Result<(), PlayerError> {
    if b.remaining() == 0 {
        Ok(())
    } else {
        Err(PlayerError::TrailingBytes(b.remaining()))
    }
}

/// Decodes exact 26.4.1 schemas for player position, position+rotation, rotation or status.
pub fn decode_movement_packet(name: &str, body: &[u8]) -> Result<MovementUpdate, PlayerError> {
    let mut b = PacketBuffer::from_bytes(body.to_vec());
    let update = match name {
        "ClientPlayerPositionPacket" => {
            let position = read_vec3(&mut b)?;
            let flags = MovementFlags::decode(b.read_u8()?)?;
            MovementUpdate::Position { position, flags }
        }
        "ClientPlayerPositionAndRotationPacket" => {
            let position = read_pos(&mut b)?;
            let flags = MovementFlags::decode(b.read_u8()?)?;
            MovementUpdate::PositionAndRotation { position, flags }
        }
        "ClientPlayerRotationPacket" => {
            let yaw = b.read_f32()?;
            let pitch = b.read_f32()?;
            let normalized = validate_position(Pos::new(0.0, 0.0, 0.0, yaw, pitch))?;
            let flags = MovementFlags::decode(b.read_u8()?)?;
            MovementUpdate::Rotation {
                yaw: normalized.yaw,
                pitch: normalized.pitch,
                flags,
            }
        }
        "ClientPlayerPositionStatusPacket" => MovementUpdate::Status {
            flags: MovementFlags::decode(b.read_u8()?)?,
        },
        _ => return Err(PlayerError::UnsupportedPacket(name.to_owned())),
    };
    finished(&b)?;
    Ok(update)
}

/// Decodes teleport confirmation: VarInt ID followed by 26.4.1 POS.
pub fn decode_teleport_confirm(body: &[u8]) -> Result<(i32, Pos), PlayerError> {
    let mut b = PacketBuffer::from_bytes(body.to_vec());
    let id = b.read_varint()?;
    if id <= 0 {
        return Err(PlayerError::InvalidTeleportId(id));
    }
    let position = read_pos(&mut b)?;
    finished(&b)?;
    Ok((id, position))
}

/// Validates the empty PlayerLoaded acknowledgement.
pub fn decode_player_loaded(body: &[u8]) -> Result<(), PlayerError> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(PlayerError::TrailingBytes(body.len()))
    }
}

/// Decodes a finite chunk batch rate in the range 0..=64.
pub fn decode_chunk_batch_received(body: &[u8]) -> Result<f32, PlayerError> {
    let mut b = PacketBuffer::from_bytes(body.to_vec());
    let rate = b.read_f32()?;
    finished(&b)?;
    if !rate.is_finite() || !(0.0..=64.0).contains(&rate) {
        return Err(PlayerError::InvalidChunkBatchRate);
    }
    Ok(rate)
}

/// Per-connection state for the initial teleport and validated player position.
#[derive(Clone, Debug)]
pub struct PlayerPlayState {
    position: Pos,
    flags: MovementFlags,
    pending_teleport_id: Option<i32>,
    loaded: bool,
}
impl PlayerPlayState {
    /// Starts in a pending teleport state; movement cannot be accepted before its acknowledgement.
    pub fn new(spawn: Pos, teleport_id: i32) -> Result<Self, PlayerError> {
        if teleport_id <= 0 {
            return Err(PlayerError::InvalidTeleportId(teleport_id));
        }
        Ok(Self {
            position: validate_position(spawn)?,
            flags: MovementFlags::default(),
            pending_teleport_id: Some(teleport_id),
            loaded: false,
        })
    }
    /// Returns the last accepted server-side position.
    pub fn position(&self) -> Pos {
        self.position
    }
    /// Returns the last accepted ground/collision flags.
    pub fn movement_flags(&self) -> MovementFlags {
        self.flags
    }
    /// Returns whether the client acknowledged world loading.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }
    /// Validates and records the empty PlayerLoaded packet.
    pub fn mark_loaded(&mut self, body: &[u8]) -> Result<(), PlayerError> {
        decode_player_loaded(body)?;
        self.loaded = true;
        Ok(())
    }
    /// Confirms the pending teleport ID and requires the reported location to be near the target.
    pub fn confirm_teleport(&mut self, id: i32, reported: Pos) -> Result<Pos, PlayerError> {
        let expected = self
            .pending_teleport_id
            .ok_or(PlayerError::NoPendingTeleport)?;
        if id != expected {
            return Err(PlayerError::TeleportIdMismatch {
                expected,
                received: id,
            });
        }
        let reported = validate_position(reported)?;
        let delta = reported.point.sub(self.position.point);
        if delta.x.abs() > TELEPORT_ACK_TOLERANCE
            || delta.y.abs() > TELEPORT_ACK_TOLERANCE
            || delta.z.abs() > TELEPORT_ACK_TOLERANCE
        {
            return Err(PlayerError::TeleportPositionMismatch);
        }
        self.pending_teleport_id = None;
        Ok(self.position) // Never trust the client to replace the server's target.
    }
    /// Applies a validated absolute movement update after initial teleport acknowledgement.
    pub fn apply_movement(&mut self, update: MovementUpdate) -> Result<Pos, PlayerError> {
        if self.pending_teleport_id.is_some() {
            return Err(PlayerError::MovementBeforeTeleportConfirmation);
        }
        let (next, flags) = match update {
            MovementUpdate::Position { position, flags } => (
                Pos::new(
                    position.x,
                    position.y,
                    position.z,
                    self.position.yaw,
                    self.position.pitch,
                ),
                flags,
            ),
            MovementUpdate::PositionAndRotation { position, flags } => (position, flags),
            MovementUpdate::Rotation { yaw, pitch, flags } => {
                (self.position.with_view(yaw, pitch), flags)
            }
            MovementUpdate::Status { flags } => (self.position, flags),
        };
        let next = validate_position(next)?;
        self.position = next;
        self.flags = flags;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(name: &str, xyz: [f64; 3], angles: [f32; 2], flags: u8) -> Vec<u8> {
        let mut b = PacketBuffer::new();
        match name {
            "ClientPlayerPositionPacket" => {
                for v in xyz {
                    b.write_f64(v);
                }
            }
            "ClientPlayerPositionAndRotationPacket" => {
                for v in xyz {
                    b.write_f64(v);
                }
                for v in angles {
                    b.write_f32(v);
                }
            }
            "ClientPlayerRotationPacket" => {
                for v in angles {
                    b.write_f32(v);
                }
            }
            "ClientPlayerPositionStatusPacket" => {}
            _ => unreachable!(),
        }
        b.write_u8(flags);
        b.as_bytes().to_vec()
    }
    fn confirm(id: i32, pos: Pos) -> Vec<u8> {
        let mut b = PacketBuffer::new();
        b.write_varint(id);
        for v in [pos.point.x, pos.point.y, pos.point.z] {
            b.write_f64(v);
        }
        b.write_f32(pos.yaw);
        b.write_f32(pos.pitch);
        b.as_bytes().to_vec()
    }
    #[test]
    fn all_four_movement_packet_schemas_decode() {
        assert!(
            matches!(decode_movement_packet("ClientPlayerPositionPacket", &packet("ClientPlayerPositionPacket", [1.0, 65.0, -2.0], [0.0, 0.0], 1)).unwrap(), MovementUpdate::Position { position, flags } if position == Vec3::new(1.0,65.0,-2.0) && flags.on_ground)
        );
        assert!(
            matches!(decode_movement_packet("ClientPlayerPositionAndRotationPacket", &packet("ClientPlayerPositionAndRotationPacket", [2.0,66.0,3.0], [45.0,15.0], 3)).unwrap(), MovementUpdate::PositionAndRotation { position, flags } if position.yaw == 45.0 && position.pitch == 15.0 && flags.horizontal_collision)
        );
        assert!(
            matches!(decode_movement_packet("ClientPlayerRotationPacket", &packet("ClientPlayerRotationPacket", [0.0;3], [270.0,20.0], 0)).unwrap(), MovementUpdate::Rotation { yaw, pitch, .. } if yaw == -90.0 && pitch == 20.0)
        );
        assert!(
            matches!(decode_movement_packet("ClientPlayerPositionStatusPacket", &[2]).unwrap(), MovementUpdate::Status { flags } if flags.horizontal_collision)
        );
    }
    #[test]
    fn malformed_flags_truncation_and_trailing_bytes_are_rejected() {
        assert_eq!(
            decode_movement_packet("ClientPlayerPositionPacket", &[0; 23]),
            Err(PlayerError::Protocol(ProtocolError::UnexpectedEof))
        );
        assert_eq!(
            decode_movement_packet("ClientPlayerPositionStatusPacket", &[0x80]),
            Err(PlayerError::InvalidMovementFlags(0x80))
        );
        assert_eq!(
            decode_movement_packet("ClientPlayerPositionStatusPacket", &[0, 1]),
            Err(PlayerError::TrailingBytes(1))
        );
        assert_eq!(
            decode_player_loaded(&[1]),
            Err(PlayerError::TrailingBytes(1))
        );
    }
    #[test]
    fn non_finite_and_out_of_bounds_coordinates_are_rejected() {
        for x in [f64::NAN, f64::INFINITY, MAX_HORIZONTAL_COORDINATE + 1.0] {
            assert_eq!(
                decode_movement_packet(
                    "ClientPlayerPositionPacket",
                    &packet("ClientPlayerPositionPacket", [x, 64.0, 0.0], [0.0; 2], 0)
                ),
                Err(PlayerError::InvalidPosition)
            );
        }
        assert_eq!(
            decode_movement_packet(
                "ClientPlayerRotationPacket",
                &packet("ClientPlayerRotationPacket", [0.0; 3], [f32::NAN, 0.0], 0)
            ),
            Err(PlayerError::InvalidPosition)
        );
        assert_eq!(
            decode_movement_packet(
                "ClientPlayerPositionPacket",
                &packet(
                    "ClientPlayerPositionPacket",
                    [0.0, MAX_VERTICAL_COORDINATE + 1.0, 0.0],
                    [0.0; 2],
                    0
                )
            ),
            Err(PlayerError::InvalidPosition)
        );
    }
    #[test]
    fn teleport_id_and_reported_location_must_match_server_target() {
        let spawn = Pos::new(0.5, 65.0, 0.5, 0.0, 0.0);
        let mut state = PlayerPlayState::new(spawn, 41).unwrap();
        assert_eq!(
            state.confirm_teleport(42, spawn),
            Err(PlayerError::TeleportIdMismatch {
                expected: 41,
                received: 42
            })
        );
        assert_eq!(
            state.confirm_teleport(41, Pos::at(10.0, 65.0, 10.0)),
            Err(PlayerError::TeleportPositionMismatch)
        );
        assert_eq!(state.confirm_teleport(41, spawn), Ok(spawn));
        assert_eq!(
            state.confirm_teleport(41, spawn),
            Err(PlayerError::NoPendingTeleport)
        );
    }
    #[test]
    fn movement_is_blocked_until_teleport_confirmation() {
        let spawn = Pos::new(0.5, 65.0, 0.5, 0.0, 0.0);
        let mut state = PlayerPlayState::new(spawn, 9).unwrap();
        let update = MovementUpdate::Position {
            position: Vec3::new(2.0, 66.0, 3.0),
            flags: MovementFlags {
                on_ground: true,
                horizontal_collision: false,
            },
        };
        assert_eq!(
            state.apply_movement(update),
            Err(PlayerError::MovementBeforeTeleportConfirmation)
        );
        state.confirm_teleport(9, spawn).unwrap();
        let moved = state.apply_movement(update).unwrap();
        assert_eq!(moved.point, Vec3::new(2.0, 66.0, 3.0));
        assert_eq!(moved.yaw, 0.0);
        let turned = state
            .apply_movement(MovementUpdate::Rotation {
                yaw: 90.0,
                pitch: 20.0,
                flags: MovementFlags::default(),
            })
            .unwrap();
        assert_eq!(turned.point, moved.point);
        assert_eq!(turned.yaw, 90.0);
    }
    #[test]
    fn rejected_movement_does_not_mutate_position_or_flags() {
        let spawn = Pos::new(0.5, 65.0, 0.5, 0.0, 0.0);
        let mut state = PlayerPlayState::new(spawn, 12).unwrap();
        state.confirm_teleport(12, spawn).unwrap();

        let invalid = MovementUpdate::Position {
            position: Vec3::new(f64::NAN, 66.0, 3.0),
            flags: MovementFlags {
                on_ground: true,
                horizontal_collision: true,
            },
        };
        assert_eq!(
            state.apply_movement(invalid),
            Err(PlayerError::InvalidPosition)
        );
        assert_eq!(state.position(), spawn);
        assert_eq!(state.movement_flags(), MovementFlags::default());
    }

    #[test]
    fn teleport_and_batch_ack_codecs_are_bounded() {
        let pos = Pos::new(0.5, 65.0, 0.5, 10.0, 5.0);
        assert_eq!(decode_teleport_confirm(&confirm(3, pos)), Ok((3, pos)));
        assert_eq!(
            decode_teleport_confirm(&confirm(0, pos)),
            Err(PlayerError::InvalidTeleportId(0))
        );
        let mut rate = PacketBuffer::new();
        rate.write_f32(7.0);
        assert_eq!(decode_chunk_batch_received(rate.as_bytes()), Ok(7.0));
        assert_eq!(
            decode_chunk_batch_received(&[0; 5]),
            Err(PlayerError::TrailingBytes(1))
        );
    }
}
