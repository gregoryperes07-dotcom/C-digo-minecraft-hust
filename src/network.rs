//! Minecraft protocol primitives ported from Minestom's network package.

use std::fmt;

/// The protocol phase of a connected client.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ConnectionState {
    /// Before the handshake intent is known.
    Handshake,
    /// Server-list status query.
    Status,
    /// Login and authentication phase.
    Login,
    /// Registry and feature configuration phase.
    Configuration,
    /// Normal in-game packet phase.
    Play,
    /// Connection has been closed and must not process more packets.
    Closed,
}

/// Errors returned by packet-buffer operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// The packet ended before the requested field was complete.
    UnexpectedEof,
    /// A VarInt or VarLong used more than its maximum number of bytes.
    VarIntTooLong,
    /// A length prefix was negative or exceeded the configured maximum.
    LengthOutOfRange {
        /// Length declared by the packet.
        length: i32,
        /// Maximum length accepted by the caller.
        maximum: usize,
    },
    /// The field contained invalid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of packet"),
            Self::VarIntTooLong => f.write_str("variable-length integer encoding is too long"),
            Self::LengthOutOfRange { length, maximum } => {
                write!(
                    f,
                    "field length {length} is outside the allowed maximum {maximum}"
                )
            }
            Self::InvalidUtf8 => f.write_str("string field is not valid UTF-8"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// A growable packet buffer with an independent read cursor.
///
/// Multi-byte numeric values use network byte order (big-endian). Reading a
/// truncated VarInt or string does not advance the cursor.
#[derive(Clone, Debug, Default)]
pub struct PacketBuffer {
    bytes: Vec<u8>,
    read_index: usize,
}

impl PacketBuffer {
    /// Creates an empty packet buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps existing packet bytes for reading.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            read_index: 0,
        }
    }

    /// Returns the complete encoded packet bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of unread bytes.
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.read_index)
    }

    /// Returns the current read cursor.
    pub fn read_index(&self) -> usize {
        self.read_index
    }

    /// Writes a raw byte.
    pub fn write_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    /// Writes a signed 16-bit integer in network byte order.
    pub fn write_i16(&mut self, value: i16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads a signed 16-bit integer in network byte order.
    pub fn read_i16(&mut self) -> Result<i16, ProtocolError> {
        Ok(i16::from_be_bytes(self.read_exact::<2>()?))
    }

    /// Writes an unsigned 32-bit integer in network byte order.
    pub fn write_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads an unsigned 32-bit integer in network byte order.
    pub fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_be_bytes(self.read_exact::<4>()?))
    }

    /// Writes an unsigned 64-bit integer in network byte order.
    pub fn write_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads an unsigned 64-bit integer in network byte order.
    pub fn read_u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_be_bytes(self.read_exact::<8>()?))
    }

    /// Writes a UUID as its 16 network-order bytes.
    pub fn write_uuid(&mut self, value: [u8; 16]) {
        self.bytes.extend_from_slice(&value);
    }

    /// Reads a UUID as 16 network-order bytes.
    pub fn read_uuid(&mut self) -> Result<[u8; 16], ProtocolError> {
        self.read_exact::<16>()
    }

    /// Writes a VarInt-length-prefixed byte array.
    pub fn write_byte_array(&mut self, value: &[u8]) -> Result<(), ProtocolError> {
        if value.len() > i32::MAX as usize {
            return Err(ProtocolError::LengthOutOfRange {
                length: i32::MAX,
                maximum: i32::MAX as usize,
            });
        }
        self.write_varint(value.len() as i32);
        self.write_bytes(value);
        Ok(())
    }

    /// Reads a VarInt-length-prefixed byte array with a strict maximum.
    pub fn read_byte_array(&mut self, maximum_bytes: usize) -> Result<Vec<u8>, ProtocolError> {
        let start = self.read_index;
        let length = self.read_varint()?;
        if length < 0 || length as usize > maximum_bytes {
            self.read_index = start;
            return Err(ProtocolError::LengthOutOfRange {
                length,
                maximum: maximum_bytes,
            });
        }
        let end = match self.read_index.checked_add(length as usize) {
            Some(end) => end,
            None => {
                self.read_index = start;
                return Err(ProtocolError::LengthOutOfRange {
                    length,
                    maximum: maximum_bytes,
                });
            }
        };
        let Some(slice) = self.bytes.get(self.read_index..end) else {
            self.read_index = start;
            return Err(ProtocolError::UnexpectedEof);
        };
        let result = slice.to_vec();
        self.read_index = end;
        Ok(result)
    }

    /// Writes a 16-bit unsigned integer in network byte order.
    pub fn write_u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads a 16-bit unsigned integer in network byte order.
    pub fn read_u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_be_bytes(self.read_exact::<2>()?))
    }

    /// Writes a boolean as one byte (0 or 1).
    pub fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    /// Reads a boolean encoded as one byte. Any non-zero value is true.
    pub fn read_bool(&mut self) -> Result<bool, ProtocolError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a raw byte.
    pub fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        let value = *self
            .bytes
            .get(self.read_index)
            .ok_or(ProtocolError::UnexpectedEof)?;
        self.read_index += 1;
        Ok(value)
    }

    /// Writes a signed 32-bit integer in big-endian order.
    pub fn write_i32(&mut self, value: i32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads a signed 32-bit integer in big-endian order.
    pub fn read_i32(&mut self) -> Result<i32, ProtocolError> {
        let bytes = self.read_exact::<4>()?;
        Ok(i32::from_be_bytes(bytes))
    }

    /// Writes a signed 64-bit integer in big-endian order.
    pub fn write_i64(&mut self, value: i64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Reads a signed 64-bit integer in big-endian order.
    pub fn read_i64(&mut self) -> Result<i64, ProtocolError> {
        let bytes = self.read_exact::<8>()?;
        Ok(i64::from_be_bytes(bytes))
    }

    /// Writes an IEEE-754 f32 in big-endian order.
    pub fn write_f32(&mut self, value: f32) {
        self.bytes.extend_from_slice(&value.to_bits().to_be_bytes());
    }

    /// Reads an IEEE-754 f32 in big-endian order.
    pub fn read_f32(&mut self) -> Result<f32, ProtocolError> {
        Ok(f32::from_bits(u32::from_be_bytes(self.read_exact::<4>()?)))
    }

    /// Writes an IEEE-754 f64 in big-endian order.
    pub fn write_f64(&mut self, value: f64) {
        self.bytes.extend_from_slice(&value.to_bits().to_be_bytes());
    }

    /// Reads an IEEE-754 f64 in big-endian order.
    pub fn read_f64(&mut self) -> Result<f64, ProtocolError> {
        Ok(f64::from_bits(u64::from_be_bytes(self.read_exact::<8>()?)))
    }

    /// Writes a Minecraft protocol VarInt (two's-complement signed i32).
    pub fn write_varint(&mut self, value: i32) {
        let mut value = value as u32;
        loop {
            if (value & !0x7f) == 0 {
                self.bytes.push(value as u8);
                return;
            }
            self.bytes.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
    }

    /// Reads a Minecraft protocol VarInt, rejecting encodings longer than five bytes.
    pub fn read_varint(&mut self) -> Result<i32, ProtocolError> {
        let mut cursor = self.read_index;
        let mut result = 0u32;
        for shift in (0..=28).step_by(7) {
            let byte = *self.bytes.get(cursor).ok_or(ProtocolError::UnexpectedEof)?;
            if shift == 28 && (byte & 0xf0) != 0 {
                return Err(ProtocolError::VarIntTooLong);
            }
            cursor += 1;
            result |= ((byte & 0x7f) as u32) << shift;
            if (byte & 0x80) == 0 {
                self.read_index = cursor;
                return Ok(result as i32);
            }
        }
        Err(ProtocolError::VarIntTooLong)
    }

    /// Writes a Minecraft protocol VarLong (two's-complement signed i64).
    pub fn write_varlong(&mut self, value: i64) {
        let mut value = value as u64;
        loop {
            if (value & !0x7f) == 0 {
                self.bytes.push(value as u8);
                return;
            }
            self.bytes.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
    }

    /// Reads a Minecraft protocol VarLong, rejecting encodings longer than ten bytes.
    pub fn read_varlong(&mut self) -> Result<i64, ProtocolError> {
        let mut cursor = self.read_index;
        let mut result = 0_u64;
        for shift in (0..=63).step_by(7) {
            let byte = *self.bytes.get(cursor).ok_or(ProtocolError::UnexpectedEof)?;
            if shift == 63 && (byte & 0xfe) != 0 {
                return Err(ProtocolError::VarIntTooLong);
            }
            cursor += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if (byte & 0x80) == 0 {
                self.read_index = cursor;
                return Ok(result as i64);
            }
        }
        Err(ProtocolError::VarIntTooLong)
    }

    /// Writes a UTF-8 string preceded by a VarInt byte length.
    ///
    /// Panics only if the encoded byte length cannot be represented by a protocol VarInt.
    pub fn write_string(&mut self, value: &str) {
        self.try_write_string(value)
            .expect("string length must fit a positive protocol VarInt");
    }

    /// Writes a UTF-8 string, returning an error instead of panicking for unrepresentable lengths.
    pub fn try_write_string(&mut self, value: &str) -> Result<(), ProtocolError> {
        if value.len() > i32::MAX as usize {
            return Err(ProtocolError::LengthOutOfRange {
                length: i32::MAX,
                maximum: i32::MAX as usize,
            });
        }
        self.write_varint(value.len() as i32);
        self.bytes.extend_from_slice(value.as_bytes());
        Ok(())
    }

    /// Reads a UTF-8 string with a caller-supplied maximum encoded byte length.
    pub fn read_string(&mut self, maximum_bytes: usize) -> Result<String, ProtocolError> {
        let start = self.read_index;
        let length = self.read_varint()?;
        if length < 0 || length as usize > maximum_bytes {
            self.read_index = start;
            return Err(ProtocolError::LengthOutOfRange {
                length,
                maximum: maximum_bytes,
            });
        }
        let Some(end) = self.read_index.checked_add(length as usize) else {
            self.read_index = start;
            return Err(ProtocolError::LengthOutOfRange {
                length,
                maximum: maximum_bytes,
            });
        };
        let Some(bytes) = self.bytes.get(self.read_index..end) else {
            self.read_index = start;
            return Err(ProtocolError::UnexpectedEof);
        };
        let value = match std::str::from_utf8(bytes) {
            Ok(value) => value.to_owned(),
            Err(_) => {
                self.read_index = start;
                return Err(ProtocolError::InvalidUtf8);
            }
        };
        self.read_index = end;
        Ok(value)
    }

    /// Writes an uninterpreted byte slice.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Reads exactly N bytes.
    pub fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let end = self
            .read_index
            .checked_add(N)
            .ok_or(ProtocolError::UnexpectedEof)?;
        let Some(slice) = self.bytes.get(self.read_index..end) else {
            return Err(ProtocolError::UnexpectedEof);
        };
        let mut result = [0; N];
        result.copy_from_slice(slice);
        self.read_index = end;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trips_positive_negative_and_boundary_values() {
        for value in [0, 1, 127, 128, 255, 2_147_483_647, -1, -2, i32::MIN] {
            let mut buffer = PacketBuffer::new();
            buffer.write_varint(value);
            assert_eq!(buffer.read_varint(), Ok(value));
            assert_eq!(buffer.remaining(), 0);
        }
    }

    #[test]
    fn truncated_varint_does_not_consume_bytes() {
        let mut buffer = PacketBuffer::from_bytes(vec![0x80, 0x80]);
        assert_eq!(buffer.read_varint(), Err(ProtocolError::UnexpectedEof));
        assert_eq!(buffer.read_index(), 0);
    }

    #[test]
    fn overlong_varint_is_rejected() {
        let mut buffer = PacketBuffer::from_bytes(vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x00]);
        assert_eq!(buffer.read_varint(), Err(ProtocolError::VarIntTooLong));
        assert_eq!(buffer.read_index(), 0);
    }

    #[test]
    fn strings_round_trip_and_enforce_maximum() {
        let mut buffer = PacketBuffer::new();
        buffer.write_string("Minestom-RS ✓");
        assert_eq!(buffer.read_string(64), Ok("Minestom-RS ✓".to_owned()));

        let mut too_long = PacketBuffer::new();
        too_long.write_string("longer");
        assert!(matches!(
            too_long.read_string(3),
            Err(ProtocolError::LengthOutOfRange { .. })
        ));
        assert_eq!(too_long.read_index(), 0);
    }

    #[test]
    fn rejects_varint_overflow_bits_without_consuming_input() {
        let mut int = PacketBuffer::from_bytes(vec![0xff, 0xff, 0xff, 0xff, 0x10]);
        assert_eq!(int.read_varint(), Err(ProtocolError::VarIntTooLong));
        assert_eq!(int.read_index(), 0);
        let mut long = PacketBuffer::from_bytes(vec![
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ]);
        assert_eq!(long.read_varlong(), Err(ProtocolError::VarIntTooLong));
        assert_eq!(long.read_index(), 0);
    }

    #[test]
    fn invalid_utf8_string_does_not_consume_input() {
        let mut buffer = PacketBuffer::from_bytes(vec![2, 0xff, 0xff]);
        assert_eq!(buffer.read_string(8), Err(ProtocolError::InvalidUtf8));
        assert_eq!(buffer.read_index(), 0);
    }

    #[test]
    fn uuid_and_length_prefixed_byte_arrays_round_trip() {
        let uuid = [0x12; 16];
        let bytes = [1, 2, 3, 4, 5];
        let mut buffer = PacketBuffer::new();
        buffer.write_uuid(uuid);
        buffer.write_byte_array(&bytes).unwrap();
        assert_eq!(buffer.read_uuid(), Ok(uuid));
        assert_eq!(buffer.read_byte_array(8), Ok(bytes.to_vec()));
        assert_eq!(buffer.remaining(), 0);
    }

    #[test]
    fn byte_array_rejects_oversized_and_truncated_data_without_consuming() {
        let mut oversized = PacketBuffer::new();
        oversized.write_varint(9);
        oversized.write_bytes(&[0; 9]);
        assert!(matches!(
            oversized.read_byte_array(8),
            Err(ProtocolError::LengthOutOfRange { .. })
        ));
        assert_eq!(oversized.read_index(), 0);

        let mut truncated = PacketBuffer::from_bytes(vec![4, 1, 2]);
        assert_eq!(
            truncated.read_byte_array(8),
            Err(ProtocolError::UnexpectedEof)
        );
        assert_eq!(truncated.read_index(), 0);
    }

    #[test]
    fn fixed_numbers_are_big_endian() {
        let mut buffer = PacketBuffer::new();
        buffer.write_i32(0x0102_0304);
        assert_eq!(buffer.as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(buffer.read_i32(), Ok(0x0102_0304));
    }

    #[test]
    fn unsigned_short_and_boolean_round_trip() {
        let mut buffer = PacketBuffer::new();
        buffer.write_u16(0x1234);
        buffer.write_bool(true);
        assert_eq!(buffer.as_bytes(), &[0x12, 0x34, 1]);
        assert_eq!(buffer.read_u16(), Ok(0x1234));
        assert_eq!(buffer.read_bool(), Ok(true));
    }

    #[test]
    fn varlong_round_trips_boundaries() {
        for value in [0, 1, 127, 128, i64::MAX, -1, i64::MIN] {
            let mut buffer = PacketBuffer::new();
            buffer.write_varlong(value);
            assert_eq!(buffer.read_varlong(), Ok(value));
            assert_eq!(buffer.remaining(), 0);
        }
    }
}
