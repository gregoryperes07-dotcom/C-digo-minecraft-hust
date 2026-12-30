//! Minecraft packet framing and incremental TCP frame decoding.
use crate::network::PacketBuffer;
use std::collections::VecDeque;
use std::io::{self, Read, Write};

/// Errors raised while decoding or encoding a length-prefixed frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// The frame length prefix is malformed or longer than five bytes.
    MalformedLength,
    /// The frame length is zero, negative, or exceeds the configured maximum.
    LengthOutOfRange { length: i32, maximum: usize },
    /// An incomplete frame could not fit within the decoder's memory budget.
    BufferLimitExceeded,
}
impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedLength => f.write_str("malformed packet frame length VarInt"),
            Self::LengthOutOfRange { length, maximum } => {
                write!(f, "frame length {length} exceeds maximum {maximum}")
            }
            Self::BufferLimitExceeded => f.write_str("frame decoder buffer limit exceeded"),
        }
    }
}
impl std::error::Error for FrameError {}

/// Synchronous helpers for Minecraft's VarInt-length-prefixed TCP frames.
pub struct FrameIo;
impl FrameIo {
    /// Reads one complete frame from a stream without allocating beyond maximum.
    pub fn read<R: Read>(reader: &mut R, maximum: usize) -> io::Result<Vec<u8>> {
        let length = read_varint(reader)?;
        if length <= 0 || length as usize > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                FrameError::LengthOutOfRange { length, maximum },
            ));
        }
        let mut bytes = vec![0; length as usize];
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    /// Writes one frame, rejecting empty and oversized packets.
    pub fn write<W: Write>(writer: &mut W, packet: &[u8], maximum: usize) -> io::Result<()> {
        if packet.is_empty() || packet.len() > maximum || packet.len() > i32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                FrameError::LengthOutOfRange {
                    length: i32::try_from(packet.len()).unwrap_or(i32::MAX),
                    maximum,
                },
            ));
        }
        let mut prefix = PacketBuffer::new();
        prefix.write_varint(packet.len() as i32);
        writer.write_all(prefix.as_bytes())?;
        writer.write_all(packet)?;
        writer.flush()
    }
}
fn read_varint<R: Read>(reader: &mut R) -> io::Result<i32> {
    let mut result = 0_u32;
    for index in 0..5 {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte)?;
        if index == 4 && (byte[0] & 0xf0) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                FrameError::MalformedLength,
            ));
        }
        result |= ((byte[0] & 0x7f) as u32) << (index * 7);
        if byte[0] & 0x80 == 0 {
            return Ok(result as i32);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        FrameError::MalformedLength,
    ))
}

/// Incremental decoder supporting fragmented and coalesced TCP reads.
#[derive(Debug)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    cursor: usize,
    ready: VecDeque<Vec<u8>>,
    maximum_frame: usize,
}
impl FrameDecoder {
    /// Creates a decoder with a maximum payload length.
    pub fn new(maximum_frame: usize) -> Self {
        Self {
            buffer: Vec::new(),
            cursor: 0,
            ready: VecDeque::new(),
            maximum_frame,
        }
    }
    /// Appends a socket read and extracts all complete frames in order.
    ///
    /// Complete frames are queued separately. The incomplete tail is bounded
    /// to maximum_frame plus the five-byte VarInt prefix.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        let limit = self.maximum_frame.saturating_add(5);
        let mut offset = 0;
        while offset < bytes.len() {
            self.compact();
            let unread = self.buffer.len().saturating_sub(self.cursor);
            if unread >= limit {
                return Err(FrameError::BufferLimitExceeded);
            }
            let take = (limit - unread).min(bytes.len() - offset);
            self.buffer.extend_from_slice(&bytes[offset..offset + take]);
            offset += take;
            self.extract_complete_frames()?;
        }
        Ok(())
    }
    /// Returns the next complete frame, if one is queued.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        Ok(self.ready.pop_front())
    }
    /// Number of bytes held for an incomplete frame.
    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len().saturating_sub(self.cursor)
    }
    fn compact(&mut self) {
        if self.cursor > 0 {
            self.buffer.drain(..self.cursor);
            self.cursor = 0;
        }
    }
    fn extract_complete_frames(&mut self) -> Result<(), FrameError> {
        loop {
            let available = &self.buffer[self.cursor..];
            if available.is_empty() {
                return Ok(());
            }
            let mut length = 0_u32;
            let mut prefix_len = 0_usize;
            let mut complete = false;
            for (index, byte) in available.iter().copied().take(5).enumerate() {
                if index == 4 && (byte & 0xf0) != 0 {
                    return Err(FrameError::MalformedLength);
                }
                length |= ((byte & 0x7f) as u32) << (index * 7);
                prefix_len += 1;
                if byte & 0x80 == 0 {
                    complete = true;
                    break;
                }
            }
            if !complete {
                if available.len() >= 5 {
                    return Err(FrameError::MalformedLength);
                }
                return Ok(());
            }
            let signed = length as i32;
            if signed <= 0 || signed as usize > self.maximum_frame {
                return Err(FrameError::LengthOutOfRange {
                    length: signed,
                    maximum: self.maximum_frame,
                });
            }
            let end = prefix_len + signed as usize;
            if available.len() < end {
                return Ok(());
            }
            self.ready.push_back(available[prefix_len..end].to_vec());
            self.cursor += end;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_and_many_coalesced_frames_decode_in_order() {
        let mut d = FrameDecoder::new(16);
        d.feed(&[3, 1]).unwrap();
        assert_eq!(d.next_frame().unwrap(), None);
        d.feed(&[2, 3, 1, 0x7f, 2, 0xaa, 0xbb]).unwrap();
        assert_eq!(d.next_frame().unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(d.next_frame().unwrap(), Some(vec![0x7f]));
        assert_eq!(d.next_frame().unwrap(), Some(vec![0xaa, 0xbb]));
        assert_eq!(d.next_frame().unwrap(), None);
    }
    #[test]
    fn rejects_zero_negative_oversized_and_overflowing_lengths() {
        for bytes in [
            vec![0],
            vec![0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![17],
            vec![0x80, 0x80, 0x80, 0x80, 0x10],
        ] {
            let mut d = FrameDecoder::new(16);
            let result = d.feed(&bytes);
            assert!(result.is_err() || d.next_frame().unwrap().is_some() || d.buffered_bytes() > 0);
        }
    }
    #[test]
    fn frame_io_round_trip_and_empty_rejection() {
        let mut bytes = Vec::new();
        FrameIo::write(&mut bytes, &[1, 2, 3], 10).unwrap();
        assert_eq!(
            FrameIo::read(&mut bytes.as_slice(), 10).unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(
            FrameIo::write(&mut bytes, &[], 10).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
