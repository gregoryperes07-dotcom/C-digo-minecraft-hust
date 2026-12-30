//! Minecraft's zlib packet-compression envelope.
use crate::network::{PacketBuffer, ProtocolError};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use std::io::Write;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionConfig {
    pub threshold: usize,
    pub maximum_uncompressed_size: usize,
}
impl CompressionConfig {
    pub fn new(
        threshold: usize,
        maximum_uncompressed_size: usize,
    ) -> Result<Self, CompressionError> {
        if threshold > maximum_uncompressed_size
            || maximum_uncompressed_size == 0
            || maximum_uncompressed_size > i32::MAX as usize
        {
            return Err(CompressionError::InvalidConfiguration);
        }
        Ok(Self {
            threshold,
            maximum_uncompressed_size,
        })
    }
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
        if payload.is_empty() || payload.len() > self.maximum_uncompressed_size {
            return Err(CompressionError::LengthOutOfRange);
        }
        let mut out = PacketBuffer::new();
        if payload.len() < self.threshold {
            out.write_varint(0);
            out.write_bytes(payload);
        } else {
            out.write_varint(payload.len() as i32);
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(payload)
                .map_err(|_| CompressionError::CompressionFailed)?;
            out.write_bytes(
                &encoder
                    .finish()
                    .map_err(|_| CompressionError::CompressionFailed)?,
            );
        }
        Ok(out.as_bytes().to_vec())
    }
    pub fn decode(&self, encoded: &[u8]) -> Result<Vec<u8>, CompressionError> {
        let mut input = PacketBuffer::from_bytes(encoded.to_vec());
        let declared = input.read_varint().map_err(CompressionError::Protocol)?;
        if declared < 0 {
            return Err(CompressionError::LengthOutOfRange);
        }
        let body = &encoded[input.read_index()..];
        if declared == 0 {
            if body.is_empty() || body.len() >= self.threshold {
                return Err(CompressionError::ThresholdViolation);
            }
            if body.len() > self.maximum_uncompressed_size {
                return Err(CompressionError::LengthOutOfRange);
            }
            return Ok(body.to_vec());
        }
        let expected = declared as usize;
        if expected < self.threshold {
            return Err(CompressionError::ThresholdViolation);
        }
        if expected > self.maximum_uncompressed_size || body.is_empty() {
            return Err(CompressionError::LengthOutOfRange);
        }
        let mut decoder = Decompress::new(true);
        let mut output = vec![0_u8; expected];
        let status = decoder
            .decompress(body, &mut output, FlushDecompress::Finish)
            .map_err(|_| CompressionError::DecompressionFailed)?;
        if status != Status::StreamEnd
            || decoder.total_in() as usize != body.len()
            || decoder.total_out() as usize != expected
        {
            return Err(CompressionError::DecompressionFailed);
        }
        Ok(output)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompressionError {
    InvalidConfiguration,
    LengthOutOfRange,
    ThresholdViolation,
    CompressionFailed,
    DecompressionFailed,
    Protocol(ProtocolError),
}
impl std::fmt::Display for CompressionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CompressionError {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compresses_large_and_passes_small_payloads() {
        let c = CompressionConfig::new(32, 4096).unwrap();
        for bytes in [b"short packet".to_vec(), vec![b'A'; 1024]] {
            let encoded = c.encode(&bytes).unwrap();
            assert_eq!(c.decode(&encoded).unwrap(), bytes);
        }
    }
    #[test]
    fn rejects_threshold_and_size_violations() {
        let c = CompressionConfig::new(64, 4096).unwrap();
        let mut small = PacketBuffer::new();
        small.write_varint(12);
        small.write_bytes(&[1, 2, 3]);
        assert_eq!(
            c.decode(small.as_bytes()),
            Err(CompressionError::ThresholdViolation)
        );
        let mut large = PacketBuffer::new();
        large.write_varint(4097);
        large.write_bytes(&[1]);
        assert_eq!(
            c.decode(large.as_bytes()),
            Err(CompressionError::LengthOutOfRange)
        );
        let zero_threshold = CompressionConfig::new(0, 100).unwrap();
        let bytes = zero_threshold.encode(b"always compressed").unwrap();
        assert_eq!(zero_threshold.decode(&bytes).unwrap(), b"always compressed");
    }
    #[test]
    fn rejects_truncated_and_trailing_zlib_streams() {
        let c = CompressionConfig::new(8, 1024).unwrap();
        let encoded = c.encode(b"this is a longer payload").unwrap();
        let mut truncated = encoded.clone();
        truncated.pop();
        assert_eq!(
            c.decode(&truncated),
            Err(CompressionError::DecompressionFailed)
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            c.decode(&trailing),
            Err(CompressionError::DecompressionFailed)
        );
    }
}
