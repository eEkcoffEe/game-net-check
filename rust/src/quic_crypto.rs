//! Reassembly of QUIC CRYPTO frames into a contiguous stream.
//!
//! TLS ClientHello may be split across multiple UDP packets, so CRYPTO
//! frames must be reassembled by offset before SNI extraction.

use crate::quic::CryptoFrame;

const MAX_BUFFER_SIZE: usize = 64 * 1024; // 64 KiB

#[derive(Debug, Clone)]
pub struct ReassemblyError(&'static str);

impl core::fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ReassemblyError {}

/// Reassembles QUIC CRYPTO frames by offset into a contiguous buffer.
/// Supports out-of-order and duplicate frames, rejects conflicting overlaps.
pub struct CryptoReassembler {
    buffer: Vec<u8>,
    written: Vec<bool>,
    end_offset: usize,
}

impl CryptoReassembler {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            written: Vec::new(),
            end_offset: 0,
        }
    }

    /// Adds a CRYPTO frame. Returns Ok(()) on success, Err on conflict or overflow.
    pub fn add_frame(&mut self, frame: &CryptoFrame) -> Result<(), ReassemblyError> {
        let offset = usize::try_from(frame.offset)
            .map_err(|_| ReassemblyError("offset exceeds supported size"))?;
        let length = usize::try_from(frame.length)
            .map_err(|_| ReassemblyError("length exceeds supported size"))?;

        if frame.data.len() != length {
            return Err(ReassemblyError("frame data length mismatch"));
        }

        let end = offset
            .checked_add(length)
            .ok_or(ReassemblyError("offset overflow"))?;

        if end > MAX_BUFFER_SIZE {
            return Err(ReassemblyError("buffer size exceeded"));
        }

        // Extend buffer and written tracking if needed
        if end > self.buffer.len() {
            self.buffer.resize(end, 0);
            self.written.resize(end, false);
        }

        // Check for conflicts with existing written data
        for i in offset..end {
            if self.written[i] && self.buffer[i] != frame.data[i - offset] {
                return Err(ReassemblyError("conflicting data in overlap"));
            }
        }

        // Copy frame data and mark as written
        self.buffer[offset..end].copy_from_slice(&frame.data);
        for i in offset..end {
            self.written[i] = true;
        }
        self.end_offset = self.end_offset.max(end);

        Ok(())
    }

    /// Returns the reassembled buffer if complete from offset 0, or None if incomplete.
    pub fn as_complete_stream(&self) -> Option<&[u8]> {
        if !self.is_complete() {
            return None;
        }
        Some(&self.buffer[..self.end_offset])
    }

    /// Returns true if the buffer starts from offset 0 and is contiguous (all bytes written).
    pub fn is_complete(&self) -> bool {
        if self.buffer.is_empty() {
            return false;
        }
        // Check that all bytes from 0 to end_offset are written
        (0..self.end_offset).all(|i| self.written[i])
    }
}

impl Default for CryptoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_frame() {
        let mut reassembler = CryptoReassembler::new();
        let frame = CryptoFrame {
            offset: 0,
            length: 5,
            data: vec![1, 2, 3, 4, 5],
        };
        assert!(reassembler.add_frame(&frame).is_ok());
        assert_eq!(reassembler.as_complete_stream(), Some(&[1, 2, 3, 4, 5][..]));
    }

    #[test]
    fn test_out_of_order_frames() {
        let mut reassembler = CryptoReassembler::new();
        let frame1 = CryptoFrame {
            offset: 5,
            length: 5,
            data: vec![6, 7, 8, 9, 10],
        };
        let frame2 = CryptoFrame {
            offset: 0,
            length: 5,
            data: vec![1, 2, 3, 4, 5],
        };
        assert!(reassembler.add_frame(&frame1).is_ok());
        assert!(reassembler.add_frame(&frame2).is_ok());
        assert_eq!(
            reassembler.as_complete_stream(),
            Some(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10][..])
        );
    }

    #[test]
    fn test_duplicate_frame() {
        let mut reassembler = CryptoReassembler::new();
        let frame = CryptoFrame {
            offset: 0,
            length: 5,
            data: vec![1, 2, 3, 4, 5],
        };
        assert!(reassembler.add_frame(&frame).is_ok());
        assert!(reassembler.add_frame(&frame).is_ok());
        assert_eq!(reassembler.as_complete_stream(), Some(&[1, 2, 3, 4, 5][..]));
    }

    #[test]
    fn test_conflicting_overlap() {
        let mut reassembler = CryptoReassembler::new();
        let frame1 = CryptoFrame {
            offset: 0,
            length: 5,
            data: vec![1, 2, 3, 4, 5],
        };
        let frame2 = CryptoFrame {
            offset: 3,
            length: 5,
            data: vec![9, 9, 4, 5, 6], // Conflict at offset 3
        };
        assert!(reassembler.add_frame(&frame1).is_ok());
        assert!(reassembler.add_frame(&frame2).is_err());
    }

    #[test]
    fn test_buffer_overflow() {
        let mut reassembler = CryptoReassembler::new();
        let frame = CryptoFrame {
            offset: 0,
            length: (MAX_BUFFER_SIZE + 1) as u64,
            data: vec![0; MAX_BUFFER_SIZE + 1],
        };
        assert!(reassembler.add_frame(&frame).is_err());
    }

    #[test]
    fn test_incomplete_buffer() {
        let mut reassembler = CryptoReassembler::new();
        let frame = CryptoFrame {
            offset: 5,
            length: 5,
            data: vec![1, 2, 3, 4, 5],
        };
        assert!(reassembler.add_frame(&frame).is_ok());
        assert_eq!(reassembler.as_complete_stream(), None);
        assert!(!reassembler.is_complete());
    }

    #[test]
    fn test_rfc9001_sni_extraction() {
        use crate::quic::parse_client_initial;
        use crate::tls_sni::extract_sni_from_handshake;

        fn hex(bytes: &str) -> Vec<u8> {
            (0..bytes.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&bytes[index..index + 2], 16).unwrap())
                .collect()
        }

        let packet_hex = include_str!("../tests/quic/rfc9001-client-initial.hex");
        let packet = hex(packet_hex.trim());
        let parsed = parse_client_initial(&packet, None).unwrap();

        let mut reassembler = CryptoReassembler::new();
        for frame in &parsed.crypto_frames {
            assert!(reassembler.add_frame(frame).is_ok());
        }

        let stream = reassembler.as_complete_stream();
        assert!(stream.is_some());

        // Extract SNI from the reassembled handshake
        let sni_names = extract_sni_from_handshake(stream.unwrap());
        // RFC 9001 A.2 uses "example.com" as SNI
        assert!(sni_names.contains(&"example.com".to_string()));
    }

    #[test]
    fn test_rfc9369_sni_extraction() {
        use crate::quic::parse_client_initial;
        use crate::tls_sni::extract_sni_from_handshake;

        fn hex(bytes: &str) -> Vec<u8> {
            (0..bytes.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&bytes[index..index + 2], 16).unwrap())
                .collect()
        }

        let packet_hex = include_str!("../tests/quic/rfc9369-client-initial.hex");
        let packet = hex(packet_hex.trim());
        let parsed = parse_client_initial(&packet, None).unwrap();

        let mut reassembler = CryptoReassembler::new();
        for frame in &parsed.crypto_frames {
            assert!(reassembler.add_frame(frame).is_ok());
        }

        let stream = reassembler.as_complete_stream();
        assert!(stream.is_some());

        // Extract SNI from the reassembled handshake
        let sni_names = extract_sni_from_handshake(stream.unwrap());
        // RFC 9369 A.2 uses "example.com" as SNI
        assert!(sni_names.contains(&"example.com".to_string()));
    }

    #[test]
    fn test_multi_fragment_reassembly() {
        // Simulate ClientHello split across multiple frames
        let mut reassembler = CryptoReassembler::new();

        // Fragment 1: bytes 0-99
        let frame1 = CryptoFrame {
            offset: 0,
            length: 100,
            data: vec![0; 100],
        };
        assert!(reassembler.add_frame(&frame1).is_ok());

        // Fragment 2: bytes 100-199
        let frame2 = CryptoFrame {
            offset: 100,
            length: 100,
            data: vec![1; 100],
        };
        assert!(reassembler.add_frame(&frame2).is_ok());

        let stream = reassembler.as_complete_stream();
        assert!(stream.is_some());
        assert_eq!(stream.unwrap().len(), 200);
    }

    #[test]
    fn test_reverse_fragment_order() {
        let mut reassembler = CryptoReassembler::new();

        // Add fragments in reverse order
        let frame3 = CryptoFrame {
            offset: 200,
            length: 50,
            data: vec![2; 50],
        };
        let frame2 = CryptoFrame {
            offset: 100,
            length: 100,
            data: vec![1; 100],
        };
        let frame1 = CryptoFrame {
            offset: 0,
            length: 100,
            data: vec![0; 100],
        };

        assert!(reassembler.add_frame(&frame3).is_ok());
        assert!(reassembler.add_frame(&frame2).is_ok());
        assert!(reassembler.add_frame(&frame1).is_ok());

        let stream = reassembler.as_complete_stream();
        assert!(stream.is_some());
        assert_eq!(stream.unwrap().len(), 250);
    }

    #[test]
    fn test_duplicate_fragment_handling() {
        let mut reassembler = CryptoReassembler::new();

        let frame = CryptoFrame {
            offset: 0,
            length: 10,
            data: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        };

        // Add same frame twice
        assert!(reassembler.add_frame(&frame).is_ok());
        assert!(reassembler.add_frame(&frame).is_ok());

        let stream = reassembler.as_complete_stream();
        assert_eq!(stream.unwrap().len(), 10);
    }

    #[test]
    fn test_conflicting_fragment_rejection() {
        let mut reassembler = CryptoReassembler::new();

        let frame1 = CryptoFrame {
            offset: 0,
            length: 10,
            data: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        };
        let frame2 = CryptoFrame {
            offset: 5,
            length: 10,
            data: vec![99, 99, 6, 7, 8, 9, 10, 11, 12, 13], // Conflict at offset 5-9
        };

        assert!(reassembler.add_frame(&frame1).is_ok());
        assert!(reassembler.add_frame(&frame2).is_err());
    }

    #[test]
    fn test_buffer_size_limit() {
        let mut reassembler = CryptoReassembler::new();

        // Try to add frame that exceeds 64 KiB limit
        let frame = CryptoFrame {
            offset: 0,
            length: (64 * 1024 + 1) as u64,
            data: vec![0; 64 * 1024 + 1],
        };

        assert!(reassembler.add_frame(&frame).is_err());
    }

    #[test]
    fn test_incomplete_clienthello_no_sni() {
        use crate::tls_sni::extract_sni_from_handshake;

        // Incomplete handshake data should return empty
        let incomplete = vec![0, 0, 0, 50]; // Claim length 50 but only have 4 bytes
        let result = extract_sni_from_handshake(&incomplete);
        assert!(result.is_empty());
    }
}
