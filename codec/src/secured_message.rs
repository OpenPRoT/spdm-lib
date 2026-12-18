// Copyright 2025
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Secured SPDM message framing (DSP0277 1.1.1 section 4.1).
//!
//! Wire layout:
//! ```text
//! [ session_id(4) | sequence_number(S) | length(2) | encrypted_data(N) | tag(16) ]
//! ```
//!
//! Plaintext inside `encrypted_data`:
//! ```text
//! [ app_data_length(2) | app_data(M) | random_data(R) ]
//! ```
//!
//! AAD = `session_id(4) || sequence_number(S) || length(2)`.
//!
//! The transport binding sets `S` and what `app_data` holds before the SPDM
//! message; see [`SecuredMessageBinding`].

use spdm_traits::SecuredMessageBinding;

use crate::WireError;

/// AES-256-GCM authentication tag size.
pub const AES_256_GCM_TAG_SIZE: usize = 16;

/// Size of the Application Data Length field at the start of the plaintext.
pub const APP_DATA_LENGTH_SIZE: usize = 2;

const SESSION_ID_SIZE: usize = 4;
const LENGTH_SIZE: usize = 2;

/// Size of the clear-text header (session ID, sequence number and length)
/// of a secured message under `binding`. The header is also the AAD.
pub const fn secured_message_header_size(binding: SecuredMessageBinding) -> usize {
    SESSION_ID_SIZE + binding.sequence_number_size() + LENGTH_SIZE
}

/// The bytes that a secured message under `binding` adds to the SPDM message
/// it carries, without random data: the header, the application data length,
/// the binding's application data header and the AES-256-GCM tag.
pub const fn secured_message_overhead(binding: SecuredMessageBinding) -> usize {
    secured_message_header_size(binding)
        + APP_DATA_LENGTH_SIZE
        + binding.app_data_header().len()
        + AES_256_GCM_TAG_SIZE
}

/// The low-order bytes of `sequence_number` that a secured message under
/// `binding` carries, as [`SecuredMessageHeader::decode`] returns them.
pub const fn partial_sequence_number(sequence_number: u64, binding: SecuredMessageBinding) -> u64 {
    match binding {
        SecuredMessageBinding::Mctp => sequence_number & 0xFFFF,
        SecuredMessageBinding::PciDoe => 0,
    }
}

/// The clear-text header of a secured message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SecuredMessageHeader {
    /// The session ID.
    pub session_id: u32,
    /// The sequence number field. When decoded, it holds the bytes the
    /// message carries, zero-extended. When encoded, only its low-order
    /// bytes are written.
    pub sequence_number: u64,
    /// The length of the encrypted data and the tag.
    pub length: u16,
}

impl SecuredMessageHeader {
    /// Decodes the header at the start of `buf` under `binding`.
    ///
    /// Returns the header and the bytes after it. Does not check `length`
    /// against the bytes after the header.
    pub fn decode(buf: &[u8], binding: SecuredMessageBinding) -> Result<(Self, &[u8]), WireError> {
        let (session_id, rest) = buf
            .split_first_chunk::<SESSION_ID_SIZE>()
            .ok_or(WireError)?;
        let (sequence, rest) = rest
            .split_at_checked(binding.sequence_number_size())
            .ok_or(WireError)?;
        let (length, rest) = rest.split_first_chunk::<LENGTH_SIZE>().ok_or(WireError)?;
        let mut sequence_number = [0u8; 8];
        for (dst, src) in sequence_number.iter_mut().zip(sequence) {
            *dst = *src;
        }
        Ok((
            Self {
                session_id: u32::from_le_bytes(*session_id),
                sequence_number: u64::from_le_bytes(sequence_number),
                length: u16::from_le_bytes(*length),
            },
            rest,
        ))
    }

    /// Encodes the header into the start of `out` under `binding`.
    ///
    /// Returns the number of bytes written. Leaves `out` unchanged if it is
    /// shorter than the header.
    pub fn encode(
        &self,
        binding: SecuredMessageBinding,
        out: &mut [u8],
    ) -> Result<usize, WireError> {
        let size = secured_message_header_size(binding);
        let header = out.get_mut(..size).ok_or(WireError)?;
        let (session_id, rest) = header
            .split_first_chunk_mut::<SESSION_ID_SIZE>()
            .ok_or(WireError)?;
        let (sequence, length) = rest
            .split_at_mut_checked(binding.sequence_number_size())
            .ok_or(WireError)?;
        let length = length.first_chunk_mut::<LENGTH_SIZE>().ok_or(WireError)?;
        *session_id = self.session_id.to_le_bytes();
        for (dst, src) in sequence.iter_mut().zip(self.sequence_number.to_le_bytes()) {
            *dst = src;
        }
        *length = self.length.to_le_bytes();
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: SecuredMessageHeader = SecuredMessageHeader {
        session_id: 0x1234_5678,
        sequence_number: 0x0102_0304_0506_0708,
        length: 28,
    };

    #[test]
    fn encode_without_sequence_number() {
        let mut out = [0u8; 6];
        assert_eq!(
            HEADER.encode(SecuredMessageBinding::PciDoe, &mut out),
            Ok(6)
        );
        assert_eq!(out, [0x78, 0x56, 0x34, 0x12, 0x1C, 0x00]);
    }

    #[test]
    fn encode_with_mctp_sequence_number() {
        let mut out = [0xAAu8; 10];
        assert_eq!(HEADER.encode(SecuredMessageBinding::Mctp, &mut out), Ok(8));
        // Session ID, the low two bytes of the sequence number, then length;
        // the bytes after the header are untouched.
        assert_eq!(
            out,
            [0x78, 0x56, 0x34, 0x12, 0x08, 0x07, 0x1C, 0x00, 0xAA, 0xAA]
        );
    }

    #[test]
    fn decode_mctp_header_returns_partial_sequence_number_and_rest() {
        let bytes = [0x78, 0x56, 0x34, 0x12, 0x08, 0x07, 0x1C, 0x00, 0xEE];
        let (hdr, rest) =
            SecuredMessageHeader::decode(&bytes, SecuredMessageBinding::Mctp).unwrap();
        assert_eq!(hdr.session_id, 0x1234_5678);
        assert_eq!(hdr.sequence_number, 0x0708);
        assert_eq!(hdr.length, 28);
        assert_eq!(rest, &[0xEE]);
    }

    #[test]
    fn partial_sequence_number_keeps_low_bytes() {
        let n = 0x0102_0304_0506_0708;
        assert_eq!(partial_sequence_number(n, SecuredMessageBinding::PciDoe), 0);
        assert_eq!(
            partial_sequence_number(n, SecuredMessageBinding::Mctp),
            0x0708
        );
    }

    #[test]
    fn decode_rejects_short_header() {
        for binding in [SecuredMessageBinding::PciDoe, SecuredMessageBinding::Mctp] {
            let size = secured_message_header_size(binding);
            for len in 0..size {
                assert!(
                    SecuredMessageHeader::decode(&[0u8; 14][..len], binding).is_err(),
                    "len {len}"
                );
            }
        }
    }

    #[test]
    fn encode_to_short_buffer_leaves_it_unchanged() {
        for len in 0..8 {
            let mut out = [0xAAu8; 8];
            assert!(
                HEADER
                    .encode(SecuredMessageBinding::Mctp, &mut out[..len])
                    .is_err(),
                "len {len}"
            );
            assert_eq!(out, [0xAA; 8], "len {len}");
        }
    }
}
