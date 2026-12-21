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

//! Platform Abstraction Layer (PAL) for the SPDM stack.
//!
//! This module defines the [`SpdmPal`] trait, which acts as the top-level
//! abstraction that platform-specific implementations must satisfy. It
//! composes the required transport capabilities (via [`SpdmIoTransport`])
//! into a single trait bound, making it the primary integration point for
//! platform or transport implementations.

use super::*;

/// Top-level Platform Abstraction Layer trait for the SPDM stack.
///
/// Implementors of this trait provide a complete platform binding for the
/// SPDM stack: per-I/O allocation, transport I/O, hashing, random-number generation, certificate
/// access, measurement retrieval, persistent large-message storage for
/// chunking, and secure-session cryptographic operations.
pub trait SpdmPal:
    SpdmPalAlloc
    + SpdmPalIoTransport
    + SpdmPalHash
    + SpdmPalRng
    + SpdmPalCertStore
    + SpdmPalMeasurements
    + SpdmPalSessionCrypto
{
    /// Endpoint-wide maximum logical SPDM request this responder accepts.
    ///
    /// Advertised as `MaxSPDMmsgSize`, raised to the `DataTransferSize` if it
    /// is smaller and capped at `u32::MAX`. This is the maximum across buffered
    /// and streamed request paths.
    fn max_inbound_spdm_request_size(&self) -> usize {
        self.large_buffered_msg_capacity().max(self.mtu())
    }

    /// Fill `out` with random bytes from the platform RNG.
    fn generate_nonce(&self, io: &Self::Io<'_>, out: &mut [u8]) -> PalResult<()>;
}
