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

//! SPDM I/O abstractions for transport-layer message exchange.
//!
//! This module defines the core traits and types used to send and receive
//! SPDM messages over a transport layer. It distinguishes between plain
//! SPDM messages and secured (encrypted/authenticated) messages, and
//! provides a transport abstraction that implementations can use to
//! integrate with different underlying communication mechanisms.

use super::*;

/// Describes the kind of SPDM message being transported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpdmPalIoKind {
    /// A plain, unsecured SPDM message.
    Message,
    /// An SPDM secured message (encrypted and/or authenticated).
    SecuredMessage,
}

/// How a transport binding frames SPDM secured messages (DSP0277 1.1.1
/// section 4.1).
///
/// DSP0277 leaves two parts of a secured message to the binding: how many
/// bytes of the sequence number each message carries, and what comes
/// before the SPDM message in the application data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecuredMessageBinding {
    /// Secured messages over MCTP (DSP0276 1.1.1 section 5): a 2-byte
    /// sequence number, and application data that starts with the MCTP
    /// message type of SPDM (0x05, DSP0275 1.0.2 section 4.5.1).
    Mctp,
    /// Secured messages over PCIe DOE: no sequence number, and application
    /// data that is the SPDM message alone.
    PciDoe,
}

impl SecuredMessageBinding {
    /// The number of low-order bytes of the sequence number, little-endian,
    /// that each secured message carries after the session ID.
    pub const fn sequence_number_size(self) -> usize {
        match self {
            Self::Mctp => 2,
            Self::PciDoe => 0,
        }
    }

    /// The bytes that come before the SPDM message in the application data.
    pub const fn app_data_header(self) -> &'static [u8] {
        match self {
            Self::Mctp => &[0x05],
            Self::PciDoe => &[],
        }
    }
}

/// Represents a single received SPDM request and its associated metadata.
///
/// Implementors provide access to the message kind and the raw request payload.
pub trait SpdmPalIo {
    /// Returns the kind of SPDM message this I/O object carries.
    ///
    /// # Returns
    ///
    /// An [`SpdmPalIoKind`] indicating whether this is a plain or secured message.
    fn kind(&self) -> SpdmPalIoKind;

    /// Returns the raw bytes of the SPDM request payload.
    ///
    /// # Returns
    ///
    /// A byte slice containing the request data.
    fn request(&self) -> &[u8];
}

/// A quantity of milliseconds used by the HEARTBEAT liveness watchdog for
/// the monotonic clock reading. Wrapping the raw count in a newtype keeps the
/// unit in the type signature so it can't be confused with an unrelated
/// integer. `u64`-backed so per-session deadlines don't overflow at
/// seconds-scale heartbeat periods.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Milliseconds(pub u64);

/// Transport-layer abstraction for SPDM request/response exchange.
///
/// Implementations of this trait handle the mechanics of receiving SPDM
/// requests from a remote endpoint and sending back responses over a
/// specific transport (e.g., MCTP, PCIe DOE, etc.).
pub trait SpdmPalIoTransport {
    /// The concrete I/O type returned when a request is received.
    ///
    /// Must implement [`SpdmPalIo`] and is parameterized by the lifetime of
    /// the borrow on `self`, allowing the I/O object to reference
    /// transport-internal buffers.
    type Io<'a>: SpdmPalIo
    where
        Self: 'a;

    /// Indicates whether this transport supports secured SPDM messages.
    fn secure_message_supported(&self) -> bool;

    /// How this transport frames secured SPDM messages. The stack uses it
    /// only when [`Self::secure_message_supported`] returns `true`, and reads
    /// it for each request and each response, so it must return the same
    /// binding on every call.
    fn secured_message_binding(&self) -> SecuredMessageBinding;

    /// Number of transport-framing header bytes the responder must
    /// reserve at the start of each send buffer. Handlers should
    /// allocate `header_size() + spdm_payload_len` bytes, write the
    /// SPDM payload at offset `header_size()`, and pass the full
    /// `&mut [u8]` to [`Self::send_response`]; the transport fills
    /// `buf[0..header_size()]` in place.
    fn header_size(&self) -> usize;

    /// Required length-alignment for outbound message buffers.
    ///
    /// The response builder rounds up allocations to this multiple
    /// so the transport receives a correctly-sized buffer.
    /// DOE returns 4 (DWORD). Defaults to 1 (no padding).
    fn send_len_alignment(&self) -> usize {
        1
    }

    /// Current value of a free-running monotonic millisecond clock.
    ///
    /// Used by the SPDM stack to compute and check per-session deadlines: the
    /// KEY_EXCHANGE handshake timeout and the HEARTBEAT liveness watchdog.
    /// Required: a clock that never advances lets an abandoned KEY_EXCHANGE
    /// hold its session slot indefinitely.
    fn now(&self) -> Milliseconds;

    /// Maximum payload the underlying transport will carry in a single
    /// message, excluding [`Self::header_size`] framing.
    ///
    /// Outside a session, the SPDM stack sends SPDM messages of up to this
    /// size without chunks. In a session, the limit is this size less the
    /// bytes that a secured message adds to its SPDM message. When it
    /// advertises sessions, the stack sets `DataTransferSize` in
    /// `CAPABILITIES` to the limit in a session, because the requester sends
    /// requests of up to that size in or out of a session.
    fn mtu(&self) -> usize;

    /// Blocks until the next SPDM request is received from the remote endpoint.
    ///
    /// # Returns
    ///
    /// * `Ok(Io)` — An I/O handle containing the received request. The handle
    ///   borrows from `self` and provides access to the request payload and kind.
    /// * `Err(PalErrorCode)` — A transport-level error if the receive failed.
    ///   Blocks until the next SPDM request is received from the remote endpoint.
    ///
    /// Takes `&self` rather than `&mut self` so subsequent
    /// [`Self::send_response`] and allocator calls can coexist with
    /// the returned [`Self::Io`] borrow. Implementations must provide
    /// their own interior mutability (e.g., `UnsafeCell`) for any
    /// transport-internal mutable state.
    ///
    /// # Returns
    ///
    /// * `Ok(Io)` — An I/O handle containing the received request. The
    ///   handle borrows from `self` and provides access to the request
    ///   payload and kind.
    /// * `Err(PalErrorCode)` — A transport-level error if the receive
    ///   failed.
    fn recv_request(&self) -> PalResult<Self::Io<'_>>;

    /// Sends an SPDM response back to the remote endpoint.
    ///
    /// `msg[0..header_size()]` is reserved for the transport's
    /// framing header (filled by the implementation in place);
    /// `msg[header_size()..]` must contain the SPDM payload written
    /// by the caller. The whole `&mut [u8]` is forwarded to the
    /// underlying transport without any extra copies.
    fn send_response(
        &self,
        io: &Self::Io<'_>,
        kind: SpdmPalIoKind,
        msg: &mut [u8],
    ) -> PalResult<()>;
}
