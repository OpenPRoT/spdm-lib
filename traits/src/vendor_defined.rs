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

//! VENDOR_DEFINED extension points implemented by platform/user code.

use super::*;

/// Decoded VENDOR_DEFINED registry identity used to select a responder.
pub struct VdmRegistry<'a> {
    /// Standards body registry value decoded from the SPDM envelope.
    pub standard_id: u16,
    /// Vendor ID bytes decoded from the SPDM envelope.
    pub vendor_id: &'a [u8],
    /// True when the transport delivered this request as a secured message.
    pub secure_session: bool,
}

/// Outcome of a handled VDM request: which response buffer was written.
pub enum VdmResponse {
    /// Wrote N payload bytes into [`VdmResponseBuffer::inline`] (fits one frame).
    Inline(usize),
    /// Wrote N payload bytes into [`VdmResponseBuffer::large`] (sent via chunking).
    Large(usize),
}

/// Response buffers and scratch allocator provided to a VDM handler.
pub struct VdmResponseBuffer<'a, Alloc: SpdmPalAlloc, Io: SpdmPalIo> {
    /// Per-request payload buffer sized to fit a single transport frame.
    pub inline: &'a mut [u8],
    /// Buffer for responses that do not fit `inline`; when the handler returns
    /// [`VdmResponse::Large`], the stack transmits these bytes via chunking.
    /// Empty when chunking is unavailable or the backend indicates this request
    /// cannot produce a large response.
    ///
    /// The backing storage is chosen by the stack and may be the persistent
    /// large-message store directly, so handlers must only write the returned
    /// byte count and must not assume this is disposable scratch.
    pub large: &'a mut [u8],
    /// Allocator for per-request VDM working scratch (e.g. staging a mailbox call).
    pub alloc: &'a Alloc,
    /// I/O handle associated with the current request; scopes allocator usage.
    pub io: &'a Io,
}

impl<'a, Alloc: SpdmPalAlloc, Io: SpdmPalIo> VdmResponseBuffer<'a, Alloc, Io> {
    /// Returns the request-scoped scratch allocator for platform hooks.
    pub fn scratch(&self) -> &'a Alloc {
        self.alloc
    }
}

/// Static-dispatch VDM backend used by the spdm-lib dispatcher.
pub trait SpdmVdmBackend {
    /// True when this backend can emit a response that does not fit the inline
    /// transport frame and must use [`VdmResponseBuffer::large`]. Backends should
    /// keep this `false` unless at least one response can overflow one SPDM frame
    /// and should still choose [`VdmResponse::Inline`] whenever the actual
    /// response fits inline.
    const USES_LARGE_RESPONSE: bool = false;

    /// Maximum VDM payload bytes this backend needs for any large response.
    ///
    /// The stack still caps this by the negotiated maximum SPDM message size and
    /// PAL large-message capacity, but this backend-specific bound avoids
    /// reserving a worst-case SPDM-sized scratch buffer for small vendor command
    /// sets.
    const LARGE_RESPONSE_CAPACITY: usize = usize::MAX;

    /// Returns the large-response capacity needed for this request.
    ///
    /// Backends that can cheaply identify only some large-capable requests should
    /// override this to avoid reserving the persistent large-message buffer for
    /// requests that will stay inline.
    fn large_response_capacity(&self, _req: &[u8]) -> usize {
        if Self::USES_LARGE_RESPONSE {
            Self::LARGE_RESPONSE_CAPACITY
        } else {
            0
        }
    }

    /// True when [`SpdmVdmBackend::start_vdm_stream`] can return `Ok(true)`.
    /// Without it, and without the stack's `generic-large-request` and
    /// `set-certificate` features, the stack accepts no chunked request and
    /// advertises a `MaxSPDMmsgSize` equal to its `DataTransferSize`.
    const STREAMS_LARGE_REQUEST: bool = false;

    /// Returns true when this backend owns the decoded VDM registry ID.
    fn match_id(&self, registry: &VdmRegistry<'_>) -> bool;

    /// Attempts to consume a chunked VENDOR_DEFINED request incrementally rather
    /// than having the stack reassemble it.
    ///
    /// `req_len` is the total VDM payload length (excluding the SPDM
    /// VENDOR_DEFINED envelope). `first` is the VDM payload bytes carried in the
    /// first CHUNK_SEND fragment. Backends return `Ok(true)` only when they own
    /// and have started streaming this request; `Ok(false)` lets the stack fall
    /// back to buffered large-request handling.
    fn start_vdm_stream<Alloc, Io>(
        &self,
        _req_len: usize,
        _first: &[u8],
        _alloc: &Alloc,
        _io: &Io,
    ) -> PalResult<bool>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        Ok(false)
    }

    /// Streams additional VDM payload bytes for the in-progress request.
    fn continue_vdm_stream<Alloc, Io>(
        &self,
        _chunk: &[u8],
        _alloc: &Alloc,
        _io: &Io,
    ) -> PalResult<()>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        Err(spdm_errors::codes::NOT_IMPLEMENTED)
    }

    /// Finishes a streamed VDM request and writes the response payload.
    fn finish_vdm_stream<Alloc, Io>(
        &self,
        _rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> PalResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        Err(spdm_errors::codes::NOT_IMPLEMENTED)
    }

    /// Aborts an in-progress streamed VDM request, releasing any device-side
    /// transaction it holds.
    fn abort_vdm_stream<Alloc, Io>(&self, _alloc: &Alloc, _io: &Io)
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
    }

    /// Handles a matched VDM request and writes only the VDM response payload.
    ///
    /// Called only after [`SpdmVdmBackend::match_id`] has selected this backend, so it
    /// already owns the request. Intra-backend routing (e.g. PCI-SIG IDE_KM vs TDISP
    /// by `protocol_id`, or an OCP command code) is decoded from `req`.
    ///
    /// Writes the payload into [`VdmResponseBuffer::inline`] when it fits, otherwise
    /// into [`VdmResponseBuffer::large`], and reports which via [`VdmResponse`].
    fn handle_request<Alloc, Io>(
        &self,
        req: &[u8],
        rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> PalResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo;
}

/// Default VDM backend used when no platform VDM support is registered.
///
/// [`match_id`](SpdmVdmBackend::match_id) always returns `false`, so the stack answers
/// every VENDOR_DEFINED request with `SPDM_UNSUPPORTED_REQUEST` before `handle_request`
/// is ever reached.
#[derive(Clone, Copy, Default)]
pub struct NoVdmBackend;

impl SpdmVdmBackend for NoVdmBackend {
    fn match_id(&self, _registry: &VdmRegistry<'_>) -> bool {
        false
    }

    fn handle_request<Alloc, Io>(
        &self,
        _req: &[u8],
        _rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> PalResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        Err(spdm_errors::codes::NOT_IMPLEMENTED)
    }
}
