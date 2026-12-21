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

//! `spdm-stack` — SPDM responder state machine and dispatcher.
//!
//! This crate implements the responder side of the SPDM protocol on
//! top of the SPDM Platform Abstraction Layer
//! ([`spdm_traits`]). It owns:
//!
//! * A [`SpdmStack`] — the main `run()` loop that receives an SPDM
//!   request, dispatches it to a handler, and sends back either the
//!   handler's response or a SPDM `ERROR` PDU. A matched VDM backend may
//!   request that a vendor-protocol failure be dropped without a response
//!   when that is the source stack's wire behavior.
//! * A [`ConnectionState`] — the per-connection negotiation state
//!   (current phase, negotiated version, peer capabilities, …) plus
//!   the responder's fixed local-policy advertisement.
//! * Per-command handler modules ([`version`], [`capabilities`],
//!   [`algorithms`]).
//!
//! Handlers are pure async functions over `&mut ConnectionState` and
//! `&Pal`; they return [`SpdmResult<PalBytes<'_, Pal>>`](SpdmResult)
//! where `Ok` is the fully-encoded response buffer (transport header
//! + SPDM header + body) and `Err` is an SPDM wire byte that the
//!   dispatcher turns into an `ERROR` PDU.
//!
//! Below the handler/dispatcher boundary this crate uses the
//! workspace-wide [`PalErrorCode`](spdm_errors::PalErrorCode) /
//! [`PalResult`](spdm_errors::PalResult) types; `?` lifts those into
//! [`SpdmError`] automatically (see [`error`]).

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
    )
)]

#[cfg(test)]
extern crate alloc;

mod algorithms;
mod build;
mod capabilities;
mod certificate;
mod challenge;
mod chunk;
mod digests;
mod end_session;
mod error;
mod finish;
mod heartbeat;
mod key_exchange;
pub mod key_schedule;
mod measurements;
pub mod requester;
pub mod session;
#[cfg(feature = "set-certificate")]
mod set_certificate;
pub(crate) mod signing;
mod stack;
mod transcript;
mod vendor_defined;
mod version;

/// Shared test-only PAL/harness. Declared once for the whole crate: every test
/// module reaches it as `crate::test_support`, since declaring the same file as
/// a module more than once trips clippy's `duplicate_mod`.
#[cfg(test)]
#[path = "tests/support.rs"]
pub(crate) mod test_support;

pub use error::*;
pub use stack::*;
pub use transcript::*;

/// Scratch workspace the KEY_EXCHANGE handler holds while building its response.
///
/// It stays allocated through signing, alongside the response buffer, so
/// integrators sizing a scratch pool must count it in the signing-phase peak.
pub const KEY_EXCHANGE_WORKSPACE_SIZE: usize = key_exchange::KEY_EXCHANGE_WORKSPACE_SIZE;
