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

//! Host SPDM responder proof-of-concept.
//!
//! Runs the `spdm-stack` responder against the DMTF `spdm-emu` over TCP, with
//! spdm-emu's NONE transport, or with its MCTP transport (`--trans mctp`),
//! which also carries secured messages. All platform behaviour is supplied by a single
//! [`HostPal`] that carries the socket transport internally and uses host crypto
//! (sha2 / p384 / hkdf / hmac / aes-gcm / rand). VDM is served by [`LenVdm`], which answers any DMTF-ID
//! request with the length of its payload, so `poc-requester --large-request`
//! exercises chunked requests end to end.

mod pal;

use std::cell::Cell;
use std::env;
use std::net::TcpListener;

use spdm_errors::codes::INVARIANT;
use spdm_stack::SpdmStack;
use spdm_traits::{
    PalResult, SpdmPalAlloc, SpdmPalIo, SpdmVdmBackend, VdmRegistry, VdmResponse, VdmResponseBuffer,
};

use pal::{HostPal, SocketTransport};

const DEFAULT_PORT: u16 = 2323;

/// Payload size of the reply to a request that arrives unchunked. The requester
/// example expects the same number for `--large-response`.
const LARGE_PAYLOAD: usize = 10_000;

/// Example VDM backend: owns the DMTF standard ID with no vendor ID. Every reply
/// ends with the request payload length as a little-endian `u32`.
///
/// - Chunked requests are streamed, so nothing is buffered and
///   `generic-large-request` stays off. The stack allows only an inline reply to
///   these, so the reply is just the length.
/// - An unchunked request gets a [`LARGE_PAYLOAD`]-byte reply, sent through
///   CHUNK_GET when chunking was negotiated and inline-sized otherwise.
#[derive(Default)]
struct LenVdm {
    streamed: Cell<usize>,
}

fn reply_len<Alloc: SpdmPalAlloc, Io: SpdmPalIo>(
    len: usize,
    rsp: VdmResponseBuffer<'_, Alloc, Io>,
) -> PalResult<VdmResponse> {
    let bytes = u32::try_from(len).map_err(|_| INVARIANT)?.to_le_bytes();
    rsp.inline
        .get_mut(..bytes.len())
        .ok_or(INVARIANT)?
        .copy_from_slice(&bytes);
    Ok(VdmResponse::Inline(bytes.len()))
}

impl SpdmVdmBackend for LenVdm {
    const USES_LARGE_RESPONSE: bool = true;
    const LARGE_RESPONSE_CAPACITY: usize = LARGE_PAYLOAD;
    const STREAMS_LARGE_REQUEST: bool = true;

    fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
        registry.standard_id == 0 && registry.vendor_id.is_empty()
    }

    fn start_vdm_stream<Alloc: SpdmPalAlloc, Io: SpdmPalIo>(
        &self,
        _req_len: usize,
        first: &[u8],
        _alloc: &Alloc,
        _io: &Io,
    ) -> PalResult<bool> {
        self.streamed.set(first.len());
        Ok(true)
    }

    fn continue_vdm_stream<Alloc: SpdmPalAlloc, Io: SpdmPalIo>(
        &self,
        chunk: &[u8],
        _alloc: &Alloc,
        _io: &Io,
    ) -> PalResult<()> {
        let n = self
            .streamed
            .get()
            .checked_add(chunk.len())
            .ok_or(INVARIANT)?;
        self.streamed.set(n);
        Ok(())
    }

    fn finish_vdm_stream<Alloc: SpdmPalAlloc, Io: SpdmPalIo>(
        &self,
        rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> PalResult<VdmResponse> {
        reply_len(self.streamed.replace(0), rsp)
    }

    fn handle_request<Alloc: SpdmPalAlloc, Io: SpdmPalIo>(
        &self,
        req: &[u8],
        rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> PalResult<VdmResponse> {
        let Some(large) = rsp.large.get_mut(..LARGE_PAYLOAD) else {
            return reply_len(req.len(), rsp);
        };
        let len = u32::try_from(req.len())
            .map_err(|_| INVARIANT)?
            .to_le_bytes();
        large.fill(0x5A);
        let tail = LARGE_PAYLOAD.checked_sub(len.len()).ok_or(INVARIANT)?;
        large
            .get_mut(tail..)
            .ok_or(INVARIANT)?
            .copy_from_slice(&len);
        Ok(VdmResponse::Large(LARGE_PAYLOAD))
    }
}

fn main() {
    let (port, transport) = parse_args();

    let listener = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[poc] failed to bind port {port}: {e}");
            std::process::exit(1);
        }
    };
    println!("[poc] SPDM responder listening on 0.0.0.0:{port}");

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let peer = stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "<unknown>".into());
                println!("[poc] client connected: {peer}");

                let pal = HostPal::new(stream, transport);
                let mut stack: SpdmStack<HostPal, 1, LenVdm> =
                    SpdmStack::with_vdm_backend(pal, LenVdm::default());
                match stack.run() {
                    Ok(()) => println!("[poc] session with {peer} ended"),
                    Err(e) => println!("[poc] session with {peer} closed: {e:08x}"),
                }
            }
            Err(e) => eprintln!("[poc] accept error: {e}"),
        }
    }
}

fn parse_args() -> (u16, SocketTransport) {
    let mut port = DEFAULT_PORT;
    let mut transport = SocketTransport::None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-p" | "--port" => {
                if let Some(v) = args.next() {
                    match v.parse() {
                        Ok(p) => port = p,
                        Err(_) => {
                            eprintln!("[poc] invalid port: {v}");
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--trans" => match args.next().as_deref() {
                Some("none" | "NONE") => transport = SocketTransport::None,
                Some("mctp" | "MCTP") => transport = SocketTransport::Mctp,
                v => {
                    eprintln!("[poc] invalid transport: {v:?}");
                    std::process::exit(1);
                }
            },
            "-h" | "--help" => {
                println!(
                    "usage: poc-responder [--port <PORT>] [--trans none|mctp]  \
                     (default {DEFAULT_PORT}, none)"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("[poc] unknown argument: {other}");
                std::process::exit(1);
            }
        }
    }
    (port, transport)
}
