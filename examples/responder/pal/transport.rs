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

//! spdm-emu TCP socket transport, in NONE or MCTP mode.
//!
//! Implements the `SpdmPalIoTransport` / `SpdmPalIo` traits.
//!
//! Wire framing (DMTF spdm-emu common protocol): every message is a 12-byte
//! big-endian header `{ command:u32, transport_type:u32, payload_size:u32 }`
//! followed by `payload_size` bytes. In NONE mode the payload is the raw SPDM
//! message, so `header_size()` is 0, and there are no secured messages. In
//! MCTP mode the payload starts with the MCTP message type: 0x05 for SPDM
//! (DSP0275 1.0.2) and 0x06 for a secured message (DSP0276 1.1.1), so
//! `header_size()` is 1.

use std::io::{Read, Write};
use std::sync::OnceLock;
use std::time::Instant;

use spdm_errors::{codes::INVARIANT, PalErrorCode, PalResult};
use spdm_traits::{
    Milliseconds, SecuredMessageBinding, SpdmPalIo, SpdmPalIoKind, SpdmPalIoTransport,
};

use super::HostPal;

// spdm-emu socket command codes (spdm_emu_common/command.h).
const CMD_NORMAL: u32 = 0x0000_0001;
const CMD_CLIENT_HELLO: u32 = 0x0000_0003;
const CMD_STOP: u32 = 0x0000_0004;
const CMD_TEST: u32 = 0x0000_DEAD;

const MCTP_MSG_TYPE_SPDM: u8 = 0x05;
const MCTP_MSG_TYPE_SECURED_SPDM: u8 = 0x06;

/// The transport that spdm-emu runs over the socket (its `--trans` option).
/// The value is the transport type field of the socket header
/// (spdm_emu_common/command.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SocketTransport {
    /// The payload is the SPDM message.
    None = 0,
    /// The payload is an MCTP message: its type, then its body.
    Mctp = 1,
}

const SOCKET_HDR_LEN: usize = 12;

/// Human-readable name for an SPDM request/response code (DSP0274 Table 4).
/// The code is byte 1 of the SPDM message (byte 0 is the version).
fn spdm_code_name(code: u8) -> &'static str {
    match code {
        // Requests
        0x84 => "GET_VERSION",
        0xE1 => "GET_CAPABILITIES",
        0xE3 => "NEGOTIATE_ALGORITHMS",
        0x81 => "GET_DIGESTS",
        0x82 => "GET_CERTIFICATE",
        0x83 => "CHALLENGE",
        0xE0 => "GET_MEASUREMENTS",
        0x85 => "CHUNK_SEND",
        0x86 => "CHUNK_GET",
        0xE4 => "KEY_EXCHANGE",
        0xE5 => "FINISH",
        0xE6 => "PSK_EXCHANGE",
        0xE7 => "PSK_FINISH",
        0xEC => "END_SESSION",
        0xEE => "SET_CERTIFICATE",
        0xFE => "VENDOR_DEFINED_REQUEST",
        // Responses
        0x04 => "VERSION",
        0x61 => "CAPABILITIES",
        0x63 => "ALGORITHMS",
        0x01 => "DIGESTS",
        0x02 => "CERTIFICATE",
        0x03 => "CHALLENGE_AUTH",
        0x60 => "MEASUREMENTS",
        0x05 => "CHUNK_SEND_ACK",
        0x06 => "CHUNK_RESPONSE",
        0x64 => "KEY_EXCHANGE_RSP",
        0x65 => "FINISH_RSP",
        0x6C => "END_SESSION_ACK",
        0x6E => "SET_CERTIFICATE_RSP",
        0x7E => "VENDOR_DEFINED_RESPONSE",
        0x7F => "ERROR",
        _ => "UNKNOWN",
    }
}

/// Preview the first `n` bytes of a buffer as hex, for compact logging.
fn hex_preview(buf: &[u8], n: usize) -> String {
    let take = buf.len().min(n);
    let mut s = String::new();
    for (i, b) in buf[..take].iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{b:02x}"));
    }
    if buf.len() > take {
        s.push_str(" ...");
    }
    s
}

/// Logs one decoded SPDM message (`dir` is "req"/"rsp"). Byte 0 is the SPDM
/// version, byte 1 the request/response code.
fn log_spdm(dir: &str, msg: &[u8]) {
    if msg.len() < 2 {
        println!("[poc] {dir}: <{} bytes, too short to decode>", msg.len());
        return;
    }
    let version = msg[0];
    let code = msg[1];
    let name = spdm_code_name(code);
    let error = if code == 0x7F {
        "  *** ERROR PDU ***"
    } else {
        ""
    };
    println!(
        "[poc] {dir}  {name} (v1.{}, code 0x{code:02x}, {} bytes){error}",
        version & 0x0f,
        msg.len(),
    );
    println!("[poc]      {}", hex_preview(msg, 16));
}

/// A received SPDM request, without its transport header.
pub struct HostIo {
    kind: SpdmPalIoKind,
    data: Vec<u8>,
}

impl SpdmPalIo for HostIo {
    fn kind(&self) -> SpdmPalIoKind {
        self.kind
    }

    fn request(&self) -> &[u8] {
        &self.data
    }
}

impl HostPal {
    /// Reads one spdm-emu framed message: `(command, payload)`.
    fn recv_frame(&self) -> PalResult<(u32, Vec<u8>)> {
        let mut stream = self.stream.borrow_mut();

        let mut hdr = [0u8; SOCKET_HDR_LEN];
        stream.read_exact(&mut hdr).map_err(|_| INVARIANT)?;

        let command = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let payload_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;

        let mut payload = vec![0u8; payload_size];
        if payload_size > 0 {
            stream.read_exact(&mut payload).map_err(|_| INVARIANT)?;
        }
        Ok((command, payload))
    }

    /// Writes one spdm-emu framed message.
    fn send_frame(&self, command: u32, payload: &[u8]) -> PalResult<()> {
        let mut stream = self.stream.borrow_mut();

        let mut hdr = [0u8; SOCKET_HDR_LEN];
        hdr[0..4].copy_from_slice(&command.to_be_bytes());
        hdr[4..8].copy_from_slice(&(self.transport as u32).to_be_bytes());
        hdr[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());

        stream.write_all(&hdr).map_err(|_| INVARIANT)?;
        if !payload.is_empty() {
            stream.write_all(payload).map_err(|_| INVARIANT)?;
        }
        stream.flush().map_err(|_| INVARIANT)?;
        Ok(())
    }
}

impl SpdmPalIoTransport for HostPal {
    type Io<'a> = HostIo;

    fn secure_message_supported(&self) -> bool {
        self.transport == SocketTransport::Mctp
    }

    fn secured_message_binding(&self) -> SecuredMessageBinding {
        match self.transport {
            SocketTransport::None => SecuredMessageBinding::PciDoe,
            SocketTransport::Mctp => SecuredMessageBinding::Mctp,
        }
    }

    fn header_size(&self) -> usize {
        match self.transport {
            SocketTransport::None => 0,
            SocketTransport::Mctp => 1,
        }
    }

    fn mtu(&self) -> usize {
        // The stack caps DataTransferSize by this. Kept at 4096 on purpose: any
        // response larger than that (ML-DSA-87 CHALLENGE_AUTH and signed
        // MEASUREMENTS are over 4.7 KB) goes down the chunking path, where the
        // responder sends ERROR(LargeResponse) and serves CHUNK_GET. The PoC
        // requester follows that up, so the path is exercised end to end.
        4096
    }

    fn now(&self) -> Milliseconds {
        static START: OnceLock<Instant> = OnceLock::new();
        let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
        Milliseconds(u64::try_from(elapsed).unwrap_or(u64::MAX))
    }

    fn recv_request(&self) -> PalResult<Self::Io<'_>> {
        // Drive the spdm-emu socket protocol until a real SPDM message arrives.
        loop {
            let (command, payload) = self.recv_frame()?;
            match command {
                CMD_NORMAL => {
                    if payload.is_empty() {
                        // Empty normal frame — nothing to dispatch; ask again.
                        self.send_frame(CMD_NORMAL, &[])?;
                        continue;
                    }
                    let (kind, data) = match self.transport {
                        SocketTransport::None => (SpdmPalIoKind::Message, payload),
                        SocketTransport::Mctp => match payload.split_first() {
                            Some((&MCTP_MSG_TYPE_SPDM, data)) => {
                                (SpdmPalIoKind::Message, data.to_vec())
                            }
                            Some((&MCTP_MSG_TYPE_SECURED_SPDM, data)) => {
                                (SpdmPalIoKind::SecuredMessage, data.to_vec())
                            }
                            _ => {
                                println!("[poc] socket: not an SPDM MCTP message, ignoring it");
                                self.send_frame(CMD_NORMAL, &[])?;
                                continue;
                            }
                        },
                    };
                    match kind {
                        SpdmPalIoKind::Message => log_spdm("<- req", &data),
                        SpdmPalIoKind::SecuredMessage => {
                            println!("[poc] <- req  secured message ({} bytes)", data.len())
                        }
                    }
                    return Ok(HostIo { kind, data });
                }
                CMD_TEST => {
                    // spdm-emu handshake ("Client Hello!" -> "Server Hello!").
                    println!("[poc] socket: TEST (client hello) -> replying Server Hello");
                    self.send_frame(CMD_TEST, b"Server Hello!\0")?;
                }
                CMD_CLIENT_HELLO => {
                    println!("[poc] socket: CLIENT_HELLO -> replying Server Hello");
                    self.send_frame(CMD_CLIENT_HELLO, b"Server Hello!")?;
                }
                CMD_STOP => {
                    println!("[poc] socket: STOP -> closing connection");
                    let _ = self.send_frame(CMD_STOP, &[]);
                    // Signal a fatal transport error so the run loop exits.
                    return Err(PalErrorCode::kernel(0));
                }
                other => {
                    // Unknown command: echo an empty stop and keep going.
                    println!("[poc] socket: unknown command 0x{other:08x} -> sending STOP");
                    self.send_frame(CMD_STOP, &[])?;
                }
            }
        }
    }

    fn send_response(
        &self,
        _io: &Self::Io<'_>,
        kind: SpdmPalIoKind,
        msg: &mut [u8],
    ) -> PalResult<()> {
        // `msg` starts with header_size() bytes for the transport header.
        let body = match self.transport {
            SocketTransport::None => &*msg,
            SocketTransport::Mctp => {
                let (msg_type, body) = msg.split_first_mut().ok_or(INVARIANT)?;
                *msg_type = match kind {
                    SpdmPalIoKind::Message => MCTP_MSG_TYPE_SPDM,
                    SpdmPalIoKind::SecuredMessage => MCTP_MSG_TYPE_SECURED_SPDM,
                };
                &*body
            }
        };
        match kind {
            SpdmPalIoKind::Message => log_spdm("-> rsp", body),
            SpdmPalIoKind::SecuredMessage => {
                println!("[poc] -> rsp  secured message ({} bytes)", body.len())
            }
        }
        self.send_frame(CMD_NORMAL, msg)
    }
}
