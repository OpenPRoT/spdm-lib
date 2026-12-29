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

//! Requester side of large-response chunking (DSP0274 §10.12): a Responder
//! that cannot fit a response in `DataTransferSize` answers `ERROR(LargeResponse)`
//! with a handle, and the Requester pulls the response with `CHUNK_GET` /
//! `CHUNK_RESPONSE`. An ML-DSA-87 signature alone is 4627 bytes, so any PQC
//! CHALLENGE_AUTH or signed MEASUREMENTS needs this on a small-MTU Responder.
//!
//! The reassembled bytes are the response exactly as if it had arrived whole;
//! the `ERROR` and chunk messages never enter a transcript.
//!
//! The other direction (DSP0274 §10.27.1) is [`send_request`]: a request
//! larger than the Responder's `DataTransferSize` goes out as `CHUNK_SEND`s,
//! each answered by `CHUNK_SEND_ACK`; the last ack carries the response.
//!
//! [`send_request`]: SpdmRequester::send_request

use crate::error::SPDM_LARGE_RESPONSE;
use spdm_codec::{
    CapFlags, ChunkGetReqBodyV13, ChunkGetReqBodyV14, ChunkSendAckBodyV13, ChunkSendAckBodyV14,
    ChunkSenderBody, ReqRespCode, SpdmMsgHdrPdu, SpdmVersion, WireWriter,
    CHUNK_ACK_ATTR_EARLY_ERROR, CHUNK_ATTR_LAST_CHUNK, LARGE_MESSAGE_SIZE_FIELD_SIZE,
};
use spdm_errors::{codes::INVARIANT, PalResult};
use spdm_traits::{SpdmPalHash, SpdmPalRng};
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, IntoBytes};

use super::{
    PeerVerifier, RequesterTransport, SpdmRequester, CHUNK_NOT_NEGOTIATED, REQUEST_TOO_LARGE,
};

/// Returns the chunk handle if `msg` is `ERROR(LargeResponse)`.
pub(crate) fn large_response_handle(msg: &[u8]) -> Option<u8> {
    let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(msg).ok()?;
    // Body: ErrorCode, ErrorData, then one extended-data byte: the handle.
    (hdr.code == ReqRespCode::ERROR && *body.first()? == SPDM_LARGE_RESPONSE.spec_byte())
        .then(|| body.get(2).copied())
        .flatten()
}

impl<T: RequesterTransport, H: SpdmPalHash, R: SpdmPalRng, V: PeerVerifier>
    SpdmRequester<T, H, R, V>
{
    /// Pulls the large response identified by `handle` into `out`, returning
    /// its length. Fails if the Responder misbehaves (wrong handle or sequence,
    /// short or empty chunk, size mismatch) or the response exceeds `out`.
    pub(crate) fn fetch_large_response(&mut self, handle: u8, out: &mut [u8]) -> PalResult<usize> {
        let version = self.version;
        let mut seq: u32 = 0;
        let mut total: Option<usize> = None;
        let mut got = 0usize;

        loop {
            let mut req = [0u8; SpdmMsgHdrPdu::SIZE + ChunkGetReqBodyV14::SIZE];
            let hdr = SpdmMsgHdrPdu::new(version, ReqRespCode::CHUNK_GET);
            req[..SpdmMsgHdrPdu::SIZE].copy_from_slice(hdr.as_bytes());
            // CHUNK_GET carries a 16-bit sequence number through 1.3, 32-bit from 1.4.
            let len = if version >= SpdmVersion::V14 {
                let body = ChunkGetReqBodyV14 {
                    param1: 0,
                    handle,
                    chunk_seq_num: U32::new(seq),
                };
                req[SpdmMsgHdrPdu::SIZE..].copy_from_slice(body.as_bytes());
                req.len()
            } else {
                let body = ChunkGetReqBodyV13 {
                    param1: 0,
                    handle,
                    chunk_seq_num: U16::new(u16::try_from(seq).map_err(|_| INVARIANT)?),
                };
                let end = SpdmMsgHdrPdu::SIZE + ChunkGetReqBodyV13::SIZE;
                req.get_mut(SpdmMsgHdrPdu::SIZE..end)
                    .ok_or(INVARIANT)?
                    .copy_from_slice(body.as_bytes());
                end
            };
            self.transport.send(req.get(..len).ok_or(INVARIANT)?)?;

            let n = self.transport.recv(&mut self.buf)?;
            let msg = self.buf.get(..n).ok_or(INVARIANT)?;
            let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(msg).map_err(|_| INVARIANT)?;
            if hdr.code != ReqRespCode::CHUNK_RESPONSE || hdr.version != version.to_u8() {
                return Err(INVARIANT);
            }
            let (fixed, mut data) =
                ChunkSenderBody::ref_from_prefix(body).map_err(|_| INVARIANT)?;
            if fixed.handle != handle || fixed.seq_num(version) != Some(seq) {
                return Err(INVARIANT);
            }
            if seq == 0 {
                // The first chunk announces the whole response size.
                let (size, rest) = U32::ref_from_prefix(data).map_err(|_| INVARIANT)?;
                let size = usize::try_from(size.get()).map_err(|_| INVARIANT)?;
                if size == 0 || size > out.len() {
                    return Err(INVARIANT);
                }
                total = Some(size);
                data = rest;
                debug_assert_eq!(LARGE_MESSAGE_SIZE_FIELD_SIZE, 4);
            }
            let total = total.ok_or(INVARIANT)?;

            let chunk_size = usize::try_from(fixed.chunk_size.get()).map_err(|_| INVARIANT)?;
            // A chunk must carry data and exactly what it declares.
            if chunk_size == 0 || data.len() != chunk_size {
                return Err(INVARIANT);
            }
            let end = got.checked_add(chunk_size).ok_or(INVARIANT)?;
            out.get_mut(got..end)
                .ok_or(INVARIANT)?
                .copy_from_slice(data);
            got = end;

            let last = fixed.chunk_sender_attr & CHUNK_ATTR_LAST_CHUNK != 0;
            if last || got >= total {
                // LastChunk and the announced size must agree.
                return if last && got == total {
                    Ok(got)
                } else {
                    Err(INVARIANT)
                };
            }
            seq = seq.checked_add(1).ok_or(INVARIANT)?;
        }
    }

    /// Sends `msg`, a complete SPDM request, and returns the length of the
    /// response written to `out`. Call it after [`negotiate`](Self::negotiate).
    ///
    /// A request that fits the Responder's `DataTransferSize` goes out whole;
    /// a larger one goes out as `CHUNK_SEND`s (DSP0274 §10.27.1). Either way an
    /// `ERROR(LargeResponse)` reply is followed through `CHUNK_GET`.
    ///
    /// The response is whatever the Responder returned, including an `ERROR`.
    /// Fails with [`CHUNK_NOT_NEGOTIATED`] if chunking is needed but either
    /// side lacks CHUNK, with [`REQUEST_TOO_LARGE`] if the Responder cannot
    /// accept the request, and with `INVARIANT` if the Responder misbehaves.
    pub fn send_request(&mut self, msg: &[u8], out: &mut [u8]) -> PalResult<usize> {
        let peer_limit = usize::try_from(self.peer_data_transfer_size).map_err(|_| INVARIANT)?;
        if msg.len() > peer_limit {
            return self.send_large_request(msg, out);
        }
        self.transport.send(msg)?;
        let n = self.transport.recv(&mut self.buf)?;
        let reply = self.buf.get(..n).ok_or(INVARIANT)?;
        if let Some(handle) = large_response_handle(reply) {
            return self.fetch_large_response(handle, out);
        }
        copy_out(reply, out)
    }

    /// `CHUNK_SEND` leg of [`send_request`](Self::send_request): `msg` is larger
    /// than the Responder's `DataTransferSize`. The reply is the last
    /// `CHUNK_SEND_ACK`'s response, an `ERROR` carried by an early-error ack
    /// that ends the transfer, or an `ERROR` sent in place of an ack.
    pub(crate) fn send_large_request(&mut self, msg: &[u8], out: &mut [u8]) -> PalResult<usize> {
        let version = self.version;
        let peer_limit = usize::try_from(self.peer_data_transfer_size).map_err(|_| INVARIANT)?;
        if !(self.config.flags.contains(CapFlags::CHUNK)
            && self.peer_flags.contains(CapFlags::CHUNK))
        {
            return Err(CHUNK_NOT_NEGOTIATED);
        }
        // Callers go through `send_request`, which sends small messages whole.
        if msg.len() <= peer_limit {
            return Err(INVARIANT);
        }
        let total = u32::try_from(msg.len()).map_err(|_| REQUEST_TOO_LARGE)?;
        if total > self.peer_max_spdm_msg_size {
            return Err(REQUEST_TOO_LARGE);
        }
        // A chunk is built in `self.buf`, so it can be no larger than that.
        let frame_limit = peer_limit.min(self.buf.len());
        // Chunk 0 carries LargeMessageSize; every chunk carries the headers.
        let first = frame_limit
            .checked_sub(
                SpdmMsgHdrPdu::SIZE + ChunkSenderBody::SIZE + LARGE_MESSAGE_SIZE_FIELD_SIZE,
            )
            .filter(|n| *n > 0)
            .ok_or(INVARIANT)?;
        let next = first
            .checked_add(LARGE_MESSAGE_SIZE_FIELD_SIZE)
            .ok_or(INVARIANT)?;
        // Versions before 1.4 have a 16-bit sequence number; refuse up front
        // rather than leave the Responder mid-reassembly.
        let chunks = msg
            .len()
            .saturating_sub(first)
            .div_ceil(next)
            .checked_add(1)
            .ok_or(INVARIANT)?;
        if version < SpdmVersion::V14 && chunks > usize::from(u16::MAX) + 1 {
            return Err(REQUEST_TOO_LARGE);
        }
        let handle = self.chunk_handle;
        self.chunk_handle = handle.wrapping_add(1);

        let mut seq: u32 = 0;
        let mut sent = 0usize;
        loop {
            let overhead = SpdmMsgHdrPdu::SIZE
                + ChunkSenderBody::SIZE
                + if seq == 0 {
                    LARGE_MESSAGE_SIZE_FIELD_SIZE
                } else {
                    0
                };
            let remaining = msg.len().checked_sub(sent).ok_or(INVARIANT)?;
            let n = remaining.min(frame_limit.checked_sub(overhead).ok_or(INVARIANT)?);
            // A zero-length chunk would never make progress.
            if n == 0 {
                return Err(INVARIANT);
            }
            let end = sent.checked_add(n).ok_or(INVARIANT)?;
            let last = n == remaining;

            let mut w = WireWriter::new(&mut self.buf);
            w.write(&SpdmMsgHdrPdu::new(version, ReqRespCode::CHUNK_SEND))
                .map_err(|_| INVARIANT)?;
            w.write(&ChunkSenderBody {
                chunk_sender_attr: if last { CHUNK_ATTR_LAST_CHUNK } else { 0 },
                handle,
                chunk_seq_num: U32::new(seq),
                chunk_size: U32::new(u32::try_from(n).map_err(|_| INVARIANT)?),
            })
            .map_err(|_| INVARIANT)?;
            if seq == 0 {
                w.write(&U32::new(total)).map_err(|_| INVARIANT)?;
            }
            w.write_bytes(msg.get(sent..end).ok_or(INVARIANT)?)
                .map_err(|_| INVARIANT)?;
            let len = w.position();
            self.transport.send(self.buf.get(..len).ok_or(INVARIANT)?)?;

            let n_rx = self.transport.recv(&mut self.buf)?;
            let reply = self.buf.get(..n_rx).ok_or(INVARIANT)?;
            if let Some(large) = large_response_handle(reply) {
                // The ack to the last chunk would not fit: pull it instead.
                if !last {
                    return Err(INVARIANT);
                }
                return self.fetch_large_response(large, out);
            }
            let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(reply).map_err(|_| INVARIANT)?;
            if hdr.version != version.to_u8() {
                return Err(INVARIANT);
            }
            if hdr.code == ReqRespCode::ERROR {
                // The Responder refused the transfer; its ERROR is the answer.
                return copy_out(reply, out);
            }
            if hdr.code != ReqRespCode::CHUNK_SEND_ACK {
                return Err(INVARIANT);
            }
            let (attr, ack_handle, ack_seq, rest) = if version >= SpdmVersion::V14 {
                let (a, r) = ChunkSendAckBodyV14::ref_from_prefix(body).map_err(|_| INVARIANT)?;
                (a.chunk_receiver_attr, a.handle, a.chunk_seq_num.get(), r)
            } else {
                let (a, r) = ChunkSendAckBodyV13::ref_from_prefix(body).map_err(|_| INVARIANT)?;
                (
                    a.chunk_receiver_attr,
                    a.handle,
                    u32::from(a.chunk_seq_num.get()),
                    r,
                )
            };
            if ack_handle != handle || ack_seq != seq || attr & !CHUNK_ACK_ATTR_EARLY_ERROR != 0 {
                return Err(INVARIANT);
            }
            if attr & CHUNK_ACK_ATTR_EARLY_ERROR != 0 {
                // Stop sending; the ack carries the ERROR that ended the transfer.
                // Like libspdm, reject an embedded ERROR(LargeResponse) and one
                // at another version.
                let (err, _) = SpdmMsgHdrPdu::ref_from_prefix(rest).map_err(|_| INVARIANT)?;
                return if err.code == ReqRespCode::ERROR
                    && err.version == version.to_u8()
                    && large_response_handle(rest).is_none()
                {
                    copy_out(rest, out)
                } else {
                    Err(INVARIANT)
                };
            }
            if last {
                // ResponseToLargeRequest must be present on the last ack. An
                // embedded ERROR(LargeResponse) is followed like a standalone one.
                if let Some(large) = large_response_handle(rest) {
                    return self.fetch_large_response(large, out);
                }
                return if rest.is_empty() {
                    Err(INVARIANT)
                } else {
                    copy_out(rest, out)
                };
            }
            sent = end;
            seq = seq.checked_add(1).ok_or(INVARIANT)?;
        }
    }
}

/// Copies `msg` to the start of `out` and returns its length.
fn copy_out(msg: &[u8], out: &mut [u8]) -> PalResult<usize> {
    out.get_mut(..msg.len())
        .ok_or(INVARIANT)?
        .copy_from_slice(msg);
    Ok(msg.len())
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::requester::test_support::{scripted_requester, NoHash, NoRng, NoVerify, Script};

    const VERSION: SpdmVersion = SpdmVersion::V14;

    /// CHUNK_RESPONSE; `total` is the LargeResponseSize carried by chunk 0 only.
    fn chunk(handle: u8, seq: u16, last: bool, total: Option<u32>, data: &[u8]) -> Vec<u8> {
        let mut m = alloc::vec![VERSION.to_u8(), ReqRespCode::CHUNK_RESPONSE.0];
        m.push(u8::from(last));
        m.push(handle);
        m.extend_from_slice(&u32::from(seq).to_le_bytes());
        m.extend_from_slice(&(data.len() as u32).to_le_bytes());
        if let Some(t) = total {
            m.extend_from_slice(&t.to_le_bytes());
        }
        m.extend_from_slice(data);
        m
    }

    fn requester(replies: Vec<Vec<u8>>) -> SpdmRequester<Script, NoHash, NoRng, NoVerify> {
        scripted_requester(replies, VERSION)
    }

    fn fetch(replies: Vec<Vec<u8>>, cap: usize) -> (PalResult<usize>, Vec<u8>, Vec<Vec<u8>>) {
        let mut r = requester(replies);
        let mut out = alloc::vec![0u8; cap];
        let res = r.fetch_large_response(7, &mut out);
        (res, out, r.into_transport().sent)
    }

    #[test]
    fn reassembles_two_chunks_and_asks_in_sequence() {
        let (res, out, sent) = fetch(
            alloc::vec![
                chunk(7, 0, false, Some(6), &[1, 2, 3]),
                chunk(7, 1, true, None, &[4, 5, 6]),
            ],
            16,
        );
        assert_eq!(res, Ok(6));
        assert_eq!(&out[..6], &[1, 2, 3, 4, 5, 6]);
        // v1.4 CHUNK_GET: header, param1 0, handle, 32-bit sequence number.
        assert_eq!(sent[0], [0x14, 0x86, 0, 7, 0, 0, 0, 0]);
        assert_eq!(sent[1], [0x14, 0x86, 0, 7, 1, 0, 0, 0]);
    }

    #[test]
    fn rejects_wrong_handle_and_wrong_sequence() {
        let (res, ..) = fetch(alloc::vec![chunk(8, 0, true, Some(1), &[1])], 16);
        assert!(res.is_err());
        let (res, ..) = fetch(alloc::vec![chunk(7, 1, true, Some(1), &[1])], 16);
        assert!(res.is_err());
        // Second chunk repeats sequence 0.
        let (res, ..) = fetch(
            alloc::vec![
                chunk(7, 0, false, Some(2), &[1]),
                chunk(7, 0, true, None, &[2])
            ],
            16,
        );
        assert!(res.is_err());
    }

    #[test]
    fn rejects_size_problems() {
        // Larger than the output buffer, and a zero announced size.
        let (res, ..) = fetch(alloc::vec![chunk(7, 0, true, Some(32), &[1])], 16);
        assert!(res.is_err());
        let (res, ..) = fetch(alloc::vec![chunk(7, 0, true, Some(0), &[])], 16);
        assert!(res.is_err());
        // An empty non-final chunk would otherwise loop forever.
        let (res, ..) = fetch(alloc::vec![chunk(7, 0, false, Some(4), &[])], 16);
        assert!(res.is_err());
        // LastChunk before the announced size, and data past it.
        let (res, ..) = fetch(alloc::vec![chunk(7, 0, true, Some(4), &[1, 2])], 16);
        assert!(res.is_err());
        let (res, ..) = fetch(alloc::vec![chunk(7, 0, false, Some(2), &[1, 2, 3])], 16);
        assert!(res.is_err());
        // Declared chunk size disagrees with the bytes present.
        let mut bad = chunk(7, 0, true, Some(2), &[1, 2]);
        bad.pop();
        let (res, ..) = fetch(alloc::vec![bad], 16);
        assert!(res.is_err());
    }

    #[test]
    fn rejects_error_and_unrelated_replies() {
        let (res, ..) = fetch(alloc::vec![alloc::vec![0x14, 0x7F, 0x05, 0x00]], 16);
        assert!(res.is_err());
        let (res, ..) = fetch(alloc::vec![alloc::vec![0x14, 0x03, 0, 0, 0, 0]], 16);
        assert!(res.is_err());
        // Version differs from the negotiated one.
        let mut m = chunk(7, 0, true, Some(1), &[1]);
        m[0] = 0x13;
        let (res, ..) = fetch(alloc::vec![m], 16);
        assert!(res.is_err());
    }

    #[test]
    fn pre_1_4_uses_the_16_bit_chunk_get() {
        let mut reply = chunk(7, 0, true, Some(1), &[9]);
        reply[0] = SpdmVersion::V13.to_u8();
        let mut r = scripted_requester(alloc::vec![reply], SpdmVersion::V13);
        let mut out = [0u8; 4];
        assert_eq!(r.fetch_large_response(7, &mut out), Ok(1));
        assert_eq!(r.into_transport().sent[0], [0x13, 0x86, 0, 7, 0, 0]);
    }

    #[test]
    fn large_response_handle_extracts_the_handle() {
        // v1.4 ERROR, code 0x0F, data 0, extended data = handle 7.
        assert_eq!(
            large_response_handle(&[0x14, 0x7F, 0x0F, 0x00, 0x07]),
            Some(7)
        );
    }

    #[test]
    fn large_response_handle_rejects_other_messages() {
        // Other error code, missing handle, and a non-ERROR message.
        assert_eq!(large_response_handle(&[0x14, 0x7F, 0x05, 0x00, 0x07]), None);
        assert_eq!(large_response_handle(&[0x14, 0x7F, 0x0F, 0x00]), None);
        assert_eq!(large_response_handle(&[0x14, 0x03, 0x0F, 0x00, 0x07]), None);
        assert_eq!(large_response_handle(&[]), None);
    }

    // ---- send_large_request ------------------------------------------------

    const HDR: usize = SpdmMsgHdrPdu::SIZE;
    const BODY: usize = ChunkSenderBody::SIZE;
    const LMS: usize = LARGE_MESSAGE_SIZE_FIELD_SIZE;

    fn sender(
        replies: Vec<Vec<u8>>,
        version: SpdmVersion,
        dts: usize,
    ) -> SpdmRequester<Script, NoHash, NoRng, NoVerify> {
        let mut r = scripted_requester(replies, version);
        r.peer_flags = CapFlags::CHUNK;
        r.peer_data_transfer_size = u32::try_from(dts).unwrap();
        r.peer_max_spdm_msg_size = u32::MAX;
        r
    }

    /// A message of `len` distinct-ish bytes.
    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// How many CHUNK_SENDs a `len`-byte message needs at `dts`.
    fn chunks_needed(len: usize, dts: usize) -> usize {
        let first = dts - (HDR + BODY + LMS);
        let next = dts - (HDR + BODY);
        1 + len.saturating_sub(first).div_ceil(next)
    }

    fn ack(version: SpdmVersion, attr: u8, handle: u8, seq: u32, resp: &[u8]) -> Vec<u8> {
        let mut m = alloc::vec![version.to_u8(), ReqRespCode::CHUNK_SEND_ACK.0, attr, handle];
        if version >= SpdmVersion::V14 {
            m.extend_from_slice(&seq.to_le_bytes());
        } else {
            m.extend_from_slice(&u16::try_from(seq).unwrap().to_le_bytes());
        }
        m.extend_from_slice(resp);
        m
    }

    fn error_msg(version: SpdmVersion, code: u8) -> Vec<u8> {
        alloc::vec![version.to_u8(), ReqRespCode::ERROR.0, code, 0]
    }

    /// Acks for chunks `0..count`, the last carrying `resp`.
    fn acks(version: SpdmVersion, handle: u8, count: usize, resp: &[u8]) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                let seq = u32::try_from(i).unwrap();
                let body = if i + 1 == count { resp } else { &[] };
                ack(version, 0, handle, seq, body)
            })
            .collect()
    }

    /// Checks `sent` is a well-formed CHUNK_SEND sequence for `msg` and returns its handle.
    fn check_sent(sent: &[Vec<u8>], version: SpdmVersion, msg: &[u8], dts: usize) -> u8 {
        let mut payload = Vec::new();
        let mut handle = None;
        for (i, frame) in sent.iter().enumerate() {
            let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(frame).unwrap();
            assert_eq!(hdr.code, ReqRespCode::CHUNK_SEND);
            assert_eq!(hdr.version, version.to_u8());
            let (b, rest) = ChunkSenderBody::ref_from_prefix(body).unwrap();
            assert_eq!(*handle.get_or_insert(b.handle), b.handle);
            assert_eq!(b.seq_num(version), Some(u32::try_from(i).unwrap()));
            let data = if i == 0 {
                let (total, data) = U32::ref_from_prefix(rest).unwrap();
                assert_eq!(total.get() as usize, msg.len());
                data
            } else {
                rest
            };
            assert_eq!(data.len(), b.chunk_size.get() as usize);
            let last = i + 1 == sent.len();
            assert_eq!(b.chunk_sender_attr & CHUNK_ATTR_LAST_CHUNK != 0, last);
            // The peer's DataTransferSize bounds every frame, and only the
            // last may be short.
            assert!(frame.len() <= dts);
            assert!(last || frame.len() == dts);
            payload.extend_from_slice(data);
        }
        assert_eq!(payload, msg);
        handle.unwrap()
    }

    #[test]
    fn sends_a_multi_chunk_request_and_returns_the_final_response() {
        const DTS: usize = 64;
        let msg = message(DTS * 3 + 5);
        let resp = [0xAB, 0xCD, 0xEF];
        for version in [SpdmVersion::V12, SpdmVersion::V13, SpdmVersion::V14] {
            let count = chunks_needed(msg.len(), DTS);
            assert!(count > 2);
            let mut r = sender(acks(version, 0, count, &resp), version, DTS);
            let mut out = [0u8; 16];
            assert_eq!(r.send_large_request(&msg, &mut out), Ok(resp.len()));
            assert_eq!(out[..resp.len()], resp);
            let sent = r.into_transport().sent;
            assert_eq!(sent.len(), count);
            check_sent(&sent, version, &msg, DTS);
        }
    }

    #[test]
    fn chunks_only_above_the_peers_data_transfer_size() {
        const DTS: usize = 64;
        let mut out = [0u8; 8];
        // Fits whole: not a large request.
        let mut r = sender(alloc::vec![], SpdmVersion::V14, DTS);
        assert!(r.send_large_request(&message(DTS), &mut out).is_err());
        assert!(r.into_transport().sent.is_empty());
        // One byte more needs two chunks.
        let msg = message(DTS + 1);
        let mut r = sender(acks(SpdmVersion::V14, 0, 2, &[1]), SpdmVersion::V14, DTS);
        assert_eq!(r.send_large_request(&msg, &mut out), Ok(1));
        let sent = r.into_transport().sent;
        assert_eq!(sent.len(), 2);
        check_sent(&sent, SpdmVersion::V14, &msg, DTS);
    }

    #[test]
    fn needs_chunk_negotiated_on_both_sides() {
        const DTS: usize = 64;
        let msg = message(DTS + 1);
        let mut out = [0u8; 8];
        let mut r = sender(acks(SpdmVersion::V14, 0, 2, &[1]), SpdmVersion::V14, DTS);
        r.peer_flags = CapFlags::EMPTY;
        assert!(r.send_large_request(&msg, &mut out).is_err());
        let mut r = sender(acks(SpdmVersion::V14, 0, 2, &[1]), SpdmVersion::V14, DTS);
        r.config.flags = CapFlags::EMPTY;
        assert!(r.send_large_request(&msg, &mut out).is_err());
        assert!(r.into_transport().sent.is_empty());
    }

    #[test]
    fn a_transfer_size_too_small_for_chunk_framing_fails() {
        let mut r = sender(alloc::vec![], SpdmVersion::V14, HDR + BODY);
        let mut out = [0u8; 8];
        assert!(r.send_large_request(&message(64), &mut out).is_err());
        assert!(r.into_transport().sent.is_empty());
    }

    #[test]
    fn handle_changes_for_each_transfer() {
        const DTS: usize = 64;
        let msg = message(DTS + 1);
        let v = SpdmVersion::V14;
        let mut r = sender(acks(v, 0, 2, &[1]), v, DTS);
        let mut out = [0u8; 8];
        r.send_large_request(&msg, &mut out).unwrap();
        r.transport.replies = acks(v, 1, 2, &[1]).into();
        r.transport.sent.clear();
        r.send_large_request(&msg, &mut out).unwrap();
        assert_eq!(check_sent(&r.transport.sent, v, &msg, DTS), 1);
    }

    #[test]
    fn an_early_error_ack_ends_the_transfer_and_returns_its_error() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let msg = message(DTS * 3);
        let err = error_msg(v, 0x01);
        let mut r = sender(
            alloc::vec![ack(v, CHUNK_ACK_ATTR_EARLY_ERROR, 0, 0, &err)],
            v,
            DTS,
        );
        let mut out = [0u8; 16];
        assert_eq!(r.send_large_request(&msg, &mut out), Ok(err.len()));
        assert_eq!(out[..err.len()], err);
        // No further chunks after the early error.
        assert_eq!(r.into_transport().sent.len(), 1);
    }

    #[test]
    fn an_error_in_place_of_an_ack_is_the_response() {
        const DTS: usize = 64;
        let v = SpdmVersion::V13;
        let err = error_msg(v, 0x04);
        let mut r = sender(alloc::vec![err.clone()], v, DTS);
        let mut out = [0u8; 16];
        assert_eq!(
            r.send_large_request(&message(DTS * 2), &mut out),
            Ok(err.len())
        );
        assert_eq!(out[..err.len()], err);
    }

    #[test]
    fn a_large_response_after_the_last_chunk_is_fetched_with_chunk_get() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let msg = message(DTS + 1);
        let large = [
            v.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_LARGE_RESPONSE.spec_byte(),
            0,
            9,
        ];
        let mut replies = acks(v, 0, 2, &[]);
        replies.truncate(1);
        replies.push(large.to_vec());
        replies.push(chunk(9, 0, true, Some(3), &[7, 8, 9]));
        let mut r = sender(replies, v, DTS);
        let mut out = [0u8; 8];
        assert_eq!(r.send_large_request(&msg, &mut out), Ok(3));
        assert_eq!(out[..3], [7, 8, 9]);
        let sent = r.into_transport().sent;
        assert_eq!(sent[2][1], ReqRespCode::CHUNK_GET.0);
    }

    #[test]
    fn send_request_sends_whole_when_it_fits_and_chunks_otherwise() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let mut out = [0u8; 8];
        // Fits: one frame, the reply is returned as-is.
        let small = message(DTS);
        let mut r = sender(alloc::vec![alloc::vec![v.to_u8(), 0x04, 1, 2]], v, DTS);
        assert_eq!(r.send_request(&small, &mut out), Ok(4));
        assert_eq!(r.into_transport().sent, [small]);
        // Larger: CHUNK_SEND.
        let big = message(DTS + 1);
        let mut r = sender(acks(v, 0, 2, &[1]), v, DTS);
        assert_eq!(r.send_request(&big, &mut out), Ok(1));
        assert_eq!(r.into_transport().sent.len(), 2);
    }

    #[test]
    fn send_request_follows_a_large_response_to_a_whole_request() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let large = [
            v.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_LARGE_RESPONSE.spec_byte(),
            0,
            9,
        ];
        let mut r = sender(
            alloc::vec![large.to_vec(), chunk(9, 0, true, Some(2), &[7, 8])],
            v,
            DTS,
        );
        let mut out = [0u8; 8];
        assert_eq!(r.send_request(&message(8), &mut out), Ok(2));
        assert_eq!(out[..2], [7, 8]);
    }

    #[test]
    fn failures_are_told_apart() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let msg = message(DTS + 1);
        let mut out = [0u8; 8];
        let mut r = sender(alloc::vec![], v, DTS);
        r.peer_flags = CapFlags::EMPTY;
        assert_eq!(r.send_request(&msg, &mut out), Err(CHUNK_NOT_NEGOTIATED));
        // One byte over the Responder's MaxSPDMmsgSize: nothing is sent.
        let mut r = sender(alloc::vec![], v, DTS);
        r.peer_max_spdm_msg_size = u32::try_from(msg.len() - 1).unwrap();
        assert_eq!(r.send_request(&msg, &mut out), Err(REQUEST_TOO_LARGE));
        assert!(r.into_transport().sent.is_empty());
        // Exactly the limit is fine.
        let mut r = sender(acks(v, 0, 2, &[1]), v, DTS);
        r.peer_max_spdm_msg_size = u32::try_from(msg.len()).unwrap();
        assert_eq!(r.send_request(&msg, &mut out), Ok(1));
    }

    #[test]
    fn too_many_chunks_for_a_16_bit_sequence_is_refused_before_sending() {
        // At 42 bytes each chunk carries 28 payload bytes (24 in the first).
        const DTS: usize = 42;
        let per = DTS - (HDR + BODY);
        let first = per - LMS;
        let mut out = [0u8; 8];
        // 65537 chunks is one past what a 16-bit sequence number counts.
        let too_big = message(first + per * 65536);
        let v = SpdmVersion::V13;
        let mut r = sender(alloc::vec![], v, DTS);
        assert_eq!(r.send_request(&too_big, &mut out), Err(REQUEST_TOO_LARGE));
        assert!(r.into_transport().sent.is_empty());
        // 1.4 has 32-bit sequence numbers, so the same message goes.
        let v = SpdmVersion::V14;
        let count = chunks_needed(too_big.len(), DTS);
        let mut r = sender(acks(v, 0, count, &[1]), v, DTS);
        assert_eq!(r.send_request(&too_big, &mut out), Ok(1));
        // One chunk fewer fits in 16 bits under 1.3.
        let ok = message(first + per * 65535);
        let v = SpdmVersion::V13;
        let count = chunks_needed(ok.len(), DTS);
        assert_eq!(count, 65536);
        let mut r = sender(acks(v, 0, count, &[1]), v, DTS);
        assert_eq!(r.send_request(&ok, &mut out), Ok(1));
    }

    #[test]
    fn an_embedded_large_response_in_the_last_ack_is_fetched() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let large = [
            v.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_LARGE_RESPONSE.spec_byte(),
            0,
            9,
        ];
        let mut replies = acks(v, 0, 2, &large);
        replies.push(chunk(9, 0, true, Some(3), &[7, 8, 9]));
        let mut r = sender(replies, v, DTS);
        let mut out = [0u8; 8];
        assert_eq!(r.send_request(&message(DTS + 1), &mut out), Ok(3));
        assert_eq!(out[..3], [7, 8, 9]);
        assert_eq!(r.into_transport().sent[2][1], ReqRespCode::CHUNK_GET.0);
    }

    #[test]
    fn an_early_error_ack_must_embed_a_plain_error_at_this_version() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let large = [
            v.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_LARGE_RESPONSE.spec_byte(),
            0,
            9,
        ];
        let wrong_version = error_msg(SpdmVersion::V13, 0x01);
        let mut out = [0u8; 8];
        for embedded in [&large[..], &wrong_version[..]] {
            let mut r = sender(
                alloc::vec![ack(v, CHUNK_ACK_ATTR_EARLY_ERROR, 0, 0, embedded)],
                v,
                DTS,
            );
            assert!(r.send_request(&message(DTS * 2), &mut out).is_err());
        }
    }

    #[test]
    fn rejects_a_misbehaving_responder() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let msg = message(DTS * 2);
        let count = chunks_needed(msg.len(), DTS);
        // Every case is an otherwise-valid transfer with one defect, so the
        // only way to fail is to catch it: were the check removed, the
        // transfer would complete.
        let valid = acks(v, 0, count, &[1]);
        let with_first = |first: Vec<u8>| {
            let mut r = valid.clone();
            r[0] = first;
            r
        };
        let large = [
            v.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_LARGE_RESPONSE.spec_byte(),
            0,
            9,
        ];
        let mut wrong_version = valid[0].clone();
        wrong_version[0] = SpdmVersion::V13.to_u8();
        let mut wrong_code = valid[0].clone();
        wrong_code[1] = ReqRespCode::CHUNK_RESPONSE.0;
        let mut large_mid_transfer = valid.clone();
        large_mid_transfer.insert(0, chunk(9, 0, true, Some(1), &[7]));
        large_mid_transfer.insert(0, large.to_vec());
        let mut last_without_response = valid.clone();
        last_without_response[count - 1] = ack(v, 0, 0, u32::try_from(count - 1).unwrap(), &[]);
        let mut wrong_last_seq = valid.clone();
        wrong_last_seq[count - 1] = ack(v, 0, 0, 0, &[1]);
        let cases = [
            ("wrong handle", with_first(ack(v, 0, 1, 0, &[]))),
            ("wrong sequence number", with_first(ack(v, 0, 0, 1, &[]))),
            ("wrong sequence number on the last ack", wrong_last_seq),
            (
                "reserved attribute bit",
                with_first(ack(v, 0x02, 0, 0, &[])),
            ),
            ("wrong version", with_first(wrong_version)),
            ("wrong code", with_first(wrong_code)),
            (
                "early-error ack without an ERROR",
                with_first(ack(v, CHUNK_ACK_ATTR_EARLY_ERROR, 0, 0, &[1, 2, 3, 4])),
            ),
            ("LargeResponse before the last chunk", large_mid_transfer),
            ("last ack without a response", last_without_response),
        ];
        for (name, replies) in cases {
            let mut r = sender(replies, v, DTS);
            let mut out = [0u8; 16];
            assert!(r.send_large_request(&msg, &mut out).is_err(), "{name}");
        }
        // The unmodified script completes, so the cases above fail only on their defect.
        let mut r = sender(valid, v, DTS);
        let mut out = [0u8; 16];
        assert_eq!(r.send_large_request(&msg, &mut out), Ok(1));
    }

    #[test]
    fn a_response_larger_than_out_is_an_error() {
        const DTS: usize = 64;
        let v = SpdmVersion::V14;
        let mut r = sender(acks(v, 0, 2, &[1, 2, 3, 4]), v, DTS);
        let mut out = [0u8; 2];
        assert!(r.send_large_request(&message(DTS + 1), &mut out).is_err());
    }
}
