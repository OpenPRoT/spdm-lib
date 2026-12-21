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

//! Requester attestation steps: GET_DIGESTS, GET_CERTIFICATE, CHALLENGE,
//! GET_MEASUREMENTS — with M1/L1 transcript reconstruction and signature
//! verification against the responder's leaf public key.
//!
//! The M1 transcript (CHALLENGE_AUTH signature input) is:
//! `VCA ∥ GET_DIGESTS ∥ DIGESTS ∥ GET_CERTIFICATE* ∥ CERTIFICATE* ∥ CHALLENGE ∥
//! CHALLENGE_AUTH(no sig)`. L1 (MEASUREMENTS signature input) forks from VCA:
//! `VCA ∥ GET_MEASUREMENTS ∥ MEASUREMENTS(no sig)`. The requester must feed
//! byte-identical bytes into the shared [`Transcript`](crate::transcript) so its
//! finalized hash matches the responder's.

use spdm_codec::{
    ChallengeReq, GetCertificateReqBuilder, GetDigestsReqBody, GetMeasurementsReq,
    ParsedCertificateRsp, ParsedChallengeAuth, ParsedDigestsRsp, ParsedMeasurementsRsp,
    ReqRespCode, RequestBody, SpdmMsgHdrPdu, SpdmVersion, WireWriter, ECC_P384_SIGNATURE_SIZE,
    MEAS_ATTR_SIGNATURE_REQUESTED, MEAS_OP_ALL, MLDSA87_SIGNATURE_SIZE, REQUESTER_CONTEXT_LEN,
    SHA384_HASH_SIZE, SPDM_NONCE_LEN, SPDM_SIGNING_CONTEXT_LEN,
};
use spdm_errors::{codes::INVARIANT, PalResult};
use spdm_traits::{SpdmPalAsymAlgo, SpdmPalHash, SpdmPalRng};
use zerocopy::FromBytes;

use crate::signing::{build_signing_context, compute_tbs_hash, OP_CHALLENGE_AUTH, OP_MEASUREMENTS};

use super::{PeerVerifier, RequesterTransport, SpdmRequester, BUF_LEN, CHAIN_BUF_LEN};

/// SPDM cert-chain wire header: length(2) | reserved(2) | root_hash(48).
const SPDM_CERT_CHAIN_HDR_LEN: usize = 4 + SHA384_HASH_SIZE;

/// Result of the attestation flow.
pub struct Attestation {
    /// Number of measurement blocks returned.
    pub measurement_blocks: u8,
    /// True once both CHALLENGE_AUTH and MEASUREMENTS signatures verified.
    pub verified: bool,
}

impl<T: RequesterTransport, H: SpdmPalHash, R: SpdmPalRng, V: PeerVerifier>
    SpdmRequester<T, H, R, V>
{
    /// Runs GET_DIGESTS → GET_CERTIFICATE → CHALLENGE → GET_MEASUREMENTS,
    /// validating the cert chain and verifying both signatures. Call after
    /// [`negotiate`](Self::negotiate).
    pub fn attest(&mut self, slot_id: u8) -> PalResult<Attestation> {
        self.get_digests()?;
        let pubkey = self.get_certificate(slot_id)?;
        self.challenge(slot_id, &pubkey)?;
        let blocks = self.get_measurements(slot_id, &pubkey)?;
        Ok(Attestation {
            measurement_blocks: blocks,
            verified: true,
        })
    }

    /// GET_DIGESTS → DIGESTS. Seeds M1 with the request+response.
    fn get_digests(&mut self) -> PalResult<()> {
        let (req_buf, req_len) = self.build(&GetDigestsReqBody::default(), self.version)?;
        self.transport
            .send(req_buf.get(..req_len).ok_or(INVARIANT)?)?;
        self.append_m1_from_scratch(req_len)?;

        let (code, msg, n) = self.recv()?;
        if code != ReqRespCode::DIGESTS {
            return Err(INVARIANT);
        }
        let _ = ParsedDigestsRsp::parse(msg.get(SpdmMsgHdrPdu::SIZE..n).ok_or(INVARIANT)?)
            .map_err(|_| INVARIANT)?;
        self.append_m1(msg.get(..n).ok_or(INVARIANT)?)?;
        Ok(())
    }

    /// GET_CERTIFICATE (chunked) → reassemble raw DER chain → validate chain →
    /// return leaf public key. Feeds every request/response into M1.
    fn get_certificate(&mut self, slot_id: u8) -> PalResult<V::PubKey> {
        let mut chain = [0u8; CHAIN_BUF_LEN];
        let mut total: usize = 0;
        let mut offset: u16 = 0;
        let version = self.version;

        loop {
            let req = GetCertificateReqBuilder {
                slot_id,
                attributes: 0,
                offset,
                // Ask for what one response can carry (8 bytes of CERTIFICATE
                // framing), or a large chain draws ResponseTooLarge.
                length: (self.config.data_transfer_size as usize)
                    .saturating_sub(8)
                    .min(0xFFFF) as u16,
            };
            let (req_buf, req_len) = self.build(&req, version)?;
            self.transport
                .send(req_buf.get(..req_len).ok_or(INVARIANT)?)?;
            self.append_m1_from_scratch(req_len)?;

            let (code, msg, n) = self.recv()?;
            if code != ReqRespCode::CERTIFICATE {
                return Err(INVARIANT);
            }
            self.append_m1(msg.get(..n).ok_or(INVARIANT)?)?;

            let cert =
                ParsedCertificateRsp::parse(msg.get(SpdmMsgHdrPdu::SIZE..n).ok_or(INVARIANT)?)
                    .map_err(|_| INVARIANT)?;
            let end = total + cert.portion.len();
            chain
                .get_mut(total..end)
                .ok_or(INVARIANT)?
                .copy_from_slice(cert.portion);
            total = end;
            offset = offset.wrapping_add(cert.portion_length);

            // A responder that claims more remains but sends nothing would
            // otherwise keep this loop spinning.
            if cert.portion_length == 0 && cert.remainder_length != 0 {
                return Err(INVARIANT);
            }

            if cert.remainder_length == 0 {
                break;
            }
        }

        self.verifier
            .validate_chain(chain.get(SPDM_CERT_CHAIN_HDR_LEN..total).ok_or(INVARIANT)?)
    }

    /// CHALLENGE → CHALLENGE_AUTH, verifying the M1 signature.
    fn challenge(&mut self, slot_id: u8, pubkey: &V::PubKey) -> PalResult<()> {
        let version = self.version;
        let requester_context =
            (version >= SpdmVersion::V13).then_some([0u8; REQUESTER_CONTEXT_LEN]);
        let mut nonce = [0u8; SPDM_NONCE_LEN];
        self.rng.fill_random(&mut nonce)?;
        let req = ChallengeReq {
            slot_id,
            meas_summary_hash_type: 0, // none (this milestone)
            nonce,
            requester_context,
        };
        let (req_buf, req_len) = self.build(&req, version)?;
        self.transport
            .send(req_buf.get(..req_len).ok_or(INVARIANT)?)?;
        self.append_m1_from_scratch(req_len)?;

        let (code, msg, n) = self.recv()?;
        if code != ReqRespCode::CHALLENGE_AUTH {
            return Err(INVARIANT);
        }
        let parsed = ParsedChallengeAuth::parse_with_sig_len(
            msg.get(SpdmMsgHdrPdu::SIZE..n).ok_or(INVARIANT)?,
            false,
            requester_context.is_some(),
            self.sig_len(),
        )
        .map_err(|_| INVARIANT)?;

        let sig = parsed.signature;
        // M1 covers header + body-without-signature.
        let m1_len = SpdmMsgHdrPdu::SIZE + parsed.no_sig_prefix.len();

        let m1_hash = self.finalize_m1(&msg, m1_len)?;
        self.verify_signature(pubkey, version, OP_CHALLENGE_AUTH, &m1_hash, sig)
    }

    /// GET_MEASUREMENTS (signed, all blocks) → MEASUREMENTS, verifying the L1
    /// signature. Returns the number of measurement blocks.
    fn get_measurements(&mut self, slot_id: u8, pubkey: &V::PubKey) -> PalResult<u8> {
        let version = self.version;
        let requester_context =
            (version >= SpdmVersion::V13).then_some([0u8; REQUESTER_CONTEXT_LEN]);
        let mut nonce = [0u8; SPDM_NONCE_LEN];
        self.rng.fill_random(&mut nonce)?;
        let req = GetMeasurementsReq {
            attributes: MEAS_ATTR_SIGNATURE_REQUESTED,
            measurement_operation: MEAS_OP_ALL,
            nonce: Some(nonce),
            slot_id,
            requester_context,
        };
        let (req_buf, req_len) = self.build(&req, version)?;
        self.transport
            .send(req_buf.get(..req_len).ok_or(INVARIANT)?)?;
        // L1 forks from VCA; GET_MEASUREMENTS request is first into L1.
        self.append_l1_from_scratch(req_len)?;

        let (code, msg, n) = self.recv()?;
        if code != ReqRespCode::MEASUREMENTS {
            return Err(INVARIANT);
        }
        let parsed = ParsedMeasurementsRsp::parse_with_sig_len(
            msg.get(SpdmMsgHdrPdu::SIZE..n).ok_or(INVARIANT)?,
            self.sig_len(),
            requester_context.is_some(),
        )
        .map_err(|_| INVARIANT)?;

        let sig = parsed.signature;
        let blocks = parsed.number_of_blocks;
        let l1_len = SpdmMsgHdrPdu::SIZE + parsed.no_sig_prefix.len();

        let l1_hash = self.finalize_l1(&msg, l1_len)?;
        self.verify_signature(pubkey, version, OP_MEASUREMENTS, &l1_hash, sig)?;
        Ok(blocks)
    }

    // ---- helpers ------------------------------------------------------------

    /// Encode `req` with `version` into `self.buf`; return `(buf_copy, len)`.
    fn build<B: RequestBody>(
        &mut self,
        req: &B,
        version: SpdmVersion,
    ) -> PalResult<([u8; BUF_LEN], usize)> {
        let mut w = WireWriter::new(&mut self.buf);
        req.encode_with_header(version, &mut w)
            .map_err(|_| INVARIANT)?;
        let len = w.position();
        let mut out = [0u8; BUF_LEN];
        super::copy_prefix(&mut out, &self.buf, len)?;
        Ok((out, len))
    }

    /// Receive one response into an owned buffer; returns `(code, bytes, len)`.
    /// An `ERROR(LargeResponse)` is followed through `CHUNK_GET` and the
    /// reassembled response is returned as if it had arrived whole.
    fn recv(&mut self) -> PalResult<(ReqRespCode, [u8; BUF_LEN], usize)> {
        let mut n = self.transport.recv(&mut self.buf)?;
        let mut msg = [0u8; BUF_LEN];
        let handle =
            super::chunk::large_response_handle(super::copy_prefix(&mut msg, &self.buf, n)?);
        if let Some(handle) = handle {
            n = self.fetch_large_response(handle, &mut msg)?;
        }
        let (hdr, _) = SpdmMsgHdrPdu::ref_from_prefix(msg.get(..n).ok_or(INVARIANT)?)
            .map_err(|_| INVARIANT)?;
        Ok((hdr.code, msg, n))
    }

    /// Append the first `len` bytes currently in `self.buf` to M1. Used right
    /// after `build` (which left the request in `self.buf`) so we don't need to
    /// re-borrow the returned copy while `self` is borrowed for the append.
    fn append_m1_from_scratch(&mut self, len: usize) -> PalResult<()> {
        let mut tmp = [0u8; BUF_LEN];
        let tmp = super::copy_prefix(&mut tmp, &self.buf, len)?;
        self.append_m1(tmp)
    }

    fn append_l1_from_scratch(&mut self, len: usize) -> PalResult<()> {
        let mut tmp = [0u8; BUF_LEN];
        let tmp = super::copy_prefix(&mut tmp, &self.buf, len)?;
        self.append_l1(tmp)
    }

    /// Signature length for the negotiated algorithm.
    fn sig_len(&self) -> usize {
        match self.sig_algo {
            SpdmPalAsymAlgo::EccP384 => ECC_P384_SIGNATURE_SIZE,
            SpdmPalAsymAlgo::MlDsa87 => MLDSA87_SIGNATURE_SIZE,
        }
    }

    /// Verifies `sig` over transcript hash `hash` for operation `op` with the
    /// negotiated algorithm: ECDSA P-384 over the TBS digest, or ML-DSA-87 over
    /// the raw `signing context ‖ hash` message with `op` as the FIPS 204 context.
    fn verify_signature(
        &self,
        pubkey: &V::PubKey,
        version: SpdmVersion,
        op: &'static [u8],
        hash: &[u8; SHA384_HASH_SIZE],
        sig: &[u8],
    ) -> PalResult<()> {
        if sig.len() != self.sig_len() {
            return Err(INVARIANT);
        }
        let ctx = build_signing_context(version, op);
        match self.sig_algo {
            SpdmPalAsymAlgo::EccP384 => {
                let tbs = compute_tbs_hash(&self.hash, &ctx, hash)?;
                self.verifier.verify_p384(pubkey, &tbs, sig)
            }
            SpdmPalAsymAlgo::MlDsa87 => {
                let mut message = [0u8; SPDM_SIGNING_CONTEXT_LEN + SHA384_HASH_SIZE];
                message[..SPDM_SIGNING_CONTEXT_LEN].copy_from_slice(&ctx);
                message[SPDM_SIGNING_CONTEXT_LEN..].copy_from_slice(hash);
                self.verifier.verify_mldsa87(pubkey, op, &message, sig)
            }
        }
    }

    /// Append `msg[..m1_len]` (header + body-without-sig) to M1, finalize M1,
    /// and return the M1 hash.
    fn finalize_m1(
        &mut self,
        msg: &[u8; BUF_LEN],
        m1_len: usize,
    ) -> PalResult<[u8; SHA384_HASH_SIZE]> {
        self.append_m1(msg.get(..m1_len).ok_or(INVARIANT)?)?;
        let mut m1_hash = [0u8; SHA384_HASH_SIZE];
        self.transcript.finalize_m1(&self.hash, &mut m1_hash)?;
        Ok(m1_hash)
    }

    /// Append `msg[..l1_len]` to L1, finalize L1, return the L1 hash.
    fn finalize_l1(
        &mut self,
        msg: &[u8; BUF_LEN],
        l1_len: usize,
    ) -> PalResult<[u8; SHA384_HASH_SIZE]> {
        self.append_l1(msg.get(..l1_len).ok_or(INVARIANT)?)?;
        let mut l1_hash = [0u8; SHA384_HASH_SIZE];
        self.transcript.finalize_l1(&self.hash, &mut l1_hash)?;
        Ok(l1_hash)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use spdm_codec::{CertificateRsp, ResponseBody, WireWriter};

    use super::*;
    use crate::requester::test_support::scripted_requester;

    const VERSION: SpdmVersion = SpdmVersion::V13;
    const SLOT: u8 = 0;

    fn certificate_rsp(portion: &[u8], remainder_length: u16) -> Vec<u8> {
        let rsp = CertificateRsp {
            slot_id: SLOT,
            param2: 0,
            portion_length: portion.len() as u16,
            remainder_length,
            chain_portion: portion,
        };
        let mut buf = alloc::vec![0u8; SpdmMsgHdrPdu::SIZE + rsp.body_size()];
        let mut w = WireWriter::new(&mut buf);
        rsp.encode_with_header(VERSION, &mut w).unwrap();
        buf
    }

    #[test]
    fn rejects_empty_portion_that_claims_more_remains() {
        let stall = certificate_rsp(&[], 1);
        let mut r = scripted_requester(alloc::vec![stall.clone(), stall.clone(), stall], VERSION);
        // M1 forks from VCA, so the transcript needs one before GET_CERTIFICATE.
        r.append_vca(&[]).unwrap();

        assert!(r.get_certificate(SLOT).is_err());
        // Only the first GET_CERTIFICATE goes out; the loop does not re-ask.
        assert_eq!(r.into_transport().sent.len(), 1);
    }

    /// Records what the ML-DSA verifier is asked to check.
    struct Recorder(core::cell::RefCell<Option<(Vec<u8>, Vec<u8>)>>);
    impl PeerVerifier for Recorder {
        type PubKey = ();
        fn validate_chain(&self, _: &[u8]) -> PalResult<()> {
            Ok(())
        }
        fn verify_p384(&self, _: &(), _: &[u8; 48], _: &[u8]) -> PalResult<()> {
            Err(INVARIANT)
        }
        fn verify_mldsa87(&self, _: &(), op: &[u8], msg: &[u8], _: &[u8]) -> PalResult<()> {
            *self.0.borrow_mut() = Some((op.to_vec(), msg.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn challenge_at_v14_verifies_with_v14_signing_context() {
        use crate::requester::test_support::{NoHash, NoRng, Script};
        use crate::requester::RequesterConfig;
        use spdm_codec::ChallengeAuthRsp;

        let v14 = SpdmVersion::V14;
        let sig = [0u8; MLDSA87_SIGNATURE_SIZE];
        let rsp = ChallengeAuthRsp {
            slot_id: SLOT,
            cert_chain_hash: &[0; SHA384_HASH_SIZE],
            nonce: &[0; SPDM_NONCE_LEN],
            meas_summary_hash: None,
            opaque_len: 0,
            requester_context: Some(&[0; REQUESTER_CONTEXT_LEN]),
            signature: &sig,
        };
        let mut wire = alloc::vec![0u8; SpdmMsgHdrPdu::SIZE + rsp.body_size()];
        rsp.encode_with_header(v14, &mut WireWriter::new(&mut wire))
            .unwrap();

        let transport = Script {
            replies: alloc::vec![wire].into(),
            sent: Vec::new(),
        };
        let mut r = SpdmRequester::with_config(
            transport,
            NoHash,
            NoRng,
            Recorder(Default::default()),
            RequesterConfig::default(),
        );
        r.version = v14;
        r.sig_algo = SpdmPalAsymAlgo::MlDsa87;
        r.append_vca(&[]).unwrap();
        r.challenge(SLOT, &()).unwrap();

        // Request: 1.4 header plus the 1.3+ RequesterContext (NoRng nonce is zero).
        let want = ChallengeReq {
            slot_id: SLOT,
            meas_summary_hash_type: 0,
            nonce: [0; SPDM_NONCE_LEN],
            requester_context: Some([0; REQUESTER_CONTEXT_LEN]),
        };
        let mut expected = alloc::vec![0u8; SpdmMsgHdrPdu::SIZE + want.body_size()];
        want.encode_with_header(v14, &mut WireWriter::new(&mut expected))
            .unwrap();

        // Verification: the signed message leads with the 1.4 signing context.
        let (op, msg) = r.verifier.0.borrow().clone().unwrap();
        let ctx = build_signing_context(v14, OP_CHALLENGE_AUTH);
        assert_eq!(op, OP_CHALLENGE_AUTH);
        assert_eq!(&msg[..SPDM_SIGNING_CONTEXT_LEN], &ctx[..]);
        assert!(ctx.starts_with(b"dmtf-spdm-v1.4.*"));

        assert_eq!(r.into_transport().sent, alloc::vec![expected]);
    }
}
