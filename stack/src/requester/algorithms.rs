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

//! Requester step: `NEGOTIATE_ALGORITHMS` → `ALGORITHMS` (DSP0274 §10.4).

use spdm_codec::{
    AlgStructEntry, AsymAlgos, HashAlgos, NegotiateAlgorithmsReq, ParsedAlgorithmsRsp,
    PqcAsymAlgos, ReqRespCode, RequestBody, SpdmMsgHdrPdu, SpdmVersion, WireWriter,
};
use spdm_errors::{codes::INVARIANT, PalResult};
use spdm_traits::{SpdmPalAsymAlgo, SpdmPalHash, SpdmPalRng};
use zerocopy::FromBytes;

use super::{PeerVerifier, RequesterTransport, SpdmRequester};

impl<T: RequesterTransport, H: SpdmPalHash, R: SpdmPalRng, V: PeerVerifier>
    SpdmRequester<T, H, R, V>
{
    /// Sends `NEGOTIATE_ALGORITHMS` offering the requester's configured
    /// algorithms (DHE + AEAD + KeySchedule AlgStructs, no extended algs) and
    /// returns the responder's selections.
    pub fn negotiate_algorithms(&mut self, version: SpdmVersion) -> PalResult<ParsedAlgorithmsRsp> {
        let cfg = self.config;
        let req = NegotiateAlgorithmsReq {
            measurement_spec: cfg.measurement_spec,
            other_param_support: cfg.other_param_support,
            base_asym_algo: cfg.base_asym_algo,
            base_hash_algo: cfg.base_hash_algo,
            // The PQC field is reserved before 1.4.
            pqc_asym_algo: if version >= SpdmVersion::V14 {
                cfg.pqc_asym_algo
            } else {
                PqcAsymAlgos::EMPTY
            },
            alg_structs: [
                Some(AlgStructEntry::dhe(cfg.dhe)),
                Some(AlgStructEntry::aead(cfg.aead)),
                Some(AlgStructEntry::key_schedule(cfg.key_schedule)),
                None,
            ],
        };
        let mut w = WireWriter::new(&mut self.buf);
        req.encode_with_header(version, &mut w)
            .map_err(|_| INVARIANT)?;
        let len = w.position();
        // NEGOTIATE_ALGORITHMS is small and bounded; copy out for the send.
        let mut out = [0u8; 64];
        if len > out.len() {
            return Err(INVARIANT);
        }
        out[..len].copy_from_slice(&self.buf[..len]);
        self.transport.send(&out[..len])?;
        // NEGOTIATE_ALGORITHMS request contributes to VCA.
        self.append_vca(&out[..len])?;

        // Receive ALGORITHMS.
        let n = self.transport.recv(&mut self.buf)?;
        let mut resp = [0u8; 128];
        if n > resp.len() {
            return Err(INVARIANT);
        }
        resp[..n].copy_from_slice(&self.buf[..n]);
        let msg = &resp[..n];
        let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(msg).map_err(|_| INVARIANT)?;
        if hdr.code != ReqRespCode::ALGORITHMS || hdr.version != version.to_u8() {
            return Err(INVARIANT);
        }
        let parsed = ParsedAlgorithmsRsp::parse(body).map_err(|_| INVARIANT)?;
        // ALGORITHMS response contributes to VCA.
        self.append_vca(msg)?;

        // The transcripts are hashed with SHA-384 only.
        if parsed.base_hash_sel.into_bits() != HashAlgos::SHA_384.into_bits()
            || !cfg.base_hash_algo.contains(HashAlgos::SHA_384)
        {
            return Err(INVARIANT);
        }

        // The connection signs with exactly one algorithm. Accept only what we
        // offered; anything else is a protocol error. PqcAsymSel is reserved
        // before 1.4, so it is ignored there.
        self.sig_algo = if version >= SpdmVersion::V14 && !parsed.pqc_asym_sel.is_empty() {
            if !parsed.base_asym_sel.is_empty()
                || parsed.pqc_asym_sel.into_bits() != PqcAsymAlgos::ML_DSA_87.into_bits()
                || !cfg.pqc_asym_algo.contains(PqcAsymAlgos::ML_DSA_87)
            {
                return Err(INVARIANT);
            }
            SpdmPalAsymAlgo::MlDsa87
        } else {
            if parsed.base_asym_sel.into_bits() != AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
                || !cfg.base_asym_algo.contains(AsymAlgos::ECDSA_ECC_NIST_P384)
            {
                return Err(INVARIANT);
            }
            SpdmPalAsymAlgo::EccP384
        };
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use spdm_codec::{
        AeadAlgos, AlgorithmsRsp, DheAlgos, KeyScheduleAlgos, MeasHashAlgos, MeasSpec,
        OtherParamSupport, ResponseBody,
    };

    use super::*;
    use crate::requester::test_support::scripted_requester;

    fn algorithms(
        version: SpdmVersion,
        asym: AsymAlgos,
        hash: HashAlgos,
        pqc: PqcAsymAlgos,
    ) -> Vec<u8> {
        let rsp = AlgorithmsRsp {
            measurement_spec_sel: MeasSpec::DMTF,
            other_param_support: OtherParamSupport::OPAQUE_DATA_FMT1,
            meas_hash_algo: MeasHashAlgos::SHA_384,
            base_asym_sel: asym,
            base_hash_sel: hash,
            pqc_asym_sel: pqc,
            alg_structs: [
                Some(AlgStructEntry::dhe(DheAlgos::SECP_384_R1)),
                Some(AlgStructEntry::aead(AeadAlgos::AES_256_GCM)),
                Some(AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM)),
                None,
            ],
        };
        let mut buf = [0u8; 128];
        let mut w = WireWriter::new(&mut buf);
        rsp.encode_with_header(version, &mut w).unwrap();
        let len = w.position();
        buf[..len].to_vec()
    }

    fn negotiate(version: SpdmVersion, reply: Vec<u8>) -> PalResult<SpdmPalAsymAlgo> {
        let mut r = scripted_requester(alloc::vec![reply], version);
        r.negotiate_algorithms(version)?;
        Ok(r.sig_algo)
    }

    const P384: AsymAlgos = AsymAlgos::ECDSA_ECC_NIST_P384;
    const SHA384: HashAlgos = HashAlgos::SHA_384;

    #[test]
    fn accepts_offered_classical_selection() {
        for version in [SpdmVersion::V12, SpdmVersion::V13, SpdmVersion::V14] {
            let reply = algorithms(version, P384, SHA384, PqcAsymAlgos::EMPTY);
            assert_eq!(negotiate(version, reply), Ok(SpdmPalAsymAlgo::EccP384));
        }
    }

    #[test]
    fn accepts_offered_pqc_selection() {
        let version = SpdmVersion::V14;
        let reply = algorithms(version, AsymAlgos::EMPTY, SHA384, PqcAsymAlgos::ML_DSA_87);
        assert_eq!(negotiate(version, reply), Ok(SpdmPalAsymAlgo::MlDsa87));
    }

    #[test]
    fn ignores_reserved_pqc_selection_before_1_4() {
        let version = SpdmVersion::V13;
        let reply = algorithms(version, P384, SHA384, PqcAsymAlgos::ML_DSA_87);
        assert_eq!(negotiate(version, reply), Ok(SpdmPalAsymAlgo::EccP384));
    }

    #[test]
    fn rejects_unoffered_or_missing_asym_selection() {
        for version in [SpdmVersion::V12, SpdmVersion::V14] {
            for asym in [AsymAlgos::EMPTY, AsymAlgos::ECDSA_ECC_NIST_P256] {
                let reply = algorithms(version, asym, SHA384, PqcAsymAlgos::EMPTY);
                assert_eq!(negotiate(version, reply), Err(INVARIANT));
            }
        }
    }

    #[test]
    fn rejects_unoffered_or_missing_hash_selection() {
        for hash in [HashAlgos::EMPTY, HashAlgos::SHA_256] {
            let version = SpdmVersion::V13;
            let reply = algorithms(version, P384, hash, PqcAsymAlgos::EMPTY);
            assert_eq!(negotiate(version, reply), Err(INVARIANT));
        }
    }

    #[test]
    fn rejects_response_at_another_version() {
        let reply = algorithms(SpdmVersion::V12, P384, SHA384, PqcAsymAlgos::EMPTY);
        assert_eq!(negotiate(SpdmVersion::V13, reply), Err(INVARIANT));
    }
}
