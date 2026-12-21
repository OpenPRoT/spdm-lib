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

//! Zero-copy SPDM PDU codec for the SPDM stack.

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

mod algorithms;
mod builder;
mod capabilities;
mod certificate;
mod challenge;
mod chunk;
mod digests;
mod end_session;
pub mod errors;
mod finish;
mod flag_macros;
mod header;
mod key_exchange;
mod measurements;
mod opaque;
mod secured_message;
mod set_certificate;
pub mod vendor_defined;
mod version;
mod wire;

pub use algorithms::{
    alg_type, AeadAlgos, AlgStructEntry, AlgorithmsRsp, AlgorithmsRspBodyFixed, AsymAlgos,
    DheAlgos, HashAlgos, KeyScheduleAlgos, MeasHashAlgos, MeasSpec, NegotiateAlgorithmsReq,
    NegotiateAlgorithmsReqBodyFixed, OtherParamSupport, ParsedAlgorithmsRsp, PqcAsymAlgos,
    MAX_ALG_STRUCT_ENTRIES,
};
pub use builder::{RequestBody, ResponseBody};
pub use capabilities::{
    CapFlags, CapabilitiesBody, CapabilitiesRsp, ExtCapFlags, GetCapabilitiesReq,
};
pub use certificate::{
    CertificateLargeRsp, CertificateLargeRspBody, CertificateRsp, CertificateRspBody,
    GetCertificateLargeReqBody, GetCertificateParam1, GetCertificateReq, GetCertificateReqBody,
    GetCertificateReqBuilder, ParsedCertificateRsp, ATTR_SLOT_SIZE_REQUESTED,
};
pub use challenge::{ChallengeAuthRsp, ChallengeReq, ChallengeReqBody, ParsedChallengeAuth};
pub use chunk::{
    ChunkGetReqBody, ChunkGetReqBodyV13, ChunkGetReqBodyV14, ChunkSendAckBodyV13,
    ChunkSendAckBodyV14, ChunkSenderBody, CHUNK_ACK_ATTR_EARLY_ERROR, CHUNK_ATTR_LAST_CHUNK,
    LARGE_MESSAGE_SIZE_FIELD_SIZE,
};
pub use digests::{DigestsRsp, DigestsRspBody, GetDigestsReqBody, ParsedDigestsRsp};
pub use end_session::{EndSessionAck, EndSessionReqBody};
pub use finish::{FinishReqBody, FinishRsp};
pub use header::{
    ReqRespCode, SpdmMsgHdrPdu, ECC_P384_SIGNATURE_SIZE, MLDSA87_SIGNATURE_SIZE,
    OPAQUE_DATA_LEN_FIELD_SIZE, REQUESTER_CONTEXT_LEN, SHA384_HASH_SIZE, SPDM_CONTEXT_LEN,
    SPDM_MSG_HDR_SIZE, SPDM_NONCE_LEN, SPDM_PREFIX_LEN, SPDM_SIGNING_CONTEXT_LEN,
};
pub use key_exchange::{
    HeartBeatPeriod, KeyExchangeReq, KeyExchangeReqBodyFixed, KeyExchangeRsp,
    ECDH_P384_EXCHANGE_DATA_SIZE, KEY_EXCHANGE_RANDOM_DATA_LEN, KEY_EXCHANGE_RSP_FIXED_BODY_SIZE,
    MAX_EXCHANGE_DATA_SIZE,
};
pub use measurements::{
    DmtfMeasurementBlockHeader, GetMeasurementsReq, GetMeasurementsReqBody, MeasurementsRsp,
    ParsedMeasurementsRsp, MEAS_ATTR_RAW_REQUESTED, MEAS_ATTR_SIGNATURE_REQUESTED,
    MEAS_BLOCK_METADATA_SIZE, MEAS_OP_ALL, SPDM_MAX_MEASUREMENT_RECORD_SIZE,
};
pub use set_certificate::{SetCertificateReqBody, SetCertificateRsp, SetCertificateRspBody};
pub use vendor_defined::{
    decode_vendor_defined_req, StandardsBodyId, VendorDefinedParam1, VendorDefinedReq,
    VendorDefinedReqPdu, VendorDefinedRspBody, VendorDefinedRspPdu,
};
pub use version::{
    GetVersionReqBody, ParsedVersionRsp, SpdmVersion, VersionNumberEntry, VersionRsp,
    VersionRspBody,
};
pub use wire::{WireError, WireReader, WireWriter};

pub use opaque::{
    encode_version_selection, parse_supported_versions, select_version, SmVersion,
    SupportedVersions, MAX_SUPPORTED_VERSION_LIST_OPAQUE_SIZE, OPAQUE_VERSION_SELECTION_SIZE,
};
pub use secured_message::{
    partial_sequence_number, secured_message_header_size, secured_message_overhead,
    SecuredMessageHeader, AES_256_GCM_TAG_SIZE, APP_DATA_LENGTH_SIZE,
};
