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

extern crate std;

use super::*;
use spdm_codec::{ReqRespCode, SpdmVersion};
use spdm_traits::{NoVdmBackend, SecuredMessageBinding, SpdmPalAlloc};

use crate::test_support as support;
use support::{
    established_session, secured_app_data, secured_io, secured_record, secured_spdm_response,
    TestPal,
};

#[test]
fn replay_authentication_failure_destroys_session_and_rejects_stale_record() {
    for (header_size, send_len_alignment) in [(0, 1), (1, 1), (8, 4)] {
        replay_authentication_failure(header_size, send_len_alignment);
    }
}

fn replay_authentication_failure(header_size: usize, send_len_alignment: usize) {
    let pal = TestPal {
        header_size,
        send_len_alignment,
        ..TestPal::default()
    };
    let (mut state, mut sessions, session_id) = established_session(&pal);
    state.transcript.append_vca(&pal, b"VCA").unwrap();
    let request = [SpdmVersion::V12.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0];
    let io = secured_io(session_id, &request);

    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    assert_eq!(
        secured_spdm_response(&response[header_size..])[1],
        ReqRespCode::DIGESTS.0
    );
    assert!(sessions.find(session_id).is_some());

    pal.aead_decrypt_error
        .set(Some(spdm_errors::codes::INVARIANT));
    let replay_response =
        handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
            .unwrap()
            .unwrap();
    assert_eq!(
        secured_spdm_response(&replay_response[header_size..])[1],
        ReqRespCode::ERROR.0
    );
    assert!(sessions.find(session_id).is_none());

    assert!(
        handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend,)
            .unwrap()
            .is_none()
    );
}

#[test]
fn invalid_end_session_preserves_session_for_valid_teardown_and_reuse() {
    for (header_size, send_len_alignment) in [(0, 1), (1, 1), (8, 4)] {
        invalid_end_session_and_reuse(header_size, send_len_alignment);
    }
}

fn invalid_end_session_and_reuse(header_size: usize, send_len_alignment: usize) {
    let pal = TestPal {
        header_size,
        send_len_alignment,
        ..TestPal::default()
    };
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let invalid_io = secured_io(
        session_id,
        &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0],
    );

    let error_response =
        handle_secured_request(&mut state, &mut sessions, &pal, &invalid_io, &NoVdmBackend)
            .unwrap()
            .unwrap();
    assert_eq!(
        secured_spdm_response(&error_response[header_size..])[1],
        ReqRespCode::ERROR.0
    );
    assert!(sessions.find(session_id).is_some());

    let valid_io = secured_io(
        session_id,
        &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0, 0],
    );
    let response =
        handle_secured_request(&mut state, &mut sessions, &pal, &valid_io, &NoVdmBackend)
            .unwrap()
            .unwrap();
    assert_eq!(
        secured_spdm_response(&response[header_size..]),
        [
            SpdmVersion::V12.to_u8(),
            ReqRespCode::END_SESSION_ACK.0,
            0,
            0,
        ]
    );
    assert!(sessions.find(session_id).is_none());
    assert!(
        handle_secured_request(&mut state, &mut sessions, &pal, &valid_io, &NoVdmBackend,)
            .unwrap()
            .is_none()
    );

    let replacement = sessions
        .create_session(0x4321, SpdmVersion::V12, |info| pal.alloc_persistent(info))
        .unwrap();
    assert_ne!(replacement, session_id);
    assert!(sessions.find(replacement).is_some());
}

#[test]
fn invalid_finish_releases_session_for_fresh_finish_and_teardown_on_both_layouts() {
    let mut baseline = None;
    for (header_size, send_len_alignment) in [(1, 1), (8, 4)] {
        let pal = TestPal {
            header_size,
            send_len_alignment,
            ..TestPal::default()
        };
        let (mut state, mut sessions, session_id) = support::handshake_session(&pal);
        state.transcript.append_vca(&pal, b"VCA").unwrap();
        sessions
            .find_mut(session_id)
            .unwrap()
            .transcript
            .init_from_running(&pal, state.transcript.vca.as_ref().unwrap())
            .unwrap();
        let prefix = [SpdmVersion::V12.to_u8(), ReqRespCode::FINISH.0, 0, 0];
        let mut request = prefix.to_vec();
        request.extend_from_slice(&[0xff; support::SHA384_DIGEST_SIZE]);
        let invalid = secured_io(session_id, &request);
        let response =
            handle_secured_request(&mut state, &mut sessions, &pal, &invalid, &NoVdmBackend)
                .unwrap()
                .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..])[1],
            ReqRespCode::ERROR.0
        );
        assert_eq!(
            secured_spdm_response(&response[header_size..])[2],
            crate::error::SPDM_DECRYPT_ERROR.spec_byte()
        );
        assert!(sessions.find(session_id).is_none());
        assert!(
            handle_secured_request(&mut state, &mut sessions, &pal, &invalid, &NoVdmBackend,)
                .unwrap()
                .is_none()
        );

        let fresh_id = sessions
            .create_session(0x1234, SpdmVersion::V12, |info| pal.alloc_persistent(info))
            .unwrap();
        assert_ne!(fresh_id, session_id);
        let session = sessions.find_mut(fresh_id).unwrap();
        session
            .transcript
            .init_from_running(&pal, state.transcript.vca.as_ref().unwrap())
            .unwrap();
        session.key_schedule.set_dhe_secret(1);
        session
            .key_schedule
            .generate_handshake_keys(&pal, &invalid, &[0; support::SHA384_DIGEST_SIZE])
            .unwrap();
        let mut request = prefix.to_vec();
        request.extend_from_slice(&support::test_digest(&prefix));
        let valid = secured_io(fresh_id, &request);
        let response =
            handle_secured_request(&mut state, &mut sessions, &pal, &valid, &NoVdmBackend)
                .unwrap()
                .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..]),
            [SpdmVersion::V12.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
        );
        assert!(
            sessions.find(fresh_id).unwrap().state == crate::session::SessionState::Established
        );

        let end = secured_io(
            fresh_id,
            &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0, 0],
        );
        let response = handle_secured_request(&mut state, &mut sessions, &pal, &end, &NoVdmBackend)
            .unwrap()
            .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..]),
            [
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION_ACK.0,
                0,
                0
            ]
        );
        assert!(sessions.find(fresh_id).is_none());
        let transcript_inputs = pal.hash_finishes.borrow().clone();
        assert!(transcript_inputs
            .iter()
            .any(|bytes| bytes.starts_with(b"VCA") && bytes.ends_with(&prefix)));
        if let Some(expected) = &baseline {
            assert_eq!(&transcript_inputs, expected);
        } else {
            baseline = Some(transcript_inputs);
        }
    }
}

#[test]
fn end_session_ignores_reserved_fields_and_removes_session() {
    for (attributes, reserved) in [(0x02, 0), (0, 1)] {
        let pal = TestPal::default();
        let (mut state, mut sessions, session_id) = established_session(&pal);
        let io = secured_io(
            session_id,
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION.0,
                attributes,
                reserved,
            ],
        );

        let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
            .unwrap()
            .unwrap();

        assert_eq!(
            secured_spdm_response(&response),
            [
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION_ACK.0,
                0,
                0,
            ]
        );
        assert!(sessions.find(session_id).is_none());
    }
}

const MCTP: SecuredMessageBinding = SecuredMessageBinding::Mctp;
const MCTP_MSG_TYPE_SPDM: u8 = 0x05;
const GET_DIGESTS: [u8; 4] = [0x12, ReqRespCode::GET_DIGESTS.0, 0, 0];

fn mctp_pal() -> TestPal {
    TestPal {
        secured_message_binding: MCTP,
        ..TestPal::default()
    }
}

fn mctp_get_digests(session_id: u32, sequence_number: u64, random_data: &[u8]) -> support::TestIo {
    let mut app_data = std::vec![MCTP_MSG_TYPE_SPDM];
    app_data.extend_from_slice(&GET_DIGESTS);
    secured_record(MCTP, session_id, sequence_number, &app_data, random_data)
}

#[test]
fn mctp_binding_carries_sequence_number_and_message_type() {
    let pal = mctp_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    state.transcript.append_vca(&pal, b"VCA").unwrap();

    for sequence_number in 0..3 {
        let io = mctp_get_digests(session_id, sequence_number, &[0xEE; 7]);
        let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
            .unwrap()
            .unwrap();
        assert_eq!(pal.last_aead_decrypt_sequence.get(), Some(sequence_number));

        let (header, app_data) = secured_app_data(MCTP, &response);
        assert_eq!(header.session_id, session_id);
        assert_eq!(header.sequence_number, sequence_number);
        assert_eq!(app_data[0], MCTP_MSG_TYPE_SPDM);
        assert_eq!(app_data[2], ReqRespCode::DIGESTS.0);
    }
}

#[test]
fn mctp_binding_compares_low_two_bytes_of_sequence_number() {
    let pal = mctp_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    state.transcript.append_vca(&pal, b"VCA").unwrap();
    let session = sessions.find_mut(session_id).unwrap();
    for _ in 0..0x1_0001 {
        session
            .key_schedule
            .decrypt(
                &pal,
                crate::key_schedule::SessionKeyType::RequestDataKey,
                0x12,
                &[],
                &[],
                &[0; 16],
                &mut [],
            )
            .unwrap();
    }

    // The record carries 0x0001, the low two bytes of 0x1_0001.
    let io = mctp_get_digests(session_id, 0x0001, &[]);
    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    assert_eq!(pal.last_aead_decrypt_sequence.get(), Some(0x1_0001));
    assert_eq!(
        secured_app_data(MCTP, &response).1[2],
        ReqRespCode::DIGESTS.0
    );
}

#[test]
fn mctp_binding_wrong_sequence_number_is_a_decrypt_error() {
    let pal = mctp_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let io = mctp_get_digests(session_id, 1, &[]);

    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    let (_, app_data) = secured_app_data(MCTP, &response);
    assert_eq!(app_data[2], ReqRespCode::ERROR.0);
    assert_eq!(app_data[3], crate::error::SPDM_DECRYPT_ERROR.spec_byte());
    assert_eq!(pal.last_aead_decrypt_sequence.get(), None);
    assert!(sessions.find(session_id).is_none());
}

#[test]
fn malformed_record_length_is_a_decrypt_error() {
    for length in [AES_256_GCM_TAG_SIZE as u16 - 1, u16::MAX] {
        let pal = mctp_pal();
        let (mut state, mut sessions, session_id) = established_session(&pal);
        let io = mctp_get_digests(session_id, 0, &[]);
        let mut request = spdm_traits::SpdmPalIo::request(&io).to_vec();
        // The MCTP header is Session ID (4), Sequence Number (2), Length (2).
        request[6..8].copy_from_slice(&length.to_le_bytes());
        let io = support::TestIo::secured(request);

        let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
            .unwrap()
            .unwrap();
        let (_, app_data) = secured_app_data(MCTP, &response);
        assert_eq!(app_data[2], ReqRespCode::ERROR.0);
        assert_eq!(app_data[3], crate::error::SPDM_DECRYPT_ERROR.spec_byte());
        assert_eq!(pal.last_aead_decrypt_sequence.get(), None);
        assert!(sessions.find(session_id).is_none());
    }
}

#[test]
fn record_without_decrypt_buffer_is_dropped() {
    let pal = mctp_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    state.transcript.append_vca(&pal, b"VCA").unwrap();

    pal.next_alloc_bytes_error
        .set(Some(spdm_errors::codes::OUT_OF_MEMORY));
    let io = mctp_get_digests(session_id, 0, &[]);
    assert!(
        handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
            .unwrap()
            .is_none()
    );
    assert!(sessions.find(session_id).is_some());

    // Neither sequence number moved, so the session carries on.
    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    let (header, app_data) = secured_app_data(MCTP, &response);
    assert_eq!(header.sequence_number, 0);
    assert_eq!(app_data[2], ReqRespCode::DIGESTS.0);
}

#[test]
fn mctp_binding_rejects_app_data_without_message_type() {
    let pal = mctp_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let io = secured_record(MCTP, session_id, 0, &GET_DIGESTS, &[]);

    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    assert_eq!(secured_app_data(MCTP, &response).1[2], ReqRespCode::ERROR.0);
}

#[test]
fn app_data_length_past_plaintext_is_rejected() {
    let pal = TestPal::default();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let io = secured_io(session_id, &GET_DIGESTS);
    let mut request = spdm_traits::SpdmPalIo::request(&io).to_vec();
    // Application Data Length follows the 6-byte header.
    request[6] += 1;
    let io = support::TestIo::secured(request);

    let response = handle_secured_request(&mut state, &mut sessions, &pal, &io, &NoVdmBackend)
        .unwrap()
        .unwrap();
    assert_eq!(secured_spdm_response(&response)[1], ReqRespCode::ERROR.0);
}
