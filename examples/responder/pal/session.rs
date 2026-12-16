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

//! Session crypto on the host: P-384 ECDH, HKDF and HMAC with SHA-384, and
//! AES-256-GCM.
//!
//! A key handle holds the key bytes. The ECDH context holds the ephemeral
//! private scalar.

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p384::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p384::{EncodedPoint, PublicKey, SecretKey};
use sha2::Sha384;
use spdm_codec::SpdmVersion;
use spdm_errors::{codes::INVARIANT, PalResult};
use spdm_stack::key_schedule::spdm_version_str;
use spdm_traits::SpdmPalSessionCrypto;

use super::HostPal;

/// Bytes of a P-384 coordinate.
const COORDINATE_SIZE: usize = 48;
const IV_SIZE: usize = 12;
const TAG_SIZE: usize = 16;

/// Key bytes.
#[derive(Clone)]
pub struct SessionKey(Vec<u8>);

/// HKDF-Expand of `secret` with the SPDM `BinConcat` of `size`, the version
/// string, `label` and an empty context.
fn derive(secret: &SessionKey, spdm_version: u8, label: &[u8], out: &mut [u8]) -> PalResult<()> {
    let version = SpdmVersion::from_u8(spdm_version).ok_or(INVARIANT)?;
    let size = u16::try_from(out.len()).map_err(|_| INVARIANT)?;
    let info = [&size.to_le_bytes()[..], spdm_version_str(version), label].concat();
    Hkdf::<Sha384>::from_prk(&secret.0)
        .map_err(|_| INVARIANT)?
        .expand(&info, out)
        .map_err(|_| INVARIANT)
}

/// The AES-256-GCM cipher and nonce for message `seq` of the major secret
/// `secret` (DSP0277 1.1.1 section 4.2.3): the sequence number,
/// little-endian, XORed into the IV.
fn cipher_and_nonce(
    secret: &SessionKey,
    spdm_version: u8,
    seq: u64,
) -> PalResult<(Aes256Gcm, [u8; IV_SIZE])> {
    let mut key = Key::<Aes256Gcm>::default();
    derive(secret, spdm_version, b"key", &mut key)?;
    let mut iv = [0u8; IV_SIZE];
    derive(secret, spdm_version, b"iv", &mut iv)?;
    for (iv, seq) in iv.iter_mut().zip(seq.to_le_bytes()) {
        *iv ^= seq;
    }
    Ok((Aes256Gcm::new(&key), iv))
}

fn hkdf_extract(salt: &[u8], ikm: &SessionKey) -> SessionKey {
    let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), &ikm.0);
    SessionKey(prk.to_vec())
}

impl SpdmPalSessionCrypto for HostPal {
    type Key = SessionKey;

    fn ecdh_generate(&self, context: &mut [u8], exchange_data: &mut [u8]) -> PalResult<()> {
        let secret = SecretKey::random(&mut rand::thread_rng());
        let point = secret.public_key().to_encoded_point(false);
        // Exchange data is X || Y, without the SEC1 tag byte.
        let xy = point.as_bytes().get(1..).ok_or(INVARIANT)?;
        exchange_data
            .get_mut(..xy.len())
            .ok_or(INVARIANT)?
            .copy_from_slice(xy);
        context
            .get_mut(..COORDINATE_SIZE)
            .ok_or(INVARIANT)?
            .copy_from_slice(&secret.to_bytes());
        Ok(())
    }

    fn ecdh_finish(&self, context: &[u8], peer_exchange_data: &[u8]) -> PalResult<Self::Key> {
        let secret = SecretKey::from_slice(context.get(..COORDINATE_SIZE).ok_or(INVARIANT)?)
            .map_err(|_| INVARIANT)?;
        let (x, y) = peer_exchange_data
            .split_at_checked(COORDINATE_SIZE)
            .ok_or(INVARIANT)?;
        let point = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
        let peer =
            Option::<PublicKey>::from(PublicKey::from_encoded_point(&point)).ok_or(INVARIANT)?;
        let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        Ok(SessionKey(shared.raw_secret_bytes().to_vec()))
    }

    fn hkdf_extract_bytes(&self, salt: &[u8], ikm: &Self::Key) -> PalResult<Self::Key> {
        Ok(hkdf_extract(salt, ikm))
    }

    fn hkdf_extract_key(&self, salt: &Self::Key, ikm: &Self::Key) -> PalResult<Self::Key> {
        Ok(hkdf_extract(&salt.0, ikm))
    }

    fn hkdf_expand(&self, prk: &Self::Key, key_size: u32, info: &[u8]) -> PalResult<Self::Key> {
        let mut okm = vec![0u8; key_size as usize];
        Hkdf::<Sha384>::from_prk(&prk.0)
            .map_err(|_| INVARIANT)?
            .expand(info, &mut okm)
            .map_err(|_| INVARIANT)?;
        Ok(SessionKey(okm))
    }

    fn hmac(&self, key: &Self::Key, data: &[u8], out: &mut [u8]) -> PalResult<usize> {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&key.0).map_err(|_| INVARIANT)?;
        mac.update(data);
        let mac = mac.finalize().into_bytes();
        out.get_mut(..mac.len())
            .ok_or(INVARIANT)?
            .copy_from_slice(&mac);
        Ok(mac.len())
    }

    fn import_key(&self, data: &[u8]) -> PalResult<Self::Key> {
        Ok(SessionKey(data.to_vec()))
    }

    fn aead_encrypt(
        &self,
        key: &Self::Key,
        spdm_version: u8,
        seq: u64,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> PalResult<(usize, [u8; TAG_SIZE])> {
        let (cipher, nonce) = cipher_and_nonce(key, spdm_version, seq)?;
        let ciphertext = ciphertext.get_mut(..plaintext.len()).ok_or(INVARIANT)?;
        ciphertext.copy_from_slice(plaintext);
        let tag = cipher
            .encrypt_in_place_detached(&Nonce::from(nonce), aad, ciphertext)
            .map_err(|_| INVARIANT)?;
        Ok((plaintext.len(), tag.into()))
    }

    fn aead_decrypt(
        &self,
        key: &Self::Key,
        spdm_version: u8,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_SIZE],
        plaintext: &mut [u8],
    ) -> PalResult<usize> {
        let (cipher, nonce) = cipher_and_nonce(key, spdm_version, seq)?;
        let plaintext = plaintext.get_mut(..ciphertext.len()).ok_or(INVARIANT)?;
        plaintext.copy_from_slice(ciphertext);
        cipher
            .decrypt_in_place_detached(&Nonce::from(nonce), aad, plaintext, &Tag::from(*tag))
            .map_err(|_| INVARIANT)?;
        Ok(ciphertext.len())
    }
}
