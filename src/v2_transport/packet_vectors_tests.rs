// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The published answers of ChaCha20-Poly1305 against the cipher that packets go through: RFC 8439, Project Wycheproof and
//! OpenSSL.

use serde_json::Value;

use super::{AEAD_TAG_SIZE_BYTES, NONCE_SIZE_BYTES, PacketKey, SealError};

const RFC_FILE: &str = include_str!("../../tests/data/crypto/rfc8439_vectors.json");
const WYCHEPROOF_FILE: &str =
    include_str!("../../tests/data/crypto/wycheproof/chacha20_poly1305_test.json");
const OPENSSL_FILE: &str = include_str!("../../tests/data/crypto/chacha20poly1305_seal.json");
const NONCE_SIZE_BITS: usize = 8 * NONCE_SIZE_BYTES;

fn hex_field(object: &Value, name: &str) -> Vec<u8> {
    let digits = object[name].as_str().unwrap();
    let (pairs, _) = digits.as_bytes().as_chunks::<2>();
    let mut bytes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(pair, 16).unwrap());
    }
    bytes
}

/// A packet whose ciphertext and tag were computed by others.
struct Sealed {
    key: PacketKey,
    nonce: [u8; NONCE_SIZE_BYTES],
    associated_data: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: [u8; AEAD_TAG_SIZE_BYTES],
}

impl Sealed {
    /// The contents, or why there are none; what was received is then still there.
    fn opened(&self) -> Result<Vec<u8>, SealError> {
        let mut contents = self.ciphertext.clone();
        let verdict = self
            .key
            .open(&self.nonce, &self.associated_data, &mut contents, &self.tag);
        if verdict.is_err() {
            assert_eq!(contents, self.ciphertext, "a refused packet was changed");
        }
        verdict.map(|()| contents)
    }

    /// Our own sealing of `contents` gives this ciphertext and this tag.
    fn assert_is_our_sealing_of(&self, contents: &[u8], case: &Value) {
        let mut sealed = contents.to_vec();
        let tag = self
            .key
            .seal(&self.nonce, &self.associated_data, &mut sealed);
        assert_eq!(tag, Ok(self.tag), "{case}");
        assert_eq!(sealed, self.ciphertext, "{case}");
    }
}

fn wycheproof_case(case: &Value) -> Sealed {
    Sealed {
        key: PacketKey::new(&hex_field(case, "key").try_into().unwrap()),
        nonce: hex_field(case, "iv").try_into().unwrap(),
        associated_data: hex_field(case, "aad"),
        ciphertext: hex_field(case, "ct"),
        tag: hex_field(case, "tag").try_into().unwrap(),
    }
}

/// The cases whose nonce has the size of the RFC: the only one that the types can say.
fn wycheproof_cases_labelled(label: &str) -> Vec<Value> {
    let document: Value = serde_json::from_str(WYCHEPROOF_FILE).unwrap();
    let mut cases = Vec::new();
    for group in document["testGroups"].as_array().unwrap() {
        if group["ivSize"] != NONCE_SIZE_BITS {
            continue;
        }
        let labelled = group["tests"].as_array().unwrap().iter();
        cases.extend(labelled.filter(|case| case["result"] == label).cloned());
    }
    cases
}

#[test]
fn passing_every_valid_wycheproof_case_opens_and_seals_back() {
    let cases = wycheproof_cases_labelled("valid");
    assert_eq!(cases.len(), 256);
    for case in cases {
        let sealed = wycheproof_case(&case);
        let contents = hex_field(&case, "msg");
        assert_eq!(sealed.opened().as_ref(), Ok(&contents), "{case}");
        sealed.assert_is_our_sealing_of(&contents, &case);
    }
}

#[test]
fn breaking_every_invalid_wycheproof_case_is_refused() {
    let cases = wycheproof_cases_labelled("invalid");
    assert_eq!(cases.len(), 60);
    for case in cases {
        let verdict = wycheproof_case(&case).opened();
        assert_eq!(verdict, Err(SealError::NotAuthentic), "{case}");
    }
}

/// RFC 8439, appendix A.5.
fn rfc_case() -> (Sealed, Value) {
    let document: Value = serde_json::from_str(RFC_FILE).unwrap();
    let case = document["aead_decryption"][0].clone();
    let sealed = Sealed {
        key: PacketKey::new(&hex_field(&case, "key").try_into().unwrap()),
        nonce: hex_field(&case, "nonce").try_into().unwrap(),
        associated_data: hex_field(&case, "aad"),
        ciphertext: hex_field(&case, "ciphertext"),
        tag: hex_field(&case, "tag").try_into().unwrap(),
    };
    (sealed, case)
}

#[test]
fn passing_the_packet_of_the_rfc_opens_to_its_text() {
    let (sealed, case) = rfc_case();
    let text = hex_field(&case, "plaintext");
    assert_eq!(sealed.opened().as_ref(), Ok(&text));
    sealed.assert_is_our_sealing_of(&text, &case);
}

#[test]
fn breaking_any_bit_changed_in_the_tag_of_the_rfc_is_refused() {
    let (mut sealed, _) = rfc_case();
    let right_tag = sealed.tag;
    for bit_index in 0..8 * AEAD_TAG_SIZE_BYTES {
        sealed.tag = right_tag;
        sealed.tag[bit_index / 8] ^= 1 << (bit_index % 8);
        assert_eq!(
            sealed.opened(),
            Err(SealError::NotAuthentic),
            "bit {bit_index}"
        );
    }
}

#[test]
fn inverse_what_openssl_seals_is_opened_and_sealed_the_same() {
    let document: Value = serde_json::from_str(OPENSSL_FILE).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 200);
    for case in cases {
        let mut ciphertext = hex_field(case, "ciphertext_and_tag");
        let tag = ciphertext.split_off(ciphertext.len() - AEAD_TAG_SIZE_BYTES);
        let sealed = Sealed {
            key: PacketKey::new(&hex_field(case, "key").try_into().unwrap()),
            nonce: hex_field(case, "nonce").try_into().unwrap(),
            associated_data: hex_field(case, "aad"),
            ciphertext,
            tag: tag.try_into().unwrap(),
        };
        let contents = hex_field(case, "plaintext");
        assert_eq!(sealed.opened().as_ref(), Ok(&contents), "{case}");
        sealed.assert_is_our_sealing_of(&contents, case);
    }
}
