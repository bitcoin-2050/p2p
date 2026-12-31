// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests of the cryptographic crates BIP324 is composed on, at the versions this
//! crate pins:
//!
//! - RFC 8439, appendix A: the `ChaCha20` block function, encryption, Poly1305 (with its
//!   modular reduction edge cases) and the AEAD;
//! - Project Wycheproof (`C2SP/wycheproof@cb2308fa`, Apache-2.0): ChaCha20-Poly1305,
//!   HKDF-SHA256 and HMAC-SHA256, valid and invalid cases alike;
//! - BIP324's `ElligatorSwift` decoding vectors, through the `secp256k1` bindings the
//!   transport calls.
//!
//! ChaCha20-Poly1305 as a whole is here that of the `chacha20poly1305` crate, which our packets do not go through: it is the
//! reference that `src/v2_transport/packet_seal_tests.rs` compares them with. The same vectors judge our own cipher in
//! `src/v2_transport/packet_vectors_tests.rs`.
//!
//! Each file is pinned by its SHA-256, and its provenance is in `tests/data/README.md`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

mod support {
    pub(crate) mod crypto_vectors;
}

use std::array::TryFromSliceError;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use poly1305::Poly1305;
use secp256k1::PublicKey;
use secp256k1::ellswift::ElligatorSwift;
use serde_json::Value;
use sha2::Sha256;

use support::crypto_vectors::{
    array_field, decode_hex, hex_array, hex_field, number_field, read_data_file, read_document,
    sha256_hex, wycheproof_cases,
};

/// Size of a `ChaCha20` block, the unit of its counter.
const BLOCK_SIZE_BYTES: u64 = 64;

/// The nonce size of RFC 8439, the only one the typed API can express.
const RFC8439_NONCE_SIZE_BITS: u64 = 96;

/// Each file and its SHA-256.
const PINNED_FILES: [(&str, &str); 13] = [
    (
        "transport_ciphers.json",
        "8d8a304205a362f4d3f679b23fbe32cb3b0b7dc10d02136e2bd95e446efa37af",
    ),
    (
        "wycheproof/ecdh_secp256k1_test.json",
        "43512e0e9cb098e72c94d9468d1b777838a630941635ed9631ec0d2c1e62090b",
    ),
    (
        "rfc8439_vectors.json",
        "816951db3230eb6947e001bce34cfe5afc86395b42ee0ffae8c25f76e92522c8",
    ),
    (
        "wycheproof/chacha20_poly1305_test.json",
        "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d",
    ),
    (
        "wycheproof/hkdf_sha256_test.json",
        "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e",
    ),
    (
        "wycheproof/hmac_sha256_test.json",
        "2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f",
    ),
    (
        "wycheproof/LICENSE",
        "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
    ),
    (
        "chacha20_keystream.json",
        "c3e6f244f1d344c37b30391694da9213cab078e7e834ff0f8ae7a851477d51df",
    ),
    (
        "poly1305_tags.json",
        "0c1f76215fcdd9bd72a503ec5122a9684fad7f43b7aa3a81d666992c3be777d8",
    ),
    (
        "chacha20poly1305_seal.json",
        "f828697b22b34128aaa278edb641b50726719460712eb425eff529fc75a2a179",
    ),
    (
        "sha256_lengths.json",
        "282362e108562aa9a4506d33c3cab700aeb55d6850c90407a5dd36a876ffddab",
    ),
    (
        "bip324_key_derivation.json",
        "ec6c02a3cddf12ee9af1b2786ca1c502ca098f9d842e6d1817400bd9de05f97d",
    ),
    (
        "bip324_packet_stream.json",
        "8c84fe56ca6d0b6229a1a153dc153b45890445a40af567ccebc33561f6a64325",
    ),
];

/// BIP324's decoding vectors (`bitcoin/bips@01b72c1d bip-0324/ellswift_decode_test_vectors.csv`).
const ELLSWIFT_DECODE_VECTORS: &str = include_str!("data/bip324_ellswift_decode_test_vectors.csv");

const ELLSWIFT_DECODE_VECTORS_SHA256: &str =
    "a238a66b093bed3c571d5b57cb2bb1f69487788f0f872f7ea7501b5b98be20b0";

fn rfc_section(section: &str) -> Vec<Value> {
    let document = read_document("rfc8439_vectors.json");
    array_field(&document, section).clone()
}

fn keystream(key: &[u8; 32], nonce: &[u8; 12], counter: u64, length: usize) -> Vec<u8> {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    cipher.seek(counter * BLOCK_SIZE_BYTES);
    let mut bytes = vec![0_u8; length];
    cipher.apply_keystream(&mut bytes);
    bytes
}

/// The Wycheproof AEAD cases with a 96-bit nonce, and how many others the file has.
fn wycheproof_aead_cases(document: &Value) -> (Vec<&Value>, usize) {
    let mut rfc8439_cases = Vec::new();
    let mut other_nonce_size_count = 0;
    for (group, case) in wycheproof_cases(document) {
        if number_field(group, "ivSize") == RFC8439_NONCE_SIZE_BITS {
            rfc8439_cases.push(case);
        } else {
            other_nonce_size_count += 1;
        }
    }
    (rfc8439_cases, other_nonce_size_count)
}

/// Opens a Wycheproof case in place; the buffer holds the ciphertext on return when the
/// tag is refused, the plaintext when it is accepted.
fn open_wycheproof_case(case: &Value, buffer: &mut [u8]) -> Result<(), chacha20poly1305::Error> {
    let aead = ChaCha20Poly1305::new((&hex_array::<32>(case, "key")).into());
    let tag: [u8; 16] = hex_array(case, "tag");
    aead.decrypt_inout_detached(
        (&hex_array::<12>(case, "iv")).into(),
        &hex_field(case, "aad"),
        buffer.into(),
        (&tag).into(),
    )
}

#[test]
fn derived_the_vector_files_are_the_pinned_copies() {
    for (relative_path, expected_digest) in PINNED_FILES {
        let digest = sha256_hex(&read_data_file(relative_path));
        assert_eq!(digest, expected_digest, "{relative_path}");
    }
    assert_eq!(
        sha256_hex(ELLSWIFT_DECODE_VECTORS.as_bytes()),
        ELLSWIFT_DECODE_VECTORS_SHA256
    );
}

#[test]
fn passing_rfc8439_chacha20_vectors_match() {
    let mut checked = 0;
    for case in rfc_section("block_function") {
        let expected = hex_field(&case, "keystream");
        let counter = number_field(&case, "counter");
        let computed = keystream(
            &hex_array(&case, "key"),
            &hex_array(&case, "nonce"),
            counter,
            expected.len(),
        );
        assert_eq!(computed, expected, "{}", case["name"]);
        checked += 1;
    }
    for case in rfc_section("encryption") {
        let plaintext = hex_field(&case, "plaintext");
        let mut cipher = ChaCha20::new(
            (&hex_array::<32>(&case, "key")).into(),
            (&hex_array::<12>(&case, "nonce")).into(),
        );
        cipher.seek(number_field(&case, "counter") * BLOCK_SIZE_BYTES);
        let mut buffer = plaintext.clone();
        cipher.apply_keystream(&mut buffer);
        assert_eq!(buffer, hex_field(&case, "ciphertext"), "{}", case["name"]);
        checked += 1;
    }
    for case in rfc_section("poly1305_key_generation") {
        let computed = keystream(&hex_array(&case, "key"), &hex_array(&case, "nonce"), 0, 32);
        assert_eq!(
            computed,
            hex_field(&case, "one_time_key"),
            "{}",
            case["name"]
        );
        checked += 1;
    }
    assert_eq!(
        checked, 11,
        "5 block, 3 encryption and 3 key generation vectors"
    );
}

#[test]
fn passing_rfc8439_poly1305_vectors_match_including_the_reduction_edge_cases() {
    let cases = rfc_section("poly1305");
    assert_eq!(cases.len(), 11);
    for case in cases {
        let key: [u8; 32] = hex_array(&case, "key");
        let tag = Poly1305::new((&key).into()).compute_unpadded(&hex_field(&case, "text"));
        assert_eq!(tag.to_vec(), hex_field(&case, "tag"), "{}", case["name"]);
    }
}

#[test]
fn passing_the_rfc8439_aead_vector_opens_to_its_plaintext() {
    let case = rfc_section("aead_decryption").remove(0);
    let mut buffer = hex_field(&case, "ciphertext");
    let aead = ChaCha20Poly1305::new((&hex_array::<32>(&case, "key")).into());
    let tag: [u8; 16] = hex_array(&case, "tag");
    aead.decrypt_inout_detached(
        (&hex_array::<12>(&case, "nonce")).into(),
        &hex_field(&case, "aad"),
        buffer.as_mut_slice().into(),
        (&tag).into(),
    )
    .unwrap();
    assert_eq!(buffer, hex_field(&case, "plaintext"));
}

#[test]
fn passing_every_wycheproof_chacha20_poly1305_case_behaves_as_labelled() {
    let document = read_document("wycheproof/chacha20_poly1305_test.json");
    let (cases, _) = wycheproof_aead_cases(&document);
    assert_eq!(
        cases.len(),
        316,
        "256 valid and 60 invalid cases with a 96-bit nonce"
    );
    for case in cases {
        let ciphertext = hex_field(case, "ct");
        let mut buffer = ciphertext.clone();
        let outcome = open_wycheproof_case(case, &mut buffer);
        match case["result"].as_str().unwrap() {
            "valid" => {
                assert_eq!(outcome, Ok(()), "tcId {}", case["tcId"]);
                assert_eq!(buffer, hex_field(case, "msg"), "tcId {}", case["tcId"]);
            }
            "invalid" => {
                assert_eq!(
                    outcome,
                    Err(chacha20poly1305::Error),
                    "tcId {}",
                    case["tcId"]
                );
            }
            other => panic!("tcId {}: unexpected result {other}", case["tcId"]),
        }
    }
}

#[test]
fn breaking_a_wycheproof_nonce_of_another_size_cannot_even_be_built() {
    let document = read_document("wycheproof/chacha20_poly1305_test.json");
    let (_, other_nonce_size_count) = wycheproof_aead_cases(&document);
    assert_eq!(other_nonce_size_count, 9);
    for (group, case) in wycheproof_cases(&document) {
        if number_field(group, "ivSize") == RFC8439_NONCE_SIZE_BITS {
            continue;
        }
        let nonce_bytes = hex_field(case, "iv");
        let nonce = <&Nonce>::try_from(nonce_bytes.as_slice());
        assert!(
            matches!(nonce, Err(TryFromSliceError { .. })),
            "tcId {}: a {}-byte nonce",
            case["tcId"],
            nonce_bytes.len()
        );
    }
}

#[test]
fn neutral_a_refused_wycheproof_case_leaves_its_ciphertext_untouched() {
    let document = read_document("wycheproof/chacha20_poly1305_test.json");
    let (cases, _) = wycheproof_aead_cases(&document);
    let mut refused_count = 0;
    for case in cases {
        if case["result"] != "invalid" {
            continue;
        }
        let ciphertext = hex_field(case, "ct");
        let mut buffer = ciphertext.clone();
        assert_eq!(
            open_wycheproof_case(case, &mut buffer),
            Err(chacha20poly1305::Error)
        );
        assert_eq!(
            buffer, ciphertext,
            "tcId {}: no plaintext released",
            case["tcId"]
        );
        refused_count += 1;
    }
    assert_eq!(refused_count, 60);
}

#[test]
fn inverse_every_valid_wycheproof_case_seals_back_to_its_ciphertext_and_tag() {
    let document = read_document("wycheproof/chacha20_poly1305_test.json");
    let (cases, _) = wycheproof_aead_cases(&document);
    for case in cases {
        if case["result"] != "valid" {
            continue;
        }
        let aead = ChaCha20Poly1305::new((&hex_array::<32>(case, "key")).into());
        let mut buffer = hex_field(case, "msg");
        let tag = aead
            .encrypt_inout_detached(
                (&hex_array::<12>(case, "iv")).into(),
                &hex_field(case, "aad"),
                buffer.as_mut_slice().into(),
            )
            .unwrap();
        assert_eq!(buffer, hex_field(case, "ct"), "tcId {}", case["tcId"]);
        assert_eq!(
            tag.to_vec(),
            hex_field(case, "tag"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn breaking_any_single_bit_flip_of_the_rfc8439_tag_is_refused() {
    let case = rfc_section("aead_decryption").remove(0);
    let aead = ChaCha20Poly1305::new((&hex_array::<32>(&case, "key")).into());
    let right_tag: [u8; 16] = hex_array(&case, "tag");
    for bit_index in 0..right_tag.len() * 8 {
        let mut tag = right_tag;
        tag[bit_index / 8] ^= 1 << (bit_index % 8);
        let mut buffer = hex_field(&case, "ciphertext");
        let outcome = aead.decrypt_inout_detached(
            (&hex_array::<12>(&case, "nonce")).into(),
            &hex_field(&case, "aad"),
            buffer.as_mut_slice().into(),
            (&tag).into(),
        );
        assert_eq!(outcome, Err(chacha20poly1305::Error), "bit {bit_index}");
    }
}

#[test]
fn passing_every_wycheproof_hkdf_sha256_case_behaves_as_labelled() {
    let document = read_document("wycheproof/hkdf_sha256_test.json");
    let mut invalid_count = 0;
    for (_, case) in wycheproof_cases(&document) {
        let size = usize::try_from(number_field(case, "size")).unwrap();
        let derivation =
            Hkdf::<Sha256>::new(Some(&hex_field(case, "salt")), &hex_field(case, "ikm"));
        let mut okm = vec![0_u8; size];
        let outcome = derivation.expand(&hex_field(case, "info"), &mut okm);
        match case["result"].as_str().unwrap() {
            "valid" => {
                assert!(outcome.is_ok(), "tcId {}", case["tcId"]);
                assert_eq!(okm, hex_field(case, "okm"), "tcId {}", case["tcId"]);
            }
            "invalid" => {
                assert!(
                    matches!(outcome, Err(hkdf::InvalidLength)),
                    "tcId {}",
                    case["tcId"]
                );
                invalid_count += 1;
            }
            other => panic!("tcId {}: unexpected result {other}", case["tcId"]),
        }
    }
    assert_eq!(invalid_count, 3, "outputs longer than 255 hash blocks");
}

#[test]
fn passing_every_wycheproof_hmac_sha256_case_behaves_as_labelled() {
    let document = read_document("wycheproof/hmac_sha256_test.json");
    let mut checked = 0;
    for (group, case) in wycheproof_cases(&document) {
        let tag_size_bytes = usize::try_from(number_field(group, "tagSize") / 8).unwrap();
        let mut authenticator =
            <Hmac<Sha256> as MacKeyInit>::new_from_slice(&hex_field(case, "key")).unwrap();
        authenticator.update(&hex_field(case, "msg"));
        let full_tag = authenticator.finalize().into_bytes();
        let truncated_tag = &full_tag[..tag_size_bytes];
        let expected_tag = hex_field(case, "tag");
        match case["result"].as_str().unwrap() {
            "valid" => assert_eq!(
                truncated_tag,
                expected_tag.as_slice(),
                "tcId {}",
                case["tcId"]
            ),
            "invalid" => assert_ne!(
                truncated_tag,
                expected_tag.as_slice(),
                "tcId {}",
                case["tcId"]
            ),
            other => panic!("tcId {}: unexpected result {other}", case["tcId"]),
        }
        checked += 1;
    }
    assert_eq!(checked, 174);
}

#[test]
fn derived_the_bip324_ellswift_decoding_vectors_give_the_published_x() {
    let mut checked = 0;
    for line in ELLSWIFT_DECODE_VECTORS.lines().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        let encoding: [u8; 64] = decode_hex(fields[0]).try_into().unwrap();
        let public_key = PublicKey::from_ellswift(ElligatorSwift::from_array(encoding));
        let (x_only, _) = public_key.x_only_public_key();
        assert_eq!(
            x_only.to_byte_array().to_vec(),
            decode_hex(fields[1]),
            "{}",
            fields[2]
        );
        checked += 1;
    }
    assert_eq!(
        checked, 76,
        "every vector, edge cases u = 0, t = 0 and u, t ≥ p included"
    );
}
