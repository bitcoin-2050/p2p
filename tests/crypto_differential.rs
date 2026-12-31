// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Differential tests of the cryptographic crates against an independent implementation.
//!
//! The expected values come from OpenSSL and Python's `hashlib`, through
//! `tests/data/crypto/generate_differential_vectors.py` (seeded, reproducible). On aarch64
//! these tests run the NEON backend of `chacha20` and the SHA-2 instructions of `sha2`.
//!
//! ChaCha20-Poly1305 as a whole is here that of the `chacha20poly1305` crate, the reference of our own cipher, which has the
//! same vectors in `src/v2_transport/packet_vectors_tests.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

mod support {
    pub(crate) mod crypto_vectors;
}

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherError, StreamCipherSeek};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use poly1305::Poly1305;
use poly1305::universal_hash::{Error as MacMismatch, UniversalHash};
use serde_json::Value;
use sha2::{Digest, Sha256};

use support::crypto_vectors::{
    array_field, hex_array, hex_field, number_field, read_document, sha256_hex,
};

/// Size of a `ChaCha20` block, the unit of its counter.
const BLOCK_SIZE_BYTES: usize = 64;

/// The last block counter the crate serves: `remaining_blocks` is `u32::MAX - position`
/// (`chacha20-0.10.2/src/variants.rs:50-53`), so the block `2^32 - 1` is never produced.
const LAST_SERVED_BLOCK: u32 = u32::MAX - 1;

/// Chunk sizes used to split one keystream application: byte, BIP324 length field,
/// around one block, and across the 8-block parallel path of the NEON backend.
const SPLIT_SIZES_BYTES: [usize; 7] = [1, 3, 63, 64, 65, 200, 513];

fn stream_at(key: &[u8; 32], nonce: &[u8; 12], counter: u64) -> ChaCha20 {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    cipher.seek(counter * 64);
    cipher
}

fn keystream_sha256(key: &[u8; 32], nonce: &[u8; 12], counter: u64, length: usize) -> String {
    let mut keystream = vec![0_u8; length];
    stream_at(key, nonce, counter).apply_keystream(&mut keystream);
    sha256_hex(&keystream)
}

fn keystream_case_matches(case: &Value) -> bool {
    let length = usize::try_from(number_field(case, "length")).unwrap();
    let computed = keystream_sha256(
        &hex_array(case, "key"),
        &hex_array(case, "nonce"),
        number_field(case, "counter"),
        length,
    );
    computed == case["keystream_sha256"].as_str().unwrap()
}

/// SHA-256 messages follow a rule (`sha256_lengths.json`, `message_rule`).
fn rule_message(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 7 + length) % 256).unwrap())
        .collect()
}

#[test]
fn passing_the_chacha20_keystream_of_every_length_up_to_ten_blocks_matches_openssl() {
    let document = read_document("chacha20_keystream.json");
    let every_length = &document["every_length"];
    let key: [u8; 32] = hex_array(every_length, "key");
    let nonce: [u8; 12] = hex_array(every_length, "nonce");
    let digests = array_field(every_length, "keystream_sha256_by_length");
    assert_eq!(digests.len(), 10 * BLOCK_SIZE_BYTES + 1);
    for (length, expected) in digests.iter().enumerate() {
        let computed = keystream_sha256(&key, &nonce, 0, length);
        assert_eq!(computed, expected.as_str().unwrap(), "length {length}");
    }
}

#[test]
fn passing_random_chacha20_keystreams_and_the_last_blocks_match_openssl() {
    let document = read_document("chacha20_keystream.json");
    let random_cases = array_field(&document, "random");
    let last_block_cases = array_field(&document, "last_blocks");
    assert_eq!((random_cases.len(), last_block_cases.len()), (200, 17));
    for case in random_cases.iter().chain(last_block_cases) {
        assert!(keystream_case_matches(case), "case {case}");
    }
}

#[test]
fn neutral_the_keystream_does_not_depend_on_how_the_data_is_split() {
    let document = read_document("chacha20_keystream.json");
    for case in array_field(&document, "random") {
        let length = usize::try_from(number_field(case, "length")).unwrap();
        let key: [u8; 32] = hex_array(case, "key");
        let nonce: [u8; 12] = hex_array(case, "nonce");
        let counter = number_field(case, "counter");
        for split_size in SPLIT_SIZES_BYTES {
            let mut cipher = stream_at(&key, &nonce, counter);
            let mut keystream = vec![0_u8; length];
            for chunk in keystream.chunks_mut(split_size) {
                cipher.apply_keystream(chunk);
            }
            let expected = case["keystream_sha256"].as_str().unwrap();
            assert_eq!(sha256_hex(&keystream), expected, "split {split_size}");
        }
    }
}

#[test]
fn breaking_the_keystream_refuses_to_run_past_its_last_served_block() {
    let key = [0x42_u8; 32];
    let nonce = [0x24_u8; 12];
    let mut one_block_left = stream_at(&key, &nonce, u64::from(LAST_SERVED_BLOCK));
    let mut first_block = [0_u8; BLOCK_SIZE_BYTES];
    assert!(one_block_left.try_apply_keystream(&mut first_block).is_ok());
    let mut one_more_byte = [0_u8; 1];
    let refused = one_block_left.try_apply_keystream(&mut one_more_byte);
    assert!(matches!(refused, Err(StreamCipherError)));
    let mut from_the_last_block = stream_at(&key, &nonce, u64::from(LAST_SERVED_BLOCK));
    let mut block_and_a_byte = [0_u8; BLOCK_SIZE_BYTES + 1];
    let refused_at_once = from_the_last_block.try_apply_keystream(&mut block_and_a_byte);
    assert!(matches!(refused_at_once, Err(StreamCipherError)));
    assert_eq!(
        block_and_a_byte,
        [0_u8; BLOCK_SIZE_BYTES + 1],
        "nothing applied"
    );
}

#[test]
fn passing_poly1305_tags_match_openssl() {
    let document = read_document("poly1305_tags.json");
    let cases = array_field(&document, "cases");
    assert_eq!(cases.len(), 200);
    for case in cases {
        let key: [u8; 32] = hex_array(case, "key");
        let tag = Poly1305::new((&key).into()).compute_unpadded(&hex_field(case, "message"));
        assert_eq!(tag.to_vec(), hex_field(case, "tag"), "case {case}");
    }
}

#[test]
fn breaking_a_poly1305_tag_differing_in_one_byte_fails_verification() {
    let document = read_document("poly1305_tags.json");
    let mut checked_count = 0;
    for case in array_field(&document, "cases") {
        let message = hex_field(case, "message");
        let (blocks, remainder) = poly1305::Block::slice_as_chunks(&message);
        // `verify` pads a partial last block, `compute_unpadded` does not: only messages
        // made of whole blocks give the same tag both ways.
        if !remainder.is_empty() {
            continue;
        }
        let key: [u8; 32] = hex_array(case, "key");
        let mut wrong_tag: [u8; 16] = hex_array(case, "tag");
        wrong_tag[15] ^= 0x01;
        let mut authenticator = Poly1305::new((&key).into());
        authenticator.update(blocks);
        let verdict = authenticator.verify((&wrong_tag).into());
        assert_eq!(verdict, Err(MacMismatch), "case {case}");
        checked_count += 1;
    }
    assert!(checked_count > 0, "some messages are made of whole blocks");
}

#[test]
fn passing_chacha20_poly1305_seals_match_openssl() {
    let document = read_document("chacha20poly1305_seal.json");
    let cases = array_field(&document, "cases");
    assert_eq!(cases.len(), 200);
    for case in cases {
        let aead = ChaCha20Poly1305::new((&hex_array::<32>(case, "key")).into());
        let mut buffer = hex_field(case, "plaintext");
        let tag = aead
            .encrypt_inout_detached(
                (&hex_array::<12>(case, "nonce")).into(),
                &hex_field(case, "aad"),
                buffer.as_mut_slice().into(),
            )
            .unwrap();
        buffer.extend_from_slice(&tag);
        assert_eq!(buffer, hex_field(case, "ciphertext_and_tag"), "case {case}");
    }
}

#[test]
fn inverse_openssl_seals_open_back_to_their_plaintext() {
    let document = read_document("chacha20poly1305_seal.json");
    for case in array_field(&document, "cases") {
        let aead = ChaCha20Poly1305::new((&hex_array::<32>(case, "key")).into());
        let sealed = hex_field(case, "ciphertext_and_tag");
        let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
        let tag: [u8; 16] = tag.try_into().unwrap();
        let mut buffer = ciphertext.to_vec();
        aead.decrypt_inout_detached(
            (&hex_array::<12>(case, "nonce")).into(),
            &hex_field(case, "aad"),
            buffer.as_mut_slice().into(),
            (&tag).into(),
        )
        .unwrap();
        assert_eq!(buffer, hex_field(case, "plaintext"), "case {case}");
    }
}

#[test]
fn passing_sha256_of_every_length_up_to_300_bytes_matches_openssl() {
    let document = read_document("sha256_lengths.json");
    let cases = array_field(&document, "cases");
    assert_eq!(cases.len(), 301);
    for case in cases {
        let length = usize::try_from(number_field(case, "length")).unwrap();
        let digest = Sha256::digest(rule_message(length));
        assert_eq!(
            digest.to_vec(),
            hex_field(case, "sha256"),
            "length {length}"
        );
    }
}

#[test]
fn derived_every_differential_file_names_its_generator_its_seed_and_its_reference() {
    let file_names = [
        "chacha20_keystream.json",
        "poly1305_tags.json",
        "chacha20poly1305_seal.json",
        "sha256_lengths.json",
        "bip324_key_derivation.json",
        "bip324_packet_stream.json",
    ];
    for file_name in file_names {
        let provenance = &read_document(file_name)["provenance"];
        let generator = provenance["generator"].as_str().unwrap();
        assert!(
            generator.ends_with("generate_differential_vectors.py"),
            "{file_name}"
        );
        assert_eq!(number_field(provenance, "seed"), 20_261_218, "{file_name}");
        let reference = provenance["reference"].as_str().unwrap();
        assert!(
            reference.starts_with("OpenSSL "),
            "{file_name}: {reference}"
        );
    }
}
