// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The answers that nodes check the ciphers of this transport against (`tests/data/crypto/transport_ciphers.json`): every row is
//! played, and counted. Our own code answers wherever it has the part; the crates it is made of, for the rest.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "the sizes and the places are those of a table: an overflow is a failure of the test"
)]

use chacha20::cipher::{StreamCipherError, StreamCipherSeek};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use poly1305::Poly1305;
use serde_json::Value;
use sha2::Sha256;

use super::packet_seal::{PacketKey, SealError};
use super::*;

const CHACHA20_COUNT: usize = 21;
/// Rows that go on after block 2^32 - 1, which the counter of RFC 8439 cannot number.
const CHACHA20_BEYOND_COUNTER_COUNT: usize = 1;
const FSCHACHA20_COUNT: usize = 3;
const POLY1305_COUNT: usize = 15;
const CHACHA20_POLY1305_COUNT: usize = 4;
const FSCHACHA20_POLY1305_COUNT: usize = 2;
const HKDF_COUNT: usize = 3;
const HMAC_COUNT: usize = 9;

fn rows(table: &str, expected_count: usize) -> Vec<Value> {
    let tables: Value = serde_json::from_str(include_str!(
        "../../tests/data/crypto/transport_ciphers.json"
    ))
    .unwrap();
    let rows = tables[table].as_array().unwrap().clone();
    assert_eq!(rows.len(), expected_count, "{table}");
    rows
}

fn bytes(row: &Value, name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in row[name].as_str().unwrap().as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}

fn key_of(row: &Value) -> [u8; KEY_SIZE_BYTES] {
    bytes(row, "key").try_into().unwrap()
}

/// The two numbers of a nonce, as [`nonce`] puts them together.
fn nonce_of(row: &Value) -> [u8; NONCE_SIZE_BYTES] {
    let first = u32::try_from(row["nonce"][0].as_u64().unwrap()).unwrap();
    nonce(first, row["nonce"][1].as_u64().unwrap())
}

/// The stream of a row at its first block, and as many bytes as it gives: its message, or zeros to hold the stream itself.
fn chacha20_of(row: &Value) -> (ChaCha20, Vec<u8>) {
    let mut stream = ChaCha20::new((&key_of(row)).into(), (&nonce_of(row)).into());
    stream.seek(row["first_block"].as_u64().unwrap() * CHACHA20_BLOCK_SIZE_BYTES as u64);
    let mut message = bytes(row, "message");
    message.resize(bytes(row, "output").len(), 0);
    (stream, message)
}

fn goes_beyond_the_counter(row: &Value) -> bool {
    let first_block = row["first_block"].as_u64().unwrap();
    let block_count = bytes(row, "output")
        .len()
        .div_ceil(CHACHA20_BLOCK_SIZE_BYTES);
    first_block + block_count as u64 > u64::from(u32::MAX)
}

#[test]
fn passing_every_known_chacha20_stream_is_ours() {
    let mut played = 0;
    for row in rows("chacha20", CHACHA20_COUNT) {
        if goes_beyond_the_counter(&row) {
            continue;
        }
        let (mut stream, mut output) = chacha20_of(&row);
        stream.apply_keystream(&mut output);
        assert_eq!(output, bytes(&row, "output"), "{row}");
        played += 1;
    }
    assert_eq!(played, CHACHA20_COUNT - CHACHA20_BEYOND_COUNTER_COUNT);
}

/// Some implementations carry into the nonce there. No packet is that long, and a stream that would be ends its connection.
#[test]
fn breaking_a_stream_beyond_its_counter_is_refused() {
    let mut refused = 0;
    for row in rows("chacha20", CHACHA20_COUNT) {
        if goes_beyond_the_counter(&row) {
            let (mut stream, mut output) = chacha20_of(&row);
            let verdict = stream.try_apply_keystream(&mut output);
            assert!(matches!(verdict, Err(StreamCipherError)), "{row}");
            refused += 1;
        }
    }
    assert_eq!(refused, CHACHA20_BEYOND_COUNTER_COUNT);
}

/// The rows change their key after other numbers of chunks than ours, which is 224: the two streams of a change are put end to end.
#[test]
fn derived_the_stream_of_the_lengths_goes_on_under_its_next_key() {
    for row in rows("fschacha20", FSCHACHA20_COUNT) {
        let message = bytes(&row, "message");
        let rekey_interval = row["rekey_interval"].as_u64().unwrap();
        let mut first_stream = length_stream(&key_of(&row), 0);
        for _ in 0..rekey_interval {
            first_stream.apply_keystream(&mut message.clone());
        }
        let mut next_key = [0; KEY_SIZE_BYTES];
        first_stream.apply_keystream(&mut next_key);
        let mut output = message;
        length_stream(&next_key, 1).apply_keystream(&mut output);
        assert_eq!(output, bytes(&row, "output_after_rekey"), "{row}");
    }
}

#[test]
fn passing_every_known_poly1305_tag_is_the_same() {
    for row in rows("poly1305", POLY1305_COUNT) {
        let tag = Poly1305::new((&key_of(&row)).into()).compute_unpadded(&bytes(&row, "message"));
        assert_eq!(tag.as_slice(), bytes(&row, "tag"), "{row}");
    }
}

/// The ciphertext of a row, then its tag.
fn sealed_of(row: &Value) -> (Vec<u8>, [u8; AEAD_TAG_SIZE_BYTES]) {
    let mut ciphertext = bytes(row, "ciphertext");
    let tag = ciphertext.split_off(ciphertext.len() - AEAD_TAG_SIZE_BYTES);
    (ciphertext, tag.try_into().unwrap())
}

#[test]
fn inverse_every_known_packet_is_sealed_and_opened() {
    for row in rows("chacha20poly1305", CHACHA20_POLY1305_COUNT) {
        let plaintext = bytes(&row, "plaintext");
        let associated_data = bytes(&row, "associated_data");
        let (ciphertext, expected_tag) = sealed_of(&row);
        let key = PacketKey::new(&key_of(&row));
        let mut buffer = plaintext.clone();
        let tag = key.seal(&nonce_of(&row), &associated_data, &mut buffer);
        assert_eq!(tag, Ok(expected_tag), "{row}");
        assert_eq!(buffer, ciphertext, "{row}");
        let verdict = key.open(
            &nonce_of(&row),
            &associated_data,
            &mut buffer,
            &expected_tag,
        );
        assert_eq!(verdict, Ok(()));
        assert_eq!(buffer, plaintext);
    }
}

#[test]
fn breaking_every_known_packet_is_refused_with_one_bit_of_its_tag_changed() {
    for row in rows("chacha20poly1305", CHACHA20_POLY1305_COUNT) {
        let (mut ciphertext, mut tag) = sealed_of(&row);
        tag[0] ^= 1;
        let key = PacketKey::new(&key_of(&row));
        let associated_data = bytes(&row, "associated_data");
        let verdict = key.open(&nonce_of(&row), &associated_data, &mut ciphertext, &tag);
        assert_eq!(verdict, Err(SealError::NotAuthentic));
    }
}

#[test]
fn inverse_every_known_packet_far_in_a_connection_is_sealed_and_opened() {
    for row in rows("fschacha20poly1305", FSCHACHA20_POLY1305_COUNT) {
        let plaintext = bytes(&row, "plaintext");
        let associated_data = bytes(&row, "associated_data");
        let (ciphertext, expected_tag) = sealed_of(&row);
        let mut sending = PacketAead::new(&key_of(&row));
        let mut receiving = PacketAead::new(&key_of(&row));
        for _ in 0..row["packets_before"].as_u64().unwrap() {
            let empty_tag = sending.encrypt(&[], &mut []).unwrap();
            receiving.decrypt(&[], &mut [], &empty_tag).unwrap();
        }
        let mut buffer = plaintext.clone();
        let tag = sending.encrypt(&associated_data, &mut buffer).unwrap();
        assert_eq!(tag, expected_tag);
        assert_eq!(buffer, ciphertext);
        receiving
            .decrypt(&associated_data, &mut buffer, &tag)
            .unwrap();
        assert_eq!(buffer, plaintext);
    }
}

#[test]
fn passing_every_known_key_is_drawn_by_hkdf() {
    for row in rows("hkdf_sha256_32", HKDF_COUNT) {
        let extracted = Hkdf::<Sha256>::new(Some(&bytes(&row, "salt")), &bytes(&row, "input_key"));
        let mut output_key = [0; KEY_SIZE_BYTES];
        extracted
            .expand(&bytes(&row, "info"), &mut output_key)
            .unwrap();
        assert_eq!(output_key.as_slice(), bytes(&row, "output_key"), "{row}");
    }
}

#[test]
fn passing_every_known_code_is_given_by_hmac() {
    for row in rows("hmac_sha256", HMAC_COUNT) {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&bytes(&row, "key")).unwrap();
        mac.update(&bytes(&row, "message"));
        assert_eq!(
            mac.finalize().into_bytes().as_slice(),
            bytes(&row, "code"),
            "{row}"
        );
    }
}
