// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The shared secret against the answers of others: the key exchanges of Project Wycheproof, and the encodings of
//! `xswiftec_inv_test_vectors.csv`, of BIP324. Each goes through our own call, which hashes the shared x with both encodings:
//! the hash of the published x, computed apart, must be the same.

use secp256k1::PublicKey;
use secp256k1::ellswift::ElligatorSwift;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{HandshakeSecrets, SECRET_SIZE_BYTES};
use crate::v2_transport::cipher::Role;

const WYCHEPROOF_FILE: &str =
    include_str!("../../tests/data/crypto/wycheproof/ecdh_secp256k1_test.json");
const INVERSE_FILE: &str = include_str!("../../tests/data/bip324_xswiftec_inv_test_vectors.csv");

/// The start of an X.509 public key of this curve, before its 65 bytes (RFC 5480).
const UNCOMPRESSED_KEY_HEADER: &str = "3056301006072a8648ce3d020106052b8104000a034200";
/// The same before a key of 33 bytes.
const COMPRESSED_KEY_HEADER: &str = "3036301006072a8648ce3d020106052b8104000a032200";

const KEY_EXCHANGE_COUNT: usize = 752;
/// Those whose key is written as above: a point of the curve, then none. The others judge a reader of ASN.1, which this transport
/// does not have.
const SHARED_COUNT: usize = 474;
const REFUSED_KEY_COUNT: usize = 22;
/// The one that its file calls acceptable, for a reader of ASN.1, and whose key is no point: its last byte is changed.
const ACCEPTABLE_WITHOUT_POINT: u64 = 745;

const INVERSE_ROW_COUNT: usize = 32;
const INVERSE_CASES_PER_ROW: usize = 8;
const INVERSE_ENCODING_COUNT: usize = 98;

fn decode_hex(digits: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in digits.as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}

/// The secret of a Wycheproof case, whose number has leading zeros too many or missing.
fn secret_of(digits: &str) -> [u8; SECRET_SIZE_BYTES] {
    let significant = digits.trim_start_matches('0');
    decode_hex(&format!("{significant:0>64}"))
        .try_into()
        .unwrap()
}

fn point_of(written: &[u8]) -> Option<PublicKey> {
    if let Ok(long_form) = <[u8; 65]>::try_from(written) {
        return PublicKey::from_byte_array_uncompressed(long_form).ok();
    }
    PublicKey::from_byte_array_compressed(written.try_into().ok()?).ok()
}

fn secrets_of(secret_key: [u8; SECRET_SIZE_BYTES]) -> HandshakeSecrets {
    HandshakeSecrets::from_seed(secret_key, [0x11; SECRET_SIZE_BYTES], Vec::new()).unwrap()
}

/// `sha256_tagged("bip324_ellswift_xonly_ecdh", initiator || responder || x)`, from BIP324.
fn hash_of_shared_x(initiator: &[u8; 64], responder: &[u8; 64], shared_x: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(b"bip324_ellswift_xonly_ecdh");
    let mut hasher = Sha256::new();
    for part in [&tag_hash[..], &tag_hash, initiator, responder, shared_x] {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn assert_shares(ours: &HandshakeSecrets, theirs: &[u8; 64], shared_x: &[u8], shown: &str) {
    let our_encoding = ours.ellswift_bytes();
    let as_initiator = ours.shared_secret(*theirs, Role::Initiator);
    assert_eq!(
        *as_initiator.as_bytes(),
        hash_of_shared_x(&our_encoding, theirs, shared_x),
        "{shown}"
    );
    let as_responder = ours.shared_secret(*theirs, Role::Responder);
    assert_eq!(
        *as_responder.as_bytes(),
        hash_of_shared_x(theirs, &our_encoding, shared_x),
        "{shown}"
    );
}

fn has_no_point(case: &Value) -> bool {
    case["result"] == "invalid" || case["tcId"] == ACCEPTABLE_WITHOUT_POINT
}

/// The key exchanges whose public key is written the usual way, with that key.
fn exchanges() -> Vec<(Value, Vec<u8>)> {
    let document: Value = serde_json::from_str(WYCHEPROOF_FILE).unwrap();
    let cases = document["testGroups"][0]["tests"].as_array().unwrap();
    assert_eq!(cases.len(), KEY_EXCHANGE_COUNT);
    let mut exchanges = Vec::new();
    for case in cases {
        let written = case["public"].as_str().unwrap();
        let long_key = written
            .strip_prefix(UNCOMPRESSED_KEY_HEADER)
            .filter(|key| key.len() == 130);
        let short_key = written
            .strip_prefix(COMPRESSED_KEY_HEADER)
            .filter(|key| key.len() == 66);
        if let Some(key) = long_key.or(short_key) {
            exchanges.push((case.clone(), decode_hex(key)));
        }
    }
    exchanges
}

#[test]
fn passing_every_wycheproof_key_exchange_shares_its_x() {
    let mut played = 0;
    for (case, public_key) in exchanges() {
        if has_no_point(&case) {
            continue;
        }
        let theirs = point_of(&public_key).unwrap();
        let their_encoding =
            ElligatorSwift::from_pubkey_with_rnd(theirs, [0x22; SECRET_SIZE_BYTES]).to_array();
        let ours = secrets_of(secret_of(case["private"].as_str().unwrap()));
        let shared_x = decode_hex(case["shared"].as_str().unwrap());
        assert_shares(&ours, &their_encoding, &shared_x, &case.to_string());
        played += 1;
    }
    assert_eq!(played, SHARED_COUNT);
}

#[test]
fn breaking_every_wycheproof_key_that_is_no_point_of_the_curve_is_refused() {
    let mut refused = 0;
    for (case, public_key) in exchanges() {
        if !has_no_point(&case) {
            continue;
        }
        assert!(point_of(&public_key).is_none(), "{case}");
        refused += 1;
    }
    assert_eq!(refused, REFUSED_KEY_COUNT);
}

/// One row: an x, and up to eight encodings of it that start with the same u.
struct InverseRow {
    encoded_x: Vec<u8>,
    encodings: Vec<[u8; 64]>,
}

fn inverse_rows() -> Vec<InverseRow> {
    let mut rows = Vec::new();
    for line in INVERSE_FILE.lines().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        let (first_part, second_parts) = (fields[0], &fields[2..2 + INVERSE_CASES_PER_ROW]);
        let mut encodings = Vec::new();
        for second_part in second_parts.iter().filter(|part| !part.is_empty()) {
            let encoding = decode_hex(&format!("{first_part}{second_part}"));
            encodings.push(encoding.try_into().unwrap());
        }
        rows.push(InverseRow {
            encoded_x: decode_hex(fields[1]),
            encodings,
        });
    }
    assert_eq!(rows.len(), INVERSE_ROW_COUNT);
    rows
}

#[test]
fn inverse_every_known_encoding_of_an_x_decodes_to_it() {
    let mut played = 0;
    for row in inverse_rows() {
        for encoding in &row.encodings {
            let decoded = PublicKey::from_ellswift(ElligatorSwift::from_array(*encoding));
            assert_eq!(
                decoded.x_only_public_key().0.to_byte_array(),
                *row.encoded_x
            );
            played += 1;
        }
    }
    assert_eq!(played, INVERSE_ENCODING_COUNT);
}

/// With the secret key 1, the shared x is that of the peer.
#[test]
fn neutral_every_encoding_of_one_x_shares_that_x_under_the_key_one() {
    let mut secret_key = [0; SECRET_SIZE_BYTES];
    secret_key[SECRET_SIZE_BYTES - 1] = 1;
    let ours = secrets_of(secret_key);
    for row in inverse_rows() {
        for encoding in &row.encodings {
            assert_shares(&ours, encoding, &row.encoded_x, "the secret key 1");
        }
    }
}
