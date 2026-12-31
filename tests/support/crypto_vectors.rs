// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Reading the cryptographic vector files: hexadecimal fields of JSON documents, and the pinned
//! digest of each file.

#![allow(
    dead_code,
    reason = "shared by several test files, each of which uses a part of it"
)]

use std::fmt::Write;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Where the vector files live.
pub(crate) fn data_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/crypto")
}

/// The bytes of a file of the data directory, given by its path below it.
pub(crate) fn read_data_file(relative_path: &str) -> Vec<u8> {
    let path = data_directory().join(relative_path);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// A JSON document of the data directory.
pub(crate) fn read_document(relative_path: &str) -> Value {
    let bytes = read_data_file(relative_path);
    serde_json::from_slice(&bytes).unwrap()
}

/// Lowercase hexadecimal of a SHA-256 digest.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

pub(crate) fn decode_hex(text: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "odd hexadecimal length: {text}"
    );
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A hexadecimal field of a JSON object, as bytes.
pub(crate) fn hex_field(object: &Value, name: &str) -> Vec<u8> {
    let text = object[name]
        .as_str()
        .unwrap_or_else(|| panic!("field {name} missing in {object}"));
    decode_hex(text)
}

/// A hexadecimal field of fixed size.
pub(crate) fn hex_array<const SIZE: usize>(object: &Value, name: &str) -> [u8; SIZE] {
    let bytes = hex_field(object, name);
    bytes
        .try_into()
        .unwrap_or_else(|bytes: Vec<u8>| panic!("{name}: {} bytes, not {SIZE}", bytes.len()))
}

/// A numeric field.
pub(crate) fn number_field(object: &Value, name: &str) -> u64 {
    object[name]
        .as_u64()
        .unwrap_or_else(|| panic!("field {name} missing in {object}"))
}

/// The elements of an array field.
pub(crate) fn array_field<'a>(object: &'a Value, name: &str) -> &'a Vec<Value> {
    object[name]
        .as_array()
        .unwrap_or_else(|| panic!("array {name} missing"))
}

/// Every test case of a Wycheproof document, with the group it belongs to.
pub(crate) fn wycheproof_cases(document: &Value) -> Vec<(&Value, &Value)> {
    let mut cases = Vec::new();
    for group in array_field(document, "testGroups") {
        for case in array_field(group, "tests") {
            cases.push((group, case));
        }
    }
    cases
}
