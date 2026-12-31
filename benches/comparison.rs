// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! This crate against rust-bitcoin and its `bip324`, on one thread:
//! `cargo bench --bench comparison`, under a minute.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a benchmark whose fixed input fails must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "support/operations.rs"]
mod operations;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use operations::{OurConnection, TheirConnection};

fn main() {
    print_table_header();
    compare_headers();
    compare_encrypted_messages("Encrypt and decrypt 250 bytes (BIP324)", 250);
    compare_encrypted_messages("Encrypt and decrypt 1 MiB (BIP324)", 1 << 20);
}

fn compare_headers() {
    let headers = operations::sample_headers();
    let their_headers = operations::their_headers(&headers);
    let bytes = operations::encode_headers_with_ours(&headers);
    compare(
        "Encode 2,000 headers",
        || operations::encode_headers_with_ours(black_box(&headers)),
        "bitcoin",
        || operations::encode_headers_with_rust_bitcoin(black_box(&their_headers)),
    );
    compare(
        "Decode 2,000 headers",
        || operations::decode_headers_with_ours(black_box(&bytes)),
        "bitcoin",
        || operations::decode_headers_with_rust_bitcoin(black_box(&bytes)),
    );
}

fn compare_encrypted_messages(operation: &str, payload_bytes: usize) {
    let payload = vec![0xab; payload_bytes];
    let mut ours = OurConnection::established();
    let mut theirs = TheirConnection::established();
    compare(
        operation,
        || ours.send(black_box(payload.clone())),
        "bip324",
        || theirs.send(black_box(&payload)),
    );
}
