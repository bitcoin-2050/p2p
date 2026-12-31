// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The two sides of each line of `benches/comparison.rs` give the same result.

#[path = "../benches/support/operations.rs"]
mod operations;

use operations::{OurConnection, TheirConnection};

#[test]
fn derived_measured_headers_are_the_same() {
    let headers = operations::sample_headers();
    let their_headers = operations::their_headers(&headers);

    let ours = operations::encode_headers_with_ours(&headers);
    let theirs = operations::encode_headers_with_rust_bitcoin(&their_headers);

    assert!(ours == theirs, "the same bytes");
    let our_message = operations::decode_headers_with_ours(&theirs);
    let their_message = operations::decode_headers_with_rust_bitcoin(&ours);
    assert_eq!(operations::magic(), their_message.magic().to_bytes());
    assert!(our_message.encode_payload() == bitcoin::consensus::serialize(their_message.payload()));
}

#[test]
fn derived_measured_encryptions_give_the_payload_back() {
    let mut ours = OurConnection::established();
    let mut theirs = TheirConnection::established();
    for payload_bytes in [0, 1, 250, 1 << 20] {
        let payload = vec![0xab; payload_bytes];
        assert!(
            ours.send(payload.clone()) == payload,
            "{payload_bytes} bytes"
        );
        assert!(theirs.send(&payload) == payload, "{payload_bytes} bytes");
    }
}
