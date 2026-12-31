// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Hostile v2 contents: a peer holds the session keys, so it can encrypt any contents it likes.
//! A complicit initiator seals the fuzzer's bytes as genuine packets, past the tag that stops
//! the other v2 targets; our responder must:
//!
//! - never panic;
//! - turn each genuine packet into exactly one event, a message or a dropped message,
//!   and never fail the connection for its contents;
//! - hand messages to the payload decoders, whose round trip on the bytes read holds.

#![no_main]

use bitcoin2050_p2p::message::NetworkMessage;
use bitcoin2050_p2p::transport::TransportEvent;
use bitcoin2050_p2p::v2_transport::testing::{contents_from_fuzz_input, deliver_hostile_contents};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let contents = contents_from_fuzz_input(bytes);
    let delivered = deliver_hostile_contents(&contents);
    assert_eq!(delivered.failure, None, "genuine packets never fail");
    assert_eq!(
        delivered.events.len(),
        contents.len(),
        "one event per packet"
    );
    for event in &delivered.events {
        let TransportEvent::Message(frame) = event else {
            continue;
        };
        if let Ok(message) = NetworkMessage::decode(frame) {
            assert!(frame.payload.starts_with(&message.encode_payload()));
        }
    }
});
