// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The v1 receiver on an arbitrary byte stream:
//!
//! - it never panics;
//! - the split of the stream changes nothing: fed whole or in chunks of any size, it
//!   gives the same messages and the same error;
//! - it never holds more than one header and the payload that header announced, and
//!   never reserves more than one step of memory past what it holds;
//! - every message it hands back goes through the payload decoders, whose round trip
//!   is checked.

#![no_main]

use bitcoin2050_p2p::constants::{
    MAX_MESSAGE_PAYLOAD_BYTES, PAYLOAD_RESERVE_STEP_BYTES, V1_HEADER_SIZE_BYTES,
};
use bitcoin2050_p2p::message::NetworkMessage;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{TransportError, TransportEvent};
use bitcoin2050_p2p::v1_transport::V1Transport;
use libfuzzer_sys::fuzz_target;

/// What a receiver made of a stream.
type Outcome = (Vec<TransportEvent>, Option<TransportError>);

fuzz_target!(|bytes: &[u8]| {
    let Some((split_selector, stream)) = bytes.split_first() else {
        return;
    };
    let chunk_size_bytes = usize::from(*split_selector).max(1);
    let whole = receive_in_chunks(stream, stream.len().max(1));
    let split = receive_in_chunks(stream, chunk_size_bytes);
    assert_eq!(whole, split, "the split of the bytes changes nothing");
    for event in &whole.0 {
        check_payload_round_trip(event);
    }
});

fn receive_in_chunks(stream: &[u8], chunk_size_bytes: usize) -> Outcome {
    let mut transport = V1Transport::new(Network::Regtest);
    let mut events = Vec::new();
    let buffer_limit_bytes = V1_HEADER_SIZE_BYTES.saturating_add(MAX_MESSAGE_PAYLOAD_BYTES);
    let mut failure = None;
    for chunk in stream.chunks(chunk_size_bytes) {
        let outcome = transport.receive_bytes(chunk);
        events.extend(outcome.events);
        if outcome.failure.is_some() {
            failure = outcome.failure;
            break;
        }
        assert!(transport.buffered_byte_count() <= buffer_limit_bytes);
        // Memory never runs more than one step ahead of the bytes kept.
        let reserve_limit_bytes = transport
            .buffered_byte_count()
            .saturating_add(PAYLOAD_RESERVE_STEP_BYTES);
        assert!(transport.reserved_byte_count() <= reserve_limit_bytes);
    }
    (events, failure)
}

fn check_payload_round_trip(event: &TransportEvent) {
    let TransportEvent::Message(frame) = event else {
        return;
    };
    if let Ok(message) = NetworkMessage::decode(frame) {
        assert!(frame.payload.starts_with(&message.encode_payload()));
    }
}
