// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A v2 responder on an arbitrary byte stream: the detection of a v1 peer, the key, the garbage
//! and its terminator, the packets.
//!
//! - it never panics;
//! - the split of the stream changes nothing: the same events, the same error, the same
//!   bytes sent back, and the same protocol in the end;
//! - memory never runs more than one step ahead of the bytes kept;
//! - a message queued before the first byte leaves in v1 when the peer turns out to speak it.

#![no_main]

use bitcoin2050_p2p::constants::PAYLOAD_RESERVE_STEP_BYTES;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportError, TransportEvent, TransportKind};
use bitcoin2050_p2p::v1_transport::encode_v1_message;
use bitcoin2050_p2p::v2_transport::HandshakeSecrets;
use libfuzzer_sys::fuzz_target;

/// Fixed secrets: the run is reproducible, and the corpus can hold the stream of an
/// initiator that talks to exactly this responder.
const RESPONDER_SECRET_KEY: [u8; 32] = [7; 32];
const RESPONDER_AUXILIARY_RANDOMNESS: [u8; 32] = [8; 32];
const RESPONDER_GARBAGE_LENGTH_BYTES: usize = 10;

/// What a responder made of a stream.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    events: Vec<TransportEvent>,
    error: Option<TransportError>,
    sent_bytes: Vec<u8>,
    final_kind: TransportKind,
}

fuzz_target!(|bytes: &[u8]| {
    let Some((split_selector, stream)) = bytes.split_first() else {
        return;
    };
    let chunk_size_bytes = usize::from(*split_selector).max(1);
    let Some(whole) = receive_in_chunks(stream, stream.len().max(1)) else {
        return;
    };
    let Some(split) = receive_in_chunks(stream, chunk_size_bytes) else {
        return;
    };
    assert_eq!(whole, split, "the split of the bytes changes nothing");
    if whole.final_kind == TransportKind::V1Plaintext {
        let in_v1 = encode_v1_message(Network::Regtest, &first_message());
        assert_eq!(Ok(whole.sent_bytes), in_v1, "what waited leaves in v1");
    }
});

/// What the responder queues before the first byte arrives.
fn first_message() -> MessageFrame {
    NetworkMessage::Ping(PingNonce(4)).to_frame()
}

fn receive_in_chunks(stream: &[u8], chunk_size_bytes: usize) -> Option<Outcome> {
    let garbage = vec![0x5a; RESPONDER_GARBAGE_LENGTH_BYTES];
    let secrets = HandshakeSecrets::from_seed(
        RESPONDER_SECRET_KEY,
        RESPONDER_AUXILIARY_RANDOMNESS,
        garbage,
    )
    .ok()?;
    let mut transport = Transport::new_responder(Network::Regtest, secrets);
    transport.queue_message(&first_message()).ok()?;
    let mut events = Vec::new();
    let mut sent_bytes = Vec::new();
    let mut error = None;
    for chunk in stream.chunks(chunk_size_bytes) {
        let outcome = transport.receive_bytes(chunk);
        sent_bytes.extend(transport.take_bytes_to_send());
        // Memory never runs more than one step ahead of the bytes kept.
        let reserve_limit_bytes = transport
            .buffered_byte_count()
            .saturating_add(PAYLOAD_RESERVE_STEP_BYTES);
        assert!(transport.reserved_byte_count() <= reserve_limit_bytes);
        events.extend(outcome.events);
        if outcome.failure.is_some() {
            error = outcome.failure;
            break;
        }
    }
    Some(Outcome {
        events,
        error,
        sent_bytes,
        final_kind: transport.kind(),
    })
}
