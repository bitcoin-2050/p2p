// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Two v2 transports of ours face to face, driven by arbitrary bytes: garbage lengths, decoys,
//! messages, the split of the stream, and one altered byte.
//!
//! - nothing panics;
//! - untouched, the responder delivers exactly the messages sent, in order, and both
//!   sides hold the same session identifier;
//! - with one byte altered anywhere in the initiator's stream, the responder never
//!   delivers a message that was not sent: what it delivers is a prefix of what was
//!   sent, and the alteration ends in an error or in silence.

#![no_main]

use bitcoin2050_p2p::constants::MAX_GARBAGE_BYTES;
use bitcoin2050_p2p::message::{MessageFrame, MessageKind};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportEvent;
use bitcoin2050_p2p::v2_transport::{HandshakeSecrets, V2Step, V2Transport};
use libfuzzer_sys::fuzz_target;

/// Rounds of exchange: the handshake needs three, the rest is margin.
const EXCHANGE_ROUNDS: usize = 8;

/// Something the initiator sends.
enum Outgoing {
    Decoy(usize),
    Message(MessageFrame),
}

/// What the fuzzer's bytes ask for.
struct Plan {
    initiator_garbage_bytes: usize,
    responder_garbage_bytes: usize,
    chunk_size_bytes: usize,
    altered_position: Option<usize>,
    outgoing: Vec<Outgoing>,
}

fuzz_target!(|bytes: &[u8]| {
    let Some(plan) = read_plan(bytes) else {
        return;
    };
    let Some((mut initiator, mut responder)) = transports_for(&plan) else {
        return;
    };
    let mut sent_messages = Vec::new();
    for outgoing in &plan.outgoing {
        let is_queued = match outgoing {
            Outgoing::Decoy(contents_size_bytes) => initiator.queue_decoy(*contents_size_bytes),
            Outgoing::Message(frame) => initiator.queue_message(frame),
        };
        if is_queued.is_ok()
            && let Outgoing::Message(frame) = outgoing
        {
            sent_messages.push(frame.clone());
        }
    }
    let delivery = exchange(&mut initiator, &mut responder, &plan);
    let is_delivered_prefix = sent_messages.starts_with(&delivery.messages);
    assert!(
        is_delivered_prefix,
        "only messages that were sent, in order"
    );
    if plan.altered_position.is_none() {
        assert!(!delivery.has_failed, "an untouched stream never fails");
        assert_eq!(delivery.messages, sent_messages, "every message arrives");
        assert_eq!(initiator.session_id(), responder.session_id());
    }
});

/// Reads the plan: two garbage lengths, a chunk size, an optional altered position, then
/// operations of two bytes each (a selector and a size) followed by message payloads.
fn read_plan(bytes: &[u8]) -> Option<Plan> {
    let (header, mut rest) = bytes.split_first_chunk::<8>()?;
    let [
        garbage_low,
        garbage_high,
        other_low,
        other_high,
        chunk,
        alter,
        position_low,
        position_high,
    ] = *header;
    let garbage_limit = MAX_GARBAGE_BYTES.checked_add(1)?;
    let altered_position = (!alter.is_multiple_of(2))
        .then(|| usize::from(u16::from_le_bytes([position_low, position_high])));
    let mut outgoing = Vec::new();
    while let Some((&[selector, size], after_operation)) = rest.split_first_chunk::<2>() {
        let (item, after_item) = read_outgoing(selector, usize::from(size), after_operation);
        outgoing.push(item);
        rest = after_item;
    }
    Some(Plan {
        initiator_garbage_bytes: usize::from(u16::from_le_bytes([garbage_low, garbage_high]))
            % garbage_limit,
        responder_garbage_bytes: usize::from(u16::from_le_bytes([other_low, other_high]))
            % garbage_limit,
        chunk_size_bytes: usize::from(chunk).max(1),
        altered_position,
        outgoing,
    })
}

fn read_outgoing(selector: u8, size: usize, bytes: &[u8]) -> (Outgoing, &[u8]) {
    if selector.is_multiple_of(4) {
        return (Outgoing::Decoy(size), bytes);
    }
    let kind_index = usize::from(selector) % MessageKind::ALL.len();
    let command = MessageKind::ALL
        .get(kind_index)
        .map_or(MessageKind::Ping.command(), |kind| kind.command());
    let (payload, rest) = bytes.split_at(size.min(bytes.len()));
    let frame = MessageFrame {
        command,
        payload: payload.to_vec(),
    };
    (Outgoing::Message(frame), rest)
}

fn transports_for(plan: &Plan) -> Option<(V2Transport, V2Transport)> {
    let initiator_garbage = vec![0xa1; plan.initiator_garbage_bytes];
    let responder_garbage = vec![0xb2; plan.responder_garbage_bytes];
    let initiator_secrets =
        HandshakeSecrets::from_seed([1; 32], [2; 32], initiator_garbage).ok()?;
    let responder_secrets =
        HandshakeSecrets::from_seed([7; 32], [8; 32], responder_garbage).ok()?;
    Some((
        V2Transport::new_initiator(Network::Regtest, initiator_secrets),
        V2Transport::new_responder(Network::Regtest, responder_secrets),
    ))
}

/// What reached the responder.
struct Delivery {
    messages: Vec<MessageFrame>,
    has_failed: bool,
}

/// Moves bytes both ways in chunks; the initiator's stream may carry one altered byte.
fn exchange(initiator: &mut V2Transport, responder: &mut V2Transport, plan: &Plan) -> Delivery {
    let mut delivery = Delivery {
        messages: Vec::new(),
        has_failed: false,
    };
    let mut initiator_stream_offset = 0_usize;
    for _ in 0..EXCHANGE_ROUNDS {
        let mut to_responder = initiator.take_bytes_to_send();
        alter_byte(
            &mut to_responder,
            initiator_stream_offset,
            plan.altered_position,
        );
        initiator_stream_offset = initiator_stream_offset.saturating_add(to_responder.len());
        for chunk in to_responder.chunks(plan.chunk_size_bytes) {
            if !deliver_chunk(responder, chunk, &mut delivery) {
                return delivery;
            }
        }
        let to_initiator = responder.take_bytes_to_send();
        let initiator_step = initiator.receive_bytes(&to_initiator);
        let has_initiator_failed = match initiator_step {
            V2Step::Received(outcome) => outcome.failure.is_some(),
            V2Step::PeerSpeaksV1 { .. } => true,
        };
        if has_initiator_failed {
            delivery.has_failed = true;
            return delivery;
        }
    }
    delivery
}

/// Feeds one chunk; returns whether the exchange goes on.
fn deliver_chunk(responder: &mut V2Transport, chunk: &[u8], delivery: &mut Delivery) -> bool {
    match responder.receive_bytes(chunk) {
        V2Step::Received(outcome) => {
            for event in outcome.events {
                if let TransportEvent::Message(frame) = event {
                    delivery.messages.push(frame);
                }
            }
            if outcome.failure.is_some() {
                delivery.has_failed = true;
                return false;
            }
            true
        }
        V2Step::PeerSpeaksV1 { .. } => {
            delivery.has_failed = true;
            false
        }
    }
}

fn alter_byte(bytes: &mut [u8], stream_offset: usize, altered_position: Option<usize>) {
    let Some(position) = altered_position else {
        return;
    };
    let Some(index) = position.checked_sub(stream_offset) else {
        return;
    };
    if let Some(byte) = bytes.get_mut(index) {
        *byte ^= 0x01;
    }
}
