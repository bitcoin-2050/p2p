// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A block crosses the encrypted transport without needless copies: one allocation holds the
//! packet, on each side.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failing unwrap is the test failure, with its location"
)]

use std::sync::{Mutex, PoisonError};

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportEvent;
use bitcoin2050_p2p::v2_transport::{HandshakeSecrets, V2Step, V2Transport};

#[global_allocator]
static COUNTING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

const NETWORK: Network = Network::Regtest;
/// About a full block.
const PAYLOAD_BYTES: usize = 1_600_000;
/// What the small lists of a call may take beside the packet.
const SMALL_CHANGE_BYTES: u64 = 4_096;
/// The harness allocates on its own threads during a measure: it says what became of the other test, through a
/// channel that takes nearly 10,000 bytes at once. Each of these blocks adds to one measure at most. There are
/// fewer of them than measures (8 were counted), so that one measure at least is of the packet alone.
const MOST_MEASURES: usize = 32;

/// The allocator counts for the whole program: one test measures at a time.
static ONE_MEASURE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Both ends of an encrypted connection, ready for messages.
fn established_pair() -> (V2Transport, V2Transport) {
    let secrets = || HandshakeSecrets::generate().unwrap();
    let mut initiator = V2Transport::new_initiator(NETWORK, secrets());
    let mut responder = V2Transport::new_responder(NETWORK, secrets());
    while !(initiator.is_established() && responder.is_established()) {
        responder.receive_bytes(&initiator.take_bytes_to_send());
        initiator.receive_bytes(&responder.take_bytes_to_send());
    }
    (initiator, responder)
}

fn block_frame() -> MessageFrame {
    MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![7; PAYLOAD_BYTES],
    }
}

/// What `work` gives, and the bytes it allocated in all, freed or not.
fn bytes_allocated_by<Output>(work: impl FnOnce() -> Output) -> (Output, u64) {
    let profiler = dhat::Profiler::builder().testing().build();
    let output = work();
    let allocated_bytes = dhat::HeapStats::get().total_bytes;
    drop(profiler);
    (output, allocated_bytes)
}

/// Of several measures of the bytes allocated beyond a packet, the first that small change explains, or the least.
fn least_bytes_beyond_a_packet(mut measure: impl FnMut() -> u64) -> u64 {
    let mut least_bytes = u64::MAX;
    for _ in 0..MOST_MEASURES {
        least_bytes = least_bytes.min(measure());
        if least_bytes < SMALL_CHANGE_BYTES {
            break;
        }
    }
    least_bytes
}

#[test]
fn derived_a_received_packet_takes_one_allocation() {
    let _measuring = ONE_MEASURE_AT_A_TIME
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let (mut sender, mut receiver) = established_pair();

    let beyond_bytes = least_bytes_beyond_a_packet(|| {
        sender.queue_message(&block_frame()).unwrap();
        let packet = sender.take_bytes_to_send();
        let (step, allocated_bytes) = bytes_allocated_by(|| receiver.receive_bytes(&packet));
        let V2Step::Received(outcome) = step else {
            panic!("an established connection goes on");
        };
        assert_eq!(outcome.events, [TransportEvent::Message(block_frame())]);
        allocated_bytes.saturating_sub(packet.len() as u64)
    });

    assert!(
        beyond_bytes < SMALL_CHANGE_BYTES,
        "{beyond_bytes} bytes beyond the packet"
    );
}

#[test]
fn derived_a_sent_packet_takes_one_allocation() {
    let _measuring = ONE_MEASURE_AT_A_TIME
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let (mut sender, _receiver) = established_pair();
    let frame = block_frame();

    let beyond_bytes = least_bytes_beyond_a_packet(|| {
        let (queued, allocated_bytes) = bytes_allocated_by(|| sender.queue_message(&frame));
        queued.unwrap();
        let packet_bytes = sender.take_bytes_to_send().len();
        allocated_bytes.saturating_sub(packet_bytes as u64)
    });

    assert!(
        beyond_bytes < SMALL_CHANGE_BYTES,
        "{beyond_bytes} bytes beyond the packet"
    );
}
