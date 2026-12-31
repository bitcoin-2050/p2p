// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The v1 transport: framing, every split of the bytes, the network's two kinds of refusal
//! (close the connection, or drop the message), and the memory held.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

use bitcoin::consensus::encode::serialize;
use bitcoin::p2p::Magic;
use bitcoin::p2p::message::{NetworkMessage as ReferenceMessage, RawNetworkMessage};
use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::constants::{
    MAX_MESSAGE_PAYLOAD_BYTES, PAYLOAD_RESERVE_STEP_BYTES, V1_HEADER_SIZE_BYTES,
};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{DroppedMessage, Transport, TransportError, TransportEvent};
use bitcoin2050_p2p::v1_transport::{V1Transport, encode_v1_message, payload_checksum};
use proptest::prelude::*;

const NETWORK: Network = Network::Regtest;

fn ping_frame(nonce: u64) -> MessageFrame {
    NetworkMessage::Ping(PingNonce(nonce)).to_frame()
}

fn receive_all(transport: &mut V1Transport, bytes: &[u8]) -> Vec<TransportEvent> {
    let outcome = transport.receive_bytes(bytes);
    assert_eq!(outcome.failure, None, "no failure expected");
    outcome.events
}

#[test]
fn passing_a_message_fed_one_byte_at_a_time_is_received_whole() {
    let bytes = encode_v1_message(NETWORK, &ping_frame(3)).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    let mut events = Vec::new();
    for byte in &bytes {
        events.extend(receive_all(&mut transport, std::slice::from_ref(byte)));
    }
    assert_eq!(events, vec![TransportEvent::Message(ping_frame(3))]);
}

#[test]
fn passing_several_messages_in_one_read_are_all_received() {
    let mut bytes = Vec::new();
    for nonce in 0..5 {
        bytes.extend(encode_v1_message(NETWORK, &ping_frame(nonce)).unwrap());
    }
    let verack = NetworkMessage::Verack.to_frame();
    bytes.extend(encode_v1_message(NETWORK, &verack).unwrap());
    let mut transport = V1Transport::new(NETWORK);
    let events = receive_all(&mut transport, &bytes);
    assert_eq!(events.len(), 6);
    assert_eq!(events.last(), Some(&TransportEvent::Message(verack)));
}

#[test]
fn breaking_a_wrong_magic_closes_on_the_header_alone() {
    let bytes = encode_v1_message(Network::Testnet4, &ping_frame(1)).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    let result = transport
        .receive_bytes(&bytes[..V1_HEADER_SIZE_BYTES])
        .failure;
    assert_eq!(
        result,
        Some(TransportError::WrongNetworkMagic {
            expected: NETWORK.magic(),
            received: *Network::Testnet4.magic().as_bytes()
        })
    );
}

#[test]
fn breaking_a_payload_above_the_limit_closes_before_any_payload_is_reserved() {
    let mut header = NETWORK.magic().as_bytes().to_vec();
    header.extend_from_slice(CommandName::from_text("block").unwrap().as_field());
    let announced_bytes = u32::try_from(MAX_MESSAGE_PAYLOAD_BYTES + 1).unwrap();
    header.extend_from_slice(&announced_bytes.to_le_bytes());
    header.extend_from_slice(&[0; 4]);
    let mut transport = V1Transport::new(NETWORK);
    let result = transport.receive_bytes(&header).failure;
    assert_eq!(
        result,
        Some(TransportError::PayloadTooLarge {
            command_field: *b"block\0\0\0\0\0\0\0",
            announced_bytes: u64::from(announced_bytes),
            limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES
        })
    );
}

#[test]
fn breaking_our_own_payload_above_the_limit_is_not_sent() {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; MAX_MESSAGE_PAYLOAD_BYTES + 1],
    };
    assert_eq!(
        encode_v1_message(NETWORK, &frame),
        Err(TransportError::MessageTooLargeToSend {
            size_bytes: MAX_MESSAGE_PAYLOAD_BYTES + 1,
            limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES
        })
    );
}

#[test]
fn neutral_a_bad_checksum_drops_the_message_and_the_next_one_arrives() {
    let mut damaged = encode_v1_message(NETWORK, &ping_frame(1)).unwrap();
    let received = payload_checksum(&damaged[V1_HEADER_SIZE_BYTES..]);
    let last_index = damaged.len() - 1;
    damaged[last_index] ^= 1;
    let expected = payload_checksum(&damaged[V1_HEADER_SIZE_BYTES..]);
    damaged.extend(encode_v1_message(NETWORK, &ping_frame(2)).unwrap());
    let mut transport = V1Transport::new(NETWORK);
    let events = receive_all(&mut transport, &damaged);
    assert_eq!(
        events,
        vec![
            TransportEvent::Dropped(DroppedMessage::ChecksumMismatch {
                command_field: *CommandName::from_text("ping").unwrap().as_field(),
                payload_size_bytes: 8,
                expected,
                received,
            }),
            TransportEvent::Message(ping_frame(2)),
        ]
    );
}

#[test]
fn neutral_an_invalid_command_name_drops_the_message_only() {
    let mut bytes = NETWORK.magic().as_bytes().to_vec();
    let mut command_field = [0_u8; 12];
    command_field[..4].copy_from_slice(b"pi\x01g");
    bytes.extend_from_slice(&command_field);
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&payload_checksum(&[]));
    bytes.extend(encode_v1_message(NETWORK, &ping_frame(4)).unwrap());
    let mut transport = V1Transport::new(NETWORK);
    let events = receive_all(&mut transport, &bytes);
    assert_eq!(
        events,
        vec![
            TransportEvent::Dropped(DroppedMessage::InvalidCommandName {
                reason: CommandNameError::NotPrintable {
                    position: 2,
                    byte: 1
                }
            }),
            TransportEvent::Message(ping_frame(4)),
        ]
    );
}

proptest! {
    #[test]
    fn inverse_any_frame_encoded_then_received_in_any_split_comes_back(
        payload in prop::collection::vec(any::<u8>(), 0..3_000),
        command_length in 0_usize..=12,
        split_size_bytes in 1_usize..100,
    ) {
        let command_text: String = "abcdefghijkl".chars().take(command_length).collect();
        let frame = MessageFrame {
            command: CommandName::from_text(&command_text).unwrap(),
            payload,
        };
        let bytes = encode_v1_message(NETWORK, &frame).unwrap();
        let mut transport = V1Transport::new(NETWORK);
        let mut events = Vec::new();
        for chunk in bytes.chunks(split_size_bytes) {
            events.extend(receive_all(&mut transport, chunk));
        }
        prop_assert_eq!(events, vec![TransportEvent::Message(frame)]);
        prop_assert_eq!(transport.buffered_byte_count(), 0);
    }
}

#[test]
fn derived_payload_memory_follows_the_bytes_received() {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![7; 3_000_000],
    };
    let bytes = encode_v1_message(NETWORK, &frame).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    let mut received_bytes = 0;
    for chunk in bytes.chunks(65_536) {
        let events = receive_all(&mut transport, chunk);
        received_bytes += chunk.len();
        if events.is_empty() {
            assert!(transport.buffered_byte_count() <= received_bytes);
        }
    }
    assert_eq!(transport.buffered_byte_count(), 0);
}

#[test]
fn derived_our_framing_equals_rust_bitcoin_framing() {
    let ours = encode_v1_message(NETWORK, &ping_frame(0xdead_beef)).unwrap();
    let reference = serialize(&RawNetworkMessage::new(
        Magic::REGTEST,
        ReferenceMessage::Ping(0xdead_beef),
    ));
    assert_eq!(ours, reference);
    let verack = encode_v1_message(NETWORK, &NetworkMessage::Verack.to_frame()).unwrap();
    let reference_verack = serialize(&RawNetworkMessage::new(
        Magic::REGTEST,
        ReferenceMessage::Verack,
    ));
    assert_eq!(verack, reference_verack);
}

/// An input with which the fuzzer once made the outcome depend on the split of the bytes: a
/// version with a wrong checksum, then a header with a wrong magic in the same read. Every
/// split gives the dropped message and the failure.
#[test]
fn derived_the_fuzz_input_that_found_split_dependence_gives_one_outcome() {
    let artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/artifacts/v1_receive/crash-0f0ed81b711eeb588b1d61f417608458bcd7a01c");
    let input = std::fs::read(artifact).unwrap();
    let stream = &input[1..];
    let outcome_in_chunks = |chunk_size_bytes: usize| {
        let mut transport = V1Transport::new(NETWORK);
        let mut events = Vec::new();
        let mut failure = None;
        for chunk in stream.chunks(chunk_size_bytes) {
            let outcome = transport.receive_bytes(chunk);
            events.extend(outcome.events);
            failure = failure.or(outcome.failure);
        }
        (events, failure)
    };
    let whole = outcome_in_chunks(stream.len());
    assert!(matches!(
        whole.0.first(),
        Some(TransportEvent::Dropped(
            DroppedMessage::ChecksumMismatch { .. }
        ))
    ));
    assert!(matches!(
        whole.1,
        Some(TransportError::WrongNetworkMagic { .. })
    ));
    for chunk_size_bytes in 1..=64 {
        assert_eq!(
            outcome_in_chunks(chunk_size_bytes),
            whole,
            "split {chunk_size_bytes}"
        );
    }
}

#[test]
fn breaking_a_failed_v1_transport_refuses_every_later_byte() {
    let wrong_network = encode_v1_message(Network::Testnet4, &ping_frame(1)).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    let first = transport.receive_bytes(&wrong_network);
    let genuine = encode_v1_message(NETWORK, &ping_frame(2)).unwrap();
    let later = transport.receive_bytes(&genuine);
    assert_eq!(later.events, Vec::new());
    assert_eq!(later.failure, first.failure);
    assert!(matches!(
        later.failure,
        Some(TransportError::WrongNetworkMagic { .. })
    ));
}

/// A v1 header announcing `payload_size_bytes`, followed by no payload.
fn header_announcing(payload_size_bytes: usize) -> Vec<u8> {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; payload_size_bytes],
    };
    let mut encoded = encode_v1_message(NETWORK, &frame).unwrap();
    encoded.truncate(V1_HEADER_SIZE_BYTES);
    encoded
}

/// A header that announces 4 MB and sends nothing more costs one step of 256 KiB, not 4 MB (a
/// failure of nodes disclosed in July 2024).
#[test]
fn derived_a_header_announcing_four_megabytes_reserves_one_step_only() {
    let mut transport = V1Transport::new(NETWORK);
    let events = receive_all(
        &mut transport,
        &header_announcing(MAX_MESSAGE_PAYLOAD_BYTES),
    );
    assert_eq!(events, Vec::new());
    assert!(
        transport.reserved_byte_count() <= PAYLOAD_RESERVE_STEP_BYTES,
        "reserved {} bytes for a header",
        transport.reserved_byte_count()
    );
}

/// After every fragment, the memory reserved stays within one step of the payload bytes
/// received, and never above the announced size.
#[test]
fn derived_v1_payload_capacity_never_runs_more_than_one_step_ahead() {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![3; 1_000_003],
    };
    let bytes = encode_v1_message(NETWORK, &frame).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    receive_all(&mut transport, &bytes[..V1_HEADER_SIZE_BYTES]);
    let mut payload_received_bytes = 0;
    for chunk in bytes[V1_HEADER_SIZE_BYTES..].chunks(40_000) {
        let events = receive_all(&mut transport, chunk);
        payload_received_bytes += chunk.len();
        if !events.is_empty() {
            break;
        }
        let reserved = transport.reserved_byte_count();
        assert!(
            reserved <= payload_received_bytes + PAYLOAD_RESERVE_STEP_BYTES,
            "{reserved} reserved after {payload_received_bytes} received"
        );
        assert!(reserved >= payload_received_bytes);
        assert!(
            reserved <= frame.payload.len(),
            "{reserved} above the announced size"
        );
    }
}

/// What a connection holds of a message that is not whole yet: its header, then its payload.
#[test]
fn derived_the_bytes_held_of_an_unfinished_message_are_counted() {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![3; 100],
    };
    let bytes = encode_v1_message(NETWORK, &frame).unwrap();
    let mut transport = Transport::new_v1(NETWORK);
    let (header_start, rest) = bytes.split_at(10);
    let (up_to_the_payload, rest) = rest.split_at(V1_HEADER_SIZE_BYTES + 40 - 10);

    assert_eq!(transport.receive_bytes(header_start).failure, None);
    assert_eq!(transport.buffered_byte_count(), 10);
    assert!(transport.reserved_byte_count() >= 10);

    assert_eq!(transport.receive_bytes(up_to_the_payload).failure, None);
    assert_eq!(transport.buffered_byte_count(), 40);
    assert_eq!(transport.reserved_byte_count(), 100);

    let outcome = transport.receive_bytes(rest);
    let whole_message = TransportEvent::Message(frame);
    let events: Vec<_> = outcome.into_events_with_wire_sizes().collect();
    assert_eq!(events, [(whole_message, bytes.len())]);
    assert_eq!(transport.buffered_byte_count(), 0);
}

/// Nodes accept a payload of exactly 4,000,000 bytes.
#[test]
fn passing_a_v1_payload_of_exactly_the_limit_is_received() {
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![1; MAX_MESSAGE_PAYLOAD_BYTES],
    };
    let bytes = encode_v1_message(NETWORK, &frame).unwrap();
    let mut transport = V1Transport::new(NETWORK);
    let events = receive_all(&mut transport, &bytes);
    assert_eq!(events, vec![TransportEvent::Message(frame)]);
}

/// v1 has no handshake of its own: the wire sizes of the messages make every byte, each way,
/// header and checksum included, a message dropped for its checksum too.
#[test]
fn derived_v1_message_wire_sizes_make_every_byte_sent_and_received() {
    let mut sender = V1Transport::new(NETWORK);
    let mut receiver = V1Transport::new(NETWORK);
    sender.queue_message(&ping_frame(5)).unwrap();
    sender
        .queue_message(&MessageFrame {
            command: CommandName::from_text("sendtxrcncl").unwrap(),
            payload: vec![1; 12],
        })
        .unwrap();
    let mut bytes = sender.take_bytes_to_send();
    let mut damaged = encode_v1_message(NETWORK, &ping_frame(6)).unwrap();
    let last_byte = damaged.len() - 1;
    damaged[last_byte] ^= 0xff;
    bytes.extend_from_slice(&damaged);

    let sent_messages = sender.take_sent_messages();
    let outcome = receiver.receive_bytes(&bytes);

    let sent_message_bytes: usize = sent_messages.iter().map(|sent| sent.wire_size_bytes).sum();
    let received_message_bytes: usize = outcome.event_wire_sizes_bytes.iter().sum();
    assert_eq!(sent_message_bytes + damaged.len(), bytes.len());
    assert_eq!(received_message_bytes, bytes.len());
    assert_eq!(outcome.events.len(), 3);
    assert!(matches!(outcome.events[2], TransportEvent::Dropped(_)));
}
