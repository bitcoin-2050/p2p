// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The header of a block read with the first bytes of its message: it proves itself by its work, and nothing else is read,
//! nor changed, before the message is whole.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{ReceiveOutcome, Transport, TransportError, TransportEvent};
use bitcoin2050_p2p::v2_transport::HandshakeSecrets;
use bitcoin2050_primitives::BlockHeader;

/// The first block of the main network: a header whose work is known to all.
const HEADER_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
/// What a first packet brings: the usual segment of an Internet path.
const FIRST_PACKET_BYTES: usize = 1_420;
/// The announcement of a block of about 5,000 transactions.
const ANNOUNCEMENT_BYTES: usize = 30_000;

fn header_bytes() -> Vec<u8> {
    let digits = HEADER_HEX.as_bytes().chunks(2);
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.map(byte).collect()
}

fn header() -> BlockHeader {
    BlockHeader::decode_exact(&header_bytes()).unwrap()
}

/// A message of `size` bytes that starts with `start`.
fn message(command: &str, start: &[u8], size: usize) -> MessageFrame {
    let mut payload = start.to_vec();
    payload.resize(size, 0x5a);
    MessageFrame {
        command: CommandName::from_text(command).unwrap(),
        payload,
    }
}

fn announcement() -> MessageFrame {
    message("cmpctblock", &header_bytes(), ANNOUNCEMENT_BYTES)
}

/// Both ends of a connection that is open, encrypted or not.
fn open_connection(is_encrypted: bool) -> (Transport, Transport) {
    let network = Network::Mainnet;
    if !is_encrypted {
        return (Transport::new_v1(network), Transport::new_v1(network));
    }
    let secrets = || HandshakeSecrets::generate().unwrap();
    let mut sender = Transport::new_v2_initiator(network, secrets());
    let mut receiver = Transport::new_responder(network, secrets());
    for _ in 0..2 {
        let to_receiver = sender.take_bytes_to_send();
        assert_eq!(receiver.receive_bytes(&to_receiver).failure, None);
        let to_sender = receiver.take_bytes_to_send();
        assert_eq!(sender.receive_bytes(&to_sender).failure, None);
    }
    (sender, receiver)
}

/// The bytes of `frame` on the wire.
fn sent(sender: &mut Transport, frame: &MessageFrame) -> Vec<u8> {
    sender.queue_message(frame).unwrap();
    sender.take_bytes_to_send()
}

fn is_whole(outcome: &ReceiveOutcome, frame: &MessageFrame) -> bool {
    outcome.failure.is_none() && outcome.events == [TransportEvent::Message(frame.clone())]
}

#[test]
fn passing_the_header_of_a_block_is_known_with_the_first_packet() {
    for is_encrypted in [false, true] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        let bytes = sent(&mut sender, &announcement());
        let (first, rest) = bytes.split_at(FIRST_PACKET_BYTES);

        assert_eq!(receiver.block_header_ahead(), None);
        let nothing_whole = receiver.receive_bytes(first);
        let ahead = receiver.block_header_ahead();
        let whole = receiver.receive_bytes(rest);

        assert_eq!(nothing_whole.events, []);
        assert_eq!(ahead, Some(header()), "encrypted: {is_encrypted}");
        assert!(is_whole(&whole, &announcement()));
        assert_eq!(receiver.block_header_ahead(), None);
    }
}

/// Somebody on the way changed the header: without its work, it is not given; and the message is refused at its end, as it
/// always was.
#[test]
fn breaking_a_header_changed_on_the_way_is_not_given() {
    for is_encrypted in [false, true] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        let mut bytes = sent(&mut sender, &announcement());
        // Within the header, wherever the transport puts it.
        bytes[50] ^= 1;

        receiver.receive_bytes(&bytes[..FIRST_PACKET_BYTES]);
        let ahead = receiver.block_header_ahead();
        let whole = receiver.receive_bytes(&bytes[FIRST_PACKET_BYTES..]);

        assert_eq!(ahead, None);
        assert_is_refused(&whole, is_encrypted);
        assert_eq!(receiver.block_header_ahead(), None);
    }
}

/// The header is good and the rest is not: the header was given, for what it proves, and the message is refused.
#[test]
fn breaking_a_message_false_after_its_header_is_still_refused() {
    for is_encrypted in [false, true] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        let mut bytes = sent(&mut sender, &announcement());
        bytes[20_000] ^= 1;

        receiver.receive_bytes(&bytes[..FIRST_PACKET_BYTES]);
        let ahead = receiver.block_header_ahead();
        let whole = receiver.receive_bytes(&bytes[FIRST_PACKET_BYTES..]);

        assert_eq!(ahead, Some(header()));
        assert_is_refused(&whole, is_encrypted);
    }
}

/// An encrypted connection ends with a packet that is not authentic; without encryption, the message alone is dropped.
fn assert_is_refused(outcome: &ReceiveOutcome, is_encrypted: bool) {
    if is_encrypted {
        assert_eq!(outcome.events, []);
        assert!(matches!(
            outcome.failure,
            Some(TransportError::PacketAuthenticationFailed { .. })
        ));
    } else {
        assert!(matches!(
            outcome.events.as_slice(),
            [TransportEvent::Dropped(_)]
        ));
    }
}

/// A header without its work, or the same bytes in another message: nothing is said of them.
#[test]
fn breaking_only_an_announcement_and_only_with_its_work_is_told_ahead() {
    let mut without_work = header_bytes();
    without_work[76] ^= 1;
    for is_encrypted in [false, true] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        for frame in [
            message("cmpctblock", &without_work, ANNOUNCEMENT_BYTES),
            message("tx", &header_bytes(), ANNOUNCEMENT_BYTES),
            message("block", &header_bytes(), ANNOUNCEMENT_BYTES),
            message("headers", &header_bytes(), ANNOUNCEMENT_BYTES),
        ] {
            let bytes = sent(&mut sender, &frame);
            receiver.receive_bytes(&bytes[..FIRST_PACKET_BYTES]);
            assert_eq!(receiver.block_header_ahead(), None, "{}", frame.command);
            assert!(is_whole(
                &receiver.receive_bytes(&bytes[FIRST_PACKET_BYTES..]),
                &frame
            ));
        }
    }
}

/// Looked at after each byte or never, two receivers of the same bytes say the same, past the change of keys that comes
/// every 224 packets.
#[test]
fn neutral_looking_ahead_changes_nothing_of_what_follows() {
    let (mut sender, mut looking) = open_connection(true);
    let mut seen = 0;
    for number in 0..500_u64 {
        let frame = match number % 5 {
            0 => message("cmpctblock", &header_bytes(), 300),
            _ => NetworkMessage::Ping(PingNonce(number)).to_frame(),
        };
        let bytes = sent(&mut sender, &frame);
        let mut events = Vec::new();
        for part in bytes.chunks(37) {
            let outcome = looking.receive_bytes(part);
            assert_eq!(outcome.failure, None, "message {number}");
            events.extend(outcome.events);
            seen += usize::from(looking.block_header_ahead().is_some());
        }
        assert_eq!(events, [TransportEvent::Message(frame)]);
    }
    assert!(seen >= 100, "{seen}");
}

/// The header is the start of what the message turns out to hold.
#[test]
fn inverse_the_header_given_ahead_is_the_one_of_the_whole_message() {
    for is_encrypted in [false, true] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        let bytes = sent(&mut sender, &announcement());
        receiver.receive_bytes(&bytes[..FIRST_PACKET_BYTES]);
        let ahead = receiver.block_header_ahead().unwrap();
        let whole = receiver.receive_bytes(&bytes[FIRST_PACKET_BYTES..]);
        let [TransportEvent::Message(frame)] = whole.events.as_slice() else {
            unreachable!("one message was sent");
        };

        assert_eq!(ahead.encode(), frame.payload[..80]);
    }
}

/// As soon as the 80 bytes are there and not before: after the 24 of a v1 header, or the length, the header byte and the type
/// of a v2 packet.
#[test]
fn derived_the_header_is_given_at_its_last_byte() {
    for (is_encrypted, bytes_before) in [(false, 24), (true, 3 + 1 + 1)] {
        let (mut sender, mut receiver) = open_connection(is_encrypted);
        let bytes = sent(&mut sender, &announcement());
        let needed = bytes_before + 80;

        receiver.receive_bytes(&bytes[..needed - 1]);
        let one_byte_short = receiver.block_header_ahead();
        receiver.receive_bytes(&bytes[needed - 1..needed]);

        assert_eq!(one_byte_short, None);
        assert_eq!(receiver.block_header_ahead(), Some(header()));
    }
}
