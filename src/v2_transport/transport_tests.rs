// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The v2 state machine, two of ours face to face in memory: key exchange, garbage,
//! version packet, decoys, splits, and every way the receiver must refuse.

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use super::cipher::{PacketCipher, PacketContents, PacketKind, Role, SessionKeys};
use super::secrets::SharedSecret;
use super::testing::ComplicitInitiator;
use super::{HandshakeSecrets, V2Step, V2Transport};
use crate::command::CommandName;
use crate::constants::{
    ELLSWIFT_ENCODING_SIZE_BYTES, GARBAGE_TERMINATOR_SIZE_BYTES, MAX_GARBAGE_BYTES,
    MAX_MESSAGE_PAYLOAD_BYTES, MAX_V2_RECEIVED_CONTENTS_BYTES, PAYLOAD_RESERVE_STEP_BYTES,
    V1_HEADER_SIZE_BYTES,
};
use crate::message::{MessageFrame, MessageKind, NetworkMessage, PingNonce};
use crate::network::Network;
use crate::proof_of_work::check_proof_of_work;
use crate::transport::{DroppedMessage, Transport, TransportError, TransportEvent, TransportKind};
use crate::v1_transport::encode_v1_message;

const NETWORK: Network = Network::Regtest;

fn secrets(seed: u8, garbage_length_bytes: usize) -> HandshakeSecrets {
    HandshakeSecrets::from_seed(
        [seed; 32],
        [seed.wrapping_add(1); 32],
        vec![seed; garbage_length_bytes],
    )
    .unwrap()
}

fn ping_frame(nonce: u64) -> MessageFrame {
    NetworkMessage::Ping(PingNonce(nonce)).to_frame()
}

fn events_of(step: V2Step) -> Vec<TransportEvent> {
    match step {
        V2Step::Received(outcome) => {
            assert_eq!(outcome.failure, None, "no failure expected");
            outcome.events
        }
        V2Step::PeerSpeaksV1 { .. } => panic!("unexpected fall back to v1"),
    }
}

fn failure_of(step: V2Step) -> Option<TransportError> {
    match step {
        V2Step::Received(outcome) => outcome.failure,
        V2Step::PeerSpeaksV1 { .. } => panic!("unexpected fall back to v1"),
    }
}

/// Moves bytes both ways until both sides are quiet; `chunk_size_bytes` splits them.
fn exchange(
    initiator: &mut V2Transport,
    responder: &mut V2Transport,
    chunk_size_bytes: usize,
) -> (Vec<TransportEvent>, Vec<TransportEvent>) {
    let mut initiator_events = Vec::new();
    let mut responder_events = Vec::new();
    for _ in 0..16 {
        let to_responder = initiator.take_bytes_to_send();
        for chunk in to_responder.chunks(chunk_size_bytes) {
            responder_events.extend(events_of(responder.receive_bytes(chunk)));
        }
        let to_initiator = responder.take_bytes_to_send();
        for chunk in to_initiator.chunks(chunk_size_bytes) {
            initiator_events.extend(events_of(initiator.receive_bytes(chunk)));
        }
        if to_responder.is_empty() && to_initiator.is_empty() {
            break;
        }
    }
    (initiator_events, responder_events)
}

fn connected_pair(garbage_length_bytes: usize) -> (V2Transport, V2Transport) {
    let initiator = V2Transport::new_initiator(NETWORK, secrets(1, garbage_length_bytes));
    let responder = V2Transport::new_responder(NETWORK, secrets(7, garbage_length_bytes));
    (initiator, responder)
}

#[test]
fn passing_both_sides_derive_the_same_session_and_carry_messages_both_ways() {
    let (mut initiator, mut responder) = connected_pair(100);
    initiator.queue_message(&ping_frame(1)).unwrap();
    responder.queue_message(&ping_frame(2)).unwrap();
    let (initiator_events, responder_events) = exchange(&mut initiator, &mut responder, usize::MAX);
    assert!(initiator.is_established() && responder.is_established());
    assert_eq!(initiator.session_id(), responder.session_id());
    assert!(initiator.session_id().is_some());
    assert_eq!(
        responder_events,
        vec![TransportEvent::Message(ping_frame(1))]
    );
    assert_eq!(
        initiator_events,
        vec![TransportEvent::Message(ping_frame(2))]
    );
}

#[test]
fn passing_bytes_delivered_one_at_a_time_give_the_same_messages() {
    let (mut initiator, mut responder) = connected_pair(MAX_GARBAGE_BYTES);
    for nonce in 0..300 {
        initiator.queue_message(&ping_frame(nonce)).unwrap();
    }
    let (_, responder_events) = exchange(&mut initiator, &mut responder, 1);
    let expected: Vec<TransportEvent> = (0..300)
        .map(|nonce| TransportEvent::Message(ping_frame(nonce)))
        .collect();
    assert_eq!(
        responder_events, expected,
        "300 packets cross a rekeying at 224"
    );
}

#[test]
fn neutral_decoys_before_and_after_the_version_packet_change_nothing() {
    let (mut initiator, mut responder) = connected_pair(17);
    initiator.queue_decoy(0).unwrap();
    initiator.queue_decoy(1000).unwrap();
    initiator.queue_message(&ping_frame(5)).unwrap();
    exchange(&mut initiator, &mut responder, 7);
    initiator.queue_decoy(3).unwrap();
    initiator.queue_message(&ping_frame(6)).unwrap();
    initiator.queue_decoy(0).unwrap();
    let (_, responder_events) = exchange(&mut initiator, &mut responder, 7);
    assert_eq!(
        responder_events,
        vec![TransportEvent::Message(ping_frame(6))]
    );
}

#[test]
fn neutral_empty_garbage_and_largest_garbage_both_connect() {
    for garbage_length_bytes in [0, MAX_GARBAGE_BYTES] {
        let (mut initiator, mut responder) = connected_pair(garbage_length_bytes);
        initiator.queue_message(&ping_frame(9)).unwrap();
        let (_, responder_events) = exchange(&mut initiator, &mut responder, 13);
        assert_eq!(
            responder_events,
            vec![TransportEvent::Message(ping_frame(9))]
        );
    }
}

#[test]
fn inverse_a_responder_fed_a_v1_version_header_goes_on_in_v1() {
    let version_frame = MessageFrame {
        command: MessageKind::Version.command(),
        payload: vec![1, 2, 3],
    };
    let v1_bytes = encode_v1_message(NETWORK, &version_frame).unwrap();
    let mut transport = Transport::new_responder(NETWORK, secrets(3, 0));
    let mut events = Vec::new();
    for byte in &v1_bytes {
        let outcome = transport.receive_bytes(std::slice::from_ref(byte));
        assert_eq!(outcome.failure, None);
        events.extend(outcome.events);
    }
    assert_eq!(transport.kind(), TransportKind::V1Plaintext);
    assert_eq!(events, vec![TransportEvent::Message(version_frame)]);
    assert!(
        transport.take_bytes_to_send().is_empty(),
        "no v2 key was sent"
    );
}

/// The header of a v1 `version` message: what tells a responder that its peer speaks v1.
fn v1_opening() -> Vec<u8> {
    let version_frame = MessageFrame {
        command: MessageKind::Version.command(),
        payload: Vec::new(),
    };
    encode_v1_message(NETWORK, &version_frame).unwrap()
}

/// Whoever accepts a connection may speak at once, before the peer shows its protocol.
#[test]
fn breaking_messages_queued_before_the_peer_shows_v1_still_leave() {
    let long_named = MessageFrame {
        command: CommandName::from_text("sendaddrv2").unwrap(),
        payload: Vec::new(),
    };
    let mut transport = Transport::new_responder(NETWORK, secrets(3, 0));
    transport.queue_message(&ping_frame(4)).unwrap();
    transport.queue_message(&long_named).unwrap();

    let outcome = transport.receive_bytes(&v1_opening());

    let mut expected = encode_v1_message(NETWORK, &ping_frame(4)).unwrap();
    expected.extend(encode_v1_message(NETWORK, &long_named).unwrap());
    assert_eq!(outcome.failure, None);
    assert_eq!(transport.kind(), TransportKind::V1Plaintext);
    assert_eq!(transport.take_bytes_to_send(), expected);
}

/// The packet of a short name has room for a payload a few bytes larger than v1 carries. One that would wait for the keys, and
/// could then not leave in v1, is refused at once: the connection still serves.
#[test]
fn breaking_a_message_too_large_for_v1_is_refused_before_it_waits() {
    let too_large_for_v1 = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; MAX_MESSAGE_PAYLOAD_BYTES + 1],
    };
    let mut transport = Transport::new_responder(NETWORK, secrets(3, 0));

    let refused = transport.queue_message(&too_large_for_v1);

    assert_eq!(
        refused,
        Err(TransportError::MessageTooLargeToSend {
            size_bytes: MAX_MESSAGE_PAYLOAD_BYTES + 1,
            limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES,
        })
    );
    assert_eq!(transport.waiting_message_bytes(), 0);
    transport.queue_message(&ping_frame(4)).unwrap();
    assert_eq!(transport.receive_bytes(&v1_opening()).failure, None);
    let expected = encode_v1_message(NETWORK, &ping_frame(4)).unwrap();
    assert_eq!(transport.take_bytes_to_send(), expected);
}

/// The largest payload leaves and comes whole, under a short name and under a long one, in v1 and in v2.
#[test]
fn passing_a_payload_of_exactly_the_limit_is_received_whole() {
    for name in ["block", "x-mine"] {
        let largest = MessageFrame {
            command: CommandName::from_text(name).unwrap(),
            payload: (0..=250).cycle().take(MAX_MESSAGE_PAYLOAD_BYTES).collect(),
        };
        let (mut initiator, mut responder) = connected_pair(0);
        initiator.queue_message(&largest).unwrap();
        let (_, heard) = exchange(&mut initiator, &mut responder, usize::MAX);
        assert!(
            heard == [TransportEvent::Message(largest.clone())],
            "{name}, v2"
        );

        let mut sender = Transport::new_v1(NETWORK);
        sender.queue_message(&largest).unwrap();
        let mut receiver = Transport::new_v1(NETWORK);
        let outcome = receiver.receive_bytes(&sender.take_bytes_to_send());
        assert!(
            outcome.events == [TransportEvent::Message(largest)],
            "{name}, v1"
        );
    }
}

#[test]
fn neutral_a_responder_sends_its_key_at_the_first_byte_that_is_not_v1() {
    let mut responder = V2Transport::new_responder(NETWORK, secrets(4, 10));
    let magic = NETWORK.magic();
    events_of(responder.receive_bytes(magic.as_bytes()));
    assert!(
        responder.take_bytes_to_send().is_empty(),
        "still possibly v1"
    );
    events_of(responder.receive_bytes(b"x"));
    let sent = responder.take_bytes_to_send();
    assert_eq!(
        sent.len(),
        ELLSWIFT_ENCODING_SIZE_BYTES + 10,
        "key and garbage"
    );
}

#[test]
fn breaking_a_v1_version_of_another_network_is_refused() {
    let mainnet_version = encode_v1_message(
        Network::Mainnet,
        &MessageFrame {
            command: MessageKind::Version.command(),
            payload: Vec::new(),
        },
    )
    .unwrap();
    let mut responder = V2Transport::new_responder(NETWORK, secrets(5, 0));
    let result = failure_of(responder.receive_bytes(&mainnet_version[..V1_HEADER_SIZE_BYTES]));
    assert_eq!(
        result,
        Some(TransportError::V1PeerOnAnotherNetwork {
            received_magic: *Network::Mainnet.magic().as_bytes()
        })
    );
}

#[test]
fn breaking_garbage_without_terminator_is_refused_at_the_limit() {
    let mut initiator = V2Transport::new_initiator(NETWORK, secrets(1, 0));
    let mut responder = V2Transport::new_responder(NETWORK, secrets(7, 0));
    let responder_key = {
        events_of(responder.receive_bytes(&initiator.take_bytes_to_send()));
        responder.take_bytes_to_send()
    };
    let key_only = &responder_key[..ELLSWIFT_ENCODING_SIZE_BYTES];
    events_of(initiator.receive_bytes(key_only));
    let limit = MAX_GARBAGE_BYTES + GARBAGE_TERMINATOR_SIZE_BYTES;
    let almost = vec![0xaa_u8; limit - 1];
    events_of(initiator.receive_bytes(&almost));
    let result = failure_of(initiator.receive_bytes(&[0xaa]));
    assert_eq!(
        result,
        Some(TransportError::MissingGarbageTerminator {
            received_bytes: limit
        })
    );
    assert!(initiator.buffered_byte_count() <= limit);
}

#[test]
fn breaking_a_tampered_packet_fails_authentication() {
    let (mut initiator, mut responder) = connected_pair(0);
    exchange(&mut initiator, &mut responder, usize::MAX);
    initiator.queue_message(&ping_frame(11)).unwrap();
    let mut packet = initiator.take_bytes_to_send();
    let last_index = packet.len() - 1;
    packet[last_index] ^= 0x80;
    let result = failure_of(responder.receive_bytes(&packet));
    assert_eq!(
        result,
        Some(TransportError::PacketAuthenticationFailed { packet_index: 1 }),
        "packet 0 was the version packet"
    );
}

/// A sender built from the same keys as `initiator`, to craft packets our transport
/// would refuse to send.
fn rogue_sender_for(
    initiator_secrets: &HandshakeSecrets,
    responder_ellswift: [u8; 64],
) -> PacketCipher {
    let shared_secret = initiator_secrets.shared_secret(responder_ellswift, Role::Initiator);
    let keys = SessionKeys::derive(&shared_secret, NETWORK.magic()).unwrap();
    PacketCipher::new(&keys, Role::Initiator)
}

#[test]
fn breaking_a_packet_above_the_limit_is_refused_before_its_contents_arrive() {
    let initiator_secrets = secrets(1, 0);
    let mut responder = V2Transport::new_responder(NETWORK, secrets(7, 0));
    let mut rogue = {
        let mut first_flight = initiator_secrets.ellswift_bytes().to_vec();
        events_of(responder.receive_bytes(&first_flight));
        let responder_flight = responder.take_bytes_to_send();
        let responder_ellswift: [u8; 64] = responder_flight[..64].try_into().unwrap();
        let mut rogue = rogue_sender_for(&initiator_secrets, responder_ellswift);
        first_flight.clear();
        first_flight.extend_from_slice(rogue.send_garbage_terminator());
        first_flight.extend(rogue.encrypt_packet(&[], &[], PacketKind::Genuine).unwrap());
        events_of(responder.receive_bytes(&first_flight));
        rogue
    };
    let oversized = vec![0_u8; MAX_V2_RECEIVED_CONTENTS_BYTES + 1];
    let packet = rogue
        .encrypt_packet(&oversized, &[], PacketKind::Genuine)
        .unwrap();
    let result = failure_of(responder.receive_bytes(&packet[..3]));
    assert_eq!(
        result,
        Some(TransportError::PacketTooLarge {
            announced_contents_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES + 1,
            limit_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES
        })
    );
    assert_eq!(
        responder.buffered_byte_count(),
        3,
        "no contents memory reserved"
    );
}

#[test]
fn breaking_our_own_message_above_the_limit_is_refused_before_encryption() {
    let (mut initiator, _) = connected_pair(0);
    let huge = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; MAX_V2_RECEIVED_CONTENTS_BYTES],
    };
    let result = initiator.queue_message(&huge);
    assert_eq!(
        result,
        Err(TransportError::MessageTooLargeToSend {
            size_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES + 1,
            limit_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES
        })
    );
}

#[test]
fn neutral_an_unknown_short_identifier_is_dropped_and_the_connection_goes_on() {
    let initiator_secrets = secrets(1, 0);
    let mut responder = V2Transport::new_responder(NETWORK, secrets(7, 0));
    events_of(responder.receive_bytes(&initiator_secrets.ellswift_bytes()));
    let responder_ellswift: [u8; 64] = responder.take_bytes_to_send()[..64].try_into().unwrap();
    let mut rogue = rogue_sender_for(&initiator_secrets, responder_ellswift);
    let mut flight = rogue.send_garbage_terminator().to_vec();
    flight.extend(rogue.encrypt_packet(&[], &[], PacketKind::Genuine).unwrap());
    flight.extend(
        rogue
            .encrypt_packet(&[200, 1, 2], &[], PacketKind::Genuine)
            .unwrap(),
    );
    let ping_contents = super::message_type::encode_contents(&ping_frame(3));
    flight.extend(
        rogue
            .encrypt_packet(&ping_contents, &[], PacketKind::Genuine)
            .unwrap(),
    );
    let events = events_of(responder.receive_bytes(&flight));
    assert_eq!(
        events,
        vec![
            TransportEvent::Dropped(DroppedMessage::UnknownShortMessageId { message_id: 200 }),
            TransportEvent::Message(ping_frame(3)),
        ]
    );
}

#[test]
fn derived_the_receive_buffer_never_holds_more_than_the_current_element() {
    let (mut initiator, mut responder) = connected_pair(MAX_GARBAGE_BYTES);
    initiator
        .queue_message(&MessageFrame {
            command: CommandName::from_text("block").unwrap(),
            payload: vec![5; 1_000_000],
        })
        .unwrap();
    let mut largest_buffer_bytes = 0;
    for _ in 0..4 {
        let bytes = initiator.take_bytes_to_send();
        for chunk in bytes.chunks(4096) {
            events_of(responder.receive_bytes(chunk));
            largest_buffer_bytes = largest_buffer_bytes.max(responder.buffered_byte_count());
        }
        let back = responder.take_bytes_to_send();
        events_of(initiator.receive_bytes(&back));
    }
    assert!(responder.is_established());
    assert!(
        largest_buffer_bytes <= 1_000_000 + 1 + 16,
        "one packet at most: {largest_buffer_bytes}"
    );
}

/// BIP324 asks for the key material to be wiped once the ciphers are set up; the ephemeral
/// secret key is not kept past the key exchange.
#[test]
fn derived_the_ephemeral_secret_is_dropped_once_the_keys_are_derived() {
    let (mut initiator, mut responder) = connected_pair(5);
    assert!(initiator.holds_ephemeral_secret() && responder.holds_ephemeral_secret());
    exchange(&mut initiator, &mut responder, usize::MAX);
    assert!(initiator.session_id().is_some());
    assert!(!initiator.holds_ephemeral_secret(), "initiator");
    assert!(!responder.holds_ephemeral_secret(), "responder");
}

/// Once a transport has failed, it refuses every later byte, even a genuine packet that would
/// authenticate.
#[test]
fn breaking_a_failed_transport_refuses_every_later_byte() {
    let (mut initiator, mut responder) = connected_pair(0);
    exchange(&mut initiator, &mut responder, usize::MAX);
    initiator.queue_message(&ping_frame(1)).unwrap();
    let mut tampered = initiator.take_bytes_to_send();
    let last_index = tampered.len() - 1;
    tampered[last_index] ^= 1;
    let expected = Some(TransportError::PacketAuthenticationFailed { packet_index: 1 });
    assert_eq!(failure_of(responder.receive_bytes(&tampered)), expected);
    initiator.queue_message(&ping_frame(2)).unwrap();
    let genuine = initiator.take_bytes_to_send();
    let V2Step::Received(later) = responder.receive_bytes(&genuine) else {
        panic!("no fall back to v1 here");
    };
    assert_eq!(
        later.events,
        Vec::new(),
        "nothing is delivered after a failure"
    );
    assert_eq!(later.failure, expected, "the same failure, again");
}

/// Messages completed before a failure are not lost when they arrive in the same read as the
/// failure. Fed whole or byte by byte, a stream ending in a tampered packet gives the same
/// messages and the same failure.
#[test]
fn derived_any_split_of_a_stream_gives_the_same_outcome() {
    let collect = |chunk_size_bytes: usize| {
        let (mut initiator, mut responder) = connected_pair(40);
        initiator.queue_message(&ping_frame(1)).unwrap();
        initiator.queue_message(&ping_frame(2)).unwrap();
        let mut stream = initiator.take_bytes_to_send();
        let V2Step::Received(first) = responder.receive_bytes(&stream) else {
            panic!("no fall back to v1 here");
        };
        let answer = responder.take_bytes_to_send();
        events_of(initiator.receive_bytes(&answer));
        stream = initiator.take_bytes_to_send();
        initiator.queue_message(&ping_frame(3)).unwrap();
        let mut tail = initiator.take_bytes_to_send();
        let last_index = tail.len() - 1;
        tail[last_index] ^= 1;
        stream.extend(tail);
        let mut events = first.events;
        let mut failure = None;
        for chunk in stream.chunks(chunk_size_bytes) {
            let V2Step::Received(outcome) = responder.receive_bytes(chunk) else {
                panic!("no fall back to v1 here");
            };
            events.extend(outcome.events);
            failure = failure.or(outcome.failure);
        }
        (events, failure)
    };
    let whole = collect(usize::MAX);
    assert_eq!(whole.0.len(), 2, "the two genuine pings arrive");
    assert!(whole.1.is_some(), "the tampered packet fails");
    assert_eq!(collect(1), whole);
    assert_eq!(collect(7), whole);
}

/// Compiles only when `T` has no `Clone`: with `Clone`, both impls apply and the call is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`).
trait AmbiguousIfClone<Marker> {
    fn check() {}
}
impl<T: ?Sized> AmbiguousIfClone<()> for T {}
struct HasClone;
impl<T: Clone> AmbiguousIfClone<HasClone> for T {}

/// Compiles only when `T` has no `PartialEq`, by the same technique.
trait AmbiguousIfComparable<Marker> {
    fn check() {}
}
impl<T: ?Sized> AmbiguousIfComparable<()> for T {}
struct HasPartialEq;
impl<T: ?Sized + PartialEq> AmbiguousIfComparable<HasPartialEq> for T {}

fn assert_wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// Every holder of v2 secrets wipes itself on drop, and none can be copied or compared. Checked
/// at compile time; the wiping itself cannot be observed without `unsafe`, which the workspace
/// forbids.
#[test]
fn derived_every_holder_of_v2_secrets_is_wiped_on_drop() {
    assert_wiped_on_drop::<SessionKeys>();
    assert_wiped_on_drop::<PacketCipher>();
    assert_wiped_on_drop::<HandshakeSecrets>();
    assert_wiped_on_drop::<SharedSecret>();
    <SessionKeys as AmbiguousIfClone<_>>::check();
    <HandshakeSecrets as AmbiguousIfClone<_>>::check();
    <SharedSecret as AmbiguousIfClone<_>>::check();
    <SessionKeys as AmbiguousIfComparable<_>>::check();
    <HandshakeSecrets as AmbiguousIfComparable<_>>::check();
    <SharedSecret as AmbiguousIfComparable<_>>::check();
}

/// The responder's view after the complicit initiator's key, terminator and version
/// packet: established, ready for packets.
fn established_responder_and_complicit_initiator() -> (V2Transport, ComplicitInitiator) {
    let mut responder = V2Transport::new_responder(NETWORK, secrets(7, 0));
    let mut initiator = ComplicitInitiator::new(NETWORK, secrets(1, 9));
    events_of(responder.receive_bytes(&initiator.key_and_garbage()));
    let responder_flight = responder.take_bytes_to_send();
    let responder_ellswift: [u8; 64] = responder_flight[..64].try_into().unwrap();
    let completion = initiator.complete(responder_ellswift).unwrap();
    events_of(responder.receive_bytes(&completion));
    assert!(responder.is_established());
    (responder, initiator)
}

/// Contents of exactly `contents_size_bytes`: the short type of `block`, then a payload.
fn block_contents(contents_size_bytes: usize) -> Vec<u8> {
    let mut contents = vec![2];
    contents.resize(contents_size_bytes, 5);
    contents
}

/// Fragments of alternating sizes: a large one, then a single byte. A buffer that grows
/// by doubling instead of by steps overshoots on the single byte.
fn alternating_fragments(bytes: &[u8]) -> Vec<&[u8]> {
    let mut fragments = Vec::new();
    let mut unread = bytes;
    let mut is_large_next = true;
    while !unread.is_empty() {
        let size_bytes = if is_large_next { 300_000 } else { 1 };
        let (fragment, rest) = unread.split_at(size_bytes.min(unread.len()));
        fragments.push(fragment);
        unread = rest;
        is_large_next = !is_large_next;
    }
    fragments
}

/// While a 4,000,013-byte packet arrives, the memory reserved stays within one step of the
/// bytes received, and within the packet's size.
#[test]
fn derived_v2_packet_capacity_never_runs_more_than_one_step_ahead() {
    let (mut responder, mut initiator) = established_responder_and_complicit_initiator();
    let packet = initiator
        .seal_contents(&block_contents(MAX_V2_RECEIVED_CONTENTS_BYTES))
        .unwrap();
    let sealed_size_bytes = packet.len() - 3;
    events_of(responder.receive_bytes(&packet[..3]));
    let mut received_bytes = 0;
    for chunk in alternating_fragments(&packet[3..]) {
        let events = events_of(responder.receive_bytes(chunk));
        received_bytes += chunk.len();
        if !events.is_empty() {
            break;
        }
        let reserved = responder.reserved_byte_count();
        assert!(
            reserved <= received_bytes + PAYLOAD_RESERVE_STEP_BYTES,
            "{reserved} reserved after {received_bytes} received"
        );
        assert!(reserved >= received_bytes);
        assert!(
            reserved <= sealed_size_bytes,
            "{reserved} above the packet's size"
        );
    }
}

/// Nodes accept contents of exactly 4,000,013 bytes, and so must we.
#[test]
fn passing_a_packet_of_exactly_the_largest_contents_is_received() {
    let (mut responder, mut initiator) = established_responder_and_complicit_initiator();
    let contents = block_contents(MAX_V2_RECEIVED_CONTENTS_BYTES);
    let packet = initiator.seal_contents(&contents).unwrap();
    let events = events_of(responder.receive_bytes(&packet));
    let expected_frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: contents[1..].to_vec(),
    };
    assert_eq!(events, vec![TransportEvent::Message(expected_frame)]);
}

/// A decoy leaves as a packet like the others: a length, a header, its contents and a tag.
#[test]
fn passing_a_decoy_takes_the_bytes_of_a_packet() {
    let (mut initiator, mut responder) = connected_pair(0);
    exchange(&mut initiator, &mut responder, usize::MAX);
    initiator.queue_decoy(10).unwrap();
    let sent = initiator.take_bytes_to_send();
    assert_eq!(sent.len(), 3 + 1 + 10 + 16);
    assert_eq!(events_of(responder.receive_bytes(&sent)), Vec::new());
}

/// What ends up in a log: where the connection is, and nothing of its keys.
#[test]
fn derived_a_transport_is_printed_without_its_secrets() {
    let (mut initiator, mut responder) = connected_pair(0);
    exchange(&mut initiator, &mut responder, usize::MAX);
    assert_eq!(
        format!("{initiator:?}"),
        "V2Transport { network: Regtest, role: Initiator, receive_state: Application, \
         buffered_bytes: 0, has_cipher: true, .. }"
    );
}

/// A decoy that nodes would refuse as too large is refused before it is encrypted.
#[test]
fn breaking_a_decoy_above_the_limit_is_refused_before_encryption() {
    let (mut initiator, _) = connected_pair(0);
    let result = initiator.queue_decoy(MAX_V2_RECEIVED_CONTENTS_BYTES + 1);
    assert_eq!(
        result,
        Err(TransportError::MessageTooLargeToSend {
            size_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES + 1,
            limit_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES
        })
    );
}

/// Our own message of exactly the largest payload is queued.
#[test]
fn passing_our_own_message_of_exactly_the_limit_is_queued() {
    let (mut initiator, _) = connected_pair(0);
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; MAX_MESSAGE_PAYLOAD_BYTES],
    };
    assert_eq!(initiator.queue_message(&frame), Ok(()));
}

/// Under a short name, a payload that fills the largest contents a peer accepts fits the packet, and is above what a message
/// carries.
#[test]
fn breaking_our_own_payload_that_only_fits_under_a_short_name_is_refused() {
    let (mut initiator, _) = connected_pair(0);
    let size_bytes = MAX_V2_RECEIVED_CONTENTS_BYTES - 1;
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; size_bytes],
    };
    assert_eq!(
        initiator.queue_message(&frame),
        Err(TransportError::MessageTooLargeToSend {
            size_bytes,
            limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES,
        })
    );
}

/// Whatever the name of a message, one byte more than the limit does not leave. Under a long name, the error of an encrypted
/// connection counts the thirteen bytes of that name.
#[test]
fn breaking_a_payload_one_byte_above_the_limit_is_refused_whatever_its_name() {
    let refusal = |size_bytes, limit_bytes| {
        Err(TransportError::MessageTooLargeToSend {
            size_bytes,
            limit_bytes,
        })
    };
    let of_the_payload = refusal(4_000_001, 4_000_000);
    let cases = [
        ("block", of_the_payload),
        ("x-mine", refusal(4_000_014, 4_000_013)),
    ];
    for (name, refused_in_v2) in cases {
        let frame = MessageFrame {
            command: CommandName::from_text(name).unwrap(),
            payload: vec![0; 4_000_001],
        };
        let (mut encrypted, _) = connected_pair(0);
        assert_eq!(encrypted.queue_message(&frame), refused_in_v2, "{name}");
        let mut plain = Transport::new_v1(NETWORK);
        assert_eq!(plain.queue_message(&frame), of_the_payload, "{name}");
    }
}

/// The transport is established only once the peer's version packet arrived, not at the key nor
/// at the garbage terminator.
#[test]
fn neutral_a_transport_is_not_established_before_the_peer_version_packet() {
    let (mut initiator, mut responder) = connected_pair(3);
    events_of(responder.receive_bytes(&initiator.take_bytes_to_send()));
    let responder_flight = responder.take_bytes_to_send();
    let version_packet_size_bytes = 3 + 1 + 16;
    let (before_version, version_packet) =
        responder_flight.split_at(responder_flight.len() - version_packet_size_bytes);
    events_of(initiator.receive_bytes(before_version));
    assert!(initiator.session_id().is_some(), "keys derived");
    assert!(!initiator.is_established(), "no version packet yet");
    events_of(initiator.receive_bytes(version_packet));
    assert!(initiator.is_established());
}

/// Whoever alters the encrypted length field changes the size the receiver waits for, since the
/// length cipher is a plain stream cipher. Whatever that size, the packet then never
/// authenticates: the receiver refuses the size or the packet, and never delivers its message.
#[test]
fn breaking_a_tampered_length_field_never_delivers_the_message() {
    const FILLER_STEP_BYTES: usize = 64 * 1024;
    for bit_index in 0..24 {
        let (mut initiator, mut responder) = connected_pair(0);
        exchange(&mut initiator, &mut responder, usize::MAX);
        initiator.queue_message(&ping_frame(5)).unwrap();
        let mut packet = initiator.take_bytes_to_send();
        packet[bit_index / 8] ^= 1 << (bit_index % 8);
        let V2Step::Received(mut outcome) = responder.receive_bytes(&packet) else {
            panic!("bit {bit_index}: unexpected fall back to v1");
        };
        let mut filler_sent_bytes = 0;
        while outcome.failure.is_none() {
            assert!(
                outcome.events.is_empty(),
                "bit {bit_index}: a message was delivered"
            );
            assert!(
                filler_sent_bytes <= MAX_V2_RECEIVED_CONTENTS_BYTES,
                "bit {bit_index}"
            );
            let filler = vec![0_u8; FILLER_STEP_BYTES];
            let V2Step::Received(next) = responder.receive_bytes(&filler) else {
                panic!("bit {bit_index}: unexpected fall back to v1");
            };
            outcome = next;
            filler_sent_bytes += FILLER_STEP_BYTES;
        }
        assert!(
            outcome.events.is_empty(),
            "bit {bit_index}: a message was delivered"
        );
        let is_refused_as_expected = matches!(
            outcome.failure,
            Some(
                TransportError::PacketAuthenticationFailed { packet_index: 1 }
                    | TransportError::PacketTooLarge { .. }
            )
        );
        assert!(
            is_refused_as_expected,
            "bit {bit_index}: {:?}",
            outcome.failure
        );
    }
}

/// What one side of a session counted, in bytes: all it sent and received, and the wire
/// sizes it gave its messages each way.
#[derive(Debug, Default)]
struct WireCount {
    sent: usize,
    sent_in_messages: usize,
    received: usize,
    received_in_messages: usize,
}

/// Moves bytes from `sender` to `receiver` once, and counts them on both sides.
fn move_and_count(
    sender: &mut V2Transport,
    sender_count: &mut WireCount,
    receiver: &mut V2Transport,
    receiver_count: &mut WireCount,
) -> usize {
    let bytes = sender.take_bytes_to_send();
    for message in sender.take_sent_messages() {
        sender_count.sent_in_messages = sender_count
            .sent_in_messages
            .saturating_add(message.wire_size_bytes);
    }
    sender_count.sent = sender_count.sent.saturating_add(bytes.len());
    receiver_count.received = receiver_count.received.saturating_add(bytes.len());
    let V2Step::Received(outcome) = receiver.receive_bytes(&bytes) else {
        panic!("unexpected fall back to v1");
    };
    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.event_wire_sizes_bytes.len(), outcome.events.len());
    for wire_size_bytes in outcome.event_wire_sizes_bytes {
        receiver_count.received_in_messages = receiver_count
            .received_in_messages
            .saturating_add(wire_size_bytes);
    }
    bytes.len()
}

/// The bytes of a v2 version packet of empty contents: 3-byte length, header byte and
/// 16-byte tag (BIP324).
const EMPTY_VERSION_PACKET_BYTES: usize = 3 + 1 + 16;

/// The bytes a side's handshake takes, BIP324: its 64-byte key, its garbage, its 16-byte
/// terminator, and its version packet.
fn handshake_bytes(garbage_length_bytes: usize) -> usize {
    ELLSWIFT_ENCODING_SIZE_BYTES
        .saturating_add(garbage_length_bytes)
        .saturating_add(GARBAGE_TERMINATOR_SIZE_BYTES)
        .saturating_add(EMPTY_VERSION_PACKET_BYTES)
}

/// A session of an initiator and a responder of `initiator_garbage_bytes` and
/// `responder_garbage_bytes` of garbage, each sending a ping, then a message of a type
/// with no short identifier one way and a ping the other: what each side counted.
fn counted_session(
    initiator_garbage_bytes: usize,
    responder_garbage_bytes: usize,
) -> (WireCount, WireCount) {
    let mut initiator = V2Transport::new_initiator(NETWORK, secrets(1, initiator_garbage_bytes));
    let mut responder = V2Transport::new_responder(NETWORK, secrets(7, responder_garbage_bytes));
    let mut initiator_count = WireCount::default();
    let mut responder_count = WireCount::default();
    initiator.queue_message(&ping_frame(1)).unwrap();
    responder.queue_message(&ping_frame(2)).unwrap();
    let unknown_type = MessageFrame {
        command: CommandName::from_text("sendtxrcncl").unwrap(),
        payload: vec![9; 12],
    };
    for round in 0..8 {
        if round == 3 {
            initiator.queue_message(&unknown_type).unwrap();
            responder.queue_message(&ping_frame(3)).unwrap();
        }
        let to_responder = move_and_count(
            &mut initiator,
            &mut initiator_count,
            &mut responder,
            &mut responder_count,
        );
        let to_initiator = move_and_count(
            &mut responder,
            &mut responder_count,
            &mut initiator,
            &mut initiator_count,
        );
        if round > 3 && to_responder == 0 && to_initiator == 0 {
            break;
        }
    }
    (initiator_count, responder_count)
}

/// What nodes count per message type: the messages' wire sizes plus the handshake make every
/// byte sent and received, each way, so that nothing is counted twice or missed.
#[test]
fn derived_the_messages_and_the_handshake_make_every_byte_sent_and_received() {
    let initiator_garbage_bytes = 11;
    let responder_garbage_bytes = 29;

    let (initiator_count, responder_count) =
        counted_session(initiator_garbage_bytes, responder_garbage_bytes);

    let initiator_handshake = handshake_bytes(initiator_garbage_bytes);
    let responder_handshake = handshake_bytes(responder_garbage_bytes);
    assert!(initiator_count.sent_in_messages > 0);
    assert_eq!(
        initiator_count.sent,
        initiator_count
            .sent_in_messages
            .saturating_add(initiator_handshake)
    );
    assert_eq!(
        initiator_count.received,
        initiator_count
            .received_in_messages
            .saturating_add(responder_handshake)
    );
    assert_eq!(
        responder_count.sent,
        responder_count
            .sent_in_messages
            .saturating_add(responder_handshake)
    );
    assert_eq!(
        responder_count.received,
        responder_count
            .received_in_messages
            .saturating_add(initiator_handshake)
    );
    assert_eq!(
        initiator_count.sent_in_messages,
        responder_count.received_in_messages
    );
}

/// A decoy is thrown away whatever it holds, the announcement of a block too: it is not read ahead, where the same contents
/// in a genuine packet are.
#[test]
fn neutral_a_decoy_that_looks_like_an_announcement_is_not_read_ahead() {
    let mut header = BlockHeader {
        version: 1,
        previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([1; 32])),
        merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([2; 32])),
        time: 3,
        bits: 0x207f_ffff,
        nonce: 0,
    };
    while check_proof_of_work(&header, NETWORK).is_err() {
        header.nonce += 1;
    }
    let mut payload = header.encode();
    payload.resize(5_000, 0);
    let contents = PacketContents {
        message_type: &[4],
        payload: &payload,
    };
    for (kind, expected) in [
        (PacketKind::Decoy, None),
        (PacketKind::Genuine, Some(header)),
    ] {
        let (mut sender, mut receiver) = connected_pair(0);
        exchange(&mut sender, &mut receiver, usize::MAX);
        sender.encrypt_and_queue(&contents, kind).unwrap();
        let bytes = sender.take_bytes_to_send();
        let mut receiver = Transport::Encrypted(Box::new(receiver));

        receiver.receive_bytes(&bytes[..1_420]);

        assert_eq!(receiver.block_header_ahead(), expected, "{kind:?}");
    }
}
