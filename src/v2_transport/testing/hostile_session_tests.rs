// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The hostile session that the fuzz targets run: what goes in reaches our responder as sealed packets, and what
//! it makes of them comes out. A session that delivered nothing would make every fuzzing run green.

use crate::message::{NetworkMessage, PingNonce};
use crate::transport::{TransportError, TransportEvent};
use crate::v2_transport::testing::{contents_from_fuzz_input, deliver_hostile_contents};

/// The number of `ping` among the short types of BIP324.
const PING_TYPE: u8 = 18;

fn ping_contents(nonce: u64) -> Vec<u8> {
    [&[PING_TYPE][..], &nonce.to_le_bytes()].concat()
}

fn ping_event(nonce: u64) -> TransportEvent {
    TransportEvent::Message(NetworkMessage::Ping(PingNonce(nonce)).to_frame())
}

#[test]
fn passing_every_packet_of_the_session_reaches_the_responder() {
    let packets = [ping_contents(1), ping_contents(2)];
    let contents: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    let outcome = deliver_hostile_contents(&contents);
    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.events, [ping_event(1), ping_event(2)]);
}

/// The length of a packet has 24 bits: longer contents are not sealed, and the session says so.
#[test]
fn breaking_contents_that_no_packet_holds_are_the_failure_of_the_session() {
    let too_long = vec![0; 1 << 24];
    let outcome = deliver_hostile_contents(&[&too_long]);
    assert_eq!(
        outcome.failure,
        Some(TransportError::MessageTooLargeToSend {
            size_bytes: 1 << 24,
            limit_bytes: (1 << 24) - 1,
        })
    );
    assert_eq!(outcome.events, []);
}

#[test]
fn neutral_a_session_without_a_packet_gives_nothing() {
    let outcome = deliver_hostile_contents(&[]);
    assert_eq!((outcome.events, outcome.failure), (Vec::new(), None));
}

/// The same packets give the same outcome: a failure found by fuzzing plays again.
#[test]
fn inverse_the_same_session_plays_again_alike() {
    let contents = ping_contents(3);
    let first = deliver_hostile_contents(&[&contents]);
    assert_eq!(deliver_hostile_contents(&[&contents]), first);
}

/// Each packet is a length, then its bytes; the last one takes what is left.
#[test]
fn derived_a_fuzzing_input_is_cut_into_packets() {
    let packets = contents_from_fuzz_input(&[2, 10, 11, 0, 5, 12]);
    let expected: [&[u8]; 3] = [&[10, 11], &[], &[12]];
    assert_eq!(packets, expected);
    assert_eq!(contents_from_fuzz_input(&[]), Vec::<&[u8]>::new());
}
