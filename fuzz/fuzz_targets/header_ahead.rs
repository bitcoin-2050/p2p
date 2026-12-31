// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The header of an announcement read before its end, in clear and encrypted, whatever the bytes and their split:
//!
//! - it never panics;
//! - who looks after each chunk and who never looks receive the same messages and the same error;
//! - a header given holds its work, and is the start of the message under way.
//!
//! Input: one byte of split size, one byte that chooses the transport, then the message: after the type of an announcement
//! for one input in two.

#![no_main]

use bitcoin2050_p2p::constants::ELLSWIFT_ENCODING_SIZE_BYTES;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_p2p::transport::{Transport, TransportError, TransportEvent};
use bitcoin2050_p2p::v2_transport::{ComplicitInitiator, HandshakeSecrets, V2Step, V2Transport};
use libfuzzer_sys::fuzz_target;

const NETWORK: Network = Network::Regtest;
/// The short type of `cmpctblock` (BIP324).
const ANNOUNCEMENT_TYPE: u8 = 4;

/// What a receiver made of a stream.
type Outcome = (Vec<TransportEvent>, Option<TransportError>);

/// An encrypted connection that is open, and the packet of `contents` on it.
fn encrypted(contents: &[u8]) -> Option<(Transport, Vec<u8>)> {
    let responder_secrets = HandshakeSecrets::from_seed([7; 32], [8; 32], vec![0x5a; 10]).ok()?;
    let initiator_secrets = HandshakeSecrets::from_seed([1; 32], [2; 32], vec![0xa1; 3]).ok()?;
    let mut responder = V2Transport::new_responder(NETWORK, responder_secrets);
    let mut initiator = ComplicitInitiator::new(NETWORK, initiator_secrets);
    let V2Step::Received(_) = responder.receive_bytes(&initiator.key_and_garbage()) else {
        return None;
    };
    let flight = responder.take_bytes_to_send();
    let responder_key =
        <[u8; ELLSWIFT_ENCODING_SIZE_BYTES]>::try_from(flight.get(..ELLSWIFT_ENCODING_SIZE_BYTES)?)
            .ok()?;
    let completion = initiator.complete(responder_key).ok()?;
    let V2Step::Received(_) = responder.receive_bytes(&completion) else {
        return None;
    };
    let packet = initiator.seal_contents(contents).ok()?;
    Some((Transport::Encrypted(Box::new(responder)), packet))
}

/// The bytes of a `cmpctblock` of `payload`, its checksum left wrong.
fn in_clear(payload: &[u8]) -> Option<(Transport, Vec<u8>)> {
    let mut stream = NETWORK.magic().as_bytes().to_vec();
    stream.extend_from_slice(b"cmpctblock\0\0");
    stream.extend_from_slice(&u32::try_from(payload.len()).ok()?.to_le_bytes());
    stream.extend_from_slice(&[0; 4]);
    stream.extend_from_slice(payload);
    Some((Transport::new_v1(NETWORK), stream))
}

fn receive(
    receiver: &mut Transport,
    stream: &[u8],
    chunk: usize,
    payload: Option<&[u8]>,
) -> Outcome {
    let mut events = Vec::new();
    for bytes in stream.chunks(chunk) {
        let outcome = receiver.receive_bytes(bytes);
        events.extend(outcome.events);
        if outcome.failure.is_some() {
            assert_eq!(receiver.block_header_ahead(), None);
            return (events, outcome.failure);
        }
        let Some(payload) = payload else {
            continue;
        };
        if let Some(header) = receiver.block_header_ahead() {
            assert_eq!(check_proof_of_work(&header, NETWORK), Ok(()));
            assert!(payload.starts_with(&header.encode()));
        }
    }
    (events, None)
}

fuzz_target!(|bytes: &[u8]| {
    let [split_selector, transport_selector, message @ ..] = bytes else {
        return;
    };
    let chunk = usize::from(*split_selector).max(1);
    let is_encrypted = transport_selector & 1 == 1;
    let is_announcement = transport_selector & 2 == 2;
    let mut contents = message.to_vec();
    if is_encrypted && is_announcement {
        contents.insert(0, ANNOUNCEMENT_TYPE);
    }
    let open = || {
        if is_encrypted {
            encrypted(&contents)
        } else {
            in_clear(&contents)
        }
    };
    let (Some((mut looking, stream)), Some((mut plain, same_stream))) = (open(), open()) else {
        return;
    };
    assert_eq!(stream, same_stream);
    let payload = if is_encrypted {
        contents.get(1..).unwrap_or_default()
    } else {
        &contents
    };
    let seen = receive(&mut looking, &stream, chunk, Some(payload));
    let unseen = receive(&mut plain, &stream, chunk, None);
    assert_eq!(seen, unseen, "looking ahead changes nothing");
});
