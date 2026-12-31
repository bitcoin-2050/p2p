// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Tampered v2 packets on an established session: a complicit
//! initiator holds the keys and seals the fuzzer's contents; the fuzzer then alters
//! bytes anywhere in the packet, the encrypted length field included, adds bytes after
//! it, and splits the stream as it likes. Our responder must:
//!
//! - never panic;
//! - deliver the message of an intact packet, and nothing else;
//! - never deliver anything from an altered packet, and fail with an authentication
//!   failure or an oversized announced length, or keep waiting for the bytes the altered
//!   length announces.
//!
//! Input: one byte of split size, one byte of tamper count, then for each tamper two
//! bytes of position and one byte of XOR mask, one byte of trailing filler length in KiB,
//! then the contents.

#![no_main]

use bitcoin2050_p2p::constants::ELLSWIFT_ENCODING_SIZE_BYTES;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{TransportError, TransportEvent};
use bitcoin2050_p2p::v2_transport::{ComplicitInitiator, HandshakeSecrets, V2Step, V2Transport};
use libfuzzer_sys::fuzz_target;

const NETWORK: Network = Network::Regtest;
const TAMPER_SIZE_BYTES: usize = 3;
const MAX_TAMPER_COUNT: usize = 4;
const FILLER_UNIT_BYTES: usize = 1024;

/// One alteration of the packet.
struct Tamper {
    position_selector: u16,
    xor_mask: u8,
}

/// The parts of one input.
struct Case<'a> {
    chunk_size_bytes: usize,
    tampers: Vec<Tamper>,
    filler_size_bytes: usize,
    contents: &'a [u8],
}

fn parse(bytes: &[u8]) -> Option<Case<'_>> {
    let (&split_selector, rest) = bytes.split_first()?;
    let (&tamper_count_byte, mut rest) = rest.split_first()?;
    let tamper_count = usize::from(tamper_count_byte) % (MAX_TAMPER_COUNT + 1);
    let mut tampers = Vec::with_capacity(tamper_count);
    for _ in 0..tamper_count {
        let (tamper_bytes, after) = rest.split_at_checked(TAMPER_SIZE_BYTES)?;
        let [position_low, position_high, xor_mask] =
            <[u8; TAMPER_SIZE_BYTES]>::try_from(tamper_bytes).ok()?;
        tampers.push(Tamper {
            position_selector: u16::from_le_bytes([position_low, position_high]),
            xor_mask,
        });
        rest = after;
    }
    let (&filler_kib, contents) = rest.split_first()?;
    Some(Case {
        chunk_size_bytes: usize::from(split_selector).max(1),
        tampers,
        filler_size_bytes: usize::from(filler_kib) * FILLER_UNIT_BYTES,
        contents,
    })
}

/// A responder established with a complicit initiator, which then seals `contents`.
fn established_session(contents: &[u8]) -> Option<(V2Transport, Vec<u8>)> {
    let responder_secrets = HandshakeSecrets::from_seed([7; 32], [8; 32], vec![0x5a; 10]).ok()?;
    let initiator_secrets = HandshakeSecrets::from_seed([1; 32], [2; 32], vec![0xa1; 3]).ok()?;
    let mut responder = V2Transport::new_responder(NETWORK, responder_secrets);
    let mut initiator = ComplicitInitiator::new(NETWORK, initiator_secrets);
    let V2Step::Received(opening) = responder.receive_bytes(&initiator.key_and_garbage()) else {
        return None;
    };
    assert_eq!(opening.failure, None);
    let flight = responder.take_bytes_to_send();
    let responder_key =
        <[u8; ELLSWIFT_ENCODING_SIZE_BYTES]>::try_from(flight.get(..ELLSWIFT_ENCODING_SIZE_BYTES)?)
            .ok()?;
    let completion = initiator.complete(responder_key).ok()?;
    let V2Step::Received(established) = responder.receive_bytes(&completion) else {
        return None;
    };
    assert_eq!(established.failure, None);
    assert!(responder.is_established());
    let packet = initiator.seal_contents(contents).ok()?;
    Some((responder, packet))
}

/// Applies the tampers; true if the packet's bytes changed.
fn tamper(packet: &mut [u8], tampers: &[Tamper]) -> bool {
    let original = packet.to_vec();
    for change in tampers {
        let position = usize::from(change.position_selector) % packet.len();
        if let Some(byte) = packet.get_mut(position) {
            *byte ^= change.xor_mask;
        }
    }
    packet != original.as_slice()
}

fuzz_target!(|bytes: &[u8]| {
    let Some(case) = parse(bytes) else {
        return;
    };
    let Some((mut responder, mut packet)) = established_session(case.contents) else {
        return;
    };
    let is_tampered = tamper(&mut packet, &case.tampers);
    packet.extend(std::iter::repeat_n(0_u8, case.filler_size_bytes));
    let mut events: Vec<TransportEvent> = Vec::new();
    let mut failure = None;
    for chunk in packet.chunks(case.chunk_size_bytes) {
        let step = responder.receive_bytes(chunk);
        assert!(
            matches!(step, V2Step::Received(_)),
            "an established responder fell back to v1"
        );
        let V2Step::Received(outcome) = step else {
            return;
        };
        events.extend(outcome.events);
        if outcome.failure.is_some() {
            failure = outcome.failure;
            break;
        }
    }
    if !is_tampered {
        assert_eq!(events.len(), 1, "an intact packet gives exactly one event");
        return;
    }
    assert!(events.is_empty(), "a tampered packet delivered {events:?}");
    let is_expected_failure = matches!(
        failure,
        None | Some(
            TransportError::PacketAuthenticationFailed { .. }
                | TransportError::PacketTooLarge { .. }
        )
    );
    assert!(is_expected_failure, "unexpected failure {failure:?}");
});
