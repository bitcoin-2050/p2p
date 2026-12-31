// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A whole v2 session in memory with a hostile peer, always the same: its secrets are fixed
//! (feature `insecure-fixed-secrets`).

use super::ComplicitInitiator;
use crate::constants::ELLSWIFT_ENCODING_SIZE_BYTES;
use crate::network::Network;
use crate::transport::{ReceiveOutcome, TransportDefect, TransportError};
use crate::v2_transport::{HandshakeSecrets, V2Step, V2Transport};

#[cfg(test)]
#[path = "hostile_session_tests.rs"]
mod tests;

/// The network of the hostile sessions below.
const HOSTILE_SESSION_NETWORK: Network = Network::Regtest;

/// A fresh session between one of our responders and a complicit initiator with fixed
/// secrets, which seals each of `contents` as a genuine packet. Returns what the responder
/// made of the packets, the key exchange left out.
#[must_use]
pub fn deliver_hostile_contents(contents: &[&[u8]]) -> ReceiveOutcome {
    match run_hostile_session(contents) {
        Ok(outcome) => outcome,
        Err(failure) => ReceiveOutcome {
            failure: Some(failure),
            ..ReceiveOutcome::default()
        },
    }
}

fn run_hostile_session(contents: &[&[u8]]) -> Result<ReceiveOutcome, TransportError> {
    let secret_failure = TransportError::InternalDefect(TransportDefect::SecretsMissing);
    let responder_secrets = HandshakeSecrets::from_seed([7; 32], [8; 32], vec![0x5a; 10])
        .map_err(|_| secret_failure)?;
    let initiator_secrets =
        HandshakeSecrets::from_seed([1; 32], [2; 32], vec![0xa1; 3]).map_err(|_| secret_failure)?;
    let mut responder = V2Transport::new_responder(HOSTILE_SESSION_NETWORK, responder_secrets);
    let mut initiator = ComplicitInitiator::new(HOSTILE_SESSION_NETWORK, initiator_secrets);
    expect_no_failure(responder.receive_bytes(&initiator.key_and_garbage()))?;
    let responder_flight = responder.take_bytes_to_send();
    let responder_ellswift = responder_flight
        .get(..ELLSWIFT_ENCODING_SIZE_BYTES)
        .and_then(|key| <[u8; ELLSWIFT_ENCODING_SIZE_BYTES]>::try_from(key).ok())
        .ok_or(secret_failure)?;
    let completion = initiator.complete(responder_ellswift)?;
    expect_no_failure(responder.receive_bytes(&completion))?;
    let mut packets = Vec::new();
    for packet_contents in contents {
        packets.extend(initiator.seal_contents(packet_contents)?);
    }
    received_outcome(responder.receive_bytes(&packets))
}

/// A step of the key exchange, which makes no event: only its failure counts.
fn expect_no_failure(step: V2Step) -> Result<(), TransportError> {
    match received_outcome(step)?.failure {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

fn received_outcome(step: V2Step) -> Result<ReceiveOutcome, TransportError> {
    match step {
        V2Step::Received(outcome) => Ok(outcome),
        V2Step::PeerSpeaksV1 { .. } => Err(TransportError::InternalDefect(
            TransportDefect::CipherMissing,
        )),
    }
}
