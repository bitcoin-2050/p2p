// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An encrypted connection between this crate and `bip324`, the implementation of the
//! rust-bitcoin project: each calls the other, and each reads what the other sends.

use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use bip324::io::{Payload, Protocol};
use bitcoin2050_p2p::connection::{ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportKind;

const NETWORK: Network = Network::Regtest;
const PATIENCE: Duration = Duration::from_secs(20);
/// The one-byte names of `ping` and `pong` in BIP324.
const PING_MESSAGE_TYPE: u8 = 18;
const PONG_MESSAGE_TYPE: u8 = 19;

fn settings() -> ConnectionSettings {
    ConnectionSettings::new(NETWORK, PATIENCE)
}

/// `bip324` over a connection already open, with garbage and a decoy in its handshake.
fn reference_peer(stream: TcpStream, role: bip324::Role) -> Protocol<TcpStream, TcpStream> {
    let writer = stream.try_clone().unwrap();
    let garbage = Some(vec![0x5a; 100]);
    let decoys = Some(vec![vec![7; 50]]);
    let magic = *NETWORK.magic().as_bytes();
    Protocol::new(magic, role, garbage, decoys, stream, writer).unwrap()
}

/// Answers a `ping` with its `pong`, and gives the session identifier.
fn answer_one_ping(mut peer: Protocol<TcpStream, TcpStream>) -> [u8; 32] {
    let received = peer.read().unwrap();
    let (message_type, nonce) = received.contents().split_first().unwrap();
    assert_eq!(*message_type, PING_MESSAGE_TYPE);
    let answer = [&[PONG_MESSAGE_TYPE], nonce].concat();
    peer.write(&Payload::genuine(answer)).unwrap();
    peer.session_id().to_bytes()
}

/// Sends a `ping` and waits for its `pong`; the session identifier.
fn ping_and_wait(connection: &mut PeerConnection) -> [u8; 32] {
    let nonce = PingNonce(0x0123_4567_89ab_cdef);
    connection.send(&NetworkMessage::Ping(nonce)).unwrap();
    assert_eq!(connection.receive().unwrap(), NetworkMessage::Pong(nonce));
    *connection.session_id().unwrap().as_bytes()
}

#[test]
fn passing_our_client_talks_to_the_reference() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reference = std::thread::spawn(move || {
        let (stream, _peer) = listener.accept().unwrap();
        answer_one_ping(reference_peer(stream, bip324::Role::Responder))
    });

    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V2Encrypted).unwrap();
    let our_session = ping_and_wait(&mut connection);

    assert_eq!(our_session, reference.join().unwrap());
}

#[test]
fn inverse_the_reference_calls_us() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reference = std::thread::spawn(move || {
        let stream = TcpStream::connect(address).unwrap();
        answer_one_ping(reference_peer(stream, bip324::Role::Initiator))
    });

    let mut connection = PeerConnection::accept(&listener, &settings()).unwrap();
    let our_session = ping_and_wait(&mut connection);

    assert_eq!(our_session, reference.join().unwrap());
}
