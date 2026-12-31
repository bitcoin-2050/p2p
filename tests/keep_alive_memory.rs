// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a connection kept alive holds of the messages it does not answer.

#![allow(
    clippy::unwrap_used,
    reason = "a failing unwrap is the test failure, with its location"
)]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::stay_connected_for;
use bitcoin2050_p2p::transport::Transport;
use bitcoin2050_p2p::v1_transport::encode_v1_message;

#[global_allocator]
static COUNTING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

const NETWORK: Network = Network::Regtest;
const MESSAGE_COUNT: usize = 40;
const PAYLOAD_BYTES: usize = 250_000;
/// Half of what the peer sends: far above the buffers of one message.
const MOST_BYTES_HELD: usize = MESSAGE_COUNT * PAYLOAD_BYTES / 2;
const A_TURN: Duration = Duration::from_secs(1);
const WITHIN: Duration = Duration::from_secs(120);

#[test]
fn breaking_a_talkative_peer_does_not_grow_the_memory_of_a_connection_kept_alive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let talker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let unknown = MessageFrame {
            command: CommandName::from_text("noise").unwrap(),
            payload: vec![0; PAYLOAD_BYTES],
        };
        let message = encode_v1_message(NETWORK, &unknown).unwrap();
        for _ in 0..MESSAGE_COUNT {
            stream.write_all(&message).unwrap();
        }
        stream
    });
    let settings = ConnectionSettings::new(NETWORK, Duration::from_secs(30));
    let stream = TcpStream::connect(address).unwrap();
    let transport = Transport::new_v1(NETWORK);
    let mut connection = PeerConnection::with_transport(stream, transport, &settings).unwrap();

    let profiler = dhat::Profiler::builder().testing().build();
    let started = Instant::now();
    let mut received_count = 0;
    // A slow machine takes several turns to check forty messages.
    while received_count < MESSAGE_COUNT && started.elapsed() < WITHIN {
        received_count += stay_connected_for(&mut connection, A_TURN).unwrap();
    }
    let peak_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    // A talker that nobody reads any more would wait for ever.
    drop(connection);

    drop(talker.join().unwrap());
    assert_eq!(received_count, MESSAGE_COUNT);
    assert!(peak_bytes < MOST_BYTES_HELD, "{peak_bytes} bytes held");
}
