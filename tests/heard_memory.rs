// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory given to what a peer says while it does not take what we say: 4 MiB, however small its messages are.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failing unwrap is the test failure, with its location"
)]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{ConnectionError, ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::Transport;
use bitcoin2050_p2p::v1_transport::encode_v1_message;

#[global_allocator]
static COUNTING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocator counts for the whole program: one test at a time.
static COUNTING: Mutex<()> = Mutex::new(());

const NETWORK: Network = Network::Regtest;
/// What the documentation of `send` says is given to the messages of the peer.
const PROMISED_BYTES: usize = 4 << 20;
/// What else the connection holds here: one chunk read, the messages in it, and the queue while it grows.
const REST_BYTES: usize = 1 << 20;
/// What the peer says when nobody stops it, however small its messages are. The buffers of the system hold up to ten megabytes for a
/// connection: a peer that has less to say leaves at once, and what we had not read yet is lost with it.
const SAID_BYTES: usize = 16 << 20;
/// What the peer writes at once. Windows takes a single write whole, whatever its size: the peer would leave before we had
/// heard any of it.
const WRITTEN_AT_ONCE_BYTES: usize = 64 * 1024;
/// How long the peer waits, once we take nothing more of what it says, before it leaves.
const TALKER_PATIENCE: Duration = Duration::from_secs(1);
/// Longer than the peer needs to say it all to a slow machine: it is the peer that ends the write.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// The most memory taken while we write to a peer that takes nothing, and says `one_message` again and again until we stop
/// it, or until it has said it all.
fn most_bytes_held_for_a_peer_that_only_speaks(one_message: &[u8]) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let everything = one_message.repeat(SAID_BYTES / one_message.len());
    let talker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_write_timeout(Some(TALKER_PATIENCE)).unwrap();
        // Refused or not, it leaves: the memory tells how much was taken.
        let _said = everything
            .chunks(WRITTEN_AT_ONCE_BYTES)
            .all(|piece| stream.write_all(piece).is_ok());
    });
    let settings = ConnectionSettings::new(NETWORK, IO_TIMEOUT);
    let stream = TcpStream::connect(address).unwrap();
    let transport = Transport::new_v1(NETWORK);
    let mut connection = PeerConnection::with_transport(stream, transport, &settings).unwrap();
    let ours = MessageFrame {
        command: CommandName::from_text("x-ours").unwrap(),
        payload: vec![7; 1_000_000],
    };

    let profiler = dhat::Profiler::builder().testing().build();
    let end = loop {
        if let Err(error) = connection.send_frame(&ours) {
            break error;
        }
    };
    let held_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    assert!(
        matches!(end, ConnectionError::Socket { .. }),
        "the peer took everything: {end}"
    );
    drop(connection);
    talker.join().unwrap();
    // One message of ours is there twice while it leaves, as it is and as it goes on the wire.
    held_bytes.saturating_sub(2 * ours.payload.len())
}

/// No more than the promise, and enough to say that it was put to the test. Small messages stop well before it: each one counts
/// for the room that it may take while the queue grows.
fn assert_filled_and_bounded(one_message: &[u8]) {
    let held_bytes = assert_bounded(one_message);
    assert!(held_bytes >= PROMISED_BYTES / 4, "{held_bytes} bytes held");
}

fn assert_bounded(one_message: &[u8]) -> usize {
    let _alone = COUNTING.lock().unwrap_or_else(PoisonError::into_inner);
    let held_bytes = most_bytes_held_for_a_peer_that_only_speaks(one_message);
    assert!(
        held_bytes <= PROMISED_BYTES + REST_BYTES,
        "{held_bytes} bytes held, {PROMISED_BYTES} promised"
    );
    held_bytes
}

fn message_of(name: &str, payload: Vec<u8>) -> Vec<u8> {
    let command = CommandName::from_text(name).unwrap();
    encode_v1_message(NETWORK, &MessageFrame { command, payload }).unwrap()
}

/// An empty message takes its place in memory, as any other.
#[test]
fn breaking_empty_messages_heard_while_we_write_are_bounded_too() {
    let empty_message = NetworkMessage::Verack.to_frame();
    assert_filled_and_bounded(&encode_v1_message(NETWORK, &empty_message).unwrap());
}

#[test]
fn breaking_messages_of_one_byte_heard_while_we_write_take_no_more_than_said() {
    assert_filled_and_bounded(&message_of("x", vec![1]));
}

/// A message whose checksum is wrong is counted, and thrown away at once.
#[test]
fn breaking_messages_to_throw_away_heard_while_we_write_take_nothing() {
    const FIRST_CHECKSUM_BYTE: usize = 20;
    let mut altered = message_of("x", Vec::new());
    altered[FIRST_CHECKSUM_BYTE] ^= 1;
    assert_bounded(&altered);
}

/// Larger messages were bounded already.
#[test]
fn neutral_messages_of_a_few_kilobytes_heard_while_we_write_are_bounded() {
    assert_filled_and_bounded(&message_of("x", vec![1; 5_000]));
}
