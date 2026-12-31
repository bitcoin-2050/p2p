// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Sockets that end: a peer that is gone is told at once, a connection we close is closed whoever else
//! holds the socket, and an error says whether it was a wait.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

#[cfg(not(windows))]
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{
    ConnectionError, ConnectionSettings, PeerConnection, SocketOperation, close_once_read,
};
#[cfg(not(windows))]
use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportError, TransportKind};
use bitcoin2050_p2p::v1_transport::encode_v1_message;

/// How long a peer that is there may keep us waiting: nothing here may last so long.
const IO_TIMEOUT: Duration = Duration::from_secs(20);

fn settings() -> ConnectionSettings {
    ConnectionSettings::new(Network::Regtest, IO_TIMEOUT)
}

/// The first write after the peer closed may still succeed, as the system has not heard of it yet. Each system has its
/// words for the next one; Windows says that the connection was aborted.
#[test]
fn breaking_a_write_to_a_peer_that_is_gone_fails_without_waiting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    drop(listener.accept().unwrap());

    let ping = NetworkMessage::Ping(PingNonce(7));
    let start = Instant::now();
    let failure = loop {
        if let Err(failure) = connection.send(&ping) {
            break failure;
        }
    };

    assert!(start.elapsed() < IO_TIMEOUT / 2, "{:?}", start.elapsed());
    let words_for_a_peer_gone = [
        ErrorKind::BrokenPipe,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
    ];
    let expected = words_for_a_peer_gone.map(|kind| ConnectionError::Socket {
        operation: SocketOperation::Write,
        kind,
    });
    assert!(expected.contains(&failure), "{failure:?}");
}

/// An old node hangs up on the first bytes of version 2, and is called again in version 1. When it was gone before its address was asked, the system no longer
/// had one: that passed for a setting that was refused, and nobody called again.
#[test]
fn breaking_the_address_of_a_peer_that_is_gone_says_that_it_hung_up() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    assert_eq!(connection.peer_address(), Ok(address));
    drop(listener.accept().unwrap());
    let ping = NetworkMessage::Ping(PingNonce(7));
    while connection.send(&ping).is_ok() {}

    let asked = connection.peer_address();

    // Windows still knows the address then.
    assert!(
        asked == Err(ConnectionError::PeerClosed) || (cfg!(windows) && asked == Ok(address)),
        "{asked:?}"
    );
}

#[test]
fn passing_a_connection_shut_down_ends_for_the_peer_while_its_socket_is_still_held() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer_stream, _) = listener.accept().unwrap();
    peer_stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let still_held = stream.try_clone().unwrap();
    let transport = Transport::new_v1(Network::Regtest);
    let connection = PeerConnection::with_transport(stream, transport, &settings()).unwrap();

    connection.shutdown().unwrap();

    assert_eq!(peer_stream.read(&mut [0; 1]).unwrap(), 0);
    drop(still_held);
}

/// The peer said something that we never read, and is slow to read what we wrote to it.
#[test]
fn passing_a_slow_peer_reads_the_last_words_of_one_that_did_not_read_its_own() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer_stream, _) = listener.accept().unwrap();
    peer_stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    peer_stream.write_all(b"never read").unwrap();
    ours.write_all(b"the last words").unwrap();

    let peer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let mut heard = Vec::new();
        peer_stream.read_to_end(&mut heard).map(|_| heard)
    });
    close_once_read(&ours).unwrap();
    drop(ours);

    assert_eq!(peer.join().unwrap().unwrap(), b"the last words");
}

/// A peer that neither reads nor closes holds nobody longer than the patience.
#[test]
fn breaking_a_peer_that_never_closes_is_left_after_a_second() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_silent_peer, _) = listener.accept().unwrap();

    let start = Instant::now();
    close_once_read(&ours).unwrap();

    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    assert!(waited < IO_TIMEOUT / 2, "{waited:?}");
}

/// A thread waits for a peer that says nothing, for as long as it is allowed: another one ends that at once.
#[test]
fn passing_another_thread_closes_a_connection_that_waits() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut silent_peer = TcpStream::connect(address).unwrap();
    silent_peer.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut connection = PeerConnection::accept(&listener, &settings()).unwrap();
    let closer = connection.closer();

    let start = Instant::now();
    let waiting = std::thread::spawn(move || connection.receive().map(|_| ()));
    std::thread::sleep(Duration::from_millis(50));
    closer.close().unwrap();

    let failure = waiting.join().unwrap().unwrap_err();
    assert!(!failure.is_read_timeout(), "{failure:?}");
    assert!(start.elapsed() < IO_TIMEOUT / 2, "{:?}", start.elapsed());
    // The peer is told too, and closing twice is no fault.
    assert_eq!(silent_peer.read(&mut [0; 1]).unwrap(), 0);
    closer.close().unwrap();
}

#[test]
fn derived_only_a_read_that_waited_is_a_read_timeout() {
    let socket_error = |operation, kind| ConnectionError::Socket { operation, kind };
    for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        assert!(socket_error(SocketOperation::Read, kind).is_read_timeout());
        assert!(!socket_error(SocketOperation::Write, kind).is_read_timeout());
    }
    assert!(!socket_error(SocketOperation::Read, ErrorKind::ConnectionReset).is_read_timeout());
    assert!(!ConnectionError::PeerClosed.is_read_timeout());
    assert!(!ConnectionError::DeadlinePassed.is_read_timeout());
}

/// A connection to a peer that has some words of ours to read, and that peer's end.
fn peer_with_our_words_unread() -> (PeerConnection, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (peer_stream, _) = listener.accept().unwrap();
    connection
        .send(&NetworkMessage::Ping(PingNonce(7)))
        .unwrap();
    peer_stream.peek(&mut [0; 1]).unwrap();
    (connection, peer_stream)
}

const LAST_WORDS: NetworkMessage = NetworkMessage::Pong(PingNonce(8));

fn say_last_words_and_leave(mut peer_stream: TcpStream) {
    let bytes = encode_v1_message(Network::Regtest, &LAST_WORDS.to_frame()).unwrap();
    peer_stream.write_all(&bytes).unwrap();
}

/// Whoever waits already hears them, on every system.
#[test]
fn inverse_a_connection_that_waits_hears_the_last_words_of_its_peer() {
    let (mut connection, peer_stream) = peer_with_our_words_unread();
    let waiting = std::thread::spawn(move || connection.receive());
    std::thread::sleep(Duration::from_millis(100));

    say_last_words_and_leave(peer_stream);

    assert_eq!(waiting.join().unwrap().unwrap(), LAST_WORDS);
}

/// The peer says a last thing, and closes without reading ours. macOS then takes no more settings of the socket: the
/// peer was told gone, and its last words were lost.
#[cfg(not(windows))]
#[test]
fn passing_the_last_words_of_a_peer_that_did_not_read_ours_are_received() {
    let (mut connection, peer_stream) = peer_with_our_words_unread();
    say_last_words_and_leave(peer_stream);
    std::thread::sleep(Duration::from_millis(50));

    assert_eq!(connection.receive().unwrap(), LAST_WORDS);
    connection.receive().map(drop).unwrap_err();
}

/// Windows throws away what we had received and not read yet when the peer closes with bytes of ours unread. Its end is
/// told for what it is, at once, and is no timeout.
#[cfg(windows)]
#[test]
fn breaking_the_last_words_that_the_system_threw_away_are_a_reset() {
    let (mut connection, peer_stream) = peer_with_our_words_unread();
    say_last_words_and_leave(peer_stream);
    std::thread::sleep(Duration::from_millis(50));
    let start = Instant::now();

    let failure = connection.receive().map(drop).unwrap_err();

    let reset = ConnectionError::Socket {
        operation: SocketOperation::Read,
        kind: ErrorKind::ConnectionReset,
    };
    assert_eq!(failure, reset);
    assert!(start.elapsed() < IO_TIMEOUT / 2, "{:?}", start.elapsed());
}

/// The peer leaves while bytes of ours wait for it: its system resets the connection. macOS then refuses every setting of
/// our socket, as invalid, which said nothing of the peer.
#[test]
fn breaking_a_read_from_a_peer_that_hung_up_says_so() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (peer_stream, _) = listener.accept().unwrap();
    connection
        .send(&NetworkMessage::Ping(PingNonce(7)))
        .unwrap();
    // The bytes are there, unread, when the peer leaves.
    peer_stream.peek(&mut [0; 1]).unwrap();
    drop(peer_stream);
    std::thread::sleep(Duration::from_millis(50));

    let failure = connection.receive().map(|_| ()).unwrap_err();

    let reset = ConnectionError::Socket {
        operation: SocketOperation::Read,
        kind: ErrorKind::ConnectionReset,
    };
    assert!(
        [ConnectionError::PeerClosed, reset].contains(&failure),
        "{failure:?}"
    );
}

/// A server keeps what closes each of its connections. One that it lets go is closed all the same.
#[test]
fn derived_a_connection_let_go_ends_for_its_peer_even_when_a_closer_is_kept() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer_stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer_stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let connection = PeerConnection::accept(&listener, &settings()).unwrap();
    let closer = connection.closer();

    drop(connection);

    let end = peer_stream.read(&mut [0; 1]).map_err(|error| error.kind());
    assert_eq!(end, Ok(0));
    closer.close().unwrap();
}

/// What a deadline kept from leaving waits here. The peer says a last thing and leaves: it is heard, as when nothing waits.
#[cfg(not(windows))]
#[test]
fn passing_last_words_are_heard_while_something_of_ours_still_waits() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (peer_stream, _) = listener.accept().unwrap();
    let large = MessageFrame {
        command: CommandName::from_text("mine").unwrap(),
        payload: vec![7; 3_900_000],
    };
    let cut = loop {
        connection.set_deadline(Some(Instant::now() + Duration::from_millis(200)));
        if let Err(error) = connection.send_frame(&large) {
            break error;
        }
    };
    assert_eq!(cut, ConnectionError::DeadlinePassed);
    connection.set_deadline(None);

    say_last_words_and_leave(peer_stream);
    std::thread::sleep(Duration::from_millis(50));

    assert_eq!(connection.receive().unwrap(), LAST_WORDS);
}

/// The connection is lost for good: whoever sends is not told that all is well.
#[test]
fn breaking_a_send_on_a_connection_that_failed_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (mut stranger, _) = listener.accept().unwrap();
    let of_another_network = encode_v1_message(Network::Testnet4, &LAST_WORDS.to_frame()).unwrap();
    stranger.write_all(&of_another_network).unwrap();
    let failure = connection.receive().unwrap_err();
    let wrong_network = TransportError::WrongNetworkMagic {
        expected: Network::Regtest.magic(),
        received: *Network::Testnet4.magic().as_bytes(),
    };
    assert_eq!(failure, ConnectionError::Transport(wrong_network));

    let sent = connection.send(&NetworkMessage::Ping(PingNonce(1)));

    assert_eq!(sent, Err(failure));
}

/// The peer is still talking, and slow to read our last message: the polite end leaves it the time. Cut at once, it would
/// hear of an error in the place of the end.
#[test]
fn passing_a_slow_peer_that_still_talks_reads_what_was_sent_before_a_shutdown() {
    const REST: Duration = Duration::from_millis(100);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (mut peer_stream, _) = listener.accept().unwrap();
    peer_stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    connection.send(&LAST_WORDS).unwrap();
    let peer = std::thread::spawn(move || {
        std::thread::sleep(REST);
        peer_stream.write_all(b"never read").unwrap();
        std::thread::sleep(REST);
        let mut heard = Vec::new();
        peer_stream.read_to_end(&mut heard).map(|_| heard)
    });

    connection.shutdown().unwrap();

    let sent = encode_v1_message(Network::Regtest, &LAST_WORDS.to_frame()).unwrap();
    assert_eq!(peer.join().unwrap().unwrap(), sent);
}
