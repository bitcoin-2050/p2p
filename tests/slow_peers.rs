// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Peers that play with time: a deadline given to a session is a deadline, whatever the peer
//! does with its bytes or with ours.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{
    ConnectionError, ConnectionSettings, PeerConnection, SocketOperation, close_both_sides,
};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce, UserAgent};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{
    Expectation, LocalNode, SessionError, complete_handshake, stay_connected_for,
};
use bitcoin2050_p2p::transport::{Transport, TransportKind};
use bitcoin2050_p2p::v1_transport::encode_v1_message;
use bitcoin2050_p2p::v2_transport::Role;

const NETWORK: Network = Network::Regtest;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(1);
/// The stall needs time for our `pong`s to fill the socket buffers (several megabytes on
/// macOS, `net.inet.tcp.autosndbufmax`): a longer deadline, and a flood that outlasts it.
const STALL_DEADLINE: Duration = Duration::from_secs(20);
const STALL_FLOOD_DURATION: Duration = Duration::from_secs(60);
/// Time allowed past the deadline: scheduling on a loaded machine, not a protocol wait.
const DEADLINE_MARGIN: Duration = Duration::from_millis(1_500);
/// Read timeout of the connection: longer than the deadline, so only the deadline can end
/// the handshake in time.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const TRICKLE_INTERVAL: Duration = Duration::from_millis(300);

fn settings() -> ConnectionSettings {
    ConnectionSettings::new(NETWORK, READ_TIMEOUT)
}

/// How the tests present themselves.
fn local_client() -> LocalNode {
    LocalNode::client(UserAgent::new(b"/p2p-tests:0.1.0/".to_vec()).unwrap())
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn peer_version_bytes(peer_address: SocketAddr) -> Vec<u8> {
    let version = local_client().version_message(peer_address).unwrap();
    encode_v1_message(NETWORK, &NetworkMessage::Version(version).to_frame()).unwrap()
}

/// Runs our handshake against the peer at `address`, and returns its result and duration.
fn timed_handshake(
    address: SocketAddr,
    deadline: Duration,
) -> (Result<(), SessionError>, Duration) {
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    let start = Instant::now();
    let result = complete_handshake(&mut connection, &local_node, Role::Initiator, deadline)
        .map(|_handshake| ());
    (result, start.elapsed())
}

/// A peer that sends its `version` one byte every [`TRICKLE_INTERVAL`], until we close.
fn trickle_version_bytes(listener: &TcpListener) {
    let (mut stream, peer_address) = listener.accept().unwrap();
    for byte in peer_version_bytes(peer_address) {
        if stream.write_all(&[byte]).is_err() {
            return;
        }
        thread::sleep(TRICKLE_INTERVAL);
    }
}

/// A peer that floods `ping` for [`STALL_FLOOD_DURATION`] and never reads, until we close.
fn flood_pings_without_reading(listener: &TcpListener) {
    let (mut stream, _) = listener.accept().unwrap();
    let ping = NetworkMessage::Ping(PingNonce(9)).to_frame();
    let one_ping = encode_v1_message(NETWORK, &ping).unwrap();
    let burst = one_ping.repeat(32_768);
    let flood_end = Instant::now() + STALL_FLOOD_DURATION;
    while Instant::now() < flood_end {
        if stream.write_all(&burst).is_err() {
            return;
        }
    }
}

/// A peer that sends its `version` one byte every 300 ms never completes a message within the
/// deadline, but keeps every single read short of its timeout.
#[test]
fn breaking_a_peer_that_trickles_bytes_cannot_hold_the_handshake_past_its_deadline() {
    let (listener, address) = listener();
    let trickler = thread::spawn(move || trickle_version_bytes(&listener));
    let (result, elapsed) = timed_handshake(address, HANDSHAKE_DEADLINE);
    assert_eq!(
        result,
        Err(SessionError::Timeout {
            expected: Expectation::Handshake
        })
    );
    assert!(
        elapsed < HANDSHAKE_DEADLINE + DEADLINE_MARGIN,
        "the handshake lasted {elapsed:?}"
    );
    drop(trickler);
}

/// A peer that floods `ping` and never reads: our `pong`s fill the socket buffers, and a
/// blocking write must not outlive the deadline.
#[test]
fn breaking_a_peer_that_never_reads_cannot_hold_our_writes_past_the_deadline() {
    let (listener, address) = listener();
    let flooder = thread::spawn(move || flood_pings_without_reading(&listener));
    let (result, elapsed) = timed_handshake(address, STALL_DEADLINE);
    assert_eq!(
        result,
        Err(SessionError::Timeout {
            expected: Expectation::Handshake
        })
    );
    assert!(
        elapsed < STALL_DEADLINE + DEADLINE_MARGIN,
        "the handshake lasted {elapsed:?}"
    );
    drop(flooder);
}

/// The keep-alive helper counts the other messages and keeps none of them.
#[test]
fn passing_the_keep_alive_counts_other_messages_without_keeping_them() {
    let (listener, address) = listener();
    let talker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let unknown = MessageFrame {
            command: CommandName::from_text("noise").unwrap(),
            payload: vec![0; 100],
        };
        let one_message = encode_v1_message(NETWORK, &unknown).unwrap();
        stream.write_all(&one_message.repeat(250)).unwrap();
        let mut drained = Vec::new();
        let _drained_size = stream.read_to_end(&mut drained);
        stream
    });
    let stream = TcpStream::connect(address).unwrap();
    let transport = Transport::new_v1(NETWORK);
    let mut connection = PeerConnection::with_transport(stream, transport, &settings()).unwrap();
    let other_message_count =
        stay_connected_for(&mut connection, Duration::from_millis(500)).unwrap();
    connection.shutdown().unwrap();
    drop(talker.join().unwrap());
    assert_eq!(other_message_count, 250);
}

/// The peer shut its sending side and reads nothing more; a write that waits for it ends when
/// we close, where macOS refuses to shut both sides.
#[test]
fn breaking_a_write_waiting_for_a_peer_that_shut_its_side_ends_when_we_close() {
    /// More than the two ends of a loopback connection hold for a peer that reads nothing.
    const UNREAD_BYTES: usize = 32 << 20;
    /// What is written at once: Windows takes a single write whole, whatever its size.
    const WRITE_BYTES: usize = 64 << 10;
    /// Far more than a loaded machine needs to wake a thread.
    const PATIENCE: Duration = Duration::from_secs(30);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (ours, _) = listener.accept().unwrap();
    let mut writing_end = ours.try_clone().unwrap();
    let (ended, write_end) = channel();
    thread::spawn(move || {
        let part = vec![0x55; WRITE_BYTES];
        let written =
            (0..UNREAD_BYTES / WRITE_BYTES).try_for_each(|_| writing_end.write_all(&part));
        ended.send(written.map_err(|error| error.kind())).unwrap();
    });
    // The write waits: nobody reads what fills the buffers.
    assert_eq!(
        write_end.recv_timeout(Duration::from_millis(300)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    );
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    let mut end_of_peer = [0_u8; 1];
    assert_eq!((&ours).read(&mut end_of_peer).unwrap(), 0);

    close_both_sides(&ours).unwrap();

    assert_eq!(
        write_end.recv_timeout(PATIENCE).unwrap(),
        Err(ErrorKind::BrokenPipe)
    );
    drop(peer);
}

/// A peer that takes `bytes_at_once` of our bytes, then rests for `pause`.
fn read_slowly(listener: &TcpListener, bytes_at_once: usize, pause: Duration) {
    let (mut stream, _) = listener.accept().unwrap();
    let mut chunk = vec![0; bytes_at_once];
    while stream
        .read(&mut chunk)
        .is_ok_and(|size_bytes| size_bytes > 0)
    {
        thread::sleep(pause);
    }
}

/// Messages to peers that take them a little at a time, until one has to wait: some systems start the
/// timeout of a write again each time the peer takes something. The first may not wait at all: the
/// buffers of the sockets can grow past the largest message (`net.inet.tcp.autosndbufmax` on macOS).
#[test]
fn breaking_a_peer_that_reads_slowly_cannot_hold_one_message_past_the_deadline() {
    const DEADLINE: Duration = Duration::from_secs(2);
    const MESSAGE_BYTES: usize = 3_900_000;
    /// The checksum of the last message is ours to compute, before a byte leaves: more than a second
    /// without optimisation on a slow processor. The fastest of these peers would hold it for nine.
    const MARGIN: Duration = Duration::from_secs(5);
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; MESSAGE_BYTES],
    };
    for (bytes_at_once, pause_ms) in [(16 * 1024, 100), (2_048, 50), (400_000, 900)] {
        let (listener, address) = listener();
        thread::spawn(move || {
            read_slowly(&listener, bytes_at_once, Duration::from_millis(pause_ms));
        });
        let mut connection =
            PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
        let started = Instant::now();
        connection.set_deadline(Some(started + DEADLINE));

        let mut sent = Ok(());
        while sent.is_ok() {
            sent = connection.send_frame(&frame);
        }

        let elapsed = started.elapsed();
        assert_eq!(sent, Err(ConnectionError::DeadlinePassed));
        assert!(elapsed < DEADLINE + MARGIN, "held {elapsed:?}");
    }
}

/// A peer that is busy for a while, then hears `count` large messages, and a last one.
fn busy_then_hears(
    listener: &TcpListener,
    kind: TransportKind,
    wake_up: &Receiver<usize>,
) -> Vec<NetworkMessage> {
    let mut peer = match kind {
        // Without a word of who is there, nothing says that this one speaks in plaintext.
        TransportKind::V1Plaintext => {
            let (stream, _) = listener.accept().unwrap();
            PeerConnection::with_transport(stream, Transport::new_v1(NETWORK), &settings())
        }
        TransportKind::V2Encrypted => PeerConnection::accept(listener, &settings()),
    }
    .unwrap();
    let count = wake_up.recv().unwrap();
    (0..=count).map(|_| peer.receive().unwrap()).collect()
}

/// A deadline passes in the middle of a message. What had not left yet leaves with the next message: the peer has them all.
#[test]
fn inverse_a_message_that_a_deadline_cut_leaves_with_the_next_one() {
    const DEADLINE: Duration = Duration::from_millis(300);
    let large = MessageFrame {
        command: CommandName::from_text("mine").unwrap(),
        payload: vec![7; 3_900_000],
    };
    for kind in [TransportKind::V1Plaintext, TransportKind::V2Encrypted] {
        let (listener, address) = listener();
        let (wake_up, heard) = channel();
        let peer = thread::spawn(move || busy_then_hears(&listener, kind, &heard));
        let mut connection = PeerConnection::connect(address, &settings(), kind).unwrap();
        let mut sent_count = 0;
        let end = loop {
            // Each has its own, for the time that sealing it takes.
            connection.set_deadline(Some(Instant::now() + DEADLINE));
            sent_count += 1;
            if let Err(error) = connection.send_frame(&large) {
                break error;
            }
        };
        assert_eq!(end, ConnectionError::DeadlinePassed, "{kind:?}");
        connection.set_deadline(None);
        wake_up.send(sent_count).unwrap();
        let ping = NetworkMessage::Ping(PingNonce(5));
        connection.send(&ping).unwrap();
        let mut messages = peer.join().unwrap();
        assert_eq!(messages.pop(), Some(ping), "{kind:?}");
        assert_eq!(messages.len(), sent_count);
        assert!(messages.iter().all(|message| message.to_frame() == large));
    }
}

/// Deadline after deadline, somebody sends on to a peer that takes nothing: the memory does not fill, and the peer is given up.
#[test]
fn breaking_a_peer_that_takes_nothing_is_given_up_before_the_memory_fills() {
    const MOST_MESSAGES: usize = 40;
    let (listener, address) = listener();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let large = MessageFrame {
        command: CommandName::from_text("mine").unwrap(),
        payload: vec![7; 3_900_000],
    };
    let mut ends = Vec::new();
    while ends.len() < MOST_MESSAGES {
        connection.set_deadline(Some(Instant::now() + Duration::from_millis(100)));
        if let Err(error) = connection.send_frame(&large) {
            ends.push(error);
        }
    }
    let given_up = ConnectionError::Socket {
        operation: SocketOperation::Write,
        kind: ErrorKind::TimedOut,
    };
    // One was cut and another waits behind it, or a few more: the buffers of the system grow meanwhile. Then no more is taken.
    let refused_count = ends.iter().filter(|end| **end == given_up).count();
    assert!(refused_count >= MOST_MESSAGES - 8, "{refused_count}");
}

/// Waits for a peer that says nothing, until many short deadlines, then hears it.
fn wait_until_short_deadlines(wait: Duration) {
    const SHORT_DEADLINES: usize = 400;
    let (listener, address) = listener();
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let (mut silent_peer, _) = listener.accept().unwrap();
    for number in 0..SHORT_DEADLINES {
        let deadline = Instant::now() + wait;
        connection.set_deadline(Some(deadline));
        let received = connection.receive();
        assert_eq!(
            received,
            Err(ConnectionError::DeadlinePassed),
            "wait {number}"
        );
        assert!(Instant::now() >= deadline, "wait {number} ended too soon");
    }
    let ping = NetworkMessage::Ping(PingNonce(5));
    let bytes = encode_v1_message(NETWORK, &ping.to_frame()).unwrap();
    silent_peer.write_all(&bytes).unwrap();
    connection.set_deadline(None);
    assert_eq!(connection.receive(), Ok(ping));
}

/// Linux ends about one wait in a thousand some tenths of a millisecond before its time. The program still hears that the
/// deadline passed, once it has, and the connection serves on.
#[test]
fn breaking_a_short_deadline_is_told_as_such_each_time() {
    const CONNECTIONS: u64 = 24;
    thread::scope(|scope| {
        for number in 0..CONNECTIONS {
            let wait = Duration::from_micros(3_000 + number * 37);
            scope.spawn(move || wait_until_short_deadlines(wait));
        }
    });
}

/// Without a deadline, a peer that takes nothing at all is given up after the I/O timeout.
#[test]
fn breaking_a_peer_that_reads_nothing_is_given_up_after_the_timeout() {
    const IO_TIMEOUT: Duration = Duration::from_secs(1);
    let (listener, address) = listener();
    let settings = ConnectionSettings::new(NETWORK, IO_TIMEOUT);
    let mut connection =
        PeerConnection::connect(address, &settings, TransportKind::V1Plaintext).unwrap();
    let (silent_peer, _) = listener.accept().unwrap();
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; 3_900_000],
    };
    // The checksum comes before the first byte leaves: more than a second, on a slow processor, in a test build.
    let encoding_started = Instant::now();
    encode_v1_message(NETWORK, &frame).unwrap();
    let encoding_time = encoding_started.elapsed();
    let mut sent = Ok(());
    let mut started = Instant::now();
    while sent.is_ok() {
        started = Instant::now();
        sent = connection.send_frame(&frame);
    }

    let waited = started.elapsed().saturating_sub(encoding_time);
    assert_eq!(
        sent,
        Err(ConnectionError::Socket {
            operation: SocketOperation::Write,
            kind: ErrorKind::TimedOut,
        })
    );
    assert!(waited < IO_TIMEOUT + DEADLINE_MARGIN, "{waited:?}");
    drop(silent_peer);
}

/// After a write that waited, reads wait for the peer again: the socket is as it was.
#[test]
fn neutral_a_connection_still_waits_for_its_peer_after_a_long_write() {
    let (listener, address) = listener();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut whole_message = vec![0; 24 + 3_900_000];
        stream.read_exact(&mut whole_message).unwrap();
        thread::sleep(TRICKLE_INTERVAL);
        let ping = NetworkMessage::Ping(PingNonce(5)).to_frame();
        stream
            .write_all(&encode_v1_message(NETWORK, &ping).unwrap())
            .unwrap();
    });
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; 3_900_000],
    };

    connection.send_frame(&frame).unwrap();

    assert_eq!(connection.receive(), Ok(NetworkMessage::Ping(PingNonce(5))));
    peer.join().unwrap();
}

/// A read that came back at once would take a peer that thinks for one that is silent.
#[test]
fn neutral_a_read_still_waits_after_a_write_given_up_on() {
    const IO_TIMEOUT: Duration = Duration::from_secs(1);
    let (listener, address) = listener();
    let settings = ConnectionSettings::new(NETWORK, IO_TIMEOUT);
    let mut connection =
        PeerConnection::connect(address, &settings, TransportKind::V1Plaintext).unwrap();
    let (silent_peer, _) = listener.accept().unwrap();
    let frame = MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: vec![0; 3_900_000],
    };
    while connection.send_frame(&frame).is_ok() {}

    let started = Instant::now();
    let refusal = connection.receive().unwrap_err();

    assert!(refusal.is_read_timeout(), "{refusal}");
    assert!(started.elapsed() > IO_TIMEOUT / 2);
    drop(silent_peer);
}

/// Each `ping` gets its `pong`; a note on each of those must not stay behind.
#[test]
fn breaking_a_peer_that_pings_leaves_no_note_of_each_answer() {
    const PING_COUNT: usize = 20_000;
    /// Far more than a loaded machine needs.
    const ALL_ANSWERED_WITHIN: Duration = Duration::from_secs(60);
    let (listener, address) = listener();
    let (all_answered, wait_for_all) = channel();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut answers = stream.try_clone().unwrap();
        let ping = NetworkMessage::Ping(PingNonce(9)).to_frame();
        let one_ping = encode_v1_message(NETWORK, &ping).unwrap();
        let one_ping_bytes = one_ping.len();
        let reader = thread::spawn(move || {
            let mut chunk = vec![0; 65_536];
            let mut answer_bytes = 0;
            while let Ok(size_bytes @ 1..) = answers.read(&mut chunk) {
                answer_bytes += size_bytes;
                if answer_bytes == PING_COUNT * one_ping_bytes {
                    all_answered.send(()).unwrap();
                }
            }
            answer_bytes
        });
        stream.write_all(&one_ping.repeat(PING_COUNT)).unwrap();
        (reader.join().unwrap(), one_ping_bytes)
    });
    let mut connection =
        PeerConnection::connect(address, &settings(), TransportKind::V1Plaintext).unwrap();

    let started = Instant::now();
    let is_waiting = || wait_for_all.try_recv() == Err(TryRecvError::Empty);
    while is_waiting() && started.elapsed() < ALL_ANSWERED_WITHIN {
        stay_connected_for(&mut connection, Duration::from_millis(100)).unwrap();
    }

    let notes = connection.transport_mut().take_sent_messages();
    connection.shutdown().unwrap();
    let (answer_bytes, one_answer_bytes) = peer.join().unwrap();
    assert_eq!(answer_bytes, PING_COUNT * one_answer_bytes);
    assert_eq!(notes.len(), 1);
}

/// Without any limit, a connection opens and speaks.
#[test]
fn passing_the_longest_patience_is_a_patience() {
    for io_timeout in [Duration::MAX, Duration::from_secs(u64::from(u32::MAX) * 4)] {
        let (listener, address) = listener();
        let answering = thread::spawn(move || {
            let mut peer = PeerConnection::accept(&listener, &settings()).unwrap();
            let heard = peer.receive().unwrap();
            peer.send(&heard).unwrap();
            peer // it stays on the line
        });
        let without_limit = ConnectionSettings {
            io_timeout,
            ..settings()
        };
        let kind = TransportKind::V2Encrypted;
        let mut connection = PeerConnection::connect(address, &without_limit, kind).unwrap();
        let ping = NetworkMessage::Ping(PingNonce(3));

        connection.send(&ping).unwrap();

        assert_eq!(connection.receive(), Ok(ping), "{io_timeout:?}");
        drop(answering.join().unwrap());
    }
}

/// A server that looks at its listener from time to time, so as to stop when it is told: the connections it accepts wait for
/// their peer as any other does.
#[test]
fn neutral_a_connection_accepted_from_a_listener_that_does_not_block_waits_for_its_peer() {
    let (listener, address) = listener();
    listener.set_nonblocking(true).unwrap();
    let mut caller = TcpStream::connect(address).unwrap();
    let mut accepted = loop {
        match PeerConnection::accept(&listener, &settings()) {
            Ok(connection) => break connection,
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    };
    let slow_caller = thread::spawn(move || {
        thread::sleep(TRICKLE_INTERVAL);
        caller.write_all(&peer_version_bytes(address)).unwrap();
        caller // it stays on the line
    });

    let heard = accepted.receive();

    assert!(matches!(heard, Ok(NetworkMessage::Version(_))), "{heard:?}");
    drop(slow_caller.join().unwrap());
}
