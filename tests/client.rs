// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The shortest way to a block, against peers written here: one that speaks both protocols, one that only knows
//! the older, one that has nothing.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050_p2p::client::{ask_for_addresses, call_node, fetch_block, ping, wait_for_blocks};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{
    ConnectionError, ConnectionSettings, PeerConnection, SocketOperation,
};
use bitcoin2050_p2p::message::addresses::{
    AddressEncoding, AddressMessage, AddressMessageError, BIP155_TORV3, GETADDR_COMMAND,
    GossipedAddress, NetworkAddress,
};
use bitcoin2050_p2p::message::{
    HeadersMessage, InventoryEntry, InventoryKind, InventoryList, MessageFrame, NetworkMessage,
    PingNonce, ServiceFlags, UserAgent,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{
    Expectation, LocalNode, SessionError, answer_routine_message, complete_handshake,
};
use bitcoin2050_p2p::transport::TransportKind;
use bitcoin2050_p2p::v2_transport::Role;
use bitcoin2050_primitives::{Block, BlockHash, Hash256};

const NETWORK: Network = Network::Mainnet;
const PATIENCE: Duration = Duration::from_secs(10);
/// For what never comes.
const SHORT_PATIENCE: Duration = Duration::from_millis(300);
/// The size of the start of a message in the older protocol: the network, the name, the size, a checksum.
const OLDER_HEADER_BYTES: usize = 24;
/// The first block of the main network, as nodes store it.
const FIRST_BLOCK_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3\
edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c0101000000010000\
000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d\
65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f\
757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e039\
09a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

fn first_block() -> Block {
    let digits: Vec<char> = FIRST_BLOCK_HEX.chars().collect();
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(&pair.iter().collect::<String>(), 16).unwrap())
        .collect();
    Block::decode_exact(&bytes).unwrap()
}

fn client() -> LocalNode {
    LocalNode::client(UserAgent::new(b"/client-tests:1.0/".to_vec()).unwrap())
}

/// Which protocols a peer knows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Knows {
    Both,
    TheOlder,
}

/// A peer that answers `answer` to every request for a block.
fn peer_that_answers(knows: Knows, answer: Option<NetworkMessage>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        if knows == Knows::TheOlder {
            hang_up_on_what_is_not_the_older_protocol(&listener);
        }
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        while let Ok(message) = connection.receive() {
            if matches!(message, NetworkMessage::GetData(_)) {
                if let Some(answer) = &answer {
                    connection.send(answer).unwrap();
                }
            } else {
                answer_routine_message(&mut connection, message).unwrap();
            }
        }
    });
    (address, peer)
}

/// Reads the start of a message, and closes the connection: it is a key, not the name of the network.
fn hang_up_on_what_is_not_the_older_protocol(listener: &TcpListener) {
    let (mut stream, _) = listener.accept().unwrap();
    let mut start = [0; OLDER_HEADER_BYTES];
    stream.read_exact(&mut start).unwrap();
    assert!(!start.starts_with(NETWORK.magic().as_bytes()));
}

fn block_message() -> NetworkMessage {
    NetworkMessage::Block(Box::new(first_block()))
}

#[test]
fn passing_a_block_is_asked_for_by_its_hash_alone() {
    let (address, peer) = peer_that_answers(Knows::Both, Some(block_message()));

    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let block = fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();

    assert_eq!(node.transport_kind(), TransportKind::V2Encrypted);
    assert_eq!(block, first_block());
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn inverse_a_node_that_only_knows_the_older_protocol_is_called_again_in_it() {
    let (address, peer) = peer_that_answers(Knows::TheOlder, Some(block_message()));

    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let block = fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();

    assert_eq!(node.transport_kind(), TransportKind::V1Plaintext);
    assert_eq!(block, first_block());
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn breaking_another_block_than_the_one_asked_for_is_refused() {
    let (address, peer) = peer_that_answers(Knows::Both, Some(block_message()));
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let asked: BlockHash = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
        .parse()
        .unwrap();

    let refused = fetch_block(&mut node, asked, PATIENCE);

    let received = first_block().block_hash();
    let expected = asked;
    assert_eq!(
        refused,
        Err(SessionError::UnexpectedBlock { expected, received })
    );
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A node may say that it does not have the block. Most say nothing.
#[test]
fn breaking_a_block_that_the_node_does_not_have_is_an_error() {
    let block_hash = first_block().block_hash();
    let entry = InventoryEntry::witness_block(block_hash);
    let not_found = NetworkMessage::NotFound(InventoryList::new(vec![entry]).unwrap());
    let silence = SessionError::Timeout {
        expected: Expectation::Block,
    };
    let cases = [
        (Some(not_found), SessionError::BlockNotFound { block_hash }),
        (None, silence),
    ];
    for (answer, expected_error) in cases {
        let (address, peer) = peer_that_answers(Knows::Both, answer);
        let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

        let error = fetch_block(&mut node, block_hash, SHORT_PATIENCE).unwrap_err();

        assert_eq!(error, expected_error);
        node.shutdown().unwrap();
        peer.join().unwrap();
    }
}

/// The first block, with another number: its hash is another one.
fn block_numbered(nonce: u32) -> Block {
    let mut block = first_block();
    block.header.nonce = nonce;
    block
}

/// A slow node: the block that nobody waits for any more comes before the next one. It is not a lie, and the node is kept.
#[test]
fn derived_a_block_that_comes_too_late_is_not_taken_for_the_next_one() {
    let (slow, next) = (block_numbered(1), block_numbered(2));
    let answers = [slow.clone(), slow.clone(), next.clone()]
        .map(|block| NetworkMessage::Block(Box::new(block)));
    let (address, peer) = peer_that_answers_at_request(3, answers.to_vec());
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let mut ask = |block: &Block, patience| fetch_block(&mut node, block.block_hash(), patience);

    let expected = Expectation::Block;
    for _ in 0..2 {
        assert_eq!(
            ask(&slow, SHORT_PATIENCE),
            Err(SessionError::Timeout { expected })
        );
    }
    assert_eq!(ask(&next, PATIENCE), Ok(next.clone()));
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// It is asked for again, and the first answer comes: that is the block.
#[test]
fn inverse_a_block_asked_for_twice_is_taken_when_it_comes() {
    let (slow, next) = (block_numbered(1), block_numbered(2));
    let answers = [slow.clone(), slow.clone(), next.clone()]
        .map(|block| NetworkMessage::Block(Box::new(block)));
    let (address, peer) = peer_that_answers_at_request(2, answers.to_vec());
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    fetch_block(&mut node, slow.block_hash(), SHORT_PATIENCE).unwrap_err();
    assert_eq!(
        fetch_block(&mut node, slow.block_hash(), PATIENCE),
        Ok(slow)
    );
    assert_eq!(
        fetch_block(&mut node, next.block_hash(), PATIENCE),
        Ok(next)
    );
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// What was asked for once is due once: the second time, nobody asked for it.
#[test]
fn breaking_a_late_block_that_comes_once_more_is_refused() {
    let (slow, next) = (block_numbered(1), block_numbered(2));
    let answers = [slow.clone(), slow.clone()].map(|block| NetworkMessage::Block(Box::new(block)));
    let (address, peer) = peer_that_answers_at_request(2, answers.to_vec());
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    fetch_block(&mut node, slow.block_hash(), SHORT_PATIENCE).unwrap_err();
    let refused = fetch_block(&mut node, next.block_hash(), PATIENCE);

    let (expected, received) = (next.block_hash(), slow.block_hash());
    assert_eq!(
        refused,
        Err(SessionError::UnexpectedBlock { expected, received })
    );
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A peer that says nothing until it was asked for `requests` blocks, then gives all its `answers` at once.
fn peer_that_answers_at_request(
    requests: usize,
    answers: Vec<NetworkMessage>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        let mut asked = 0;
        while let Ok(message) = connection.receive() {
            if !matches!(message, NetworkMessage::GetData(_)) {
                continue;
            }
            asked += 1;
            if asked == requests {
                for answer in &answers {
                    connection.send(answer).unwrap();
                }
            }
        }
    });
    (address, peer)
}

fn inventory(kind: InventoryKind, block_hash: BlockHash) -> NetworkMessage {
    let hash = *block_hash.as_hash();
    NetworkMessage::Inventory(InventoryList::new(vec![InventoryEntry { kind, hash }]).unwrap())
}

/// A peer that says hello, then sends `messages` and waits for the end.
fn peer_that_says(messages: Vec<NetworkMessage>) -> (SocketAddr, JoinHandle<Vec<NetworkMessage>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        for message in messages {
            connection.send(&message).unwrap();
        }
        std::iter::from_fn(|| connection.receive().ok()).collect()
    });
    (address, peer)
}

/// By header or by hash, a block announced is heard. A transaction is not a block, and a ping gets its answer.
#[test]
fn passing_blocks_are_heard_as_the_node_announces_them() {
    let block_hash = first_block().block_hash();
    let headers = HeadersMessage::new(vec![first_block().header]).unwrap();
    let (address, peer) = peer_that_says(vec![
        NetworkMessage::Ping(PingNonce(7)),
        inventory(InventoryKind::TRANSACTION, BlockHash::default()),
        NetworkMessage::Headers(headers),
        inventory(InventoryKind::BLOCK, block_hash),
    ]);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let by_header = wait_for_blocks(&mut node, PATIENCE).unwrap();
    let by_hash = wait_for_blocks(&mut node, PATIENCE).unwrap();

    assert_eq!(by_header, [block_hash]);
    assert_eq!(by_hash, [block_hash]);
    node.shutdown().unwrap();
    let answers = peer.join().unwrap();
    assert!(answers.contains(&NetworkMessage::Pong(PingNonce(7))));
}

/// The header is heard whatever count of transactions follows it, and so is the message after it.
#[test]
fn neutral_a_header_said_to_have_transactions_is_heard_like_another() {
    let block_hash = first_block().block_hash();
    let mut payload = vec![1];
    first_block().header.encode_into(&mut payload);
    payload.push(1);
    let headers = MessageFrame {
        command: CommandName::from_text("headers").unwrap(),
        payload,
    };
    let (address, peer) = peer_that_says(vec![
        NetworkMessage::Unknown(headers),
        inventory(InventoryKind::BLOCK, block_hash),
    ]);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let by_header = wait_for_blocks(&mut node, PATIENCE).unwrap();
    let by_hash = wait_for_blocks(&mut node, PATIENCE).unwrap();

    assert_eq!(by_header, [block_hash]);
    assert_eq!(by_hash, [block_hash]);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn neutral_a_quiet_node_announces_nothing_and_stays_connected() {
    let (address, peer) = peer_that_answers(Knows::Both, Some(block_message()));
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let announced = wait_for_blocks(&mut node, SHORT_PATIENCE).unwrap();
    let block = fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();

    assert_eq!(announced, []);
    assert_eq!(block, first_block());
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A block comes every ten minutes: the wait may be longer than the patience of the call, and ends on time.
#[test]
fn breaking_a_wait_longer_than_the_patience_of_the_call_is_no_error() {
    /// The call has to be answered in it, by a machine that is busy with everything else.
    const CALL_PATIENCE: Duration = Duration::from_secs(1);
    let (address, peer) = peer_that_answers(Knows::Both, Some(block_message()));
    let mut node = call_node(address, NETWORK, &client(), CALL_PATIENCE).unwrap();
    let longer = 2 * CALL_PATIENCE;

    let started = Instant::now();
    let announced = wait_for_blocks(&mut node, longer);
    let waited = started.elapsed();
    let block = fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();

    assert_eq!(announced, Ok(Vec::new()));
    assert!(waited >= longer, "{waited:?}");
    assert_eq!(block, first_block());
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// What the node announces while it is asked for something else is not lost: it comes at the next wait, once.
#[test]
fn derived_a_block_announced_during_another_request_is_heard_after_it() {
    let hash_of = |number: u8| BlockHash::from_hash(Hash256::from_bytes([number; 32]));
    let (address, peer) = peer_that_says(vec![
        inventory(InventoryKind::BLOCK, hash_of(1)),
        inventory(InventoryKind::TRANSACTION, hash_of(2)),
        inventory(InventoryKind::BLOCK, hash_of(3)),
        block_message(),
    ]);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();
    let kept = wait_for_blocks(&mut node, PATIENCE).unwrap();
    let afterwards = wait_for_blocks(&mut node, SHORT_PATIENCE).unwrap();

    assert_eq!(kept, [hash_of(1), hash_of(3)]);
    assert_eq!(afterwards, []);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A peer that announces without end does not fill the memory: the latest announcements stay.
#[test]
fn breaking_a_flood_of_announcements_keeps_the_latest() {
    let hash_of = |number: u32| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    };
    let entries = (0..5_000).map(|number| InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: *hash_of(number).as_hash(),
    });
    let flood = InventoryList::new(entries.collect()).unwrap();
    let (address, peer) = peer_that_says(vec![NetworkMessage::Inventory(flood), block_message()]);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    fetch_block(&mut node, first_block().block_hash(), PATIENCE).unwrap();
    let kept = wait_for_blocks(&mut node, PATIENCE).unwrap();

    assert_eq!(kept, (3_000..5_000).map(hash_of).collect::<Vec<_>>());
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn passing_a_node_says_its_software_and_its_height_when_it_is_called() {
    let (address, peer) = peer_that_answers(Knows::Both, None);

    let node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let version = node.peer_version().unwrap();
    assert_eq!(version.user_agent, client().user_agent);
    assert_eq!(version.start_height, 0);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn passing_a_node_that_is_there_answers_a_ping() {
    let (address, peer) = peer_that_answers(Knows::Both, Some(block_message()));
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let first_answer = ping(&mut node, PATIENCE).unwrap();
    let second_answer = ping(&mut node, PATIENCE).unwrap();

    assert!(first_answer < PATIENCE);
    assert!(second_answer < PATIENCE);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// The connection is open, and nobody is behind: the answer to another question is no answer.
#[test]
fn breaking_a_frozen_node_does_not_answer_a_ping() {
    let block_hash = first_block().block_hash();
    let (address, peer) = peer_that_says(vec![
        NetworkMessage::Pong(PingNonce(0)),
        inventory(InventoryKind::BLOCK, block_hash),
    ]);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let error = ping(&mut node, SHORT_PATIENCE).unwrap_err();
    let kept = wait_for_blocks(&mut node, SHORT_PATIENCE).unwrap();

    assert_eq!(
        error,
        SessionError::Timeout {
            expected: Expectation::Pong
        }
    );
    assert_eq!(error.to_string(), "the peer did not answer in time");
    assert_eq!(kept, [block_hash]);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

#[test]
fn breaking_a_node_that_leaves_is_an_error_not_a_quiet_node() {
    let (address, peer) = peer_that_hangs_up();
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();

    let error = wait_for_blocks(&mut node, PATIENCE).unwrap_err();

    assert!(matches!(error, SessionError::Connection(_)), "{error:?}");
    peer.join().unwrap();
}

/// A peer that says hello, then closes the connection.
fn peer_that_hangs_up() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        connection.shutdown().unwrap();
    });
    (address, peer)
}

/// Calling twice is for a node that hangs up. Where nobody listens, once is enough.
#[test]
fn neutral_an_address_where_nobody_listens_gives_the_error_of_the_first_call() {
    let address = {
        let closed_at_once = TcpListener::bind("127.0.0.1:0").unwrap();
        closed_at_once.local_addr().unwrap()
    };

    let error = call_node(address, NETWORK, &client(), PATIENCE).unwrap_err();

    let is_the_call = matches!(
        error,
        SessionError::Connection(ConnectionError::Socket {
            operation: SocketOperation::Connect,
            ..
        })
    );
    assert!(is_the_call, "{error:?}");
}

/// The words tell what to look at, since the peer said nothing.
#[test]
fn derived_a_peer_that_never_says_hello_is_said_to_be_of_another_network_perhaps() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();

    let error = call_node(address, NETWORK, &client(), SHORT_PATIENCE).unwrap_err();

    assert_eq!(
        error.to_string(),
        "the peer did not say hello in time: it may be of another network"
    );
}

/// A peer that gives `lists` of addresses, one message each, once it is asked.
fn peer_that_knows(lists: Vec<AddressMessage>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        while let Ok(message) = connection.receive() {
            if message.command().as_text() != GETADDR_COMMAND {
                answer_routine_message(&mut connection, message).unwrap();
                continue;
            }
            for list in &lists {
                let frame = MessageFrame {
                    command: CommandName::from_text(list.encoding().command_text()).unwrap(),
                    payload: list.encode(),
                };
                connection.send(&NetworkMessage::Unknown(frame)).unwrap();
            }
        }
    });
    (address, peer)
}

fn node_at(last_byte: u8) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_766_000_000,
        services: ServiceFlags::NETWORK,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(203, 0, 113, last_byte)),
        port: 8_333,
    }
}

/// The node says its own address first, alone: the answer is what comes after.
#[test]
fn passing_the_addresses_a_node_knows_are_given() {
    let its_own = AddressMessage::new(AddressEncoding::Addr, vec![node_at(1)]).unwrap();
    let onion = GossipedAddress {
        address: NetworkAddress::Other {
            network_id: BIP155_TORV3,
            address_bytes: vec![7; 32],
        },
        ..node_at(0)
    };
    let others = vec![node_at(2), onion.clone(), node_at(3)];
    let others = AddressMessage::new(AddressEncoding::AddrV2, others).unwrap();
    let (address, peer) = peer_that_knows(vec![its_own, others]);

    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let known = ask_for_addresses(&mut node, PATIENCE).unwrap();

    assert_eq!(known, [node_at(1), node_at(2), onion.clone(), node_at(3)]);
    assert_eq!(
        node_at(2).socket_address(),
        Some("203.0.113.2:8333".parse().unwrap())
    );
    assert_eq!(onion.socket_address(), None);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A node that knows nobody, or only itself, says nothing more: what came is given once the patience is over.
#[test]
fn neutral_a_node_that_knows_nobody_gives_what_it_has() {
    let its_own = AddressMessage::new(AddressEncoding::Addr, vec![node_at(1)]).unwrap();
    for (lists, expected) in [(vec![], vec![]), (vec![its_own], vec![node_at(1)])] {
        let (address, peer) = peer_that_knows(lists);
        let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
        let known = ask_for_addresses(&mut node, SHORT_PATIENCE).unwrap();
        assert_eq!(known, expected);
        node.shutdown().unwrap();
        peer.join().unwrap();
    }
}

/// A list cut short is refused for what it is, and not taken for silence.
#[test]
fn breaking_a_list_of_addresses_that_lies_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        let frame = MessageFrame {
            command: CommandName::from_text("addrv2").unwrap(),
            payload: vec![0xfd, 0xe9, 0x03], // 1,001 addresses
        };
        connection.send(&NetworkMessage::Unknown(frame)).unwrap();
        while connection.receive().is_ok() {}
    });

    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let refusal = ask_for_addresses(&mut node, PATIENCE).unwrap_err();

    assert_eq!(
        refusal,
        SessionError::Addresses(AddressMessageError::TooManyAddresses {
            count: 1_001,
            limit: 1_000
        })
    );
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// "Wait for ever" is a wait too: it does not end with the patience of the call.
#[test]
fn breaking_a_wait_without_end_outlasts_the_patience_of_the_call() {
    const CALL_PATIENCE: Duration = Duration::from_secs(1);
    let block_hash = first_block().block_hash();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let quiet_then_speaks = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        complete_handshake(&mut connection, &client(), Role::Responder, PATIENCE).unwrap();
        thread::sleep(CALL_PATIENCE + SHORT_PATIENCE);
        let announced = connection.send(&inventory(InventoryKind::BLOCK, block_hash));
        while announced.is_ok() && connection.receive().is_ok() {}
    });
    let mut node = call_node(address, NETWORK, &client(), CALL_PATIENCE).unwrap();

    let announced = wait_for_blocks(&mut node, Duration::MAX);

    assert_eq!(announced, Ok(vec![block_hash]));
    node.shutdown().unwrap();
    quiet_then_speaks.join().unwrap();
}

/// The deadline of the caller holds for every later read: a question asked meanwhile, with a patience of its own, does not
/// take it away.
#[test]
fn neutral_a_deadline_outlives_the_questions_asked_before_it() {
    let (address, peer) = peer_that_answers(Knows::Both, None);
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    node.set_deadline(Some(deadline));

    ping(&mut node, PATIENCE).unwrap();
    let end = node.receive();

    assert_eq!(end, Err(ConnectionError::DeadlinePassed));
    assert!(Instant::now() >= deadline);
    node.set_deadline(None);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// A question that may last longer than the deadline of the caller ends with it.
#[test]
fn breaking_a_question_does_not_outlast_the_deadline_of_the_caller() {
    let (address, peer) = peer_that_says(Vec::new());
    let mut node = call_node(address, NETWORK, &client(), PATIENCE).unwrap();
    let started = Instant::now();
    node.set_deadline(Some(started + SHORT_PATIENCE));

    let answer = ping(&mut node, PATIENCE);

    let expected = Expectation::Pong;
    assert_eq!(answer, Err(SessionError::Timeout { expected }));
    assert!(started.elapsed() < PATIENCE / 2, "{:?}", started.elapsed());
    node.set_deadline(None);
    node.shutdown().unwrap();
    peer.join().unwrap();
}

/// Whoever hangs up once the keys are exchanged speaks the encrypted protocol: it is not called again in clear, where
/// anybody on the way could read.
#[test]
fn breaking_a_node_that_hangs_up_once_encrypted_is_not_called_in_clear() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let hangs_up = thread::spawn(move || {
        let settings = ConnectionSettings::new(NETWORK, PATIENCE);
        let mut connection = PeerConnection::accept(&listener, &settings).unwrap();
        connection.receive().unwrap();
        assert!(connection.session_id().is_some());
        drop(connection);
        listener
    });

    let refused = call_node(address, NETWORK, &client(), PATIENCE).map(drop);

    assert!(
        matches!(refused, Err(SessionError::Connection(_))),
        "{refused:?}"
    );
    let quiet_since = hangs_up.join().unwrap();
    quiet_since.set_nonblocking(true).unwrap();
    let second_call = quiet_since.accept().map(drop).map_err(|error| error.kind());
    assert_eq!(second_call, Err(ErrorKind::WouldBlock));
}
