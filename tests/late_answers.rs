// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An honest node that is slow: its answer comes when nobody waits for it any more, and is taken neither for the next answer
//! nor for news.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::channel;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050_p2p::client::wait_for_blocks;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{ConnectionError, ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::{HeadersMessage, MessageFrame, NetworkMessage, UserAgent};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_p2p::session::{
    Expectation, LocalNode, SessionError, answer_routine_message, complete_handshake,
    download_blocks, sync_headers,
};
use bitcoin2050_p2p::transport::TransportKind;
use bitcoin2050_p2p::v2_transport::Role;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Witness,
};

const NETWORK: Network = Network::Regtest;
const TIMEOUT: Duration = Duration::from_secs(10);
/// What a question gets when its answer is to come too late, and how late that is.
const TOO_SHORT: Duration = Duration::from_millis(200);
const LATE: Duration = Duration::from_millis(600);
const NO_HEADERS_IN_TIME: SessionError = SessionError::Timeout {
    expected: Expectation::Headers,
};

fn settings() -> ConnectionSettings {
    ConnectionSettings::new(NETWORK, TIMEOUT)
}

fn local_client() -> LocalNode {
    LocalNode::client(UserAgent::new(b"/p2p-tests:0.1.0/".to_vec()).unwrap())
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn client_of(address: SocketAddr, kind: TransportKind) -> PeerConnection {
    let mut connection = PeerConnection::connect(address, &settings(), kind).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();
    connection
}

fn with_valid_proof_of_work(mut header: BlockHeader) -> BlockHeader {
    while check_proof_of_work(&header, NETWORK).is_err() {
        header.nonce += 1;
    }
    header
}

/// The first `count` headers after the genesis of the network.
fn mined_headers(count: usize) -> Vec<BlockHeader> {
    let mut headers = Vec::with_capacity(count);
    let mut previous = NETWORK.genesis_header();
    for _ in 0..count {
        previous = with_valid_proof_of_work(BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: previous.block_hash(),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: previous.time + 1,
            bits: 0x207f_ffff,
            nonce: 0,
        });
        headers.push(previous);
    }
    headers
}

/// What a peer does with a question for headers.
enum Reply {
    AtOnce(Vec<BlockHeader>),
    Late(Vec<BlockHeader>),
    Never,
}

/// A peer that replies to the first question for headers with the first of `replies`, and so on, until we leave.
fn peer_that_replies(replies: Vec<Reply>) -> (SocketAddr, JoinHandle<()>) {
    let (listener, address) = listener();
    let peer = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings()).unwrap();
        complete_handshake(&mut connection, &local_client(), Role::Responder, TIMEOUT).unwrap();
        let mut replies = replies.into_iter();
        while let Ok(message) = connection.receive() {
            if !matches!(message, NetworkMessage::GetHeaders(_)) {
                answer_routine_message(&mut connection, message).unwrap();
                continue;
            }
            let headers = match replies.next().unwrap() {
                Reply::AtOnce(headers) => headers,
                Reply::Late(headers) => {
                    thread::sleep(LATE);
                    headers
                }
                Reply::Never => continue,
            };
            let answer = NetworkMessage::Headers(HeadersMessage::new(headers).unwrap());
            connection.send(&answer).unwrap();
        }
    });
    (address, peer)
}

/// How many headers a sync adds, or why it failed.
fn added_by_a_sync(
    connection: &mut PeerConnection,
    chain: &mut HeaderChain,
    batch_timeout: Duration,
) -> Result<usize, SessionError> {
    sync_headers(connection, chain, batch_timeout).map(|report| report.appended_count)
}

/// The answer to the first question comes when the second one was asked, and the second answer, the same, when the third one
/// was: a full message that adds nothing, from a node that does not repeat itself.
#[test]
fn derived_headers_that_come_too_late_do_not_end_the_next_sync() {
    let headers = mined_headers(MAX_HEADERS_PER_MESSAGE + 500);
    let (first_batch, second_batch) = headers.split_at(MAX_HEADERS_PER_MESSAGE);
    let (address, peer) = peer_that_replies(vec![
        Reply::Late(first_batch.to_vec()),
        Reply::AtOnce(first_batch.to_vec()),
        Reply::AtOnce(second_batch.to_vec()),
    ]);
    let mut connection = client_of(address, TransportKind::V2Encrypted);
    let mut chain = HeaderChain::new(NETWORK);

    let first_try = added_by_a_sync(&mut connection, &mut chain, TOO_SHORT);
    let second_try = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);

    assert_eq!(first_try, Err(NO_HEADERS_IN_TIME));
    assert_eq!(second_try, Ok(headers.len()));
    assert_eq!(chain.tip_hash(), headers[headers.len() - 1].block_hash());
    drop(connection);
    peer.join().unwrap();
}

/// The second answer says again what the first one gave: no block was found meanwhile.
#[test]
fn breaking_a_late_answer_is_not_taken_for_new_blocks() {
    let headers = mined_headers(5);
    let (address, peer) = peer_that_replies(vec![
        Reply::Late(headers.clone()),
        Reply::Late(headers.clone()),
    ]);
    let mut connection = client_of(address, TransportKind::V2Encrypted);
    let mut chain = HeaderChain::new(NETWORK);
    let first_try = added_by_a_sync(&mut connection, &mut chain, TOO_SHORT);
    let second_try = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);

    let announced = wait_for_blocks(&mut connection, 2 * LATE);

    assert_eq!(first_try, Err(NO_HEADERS_IN_TIME));
    assert_eq!(second_try, Ok(5));
    assert_eq!(announced, Ok(Vec::new()));
    drop(connection);
    peer.join().unwrap();
}

/// A block found between the two answers is in the second one. The node thinks it told, and does not announce it again.
#[test]
fn passing_a_new_block_in_a_late_answer_is_heard() {
    let headers = mined_headers(20);
    let (known, new_block) = headers.split_at(19);
    let (address, peer) = peer_that_replies(vec![
        Reply::Late(known.to_vec()),
        Reply::Late(headers.clone()),
    ]);
    let mut connection = client_of(address, TransportKind::V2Encrypted);
    let mut chain = HeaderChain::new(NETWORK);
    let first_try = added_by_a_sync(&mut connection, &mut chain, TOO_SHORT);
    let second_try = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);

    let announced = wait_for_blocks(&mut connection, TIMEOUT);

    assert_eq!(first_try, Err(NO_HEADERS_IN_TIME));
    assert_eq!(second_try, Ok(known.len()));
    assert_eq!(announced, Ok(vec![new_block[0].block_hash()]));
    drop(connection);
    peer.join().unwrap();
}

/// An older answer says that nothing follows, and a block was found since: the sync waits for the answer to its own question.
#[test]
fn inverse_an_older_answer_does_not_hide_the_blocks_of_the_next_one() {
    let headers = mined_headers(6);
    let (known, new_block) = headers.split_at(5);
    let (address, peer) = peer_that_replies(vec![
        Reply::AtOnce(known.to_vec()),
        Reply::Late(Vec::new()),
        Reply::AtOnce(new_block.to_vec()),
    ]);
    let mut connection = client_of(address, TransportKind::V2Encrypted);
    let mut chain = HeaderChain::new(NETWORK);
    let first_sync = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);
    let too_late = added_by_a_sync(&mut connection, &mut chain, TOO_SHORT);

    let next_sync = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);

    assert_eq!(first_sync, Ok(5));
    assert_eq!(too_late, Err(NO_HEADERS_IN_TIME));
    assert_eq!(next_sync, Ok(1));
    assert_eq!(chain.tip_hash(), new_block[0].block_hash());
    drop(connection);
    peer.join().unwrap();
}

/// A question that the node never answers is waited for once, and the syncs that follow end as they should.
#[test]
fn neutral_an_answer_that_never_comes_does_not_spoil_the_next_ones() {
    let headers = mined_headers(5);
    let (address, peer) = peer_that_replies(vec![
        Reply::AtOnce(headers),
        Reply::Never,
        Reply::AtOnce(Vec::new()),
        Reply::AtOnce(Vec::new()),
    ]);
    let mut connection = client_of(address, TransportKind::V2Encrypted);
    let mut chain = HeaderChain::new(NETWORK);
    let first_sync = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);
    let never_answered = added_by_a_sync(&mut connection, &mut chain, TOO_SHORT);

    let next_sync = added_by_a_sync(&mut connection, &mut chain, LATE);
    let started = Instant::now();
    let last_sync = added_by_a_sync(&mut connection, &mut chain, TIMEOUT);

    assert_eq!(first_sync, Ok(5));
    assert_eq!(never_answered, Err(NO_HEADERS_IN_TIME));
    assert_eq!((next_sync, last_sync), (Ok(0), Ok(0)));
    assert!(started.elapsed() < TIMEOUT / 2, "{:?}", started.elapsed());
    drop(connection);
    peer.join().unwrap();
}

fn regtest_block(previous: &BlockHeader, number: u8) -> Block {
    let coinbase = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: vec![0x01, number],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    };
    let mut block = Block {
        header: BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: previous.block_hash(),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: previous.time + 1,
            bits: 0x207f_ffff,
            nonce: 0,
        },
        transactions: vec![coinbase],
    };
    block.header.merkle_root = block.compute_merkle_root().root();
    block.header = with_valid_proof_of_work(block.header);
    block
}

/// The time passes while the request itself waits to leave, as the peer reads nothing. It leaves with the next one: its blocks
/// are known, and dropped.
#[test]
fn derived_the_blocks_of_a_request_that_left_late_are_known_too() {
    let first = regtest_block(&NETWORK.genesis_header(), 1);
    let second = regtest_block(&first.header, 2);
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&[first.header, second.header]).unwrap();
    let hashes = [first.block_hash(), second.block_hash()];
    let served = [first, second.clone()];
    let (listener, address) = listener();
    let (wake_up, sleeping) = channel::<()>();
    let busy_peer = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings()).unwrap();
        complete_handshake(&mut connection, &local_client(), Role::Responder, TIMEOUT).unwrap();
        sleeping.recv().unwrap();
        while let Ok(message) = connection.receive() {
            let NetworkMessage::GetData(request) = message else {
                continue;
            };
            for entry in request.entries() {
                let wanted = BlockHash::from_hash(entry.hash);
                let block = served.iter().find(|block| block.block_hash() == wanted);
                let block = Box::new(block.unwrap().clone());
                connection.send(&NetworkMessage::Block(block)).unwrap();
            }
        }
    });
    let mut connection = client_of(address, TransportKind::V1Plaintext);
    fill_the_line(&mut connection);

    let too_late = download_blocks(&mut connection, &chain, &hashes[..1], TOO_SHORT);
    wake_up.send(()).unwrap();
    let next = download_blocks(&mut connection, &chain, &hashes[1..], TIMEOUT);

    let expected = Expectation::Block;
    assert_eq!(too_late, Err(SessionError::Timeout { expected }));
    assert_eq!(next, Ok(vec![second]));
    drop(connection);
    busy_peer.join().unwrap();
}

/// Sends to a peer that reads nothing, until what is said waits here.
fn fill_the_line(connection: &mut PeerConnection) {
    let large = MessageFrame {
        command: CommandName::from_text("x-large").unwrap(),
        payload: vec![7; 3_900_000],
    };
    let end = loop {
        connection.set_deadline(Some(Instant::now() + TOO_SHORT));
        if let Err(error) = connection.send_frame(&large) {
            break error;
        }
    };
    assert_eq!(end, ConnectionError::DeadlinePassed);
    connection.set_deadline(None);
}
