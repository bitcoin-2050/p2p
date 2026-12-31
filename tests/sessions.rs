// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Sessions over real TCP sockets on the loopback, our initiator against our responder
//! or against a small header-serving peer written here: handshake in both transports,
//! header sync over several batches, and the refusals.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050_p2p::client::wait_for_blocks;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{ConnectionError, ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::header_chain::{HeaderBudget, HeaderChain, HeaderChainError};
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryList, MessageFrame,
    NetworkMessage, PingNonce, UserAgent,
};
use bitcoin2050_p2p::network::{Network, Segwit};
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_p2p::session::{
    Expectation, HeaderSyncReport, LocalNode, PeerHandshake, SessionError, answer_routine_message,
    check_block_matches_its_header, complete_handshake, download_blocks, sync_headers,
};
use bitcoin2050_p2p::transport::{TransportError, TransportKind};
use bitcoin2050_p2p::v1_transport::encode_v1_message;
use bitcoin2050_p2p::v2_transport::Role;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, ChainWork, Hash256, MerkleRoot, OutPoint, SerializedAmount,
    Transaction, TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};

const NETWORK: Network = Network::Regtest;
const TIMEOUT: Duration = Duration::from_secs(10);
const PING_NONCE: u64 = 0x5eed;
/// Headers the chains of these tests may store: far more than the 2,500 served.
const HEADER_BUDGET: usize = 100_000;
const REGTEST_BITS: u32 = 0x207f_ffff;

fn budget(maximum_header_count: usize) -> HeaderBudget {
    HeaderBudget::new(NonZeroUsize::new(maximum_header_count).unwrap())
}

/// `header` with the first nonce, from its own, that gives valid regtest proof of work
/// (about two tries).
fn with_valid_proof_of_work(mut header: BlockHeader) -> BlockHeader {
    while check_proof_of_work(&header, NETWORK).is_err() {
        header.nonce += 1;
    }
    header
}

/// A regtest header on top of `previous`, one second later, mined by trying nonces.
fn mine_next(previous: &BlockHeader, salt: u8) -> BlockHeader {
    with_valid_proof_of_work(BlockHeader {
        version: 0x2000_0000,
        previous_block_hash: previous.block_hash(),
        merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([salt; 32])),
        time: previous.time + 1,
        bits: REGTEST_BITS,
        nonce: 0,
    })
}

fn settings(network: Network) -> ConnectionSettings {
    ConnectionSettings::new(network, TIMEOUT)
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

fn mined_chain(header_count: usize) -> HeaderChain {
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));
    let mut previous = NETWORK.genesis_header();
    for index in 0..header_count {
        let mut header = BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: previous.block_hash(),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(
                [u8::try_from(index % 200).unwrap(); 32],
            )),
            time: previous.time + 1,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        header = with_valid_proof_of_work(header);
        chain.append(&[header]).unwrap();
        previous = header;
    }
    chain
}

/// The headers that follow the first locator hash `chain` knows, as nodes serve them.
fn serve_headers(chain: &HeaderChain, request: &GetHeadersMessage) -> HeadersMessage {
    let fork_height = request
        .locator
        .hashes()
        .iter()
        .find_map(|hash| chain.height_of(hash))
        .unwrap_or(0);
    let mut headers = Vec::new();
    let mut height = fork_height + 1;
    while headers.len() < MAX_HEADERS_PER_MESSAGE {
        let Some(header) = chain.header_at(height) else {
            break;
        };
        headers.push(*header);
        height += 1;
    }
    HeadersMessage::new(headers).unwrap()
}

/// A peer that answers the handshake, pings once, then serves `chain` until the client
/// leaves. Returns the handshake and whether our pong carried the nonce.
fn serving_peer(listener: &TcpListener, chain: &HeaderChain) -> (PeerHandshake, bool) {
    let mut connection = PeerConnection::accept(listener, &settings(NETWORK)).unwrap();
    let local_node = local_client();
    let handshake =
        complete_handshake(&mut connection, &local_node, Role::Responder, TIMEOUT).unwrap();
    connection
        .send(&NetworkMessage::Ping(PingNonce(PING_NONCE)))
        .unwrap();
    let mut has_pong = false;
    loop {
        match connection.receive() {
            Ok(NetworkMessage::GetHeaders(request)) => {
                let headers = serve_headers(chain, &request);
                connection.send(&NetworkMessage::Headers(headers)).unwrap();
            }
            Ok(NetworkMessage::Pong(nonce)) => has_pong = nonce == PingNonce(PING_NONCE),
            Ok(other_message) => {
                answer_routine_message(&mut connection, other_message).unwrap();
            }
            Err(ConnectionError::PeerClosed) => return (handshake, has_pong),
            Err(error) => panic!("serving peer: {error}"),
        }
    }
}

fn handshake_both_ways(transport_kind: TransportKind) {
    let (listener, address) = listener();
    let responder = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings(NETWORK)).unwrap();
        let local_node = local_client();
        let handshake =
            complete_handshake(&mut connection, &local_node, Role::Responder, TIMEOUT).unwrap();
        (
            handshake,
            connection.transport_kind(),
            connection.session_id(),
        )
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), transport_kind).unwrap();
    let local_node = local_client();
    let handshake =
        complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT).unwrap();
    let (responder_handshake, responder_kind, responder_session) = responder.join().unwrap();
    assert!(handshake.has_wtxid_relay && handshake.has_addr_v2);
    assert!(responder_handshake.has_wtxid_relay && responder_handshake.has_addr_v2);
    assert_eq!(handshake.their_version.protocol_version, 70_016);
    assert_eq!(
        responder_kind, transport_kind,
        "the responder follows the initiator"
    );
    assert_eq!(connection.session_id(), responder_session);
}

#[test]
fn passing_a_v2_handshake_between_our_two_sides_shares_one_session() {
    handshake_both_ways(TransportKind::V2Encrypted);
}

#[test]
fn inverse_the_responder_speaks_v1_when_the_initiator_does() {
    handshake_both_ways(TransportKind::V1Plaintext);
}

#[test]
fn passing_headers_sync_over_two_batches_and_answers_a_ping() {
    let served_chain = mined_chain(2_500);
    let served_tip = served_chain.tip_hash();
    let (listener, address) = listener();
    let server = thread::spawn(move || serving_peer(&listener, &served_chain));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V2Encrypted).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));
    let report = sync_headers(&mut connection, &mut chain, TIMEOUT).unwrap();
    connection.shutdown().unwrap();
    let (_, has_pong) = server.join().unwrap();
    assert_eq!(report.batch_count, 2);
    assert_eq!(report.appended_count, 2_500);
    assert_eq!(chain.tip_hash(), served_tip);
    assert!(has_pong, "the server's ping was answered with its nonce");
}

/// `chain` up to `fork_height`, then `header_count` headers of its own.
fn branch_of(chain: &HeaderChain, fork_height: u32, header_count: usize) -> HeaderChain {
    let mut branch = chain.up_to(fork_height).unwrap();
    for _ in 0..header_count {
        let previous = *branch.header_at(branch.tip_height()).unwrap();
        branch.append(&[mine_next(&previous, 0xbb)]).unwrap();
    }
    branch
}

/// What a sync of `ours` with a peer that follows `theirs` reports.
fn synced_with(ours: &mut HeaderChain, theirs: HeaderChain) -> HeaderSyncReport {
    let (listener, address) = listener();
    let server = thread::spawn(move || serving_peer(&listener, &theirs));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();
    let report = sync_headers(&mut connection, ours, TIMEOUT).unwrap();
    connection.shutdown().unwrap();
    server.join().unwrap();
    report
}

/// The network left our branch, twenty blocks deep, for one more than two messages long: the sync goes
/// over to it, and the blocks it left are no longer in the chain.
#[test]
fn passing_a_branch_with_more_work_takes_the_place_of_ours() {
    let mut ours = mined_chain(120);
    let theirs = branch_of(&ours, 100, MAX_HEADERS_PER_MESSAGE + 30);
    let abandoned = ours.tip_hash();

    let report = synced_with(&mut ours, theirs.clone());

    assert_eq!(report.reorganized_above, Some(100));
    assert_eq!(report.batch_count, 2);
    assert_eq!(report.appended_count, MAX_HEADERS_PER_MESSAGE + 30);
    assert_eq!(ours.tip_hash(), theirs.tip_hash());
    assert_eq!(ours.tip_height(), theirs.tip_height());
    assert_eq!(ours.height_of(&abandoned), None);
}

/// A shorter branch, and one as long: ours stays, the one that came first.
#[test]
fn breaking_a_branch_without_more_work_is_not_followed() {
    let ours = mined_chain(120);
    for branch_length in [5, 20] {
        let mut kept = ours.clone();
        let report = synced_with(&mut kept, branch_of(&ours, 100, branch_length));

        assert_eq!(report.reorganized_above, None);
        assert_eq!(report.appended_count, 0);
        assert_eq!(kept.tip_hash(), ours.tip_hash());
    }
}

/// A few blocks that were hard to find are worth more than many easy ones.
#[test]
fn derived_the_work_of_a_branch_is_not_its_length() {
    let chain = mined_chain(10);
    let two_hashes_each = chain.work_above(4);
    assert_eq!(two_hashes_each.hashes(), 12);
    assert_eq!(chain.work_above(10).hashes(), 0);
    assert!(ChainWork::of_target(0x1d00_ffff) > two_hashes_each);
}

/// A peer that gives the same full message of headers whatever it is asked.
fn repeating_peer(listener: &TcpListener, headers: &HeadersMessage) {
    let mut connection = PeerConnection::accept(listener, &settings(NETWORK)).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Responder, TIMEOUT).unwrap();
    loop {
        match connection.receive() {
            Ok(NetworkMessage::GetHeaders(_)) => {
                let same_again = NetworkMessage::Headers(headers.clone());
                connection.send(&same_again).unwrap();
            }
            Ok(other_message) => {
                answer_routine_message(&mut connection, other_message).unwrap();
            }
            Err(ConnectionError::PeerClosed) => return,
            Err(error) => panic!("repeating peer: {error}"),
        }
    }
}

/// A full message promises more: a peer that says the same again would keep us for ever.
#[test]
fn breaking_a_peer_that_repeats_its_headers_does_not_keep_the_sync() {
    let served_chain = mined_chain(MAX_HEADERS_PER_MESSAGE);
    let from_genesis = GetHeadersMessage {
        locator_version: 70_016,
        locator: BlockLocator::new(vec![NETWORK.genesis_header().block_hash()]).unwrap(),
        stop_hash: BlockHash::default(),
    };
    let headers = serve_headers(&served_chain, &from_genesis);
    let (listener, address) = listener();
    let server = thread::spawn(move || repeating_peer(&listener, &headers));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V2Encrypted).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));

    let refusal = sync_headers(&mut connection, &mut chain, TIMEOUT).unwrap_err();

    connection.shutdown().unwrap();
    server.join().unwrap();
    assert!(
        matches!(
            refusal,
            SessionError::NoHeaderProgress { tip_height: 2_000 }
        ),
        "{refusal:?}"
    );
}

#[test]
fn neutral_a_sync_already_at_the_tip_adds_nothing() {
    let served_chain = mined_chain(10);
    let (listener, address) = listener();
    let server = thread::spawn(move || serving_peer(&listener, &served_chain));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));
    sync_headers(&mut connection, &mut chain, TIMEOUT).unwrap();
    let second_report = sync_headers(&mut connection, &mut chain, TIMEOUT).unwrap();
    connection.shutdown().unwrap();
    server.join().unwrap();
    assert_eq!(
        (second_report.batch_count, second_report.appended_count),
        (1, 0)
    );
    assert_eq!(chain.tip_height(), 10);
}

/// The version of the peer of a test, whose chain has `start_height` blocks.
fn version_at(connection: &PeerConnection, start_height: i32) -> NetworkMessage {
    let address = connection.peer_address().unwrap();
    let mut version = local_client().version_message(address).unwrap();
    version.start_height = start_height;
    NetworkMessage::Version(version)
}

/// What a peer sends out of turn: its `verack`, a `ping` and a `getheaders` before its version. The
/// two questions are answered, and the handshake ends all the same.
#[test]
fn neutral_a_peer_that_speaks_before_its_version_is_answered() {
    let (listener, address) = listener();
    let early_peer = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings(NETWORK)).unwrap();
        let _our_version = connection.receive().unwrap();
        let locator = BlockLocator::new(vec![NETWORK.genesis_header().block_hash()]);
        let request = GetHeadersMessage {
            locator_version: 70_016,
            locator: locator.unwrap(),
            stop_hash: BlockHash::default(),
        };
        for early in [
            NetworkMessage::Verack,
            NetworkMessage::Ping(PingNonce(PING_NONCE)),
            NetworkMessage::GetHeaders(request),
            version_at(&connection, 5),
        ] {
            connection.send(&early).unwrap();
        }
        [(); 6].map(|()| connection.receive().unwrap())
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();

    let handshake = complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT);

    assert_eq!(handshake.unwrap().their_version.start_height, 5);
    let expected = [
        NetworkMessage::Pong(PingNonce(PING_NONCE)),
        NetworkMessage::Headers(HeadersMessage::new(Vec::new()).unwrap()),
        NetworkMessage::WtxidRelay,
        NetworkMessage::SendAddrV2,
        NetworkMessage::Verack,
        NetworkMessage::SendHeaders,
    ];
    assert_eq!(early_peer.join().unwrap(), expected);
}

/// A second version changes nothing of what the first one said, and is not answered.
#[test]
fn breaking_a_second_version_does_not_replace_the_first() {
    let (listener, address) = listener();
    let insistent_peer = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings(NETWORK)).unwrap();
        let _our_version = connection.receive().unwrap();
        for start_height in [5, 6] {
            let version = version_at(&connection, start_height);
            connection.send(&version).unwrap();
        }
        connection.send(&NetworkMessage::Verack).unwrap();
        [(); 4].map(|()| connection.receive().unwrap())
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    assert_eq!(connection.peer_address().unwrap(), address);
    assert_ne!(connection.local_address().unwrap(), address);

    let handshake = complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT);

    assert_eq!(handshake.unwrap().their_version.start_height, 5);
    let expected = [
        NetworkMessage::WtxidRelay,
        NetworkMessage::SendAddrV2,
        NetworkMessage::Verack,
        NetworkMessage::SendHeaders,
    ];
    assert_eq!(insistent_peer.join().unwrap(), expected);
}

/// Our handshake with a peer whose `version` announces `protocol_version`.
fn handshake_with_a_peer_of(protocol_version: i32) -> Result<PeerHandshake, SessionError> {
    let (listener, address) = listener();
    let peer = thread::spawn(move || {
        let mut connection = PeerConnection::accept(&listener, &settings(NETWORK)).unwrap();
        let mut version = local_client()
            .version_message(connection.peer_address().unwrap())
            .unwrap();
        version.protocol_version = protocol_version;
        let _their_version = connection.receive().unwrap();
        connection.send(&NetworkMessage::Version(version)).unwrap();
        // Refused, it finds the socket closed.
        let _sent = connection.send(&NetworkMessage::Verack);
        // It stays until we leave: gone before, it would cut the last messages of our handshake short.
        while connection.receive().is_ok() {}
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    let result = complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT);
    connection.shutdown().unwrap();
    peer.join().unwrap();
    result
}

#[test]
fn breaking_a_peer_with_a_protocol_older_than_nodes_accept_is_refused() {
    assert_eq!(
        handshake_with_a_peer_of(31_799).unwrap_err(),
        SessionError::PeerTooOld {
            protocol_version: 31_799,
            minimum: 31_800
        }
    );
    let oldest_accepted = handshake_with_a_peer_of(31_800).unwrap();
    assert_eq!(oldest_accepted.their_version.protocol_version, 31_800);
}

#[test]
fn breaking_a_v1_peer_of_another_network_is_refused_by_the_responder() {
    let (listener, address) = listener();
    let responder = thread::spawn(move || {
        let mut connection =
            PeerConnection::accept(&listener, &settings(Network::Testnet4)).unwrap();
        connection.receive()
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    let our_version = local_node.version_message(address).unwrap();
    connection
        .send(&NetworkMessage::Version(our_version))
        .unwrap();
    let result = responder.join().unwrap();
    assert_eq!(
        result,
        Err(ConnectionError::Transport(
            TransportError::V1PeerOnAnotherNetwork {
                received_magic: *NETWORK.magic().as_bytes()
            }
        ))
    );
}

#[test]
fn derived_our_version_announces_a_client_that_serves_nothing() {
    let local_node = local_client();
    let version = local_node
        .version_message(SocketAddr::from(([127, 0, 0, 1], 18_444)))
        .unwrap();
    assert_eq!(version.protocol_version, 70_016);
    assert_eq!(version.services.bits(), 0);
    assert!(!version.relay.wants_transactions());
    assert_eq!(version.receiver.port, 18_444);
    let other_nonce = local_node
        .version_message(SocketAddr::from(([127, 0, 0, 1], 18_444)))
        .unwrap()
        .nonce;
    assert_ne!(version.nonce, other_nonce, "a fresh nonce per connection");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now_seconds = i64::try_from(now.as_secs()).unwrap();
    assert!((0..60).contains(&(now_seconds - version.timestamp_seconds)));
}

/// A peer that sends nothing but messages to drop (here 1 000 pings with a wrong checksum) is
/// counted, not remembered: the log keeps the latest 16.
#[test]
fn breaking_a_flood_of_dropped_messages_is_counted_not_kept() {
    let (listener, address) = listener();
    let flooder = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let ping = NetworkMessage::Ping(PingNonce(1)).to_frame();
        let mut damaged = encode_v1_message(NETWORK, &ping).unwrap();
        let last_index = damaged.len() - 1;
        damaged[last_index] ^= 1;
        let mut flood = damaged.repeat(1_000);
        let genuine = NetworkMessage::Ping(PingNonce(2)).to_frame();
        flood.extend(encode_v1_message(NETWORK, &genuine).unwrap());
        stream.write_all(&flood).unwrap();
        stream
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let message = connection.receive().unwrap();
    let flooder_stream = flooder.join().unwrap();
    assert_eq!(message, NetworkMessage::Ping(PingNonce(2)));
    assert_eq!(connection.dropped_messages().count(), 1_000);
    assert_eq!(connection.dropped_messages().recent().len(), 16);
    drop(flooder_stream);
}

/// A hostile peer: it answers every `getheaders` with 2,000 new headers at the regtest minimum
/// difficulty, without end. Returns how many batches it served before the client left.
fn endless_low_work_peer(listener: &TcpListener) -> usize {
    let mut connection = PeerConnection::accept(listener, &settings(NETWORK)).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Responder, TIMEOUT).unwrap();
    let mut previous = NETWORK.genesis_header();
    let mut batch_count = 0;
    loop {
        match connection.receive() {
            Ok(NetworkMessage::GetHeaders(_)) => {
                let mut batch = Vec::with_capacity(MAX_HEADERS_PER_MESSAGE);
                for index in 0..MAX_HEADERS_PER_MESSAGE {
                    previous = mine_next(&previous, u8::try_from(index % 251).unwrap());
                    batch.push(previous);
                }
                let headers = HeadersMessage::new(batch).unwrap();
                if connection.send(&NetworkMessage::Headers(headers)).is_err() {
                    return batch_count;
                }
                batch_count += 1;
            }
            Ok(other_message) => {
                answer_routine_message(&mut connection, other_message).unwrap();
            }
            Err(_) => return batch_count,
        }
    }
}

#[test]
fn breaking_an_endless_low_work_chain_is_stopped_before_it_is_stored() {
    let limit = 10_000;
    let (listener, address) = listener();
    let hostile_peer = thread::spawn(move || endless_low_work_peer(&listener));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::with_budget(NETWORK, budget(limit));
    let result = sync_headers(&mut connection, &mut chain, TIMEOUT);
    connection.shutdown().unwrap();
    let batch_count = hostile_peer.join().unwrap();
    assert_eq!(
        result,
        Err(SessionError::HeaderChain(
            HeaderChainError::HeaderBudgetExceeded { limit }
        ))
    );
    assert_eq!(chain.stored_header_count(), limit);
    assert!(
        batch_count <= limit / MAX_HEADERS_PER_MESSAGE + 1,
        "{batch_count} batches"
    );
}

/// A script that commits to the witnesses of a block (BIP141): `OP_RETURN`, a 36-byte
/// push, the tag `aa21a9ed`, then the commitment.
fn commitment_script(commitment: &[u8; 32]) -> Vec<u8> {
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend_from_slice(commitment);
    script
}

/// A mined regtest block on the genesis whose only transaction, the coinbase, commits to
/// its witnesses with `reserved_value` (the witness root of a lone coinbase is zero).
fn segwit_block(reserved_value: [u8; 32]) -> Block {
    segwit_block_after(&NETWORK.genesis_header(), reserved_value)
}

fn segwit_block_after(previous: &BlockHeader, reserved_value: [u8; 32]) -> Block {
    let mut preimage = [0_u8; 32].to_vec();
    preimage.extend_from_slice(&reserved_value);
    let commitment = Hash256::double_sha256(&preimage);
    let coinbase = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: vec![0x01, 0x01],
            sequence: u32::MAX,
            witness: Witness::from_items(vec![reserved_value.to_vec()]),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: commitment_script(commitment.as_bytes()).into(),
        }],
        lock_time: 0,
    };
    let mut block = Block {
        header: mine_next(previous, 0),
        transactions: vec![coinbase],
    };
    block.header.merkle_root = block.compute_merkle_root().root();
    block.header = with_valid_proof_of_work(block.header);
    block
}

/// The same block with its coinbase witness altered after mining: same txid, same Merkle
/// root, same header hash, but witnesses that no longer match the commitment.
fn with_altered_witness(block: &Block) -> Block {
    let mut altered = block.clone();
    altered.transactions[0].inputs[0]
        .witness
        .edit(|items| items[0] = vec![1; 32]);
    altered
}

/// A peer that answers the handshake, then serves `block` to every `getdata`.
fn block_serving_peer(listener: &TcpListener, block: &Block) {
    answering_peer(listener, &[NetworkMessage::Block(Box::new(block.clone()))]);
}

/// A peer that answers the handshake, then `answers` to every `getdata`.
fn answering_peer(listener: &TcpListener, answers: &[NetworkMessage]) {
    peer_that_answers_each_request(listener, std::iter::repeat(answers));
}

/// A peer that answers the handshake, then its first `getdata` with the first of `answers`, and so on.
fn peer_that_answers_each_request<'answers>(
    listener: &TcpListener,
    mut answers: impl Iterator<Item = &'answers [NetworkMessage]>,
) {
    let mut connection = PeerConnection::accept(listener, &settings(NETWORK)).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Responder, TIMEOUT).unwrap();
    loop {
        match connection.receive() {
            Ok(NetworkMessage::GetData(_)) => {
                for answer in answers.next().unwrap_or_default() {
                    connection.send(answer).unwrap();
                }
            }
            Ok(other_message) => {
                answer_routine_message(&mut connection, other_message).unwrap();
            }
            Err(_) => return,
        }
    }
}

/// A block whose witness was altered after mining keeps its header hash and Merkle root; the
/// witness commitment catches it.
#[test]
fn breaking_a_block_whose_witness_was_altered_is_refused_as_mutated() {
    let honest_block = segwit_block([0; 32]);
    let block_hash: BlockHash = honest_block.block_hash();
    let altered_block = with_altered_witness(&honest_block);
    assert_eq!(altered_block.block_hash(), block_hash, "same header");
    let (listener, address) = listener();
    let server = thread::spawn(move || block_serving_peer(&listener, &altered_block));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let local_node = local_client();
    complete_handshake(&mut connection, &local_node, Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&[honest_block.header]).unwrap();
    let result = download_blocks(&mut connection, &chain, &[block_hash], TIMEOUT);
    connection.shutdown().unwrap();
    server.join().unwrap();
    assert_eq!(
        result.unwrap_err(),
        SessionError::WitnessCommitmentMismatch { block_hash }
    );
}

/// A commitment has its tag and its 32 bytes (BIP141): after it, an output that has only one of the two is an
/// output like another.
#[test]
fn neutral_an_output_that_only_looks_like_a_commitment_changes_nothing() {
    let one_byte_short = commitment_script(&[9; 32])[..37].to_vec();
    let long_without_the_tag = vec![0x51; 60];
    for script_pubkey in [one_byte_short, long_without_the_tag] {
        let mut block = segwit_block([0; 32]);
        block.transactions[0].outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: script_pubkey.into(),
        });
        block.header.merkle_root = block.compute_merkle_root().root();
        assert_eq!(
            check_block_matches_its_header(&block, block.block_hash(), Segwit::Active),
            Ok(())
        );
    }
}

/// What a download of `block` gives from a peer that answers `answers`.
fn download_from_a_peer_that_answers(
    block: &Block,
    answers: Vec<NetworkMessage>,
) -> Result<Vec<Block>, SessionError> {
    let (listener, address) = listener();
    let server = thread::spawn(move || answering_peer(&listener, &answers));
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&[block.header]).unwrap();
    let result = download_blocks(&mut connection, &chain, &[block.block_hash()], TIMEOUT);
    connection.shutdown().unwrap();
    server.join().unwrap();
    result
}

/// Another block, whole and valid, is not the one asked for: a peer could feed us an older one, or one
/// of a chain we do not follow.
#[test]
fn breaking_another_block_than_the_one_asked_for_is_refused() {
    let asked_for = segwit_block([0; 32]);
    let another = segwit_block([7; 32]);
    assert_eq!(
        check_block_matches_its_header(&another, another.block_hash(), Segwit::Active),
        Ok(())
    );

    let served = NetworkMessage::Block(Box::new(another.clone()));
    let refusal = download_from_a_peer_that_answers(&asked_for, vec![served]);

    assert_eq!(
        refusal,
        Err(SessionError::UnexpectedBlock {
            expected: asked_for.block_hash(),
            received: another.block_hash(),
        })
    );
}

fn not_found(block: &Block) -> NetworkMessage {
    let entry = InventoryEntry::witness_block(block.block_hash());
    NetworkMessage::NotFound(InventoryList::new(vec![entry]).unwrap())
}

/// A peer that does not have the block says so, and we do not wait for the timeout.
#[test]
fn breaking_a_block_that_the_peer_does_not_have_ends_the_download() {
    let asked_for = segwit_block([0; 32]);
    let refusal = download_from_a_peer_that_answers(&asked_for, vec![not_found(&asked_for)]);
    let block_hash = asked_for.block_hash();
    assert_eq!(refusal, Err(SessionError::BlockNotFound { block_hash }));
}

/// A `notfound` about another block says nothing of the one awaited.
#[test]
fn neutral_a_block_missing_that_nobody_asked_for_changes_nothing() {
    let asked_for = segwit_block([0; 32]);
    let answers = vec![
        not_found(&segwit_block([7; 32])),
        NetworkMessage::Block(Box::new(asked_for.clone())),
    ];
    assert_eq!(
        download_from_a_peer_that_answers(&asked_for, answers),
        Ok(vec![asked_for])
    );
}

/// Three blocks are asked for together. The peer is slow, or does not have the second: what still comes is not taken for
/// the next answer.
#[test]
fn derived_the_blocks_of_a_download_that_ended_are_not_taken_for_those_of_the_next() {
    let first = segwit_block([1; 32]);
    let second = segwit_block_after(&first.header, [2; 32]);
    let third = segwit_block_after(&second.header, [3; 32]);
    let mut chain = HeaderChain::new(NETWORK);
    chain
        .append(&[first.header, second.header, third.header])
        .unwrap();
    let block_message = |block: &Block| NetworkMessage::Block(Box::new(block.clone()));
    let all = [&first, &second, &third].map(Block::block_hash);
    let block_hash = second.block_hash();
    let expected = Expectation::Block;
    let slow = [
        vec![block_message(&first)],
        vec![
            block_message(&second),
            block_message(&third),
            block_message(&first),
        ],
    ];
    let without_the_second = [
        vec![
            block_message(&first),
            not_found(&second),
            block_message(&third),
        ],
        vec![block_message(&first)],
    ];
    for (answers, ended) in [
        (slow, SessionError::Timeout { expected }),
        (
            without_the_second,
            SessionError::BlockNotFound { block_hash },
        ),
    ] {
        let (listener, address) = listener();
        let server = thread::spawn(move || {
            peer_that_answers_each_request(&listener, answers.iter().map(Vec::as_slice));
        });
        let mut connection =
            PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext)
                .unwrap();
        complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();

        let short = Duration::from_millis(500);
        assert_eq!(
            download_blocks(&mut connection, &chain, &all, short),
            Err(ended.clone())
        );
        let next = download_blocks(&mut connection, &chain, &all[..1], TIMEOUT);
        assert_eq!(next, Ok(vec![first.clone()]), "{ended}");
        connection.shutdown().unwrap();
        server.join().unwrap();
    }
}

#[test]
fn neutral_an_honest_segwit_block_passes_the_header_check() {
    let honest_block = segwit_block([7; 32]);
    let block_hash = honest_block.block_hash();
    assert_eq!(
        check_block_matches_its_header(&honest_block, block_hash, Segwit::Active),
        Ok(())
    );
}

/// The header is honest and the transactions are others: they are never given for the block's.
#[test]
fn breaking_transactions_that_are_not_those_of_the_header_are_refused() {
    let honest_block = block_from_before_segwit();
    let block_hash = honest_block.block_hash();
    let refused = Err(SessionError::MerkleRootMismatch { block_hash });

    let mut another_payee = honest_block.clone();
    another_payee.transactions[0].outputs[0].script_pubkey = vec![0x51].into();
    assert_eq!(
        check_block_matches_its_header(&another_payee, block_hash, Segwit::NotYet),
        refused
    );
    let mut one_more = honest_block;
    one_more.transactions.push(one_more.transactions[0].clone());
    assert_eq!(
        check_block_matches_its_header(&one_more, block_hash, Segwit::NotYet),
        refused
    );
}

/// Three transactions, and the same with the last one repeated, have one Merkle root (CVE-2012-2459): a
/// node that took the second for the block would hold the honest one for invalid.
#[test]
fn breaking_a_repeated_last_transaction_is_refused_although_the_root_is_right() {
    let mut honest_block = block_from_before_segwit();
    for script in [vec![0x51], vec![0x52]] {
        let mut transaction = honest_block.transactions[0].clone();
        transaction.outputs[0].script_pubkey = script.into();
        honest_block.transactions.push(transaction);
    }
    honest_block.header.merkle_root = honest_block.compute_merkle_root().root();
    let block_hash = honest_block.block_hash();
    let mut repeated = honest_block.clone();
    repeated
        .transactions
        .push(honest_block.transactions[2].clone());

    assert_eq!(
        repeated.compute_merkle_root().root(),
        honest_block.header.merkle_root
    );
    assert_eq!(
        check_block_matches_its_header(&honest_block, block_hash, Segwit::NotYet),
        Ok(())
    );
    assert_eq!(
        check_block_matches_its_header(&repeated, block_hash, Segwit::NotYet),
        Err(SessionError::MerkleRootMismatch { block_hash })
    );
}

/// A block as miners made them from November 2016 to August 2017: the coinbase commits to witnesses,
/// the rules of segwit are not there yet, and nobody has a witness.
fn block_from_before_segwit() -> Block {
    let mut block = segwit_block([0; 32]);
    block.transactions[0].inputs[0].witness = Witness::default();
    block
}

/// Such blocks are most of nine months of the main network, and all are valid.
#[test]
fn neutral_a_commitment_from_before_segwit_binds_nobody() {
    let block = block_from_before_segwit();
    let block_hash = block.block_hash();

    let before = check_block_matches_its_header(&block, block_hash, Segwit::NotYet);

    assert_eq!(before, Ok(()));
}

/// The very same bytes, once segwit is there, are a block whose witnesses a peer took away.
#[test]
fn breaking_a_block_stripped_of_its_witnesses_is_refused_once_segwit_is_active() {
    let block = block_from_before_segwit();
    let block_hash = block.block_hash();

    let stripped = check_block_matches_its_header(&block, block_hash, Segwit::Active);

    assert_eq!(
        stripped,
        Err(SessionError::WitnessReservedValueInvalid { block_hash })
    );
}

/// Before segwit there is no witness at all: one was added by the peer, even one that matches.
#[test]
fn breaking_a_witness_before_segwit_is_refused() {
    let block = segwit_block([0; 32]);
    let block_hash = block.block_hash();

    let with_witness = check_block_matches_its_header(&block, block_hash, Segwit::NotYet);

    assert_eq!(
        with_witness,
        Err(SessionError::UnexpectedWitness { block_hash })
    );
}

/// Sixty-four bytes can be read as a transaction, or as the two hashes under a node of the Merkle
/// tree: a peer could hand the second for the first, and the root would be the one of the header.
#[test]
fn breaking_two_hashes_of_the_tree_given_as_a_transaction_are_refused() {
    let two_hashes = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::default(),
                output_index: 3,
            },
            script_sig: vec![0x51, 0x51],
            sequence: 5,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(6),
            script_pubkey: vec![0x51, 0x51].into(),
        }],
        lock_time: 7,
    };
    let encoded = two_hashes.encode(TransactionEncoding::WithoutWitness);
    let mut block = block_from_before_segwit();
    block.transactions = vec![two_hashes];
    block.header.merkle_root = block.compute_merkle_root().root();
    let block_hash = block.block_hash();

    assert_eq!(encoded.len(), 2 * 32);
    for segwit in [Segwit::NotYet, Segwit::Active] {
        assert_eq!(
            check_block_matches_its_header(&block, block_hash, segwit),
            Err(SessionError::MissingCoinbase { block_hash })
        );
    }
}

/// A block whose height we do not know cannot be judged: it is not even asked for.
#[test]
fn breaking_a_block_outside_our_headers_is_not_asked_for() {
    let (listener, address) = listener();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        received
    });
    let mut connection =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V1Plaintext).unwrap();
    let block_hash = segwit_block([0; 32]).block_hash();
    let chain = HeaderChain::new(NETWORK);

    let refusal = download_blocks(&mut connection, &chain, &[block_hash], TIMEOUT);

    connection.shutdown().unwrap();
    assert_eq!(refusal, Err(SessionError::BlockNotInChain { block_hash }));
    assert_eq!(peer.join().unwrap(), []);
}

/// Block 481,824 of the main network is the first one under segwit; the other networks have always had
/// it.
#[test]
fn derived_segwit_starts_at_its_height_on_the_main_network_alone() {
    assert_eq!(Segwit::at_height(Network::Mainnet, 0), Segwit::NotYet);
    assert_eq!(Segwit::at_height(Network::Mainnet, 481_823), Segwit::NotYet);
    assert_eq!(Segwit::at_height(Network::Mainnet, 481_824), Segwit::Active);
    for network in [Network::Testnet4, Network::Signet, Network::Regtest] {
        assert_eq!(Segwit::at_height(network, 0), Segwit::Active);
    }
}

#[test]
fn breaking_a_bad_reserved_value_or_a_witness_without_commitment_is_refused() {
    let mut short_reserved_value = segwit_block([0; 32]);
    short_reserved_value.transactions[0].inputs[0]
        .witness
        .edit(|items| items[0] = vec![0; 31]);
    let short_value_hash = short_reserved_value.block_hash();
    assert_eq!(
        check_block_matches_its_header(&short_reserved_value, short_value_hash, Segwit::Active),
        Err(SessionError::WitnessReservedValueInvalid {
            block_hash: short_value_hash
        })
    );
    let mut without_commitment = segwit_block([0; 32]);
    without_commitment.transactions[0].outputs[0].script_pubkey = vec![0x51].into();
    without_commitment.header.merkle_root = without_commitment.compute_merkle_root().root();
    without_commitment.header = with_valid_proof_of_work(without_commitment.header);
    let uncommitted_hash = without_commitment.block_hash();
    assert_eq!(
        check_block_matches_its_header(&without_commitment, uncommitted_hash, Segwit::Active),
        Err(SessionError::UnexpectedWitness {
            block_hash: uncommitted_hash
        })
    );
}

/// A peer that answers each question about headers with these messages, one after the other.
fn peer_that_answers_with(listener: &TcpListener, answers: &[Vec<BlockHeader>]) {
    let mut connection = PeerConnection::accept(listener, &settings(NETWORK)).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Responder, TIMEOUT).unwrap();
    while let Ok(message) = connection.receive() {
        if !matches!(message, NetworkMessage::GetHeaders(_)) {
            continue;
        }
        for headers in answers {
            let headers = HeadersMessage::new(headers.clone()).unwrap();
            connection.send(&NetworkMessage::Headers(headers)).unwrap();
        }
    }
}

fn client_of(address: SocketAddr) -> PeerConnection {
    let kind = TransportKind::V2Encrypted;
    let mut connection = PeerConnection::connect(address, &settings(NETWORK), kind).unwrap();
    complete_handshake(&mut connection, &local_client(), Role::Initiator, TIMEOUT).unwrap();
    connection
}

/// A block is found while the peer prepares its answer: it announces the block first, by a message of
/// headers too. Taken for the answer, it made the sync fail.
#[test]
fn breaking_a_block_announced_before_the_answer_is_not_the_answer() {
    let served = mined_chain(3);
    let headers: Vec<BlockHeader> = (1..=3)
        .map(|height| *served.header_at(height).unwrap())
        .collect();
    let answers = [vec![headers[2]], headers.clone()];
    let (listener, address) = listener();
    let peer = thread::spawn(move || peer_that_answers_with(&listener, &answers));

    let mut connection = client_of(address);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));
    let report = sync_headers(&mut connection, &mut chain, TIMEOUT).unwrap();

    assert_eq!((report.batch_count, report.appended_count), (1, 3));
    assert_eq!(chain.tip_hash(), served.tip_hash());
    // Whoever waits for blocks hears of it.
    let announced = wait_for_blocks(&mut connection, TIMEOUT).unwrap();
    assert_eq!(announced, [headers[2].block_hash()]);
    connection.shutdown().unwrap();
    peer.join().unwrap();
}

/// A peer that never says what follows our chain is left at the end of the time given.
#[test]
fn breaking_a_peer_that_only_announces_gives_no_answer() {
    let served = mined_chain(3);
    let unconnected = vec![*served.header_at(3).unwrap()];
    let (listener, address) = listener();
    let peer = thread::spawn(move || peer_that_answers_with(&listener, &[unconnected]));

    let mut connection = client_of(address);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));
    let refusal =
        sync_headers(&mut connection, &mut chain, Duration::from_millis(300)).unwrap_err();

    let expected = Expectation::Headers;
    assert!(
        matches!(refusal, SessionError::Timeout { expected: found } if found == expected),
        "{refusal}"
    );
    assert_eq!(chain.tip_height(), 0);
    connection.shutdown().unwrap();
    peer.join().unwrap();
}

/// A peer that receives `count` messages, and gives their nonces.
fn receives(count: usize) -> (SocketAddr, thread::JoinHandle<Vec<NetworkMessage>>) {
    let (listener, address) = listener();
    let receiver = thread::spawn(move || {
        let mut peer = PeerConnection::accept(&listener, &settings(NETWORK)).unwrap();
        (0..count).map(|_| peer.receive().unwrap()).collect()
    });
    (address, receiver)
}

/// Nothing leaves encrypted before the key of the peer is there. A program that sends and goes away was
/// told that all was well, and nothing had left.
#[test]
fn breaking_a_program_that_only_sends_is_heard() {
    let (address, receiver) = receives(3);
    let mut sender =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V2Encrypted).unwrap();
    let sent: Vec<NetworkMessage> = (1..=3)
        .map(|nonce| NetworkMessage::Ping(PingNonce(nonce)))
        .collect();
    for message in &sent {
        sender.send(message).unwrap();
    }
    sender.shutdown().unwrap();
    assert_eq!(receiver.join().unwrap(), sent);
}

/// Something listens and never says a word: what was sent cannot leave, and the sender knows it.
#[test]
fn breaking_messages_that_cannot_leave_are_told_at_the_end() {
    let (listener, address) = listener();
    let patience = Duration::from_millis(300);
    let short = ConnectionSettings::new(NETWORK, patience);
    let mut sender = PeerConnection::connect(address, &short, TransportKind::V2Encrypted).unwrap();
    sender.send(&NetworkMessage::Ping(PingNonce(1))).unwrap();
    let refusal = sender.flush().unwrap_err();
    assert!(
        matches!(refusal, ConnectionError::Socket { .. }),
        "{refusal}"
    );
    drop(listener);
}

/// What waits for the key is bounded: past some megabytes, sending waits too.
#[test]
fn derived_messages_that_wait_for_the_key_do_not_fill_the_memory() {
    let (address, receiver) = receives(12);
    let mut sender =
        PeerConnection::connect(address, &settings(NETWORK), TransportKind::V2Encrypted).unwrap();
    let headers = mined_chain(1);
    let many = vec![*headers.header_at(1).unwrap(); MAX_HEADERS_PER_MESSAGE];
    let large = NetworkMessage::Headers(HeadersMessage::new(many).unwrap());
    let mut most_waiting = 0;
    for _ in 0..12 {
        sender.send(&large).unwrap();
        most_waiting = most_waiting.max(sender.transport_mut().waiting_message_bytes());
    }
    sender.shutdown().unwrap();
    assert!(most_waiting <= 4 << 20, "{most_waiting}");
    assert_eq!(receiver.join().unwrap().len(), 12);
}

/// Two programs that each send three megabytes before they listen: neither took what the other said,
/// and both waited until their time was over.
#[test]
fn passing_two_ends_that_send_a_lot_at_once_hear_it_all() {
    const MESSAGES: u8 = 3;
    const MESSAGE_BYTES: usize = 1_000_000;
    let (listener, address) = listener();
    let settings = settings(NETWORK);
    let say_then_hear = |mut connection: PeerConnection| {
        for number in 0..MESSAGES {
            let command = CommandName::from_text("x-film").unwrap();
            let payload = vec![number; MESSAGE_BYTES];
            connection
                .send_frame(&MessageFrame { command, payload })
                .unwrap();
        }
        for number in 0..MESSAGES {
            let NetworkMessage::Unknown(frame) = connection.receive().unwrap() else {
                panic!("this name is ours");
            };
            assert!(
                frame.payload == vec![number; MESSAGE_BYTES],
                "message {number}"
            );
        }
    };
    thread::scope(|scope| {
        scope.spawn(|| say_then_hear(PeerConnection::accept(&listener, &settings).unwrap()));
        let caller = PeerConnection::connect(address, &settings, TransportKind::V2Encrypted);
        say_then_hear(caller.unwrap());
    });
}

/// Our chain has the genesis block alone. `count` headers that start at the second block, then the three first blocks, are what
/// the peer gives.
fn sync_after_headers_that_follow_an_unknown_block(
    count: usize,
) -> (Result<HeaderSyncReport, SessionError>, Vec<BlockHash>) {
    let served = mined_chain(1 + count);
    let headers: Vec<BlockHeader> = (1..=served.tip_height())
        .map(|height| *served.header_at(height).unwrap())
        .collect();
    let answers = [headers[1..].to_vec(), headers[..3].to_vec()];
    let (listener, address) = listener();
    let peer = thread::spawn(move || peer_that_answers_with(&listener, &answers));
    let mut connection = client_of(address);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(HEADER_BUDGET));

    let synced = sync_headers(&mut connection, &mut chain, TIMEOUT);
    let announced = wait_for_blocks(&mut connection, Duration::from_millis(300)).unwrap();

    connection.shutdown().unwrap();
    peer.join().unwrap();
    (synced, announced)
}

/// Nodes announce as many as eight blocks by their headers: they are news, and the answer is still to come.
#[test]
fn passing_eight_headers_that_follow_an_unknown_block_are_an_announcement() {
    let (synced, announced) = sync_after_headers_that_follow_an_unknown_block(8);

    let report = synced.unwrap();
    assert_eq!((report.batch_count, report.appended_count), (1, 3));
    assert_eq!(announced.len(), 8);
}

/// Nine are more than any announcement: the peer answered with headers that do not follow ours.
#[test]
fn breaking_nine_headers_that_follow_an_unknown_block_are_a_wrong_answer() {
    let (synced, _) = sync_after_headers_that_follow_an_unknown_block(9);

    let refusal = synced.unwrap_err();
    assert!(
        matches!(
            refusal,
            SessionError::HeaderChain(HeaderChainError::DoesNotExtendTip { height: 1, .. })
        ),
        "{refusal}"
    );
}

/// Of several outputs that look like a commitment, the last one is it (BIP141).
#[test]
fn derived_the_last_commitment_of_a_coinbase_is_the_one_that_counts() {
    let another_commitment = TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: commitment_script(&[9; 32]).into(),
    };
    for (place, is_last) in [(0, false), (1, true)] {
        let mut block = segwit_block([7; 32]);
        block.transactions[0]
            .outputs
            .insert(place, another_commitment.clone());
        block.header.merkle_root = block.compute_merkle_root().root();
        let block_hash = block.block_hash();

        let checked = check_block_matches_its_header(&block, block_hash, Segwit::Active);

        let expected = if is_last {
            Err(SessionError::WitnessCommitmentMismatch { block_hash })
        } else {
            Ok(())
        };
        assert_eq!(checked, expected, "at place {place}");
    }
}
