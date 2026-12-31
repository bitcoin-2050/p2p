// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The shortest way to a block: call a node, then ask it for the block by its hash. No header is needed.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bitcoin2050_primitives::{Block, BlockHash};

use crate::command::CommandName;
use crate::connection::{ConnectionError, ConnectionSettings, PeerConnection};
use crate::header_chain::BlockHeight;
use crate::message::addresses::{AddressMessage, GETADDR_COMMAND, GossipedAddress};
use crate::message::{MessageFrame, NetworkMessage, PingNonce};
use crate::network::{Network, Segwit};
use crate::session::{
    Expectation, LocalNode, SessionError, check_block_matches_its_header, complete_handshake,
    keep_announcements_of, news_in, receive_unanswered, request_block, within_deadline,
};
use crate::transport::TransportKind;
use crate::v2_transport::Role;

/// The opcodes that push the numbers 1 to 16, `OP_1` to `OP_16`.
const FIRST_NUMBER_OPCODE: u8 = 0x51;
const LAST_NUMBER_OPCODE: u8 = 0x60;
/// The longest push read as a height: three bytes are enough until block 8,388,607, past the year 2150. The
/// first miners pushed four, which were no height.
const LONGEST_HEIGHT_PUSH_BYTES: usize = 3;

/// Calls the node at `address` and says hello as `local_node`: the connection is ready for requests, and
/// [`PeerConnection::peer_version`] gives what the node said of itself.
///
/// The connection is encrypted (BIP324) when the node knows how. One that does not hangs up, and is called again
/// in the older protocol, as nodes do. Each step takes `patience` at most.
///
/// # Errors
///
/// [`SessionError::Connection`] when nothing answers at `address`, [`SessionError::Timeout`] when what answers does
/// not say hello, which is what a node of another network does, or [`SessionError::PeerTooOld`].
pub fn call_node(
    address: SocketAddr,
    network: Network,
    local_node: &LocalNode,
    patience: Duration,
) -> Result<PeerConnection, SessionError> {
    let settings = ConnectionSettings::new(network, patience);
    let mut encrypted = PeerConnection::connect(address, &settings, TransportKind::V2Encrypted)?;
    let greeted = complete_handshake(&mut encrypted, local_node, Role::Initiator, patience);
    let knows_only_the_older = match &greeted {
        Ok(_) => return Ok(encrypted),
        Err(error) => encrypted.session_id().is_none() && has_hung_up(error),
    };
    if !knows_only_the_older {
        greeted?;
    }
    let mut plain = PeerConnection::connect(address, &settings, TransportKind::V1Plaintext)?;
    complete_handshake(&mut plain, local_node, Role::Initiator, patience)?;
    Ok(plain)
}

/// Whether the peer closed the connection, which some systems report as an error of the socket.
fn has_hung_up(error: &SessionError) -> bool {
    let SessionError::Connection(connection_error) = error else {
        return false;
    };
    match connection_error {
        ConnectionError::PeerClosed => true,
        ConnectionError::Socket { kind, .. } => matches!(
            kind,
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
        ),
        ConnectionError::Transport(_)
        | ConnectionError::Message { .. }
        | ConnectionError::Secrets(_)
        | ConnectionError::DeadlinePassed => false,
    }
}

/// Asks for the block `block_hash`, and checks that what comes is that block, with all its transactions and
/// their witnesses.
///
/// The block is the one of this hash: whether it is in the chain with the most work, and valid, is for you to
/// know.
///
/// The connection is still good after a [`SessionError::Timeout`]: ask for the same block again, or for another one. The
/// one that comes too late is known, and dropped.
///
/// # Errors
///
/// [`SessionError::BlockNotFound`] when the node says that it does not have the block, [`SessionError::Timeout`]
/// when it says nothing for `patience`, which is what most nodes do then, or the errors of
/// [`check_block_matches_its_header`].
pub fn fetch_block(
    connection: &mut PeerConnection,
    block_hash: BlockHash,
    patience: Duration,
) -> Result<Block, SessionError> {
    let block = request_block(connection, block_hash, patience)?;
    let segwit = segwit_rules_of(&block, connection.network());
    check_block_matches_its_header(&block, block_hash, segwit)?;
    Ok(block)
}

/// Asks the node whether it is still there, and gives the time that its answer took. A node that is frozen, or
/// behind a cable that was cut, does not close the connection: only a question tells.
///
/// The blocks announced meanwhile are not lost: [`wait_for_blocks`] gives them.
///
/// # Errors
///
/// [`SessionError::Timeout`] when nothing answers for `patience`, [`SessionError::Connection`] when the connection
/// is lost.
pub fn ping(connection: &mut PeerConnection, patience: Duration) -> Result<Duration, SessionError> {
    let mut nonce_bytes = [0; size_of::<u64>()];
    getrandom::fill(&mut nonce_bytes).map_err(|_| SessionError::RandomSourceFailed)?;
    let nonce = PingNonce(u64::from_le_bytes(nonce_bytes));
    let asked_at = Instant::now();
    within_deadline(connection, patience, Expectation::Pong, |peer| {
        peer.send(&NetworkMessage::Ping(nonce))?;
        loop {
            let message = receive_unanswered(peer)?;
            if message == NetworkMessage::Pong(nonce) {
                return Ok(asked_at.elapsed());
            }
            keep_announcements_of(peer, &message);
        }
    })
}

/// Waits until the node announces new blocks, and gives their hashes, the oldest first. The list is empty when
/// `patience` passes without any: wait again. Those announced since the last call, while a block or an answer was
/// waited for, are given at once.
///
/// Meanwhile it answers what a node expects of any peer. A connection that nobody listens to is closed by the node
/// after twenty minutes.
///
/// # Errors
///
/// [`SessionError::Connection`] when the connection is lost.
pub fn wait_for_blocks(
    connection: &mut PeerConnection,
    patience: Duration,
) -> Result<Vec<BlockHash>, SessionError> {
    let already_announced = connection.take_announced_blocks();
    if !already_announced.is_empty() {
        return Ok(already_announced);
    }
    let announced = within_deadline(connection, patience, Expectation::Block, |peer| {
        loop {
            let message = receive_unanswered(peer)?;
            let block_hashes = news_in(peer, &message);
            if !block_hashes.is_empty() {
                return Ok(block_hashes);
            }
        }
    });
    match announced {
        Err(SessionError::Timeout { .. }) => Ok(Vec::new()),
        announced_or_lost => announced_or_lost,
    }
}

/// Asks the node for the addresses of others that it knows: a thousand at most, seen lately or not. A node answers once
/// for a connection, and to those who call it only. The list is empty when it gives none for `patience`. One that gives a
/// single address is waited for until then too: nodes say their own that way, before their answer.
///
/// Anyone can write anything in it. An address is worth something once a node has answered there.
///
/// # Errors
///
/// [`SessionError::Addresses`] for a list that cannot be read, [`SessionError::Connection`] when the connection is lost.
pub fn ask_for_addresses(
    connection: &mut PeerConnection,
    patience: Duration,
) -> Result<Vec<GossipedAddress>, SessionError> {
    let request = NetworkMessage::Unknown(MessageFrame {
        command: CommandName::from_known_text(GETADDR_COMMAND),
        payload: Vec::new(),
    });
    let mut known = Vec::new();
    let answered = within_deadline(connection, patience, Expectation::Addresses, |peer| {
        peer.send(&request)?;
        loop {
            let message = receive_unanswered(peer)?;
            keep_announcements_of(peer, &message);
            let NetworkMessage::Unknown(frame) = &message else {
                continue;
            };
            let Some(list) = AddressMessage::of_frame(frame).map_err(SessionError::Addresses)?
            else {
                continue;
            };
            known.extend(list.into_addresses());
            // A node says its own address too, alone, as soon as it is called: that is not the answer yet.
            if known.len() > 1 {
                return Ok(());
            }
        }
    });
    match answered {
        Ok(()) | Err(SessionError::Timeout { .. }) => Ok(known),
        Err(error) => Err(error),
    }
}

/// Whether the rules of segwit hold for `block`, by the height that its coinbase says (BIP34). The coinbase cannot
/// lie: its hash leads to the hash of the block, which was asked for. Blocks older than that rule are older than
/// segwit too.
fn segwit_rules_of(block: &Block, network: Network) -> Segwit {
    Segwit::at_height(network, coinbase_height(block).unwrap_or(0))
}

/// The number that the script of the coinbase starts with.
fn coinbase_height(block: &Block) -> Option<BlockHeight> {
    let script = &block.transactions.first()?.inputs.first()?.script_sig;
    let (&first_byte, following_bytes) = script.split_first()?;
    if (FIRST_NUMBER_OPCODE..=LAST_NUMBER_OPCODE).contains(&first_byte) {
        return Some(BlockHeight::from(first_byte - FIRST_NUMBER_OPCODE + 1));
    }
    let pushed_size = usize::from(first_byte);
    if pushed_size > LONGEST_HEIGHT_PUSH_BYTES {
        return None;
    }
    let little_endian = following_bytes.get(..pushed_size)?;
    let height = little_endian.iter().rev().fold(0, |height, &byte| {
        height << u8::BITS | BlockHeight::from(byte)
    });
    Some(height)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        BlockHeader, MerkleRoot, OutPoint, Transaction, TransactionInput, Witness,
    };

    use super::*;

    fn block_whose_coinbase_starts_with(script_sig: &[u8]) -> Block {
        let coinbase = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint::NULL,
                script_sig: script_sig.to_vec(),
                sequence: u32::MAX,
                witness: Witness::default(),
            }],
            outputs: Vec::new(),
            lock_time: 0,
        };
        Block {
            header: BlockHeader {
                version: 1,
                previous_block_hash: BlockHash::default(),
                merkle_root: MerkleRoot::default(),
                time: 0,
                bits: 0,
                nonce: 0,
            },
            transactions: vec![coinbase],
        }
    }

    /// The coinbases of blocks 227,931, 481,824 and 840,000 of the main network, then the short forms of regtest.
    #[test]
    fn passing_the_height_is_read_from_the_coinbase() {
        let cases: [(&[u8], u32); 5] = [
            (&[0x03, 0x5b, 0x7a, 0x03, 0xff], 227_931),
            (&[0x03, 0x20, 0x5a, 0x07], 481_824),
            (&[0x03, 0x40, 0xd1, 0x0c, 0x04], 840_000),
            (&[0x51, 0x00], 1),
            (&[0x60], 16),
        ];
        for (script_sig, height) in cases {
            let block = block_whose_coinbase_starts_with(script_sig);
            assert_eq!(coinbase_height(&block), Some(height), "{script_sig:02x?}");
        }
    }

    /// The first block of the main network starts with a push of four bytes, its `nBits`, and those that follow with
    /// what their miner liked.
    #[test]
    fn neutral_a_coinbase_from_before_the_rule_gives_no_witness_to_look_for() {
        let first_block = [0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04];
        for script_sig in [&first_block[..], &[0x03, 0xff], &[], &[0x4c, 0x01]] {
            let block = block_whose_coinbase_starts_with(script_sig);
            assert_eq!(coinbase_height(&block), None, "{script_sig:02x?}");
            assert_eq!(segwit_rules_of(&block, Network::Mainnet), Segwit::NotYet);
        }
    }

    #[test]
    fn derived_the_rules_change_at_the_height_of_segwit() {
        let last_before = block_whose_coinbase_starts_with(&[0x03, 0x1f, 0x5a, 0x07]);
        let first_after = block_whose_coinbase_starts_with(&[0x03, 0x20, 0x5a, 0x07]);

        assert_eq!(
            segwit_rules_of(&last_before, Network::Mainnet),
            Segwit::NotYet
        );
        assert_eq!(
            segwit_rules_of(&first_after, Network::Mainnet),
            Segwit::Active
        );
    }
}
