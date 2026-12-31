// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What we do with a peer: the version handshake, header sync and block download, while
//! answering what an ordinary peer must answer (`ping`, `getheaders`).
//!
//! The order of the handshake is the network's: `wtxidrelay` and `sendaddrv2` before `verack`,
//! `sendheaders` after it.

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, Hash256, Transaction};

use crate::connection::{ConnectionError, PeerConnection};
use crate::constants::{MAX_HEADERS_PER_MESSAGE, MIN_PEER_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::header_chain::{BlockHeight, HeaderChain, HeaderChainError};
use crate::message::addresses::AddressMessageError;
use crate::message::{
    GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryKind, InventoryList, MessageError,
    NetworkMessage, PeerAddress, RelayField, ServiceFlags, UserAgent, VersionMessage,
};
use crate::network::Segwit;
use crate::v2_transport::Role;

/// Blocks asked for in one `getdata`: the network's limit of blocks in flight from one peer.
const MAX_BLOCKS_PER_REQUEST: usize = 16;

/// A century: whoever waits longer waits without end, and an `Instant` does not count up to `Duration::MAX`.
const LONGEST_WAIT: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// What we were waiting for when time ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expectation {
    /// The peer's `version` and `verack`.
    Handshake,
    /// A `headers` message.
    Headers,
    /// A `block` message.
    Block,
    /// The answer to a `ping`.
    Pong,
    /// The addresses of other nodes, after a `getaddr`.
    Addresses,
}

impl fmt::Display for Expectation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Expectation::Handshake => {
                "the peer did not say hello in time: it may be of another network"
            }
            Expectation::Headers => "the headers did not come in time",
            Expectation::Block => "the block did not come in time: the peer may not have it",
            Expectation::Pong => "the peer did not answer in time",
            Expectation::Addresses => "the peer gave no address in time",
        })
    }
}

/// Why a session with a peer failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The connection failed.
    Connection(ConnectionError),
    /// The peer speaks a protocol older than nodes accept.
    PeerTooOld {
        /// The version it announced.
        protocol_version: i32,
        /// The oldest accepted.
        minimum: i32,
    },
    /// A received header does not fit the chain.
    HeaderChain(HeaderChainError),
    /// A message we built is refused by its own bounds (a bug of ours).
    OwnMessage(MessageError),
    /// A full `headers` message added nothing: the peer repeats itself.
    NoHeaderProgress {
        /// Our tip height when it happened.
        tip_height: u32,
    },
    /// The peer does not have a block we asked for.
    BlockNotFound {
        /// The block asked for.
        block_hash: BlockHash,
    },
    /// The peer sent another block than the one expected next.
    UnexpectedBlock {
        /// The block expected.
        expected: BlockHash,
        /// The block received.
        received: BlockHash,
    },
    /// The hash of a block asked for is not in the chain of headers given with it.
    BlockNotInChain {
        /// The block asked for.
        block_hash: BlockHash,
    },
    /// The first transaction of a block is not a coinbase. No valid block is so, and two hashes of a
    /// Merkle tree can be read as a transaction: the transactions may not be those of the header.
    MissingCoinbase {
        /// The block at fault.
        block_hash: BlockHash,
    },
    /// A block's transactions do not hash to its header's Merkle root, or the tree is
    /// mutated (CVE-2012-2459).
    MerkleRootMismatch {
        /// The block at fault.
        block_hash: BlockHash,
    },
    /// The coinbase's witness reserved value is not a single 32-byte item (nodes:
    /// `bad-witness-nonce-size`).
    WitnessReservedValueInvalid {
        /// The block at fault.
        block_hash: BlockHash,
    },
    /// The witnesses do not hash to the coinbase's commitment (nodes:
    /// `bad-witness-merkle-match`): altered after mining.
    WitnessCommitmentMismatch {
        /// The block at fault.
        block_hash: BlockHash,
    },
    /// A transaction carries a witness in a block without commitment (nodes:
    /// `unexpected-witness`).
    UnexpectedWitness {
        /// The block at fault.
        block_hash: BlockHash,
    },
    /// The peer sent nothing awaited before the deadline.
    Timeout {
        /// What we were waiting for.
        expected: Expectation,
    },
    /// The operating system gave no random nonce.
    RandomSourceFailed,
    /// The peer sent a list of addresses that cannot be read.
    Addresses(AddressMessageError),
}

impl fmt::Display for SessionError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per variant, each its message: splitting the match would scatter them"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Connection(connection_error) => write!(formatter, "{connection_error}"),
            SessionError::PeerTooOld {
                protocol_version,
                minimum,
            } => write!(
                formatter,
                "peer speaks protocol {protocol_version}, older than {minimum}"
            ),
            SessionError::HeaderChain(chain_error) => write!(formatter, "{chain_error}"),
            SessionError::OwnMessage(message_error) => {
                write!(formatter, "our own message is invalid: {message_error}")
            }
            SessionError::NoHeaderProgress { tip_height } => write!(
                formatter,
                "a full headers message added nothing at height {tip_height}"
            ),
            SessionError::BlockNotFound { block_hash } => {
                write!(formatter, "the peer does not have block {block_hash}")
            }
            SessionError::UnexpectedBlock { expected, received } => {
                write!(formatter, "expected block {expected}, received {received}")
            }
            SessionError::BlockNotInChain { block_hash } => {
                write!(
                    formatter,
                    "block {block_hash} is not in our chain of headers"
                )
            }
            SessionError::MissingCoinbase { block_hash } => {
                write!(
                    formatter,
                    "block {block_hash} does not start with a coinbase"
                )
            }
            SessionError::MerkleRootMismatch { block_hash } => {
                write!(
                    formatter,
                    "block {block_hash} does not match its Merkle root"
                )
            }
            SessionError::WitnessReservedValueInvalid { block_hash } => write!(
                formatter,
                "block {block_hash}: the coinbase witness is not one 32-byte item"
            ),
            SessionError::WitnessCommitmentMismatch { block_hash } => write!(
                formatter,
                "block {block_hash}: the witnesses do not match the coinbase commitment"
            ),
            SessionError::UnexpectedWitness { block_hash } => write!(
                formatter,
                "block {block_hash}: a witness in a block without commitment"
            ),
            SessionError::Timeout { expected } => {
                write!(formatter, "{expected}")
            }
            SessionError::RandomSourceFailed => {
                formatter.write_str("the operating system gave no random nonce")
            }
            SessionError::Addresses(address_error) => {
                write!(formatter, "the addresses of other nodes: {address_error}")
            }
        }
    }
}

impl Error for SessionError {}

impl From<ConnectionError> for SessionError {
    fn from(connection_error: ConnectionError) -> Self {
        SessionError::Connection(connection_error)
    }
}

impl From<HeaderChainError> for SessionError {
    fn from(chain_error: HeaderChainError) -> Self {
        SessionError::HeaderChain(chain_error)
    }
}

/// How we present ourselves in `version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNode {
    /// Our user agent.
    pub user_agent: UserAgent,
    /// The services we offer.
    pub services: ServiceFlags,
    /// The height of our best chain.
    pub start_height: i32,
    /// Whether we want transactions announced.
    pub relay: RelayField,
}

impl LocalNode {
    /// A client that serves nothing, wants no transactions, and calls itself `user_agent`
    /// (`/name:version/`, BIP14).
    #[must_use]
    pub fn client(user_agent: UserAgent) -> LocalNode {
        LocalNode {
            user_agent,
            services: ServiceFlags::NONE,
            start_height: 0,
            relay: RelayField::Present(0),
        }
    }

    /// Our `version` for a peer at `peer_address`, with a fresh random nonce.
    ///
    /// # Errors
    ///
    /// [`SessionError::RandomSourceFailed`].
    pub fn version_message(
        &self,
        peer_address: SocketAddr,
    ) -> Result<VersionMessage, SessionError> {
        let mut nonce_bytes = [0_u8; 8];
        getrandom::fill(&mut nonce_bytes).map_err(|_| SessionError::RandomSourceFailed)?;
        Ok(VersionMessage {
            protocol_version: PROTOCOL_VERSION,
            services: self.services,
            timestamp_seconds: unix_time_seconds(),
            receiver: PeerAddress::from_socket_address(peer_address, ServiceFlags::NONE),
            sender: PeerAddress::UNSPECIFIED,
            nonce: u64::from_le_bytes(nonce_bytes),
            user_agent: self.user_agent.clone(),
            start_height: self.start_height,
            relay: self.relay,
        })
    }
}

/// Seconds since the Unix epoch; zero if the clock is before it.
fn unix_time_seconds() -> i64 {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX)
}

/// What the handshake taught us about the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerHandshake {
    /// The peer's `version`.
    pub their_version: VersionMessage,
    /// The peer asked for wtxid relay (BIP339).
    pub has_wtxid_relay: bool,
    /// The peer asked for `addrv2` (BIP155).
    pub has_addr_v2: bool,
}

/// What the handshake has seen so far.
#[derive(Debug, Default)]
struct HandshakeProgress {
    their_version: Option<VersionMessage>,
    has_verack: bool,
    has_wtxid_relay: bool,
    has_addr_v2: bool,
}

/// Exchanges `version` and `verack`. The initiator speaks first; the responder answers the
/// peer's `version` with its own. Ends by sending `sendheaders`. Every read and write ends
/// before `timeout`.
///
/// # Errors
///
/// [`SessionError::PeerTooOld`], [`SessionError::Timeout`] after `timeout`, or a
/// connection failure.
pub fn complete_handshake(
    connection: &mut PeerConnection,
    local_node: &LocalNode,
    role: Role,
    timeout: Duration,
) -> Result<PeerHandshake, SessionError> {
    let our_version = local_node.version_message(connection.peer_address()?)?;
    within_deadline(connection, timeout, Expectation::Handshake, |connection| {
        run_handshake(connection, role, &our_version)
    })
}

fn run_handshake(
    connection: &mut PeerConnection,
    role: Role,
    our_version: &VersionMessage,
) -> Result<PeerHandshake, SessionError> {
    if role == Role::Initiator {
        connection.send(&NetworkMessage::Version(our_version.clone()))?;
    }
    let mut progress = HandshakeProgress::default();
    loop {
        let message = receive_unanswered(connection)?;
        handle_handshake_message(connection, message, &mut progress, role, our_version)?;
        if !progress.has_verack {
            continue;
        }
        let Some(their_version) = progress.their_version.take() else {
            continue;
        };
        connection.send(&NetworkMessage::SendHeaders)?;
        connection.set_peer_version(their_version.clone());
        return Ok(PeerHandshake {
            their_version,
            has_wtxid_relay: progress.has_wtxid_relay,
            has_addr_v2: progress.has_addr_v2,
        });
    }
}

/// The end of a wait of `timeout` that starts now, or `earlier` when it comes first.
fn deadline_after(timeout: Duration, earlier: Option<Instant>) -> Option<Instant> {
    let end_of_wait = Instant::now().checked_add(timeout.min(LONGEST_WAIT));
    match (end_of_wait, earlier) {
        (Some(end_of_wait), Some(earlier)) => Some(end_of_wait.min(earlier)),
        (end_of_wait, earlier) => end_of_wait.or(earlier),
    }
}

/// Runs `body` with every read and write of `connection` bounded by `timeout`, and by the deadline that the connection has
/// already, which it finds again afterwards. Either one passing is a [`SessionError::Timeout`].
pub(crate) fn within_deadline<Output>(
    connection: &mut PeerConnection,
    timeout: Duration,
    expected: Expectation,
    body: impl FnOnce(&mut PeerConnection) -> Result<Output, SessionError>,
) -> Result<Output, SessionError> {
    let deadline_of_the_caller = connection.deadline();
    connection.set_deadline(deadline_after(timeout, deadline_of_the_caller));
    let result = body(connection);
    connection.set_deadline(deadline_of_the_caller);
    match result {
        Err(SessionError::Connection(ConnectionError::DeadlinePassed)) => {
            Err(SessionError::Timeout { expected })
        }
        other_result => other_result,
    }
}

fn handle_handshake_message(
    connection: &mut PeerConnection,
    message: NetworkMessage,
    progress: &mut HandshakeProgress,
    role: Role,
    our_version: &VersionMessage,
) -> Result<(), SessionError> {
    match message {
        NetworkMessage::Version(their_version) => {
            if progress.their_version.is_some() {
                return Ok(());
            }
            if their_version.protocol_version < MIN_PEER_PROTOCOL_VERSION {
                return Err(SessionError::PeerTooOld {
                    protocol_version: their_version.protocol_version,
                    minimum: MIN_PEER_PROTOCOL_VERSION,
                });
            }
            if role == Role::Responder {
                connection.send(&NetworkMessage::Version(our_version.clone()))?;
            }
            connection.send(&NetworkMessage::WtxidRelay)?;
            connection.send(&NetworkMessage::SendAddrV2)?;
            connection.send(&NetworkMessage::Verack)?;
            progress.their_version = Some(their_version);
        }
        NetworkMessage::Verack => progress.has_verack = true,
        NetworkMessage::WtxidRelay => progress.has_wtxid_relay = true,
        NetworkMessage::SendAddrV2 => progress.has_addr_v2 = true,
        // Ignored before the handshake ends, as nodes ignore what they do not expect; `ping` and
        // `getheaders` are still answered.
        NetworkMessage::Ping(_)
        | NetworkMessage::Pong(_)
        | NetworkMessage::SendHeaders
        | NetworkMessage::FeeFilter(_)
        | NetworkMessage::SendCompact(_)
        | NetworkMessage::GetHeaders(_)
        | NetworkMessage::GetBlocks(_)
        | NetworkMessage::Headers(_)
        | NetworkMessage::GetData(_)
        | NetworkMessage::Inventory(_)
        | NetworkMessage::NotFound(_)
        | NetworkMessage::Block(_)
        | NetworkMessage::Unknown(_) => {
            let _unanswered = answer_routine_message(connection, message)?;
        }
    }
    Ok(())
}

/// Answers what an ordinary peer must answer, and hands back any other message.
///
/// - `ping`: `pong` with the same nonce (BIP31); nodes disconnect a peer that does not answer
///   within 20 minutes.
/// - `getheaders`: an empty `headers`. A client serves nothing (`ServiceFlags::NONE`), and an
///   empty answer tells the peer so without leaving it waiting, as nodes do when their chain
///   has too little work.
///
/// # Errors
///
/// A connection failure while answering.
pub fn answer_routine_message(
    connection: &mut PeerConnection,
    message: NetworkMessage,
) -> Result<Option<NetworkMessage>, SessionError> {
    match message {
        NetworkMessage::Ping(nonce) => {
            connection.send(&NetworkMessage::Pong(nonce))?;
            Ok(None)
        }
        NetworkMessage::GetHeaders(_) => {
            let no_headers = HeadersMessage::new(Vec::new()).map_err(SessionError::OwnMessage)?;
            connection.send(&NetworkMessage::Headers(no_headers))?;
            Ok(None)
        }
        NetworkMessage::Version(_)
        | NetworkMessage::Verack
        | NetworkMessage::Pong(_)
        | NetworkMessage::SendHeaders
        | NetworkMessage::SendAddrV2
        | NetworkMessage::WtxidRelay
        | NetworkMessage::FeeFilter(_)
        | NetworkMessage::SendCompact(_)
        | NetworkMessage::GetBlocks(_)
        | NetworkMessage::Headers(_)
        | NetworkMessage::GetData(_)
        | NetworkMessage::Inventory(_)
        | NetworkMessage::NotFound(_)
        | NetworkMessage::Block(_)
        | NetworkMessage::Unknown(_) => Ok(Some(message)),
    }
}

/// The next message that is not answered by [`answer_routine_message`]; the deadline of
/// the connection bounds the wait.
pub(crate) fn receive_unanswered(
    connection: &mut PeerConnection,
) -> Result<NetworkMessage, SessionError> {
    loop {
        let message = connection.receive()?;
        if let Some(unanswered) = answer_routine_message(connection, message)? {
            return Ok(unanswered);
        }
    }
}

/// Answers routine messages for `duration`, so that the peer's own timers (its `ping` right
/// after the handshake) run against us. Returns how many other messages arrived; they are not
/// kept, so a talkative peer cannot grow our memory.
///
/// # Errors
///
/// A connection failure other than the end of `duration`.
pub fn stay_connected_for(
    connection: &mut PeerConnection,
    duration: Duration,
) -> Result<usize, SessionError> {
    let mut other_message_count: usize = 0;
    let result = within_deadline(
        connection,
        duration,
        Expectation::Handshake,
        |connection| -> Result<(), SessionError> {
            loop {
                receive_unanswered(connection)?;
                other_message_count = other_message_count.saturating_add(1);
            }
        },
    );
    match result {
        Ok(()) | Err(SessionError::Timeout { .. }) => Ok(other_message_count),
        Err(error) => Err(error),
    }
}

/// What a header sync did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct HeaderSyncReport {
    /// `headers` messages received.
    pub batch_count: usize,
    /// Headers appended to the chain, those of a branch that was not kept left out.
    pub appended_count: usize,
    /// The height of the last block both branches share, when the peer's had more work than ours and took
    /// its place: the blocks above it are no longer in the chain.
    pub reorganized_above: Option<BlockHeight>,
}

/// Asks for headers after our tip until the peer sends a message that is not full. The chain's
/// budget bounds what an endless peer can make us store.
///
/// When the peer follows another branch, its headers are kept apart until the last one. The branch takes the
/// place of ours if it has more work, and is forgotten otherwise.
///
/// # Errors
///
/// [`SessionError::HeaderChain`] for a header that does not chain, lacks proof of work,
/// is too old, or exceeds the chain's budget; [`SessionError::NoHeaderProgress`];
/// [`SessionError::Timeout`] if a batch, request included, takes longer than
/// `batch_timeout`; or a connection failure.
pub fn sync_headers(
    connection: &mut PeerConnection,
    chain: &mut HeaderChain,
    batch_timeout: Duration,
) -> Result<HeaderSyncReport, SessionError> {
    let mut report = HeaderSyncReport::default();
    let mut other_branch: Option<OtherBranch> = None;
    loop {
        let followed = other_branch
            .as_ref()
            .map_or(&*chain, |branch| &branch.chain);
        let request = GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: followed.locator()?,
            stop_hash: BlockHash::default(),
        };
        let headers = request_headers(connection, request, followed, batch_timeout)?;
        let received_count = headers.headers().len();
        if other_branch.is_none() {
            other_branch = chain.branch_for(headers.headers()).map(OtherBranch::new);
        }
        let extended = other_branch
            .as_mut()
            .map_or(&mut *chain, |branch| &mut branch.chain);
        let outcome = extended.append(headers.headers())?;
        report.batch_count = report.batch_count.saturating_add(1);
        report.appended_count = report.appended_count.saturating_add(outcome.appended_count);
        if received_count < MAX_HEADERS_PER_MESSAGE {
            break;
        }
        if outcome.appended_count == 0 {
            return Err(SessionError::NoHeaderProgress {
                tip_height: extended.tip_height(),
            });
        }
    }
    if let Some(branch) = other_branch {
        if branch.has_more_work_than(chain) {
            report.reorganized_above = Some(branch.fork_height);
            *chain = branch.chain;
        } else {
            report.appended_count = 0;
        }
    }
    Ok(report)
}

/// The branch of a peer that left ours below its tip.
struct OtherBranch {
    /// The last block both share.
    fork_height: BlockHeight,
    /// Our chain up to that block, then the headers of the peer.
    chain: HeaderChain,
}

impl OtherBranch {
    /// The branch that starts at the tip of `shared`.
    fn new(shared: HeaderChain) -> OtherBranch {
        OtherBranch {
            fork_height: shared.tip_height(),
            chain: shared,
        }
    }

    /// At equal work the branch seen first stays, as for every node.
    fn has_more_work_than(&self, ours: &HeaderChain) -> bool {
        self.chain.work_above(self.fork_height) > ours.work_above(self.fork_height)
    }
}

/// The most headers a node announces its new blocks by; for more, it gives the hash of the last alone.
const MOST_ANNOUNCED_HEADERS: usize = 8;

/// Sends `request`, and waits for the headers that the peer gives after `chain`, whose blocks it was told. An answer that
/// does not come in time may still come later: the connection remembers it.
fn request_headers(
    connection: &mut PeerConnection,
    request: GetHeadersMessage,
    chain: &HeaderChain,
    timeout: Duration,
) -> Result<HeadersMessage, SessionError> {
    let mut repeated_answer = None;
    let received = within_deadline(connection, timeout, Expectation::Headers, |connection| {
        connection.send(&NetworkMessage::GetHeaders(request))?;
        receive_headers_after(connection, chain, &mut repeated_answer)
    });
    let headers = match (received, repeated_answer) {
        (Ok(headers), _) => headers,
        // Nothing else came: it was the answer to this question, and the peer never answered the older one.
        (Err(SessionError::Timeout { .. }), Some(repeated)) => repeated,
        (Err(error), _) => {
            connection.expect_late_header_answer();
            return Err(error);
        }
    };
    connection.note_answered_headers(headers.headers().last().map(BlockHeader::block_hash));
    Ok(headers)
}

/// The next headers that are an answer, and not an announcement.
///
/// A block found meanwhile is announced first, by a message of the same kind: its header follows blocks
/// that we do not have yet, and an answer never does. It is kept for whoever waits for blocks.
///
/// While older questions have no answer yet, headers that add nothing to `chain` answer one of them: they are set aside in
/// `repeated_answer`, and the peer does not repeat itself. Those that add something are taken, whatever they answer.
fn receive_headers_after(
    connection: &mut PeerConnection,
    chain: &HeaderChain,
    repeated_answer: &mut Option<HeadersMessage>,
) -> Result<HeadersMessage, SessionError> {
    loop {
        let message = receive_unanswered(connection)?;
        let NetworkMessage::Headers(headers) = &message else {
            continue;
        };
        if is_announcement(headers.headers(), chain) {
            connection.keep_announced_blocks(blocks_announced_by(&message));
            continue;
        }
        if connection.expects_late_header_answers() && adds_nothing(headers.headers(), chain) {
            connection.take_late_header_answer();
            *repeated_answer = Some(headers.clone());
            continue;
        }
        return Ok(headers.clone());
    }
}

/// Whether `chain` has all of `headers` already.
fn adds_nothing(headers: &[BlockHeader], chain: &HeaderChain) -> bool {
    headers
        .iter()
        .all(|header| chain.height_of(&header.block_hash()).is_some())
}

/// Whether `headers` announce new blocks, and answer nothing: the first one follows a block that is not
/// in `chain`.
fn is_announcement(headers: &[BlockHeader], chain: &HeaderChain) -> bool {
    let follows_unknown = headers
        .first()
        .is_some_and(|first| chain.height_of(&first.previous_block_hash).is_none());
    follows_unknown && headers.len() <= MOST_ANNOUNCED_HEADERS
}

/// Downloads the blocks of `block_hashes`, all of them in `chain`, in order, a few per request, and
/// checks each with [`check_block_matches_its_header`].
///
/// # Errors
///
/// [`SessionError::BlockNotInChain`] before anything is asked for,
/// [`SessionError::BlockNotFound`], the errors of [`check_block_matches_its_header`],
/// [`SessionError::Timeout`] when a request or a block takes longer than
/// `block_timeout`, or a connection failure. After a timeout, or a block not found, the connection is still good: the
/// blocks of this request that come later are known, and dropped.
pub fn download_blocks(
    connection: &mut PeerConnection,
    chain: &HeaderChain,
    block_hashes: &[BlockHash],
    block_timeout: Duration,
) -> Result<Vec<Block>, SessionError> {
    let expected_blocks = expected_blocks_of(chain, block_hashes)?;
    let mut blocks = Vec::with_capacity(block_hashes.len());
    for requested_blocks in expected_blocks.chunks(MAX_BLOCKS_PER_REQUEST) {
        let entries = requested_blocks
            .iter()
            .map(|expected| InventoryEntry::witness_block(expected.block_hash))
            .collect();
        let request = InventoryList::new(entries).map_err(SessionError::OwnMessage)?;
        let mut waited_for = requested_blocks;
        let received = receive_blocks_of(
            connection,
            request,
            &mut waited_for,
            block_timeout,
            &mut blocks,
        );
        if let Err(error) = received {
            expect_what_is_still_due(connection, &error, waited_for);
            return Err(error);
        }
    }
    Ok(blocks)
}

/// Sends `request`, then adds each block that it asks for to `blocks`, checked. `waited_for` holds those of the request that
/// have not come yet: all of them when the request itself could not leave in time, as it leaves later.
fn receive_blocks_of(
    connection: &mut PeerConnection,
    request: InventoryList,
    waited_for: &mut &[ExpectedBlock],
    block_timeout: Duration,
    blocks: &mut Vec<Block>,
) -> Result<(), SessionError> {
    within_deadline(
        connection,
        block_timeout,
        Expectation::Block,
        |connection| Ok(connection.send(&NetworkMessage::GetData(request))?),
    )?;
    while let Some((expected, next_ones)) = waited_for.split_first() {
        let block = within_deadline(
            connection,
            block_timeout,
            Expectation::Block,
            |connection| receive_block(connection, expected.block_hash),
        )?;
        *waited_for = next_ones;
        check_block_matches_its_header(&block, expected.block_hash, expected.segwit)?;
        blocks.push(block);
    }
    Ok(())
}

/// Remembers the blocks of a request that `error` ended: the peer may still send them, all but the one that it says it
/// does not have.
fn expect_what_is_still_due(
    connection: &mut PeerConnection,
    error: &SessionError,
    not_received: &[ExpectedBlock],
) {
    for expected in not_received {
        let is_the_missing_one = matches!(
            error,
            SessionError::BlockNotFound { block_hash } if *block_hash == expected.block_hash
        );
        if !is_the_missing_one {
            connection.expect_late_block(expected.block_hash);
        }
    }
}

/// A block asked for, and the rules its place in the chain gives it.
struct ExpectedBlock {
    block_hash: BlockHash,
    segwit: Segwit,
}

fn expected_blocks_of(
    chain: &HeaderChain,
    block_hashes: &[BlockHash],
) -> Result<Vec<ExpectedBlock>, SessionError> {
    let mut expected_blocks = Vec::with_capacity(block_hashes.len());
    for block_hash in block_hashes {
        let height = chain
            .height_of(block_hash)
            .ok_or(SessionError::BlockNotInChain {
                block_hash: *block_hash,
            })?;
        expected_blocks.push(ExpectedBlock {
            block_hash: *block_hash,
            segwit: Segwit::at_height(chain.network(), height),
        });
    }
    Ok(expected_blocks)
}

/// Keeps the blocks that `message` announces for whoever waits for blocks.
pub(crate) fn keep_announcements_of(connection: &mut PeerConnection, message: &NetworkMessage) {
    let news = news_in(connection, message);
    connection.keep_announced_blocks(news);
}

/// The blocks that `message` announces. An answer to an older question for headers, which comes at last, announces only what
/// follows the headers that another answer gave since.
pub(crate) fn news_in(connection: &mut PeerConnection, message: &NetworkMessage) -> Vec<BlockHash> {
    let mut block_hashes = blocks_announced_by(message);
    let is_headers = matches!(message, NetworkMessage::Headers(_));
    if !is_headers || !connection.expects_late_header_answers() {
        return block_hashes;
    }
    let last_known = connection.last_answered_header();
    let known_place = block_hashes
        .iter()
        .position(|block_hash| Some(*block_hash) == last_known);
    if let Some(known_place) = known_place {
        connection.take_late_header_answer();
        block_hashes.drain(..=known_place);
        return block_hashes;
    }
    // A node announces a few blocks at a time, and at least one.
    let is_answer = block_hashes.is_empty() || block_hashes.len() > MOST_ANNOUNCED_HEADERS;
    if is_answer {
        connection.take_late_header_answer();
        return Vec::new();
    }
    block_hashes
}

/// The blocks that `message` names: by their headers to a peer that has the block before, and by their
/// hashes to the others.
fn blocks_announced_by(message: &NetworkMessage) -> Vec<BlockHash> {
    if let NetworkMessage::Headers(announced) = message {
        return announced
            .headers()
            .iter()
            .map(BlockHeader::block_hash)
            .collect();
    }
    let NetworkMessage::Inventory(announced) = message else {
        return Vec::new();
    };
    announced
        .entries()
        .iter()
        .filter(|entry| entry.kind == InventoryKind::BLOCK)
        .map(|entry| BlockHash::from_hash(entry.hash))
        .collect()
}

/// Asks for one block and waits for it, unchecked.
pub(crate) fn request_block(
    connection: &mut PeerConnection,
    block_hash: BlockHash,
    timeout: Duration,
) -> Result<Block, SessionError> {
    let request = InventoryList::new(vec![InventoryEntry::witness_block(block_hash)])
        .map_err(SessionError::OwnMessage)?;
    let received = within_deadline(connection, timeout, Expectation::Block, |connection| {
        connection.send(&NetworkMessage::GetData(request))?;
        receive_block(connection, block_hash)
    });
    if matches!(received, Err(SessionError::Timeout { .. })) {
        connection.expect_late_block(block_hash);
    }
    received
}

fn receive_block(
    connection: &mut PeerConnection,
    expected_hash: BlockHash,
) -> Result<Block, SessionError> {
    loop {
        let message = receive_unanswered(connection)?;
        keep_announcements_of(connection, &message);
        if let NetworkMessage::Block(block) = message {
            let received_hash = block.block_hash();
            // One that we asked for before, and no longer waited for: the node is slow, it does not lie.
            if received_hash != expected_hash && connection.take_late_block(received_hash) {
                continue;
            }
            return Ok(*block);
        }
        // A `notfound` counts only when it names the block awaited.
        if let NetworkMessage::NotFound(list) = message {
            let names_the_block = list
                .entries()
                .iter()
                .any(|entry| entry.hash == *expected_hash.as_hash());
            if names_the_block {
                return Err(SessionError::BlockNotFound {
                    block_hash: expected_hash,
                });
            }
        }
    }
}

/// The scriptPubKey of a witness commitment starts with `OP_RETURN`, a 36-byte push and
/// the tag `aa21a9ed` (BIP141).
const WITNESS_COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// The shortest witness commitment script: the prefix and the 32-byte commitment.
const MINIMUM_WITNESS_COMMITMENT_BYTES: usize = 38;

/// Size of the witness reserved value of the coinbase (BIP141).
const WITNESS_RESERVED_VALUE_BYTES: usize = 32;

/// Checks a downloaded block against the header it was asked by: the same hash, a coinbase first, an
/// unmutated tree of txids hashing to the header's Merkle root, and the witnesses that the coinbase
/// commits to (BIP141), or none when `segwit` is not active yet at its height ([`Segwit::at_height`]).
///
/// These are the checks nodes make on a block received from a peer. Without the last, a peer could
/// alter the witnesses of a block whose header we hold, or take them away.
///
/// # Errors
///
/// [`SessionError::UnexpectedBlock`], [`SessionError::MissingCoinbase`],
/// [`SessionError::MerkleRootMismatch`],
/// [`SessionError::WitnessReservedValueInvalid`],
/// [`SessionError::WitnessCommitmentMismatch`] or [`SessionError::UnexpectedWitness`].
pub fn check_block_matches_its_header(
    block: &Block,
    expected_hash: BlockHash,
    segwit: Segwit,
) -> Result<(), SessionError> {
    let received_hash = block.block_hash();
    if received_hash != expected_hash {
        return Err(SessionError::UnexpectedBlock {
            expected: expected_hash,
            received: received_hash,
        });
    }
    let starts_with_a_coinbase = block
        .transactions
        .first()
        .is_some_and(Transaction::is_coinbase);
    if !starts_with_a_coinbase {
        return Err(SessionError::MissingCoinbase {
            block_hash: received_hash,
        });
    }
    let computed_root = block.compute_merkle_root();
    if computed_root.is_mutated() || computed_root.root() != block.header.merkle_root {
        return Err(SessionError::MerkleRootMismatch {
            block_hash: received_hash,
        });
    }
    match segwit {
        Segwit::Active => check_witness_commitment(block, received_hash),
        Segwit::NotYet => check_no_witness(block, received_hash),
    }
}

/// No transaction carries a witness.
fn check_no_witness(block: &Block, block_hash: BlockHash) -> Result<(), SessionError> {
    if block.transactions.iter().any(Transaction::has_witness) {
        return Err(SessionError::UnexpectedWitness { block_hash });
    }
    Ok(())
}

/// BIP141: with a commitment, the coinbase's single 32-byte witness item and the
/// witness root hash to it; without one, no transaction may carry a witness.
fn check_witness_commitment(block: &Block, block_hash: BlockHash) -> Result<(), SessionError> {
    let Some(commitment) = witness_commitment(block) else {
        return check_no_witness(block, block_hash);
    };
    let reserved_value = coinbase_witness_reserved_value(block)
        .ok_or(SessionError::WitnessReservedValueInvalid { block_hash })?;
    let witness_root = block.compute_witness_merkle_root();
    let mut preimage = witness_root.as_hash().as_bytes().to_vec();
    preimage.extend_from_slice(reserved_value);
    let computed_commitment = Hash256::double_sha256(&preimage);
    if computed_commitment.as_bytes().as_slice() != commitment {
        return Err(SessionError::WitnessCommitmentMismatch { block_hash });
    }
    Ok(())
}

/// The 32 committed bytes of the last coinbase output that carries a commitment.
fn witness_commitment(block: &Block) -> Option<&[u8]> {
    let coinbase = block.transactions.first()?;
    let commitment_script = coinbase.outputs.iter().rev().find(|output| {
        let script = &output.script_pubkey;
        script.len() >= MINIMUM_WITNESS_COMMITMENT_BYTES
            && script.starts_with(&WITNESS_COMMITMENT_PREFIX)
    })?;
    commitment_script
        .script_pubkey
        .get(WITNESS_COMMITMENT_PREFIX.len()..MINIMUM_WITNESS_COMMITMENT_BYTES)
}

/// The coinbase's witness reserved value: exactly one witness item of 32 bytes.
fn coinbase_witness_reserved_value(block: &Block) -> Option<&[u8]> {
    let coinbase_input = block.transactions.first()?.inputs.first()?;
    let reserved_value = coinbase_input.witness.only_item()?;
    (reserved_value.len() == WITNESS_RESERVED_VALUE_BYTES).then_some(reserved_value)
}

#[cfg(test)]
mod tests {
    use super::expected_blocks_of;
    use crate::header_chain::HeaderChain;
    use crate::network::{Network, Segwit};

    /// Eight years of blocks of the main network are older than segwit: each one is judged by the rules of its height.
    #[test]
    fn derived_a_block_is_expected_under_the_rules_of_its_height() {
        let cases = [
            (Network::Mainnet, Segwit::NotYet),
            (Network::Regtest, Segwit::Active),
        ];
        for (network, segwit_at_the_start) in cases {
            let chain = HeaderChain::new(network);

            let expected_blocks = expected_blocks_of(&chain, &[chain.tip_hash()]).unwrap();

            let [first_block] = expected_blocks.as_slice() else {
                unreachable!("one block was asked for");
            };
            assert_eq!(first_block.block_hash, chain.tip_hash());
            assert_eq!(first_block.segwit, segwit_at_the_start, "{network:?}");
        }
    }
}
