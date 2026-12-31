// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A blocking connection to one peer: a TCP socket driving a [`Transport`].
//!
//! Each connection is driven from one thread, with blocking reads under a timeout: the simplest
//! model that talks to nodes. The transports do not depend on it, and can be driven by anything
//! else, `async` code included.

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_timed_stream::TimedReader;

use crate::command::CommandName;
use crate::constants::MAX_HEADERS_PER_MESSAGE;
use crate::heard_messages::HeardMessages;
use crate::message::{MessageError, MessageFrame, NetworkMessage, VersionMessage};
use crate::network::Network;
use crate::transport::{DroppedMessage, Transport, TransportError, TransportEvent, TransportKind};
use crate::v2_transport::{HandshakeSecrets, SecretsError, SessionId};

/// Bytes read from the socket at once.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// The pauses between two writes when the peer does not take our bytes fast enough: the first, and the
/// longest, each being twice the one before.
const SHORTEST_WRITE_PAUSE: Duration = Duration::from_micros(100);
const LONGEST_WRITE_PAUSE: Duration = Duration::from_millis(10);

/// The most bytes given to the system at once. Windows takes a single write whole, whatever its size, then nothing more until
/// the peer has read as much: with larger pieces, a peer that makes the least progress would look like one that takes nothing.
const MOST_WRITTEN_AT_ONCE_BYTES: usize = if cfg!(windows) {
    LEAST_PROGRESS_BYTES
} else {
    usize::MAX
};

/// The blocks announced and not asked about yet that are kept: as many as one message of headers names.
const MAX_KEPT_ANNOUNCEMENTS: usize = MAX_HEADERS_PER_MESSAGE;
/// The blocks that nobody waits for any more, and that may still come: a node that is this late is not asked again.
const MAX_LATE_BLOCKS: usize = 1_000;
/// How long a peer may take to read our last messages once we have nothing more to say.
const CLOSING_PATIENCE: Duration = Duration::from_secs(1);
/// The bytes read at once of what the peer still sends once we leave.
const FORGOTTEN_CHUNK_BYTES: usize = 4 * 1024;
/// The most bytes of messages that wait for the key of the peer: past them, a sender waits for it.
const MOST_WAITING_BYTES: usize = 4 << 20;
/// The most memory given to what the peer says while it does not take what we say: past it, both wait.
const MOST_HEARD_AHEAD_BYTES: usize = 4 << 20;
/// What a peer takes, within one I/O timeout, to be waited for again: with a timeout of ten seconds, less than a quarter of
/// what a node needs to follow the chain. Byte after byte, a peer would hold a write for ever.
const LEAST_PROGRESS_BYTES: usize = 16 * 1024;

/// Dropped messages kept for inspection; older ones are only counted. A peer that sends nothing
/// but messages to drop must not make us grow a list without end.
pub(crate) const RECENT_DROPPED_MESSAGES_KEPT: usize = 16;

/// The messages thrown away without closing the connection: how many, and the latest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DroppedMessageLog {
    count: u64,
    recent: VecDeque<DroppedMessage>,
}

impl DroppedMessageLog {
    fn record(&mut self, dropped: DroppedMessage) {
        self.count = self.count.saturating_add(1);
        if self.recent.len() == RECENT_DROPPED_MESSAGES_KEPT {
            self.recent.pop_front();
        }
        self.recent.push_back(dropped);
    }

    /// How many messages were dropped since the connection opened.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The latest dropped messages, oldest first, 16 at most.
    #[must_use]
    pub fn recent(&self) -> &VecDeque<DroppedMessage> {
        &self.recent
    }
}

/// What a socket operation was doing when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketOperation {
    /// Opening the connection.
    Connect,
    /// Accepting a connection.
    Accept,
    /// Setting the timeouts or options.
    Configure,
    /// Reading.
    Read,
    /// Writing.
    Write,
    /// Closing.
    Shutdown,
}

/// Why the connection failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// A socket operation failed; a read timeout shows here as `WouldBlock` or
    /// `TimedOut`.
    Socket {
        /// What was being done.
        operation: SocketOperation,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The peer closed the connection.
    PeerClosed,
    /// The transport refused the bytes received or ours.
    Transport(TransportError),
    /// A message of a known type did not decode.
    Message {
        /// Its type name.
        command: CommandName,
        /// What is wrong with it.
        error: MessageError,
    },
    /// The secrets of the v2 key exchange could not be made.
    Secrets(SecretsError),
    /// The deadline set on the connection passed before a read or a write could finish.
    DeadlinePassed,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionError::Socket { .. } if self.is_read_timeout() => {
                formatter.write_str("nothing came from the peer in the time given to a read")
            }
            ConnectionError::Socket { operation, kind } => {
                write!(formatter, "{}: {kind}", what_failed(*operation))
            }
            ConnectionError::PeerClosed => formatter.write_str("the peer closed the connection"),
            ConnectionError::Transport(transport_error) => write!(formatter, "{transport_error}"),
            ConnectionError::Message { command, error } => {
                write!(formatter, "message `{command}`: {error}")
            }
            ConnectionError::Secrets(secrets_error) => write!(formatter, "{secrets_error}"),
            ConnectionError::DeadlinePassed => {
                formatter.write_str("the deadline passed before the socket operation ended")
            }
        }
    }
}

fn what_failed(operation: SocketOperation) -> &'static str {
    match operation {
        SocketOperation::Connect => "the connection could not be opened",
        SocketOperation::Accept => "no connection could be accepted",
        SocketOperation::Configure => "the connection could not be set up",
        SocketOperation::Read => "the connection was lost while reading",
        SocketOperation::Write => "the connection was lost while writing",
        SocketOperation::Shutdown => "the connection could not be closed",
    }
}

impl Error for ConnectionError {}

impl From<TransportError> for ConnectionError {
    fn from(transport_error: TransportError) -> Self {
        ConnectionError::Transport(transport_error)
    }
}

impl ConnectionError {
    /// Whether the error is a read that waited its whole timeout.
    #[must_use]
    pub fn is_read_timeout(&self) -> bool {
        let ConnectionError::Socket { operation, kind } = self else {
            return false;
        };
        *operation == SocketOperation::Read && is_timeout_kind(*kind)
    }
}

fn is_timeout_kind(kind: io::ErrorKind) -> bool {
    matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// Whether a read that failed goes on. A signal cuts a wait that has a timeout, on Linux, and a wait until a deadline may end
/// some tenths of a millisecond too soon: the clock alone says that a deadline passed.
fn ended_before_its_time(kind: io::ErrorKind, deadline: Option<Instant>) -> bool {
    kind == io::ErrorKind::Interrupted || (deadline.is_some() && is_timeout_kind(kind))
}

fn socket_error(operation: SocketOperation) -> impl Fn(io::Error) -> ConnectionError {
    move |io_error| ConnectionError::Socket {
        operation,
        kind: io_error.kind(),
    }
}

/// Why a socket that was open takes no more settings, nor says its addresses: the peer has closed the connection. macOS calls
/// the question invalid, and Linux and Windows say that the socket is not connected.
fn setting_refused(io_error: io::Error) -> ConnectionError {
    if matches!(
        io_error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::NotConnected
    ) {
        return ConnectionError::PeerClosed;
    }
    socket_error(SocketOperation::Configure)(io_error)
}

/// The settings of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionSettings {
    /// The network spoken.
    pub network: Network,
    /// How long opening a connection may take.
    pub connect_timeout: Duration,
    /// How long one read may wait when no deadline is set, and how long a write may wait for a peer that
    /// takes nothing, or less than 16 KiB.
    pub io_timeout: Duration,
}

impl ConnectionSettings {
    /// The network to talk on, and how long to wait for a connection, then for each read or
    /// write.
    #[must_use]
    pub fn new(network: Network, timeout: Duration) -> ConnectionSettings {
        ConnectionSettings {
            network,
            connect_timeout: timeout,
            io_timeout: timeout,
        }
    }
}

/// A connection to one peer. It is closed when it is dropped; [`Self::shutdown`] is the polite end.
pub struct PeerConnection {
    /// Held here and by `reader` alone: what closes the connection from another thread does not keep it open.
    stream: Arc<TcpStream>,
    /// The only one that waits for the peer: a read that gives up loses nothing.
    reader: TimedReader<Arc<TcpStream>>,
    /// Set by [`ConnectionCloser::close`].
    is_closed: Arc<AtomicBool>,
    network: Network,
    transport: Transport,
    heard: HeardMessages,
    /// The transport's failure, handed back once the messages before it are read.
    pending_failure: Option<TransportError>,
    dropped_messages: DroppedMessageLog,
    read_chunk: Vec<u8>,
    /// What a deadline kept from leaving. It goes before anything else: the peer reads one stream, and could read
    /// nothing after a hole.
    unwritten: Vec<u8>,
    io_timeout: Duration,
    /// When set, no read nor write may end after it: each one waits at most the time left.
    deadline: Option<Instant>,
    /// What the peer said of itself, once it said hello.
    peer_version: Option<VersionMessage>,
    /// The blocks announced while something else was waited for, the oldest first.
    announced_blocks: VecDeque<BlockHash>,
    /// The blocks asked for that had not come when their time was over, the oldest first.
    late_blocks: VecDeque<BlockHash>,
    /// How many of our questions for headers had no answer when their time was over: each may still have one.
    late_header_answers: usize,
    /// The last header that an answer gave. A later answer to an older question gives it again.
    last_answered_header: Option<BlockHash>,
}

/// Where the connection is, and nothing of what it carries.
impl fmt::Debug for PeerConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerConnection")
            .field("stream", &self.stream)
            .field("network", &self.network)
            .field("transport", &self.transport.kind())
            .field("is_closed", &self.is_closed.load(Ordering::Acquire))
            .field("failure", &self.pending_failure)
            .field("heard_messages", &self.heard.len())
            .field("dropped_messages", &self.dropped_messages.count())
            .field("unwritten_bytes", &self.unwritten.len())
            .finish_non_exhaustive()
    }
}

impl PeerConnection {
    /// Opens a connection to `address` in `transport_kind`. In v2, our key and garbage
    /// leave at once.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Socket`] or [`ConnectionError::Secrets`].
    pub fn connect(
        address: SocketAddr,
        settings: &ConnectionSettings,
        transport_kind: TransportKind,
    ) -> Result<Self, ConnectionError> {
        let transport = match transport_kind {
            TransportKind::V1Plaintext => Transport::new_v1(settings.network),
            TransportKind::V2Encrypted => {
                let secrets = HandshakeSecrets::generate().map_err(ConnectionError::Secrets)?;
                Transport::new_v2_initiator(settings.network, secrets)
            }
        };
        let stream = TcpStream::connect_timeout(&address, settings.connect_timeout)
            .map_err(socket_error(SocketOperation::Connect))?;
        PeerConnection::over(stream, transport, settings)
    }

    /// Accepts one connection on `listener`; the peer's first bytes decide v1 or v2.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Socket`] or [`ConnectionError::Secrets`].
    pub fn accept(
        listener: &TcpListener,
        settings: &ConnectionSettings,
    ) -> Result<Self, ConnectionError> {
        let secrets = HandshakeSecrets::generate().map_err(ConnectionError::Secrets)?;
        let (stream, _) = listener
            .accept()
            .map_err(socket_error(SocketOperation::Accept))?;
        let transport = Transport::new_responder(settings.network, secrets);
        PeerConnection::over(stream, transport, settings)
    }

    /// A connection over an open socket with a given transport: for tests that prepare it, to
    /// queue decoys for instance (feature `test-support`).
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Socket`] when the socket cannot be configured or written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_transport(
        stream: TcpStream,
        transport: Transport,
        settings: &ConnectionSettings,
    ) -> Result<Self, ConnectionError> {
        PeerConnection::over(stream, transport, settings)
    }

    fn over(
        stream: TcpStream,
        transport: Transport,
        settings: &ConnectionSettings,
    ) -> Result<Self, ConnectionError> {
        // On some systems, a connection accepted from a listener that does not block does not block either.
        stream.set_nonblocking(false).map_err(setting_refused)?;
        stream.set_nodelay(true).map_err(setting_refused)?;
        let stream = Arc::new(stream);
        let mut connection = PeerConnection {
            reader: TimedReader::new(Arc::clone(&stream)),
            stream,
            is_closed: Arc::default(),
            network: settings.network,
            transport,
            heard: HeardMessages::default(),
            pending_failure: None,
            dropped_messages: DroppedMessageLog::default(),
            read_chunk: vec![0; READ_CHUNK_BYTES],
            unwritten: Vec::new(),
            io_timeout: settings.io_timeout,
            deadline: None,
            peer_version: None,
            announced_blocks: VecDeque::new(),
            late_blocks: VecDeque::new(),
            late_header_answers: 0,
            last_answered_header: None,
        };
        connection.write_queued()?;
        Ok(connection)
    }

    /// Sets the deadline of every later read and write, or removes it with `None`.
    ///
    /// The connection serves on after [`ConnectionError::DeadlinePassed`]: half a message that came waits for its other
    /// half, and what had not left yet leaves with the next read or write.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// What the peer said of itself when it said hello: its software, the height of its chain, what it offers.
    /// Nothing proves any of it. `None` before [`complete_handshake`](crate::session::complete_handshake).
    #[must_use]
    pub fn peer_version(&self) -> Option<&VersionMessage> {
        self.peer_version.as_ref()
    }

    pub(crate) fn set_peer_version(&mut self, peer_version: VersionMessage) {
        self.peer_version = Some(peer_version);
    }

    /// Keeps the blocks that the peer announces while something else is waited for. The oldest are forgotten
    /// first: a peer cannot make this list grow for ever.
    pub(crate) fn keep_announced_blocks(&mut self, block_hashes: Vec<BlockHash>) {
        self.announced_blocks.extend(block_hashes);
        let excess = self
            .announced_blocks
            .len()
            .saturating_sub(MAX_KEPT_ANNOUNCEMENTS);
        self.announced_blocks.drain(..excess);
    }

    /// The blocks kept by [`Self::keep_announced_blocks`], given once.
    pub(crate) fn take_announced_blocks(&mut self) -> Vec<BlockHash> {
        self.announced_blocks.drain(..).collect()
    }

    /// Remembers that this block was asked for, and may come while another one is waited for.
    pub(crate) fn expect_late_block(&mut self, block_hash: BlockHash) {
        if self.late_blocks.len() == MAX_LATE_BLOCKS {
            self.late_blocks.pop_front();
        }
        self.late_blocks.push_back(block_hash);
    }

    /// Whether this block is one that [`Self::expect_late_block`] remembers. It is due once
    /// for each time that it was asked for.
    pub(crate) fn take_late_block(&mut self, block_hash: BlockHash) -> bool {
        let place = self.late_blocks.iter().position(|late| *late == block_hash);
        place.is_some_and(|place| self.late_blocks.remove(place).is_some())
    }

    /// Remembers that a question for headers had no answer in its time: it may still come.
    pub(crate) fn expect_late_header_answer(&mut self) {
        self.late_header_answers = self.late_header_answers.saturating_add(1);
    }

    pub(crate) fn expects_late_header_answers(&self) -> bool {
        self.late_header_answers > 0
    }

    /// One of the answers that were late has come.
    pub(crate) fn take_late_header_answer(&mut self) {
        self.late_header_answers = self.late_header_answers.saturating_sub(1);
    }

    /// Remembers the last header of an answer that was used, if it had any.
    pub(crate) fn note_answered_headers(&mut self, last_header: Option<BlockHash>) {
        self.last_answered_header = last_header.or(self.last_answered_header);
    }

    pub(crate) fn last_answered_header(&self) -> Option<BlockHash> {
        self.last_answered_header
    }

    /// The network spoken.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The protocol spoken now.
    #[must_use]
    pub fn transport_kind(&self) -> TransportKind {
        self.transport.kind()
    }

    /// The BIP324 session identifier, once the v2 keys are derived.
    #[must_use]
    pub fn session_id(&self) -> Option<SessionId> {
        self.transport.session_id()
    }

    /// The transport, for tests that queue decoys (feature `test-support`).
    #[cfg(any(test, feature = "test-support"))]
    pub fn transport_mut(&mut self) -> &mut Transport {
        &mut self.transport
    }

    /// The peer's address.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::PeerClosed`] if the peer has closed the connection.
    pub fn peer_address(&self) -> Result<SocketAddr, ConnectionError> {
        self.stream.peer_addr().map_err(setting_refused)
    }

    /// Our own address on this connection.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::PeerClosed`] if the peer has closed the connection.
    pub fn local_address(&self) -> Result<SocketAddr, ConnectionError> {
        self.stream.local_addr().map_err(setting_refused)
    }

    /// What closes this connection from another thread. It does not keep it open: a connection that is dropped ends, whoever
    /// still holds this.
    #[must_use]
    pub fn closer(&self) -> ConnectionCloser {
        ConnectionCloser {
            stream: Arc::downgrade(&self.stream),
            is_closed: Arc::clone(&self.is_closed),
        }
    }

    /// The messages thrown away so far without closing the connection.
    #[must_use]
    pub fn dropped_messages(&self) -> &DroppedMessageLog {
        &self.dropped_messages
    }

    /// Sends a message.
    ///
    /// Over [`TransportKind::V2Encrypted`], nothing can be encrypted until the peer has given its key: a
    /// message sent before that waits, and leaves as soon as something is received. A program that only
    /// sends calls [`Self::flush`], which waits for the key. When too much waits already, this waits too.
    ///
    /// The peer may send meanwhile: 4 MiB of memory are given to its messages, kept for the next [`Self::receive`]. If
    /// both sides have more to send than that, receive between two sends.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Transport`], also when [`Self::receive`] gave it before: nothing more leaves on such a connection.
    /// [`ConnectionError::Socket`]; what [`Self::flush`] gives, when it waits. After [`ConnectionError::DeadlinePassed`], do not send the message again: it is on its way.
    pub fn send(&mut self, message: &NetworkMessage) -> Result<(), ConnectionError> {
        self.send_frame(&message.to_frame())
    }

    /// Sends a message of your own, under a name of yours: `NetworkMessage::Unknown` at the other end, with the same
    /// bytes. [`MAX_MESSAGE_PAYLOAD_BYTES`](crate::constants::MAX_MESSAGE_PAYLOAD_BYTES) at most.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Transport`] or [`ConnectionError::Socket`].
    pub fn send_frame(&mut self, frame: &MessageFrame) -> Result<(), ConnectionError> {
        self.refuse_after_a_failure()?;
        self.refuse_to_pile_up()?;
        self.transport.queue_message(frame)?;
        if self.transport.waiting_message_bytes() > MOST_WAITING_BYTES {
            return self.flush();
        }
        self.write_queued()
    }

    /// Returns once every message sent has left this computer. If some wait for the key of the peer, it
    /// waits for it, as long as a read may last ([`ConnectionSettings::io_timeout`], or the deadline).
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Socket`]; [`ConnectionError::PeerClosed`] or a transport failure when the peer
    /// gives no key.
    pub fn flush(&mut self) -> Result<(), ConnectionError> {
        self.write_queued()?;
        while self.transport.waiting_message_bytes() > 0 {
            if let Some(failure) = self.pending_failure {
                return Err(ConnectionError::Transport(failure));
            }
            self.read_more()?;
            self.write_queued()?;
        }
        Ok(())
    }

    /// Nothing leaves on a connection whose transport failed. The messages that came before the failure are read first.
    fn refuse_after_a_failure(&self) -> Result<(), ConnectionError> {
        match self.pending_failure {
            Some(failure) if self.heard.is_empty() => Err(ConnectionError::Transport(failure)),
            _ => Ok(()),
        }
    }

    /// Whoever sends on, deadline after deadline, to a peer that takes nothing would fill the memory: past what may wait, the
    /// peer is given up.
    fn refuse_to_pile_up(&mut self) -> Result<(), ConnectionError> {
        if self.unwritten.len() <= MOST_WAITING_BYTES {
            return Ok(());
        }
        match self.write_queued() {
            Err(ConnectionError::DeadlinePassed) => Err(ConnectionError::Socket {
                operation: SocketOperation::Write,
                kind: io::ErrorKind::TimedOut,
            }),
            outcome => outcome,
        }
    }

    /// Writes what the transport can send now, and what it has to answer to what came meanwhile.
    fn write_queued(&mut self) -> Result<(), ConnectionError> {
        loop {
            let mut bytes = std::mem::take(&mut self.unwritten);
            let mut queued = self.transport.take_bytes_to_send();
            if bytes.is_empty() {
                bytes = queued;
            } else {
                bytes.append(&mut queued);
            }
            if bytes.is_empty() {
                return Ok(());
            }
            let mut written_bytes = 0;
            let outcome = self.write_without_blocking(&bytes, &mut written_bytes);
            if outcome.is_err() {
                bytes.drain(..written_bytes);
                self.unwritten = bytes;
                return outcome;
            }
        }
    }

    fn write_without_blocking(
        &mut self,
        bytes: &[u8],
        written_bytes: &mut usize,
    ) -> Result<(), ConnectionError> {
        self.stream
            .set_nonblocking(true)
            .map_err(socket_error(SocketOperation::Configure))?;
        let written = self.write_in_time(bytes, written_bytes);
        // Reads wait for the peer: the socket blocks again, whatever became of the write.
        self.stream
            .set_nonblocking(false)
            .map_err(socket_error(SocketOperation::Configure))?;
        written
    }

    /// Writes `bytes`, on a socket that never blocks: it waits here, between two writes, until the deadline, and as long as
    /// [`WritePatience`] allows. A write that blocks starts its timeout again each time the peer takes a byte, on some
    /// systems: a peer could hold it for ever. `written_bytes` says how far it went, in case of an error too.
    fn write_in_time(
        &mut self,
        bytes: &[u8],
        written_bytes: &mut usize,
    ) -> Result<(), ConnectionError> {
        let mut patience = WritePatience::new(self.io_timeout, Instant::now());
        let mut pause = SHORTEST_WRITE_PAUSE;
        while let Some(unsent @ [_, ..]) = bytes.get(*written_bytes..) {
            let time_left = self.time_left()?.min(patience.time_left(Instant::now())?);
            let written_at_once = unsent.get(..MOST_WRITTEN_AT_ONCE_BYTES).unwrap_or(unsent);
            match (&*self.stream).write(written_at_once) {
                Ok(0) => return Err(ConnectionError::PeerClosed),
                Ok(count) => {
                    *written_bytes += count;
                    patience.note_taken(count, Instant::now());
                    pause = SHORTEST_WRITE_PAUSE;
                }
                Err(io_error) if io_error.kind() == io::ErrorKind::Interrupted => {}
                Err(io_error) if io_error.kind() == io::ErrorKind::WouldBlock => {
                    if self.hear_meanwhile() {
                        continue;
                    }
                    thread::sleep(pause.min(time_left));
                    pause = pause.saturating_mul(2).min(LONGEST_WRITE_PAUSE);
                }
                Err(io_error) => return Err(socket_error(SocketOperation::Write)(io_error)),
            }
        }
        Ok(())
    }

    /// Takes what the peer says while it does not take what we say: two programs that send a lot at once
    /// would wait for each other. What came is kept for the next [`Self::receive`]. `false` when nothing
    /// came, or when what waits takes too much memory already.
    fn hear_meanwhile(&mut self) -> bool {
        if self.pending_failure.is_some() || self.heard.held_bytes() >= MOST_HEARD_AHEAD_BYTES {
            return false;
        }
        // An end or an error is met again by the write, or by the next read.
        let Ok(read_size_bytes @ 1..) = (&*self.stream).read(&mut self.read_chunk) else {
            return false;
        };
        self.take_received(read_size_bytes);
        true
    }

    /// How long the next read or write may wait: the time left before the deadline, whatever the I/O
    /// timeout is, or the I/O timeout when there is no deadline.
    fn time_left(&self) -> Result<Duration, ConnectionError> {
        let Some(deadline) = self.deadline else {
            return Ok(self.io_timeout);
        };
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(ConnectionError::DeadlinePassed);
        }
        Ok(time_left)
    }

    /// The next message, decoded. Messages the transport drops are skipped, and recorded as soon as they come
    /// ([`Self::dropped_messages`]). After a transport failure, the messages completed before it come first,
    /// then the failure.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::PeerClosed`], a read timeout ([`ConnectionError::Socket`]),
    /// [`ConnectionError::DeadlinePassed`], a transport failure, or
    /// [`ConnectionError::Message`] for a known type that does not decode: stricter than nodes,
    /// which logs such a message and goes on.
    pub fn receive(&mut self) -> Result<NetworkMessage, ConnectionError> {
        loop {
            if let Some(frame) = self.heard.pop() {
                return NetworkMessage::decode(&frame).map_err(|error| ConnectionError::Message {
                    command: frame.command,
                    error,
                });
            }
            if let Some(failure) = self.pending_failure {
                return Err(ConnectionError::Transport(failure));
            }
            self.read_more()?;
        }
    }

    /// Closes both directions of the socket, once every message sent has left ([`Self::flush`]) and the
    /// peer had a second to read them ([`close_once_read`]).
    ///
    /// # Errors
    ///
    /// Those of [`Self::flush`], the socket closed all the same, or [`ConnectionError::Socket`].
    pub fn shutdown(mut self) -> Result<(), ConnectionError> {
        let flushed = self.flush();
        let closed = if flushed.is_ok() {
            close_once_read(&self.stream)
        } else {
            close_both_sides(&self.stream)
        };
        flushed?;
        closed.map_err(socket_error(SocketOperation::Shutdown))
    }

    /// Writes what goes at once of what a deadline kept from leaving. An error is met again by the read that follows, once
    /// all that the peer said is read.
    fn write_what_goes_now(&mut self) -> Result<(), ConnectionError> {
        if self.unwritten.is_empty() {
            return Ok(());
        }
        self.stream
            .set_nonblocking(true)
            .map_err(socket_error(SocketOperation::Configure))?;
        if let Ok(written_bytes) = (&*self.stream).write(&self.unwritten) {
            self.unwritten.drain(..written_bytes);
        }
        self.stream
            .set_nonblocking(false)
            .map_err(socket_error(SocketOperation::Configure))
    }

    /// Fills the chunk with what the peer sent next, and gives its size. What a deadline kept from leaving leaves meanwhile: the
    /// peer may wait for it before it says anything.
    fn read_chunk_in_time(&mut self) -> Result<usize, ConnectionError> {
        let start = Instant::now();
        loop {
            self.write_what_goes_now()?;
            let time_left = match self.deadline {
                Some(_) => self.time_left()?,
                None => self
                    .io_timeout
                    .saturating_sub(start.elapsed())
                    .max(SHORTEST_WRITE_PAUSE),
            };
            let sleep = if self.unwritten.is_empty() {
                time_left
            } else {
                time_left.min(LONGEST_WRITE_PAUSE)
            };
            let is_closed = || self.is_closed.load(Ordering::Acquire);
            match self
                .reader
                .read_unless_left(&mut self.read_chunk, sleep, is_closed)
            {
                Ok(0) => return Err(ConnectionError::PeerClosed),
                Ok(read_size_bytes) => return Ok(read_size_bytes),
                Err(_) if is_closed() => {
                    return Err(ConnectionError::PeerClosed);
                }
                Err(io_error) if sleep < time_left && is_timeout_kind(io_error.kind()) => {}
                Err(io_error) if ended_before_its_time(io_error.kind(), self.deadline) => {}
                Err(io_error) => return Err(socket_error(SocketOperation::Read)(io_error)),
            }
        }
    }

    /// Reads one chunk, feeds it to the transport, and sends what goes at once of what the transport produced in answer (the
    /// v2 key exchange answers bytes with bytes). The rest leaves with the next read: a peer that says a last thing and leaves
    /// takes nothing more, and is heard to its end all the same. A failure is kept until the messages completed before it are
    /// read.
    fn read_more(&mut self) -> Result<(), ConnectionError> {
        let read_size_bytes = self.read_chunk_in_time()?;
        self.take_received(read_size_bytes);
        self.unwritten
            .append(&mut self.transport.take_bytes_to_send());
        self.write_what_goes_now()
    }

    /// Feeds the transport the first bytes of the chunk.
    fn take_received(&mut self, size_bytes: usize) {
        let received = self.read_chunk.get(..size_bytes).unwrap_or_default();
        let outcome = self.transport.receive_bytes(received);
        for event in outcome.events {
            match event {
                TransportEvent::Message(frame) => self.heard.push(frame),
                TransportEvent::Dropped(dropped) => self.dropped_messages.record(dropped),
            }
        }
        self.pending_failure = outcome.failure;
    }
}

/// How long a write waits for a peer: the I/O timeout, again each time that the peer took [`LEAST_PROGRESS_BYTES`].
struct WritePatience {
    io_timeout: Duration,
    waiting_since: Instant,
    /// What the peer took since then.
    taken_bytes: usize,
}

impl WritePatience {
    fn new(io_timeout: Duration, now: Instant) -> WritePatience {
        WritePatience {
            io_timeout,
            waiting_since: now,
            taken_bytes: 0,
        }
    }

    fn note_taken(&mut self, count: usize, now: Instant) {
        self.taken_bytes = self.taken_bytes.saturating_add(count);
        if self.taken_bytes >= LEAST_PROGRESS_BYTES {
            self.waiting_since = now;
            self.taken_bytes = 0;
        }
    }

    fn time_left(&self, now: Instant) -> Result<Duration, ConnectionError> {
        let waited = now.saturating_duration_since(self.waiting_since);
        let time_left = self.io_timeout.saturating_sub(waited);
        if time_left.is_zero() {
            return Err(ConnectionError::Socket {
                operation: SocketOperation::Write,
                kind: io::ErrorKind::TimedOut,
            });
        }
        Ok(time_left)
    }
}

/// Closes a connection from another thread than the one that waits on it: a stranger who says nothing, a program that stops.
/// [`PeerConnection::closer`] gives it.
#[derive(Debug)]
pub struct ConnectionCloser {
    /// Nothing, once the connection was dropped.
    stream: Weak<TcpStream>,
    is_closed: Arc<AtomicBool>,
}

impl ConnectionCloser {
    /// Closes the connection at once. Whoever reads it or writes to it is told, on both sides, and what was on its way may be
    /// lost: [`PeerConnection::shutdown`] is the polite end. On Windows, a thread that waits here sees it within a quarter of
    /// a second. A connection already closed is no fault.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::Socket`], for an error of the system.
    pub fn close(&self) -> Result<(), ConnectionError> {
        self.is_closed.store(true, Ordering::Release);
        let Some(stream) = self.stream.upgrade() else {
            return Ok(());
        };
        close_both_sides(&stream).map_err(socket_error(SocketOperation::Shutdown))
    }
}

/// Closes both sides of `stream` once the peer had a second to read what was written to it: it closes
/// its side when it has.
///
/// Closed at once, with something of the peer not read yet, a connection is cut, and the system of the
/// peer may throw away what it had not read.
///
/// # Errors
///
/// Those of [`close_both_sides`].
pub fn close_once_read(stream: &TcpStream) -> io::Result<()> {
    if stream.shutdown(Shutdown::Write).is_ok() {
        pass_over_what_is_left(stream);
    }
    close_both_sides(stream)
}

/// Reads and forgets what the peer still sends, until it closes, fails, or a second has passed.
fn pass_over_what_is_left(mut stream: &TcpStream) {
    let mut forgotten = [0; FORGOTTEN_CHUNK_BYTES];
    let start = Instant::now();
    while let Some(time_left) = CLOSING_PATIENCE.checked_sub(start.elapsed()) {
        // A socket takes no timeout of zero.
        let timeout = time_left.max(SHORTEST_WRITE_PAUSE);
        if stream.set_read_timeout(Some(timeout)).is_err() {
            return;
        }
        match stream.read(&mut forgotten) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Closes both sides of `stream`, or its sending side alone when the system refuses: macOS does
/// so once the peer has shut its own side (`NotConnected`), and would leave a write that waits
/// for that peer waiting for ever. A socket already closed is no fault.
///
/// # Errors
///
/// Any other error of the system.
pub fn close_both_sides(stream: &TcpStream) -> io::Result<()> {
    let refused_as_unconnected = |outcome: &io::Result<()>| {
        outcome
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotConnected)
    };
    let both = stream.shutdown(Shutdown::Both);
    if !refused_as_unconnected(&both) {
        return both;
    }
    let sending = stream.shutdown(Shutdown::Write);
    if refused_as_unconnected(&sending) {
        return Ok(());
    }
    sending
}

#[cfg(test)]
mod tests {
    // `Write` and `encode_v1_message` serve the test of the last words alone, which is not for Windows.
    #[cfg(not(windows))]
    use std::io::Write;
    use std::io::{ErrorKind, Read};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        ConnectionError, ConnectionSettings, LEAST_PROGRESS_BYTES, MAX_LATE_BLOCKS,
        MOST_WRITTEN_AT_ONCE_BYTES, PeerConnection, SocketOperation, WritePatience,
        ended_before_its_time,
    };
    use crate::message::{NetworkMessage, PingNonce};
    use crate::network::Network;
    use crate::transport::TransportKind;
    #[cfg(not(windows))]
    use crate::v1_transport::encode_v1_message;

    /// A connection in the older protocol, and the socket of its peer.
    fn connection_and_its_peer(io_timeout: Duration) -> (PeerConnection, TcpStream) {
        let settings = ConnectionSettings::new(Network::Regtest, io_timeout);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let kind = TransportKind::V1Plaintext;
        let connection = PeerConnection::connect(address, &settings, kind).unwrap();
        let (peer_stream, _) = listener.accept().unwrap();
        (connection, peer_stream)
    }

    /// The key of the peer came at the last moment, and the deadline passed before our answer left. Without it, the peer
    /// would wait for ever for what follows.
    #[test]
    fn breaking_a_deadline_between_a_key_and_its_answer_loses_nothing() {
        let settings = ConnectionSettings::new(Network::Regtest, Duration::from_secs(20));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let mut peer = PeerConnection::accept(&listener, &settings).unwrap();
            (peer.receive(), peer) // it stays on the line
        });
        let mut connection =
            PeerConnection::connect(address, &settings, TransportKind::V2Encrypted).unwrap();
        let ping = NetworkMessage::Ping(PingNonce(5));
        connection.send(&ping).unwrap(); // it waits for the key

        while connection.session_id().is_none() {
            let size_bytes = (&*connection.stream)
                .read(&mut connection.read_chunk)
                .unwrap();
            connection.take_received(size_bytes);
        }
        connection.set_deadline(Some(Instant::now()));
        assert_eq!(
            connection.write_queued(),
            Err(ConnectionError::DeadlinePassed)
        );
        // The peer waits for our answer, and says nothing more: a read that hears nothing sends it all the same.
        connection.set_deadline(Some(Instant::now() + Duration::from_millis(100)));
        assert_eq!(connection.receive(), Err(ConnectionError::DeadlinePassed));
        assert_eq!(peer.join().unwrap().0, Ok(ping));
    }

    #[test]
    fn passing_a_wait_cut_by_a_signal_goes_on() {
        assert!(ended_before_its_time(ErrorKind::Interrupted, None));
        assert!(ended_before_its_time(
            ErrorKind::Interrupted,
            Some(Instant::now())
        ));
    }

    /// Without a deadline, the I/O timeout is the end of the wait.
    #[test]
    fn neutral_a_timeout_without_a_deadline_ends_the_wait() {
        for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
            assert!(!ended_before_its_time(kind, None));
            assert!(ended_before_its_time(kind, Some(Instant::now())));
        }
    }

    #[test]
    fn breaking_any_other_failure_ends_the_wait() {
        for kind in [ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted] {
            assert!(!ended_before_its_time(kind, Some(Instant::now())));
        }
    }
    /// A node that never gives what it is asked for does not fill the memory: the oldest question is forgotten, and no other.
    #[test]
    fn breaking_one_late_block_too_many_takes_the_place_of_the_oldest() {
        let hash_of = |number: usize| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&number.to_le_bytes());
            BlockHash::from_hash(Hash256::from_bytes(bytes))
        };
        let (mut connection, _peer) = connection_and_its_peer(Duration::from_secs(20));

        for number in 0..=MAX_LATE_BLOCKS {
            connection.expect_late_block(hash_of(number));
        }

        assert_eq!(connection.late_blocks.len(), 1_000);
        assert!(!connection.take_late_block(hash_of(0)));
        assert!(connection.take_late_block(hash_of(1)));
        assert!(connection.take_late_block(hash_of(MAX_LATE_BLOCKS)));
    }

    /// A peer that takes one byte now and then holds a write no longer than one that takes nothing.
    #[test]
    fn breaking_a_peer_that_takes_byte_after_byte_is_given_up_after_the_timeout() {
        let start = Instant::now();
        let at_second = |second| start + Duration::from_secs(second);
        let mut patience = WritePatience::new(Duration::from_secs(10), start);

        for second in 1..10 {
            patience.note_taken(1, at_second(second));
            let time_left = Duration::from_secs(10 - second);
            assert_eq!(patience.time_left(at_second(second)), Ok(time_left));
        }
        patience.note_taken(1, at_second(10));

        let given_up = ConnectionError::Socket {
            operation: SocketOperation::Write,
            kind: ErrorKind::TimedOut,
        };
        assert_eq!(patience.time_left(at_second(10)), Err(given_up));
    }

    /// Each time that a peer took 16 KiB, at once or not, it has the whole timeout again.
    #[test]
    fn inverse_a_peer_that_took_enough_has_the_whole_timeout_again() {
        let start = Instant::now();
        let at_second = |second| start + Duration::from_secs(second);
        let whole_timeout = Duration::from_secs(10);
        let mut patience = WritePatience::new(whole_timeout, start);

        patience.note_taken(LEAST_PROGRESS_BYTES - 1, at_second(4));
        assert_eq!(patience.time_left(at_second(4)), Ok(Duration::from_secs(6)));
        patience.note_taken(1, at_second(9));
        assert_eq!(patience.time_left(at_second(9)), Ok(whole_timeout));
        patience.note_taken(LEAST_PROGRESS_BYTES, at_second(18));
        assert_eq!(patience.time_left(at_second(18)), Ok(whole_timeout));
    }

    /// A peer on a slow line takes all that we send, a little at a time: it is waited for, however long that takes.
    #[test]
    fn passing_a_slow_peer_that_takes_it_all_is_waited_for() {
        const IO_TIMEOUT: Duration = Duration::from_secs(1);
        /// More than the buffers of both sides hold: the rest waits here for the peer.
        const SENT_BYTES: usize = 20 << 20;
        const TAKEN_AT_ONCE_BYTES: usize = 200_000;
        const REST: Duration = Duration::from_millis(50);
        let (mut connection, mut peer_stream) = connection_and_its_peer(IO_TIMEOUT);
        let slow_peer = thread::spawn(move || {
            let mut chunk = vec![0; TAKEN_AT_ONCE_BYTES];
            let mut taken_bytes = 0;
            while let Ok(size_bytes @ 1..) = peer_stream.read(&mut chunk) {
                taken_bytes += size_bytes;
                thread::sleep(REST);
            }
            taken_bytes
        });
        connection.unwritten = vec![7; SENT_BYTES];

        let started = Instant::now();
        let written = connection.write_queued();
        let waited = started.elapsed();

        assert_eq!(written, Ok(()));
        assert!(
            waited > IO_TIMEOUT,
            "it had nothing to wait for: {waited:?}"
        );
        drop(connection);
        assert_eq!(slow_peer.join().unwrap(), SENT_BYTES);
    }

    /// With larger pieces, a peer that makes the progress asked for in each timeout would look like one that takes nothing.
    #[test]
    fn derived_what_windows_is_given_at_once_is_the_least_progress() {
        let expected = if cfg!(windows) {
            LEAST_PROGRESS_BYTES
        } else {
            usize::MAX
        };
        assert_eq!(MOST_WRITTEN_AT_ONCE_BYTES, expected);
    }

    /// The last words of a peer that left take several reads, and something of ours, that it will never take, waits.
    #[cfg(not(windows))]
    #[test]
    fn passing_last_words_longer_than_one_read_are_heard_to_their_end() {
        const READ_BYTES: usize = 10;
        let (mut connection, mut peer_stream) = connection_and_its_peer(Duration::from_secs(20));
        connection.unwritten = vec![7; 32 << 20];
        connection.set_deadline(Some(Instant::now() + Duration::from_millis(200)));
        assert_eq!(
            connection.write_queued(),
            Err(ConnectionError::DeadlinePassed)
        );
        connection.set_deadline(None);
        connection.read_chunk.truncate(READ_BYTES);
        let last_words = NetworkMessage::Pong(PingNonce(8));
        let bytes = encode_v1_message(Network::Regtest, &last_words.to_frame()).unwrap();
        assert!(bytes.len() > 3 * READ_BYTES);

        peer_stream.write_all(&bytes).unwrap();
        drop(peer_stream);
        thread::sleep(Duration::from_millis(50));

        assert_eq!(connection.receive(), Ok(last_words));
    }

    /// What a connection prints of itself in a log: neither its buffer of 64 KiB, nor what waits in it.
    #[test]
    fn derived_a_connection_prints_in_a_few_lines() {
        let (mut connection, _peer) = connection_and_its_peer(Duration::from_secs(20));
        connection
            .heard
            .push(NetworkMessage::Ping(PingNonce(5)).to_frame());

        let printed = format!("{connection:?}");

        assert!(printed.len() < 500, "{printed}");
        assert!(printed.contains("heard_messages: 1"), "{printed}");
    }
}
