// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the two transports share: the events they hand back, their errors, and the
//! [`Transport`] that holds either one.
//!
//! A transport never touches a socket. It is fed the bytes received, hands back the messages
//! they complete, and keeps the bytes to send until the caller takes them. This keeps every
//! protocol rule testable without a network, and leaves the caller free to choose an
//! input-output model.

use std::error::Error;
use std::fmt;

use bitcoin2050_primitives::BlockHeader;

use crate::command::{CommandName, CommandNameError};
use crate::constants::CHECKSUM_SIZE_BYTES;
use crate::message::MessageFrame;
use crate::network::{Network, NetworkMagic};
use crate::proof_of_work::check_proof_of_work;
use crate::v1_transport::V1Transport;
use crate::v2_transport::{HandshakeSecrets, SessionId, V2Step, V2Transport};

/// A message the transport read completely but throws away, as nodes do, without closing the
/// connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DroppedMessage {
    /// v1: the checksum does not match the payload (nodes log "Header error: Wrong checksum").
    ChecksumMismatch {
        /// The command field, as received.
        command_field: [u8; 12],
        /// Size of the payload thrown away.
        payload_size_bytes: usize,
        /// The first bytes of the hash of the payload.
        expected: [u8; CHECKSUM_SIZE_BYTES],
        /// Those that the header gave.
        received: [u8; CHECKSUM_SIZE_BYTES],
    },
    /// The message type name is not printable ASCII followed by zeros (nodes log "Invalid
    /// message type").
    InvalidCommandName {
        /// What is wrong with it.
        reason: CommandNameError,
    },
    /// v2: a one-byte message type this crate does not know (nodes ignore it too).
    UnknownShortMessageId {
        /// The identifier received.
        message_id: u8,
    },
    /// v2: a packet whose contents hold no message type.
    EmptyContents,
    /// v2: a long message type cut short (nodes log "invalid message type").
    TruncatedLongMessageType {
        /// Size of the contents received.
        contents_size_bytes: usize,
    },
}

impl fmt::Display for DroppedMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DroppedMessage::ChecksumMismatch {
                command_field,
                payload_size_bytes,
                ..
            } => write!(
                formatter,
                "v1 message \"{}\" of {payload_size_bytes} payload bytes dropped: wrong checksum",
                without_padding(command_field).escape_ascii()
            ),
            DroppedMessage::InvalidCommandName { reason } => {
                write!(formatter, "message dropped: {reason}")
            }
            DroppedMessage::UnknownShortMessageId { message_id } => write!(
                formatter,
                "v2 message dropped: unknown one-byte message type {message_id}"
            ),
            DroppedMessage::EmptyContents => {
                formatter.write_str("v2 packet dropped: its contents hold no message type")
            }
            DroppedMessage::TruncatedLongMessageType {
                contents_size_bytes,
            } => write!(
                formatter,
                "v2 packet of {contents_size_bytes} content bytes dropped: its message type is cut \
                 short"
            ),
        }
    }
}

impl Error for DroppedMessage {}

/// The command field up to the zeros that pad it.
fn without_padding(command_field: &[u8]) -> &[u8] {
    let name_length = command_field
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last_byte| last_byte.saturating_add(1));
    command_field.get(..name_length).unwrap_or(command_field)
}

/// What a transport hands back after receiving bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportEvent {
    /// A complete message, ready to decode.
    Message(MessageFrame),
    /// A message thrown away without closing the connection.
    Dropped(DroppedMessage),
}

/// What a transport made of received bytes: the events they completed, in order, and
/// the failure that ended the connection, if any.
///
/// Both come back together, so that the outcome never depends on how the network split the
/// bytes: a message completed before a fatal error is handed back whether it arrived in the
/// same read as the error or in an earlier one. Once a transport has failed it stays failed:
/// every later call returns the same failure and no event (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ReceiveOutcome {
    /// The events completed, in order.
    pub events: Vec<TransportEvent>,
    /// The bytes each event took on the wire, one per event and in the same order: header and
    /// checksum in v1, length, header and tag in v2, what nodes count per message type. The v2
    /// handshake and decoys are no event.
    pub event_wire_sizes_bytes: Vec<usize>,
    /// The failure that ended the connection: it must be closed.
    pub failure: Option<TransportError>,
}

impl ReceiveOutcome {
    /// Adds `event`, which took `wire_size_bytes` on the wire.
    pub fn push_event(&mut self, event: TransportEvent, wire_size_bytes: usize) {
        self.events.push(event);
        self.event_wire_sizes_bytes.push(wire_size_bytes);
    }

    /// Each event with the bytes it took on the wire, in order.
    pub fn into_events_with_wire_sizes(self) -> impl Iterator<Item = (TransportEvent, usize)> {
        self.events.into_iter().zip(self.event_wire_sizes_bytes)
    }
}

/// A message whose bytes entered the bytes to send, and what they take on the wire: nodes count
/// the bytes sent per message type, the v2 handshake left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SentMessage {
    /// Its type.
    pub command: CommandName,
    /// Its bytes on the wire: header and checksum in v1, length, header and tag in v2.
    pub wire_size_bytes: usize,
}

/// The most messages noted between two takings of the bytes to send. Nobody queues so many before
/// writing; a caller that never reads the notes keeps no more.
pub const MAX_SENT_MESSAGES_NOTED: usize = 1_000;

/// The notes on the messages of the bytes to send. A caller may never read them: they go with the
/// bytes they are about, as soon as the next message is queued, and stay within
/// [`MAX_SENT_MESSAGES_NOTED`]. A peer that makes us answer cannot grow them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SentMessageNotes {
    notes: Vec<SentMessage>,
    /// Whether the caller took the bytes these notes are about.
    are_their_bytes_taken: bool,
}

impl SentMessageNotes {
    /// Notes a message whose bytes were just added to those to send.
    pub(crate) fn add(&mut self, sent: SentMessage) {
        if self.are_their_bytes_taken {
            self.notes.clear();
            self.are_their_bytes_taken = false;
        }
        if self.notes.len() < MAX_SENT_MESSAGES_NOTED {
            self.notes.push(sent);
        }
    }

    /// The caller takes the bytes to send.
    pub(crate) fn note_bytes_taken(&mut self) {
        self.are_their_bytes_taken = true;
    }

    /// The notes, emptied.
    pub(crate) fn take(&mut self) -> Vec<SentMessage> {
        std::mem::take(&mut self.notes)
    }
}

/// A state the transport's logic excludes: met only through a defect of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportDefect {
    /// The v2 ciphers were needed before the key exchange set them up.
    CipherMissing,
    /// Our ephemeral secrets were needed after they were dropped.
    SecretsMissing,
    /// A sealed or decrypted packet had no header byte, which the size check excludes.
    PacketHeaderMissing,
    /// A packet counter's place within its key did not fit 32 bits.
    CounterOutOfRange,
    /// A decrypted 24-bit length did not fit a `usize`.
    LengthOutOfRange,
}

impl fmt::Display for TransportDefect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            TransportDefect::CipherMissing => "the v2 ciphers were needed before the key exchange",
            TransportDefect::SecretsMissing => {
                "the ephemeral secrets were needed after they were dropped"
            }
            TransportDefect::PacketHeaderMissing => "a v2 packet had no header byte",
            TransportDefect::CounterOutOfRange => {
                "the place of a v2 packet within its key did not fit 32 bits"
            }
            TransportDefect::LengthOutOfRange => "a decrypted v2 length did not fit a usize",
        })
    }
}

impl Error for TransportDefect {}

/// Why a connection cannot go on: the peer is gone, hostile or on another network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// v1: the message does not start with our network's magic.
    WrongNetworkMagic {
        /// Our network's magic.
        expected: NetworkMagic,
        /// The four bytes received.
        received: [u8; 4],
    },
    /// v1: a payload larger than any valid message.
    PayloadTooLarge {
        /// The command field, as received.
        command_field: [u8; 12],
        /// The size announced, in bytes.
        announced_bytes: u64,
        /// [`crate::constants::MAX_MESSAGE_PAYLOAD_BYTES`].
        limit_bytes: usize,
    },
    /// v2: a packet whose contents are larger than any valid message.
    PacketTooLarge {
        /// The contents size announced, in bytes.
        announced_contents_bytes: usize,
        /// The largest contents a valid message has, in bytes.
        limit_bytes: usize,
    },
    /// One of our own messages is too large for the transport.
    MessageTooLargeToSend {
        /// Size of what was to be sent, in bytes.
        size_bytes: usize,
        /// The largest size the transport carries.
        limit_bytes: usize,
    },
    /// v2 responder: the peer started a v1 `version` message with another network's magic.
    V1PeerOnAnotherNetwork {
        /// The four bytes received in place of our magic.
        received_magic: [u8; 4],
    },
    /// v2: no garbage terminator within the largest garbage allowed (nodes log "missing garbage
    /// terminator").
    MissingGarbageTerminator {
        /// Bytes received after the key without a terminator.
        received_bytes: usize,
    },
    /// v2: a packet that does not authenticate: altered, from another session, or out of order
    /// (nodes log "packet decryption failure").
    PacketAuthenticationFailed {
        /// Number of packets received before this one.
        packet_index: u64,
    },
    /// v2: HKDF refused the output asked for; it does only above 255 × 32 bytes, far
    /// beyond the 32 bytes BIP324 asks for.
    KeyDerivationRefused,
    /// v2: the `ChaCha20` keystream of one key ran out; it does only after 256 GiB, and a
    /// length key serves 224 chunks of 3 bytes.
    KeystreamExhausted,
    /// v2: the AEAD refused to encrypt; `RustCrypto` refuses only messages far larger than
    /// the transport carries.
    EncryptionRefused,
    /// v2: a cipher of the connection used its last nonce, after 2^64 - 1 packets or length
    /// chunks; the next one would reuse a nonce. Out of reach in practice, refused rather than
    /// saturated or wrapped.
    PacketCounterExhausted,
    /// A state the transport's own logic excludes was met: a defect of this crate, reported
    /// rather than hidden behind a silent success.
    InternalDefect(TransportDefect),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::WrongNetworkMagic { expected, received } => write!(
                formatter,
                "v1 message starts with {received:02x?}, expected magic {:02x?}",
                expected.as_bytes()
            ),
            TransportError::PayloadTooLarge {
                announced_bytes,
                limit_bytes,
                ..
            } => write!(
                formatter,
                "v1 payload of {announced_bytes} bytes announced, limit {limit_bytes}"
            ),
            TransportError::PacketTooLarge {
                announced_contents_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "v2 packet of {announced_contents_bytes} content bytes announced, limit {limit_bytes}"
            ),
            TransportError::MessageTooLargeToSend {
                size_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "message of {size_bytes} bytes cannot be sent, limit {limit_bytes}"
            ),
            TransportError::V1PeerOnAnotherNetwork { received_magic } => write!(
                formatter,
                "v1 peer of another network, magic {received_magic:02x?}"
            ),
            TransportError::MissingGarbageTerminator { received_bytes } => write!(
                formatter,
                "no v2 garbage terminator in the {received_bytes} bytes after the key"
            ),
            TransportError::PacketAuthenticationFailed { packet_index } => {
                write!(formatter, "v2 packet {packet_index} does not authenticate")
            }
            TransportError::KeyDerivationRefused => {
                formatter.write_str("HKDF refused the v2 key derivation")
            }
            TransportError::KeystreamExhausted => {
                formatter.write_str("the v2 length keystream ran out")
            }
            TransportError::EncryptionRefused => {
                formatter.write_str("the AEAD refused to encrypt a v2 packet")
            }
            TransportError::PacketCounterExhausted => {
                formatter.write_str("a v2 packet counter used its last nonce")
            }
            TransportError::InternalDefect(defect) => {
                write!(formatter, "transport defect: {defect}")
            }
        }
    }
}

impl Error for TransportError {}

/// The one message read before its end: a block announced, that nobody asked for. It starts with the header of the block.
const BLOCK_ANNOUNCEMENT: &str = "cmpctblock";
/// The size of a block header.
const HEADER_SIZE_BYTES: usize = 80;
/// The most kept of a message that is read before its end.
pub(crate) const MOST_READ_AHEAD_BYTES: usize = HEADER_SIZE_BYTES;

/// The type of a message still being received, and what is there of its payload, unproven.
pub(crate) struct UnfinishedMessage {
    pub(crate) command: CommandName,
    pub(crate) payload_start: Vec<u8>,
}

/// Which protocol a connection speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// v1: the original, unencrypted protocol.
    V1Plaintext,
    /// v2: the encrypted protocol of BIP324.
    V2Encrypted,
}

/// The transport of one connection, v1 or v2. A v2 responder becomes v1 by itself when
/// the peer turns out to speak v1, as BIP324 prescribes.
#[derive(Debug)]
pub enum Transport {
    /// v1.
    Plaintext(V1Transport),
    /// v2, still in its key exchange or established.
    Encrypted(Box<V2Transport>),
}

impl Transport {
    /// A v1 transport, for either side.
    #[must_use]
    pub fn new_v1(network: Network) -> Self {
        Transport::Plaintext(V1Transport::new(network))
    }

    /// A v2 transport that opens the connection: its key and garbage are ready to send.
    #[must_use]
    pub fn new_v2_initiator(network: Network, secrets: HandshakeSecrets) -> Self {
        Transport::Encrypted(Box::new(V2Transport::new_initiator(network, secrets)))
    }

    /// The transport of an accepted connection: v2 unless the first bytes are a v1
    /// `version` message of our network, in which case it becomes v1.
    #[must_use]
    pub fn new_responder(network: Network, secrets: HandshakeSecrets) -> Self {
        Transport::Encrypted(Box::new(V2Transport::new_responder(network, secrets)))
    }

    /// The protocol spoken now. A responder reads as v2 until the peer shows v1.
    #[must_use]
    pub fn kind(&self) -> TransportKind {
        match self {
            Transport::Plaintext(_) => TransportKind::V1Plaintext,
            Transport::Encrypted(_) => TransportKind::V2Encrypted,
        }
    }

    /// The BIP324 session identifier, once the v2 key exchange is done.
    #[must_use]
    pub fn session_id(&self) -> Option<SessionId> {
        match self {
            Transport::Plaintext(_) => None,
            Transport::Encrypted(v2_transport) => v2_transport.session_id(),
        }
    }

    /// Bytes received and kept for the element being read.
    #[must_use]
    pub fn buffered_byte_count(&self) -> usize {
        match self {
            Transport::Plaintext(v1_transport) => v1_transport.buffered_byte_count(),
            Transport::Encrypted(v2_transport) => v2_transport.buffered_byte_count(),
        }
    }

    /// Memory reserved for the element being read.
    #[must_use]
    pub fn reserved_byte_count(&self) -> usize {
        match self {
            Transport::Plaintext(v1_transport) => v1_transport.reserved_byte_count(),
            Transport::Encrypted(v2_transport) => v2_transport.reserved_byte_count(),
        }
    }

    /// The header of the block that is being announced, before the rest of its message: the message is a `cmpctblock`, and
    /// the header holds the work it claims, on this network. `None` in every other case. The announcement of a full block
    /// takes several round trips to arrive, and its header comes with the first bytes.
    ///
    /// **Nothing proves yet that the peer sent these 80 bytes**: the checksum of v1 needs the whole message, and so does the
    /// tag of v2, so that anybody on the way may have changed them. They prove themselves, by their work, and it is all that
    /// is read of a message before its end. Whatever comes of them says nothing of the peer: do not hold a header that turns
    /// out wrong against it before the message is whole.
    ///
    /// The transport is as it was, whatever becomes of the message.
    #[must_use]
    pub fn block_header_ahead(&self) -> Option<BlockHeader> {
        let (network, unfinished) = match self {
            Transport::Plaintext(v1_transport) => {
                (v1_transport.network(), v1_transport.unfinished_message()?)
            }
            Transport::Encrypted(v2_transport) => {
                (v2_transport.network(), v2_transport.unfinished_message()?)
            }
        };
        if unfinished.command.as_text() != BLOCK_ANNOUNCEMENT {
            return None;
        }
        let header_bytes = unfinished.payload_start.get(..HEADER_SIZE_BYTES)?;
        let header = BlockHeader::decode_exact(header_bytes).ok()?;
        check_proof_of_work(&header, network).ok()?;
        Some(header)
    }

    /// Queues a message; v2 holds it until the key exchange is done. When the peer of a
    /// responder shows v1 instead, the messages held leave in v1, in order.
    ///
    /// # Errors
    ///
    /// [`TransportError::MessageTooLargeToSend`], or a refusal of a cipher.
    pub fn queue_message(&mut self, frame: &MessageFrame) -> Result<(), TransportError> {
        match self {
            Transport::Plaintext(v1_transport) => v1_transport.queue_message(frame),
            Transport::Encrypted(v2_transport) => v2_transport.queue_message(frame),
        }
    }

    /// The bytes of the messages that wait for the keys of the connection: nobody can send them yet.
    #[must_use]
    pub fn waiting_message_bytes(&self) -> usize {
        match self {
            Transport::Plaintext(_) => 0,
            Transport::Encrypted(v2_transport) => v2_transport.waiting_message_bytes(),
        }
    }

    /// The bytes waiting to be sent, emptied.
    pub fn take_bytes_to_send(&mut self) -> Vec<u8> {
        match self {
            Transport::Plaintext(v1_transport) => v1_transport.take_bytes_to_send(),
            Transport::Encrypted(v2_transport) => v2_transport.take_bytes_to_send(),
        }
    }

    /// The messages of the bytes last taken with [`Self::take_bytes_to_send`], in order, emptied: they
    /// tell the bytes sent per message type; the rest of the bytes is the v2 handshake and decoys.
    ///
    /// Nobody has to read them: the next message queued forgets them. At most
    /// [`MAX_SENT_MESSAGES_NOTED`] are kept until the bytes are taken.
    pub fn take_sent_messages(&mut self) -> Vec<SentMessage> {
        match self {
            Transport::Plaintext(v1_transport) => v1_transport.take_sent_messages(),
            Transport::Encrypted(v2_transport) => v2_transport.take_sent_messages(),
        }
    }

    /// Feeds received bytes, in any split, and hands back the messages they complete
    /// and the failure that ended the connection, if any.
    pub fn receive_bytes(&mut self, bytes: &[u8]) -> ReceiveOutcome {
        let v2_step = match self {
            Transport::Plaintext(v1_transport) => return v1_transport.receive_bytes(bytes),
            Transport::Encrypted(v2_transport) => v2_transport.receive_bytes(bytes),
        };
        match v2_step {
            V2Step::Received(outcome) => outcome,
            V2Step::PeerSpeaksV1 {
                received_bytes,
                waiting_messages,
            } => self.fall_back_to_v1(&received_bytes, &waiting_messages),
        }
    }

    /// BIP324: a responder whose first 16 bytes are a v1 `version` header goes on in
    /// v1, with every byte received so far and every message that waited.
    fn fall_back_to_v1(
        &mut self,
        received_bytes: &[u8],
        waiting_messages: &[MessageFrame],
    ) -> ReceiveOutcome {
        let network = match self {
            Transport::Plaintext(v1_transport) => v1_transport.network(),
            Transport::Encrypted(v2_transport) => v2_transport.network(),
        };
        let mut v1_transport = V1Transport::continuing_from_v2(network, waiting_messages);
        let outcome = v1_transport.receive_bytes(received_bytes);
        *self = Transport::Plaintext(v1_transport);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SENT_MESSAGES_NOTED, SentMessage, Transport};
    use crate::command::CommandName;
    use crate::message::{MessageFrame, NetworkMessage, PingNonce};
    use crate::network::Network;
    use crate::v2_transport::HandshakeSecrets;

    fn message_of(payload_bytes: usize) -> MessageFrame {
        MessageFrame {
            command: CommandName::from_text("ping").unwrap(),
            payload: vec![0; payload_bytes],
        }
    }

    /// Both transports, ready to send.
    fn ready_transports() -> [Transport; 2] {
        let network = Network::Regtest;
        let secrets = || HandshakeSecrets::generate().unwrap();
        let mut encrypted = Transport::new_v2_initiator(network, secrets());
        let mut peer = Transport::new_responder(network, secrets());
        for _ in 0..2 {
            assert_eq!(
                peer.receive_bytes(&encrypted.take_bytes_to_send()).failure,
                None
            );
            assert_eq!(
                encrypted.receive_bytes(&peer.take_bytes_to_send()).failure,
                None
            );
        }
        [Transport::new_v1(network), encrypted]
    }

    fn sizes_of(notes: &[SentMessage]) -> usize {
        notes.iter().map(|sent| sent.wire_size_bytes).sum()
    }

    #[test]
    fn passing_the_notes_are_those_of_the_bytes_taken() {
        for mut transport in ready_transports() {
            transport.take_bytes_to_send();
            for payload_bytes in [8, 80, 800] {
                transport.queue_message(&message_of(payload_bytes)).unwrap();
            }

            let bytes = transport.take_bytes_to_send();
            let notes = transport.take_sent_messages();

            assert_eq!(notes.len(), 3);
            assert_eq!(sizes_of(&notes), bytes.len());
        }
    }

    /// Whoever never reads the notes keeps those of the last bytes, and no other.
    #[test]
    fn breaking_notes_nobody_reads_go_with_their_bytes() {
        for mut transport in ready_transports() {
            let ping = NetworkMessage::Ping(PingNonce(1)).to_frame();
            for _ in 0..10_000 {
                transport.queue_message(&ping).unwrap();
                transport.take_bytes_to_send();
            }
            assert_eq!(transport.take_sent_messages().len(), 1);
        }
    }

    /// Bytes nobody takes are the caller's to bound; their notes are bounded here.
    #[test]
    fn breaking_messages_queued_without_end_keep_a_bounded_number_of_notes() {
        for mut transport in ready_transports() {
            for _ in 0..MAX_SENT_MESSAGES_NOTED + 500 {
                transport.queue_message(&message_of(1)).unwrap();
            }
            assert_eq!(
                transport.take_sent_messages().len(),
                MAX_SENT_MESSAGES_NOTED
            );
        }
    }

    /// Taking the bytes again when there are none forgets nothing.
    #[test]
    fn neutral_taking_no_bytes_keeps_the_notes() {
        for mut transport in ready_transports() {
            transport.queue_message(&message_of(8)).unwrap();
            transport.take_bytes_to_send();
            assert_eq!(transport.take_bytes_to_send(), Vec::<u8>::new());
            assert_eq!(transport.take_sent_messages().len(), 1);
            assert_eq!(transport.take_sent_messages(), []);
        }
    }
}
