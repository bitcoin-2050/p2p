// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The v2 transport of BIP324: key exchange, garbage, version packet, then encrypted
//! packets.
//!
//! The receive side is a state machine fed with bytes in any split. Each state takes only the
//! bytes it needs, so the buffer never holds more than the current element: 16 bytes while
//! telling v1 from v2, 64 for the key, 4095 + 16 for the garbage and its terminator, and one
//! packet, whose size is checked before any memory is reserved for it. The states and their
//! limits are those of nodes.

#![warn(clippy::arithmetic_side_effects)]

mod cipher;
mod message_type;
mod secrets;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
mod waiting_messages;

pub use cipher::{PacketKind, Role};
pub use secrets::{HandshakeSecrets, SecretsError, SessionId};
#[cfg(any(test, feature = "test-support"))]
pub use testing::ComplicitInitiator;

#[cfg(test)]
mod transport_tests;
#[cfg(test)]
mod vector_tests;

use cipher::{PacketCipher, PacketContents, SessionKeys};
use message_type::EncodedMessageType;
use waiting_messages::WaitingMessages;

use crate::constants::{
    AEAD_TAG_SIZE_BYTES, ELLSWIFT_ENCODING_SIZE_BYTES, GARBAGE_TERMINATOR_SIZE_BYTES,
    MAX_GARBAGE_BYTES, MAX_MESSAGE_PAYLOAD_BYTES, MAX_V2_RECEIVED_CONTENTS_BYTES,
    NETWORK_MAGIC_SIZE_BYTES, PAYLOAD_RESERVE_STEP_BYTES, V1_PREFIX_SIZE_BYTES,
    V2_LENGTH_FIELD_SIZE_BYTES, V2_PACKET_HEADER_SIZE_BYTES,
};
use crate::message::{MessageFrame, MessageKind};
use crate::network::Network;
use crate::transport::{
    ReceiveOutcome, SentMessage, SentMessageNotes, TransportDefect, TransportError,
    UnfinishedMessage,
};

/// The contents of the transport version packet: empty in this version of BIP324.
const TRANSPORT_VERSION_CONTENTS: PacketContents<'static> = PacketContents {
    message_type: &[],
    payload: &[],
};

/// The largest receive buffer: the garbage and its terminator, before any packet.
const MAX_GARBAGE_AND_TERMINATOR_BYTES: usize = MAX_GARBAGE_BYTES + GARBAGE_TERMINATOR_SIZE_BYTES;

/// What receiving bytes led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2Step {
    /// The messages the bytes completed, possibly none, and the failure met, if any.
    Received(ReceiveOutcome),
    /// A responder saw a v1 `version` header of our network: the connection goes on in
    /// v1, starting with these bytes (everything received so far) and these messages.
    PeerSpeaksV1 {
        /// Every byte received, to feed to a v1 transport.
        received_bytes: Vec<u8>,
        /// The messages queued so far, in order: none was sent, v1 is to carry them.
        waiting_messages: Vec<MessageFrame>,
    },
}

/// Where the receiver is in the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiveState {
    /// Responder only: the first 16 bytes may still be a v1 `version` header.
    DetectingV1,
    /// Reading the peer's 64-byte key.
    Key,
    /// Reading the peer's garbage, up to its terminator.
    GarbageAndTerminator,
    /// Reading packets until the peer's transport version packet.
    VersionPacket,
    /// Reading packets that carry messages.
    Application,
}

/// The v2 transport of one connection.
pub struct V2Transport {
    network: Network,
    role: Role,
    /// Our ephemeral secrets, dropped as soon as the session keys are derived: BIP324
    /// asks for the key material to be wiped, for forward secrecy.
    secrets: Option<HandshakeSecrets>,
    receive_state: ReceiveState,
    receive_buffer: Vec<u8>,
    /// The contents size of the packet being read, once its length is decrypted.
    receive_contents_size: Option<usize>,
    /// The peer's garbage: the associated data of the first packet it sends.
    receive_associated_data: Vec<u8>,
    cipher: Option<PacketCipher>,
    send_buffer: Vec<u8>,
    /// The messages whose packets entered `send_buffer`.
    sent_messages: SentMessageNotes,
    /// Our garbage, until it serves as the associated data of our first packet.
    send_associated_data: Option<Vec<u8>>,
    /// The contents sizes of the decoys that wait for the key exchange.
    waiting_decoy_sizes: Vec<usize>,
    /// The messages that wait for the key exchange.
    waiting_messages: WaitingMessages,
    /// The fatal error met, if any: the transport then refuses every later byte.
    failure: Option<TransportError>,
}

impl std::fmt::Debug for V2Transport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("V2Transport")
            .field("network", &self.network)
            .field("role", &self.role)
            .field("receive_state", &self.receive_state)
            .field("buffered_bytes", &self.receive_buffer.len())
            .field("has_cipher", &self.cipher.is_some())
            .finish_non_exhaustive()
    }
}

impl V2Transport {
    /// The transport of a connection we open: our key and garbage are queued at once.
    #[must_use]
    pub fn new_initiator(network: Network, secrets: HandshakeSecrets) -> Self {
        let mut transport = V2Transport::new(network, Role::Initiator, secrets);
        transport.queue_key_and_garbage();
        transport.receive_state = ReceiveState::Key;
        transport
    }

    /// The transport of a connection the peer opened: our key is sent only once the
    /// first bytes show the peer is not a v1 node.
    #[must_use]
    pub fn new_responder(network: Network, secrets: HandshakeSecrets) -> Self {
        V2Transport::new(network, Role::Responder, secrets)
    }

    fn new(network: Network, role: Role, secrets: HandshakeSecrets) -> Self {
        let garbage = secrets.garbage().to_vec();
        V2Transport {
            network,
            role,
            secrets: Some(secrets),
            receive_state: ReceiveState::DetectingV1,
            receive_buffer: Vec::new(),
            receive_contents_size: None,
            receive_associated_data: Vec::new(),
            cipher: None,
            send_buffer: Vec::new(),
            sent_messages: SentMessageNotes::default(),
            send_associated_data: Some(garbage),
            waiting_decoy_sizes: Vec::new(),
            waiting_messages: WaitingMessages::default(),
            failure: None,
        }
    }

    /// The network of the connection.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Our side of the connection.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// The session identifier, once the keys are derived.
    #[must_use]
    pub fn session_id(&self) -> Option<SessionId> {
        self.cipher
            .as_ref()
            .map(|cipher| SessionId(*cipher.session_id()))
    }

    /// Whether the peer's version packet arrived: messages flow both ways.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.receive_state == ReceiveState::Application
    }

    /// Bytes received and kept for the element being read.
    #[must_use]
    pub fn buffered_byte_count(&self) -> usize {
        self.receive_buffer.len()
    }

    /// Memory reserved for the element being read: never more than one step of
    /// [`PAYLOAD_RESERVE_STEP_BYTES`] past the bytes received, nor past the element's own size.
    #[must_use]
    pub fn reserved_byte_count(&self) -> usize {
        self.receive_buffer.capacity()
    }

    /// Queues a message. Before the key exchange is done, it waits and goes out right
    /// after our version packet.
    ///
    /// # Errors
    ///
    /// [`TransportError::MessageTooLargeToSend`] for a payload above
    /// [`MAX_MESSAGE_PAYLOAD_BYTES`], whatever its name, or a refusal
    /// of a cipher.
    pub fn queue_message(&mut self, frame: &MessageFrame) -> Result<(), TransportError> {
        let message_type = EncodedMessageType::for_command(&frame.command);
        let type_size_bytes = message_type.as_bytes().len();
        refuse_contents_above_peer_limit(type_size_bytes.saturating_add(frame.payload.len()))?;
        refuse_payload_above_message_limit(frame.payload.len())?;
        if self.cipher.is_none() {
            self.waiting_messages.push(frame.clone());
            return Ok(());
        }
        self.encrypt_message(frame)
    }

    /// Queues a decoy packet of `contents_size_bytes` zero bytes, which the peer must
    /// ignore (BIP324). Queued before the key exchange, it goes out between our garbage
    /// terminator and our version packet, carrying our garbage as associated data.
    ///
    /// # Errors
    ///
    /// [`TransportError::MessageTooLargeToSend`] above what a peer accepts (nodes would close
    /// the connection), or a refusal of a cipher.
    pub fn queue_decoy(&mut self, contents_size_bytes: usize) -> Result<(), TransportError> {
        refuse_contents_above_peer_limit(contents_size_bytes)?;
        if self.cipher.is_none() {
            self.waiting_decoy_sizes.push(contents_size_bytes);
            return Ok(());
        }
        self.encrypt_decoy(contents_size_bytes)
    }

    /// The bytes of the messages queued before the keys are there.
    #[must_use]
    pub fn waiting_message_bytes(&self) -> usize {
        self.waiting_messages.size_bytes()
    }

    /// The bytes waiting to be sent, emptied.
    pub fn take_bytes_to_send(&mut self) -> Vec<u8> {
        self.sent_messages.note_bytes_taken();
        std::mem::take(&mut self.send_buffer)
    }

    /// The messages of the bytes last taken with `take_bytes_to_send`, emptied: the key, garbage,
    /// terminator, version packet and decoys are not among them. Read them before the next message is
    /// queued, which forgets them; at most
    /// [`MAX_SENT_MESSAGES_NOTED`](crate::transport::MAX_SENT_MESSAGES_NOTED).
    pub fn take_sent_messages(&mut self) -> Vec<SentMessage> {
        self.sent_messages.take()
    }

    /// Feeds received bytes, in any split. The outcome holds the messages completed and
    /// the failure met, if any; after a failure, every call returns it again.
    pub fn receive_bytes(&mut self, bytes: &[u8]) -> V2Step {
        let mut outcome = ReceiveOutcome::default();
        if let Some(failure) = self.failure {
            outcome.failure = Some(failure);
            return V2Step::Received(outcome);
        }
        let mut unread = bytes;
        while !unread.is_empty() {
            let taken_size_bytes = self.bytes_wanted().min(unread.len());
            let (taken, rest) = unread.split_at(taken_size_bytes);
            unread = rest;
            self.append_received(taken);
            match self.process_buffer(&mut outcome, unread) {
                Ok(None) => {}
                Ok(Some(received_bytes)) => {
                    return V2Step::PeerSpeaksV1 {
                        received_bytes,
                        waiting_messages: self.waiting_messages.take(),
                    };
                }
                Err(error) => {
                    self.failure = Some(error);
                    outcome.failure = Some(error);
                    break;
                }
            }
        }
        V2Step::Received(outcome)
    }

    /// Whether our ephemeral secret key is still held: only until the session keys are
    /// derived.
    #[must_use]
    pub fn holds_ephemeral_secret(&self) -> bool {
        self.secrets.is_some()
    }

    /// The message being received, and the start of its payload, decrypted but not authenticated: the tag comes last. The
    /// one exception to the rule that no such byte is read; see
    /// [`Transport::block_header_ahead`](crate::transport::Transport::block_header_ahead), its only reader. No counter and
    /// no key moves.
    pub(crate) fn unfinished_message(&self) -> Option<UnfinishedMessage> {
        if self.receive_state != ReceiveState::Application || self.failure.is_some() {
            return None;
        }
        self.receive_contents_size?;
        let start = self
            .cipher
            .as_ref()?
            .start_of_packet(&self.receive_buffer)?;
        let (command, payload_start) = message_type::split_start(&start)?;
        Some(UnfinishedMessage {
            command,
            payload_start: payload_start.to_vec(),
        })
    }

    /// How many more bytes the current element needs. Never zero: every state processes
    /// its buffer as soon as it is complete.
    fn bytes_wanted(&self) -> usize {
        let buffered = self.receive_buffer.len();
        let wanted = match self.receive_state {
            ReceiveState::DetectingV1 => V1_PREFIX_SIZE_BYTES.saturating_sub(buffered),
            ReceiveState::Key => ELLSWIFT_ENCODING_SIZE_BYTES.saturating_sub(buffered),
            // The terminator can end anywhere: past its first 16 bytes, one at a time.
            ReceiveState::GarbageAndTerminator => GARBAGE_TERMINATOR_SIZE_BYTES
                .saturating_sub(buffered)
                .max(1),
            ReceiveState::VersionPacket | ReceiveState::Application => {
                match self.receive_contents_size {
                    None => V2_LENGTH_FIELD_SIZE_BYTES.saturating_sub(buffered),
                    Some(contents_size) => {
                        sealed_packet_size(contents_size).saturating_sub(buffered)
                    }
                }
            }
        };
        wanted.max(1)
    }

    /// Appends received bytes; a packet's buffer grows a step at a time, never past the
    /// packet's own size.
    fn append_received(&mut self, taken: &[u8]) {
        if let Some(contents_size) = self.receive_contents_size {
            let needed_bytes = self.receive_buffer.len().saturating_add(taken.len());
            if needed_bytes > self.receive_buffer.capacity() {
                let target_capacity = needed_bytes
                    .saturating_add(PAYLOAD_RESERVE_STEP_BYTES)
                    .min(sealed_packet_size(contents_size));
                let additional = target_capacity.saturating_sub(self.receive_buffer.len());
                self.receive_buffer.reserve_exact(additional);
            }
        }
        self.receive_buffer.extend_from_slice(taken);
    }

    /// Acts on the buffer of the current state. Returns the received bytes when the
    /// peer turns out to speak v1.
    fn process_buffer(
        &mut self,
        outcome: &mut ReceiveOutcome,
        unread: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        match self.receive_state {
            ReceiveState::DetectingV1 => Ok(self.process_v1_detection(unread)),
            ReceiveState::Key => {
                self.process_key()?;
                Ok(None)
            }
            ReceiveState::GarbageAndTerminator => {
                self.process_garbage()?;
                Ok(None)
            }
            ReceiveState::VersionPacket | ReceiveState::Application => {
                self.process_packet_bytes(outcome)?;
                Ok(None)
            }
        }
    }

    /// BIP324 `respond_v2_handshake`: as soon as a byte differs from the v1 prefix, the
    /// peer speaks v2 and we send our key; 16 matching bytes mean v1.
    fn process_v1_detection(&mut self, unread: &[u8]) -> Option<Vec<u8>> {
        let v1_prefix = v1_prefix(self.network);
        let is_still_v1_prefix = v1_prefix.starts_with(&self.receive_buffer);
        if !is_still_v1_prefix {
            self.receive_state = ReceiveState::Key;
            self.queue_key_and_garbage();
            return None;
        }
        if self.receive_buffer.len() < V1_PREFIX_SIZE_BYTES {
            return None;
        }
        let mut received_bytes = std::mem::take(&mut self.receive_buffer);
        received_bytes.extend_from_slice(unread);
        Some(received_bytes)
    }

    /// Once the peer's 64-byte key is complete, derives the session and sends our
    /// garbage terminator, decoys and version packet.
    fn process_key(&mut self) -> Result<(), TransportError> {
        self.refuse_v1_peer_of_another_network()?;
        let Ok(their_ellswift) =
            <[u8; ELLSWIFT_ENCODING_SIZE_BYTES]>::try_from(self.receive_buffer.as_slice())
        else {
            return Ok(());
        };
        let Some(secrets) = self.secrets.take() else {
            return Err(TransportError::InternalDefect(
                TransportDefect::SecretsMissing,
            ));
        };
        let shared_secret = secrets.shared_secret(their_ellswift, self.role);
        drop(secrets);
        let keys = SessionKeys::derive(&shared_secret, self.network.magic())?;
        let cipher = PacketCipher::new(&keys, self.role);
        self.send_buffer
            .extend_from_slice(cipher.send_garbage_terminator());
        self.cipher = Some(cipher);
        self.receive_buffer.clear();
        self.receive_state = ReceiveState::GarbageAndTerminator;
        self.send_first_packets()
    }

    /// BIP324: a responder whose bytes 4 to 16 spell a v1 `version` header with another magic
    /// is talking to a v1 node of another network (nodes disconnect it too).
    fn refuse_v1_peer_of_another_network(&self) -> Result<(), TransportError> {
        if self.role != Role::Responder {
            return Ok(());
        }
        let Some(received_header) = self.receive_buffer.get(..V1_PREFIX_SIZE_BYTES) else {
            return Ok(());
        };
        let (received_magic, received_command) = received_header.split_at(NETWORK_MAGIC_SIZE_BYTES);
        let version_command = MessageKind::Version.command();
        if received_command != version_command.as_field() {
            return Ok(());
        }
        let mut magic = [0_u8; NETWORK_MAGIC_SIZE_BYTES];
        magic.copy_from_slice(received_magic);
        Err(TransportError::V1PeerOnAnotherNetwork {
            received_magic: magic,
        })
    }

    /// Looks for the garbage terminator at the end of the buffer.
    fn process_garbage(&mut self) -> Result<(), TransportError> {
        let Some(cipher) = self.cipher.as_ref() else {
            return Err(TransportError::InternalDefect(
                TransportDefect::CipherMissing,
            ));
        };
        let buffered = self.receive_buffer.len();
        let terminator_start = buffered.checked_sub(GARBAGE_TERMINATOR_SIZE_BYTES);
        let Some(terminator_start) = terminator_start else {
            return Ok(());
        };
        // Not in constant time, nor do nodes: the peer knows this terminator, and an observer
        // learns nothing from the timing.
        let ends_with_terminator = self.receive_buffer.get(terminator_start..)
            == Some(cipher.receive_garbage_terminator());
        if ends_with_terminator {
            self.receive_buffer.truncate(terminator_start);
            self.receive_associated_data = std::mem::take(&mut self.receive_buffer);
            self.receive_state = ReceiveState::VersionPacket;
            return Ok(());
        }
        if buffered >= MAX_GARBAGE_AND_TERMINATOR_BYTES {
            return Err(TransportError::MissingGarbageTerminator {
                received_bytes: buffered,
            });
        }
        Ok(())
    }

    /// Reads a packet: its length first, checked against the limit, then the rest.
    fn process_packet_bytes(&mut self, outcome: &mut ReceiveOutcome) -> Result<(), TransportError> {
        let Some(cipher) = self.cipher.as_mut() else {
            return Err(TransportError::InternalDefect(
                TransportDefect::CipherMissing,
            ));
        };
        let Some(contents_size) = self.receive_contents_size else {
            let Ok(length_field) =
                <[u8; V2_LENGTH_FIELD_SIZE_BYTES]>::try_from(self.receive_buffer.as_slice())
            else {
                return Ok(());
            };
            let contents_size = cipher.decrypt_length(length_field)?;
            if contents_size > MAX_V2_RECEIVED_CONTENTS_BYTES {
                return Err(TransportError::PacketTooLarge {
                    announced_contents_bytes: contents_size,
                    limit_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES,
                });
            }
            self.receive_contents_size = Some(contents_size);
            self.receive_buffer.clear();
            return Ok(());
        };
        if self.receive_buffer.len() < sealed_packet_size(contents_size) {
            return Ok(());
        }
        let sealed = std::mem::take(&mut self.receive_buffer);
        let wire_size_bytes = V2_LENGTH_FIELD_SIZE_BYTES.saturating_add(sealed.len());
        self.receive_contents_size = None;
        let associated_data = std::mem::take(&mut self.receive_associated_data);
        let packet = cipher.decrypt_packet(sealed, &associated_data)?;
        self.deliver_packet(packet, wire_size_bytes, outcome);
        Ok(())
    }

    /// Decoys are skipped; the first genuine packet is the peer's version packet, whose
    /// contents are ignored (BIP324); every later one carries a message.
    fn deliver_packet(
        &mut self,
        packet: cipher::DecryptedPacket,
        wire_size_bytes: usize,
        outcome: &mut ReceiveOutcome,
    ) {
        if packet.kind == PacketKind::Decoy {
            return;
        }
        match self.receive_state {
            ReceiveState::Application => {
                let event = message_type::decode_contents(packet.contents);
                outcome.push_event(event, wire_size_bytes);
            }
            ReceiveState::VersionPacket => self.receive_state = ReceiveState::Application,
            // Packets are only read in the two states above.
            ReceiveState::DetectingV1 | ReceiveState::Key | ReceiveState::GarbageAndTerminator => {}
        }
    }

    fn queue_key_and_garbage(&mut self) {
        let Some(secrets) = self.secrets.as_ref() else {
            return;
        };
        self.send_buffer
            .extend_from_slice(&secrets.ellswift_bytes());
        self.send_buffer.extend_from_slice(secrets.garbage());
    }

    /// Encrypts what waited for the key exchange: the decoys, then our version packet, then
    /// the messages (BIP324 `complete_handshake`).
    fn send_first_packets(&mut self) -> Result<(), TransportError> {
        for contents_size_bytes in std::mem::take(&mut self.waiting_decoy_sizes) {
            self.encrypt_decoy(contents_size_bytes)?;
        }
        self.encrypt_and_queue(&TRANSPORT_VERSION_CONTENTS, PacketKind::Genuine)?;
        for frame in self.waiting_messages.take() {
            self.encrypt_message(&frame)?;
        }
        Ok(())
    }

    fn encrypt_message(&mut self, frame: &MessageFrame) -> Result<(), TransportError> {
        let message_type = EncodedMessageType::for_command(&frame.command);
        let contents = PacketContents {
            message_type: message_type.as_bytes(),
            payload: &frame.payload,
        };
        let size_before_bytes = self.send_buffer.len();
        self.encrypt_and_queue(&contents, PacketKind::Genuine)?;
        self.sent_messages.add(SentMessage {
            command: frame.command,
            wire_size_bytes: self.send_buffer.len().saturating_sub(size_before_bytes),
        });
        Ok(())
    }

    fn encrypt_decoy(&mut self, contents_size_bytes: usize) -> Result<(), TransportError> {
        let contents = PacketContents {
            message_type: &[],
            payload: &vec![0_u8; contents_size_bytes],
        };
        self.encrypt_and_queue(&contents, PacketKind::Decoy)
    }

    /// Encrypts one packet; the first one carries our garbage as associated data.
    fn encrypt_and_queue(
        &mut self,
        contents: &PacketContents<'_>,
        kind: PacketKind,
    ) -> Result<(), TransportError> {
        let Some(cipher) = self.cipher.as_mut() else {
            return Err(TransportError::InternalDefect(
                TransportDefect::CipherMissing,
            ));
        };
        // Our garbage is the associated data of our first packet only (BIP324).
        let associated_data = self.send_associated_data.take().unwrap_or_default();
        cipher.append_packet(&mut self.send_buffer, contents, &associated_data, kind)
    }
}

/// The one rule on the size of what we send: no more contents than a peer accepts (nodes log
/// "packet too large"), for messages and decoys alike.
fn refuse_contents_above_peer_limit(contents_size_bytes: usize) -> Result<(), TransportError> {
    if contents_size_bytes > MAX_V2_RECEIVED_CONTENTS_BYTES {
        return Err(TransportError::MessageTooLargeToSend {
            size_bytes: contents_size_bytes,
            limit_bytes: MAX_V2_RECEIVED_CONTENTS_BYTES,
        });
    }
    Ok(())
}

/// A short name leaves room for a few bytes more in a packet than a message may have: they would not leave in v1, and other
/// nodes take a message for the same one whatever the length of its name.
fn refuse_payload_above_message_limit(payload_size_bytes: usize) -> Result<(), TransportError> {
    if payload_size_bytes > MAX_MESSAGE_PAYLOAD_BYTES {
        return Err(TransportError::MessageTooLargeToSend {
            size_bytes: payload_size_bytes,
            limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// The bytes after a length field: header byte, contents and tag.
fn sealed_packet_size(contents_size: usize) -> usize {
    contents_size
        .saturating_add(V2_PACKET_HEADER_SIZE_BYTES)
        .saturating_add(AEAD_TAG_SIZE_BYTES)
}

/// The 16 bytes a v1 peer of `network` sends first: its magic and `version` padded.
fn v1_prefix(network: Network) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(V1_PREFIX_SIZE_BYTES);
    prefix.extend_from_slice(network.magic().as_bytes());
    prefix.extend_from_slice(MessageKind::Version.command().as_field());
    prefix
}
