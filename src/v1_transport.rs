// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The v1 transport: a 24-byte header (network magic, command, payload length, checksum)
//! then the payload, in the clear.
//!
//! Receiving follows nodes: a wrong magic or a payload above the limit closes the connection as
//! soon as the header is complete, before any payload memory is reserved; a wrong checksum or
//! an invalid command name only drops the message. Payload memory grows with the bytes actually
//! received, a step at a time.

#![warn(clippy::arithmetic_side_effects)]

use bitcoin2050_primitives::Hash256;

use crate::command::CommandName;
use crate::constants::{
    CHECKSUM_SIZE_BYTES, COMMAND_SIZE_BYTES, MAX_MESSAGE_PAYLOAD_BYTES, NETWORK_MAGIC_SIZE_BYTES,
    PAYLOAD_LENGTH_SIZE_BYTES, PAYLOAD_RESERVE_STEP_BYTES, V1_HEADER_SIZE_BYTES,
};
use crate::message::MessageFrame;
use crate::network::Network;
use crate::transport::{
    DroppedMessage, MOST_READ_AHEAD_BYTES, ReceiveOutcome, SentMessage, SentMessageNotes,
    TransportError, TransportEvent, UnfinishedMessage,
};

/// The four checksum bytes of a payload: the start of its double SHA-256.
#[must_use]
pub fn payload_checksum(payload: &[u8]) -> [u8; CHECKSUM_SIZE_BYTES] {
    let digest = Hash256::double_sha256(payload);
    let mut checksum = [0_u8; CHECKSUM_SIZE_BYTES];
    for (slot, byte) in checksum.iter_mut().zip(digest.as_bytes()) {
        *slot = *byte;
    }
    checksum
}

/// The v1 bytes of a message.
///
/// # Errors
///
/// [`TransportError::MessageTooLargeToSend`] when the payload is above
/// [`MAX_MESSAGE_PAYLOAD_BYTES`]: a peer would close the connection.
pub fn encode_v1_message(
    network: Network,
    frame: &MessageFrame,
) -> Result<Vec<u8>, TransportError> {
    let mut encoded = Vec::new();
    append_v1_message(network, frame, &mut encoded)?;
    Ok(encoded)
}

/// Appends a complete v1 message to `encoded`; how many bytes it takes there.
fn append_v1_message(
    network: Network,
    frame: &MessageFrame,
    encoded: &mut Vec<u8>,
) -> Result<usize, TransportError> {
    let payload_size_bytes = frame.payload.len();
    let too_large = TransportError::MessageTooLargeToSend {
        size_bytes: payload_size_bytes,
        limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES,
    };
    if payload_size_bytes > MAX_MESSAGE_PAYLOAD_BYTES {
        return Err(too_large);
    }
    let Ok(payload_length_field) = u32::try_from(payload_size_bytes) else {
        return Err(too_large);
    };
    let wire_size_bytes = V1_HEADER_SIZE_BYTES.saturating_add(payload_size_bytes);
    encoded.reserve(wire_size_bytes);
    encoded.extend_from_slice(network.magic().as_bytes());
    encoded.extend_from_slice(frame.command.as_field());
    encoded.extend_from_slice(&payload_length_field.to_le_bytes());
    encoded.extend_from_slice(&payload_checksum(&frame.payload));
    encoded.extend_from_slice(&frame.payload);
    Ok(wire_size_bytes)
}

/// A complete v1 header whose magic and size were accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AcceptedHeader {
    command_field: [u8; COMMAND_SIZE_BYTES],
    payload_size_bytes: usize,
    checksum: [u8; CHECKSUM_SIZE_BYTES],
}

/// Where the receiver is in the current message.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReceiveState {
    /// Reading the 24 header bytes.
    Header(Vec<u8>),
    /// Reading the payload announced by an accepted header.
    Payload {
        header: AcceptedHeader,
        payload: Vec<u8>,
    },
}

/// The v1 transport of one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Transport {
    network: Network,
    receive_state: ReceiveState,
    send_buffer: Vec<u8>,
    /// The messages whose bytes entered `send_buffer`.
    sent_messages: SentMessageNotes,
    /// The fatal error met, if any: the transport then refuses every later byte.
    failure: Option<TransportError>,
}

impl V1Transport {
    /// A transport for `network`, at the start of a connection.
    #[must_use]
    pub fn new(network: Network) -> Self {
        V1Transport {
            network,
            receive_state: ReceiveState::Header(Vec::with_capacity(V1_HEADER_SIZE_BYTES)),
            send_buffer: Vec::new(),
            sent_messages: SentMessageNotes::default(),
            failure: None,
        }
    }

    /// The transport of a connection we answered in v2 and whose peer speaks v1: the messages
    /// queued meanwhile leave first. One that v1 cannot carry fails the connection, since the
    /// caller was told it would leave.
    pub(crate) fn continuing_from_v2(network: Network, waiting_messages: &[MessageFrame]) -> Self {
        let mut transport = V1Transport::new(network);
        for frame in waiting_messages {
            if let Err(refusal) = transport.queue_message(frame) {
                transport.failure = Some(refusal);
                break;
            }
        }
        transport
    }

    /// The network of the connection.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Bytes received and kept for the message being read: never more than one header
    /// and the payload it announced.
    #[must_use]
    pub fn buffered_byte_count(&self) -> usize {
        match &self.receive_state {
            ReceiveState::Header(header_bytes) => header_bytes.len(),
            ReceiveState::Payload { payload, .. } => payload.len(),
        }
    }

    /// Memory reserved for the message being read: never more than one step of
    /// [`PAYLOAD_RESERVE_STEP_BYTES`] past the payload bytes received, nor past the announced
    /// size.
    #[must_use]
    pub fn reserved_byte_count(&self) -> usize {
        match &self.receive_state {
            ReceiveState::Header(header_bytes) => header_bytes.capacity(),
            ReceiveState::Payload { payload, .. } => payload.capacity(),
        }
    }

    /// The message being received, and the start of its payload: its checksum is not known to be right.
    pub(crate) fn unfinished_message(&self) -> Option<UnfinishedMessage> {
        if self.failure.is_some() {
            return None;
        }
        let ReceiveState::Payload { header, payload } = &self.receive_state else {
            return None;
        };
        Some(UnfinishedMessage {
            command: CommandName::from_field(header.command_field).ok()?,
            payload_start: payload
                .get(..payload.len().min(MOST_READ_AHEAD_BYTES))?
                .to_vec(),
        })
    }

    /// Queues a message for sending.
    ///
    /// # Errors
    ///
    /// Those of [`encode_v1_message`].
    pub fn queue_message(&mut self, frame: &MessageFrame) -> Result<(), TransportError> {
        let wire_size_bytes = append_v1_message(self.network, frame, &mut self.send_buffer)?;
        self.sent_messages.add(SentMessage {
            command: frame.command,
            wire_size_bytes,
        });
        Ok(())
    }

    /// The bytes waiting to be sent, emptied.
    pub fn take_bytes_to_send(&mut self) -> Vec<u8> {
        self.sent_messages.note_bytes_taken();
        std::mem::take(&mut self.send_buffer)
    }

    /// The messages of the bytes last taken with `take_bytes_to_send`, emptied. Read them before the
    /// next message is queued, which forgets them; at most
    /// [`MAX_SENT_MESSAGES_NOTED`](crate::transport::MAX_SENT_MESSAGES_NOTED).
    pub fn take_sent_messages(&mut self) -> Vec<SentMessage> {
        self.sent_messages.take()
    }

    /// Feeds received bytes, in any split, and hands back the messages they complete
    /// and the failure met, if any: [`TransportError::WrongNetworkMagic`] or
    /// [`TransportError::PayloadTooLarge`]. After a failure, every call returns it again.
    pub fn receive_bytes(&mut self, bytes: &[u8]) -> ReceiveOutcome {
        let mut outcome = ReceiveOutcome::default();
        if let Some(failure) = self.failure {
            outcome.failure = Some(failure);
            return outcome;
        }
        let mut unread = bytes;
        while !unread.is_empty() {
            match self.consume(unread, &mut outcome) {
                Ok(rest) => unread = rest,
                Err(error) => {
                    self.failure = Some(error);
                    outcome.failure = Some(error);
                    break;
                }
            }
        }
        outcome
    }

    /// Takes what the current state needs from `bytes`, and returns the rest.
    fn consume<'input>(
        &mut self,
        bytes: &'input [u8],
        outcome: &mut ReceiveOutcome,
    ) -> Result<&'input [u8], TransportError> {
        match &mut self.receive_state {
            ReceiveState::Header(header_bytes) => {
                let missing_bytes = V1_HEADER_SIZE_BYTES.saturating_sub(header_bytes.len());
                let (taken, rest) = bytes.split_at(missing_bytes.min(bytes.len()));
                header_bytes.extend_from_slice(taken);
                if header_bytes.len() < V1_HEADER_SIZE_BYTES {
                    return Ok(rest);
                }
                let header = accept_header(self.network, header_bytes)?;
                self.start_payload(header, outcome);
                Ok(rest)
            }
            ReceiveState::Payload { header, payload } => {
                let missing_bytes = header.payload_size_bytes.saturating_sub(payload.len());
                let (taken, rest) = bytes.split_at(missing_bytes.min(bytes.len()));
                reserve_payload_step(payload, taken.len(), header.payload_size_bytes);
                payload.extend_from_slice(taken);
                if payload.len() < header.payload_size_bytes {
                    return Ok(rest);
                }
                let complete_payload = std::mem::take(payload);
                let complete_header = header.clone();
                self.wait_for_next_header();
                let wire_size_bytes = V1_HEADER_SIZE_BYTES.saturating_add(complete_payload.len());
                let event = judge_complete_message(&complete_header, complete_payload);
                outcome.push_event(event, wire_size_bytes);
                Ok(rest)
            }
        }
    }

    /// Starts reading the payload of an accepted header; an empty payload completes the
    /// message at once.
    fn start_payload(&mut self, header: AcceptedHeader, outcome: &mut ReceiveOutcome) {
        if header.payload_size_bytes == 0 {
            self.wait_for_next_header();
            let event = judge_complete_message(&header, Vec::new());
            outcome.push_event(event, V1_HEADER_SIZE_BYTES);
            return;
        }
        let first_reserve_bytes = header.payload_size_bytes.min(PAYLOAD_RESERVE_STEP_BYTES);
        self.receive_state = ReceiveState::Payload {
            header,
            payload: Vec::with_capacity(first_reserve_bytes),
        };
    }

    fn wait_for_next_header(&mut self) {
        self.receive_state = ReceiveState::Header(Vec::with_capacity(V1_HEADER_SIZE_BYTES));
    }
}

/// Checks the magic and the announced size of a complete 24-byte header.
fn accept_header(network: Network, header_bytes: &[u8]) -> Result<AcceptedHeader, TransportError> {
    let fields = V1HeaderFields::split(header_bytes);
    if fields.magic != *network.magic().as_bytes() {
        return Err(TransportError::WrongNetworkMagic {
            expected: network.magic(),
            received: fields.magic,
        });
    }
    let announced_bytes = u32::from_le_bytes(fields.payload_length);
    let too_large = TransportError::PayloadTooLarge {
        command_field: fields.command,
        announced_bytes: u64::from(announced_bytes),
        limit_bytes: MAX_MESSAGE_PAYLOAD_BYTES,
    };
    let Ok(payload_size_bytes) = usize::try_from(announced_bytes) else {
        return Err(too_large);
    };
    if payload_size_bytes > MAX_MESSAGE_PAYLOAD_BYTES {
        return Err(too_large);
    }
    Ok(AcceptedHeader {
        command_field: fields.command,
        payload_size_bytes,
        checksum: fields.checksum,
    })
}

/// The verdict on a complete message: nodes drop it when the checksum or the command name is
/// wrong, and keeps the connection.
fn judge_complete_message(header: &AcceptedHeader, payload: Vec<u8>) -> TransportEvent {
    let expected = payload_checksum(&payload);
    if expected != header.checksum {
        return TransportEvent::Dropped(DroppedMessage::ChecksumMismatch {
            command_field: header.command_field,
            payload_size_bytes: payload.len(),
            expected,
            received: header.checksum,
        });
    }
    match CommandName::from_field(header.command_field) {
        Ok(command) => TransportEvent::Message(MessageFrame { command, payload }),
        Err(reason) => TransportEvent::Dropped(DroppedMessage::InvalidCommandName { reason }),
    }
}

/// Grows the payload buffer ahead of `incoming_bytes`, by at most one step past what is
/// needed and never past the announced size.
fn reserve_payload_step(payload: &mut Vec<u8>, incoming_bytes: usize, payload_size_bytes: usize) {
    let needed_bytes = payload.len().saturating_add(incoming_bytes);
    if needed_bytes <= payload.capacity() {
        return;
    }
    let target_capacity = needed_bytes
        .saturating_add(PAYLOAD_RESERVE_STEP_BYTES)
        .min(payload_size_bytes);
    payload.reserve_exact(target_capacity.saturating_sub(payload.len()));
}

/// The four fields of a 24-byte header.
struct V1HeaderFields {
    magic: [u8; NETWORK_MAGIC_SIZE_BYTES],
    command: [u8; COMMAND_SIZE_BYTES],
    payload_length: [u8; PAYLOAD_LENGTH_SIZE_BYTES],
    checksum: [u8; CHECKSUM_SIZE_BYTES],
}

impl V1HeaderFields {
    /// Splits a header; missing bytes read as zero, which the callers never pass (they
    /// call it on exactly 24 bytes).
    fn split(header_bytes: &[u8]) -> Self {
        let mut fields = V1HeaderFields {
            magic: [0; NETWORK_MAGIC_SIZE_BYTES],
            command: [0; COMMAND_SIZE_BYTES],
            payload_length: [0; PAYLOAD_LENGTH_SIZE_BYTES],
            checksum: [0; CHECKSUM_SIZE_BYTES],
        };
        let mut unread = header_bytes;
        unread = copy_front(unread, &mut fields.magic);
        unread = copy_front(unread, &mut fields.command);
        unread = copy_front(unread, &mut fields.payload_length);
        copy_front(unread, &mut fields.checksum);
        fields
    }
}

/// Copies the front of `bytes` into `destination`, and returns what follows.
fn copy_front<'input>(bytes: &'input [u8], destination: &mut [u8]) -> &'input [u8] {
    let (front, rest) = bytes.split_at(destination.len().min(bytes.len()));
    for (slot, byte) in destination.iter_mut().zip(front) {
        *slot = *byte;
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::{PAYLOAD_RESERVE_STEP_BYTES, reserve_payload_step};

    const ANNOUNCED_BYTES: usize = 4 * PAYLOAD_RESERVE_STEP_BYTES;
    const RECEIVED_BYTES: usize = 1_000;

    /// A peer that announces much and sends little costs one step, taken once: the bytes that follow
    /// find their room, and the last step stops at the announced size.
    #[test]
    fn derived_the_room_of_a_payload_grows_by_a_step_and_never_past_what_is_announced() {
        let mut payload = Vec::new();
        reserve_payload_step(&mut payload, RECEIVED_BYTES, ANNOUNCED_BYTES);
        let first_room = RECEIVED_BYTES + PAYLOAD_RESERVE_STEP_BYTES;
        assert_eq!(payload.capacity(), first_room);

        payload.resize(RECEIVED_BYTES, 0);
        reserve_payload_step(&mut payload, RECEIVED_BYTES, ANNOUNCED_BYTES);
        assert_eq!(payload.capacity(), first_room);

        let mut nearly_whole = vec![0; ANNOUNCED_BYTES - RECEIVED_BYTES];
        reserve_payload_step(&mut nearly_whole, RECEIVED_BYTES, ANNOUNCED_BYTES);
        assert_eq!(nearly_whole.capacity(), ANNOUNCED_BYTES);
    }
}
