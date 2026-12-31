// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The messages: decoding a payload received from a peer, and encoding ours.
//!
//! A payload is untrusted. Every count is compared with its bound before any memory is
//! reserved, and memory is reserved only for the elements the remaining bytes can hold. Bytes
//! after the last field are ignored, as nodes do: they never check that a message was read to
//! its end, and newer versions append fields (BIP37 did so to `version`). The exact round trip
//! therefore holds on the bytes read: re-encoding a decoded message gives back the start of the
//! payload, up to its last field.

#![warn(clippy::arithmetic_side_effects)]

pub mod addresses;
mod headers;
mod inventory;
mod version;

use std::error::Error;
use std::fmt;

use bitcoin2050_primitives::{
    Block, ByteCounter, ByteReader, ByteSink, DecodeError, TransactionEncoding,
};

pub use headers::{BlockLocator, GetHeadersMessage, HeadersMessage};
pub use inventory::{InventoryEntry, InventoryKind, InventoryList};
pub use version::{PeerAddress, RelayField, ServiceFlags, UserAgent, VersionMessage};

use crate::command::CommandName;

/// A message as a transport carries it: its type name and its payload, not decoded yet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MessageFrame {
    /// The message type name.
    pub command: CommandName,
    /// The payload, as received or to be sent.
    pub payload: Vec<u8>,
}

/// Why a payload does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageError {
    /// The bytes end early, a `CompactSize` is not canonical, or a size is above the limit of
    /// the network: the error says which, and where.
    Decode(DecodeError),
    /// A `headers` message announces more headers than nodes ever send.
    TooManyHeaders {
        /// The count announced.
        count: usize,
        /// The limit.
        limit: usize,
    },
    /// A locator longer than nodes accept.
    TooManyLocatorHashes {
        /// The count announced.
        count: usize,
        /// The limit.
        limit: usize,
    },
    /// An inventory list longer than nodes accept.
    TooManyInventoryEntries {
        /// The count announced.
        count: usize,
        /// The limit.
        limit: usize,
    },
    /// A user agent longer than nodes read.
    UserAgentTooLong {
        /// The length announced, in bytes.
        length_bytes: usize,
        /// The limit.
        limit_bytes: usize,
    },
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageError::Decode(decode_error) => write!(formatter, "payload: {decode_error}"),
            MessageError::TooManyHeaders { count, limit } => {
                write!(formatter, "{count} headers announced, more than {limit}")
            }
            MessageError::TooManyLocatorHashes { count, limit } => {
                write!(formatter, "{count} locator hashes, more than {limit}")
            }
            MessageError::TooManyInventoryEntries { count, limit } => {
                write!(formatter, "{count} inventory entries, more than {limit}")
            }
            MessageError::UserAgentTooLong {
                length_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "user agent of {length_bytes} bytes, longer than {limit_bytes}"
            ),
        }
    }
}

impl Error for MessageError {}

impl From<DecodeError> for MessageError {
    fn from(decode_error: DecodeError) -> Self {
        MessageError::Decode(decode_error)
    }
}

/// The messages decoded here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// `version`.
    Version,
    /// `verack`.
    Verack,
    /// `ping` (BIP31).
    Ping,
    /// `pong` (BIP31).
    Pong,
    /// `sendheaders` (BIP130).
    SendHeaders,
    /// `sendaddrv2` (BIP155).
    SendAddrV2,
    /// `wtxidrelay` (BIP339).
    WtxidRelay,
    /// `feefilter` (BIP133).
    FeeFilter,
    /// `sendcmpct` (BIP152).
    SendCompact,
    /// `getheaders`.
    GetHeaders,
    /// `getblocks`: the inventory of the blocks after a locator, the form of the request
    /// before headers came first.
    GetBlocks,
    /// `headers`.
    Headers,
    /// `getdata`.
    GetData,
    /// `inv`.
    Inventory,
    /// `notfound`.
    NotFound,
    /// `block`.
    Block,
}

impl MessageKind {
    /// Every kind, for the checks that cover them all.
    pub const ALL: [MessageKind; 16] = [
        MessageKind::Version,
        MessageKind::Verack,
        MessageKind::Ping,
        MessageKind::Pong,
        MessageKind::SendHeaders,
        MessageKind::SendAddrV2,
        MessageKind::WtxidRelay,
        MessageKind::FeeFilter,
        MessageKind::SendCompact,
        MessageKind::GetHeaders,
        MessageKind::GetBlocks,
        MessageKind::Headers,
        MessageKind::GetData,
        MessageKind::Inventory,
        MessageKind::NotFound,
        MessageKind::Block,
    ];

    /// The type name on the wire.
    #[must_use]
    pub const fn command_text(self) -> &'static str {
        match self {
            MessageKind::Version => "version",
            MessageKind::Verack => "verack",
            MessageKind::Ping => "ping",
            MessageKind::Pong => "pong",
            MessageKind::SendHeaders => "sendheaders",
            MessageKind::SendAddrV2 => "sendaddrv2",
            MessageKind::WtxidRelay => "wtxidrelay",
            MessageKind::FeeFilter => "feefilter",
            MessageKind::SendCompact => "sendcmpct",
            MessageKind::GetHeaders => "getheaders",
            MessageKind::GetBlocks => "getblocks",
            MessageKind::Headers => "headers",
            MessageKind::GetData => "getdata",
            MessageKind::Inventory => "inv",
            MessageKind::NotFound => "notfound",
            MessageKind::Block => "block",
        }
    }

    /// The type name, padded to its 12-byte field.
    #[must_use]
    pub fn command(self) -> CommandName {
        CommandName::from_known_text(self.command_text())
    }

    /// The kind a type name stands for, if it is decoded here.
    #[must_use]
    pub fn from_command(command: &CommandName) -> Option<MessageKind> {
        let text = command.as_text();
        MessageKind::ALL
            .into_iter()
            .find(|kind| kind.command_text() == text)
    }
}

/// The nonce of a `ping`, echoed by its `pong`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PingNonce(pub u64);

/// A `feefilter`: announce no transaction paying less than this rate (BIP133).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FeeFilterMessage {
    /// The rate in satoshis per 1000 virtual bytes; signed.
    pub fee_rate_sats_per_kilo_vbyte: i64,
}

/// A `sendcmpct`: how the peer wants new blocks announced (BIP152).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendCompactMessage {
    /// The announcement byte as received; nodes read any non-zero byte as "high bandwidth", so
    /// the byte is kept to re-encode exactly.
    pub high_bandwidth_byte: u8,
    /// The compact block version.
    pub version: u64,
}

/// A message, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkMessage {
    /// `version`.
    Version(VersionMessage),
    /// `verack`: the peer accepted our `version`.
    Verack,
    /// `ping`.
    Ping(PingNonce),
    /// `pong`.
    Pong(PingNonce),
    /// `sendheaders`: announce new blocks with `headers`.
    SendHeaders,
    /// `sendaddrv2`: send addresses as `addrv2`.
    SendAddrV2,
    /// `wtxidrelay`: announce transactions by wtxid.
    WtxidRelay,
    /// `feefilter`.
    FeeFilter(FeeFilterMessage),
    /// `sendcmpct`.
    SendCompact(SendCompactMessage),
    /// `getheaders`.
    GetHeaders(GetHeadersMessage),
    /// `getblocks`: the same fields.
    GetBlocks(GetHeadersMessage),
    /// `headers`.
    Headers(HeadersMessage),
    /// `getdata`.
    GetData(InventoryList),
    /// `inv`.
    Inventory(InventoryList),
    /// `notfound`.
    NotFound(InventoryList),
    /// `block`.
    Block(Box<Block>),
    /// Any other message, kept as framed. Nodes ignore message types they do not know.
    Unknown(MessageFrame),
}

impl NetworkMessage {
    /// Decodes a framed message. Bytes after the last field are ignored (module
    /// documentation).
    ///
    /// # Errors
    ///
    /// The first [`MessageError`] met.
    pub fn decode(frame: &MessageFrame) -> Result<NetworkMessage, MessageError> {
        let Some(kind) = MessageKind::from_command(&frame.command) else {
            return Ok(NetworkMessage::Unknown(frame.clone()));
        };
        let mut reader = ByteReader::new(&frame.payload);
        decode_payload(kind, &mut reader)
    }

    /// The type name of the message.
    #[must_use]
    pub fn command(&self) -> CommandName {
        match self.kind_or_unknown_frame() {
            Ok(kind) => kind.command(),
            Err(frame) => frame.command,
        }
    }

    /// The kind, or `None` for an unknown message.
    #[must_use]
    pub fn kind(&self) -> Option<MessageKind> {
        self.kind_or_unknown_frame().ok()
    }

    /// The payload bytes.
    #[must_use]
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(self.room_for_payload());
        self.encode_payload_into(&mut payload);
        payload
    }

    /// The size of the payload, counted without encoding it: the messages waiting for a
    /// peer are weighed before the thread that writes them encodes them, once.
    #[must_use]
    pub fn payload_size_bytes(&self) -> usize {
        if let NetworkMessage::Unknown(frame) = self {
            return frame.payload.len();
        }
        let mut counter = ByteCounter::default();
        self.encode_payload_into(&mut counter);
        counter.counted_bytes()
    }

    /// The bytes to reserve for the payload: the messages of thousands of entries are not
    /// moved again and again as they grow.
    fn room_for_payload(&self) -> usize {
        match self {
            NetworkMessage::Headers(headers) => headers.largest_size_bytes(),
            NetworkMessage::GetData(list)
            | NetworkMessage::Inventory(list)
            | NetworkMessage::NotFound(list) => list.largest_size_bytes(),
            NetworkMessage::Unknown(frame) => frame.payload.len(),
            NetworkMessage::Version(_)
            | NetworkMessage::Verack
            | NetworkMessage::Ping(_)
            | NetworkMessage::Pong(_)
            | NetworkMessage::SendHeaders
            | NetworkMessage::SendAddrV2
            | NetworkMessage::WtxidRelay
            | NetworkMessage::FeeFilter(_)
            | NetworkMessage::SendCompact(_)
            | NetworkMessage::GetHeaders(_)
            | NetworkMessage::GetBlocks(_)
            | NetworkMessage::Block(_) => 0,
        }
    }

    /// The message, framed for a transport.
    #[must_use]
    pub fn to_frame(&self) -> MessageFrame {
        MessageFrame {
            command: self.command(),
            payload: self.encode_payload(),
        }
    }

    /// The message, framed for a transport, a message framed already given back as it is:
    /// a block's bytes are not copied once more.
    #[must_use]
    pub fn into_frame(self) -> MessageFrame {
        if let NetworkMessage::Unknown(frame) = self {
            return frame;
        }
        self.to_frame()
    }

    /// The kind of a known message, or the frame of an unknown one: the one place that
    /// maps variants to kinds.
    fn kind_or_unknown_frame(&self) -> Result<MessageKind, &MessageFrame> {
        let kind = match self {
            NetworkMessage::Version(_) => MessageKind::Version,
            NetworkMessage::Verack => MessageKind::Verack,
            NetworkMessage::Ping(_) => MessageKind::Ping,
            NetworkMessage::Pong(_) => MessageKind::Pong,
            NetworkMessage::SendHeaders => MessageKind::SendHeaders,
            NetworkMessage::SendAddrV2 => MessageKind::SendAddrV2,
            NetworkMessage::WtxidRelay => MessageKind::WtxidRelay,
            NetworkMessage::FeeFilter(_) => MessageKind::FeeFilter,
            NetworkMessage::SendCompact(_) => MessageKind::SendCompact,
            NetworkMessage::GetHeaders(_) => MessageKind::GetHeaders,
            NetworkMessage::GetBlocks(_) => MessageKind::GetBlocks,
            NetworkMessage::Headers(_) => MessageKind::Headers,
            NetworkMessage::GetData(_) => MessageKind::GetData,
            NetworkMessage::Inventory(_) => MessageKind::Inventory,
            NetworkMessage::NotFound(_) => MessageKind::NotFound,
            NetworkMessage::Block(_) => MessageKind::Block,
            NetworkMessage::Unknown(frame) => return Err(frame),
        };
        Ok(kind)
    }

    fn encode_payload_into(&self, sink: &mut impl ByteSink) {
        match self {
            NetworkMessage::Version(version) => version.encode_into(sink),
            NetworkMessage::Verack
            | NetworkMessage::SendHeaders
            | NetworkMessage::SendAddrV2
            | NetworkMessage::WtxidRelay => {}
            NetworkMessage::Ping(nonce) | NetworkMessage::Pong(nonce) => {
                sink.write_bytes(&nonce.0.to_le_bytes());
            }
            NetworkMessage::FeeFilter(fee_filter) => {
                sink.write_bytes(&fee_filter.fee_rate_sats_per_kilo_vbyte.to_le_bytes());
            }
            NetworkMessage::SendCompact(send_compact) => {
                sink.write_bytes(&[send_compact.high_bandwidth_byte]);
                sink.write_bytes(&send_compact.version.to_le_bytes());
            }
            NetworkMessage::GetHeaders(request) | NetworkMessage::GetBlocks(request) => {
                request.encode_into(sink);
            }
            NetworkMessage::Headers(headers) => headers.encode_into(sink),
            NetworkMessage::GetData(list)
            | NetworkMessage::Inventory(list)
            | NetworkMessage::NotFound(list) => list.encode_into(sink),
            NetworkMessage::Block(block) => {
                block.encode_into(sink, TransactionEncoding::WithWitness);
            }
            NetworkMessage::Unknown(frame) => sink.write_bytes(&frame.payload),
        }
    }
}

/// Decodes the payload of a known kind.
fn decode_payload(
    kind: MessageKind,
    reader: &mut ByteReader<'_>,
) -> Result<NetworkMessage, MessageError> {
    let message = match kind {
        MessageKind::Version => NetworkMessage::Version(VersionMessage::decode(reader)?),
        MessageKind::Verack => NetworkMessage::Verack,
        MessageKind::Ping => NetworkMessage::Ping(PingNonce(reader.read_u64_le()?)),
        MessageKind::Pong => NetworkMessage::Pong(PingNonce(reader.read_u64_le()?)),
        MessageKind::SendHeaders => NetworkMessage::SendHeaders,
        MessageKind::SendAddrV2 => NetworkMessage::SendAddrV2,
        MessageKind::WtxidRelay => NetworkMessage::WtxidRelay,
        MessageKind::FeeFilter => NetworkMessage::FeeFilter(FeeFilterMessage {
            fee_rate_sats_per_kilo_vbyte: reader.read_i64_le()?,
        }),
        MessageKind::SendCompact => NetworkMessage::SendCompact(SendCompactMessage {
            high_bandwidth_byte: reader.read_u8()?,
            version: reader.read_u64_le()?,
        }),
        MessageKind::GetHeaders => NetworkMessage::GetHeaders(GetHeadersMessage::decode(reader)?),
        MessageKind::GetBlocks => NetworkMessage::GetBlocks(GetHeadersMessage::decode(reader)?),
        MessageKind::Headers => NetworkMessage::Headers(HeadersMessage::decode(reader)?),
        MessageKind::GetData => NetworkMessage::GetData(InventoryList::decode(reader)?),
        MessageKind::Inventory => NetworkMessage::Inventory(InventoryList::decode(reader)?),
        MessageKind::NotFound => NetworkMessage::NotFound(InventoryList::decode(reader)?),
        MessageKind::Block => NetworkMessage::Block(Box::new(Block::decode(reader)?)),
    };
    Ok(message)
}

/// Reads a count and refuses it above `limit`, before anything is reserved for it.
pub(crate) fn read_bounded_count(
    reader: &mut ByteReader<'_>,
    limit: usize,
    too_many: impl FnOnce(usize) -> MessageError,
) -> Result<usize, MessageError> {
    let count = reader.read_size_or_count()?;
    if count > limit {
        return Err(too_many(count));
    }
    Ok(count)
}

/// The capacity to reserve for `count` elements of at least `element_size_bytes` each:
/// never more than the unread bytes can hold, so a short message reserves little.
pub(crate) fn reserved_capacity(
    count: usize,
    reader: &ByteReader<'_>,
    element_size_bytes: usize,
) -> usize {
    let fitting_in_the_input = reader
        .unread_byte_count()
        .checked_div(element_size_bytes)
        .unwrap_or(0);
    count.min(fitting_in_the_input)
}

/// The most bytes a count takes: a `CompactSize`, a prefix and eight bytes.
const LARGEST_COUNT_SIZE_BYTES: usize = 9;

/// Writes a count of elements as a `CompactSize`.
pub(crate) fn write_count(sink: &mut impl ByteSink, count: usize) {
    // A length in memory always fits in a u64 on the supported 64-bit targets.
    let value = u64::try_from(count).unwrap_or(u64::MAX);
    bitcoin2050_primitives::write_compact_size(sink, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list that announces more than the message holds reserves what the message can hold.
    #[test]
    fn derived_a_list_reserves_no_more_than_the_bytes_received_can_hold() {
        let two_hashes_and_a_half = [0; 80];
        let reader = ByteReader::new(&two_hashes_and_a_half);
        assert_eq!(reserved_capacity(50_000, &reader, 32), 2);
        assert_eq!(reserved_capacity(1, &reader, 32), 1);
        assert_eq!(reserved_capacity(0, &reader, 32), 0);
    }
}
