// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! `getheaders` and `headers`: asking for headers after a locator, and receiving them.

#![warn(clippy::arithmetic_side_effects)]

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockHash, BlockHeader, ByteReader, ByteSink, Hash256, write_compact_size,
};

use super::{
    LARGEST_COUNT_SIZE_BYTES, MessageError, read_bounded_count, reserved_capacity, write_count,
};
use crate::constants::{MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES};

/// Size of a hash on the wire.
const HASH_SIZE_BYTES: usize = 32;

/// The transaction count written after each header of a `headers` message, which carries no transaction.
const HEADER_TRANSACTION_COUNT: u64 = 0;

/// Smallest encoded entry of a `headers` message: the header and a one-byte zero count.
const MIN_HEADER_ENTRY_SIZE_BYTES: usize = BLOCK_HEADER_SIZE_BYTES + 1;

/// Hashes of blocks of the sender's chain, newest first, that let the receiver find the last
/// block both chains share. At most [`MAX_LOCATOR_HASHES`]: nodes disconnect a peer that sends
/// more.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockLocator(Vec<BlockHash>);

impl BlockLocator {
    /// A locator of at most [`MAX_LOCATOR_HASHES`] hashes.
    ///
    /// # Errors
    ///
    /// [`MessageError::TooManyLocatorHashes`] above the limit.
    pub fn new(hashes: Vec<BlockHash>) -> Result<Self, MessageError> {
        if hashes.len() > MAX_LOCATOR_HASHES {
            return Err(MessageError::TooManyLocatorHashes {
                count: hashes.len(),
                limit: MAX_LOCATOR_HASHES,
            });
        }
        Ok(BlockLocator(hashes))
    }

    /// The hashes, newest first.
    #[must_use]
    pub fn hashes(&self) -> &[BlockHash] {
        &self.0
    }
}

/// A `getheaders` message: send the headers that follow the locator, up to `stop_hash`
/// or [`MAX_HEADERS_PER_MESSAGE`] headers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GetHeadersMessage {
    /// The protocol version written before the locator; nodes ignore its value.
    pub locator_version: i32,
    /// Where the requester's chain is.
    pub locator: BlockLocator,
    /// The last header wanted; zero for "as many as allowed".
    pub stop_hash: BlockHash,
}

impl GetHeadersMessage {
    pub(super) fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let locator_version = reader.read_i32_le()?;
        let hash_count = read_bounded_count(reader, MAX_LOCATOR_HASHES, |count| {
            MessageError::TooManyLocatorHashes {
                count,
                limit: MAX_LOCATOR_HASHES,
            }
        })?;
        let capacity = reserved_capacity(hash_count, reader, HASH_SIZE_BYTES);
        let mut hashes = Vec::with_capacity(capacity);
        for _ in 0..hash_count {
            hashes.push(read_block_hash(reader)?);
        }
        let stop_hash = read_block_hash(reader)?;
        Ok(GetHeadersMessage {
            locator_version,
            locator: BlockLocator(hashes),
            stop_hash,
        })
    }

    pub(super) fn encode_into(&self, sink: &mut impl ByteSink) {
        sink.write_bytes(&self.locator_version.to_le_bytes());
        write_count(sink, self.locator.0.len());
        for hash in &self.locator.0 {
            sink.write_bytes(hash.as_hash().as_bytes());
        }
        sink.write_bytes(self.stop_hash.as_hash().as_bytes());
    }
}

/// A `headers` message: at most [`MAX_HEADERS_PER_MESSAGE`] consecutive headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersMessage(Vec<BlockHeader>);

impl HeadersMessage {
    /// A message of at most [`MAX_HEADERS_PER_MESSAGE`] headers.
    ///
    /// # Errors
    ///
    /// [`MessageError::TooManyHeaders`] above the limit.
    pub fn new(headers: Vec<BlockHeader>) -> Result<Self, MessageError> {
        if headers.len() > MAX_HEADERS_PER_MESSAGE {
            return Err(MessageError::TooManyHeaders {
                count: headers.len(),
                limit: MAX_HEADERS_PER_MESSAGE,
            });
        }
        Ok(HeadersMessage(headers))
    }

    /// The headers, in the order received.
    #[must_use]
    pub fn headers(&self) -> &[BlockHeader] {
        &self.0
    }

    /// Gives the headers away.
    #[must_use]
    pub fn into_headers(self) -> Vec<BlockHeader> {
        self.0
    }

    /// The most bytes its payload takes: a count, then each header and its own count.
    pub(super) fn largest_size_bytes(&self) -> usize {
        let entries_bytes = self.0.len().saturating_mul(MIN_HEADER_ENTRY_SIZE_BYTES);
        entries_bytes.saturating_add(LARGEST_COUNT_SIZE_BYTES)
    }

    /// Each header is followed by a transaction count, which is zero from every implementation. Nodes read it as they read any count,
    /// and ignore its value: refusing another one would show that this is not one of them.
    pub(super) fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let header_count = read_bounded_count(reader, MAX_HEADERS_PER_MESSAGE, |count| {
            MessageError::TooManyHeaders {
                count,
                limit: MAX_HEADERS_PER_MESSAGE,
            }
        })?;
        let capacity = reserved_capacity(header_count, reader, MIN_HEADER_ENTRY_SIZE_BYTES);
        let mut headers = Vec::with_capacity(capacity);
        for _ in 0..header_count {
            headers.push(BlockHeader::decode(reader)?);
            let _ignored_transaction_count = reader.read_size_or_count()?;
        }
        Ok(HeadersMessage(headers))
    }

    pub(super) fn encode_into(&self, sink: &mut impl ByteSink) {
        write_count(sink, self.0.len());
        for header in &self.0 {
            header.encode_into(sink);
            write_compact_size(sink, HEADER_TRANSACTION_COUNT);
        }
    }
}

fn read_block_hash(reader: &mut ByteReader<'_>) -> Result<BlockHash, MessageError> {
    let bytes: [u8; HASH_SIZE_BYTES] = reader.read_array()?;
    Ok(BlockHash::from_hash(Hash256::from_bytes(bytes)))
}
