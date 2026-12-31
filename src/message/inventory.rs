// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Inventory lists: `getdata`, `inv` and `notfound` name objects by kind and hash.

#![warn(clippy::arithmetic_side_effects)]

use bitcoin2050_primitives::{BlockHash, ByteReader, ByteSink, Hash256};

use super::{
    LARGEST_COUNT_SIZE_BYTES, MessageError, read_bounded_count, reserved_capacity, write_count,
};
use crate::constants::MAX_INVENTORY_ENTRIES;

/// Size of one entry on the wire: a 4-byte kind and a 32-byte hash.
const INVENTORY_ENTRY_SIZE_BYTES: usize = 36;

/// The flag that asks for an object with its witnesses (BIP144).
const WITNESS_FLAG: u32 = 1 << 30;

/// What an inventory entry names. Kept as the 32 bits received: nodes accept any value and
/// ignore the kinds they do not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InventoryKind(u32);

impl InventoryKind {
    /// A transaction, by txid (`MSG_TX`).
    pub const TRANSACTION: InventoryKind = InventoryKind(1);
    /// A block (`MSG_BLOCK`).
    pub const BLOCK: InventoryKind = InventoryKind(2);
    /// A block with its witnesses (`MSG_WITNESS_BLOCK`, BIP144).
    pub const WITNESS_BLOCK: InventoryKind = InventoryKind(2 | WITNESS_FLAG);

    /// Wraps the 32 bits received.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        InventoryKind(bits)
    }

    /// The 32 bits, as sent.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// One object named by kind and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InventoryEntry {
    /// What the hash names.
    pub kind: InventoryKind,
    /// The object's hash, in serialization order.
    pub hash: Hash256,
}

impl InventoryEntry {
    /// The entry that asks for a block with its witnesses.
    #[must_use]
    pub fn witness_block(block_hash: BlockHash) -> Self {
        InventoryEntry {
            kind: InventoryKind::WITNESS_BLOCK,
            hash: *block_hash.as_hash(),
        }
    }
}

/// At most [`MAX_INVENTORY_ENTRIES`] entries: nodes penalize a longer list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InventoryList(Vec<InventoryEntry>);

impl InventoryList {
    /// A list of at most [`MAX_INVENTORY_ENTRIES`] entries.
    ///
    /// # Errors
    ///
    /// [`MessageError::TooManyInventoryEntries`] above the limit.
    pub fn new(entries: Vec<InventoryEntry>) -> Result<Self, MessageError> {
        if entries.len() > MAX_INVENTORY_ENTRIES {
            return Err(MessageError::TooManyInventoryEntries {
                count: entries.len(),
                limit: MAX_INVENTORY_ENTRIES,
            });
        }
        Ok(InventoryList(entries))
    }

    /// The entries, in the order received.
    #[must_use]
    pub fn entries(&self) -> &[InventoryEntry] {
        &self.0
    }

    pub(super) fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let entry_count = read_bounded_count(reader, MAX_INVENTORY_ENTRIES, |count| {
            MessageError::TooManyInventoryEntries {
                count,
                limit: MAX_INVENTORY_ENTRIES,
            }
        })?;
        let capacity = reserved_capacity(entry_count, reader, INVENTORY_ENTRY_SIZE_BYTES);
        let mut entries = Vec::with_capacity(capacity);
        for _ in 0..entry_count {
            let kind = InventoryKind(reader.read_u32_le()?);
            let hash = Hash256::from_bytes(reader.read_array()?);
            entries.push(InventoryEntry { kind, hash });
        }
        Ok(InventoryList(entries))
    }

    /// The most bytes its payload takes: a count, then its entries.
    pub(super) fn largest_size_bytes(&self) -> usize {
        let entries_bytes = self.0.len().saturating_mul(INVENTORY_ENTRY_SIZE_BYTES);
        entries_bytes.saturating_add(LARGEST_COUNT_SIZE_BYTES)
    }

    pub(super) fn encode_into(&self, sink: &mut impl ByteSink) {
        write_count(sink, self.0.len());
        for entry in &self.0 {
            sink.write_bytes(&entry.kind.0.to_le_bytes());
            sink.write_bytes(entry.hash.as_bytes());
        }
    }
}
