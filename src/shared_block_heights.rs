// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! One index of block heights that several chains share. A node keeps more than one chain of
//! the same blocks: the headers it syncs, the chain it serves, the one it validates. An index
//! for each takes 16 MiB on the main network, for the same blocks at the same heights. Nodes
//! too keep one map of its block index for all its chains.
//!
//! What makes one index enough is that a block's height never changes: it is the number
//! of its ancestors. The index holds pairs of 31 bits of a block's hash and its height,
//! each pair once, and never forgets one. A chain asks for a hash with a check of its
//! own: the hash of its header at the candidate height. So a chain finds exactly the
//! blocks it holds, however far the others moved ahead, fell behind or went to another
//! branch: a block a chain gave back after a reorganisation stays in the index, and
//! every chain that no longer holds it at that height turns the candidate down.
//!
//! The chains may live on several threads: the index stands behind a lock, read by all, written
//! when a chain records a block. A chain asks while it holds its own state, and the check it
//! passes reads that state only: no lock is ever taken while this one is held, so that the
//! order of the locks is always the chain's, then this one.

use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bitcoin2050_primitives::BlockHash;

use crate::block_hash_index::BlockHashIndex;
use crate::chunked_headers::ChunkedHeaders;

/// The headers whose hashes are worked out before the lock is taken to record them: a
/// whole chain recorded at once never holds the readers back for more than one batch.
const RECORD_BATCH_HEADERS: usize = 4_096;

/// The index of block heights a node's chains share ([module](self)). A copy shares the
/// index: two handles are equal when they hold the same one.
#[derive(Debug, Clone, Default)]
pub struct SharedBlockHeights {
    index: Arc<RwLock<BlockHashIndex>>,
}

impl SharedBlockHeights {
    /// An empty index, shared by no other chain yet.
    #[must_use]
    pub fn new() -> SharedBlockHeights {
        SharedBlockHeights::default()
    }

    /// A new index holding every header of `headers` at its place, from the genesis
    /// block: for a chain built from headers recorded nowhere else.
    #[must_use]
    pub fn recording(headers: &ChunkedHeaders) -> SharedBlockHeights {
        let heights = SharedBlockHeights::new();
        heights.record_headers(headers, 0);
        heights
    }

    /// The index of a branch that starts with `headers`, which this one holds: apart, so that a branch let go leaves nothing
    /// here. It is a copy, or is made from `headers` alone when most of what this one holds is of other branches: a chain
    /// that goes from branch to branch does not carry them all.
    pub(crate) fn apart_for(&self, headers: &ChunkedHeaders) -> SharedBlockHeights {
        let most_copied = headers
            .len()
            .saturating_mul(2)
            .saturating_add(RECORD_BATCH_HEADERS);
        if self.len() > most_copied {
            return SharedBlockHeights::recording(headers);
        }
        let copied = self.read().clone();
        SharedBlockHeights {
            index: Arc::new(RwLock::new(copied)),
        }
    }

    /// Records that the block `block_hash` stands at `height`; nothing when the index
    /// holds that pair already.
    pub fn record(&self, block_hash: &BlockHash, height: u32) {
        self.write().insert_pair(block_hash, height);
    }

    /// Records every header of `headers` from the one at `first_index` on, each at its
    /// place: their hashes worked out a batch at a time outside the lock.
    pub fn record_headers(&self, headers: &ChunkedHeaders, first_index: usize) {
        let mut batch_start = first_index;
        while batch_start < headers.len() {
            let batch_end = batch_start
                .saturating_add(RECORD_BATCH_HEADERS)
                .min(headers.len());
            let pairs = hashes_and_heights(headers, batch_start, batch_end);
            let mut index = self.write();
            for (block_hash, height) in &pairs {
                index.insert_pair(block_hash, *height);
            }
            batch_start = batch_end;
        }
    }

    /// The height of `block_hash` for a chain whose check `is_held_at` accepts a height
    /// when the chain's block at that height is `block_hash`; `None` when no candidate
    /// passes.
    pub fn height_of(
        &self,
        block_hash: &BlockHash,
        is_held_at: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        self.read().get(block_hash, is_held_at)
    }

    /// Makes room for `total_entries` pairs in all: what one chain expects to record,
    /// whatever the others recorded already.
    pub fn reserve_total(&self, total_entries: usize) {
        self.write().reserve_total(total_entries);
    }

    /// The pairs recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Whether no pair is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// The heap bytes of the index, counted once whatever the number of chains sharing it.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.read().heap_bytes()
    }

    /// Whether `other` is a handle on this same index.
    #[must_use]
    pub fn is_shared_with(&self, other: &SharedBlockHeights) -> bool {
        Arc::ptr_eq(&self.index, &other.index)
    }

    // A lock poisoned by a thread that panicked holds a whole index all the same: each
    // change is one slot placed or a rebuild into a new table swapped in at its end, and
    // no change runs a caller's code while it holds the lock.
    fn read(&self) -> RwLockReadGuard<'_, BlockHashIndex> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, BlockHashIndex> {
        self.index.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Two handles are equal when they share one index ([`SharedBlockHeights::is_shared_with`]).
impl PartialEq for SharedBlockHeights {
    fn eq(&self, other: &SharedBlockHeights) -> bool {
        self.is_shared_with(other)
    }
}

impl Eq for SharedBlockHeights {}

/// The hash and the height of each header of `headers` from `start` to `end`, excluded.
fn hashes_and_heights(headers: &ChunkedHeaders, start: usize, end: usize) -> Vec<(BlockHash, u32)> {
    let mut pairs = Vec::with_capacity(end.saturating_sub(start));
    for index in start..end {
        let (Some(header), Ok(height)) = (headers.get(index), u32::try_from(index)) else {
            break;
        };
        pairs.push((header.block_hash(), height));
    }
    pairs
}

#[cfg(test)]
mod tests {
    use std::thread;

    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::SharedBlockHeights;
    use crate::chunked_headers::ChunkedHeaders;

    /// `count` headers, each on the one before it, told apart by `seed`.
    fn chain_of(count: u32, seed: u32) -> ChunkedHeaders {
        let mut headers = ChunkedHeaders::new();
        let mut previous_block_hash = BlockHash::from_hash(Hash256::ZERO);
        for height in 0..count {
            let header = BlockHeader {
                version: 4,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000 + height,
                bits: 0x207f_ffff,
                nonce: seed.wrapping_mul(1_000_003).wrapping_add(height),
            };
            previous_block_hash = header.block_hash();
            headers.push(header);
        }
        headers
    }

    /// The room made for a chain is enough for its headers.
    #[test]
    fn derived_the_room_made_for_a_chain_holds_it() {
        let heights = SharedBlockHeights::new();
        assert!(heights.is_empty());

        heights.reserve_total(1_000);
        let bytes_with_room = heights.heap_bytes();
        heights.record_headers(&chain_of(1_000, 1), 0);

        assert_eq!(heights.heap_bytes(), bytes_with_room);
        assert!(!heights.is_empty());
    }

    /// The height of `block_hash` for the chain of `headers`.
    fn height_in(
        heights: &SharedBlockHeights,
        headers: &ChunkedHeaders,
        block_hash: &BlockHash,
    ) -> Option<u32> {
        heights.height_of(block_hash, |height| {
            let index = usize::try_from(height).unwrap();
            headers.get(index).map(BlockHeader::block_hash) == Some(*block_hash)
        })
    }

    #[test]
    fn passing_every_recorded_header_is_found_by_its_chain() {
        let headers = chain_of(5_000, 1);

        let heights = SharedBlockHeights::recording(&headers);

        for index in [0_usize, 1, 2_500, 4_999] {
            let block_hash = headers.get(index).unwrap().block_hash();
            let height = u32::try_from(index).unwrap();
            assert_eq!(height_in(&heights, &headers, &block_hash), Some(height));
        }
        assert_eq!(heights.len(), 5_000);
    }

    /// A chain that does not hold a block at the height the index gives turns it down:
    /// the shorter chain, and a chain on another branch.
    #[test]
    fn breaking_a_block_another_chain_recorded_is_not_found_by_a_chain_without_it() {
        let long_chain = chain_of(100, 1);
        let other_branch = chain_of(100, 2);
        let heights = SharedBlockHeights::recording(&long_chain);
        heights.record_headers(&other_branch, 0);
        let mut short_chain = long_chain.clone();
        short_chain.truncate(50);

        let beyond = long_chain.get(80).unwrap().block_hash();
        let on_other_branch = other_branch.get(30).unwrap().block_hash();

        assert_eq!(height_in(&heights, &short_chain, &beyond), None);
        assert_eq!(height_in(&heights, &long_chain, &on_other_branch), None);
        assert_eq!(
            height_in(&heights, &other_branch, &on_other_branch),
            Some(30)
        );
    }

    /// Recording the same chain again, from any chain sharing the index, adds nothing.
    #[test]
    fn neutral_recording_the_same_headers_again_adds_nothing() {
        let headers = chain_of(3_000, 1);
        let heights = SharedBlockHeights::recording(&headers);
        let bytes_before = heights.heap_bytes();
        let shared = heights.clone();

        shared.record_headers(&headers, 0);
        shared.record(&headers.get(7).unwrap().block_hash(), 7);

        assert_eq!(heights.len(), 3_000);
        assert_eq!(heights.heap_bytes(), bytes_before);
    }

    /// A block given back by a chain stays in the index, and that chain no longer finds
    /// it; a chain that took it back finds it again without a second record.
    #[test]
    fn inverse_a_block_given_back_is_left_then_found_again_once_taken_back() {
        let headers = chain_of(20, 1);
        let heights = SharedBlockHeights::recording(&headers);
        let tip_hash = headers.get(19).unwrap().block_hash();
        let mut popped = headers.clone();

        popped.truncate(19);
        let while_popped = height_in(&heights, &popped, &tip_hash);
        popped.push(*headers.get(19).unwrap());
        heights.record(&tip_hash, 19);

        assert_eq!(while_popped, None);
        assert_eq!(height_in(&heights, &popped, &tip_hash), Some(19));
        assert_eq!(heights.len(), 20);
    }

    /// Chains on several threads read while one records: every recorded header is found,
    /// and handles are equal exactly when they share the index.
    #[test]
    fn derived_readers_on_several_threads_find_what_a_writer_recorded() {
        let headers = chain_of(8_000, 3);
        let heights = SharedBlockHeights::new();
        let writer_heights = heights.clone();
        let writer_headers = headers.clone();

        let writer = thread::spawn(move || writer_heights.record_headers(&writer_headers, 0));
        let mut readers = Vec::new();
        for reader_number in 0..4_usize {
            let reader_heights = heights.clone();
            let reader_headers = headers.clone();
            readers.push(thread::spawn(move || {
                let block_hash = reader_headers.get(reader_number).unwrap().block_hash();
                let found = height_in(&reader_heights, &reader_headers, &block_hash);
                found.is_none_or(|height| usize::try_from(height).unwrap() == reader_number)
            }));
        }
        writer.join().unwrap();
        for reader in readers {
            assert!(reader.join().unwrap());
        }

        assert_eq!(heights.len(), 8_000);
        let last_hash = headers.get(7_999).unwrap().block_hash();
        assert_eq!(height_in(&heights, &headers, &last_hash), Some(7_999));
        assert_eq!(heights, heights.clone());
        assert_ne!(heights, SharedBlockHeights::recording(&headers));
    }
    /// The index of a branch is a copy, or is made from its own headers when most of what it would copy is of other branches.
    /// Either way, it holds those of the branch, and what it records stays apart.
    #[test]
    fn derived_the_index_of_a_branch_does_not_carry_all_the_others() {
        let headers = chain_of(10, 1);
        for (others_count, expected_len) in [(4_000, 4_010), (5_000, 10)] {
            let heights = SharedBlockHeights::recording(&headers);
            heights.record_headers(&chain_of(others_count, 2), 0);
            let len_before = heights.len();

            let apart = heights.apart_for(&headers);

            assert_eq!(apart.len(), expected_len);
            for height in 0..10_u32 {
                let index = usize::try_from(height).unwrap();
                let block_hash = headers.get(index).unwrap().block_hash();
                assert_eq!(height_in(&apart, &headers, &block_hash), Some(height));
            }
            apart.record_headers(&chain_of(20, 3), 0);
            assert_eq!(heights.len(), len_before);
        }
    }
}
