// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Headers kept in chunks that copies share. A program that syncs headers often serves them
//! too, or shows them, from other threads: each holds the same headers from the genesis block,
//! a million of them on the main network, 80 MB for every whole copy.
//!
//! A chunk holds [`HEADER_CHUNK_LEN`] headers. Every chunk but the last is full and never
//! changes again: a copy of the headers shares them, and copies only the references. The
//! last chunk is copied the first time one side appends to it while the other holds it: a few
//! hundred KB, once per publication.

use std::sync::Arc;

use bitcoin2050_primitives::BlockHeader;

/// Headers in a chunk: 4,096 headers of 80 bytes, 320 KiB.
pub const HEADER_CHUNK_LEN: usize = 4_096;

/// A chunk: its headers from a place on, those before being let go. One wholly held starts at
/// place 0; one let go holds nothing; one let go, then cut and pushed to, holds the headers
/// pushed since.
#[derive(Debug, Clone)]
struct HeaderChunk {
    first_held_place: usize,
    held: Arc<Vec<BlockHeader>>,
}

impl HeaderChunk {
    fn with_capacity(capacity: usize) -> HeaderChunk {
        HeaderChunk {
            first_held_place: 0,
            held: Arc::new(Vec::with_capacity(capacity)),
        }
    }

    /// The header at `place` of the chunk, unless it is past the end or was let go.
    fn get(&self, place: usize) -> Option<&BlockHeader> {
        self.held.get(place.checked_sub(self.first_held_place)?)
    }

    /// Whether headers are held up to the last place: nothing more can be pushed.
    fn is_held_to_its_end(&self) -> bool {
        !self.held.is_empty() && self.first_held_place + self.held.len() == HEADER_CHUNK_LEN
    }

    /// Appends `header`. A chunk that another series shares is copied first, with room for `room_left` headers more, and no
    /// more than a chunk holds.
    fn push(&mut self, header: BlockHeader, room_left: usize) {
        if let Some(held) = Arc::get_mut(&mut self.held) {
            held.push(header);
            return;
        }
        let places_left = HEADER_CHUNK_LEN - self.first_held_place;
        let capacity = (self.held.len() + room_left.max(1)).min(places_left);
        let mut copied = Vec::with_capacity(capacity);
        copied.extend_from_slice(&self.held);
        copied.push(header);
        self.held = Arc::new(copied);
    }

    /// Keeps the places before `place_count`; copies nothing when it takes nothing away.
    fn truncate(&mut self, place_count: usize) {
        let kept_count = place_count.saturating_sub(self.first_held_place);
        if kept_count < self.held.len() {
            Arc::make_mut(&mut self.held).truncate(kept_count);
        }
        self.first_held_place = self.first_held_place.min(place_count);
    }

    /// Lets go of every header; the places stay.
    fn release(&mut self) {
        self.first_held_place = HEADER_CHUNK_LEN;
        self.held = Arc::new(Vec::new());
    }

    /// The bytes its headers take, at their capacity.
    fn heap_bytes(&self) -> usize {
        self.held
            .capacity()
            .saturating_mul(size_of::<BlockHeader>())
    }
}

/// Headers from the genesis block on, in shared chunks.
#[derive(Debug, Clone, Default)]
pub struct ChunkedHeaders {
    chunks: Vec<HeaderChunk>,
    len: usize,
}

impl ChunkedHeaders {
    /// No header.
    #[must_use]
    pub fn new() -> ChunkedHeaders {
        ChunkedHeaders::default()
    }

    /// How many headers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether there is no header.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes its chunks take, each counted at its capacity, shared or not: a chunk
    /// two chains share is counted by each.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        let chunk_bytes: usize = self.chunks.iter().map(HeaderChunk::heap_bytes).sum();
        chunk_bytes.saturating_add(self.list_heap_bytes())
    }

    /// The bytes of the list of chunks.
    fn list_heap_bytes(&self) -> usize {
        self.chunks
            .capacity()
            .saturating_mul(size_of::<HeaderChunk>())
    }

    /// The header at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&BlockHeader> {
        if index >= self.len {
            return None;
        }
        let chunk = self.chunks.get(index / HEADER_CHUNK_LEN)?;
        chunk.get(index % HEADER_CHUNK_LEN)
    }

    /// The last header.
    #[must_use]
    pub fn last(&self) -> Option<&BlockHeader> {
        self.get(self.len.checked_sub(1)?)
    }

    /// Room for headers, the chunks' capacities added up.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.chunks.iter().map(|chunk| chunk.held.capacity()).sum()
    }

    /// Appends `header`. A new chunk takes room for [`HEADER_CHUNK_LEN`] headers, or for
    /// `room_left` only when fewer may follow, so that a budget bounds the memory.
    pub fn push_within(&mut self, header: BlockHeader, room_left: usize) {
        let is_last_chunk_full = self.len.is_multiple_of(HEADER_CHUNK_LEN);
        if is_last_chunk_full {
            let chunk_capacity = room_left.clamp(1, HEADER_CHUNK_LEN);
            self.chunks.push(HeaderChunk::with_capacity(chunk_capacity));
        }
        if let Some(last_chunk) = self.chunks.last_mut() {
            last_chunk.push(header, room_left);
            self.len += 1;
        }
    }

    /// Appends `header`, a new chunk taking room for [`HEADER_CHUNK_LEN`] headers.
    pub fn push(&mut self, header: BlockHeader) {
        self.push_within(header, HEADER_CHUNK_LEN);
    }

    /// Takes the last header off; `None`, and nothing taken, when there is none or when it was
    /// let go.
    pub fn pop(&mut self) -> Option<BlockHeader> {
        let last = *self.last()?;
        self.truncate(self.len - 1);
        Some(last)
    }

    /// Keeps the first `len` headers.
    pub fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        let chunk_count = len.div_ceil(HEADER_CHUNK_LEN);
        self.chunks.truncate(chunk_count);
        let kept_in_last = len - (chunk_count.saturating_sub(1)) * HEADER_CHUNK_LEN;
        if let Some(last_chunk) = self.chunks.last_mut() {
            last_chunk.truncate(kept_in_last);
        }
        self.len = len;
    }

    /// The headers from `start` to the end, copied.
    #[must_use]
    pub fn copied_from(&self, start: usize) -> Vec<BlockHeader> {
        let mut copied = Vec::with_capacity(self.len.saturating_sub(start));
        for index in start..self.len {
            if let Some(header) = self.get(index) {
                copied.push(*header);
            }
        }
        copied
    }

    /// Takes from `other` each full chunk that holds the same headers at the same place as this
    /// series': this series' copy goes, and the two share the chunk. Returns the chunks taken.
    /// Two chains synced apart with the same headers so keep one copy of them, 77 MiB for
    /// 935,000 headers of the main network.
    pub fn share_equal_chunks_of(&mut self, other: &ChunkedHeaders) -> usize {
        let mut taken_count = 0;
        for (mine, theirs) in self.chunks.iter_mut().zip(&other.chunks) {
            // Shared already: no need to compare its 320 KiB again.
            if Arc::ptr_eq(&mine.held, &theirs.held) {
                continue;
            }
            let is_full_and_equal = mine.held.len() == HEADER_CHUNK_LEN && mine.held == theirs.held;
            if is_full_and_equal {
                mine.held = Arc::clone(&theirs.held);
                taken_count += 1;
            }
        }
        taken_count
    }

    /// The bytes of the chunks no other series shares, each at its capacity, and of the
    /// list of chunks: what this series alone holds, a chunk it shares being counted by
    /// the series that measures it as a whole ([`ChunkedHeaders::heap_bytes`]).
    #[must_use]
    pub fn unshared_heap_bytes(&self) -> usize {
        let mut chunk_bytes: usize = 0;
        for chunk in &self.chunks {
            if Arc::strong_count(&chunk.held) == 1 {
                chunk_bytes = chunk_bytes.saturating_add(chunk.heap_bytes());
            }
        }
        chunk_bytes.saturating_add(self.list_heap_bytes())
    }

    /// Lets go of the full chunk at `chunk_index`, never the last one: its headers are no
    /// longer read (each gives `None`), its memory freed once no other series shares it,
    /// and the headers after it keep their places, as do those pushed after a cut inside it.
    /// Whether a chunk was let go.
    pub fn release_chunk(&mut self, chunk_index: usize) -> bool {
        let last_index = self.chunks.len().saturating_sub(1);
        if chunk_index >= last_index {
            return false;
        }
        let Some(chunk) = self.chunks.get_mut(chunk_index) else {
            return false;
        };
        if !chunk.is_held_to_its_end() {
            return false;
        }
        chunk.release();
        true
    }

    /// How many chunks this and `other` share: the same allocation, not equal copies.
    #[must_use]
    pub fn shared_chunk_count(&self, other: &ChunkedHeaders) -> usize {
        let pairs = self.chunks.iter().zip(&other.chunks);
        pairs
            .filter(|(mine, theirs)| Arc::ptr_eq(&mine.held, &theirs.held))
            .count()
    }
}

/// Two series are equal when they hold the same headers, shared or not.
impl PartialEq for ChunkedHeaders {
    fn eq(&self, other: &ChunkedHeaders) -> bool {
        if self.len != other.len {
            return false;
        }
        (0..self.len).all(|index| self.get(index) == other.get(index))
    }
}

impl Eq for ChunkedHeaders {}

impl From<Vec<BlockHeader>> for ChunkedHeaders {
    fn from(headers: Vec<BlockHeader>) -> ChunkedHeaders {
        let mut chunked = ChunkedHeaders::new();
        for header in headers {
            chunked.push(header);
        }
        chunked
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256, MerkleRoot};

    use super::*;

    /// A header told apart by its nonce.
    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([0; 32])),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0; 32])),
            time: 0,
            bits: 0,
            nonce,
        }
    }

    fn headers_up_to(count: usize) -> ChunkedHeaders {
        let mut chunked = ChunkedHeaders::new();
        for nonce in 0..count {
            chunked.push(header(u32::try_from(nonce).unwrap()));
        }
        chunked
    }

    #[test]
    fn passing_headers_read_back_across_chunks() {
        let chunked = headers_up_to(HEADER_CHUNK_LEN * 2 + 5);

        assert_eq!(chunked.len(), HEADER_CHUNK_LEN * 2 + 5);
        assert_eq!(chunked.get(0), Some(&header(0)));
        assert_eq!(chunked.get(HEADER_CHUNK_LEN), Some(&header(4_096)));
        assert_eq!(chunked.last(), Some(&header(8_196)));
    }

    #[test]
    fn inverse_a_list_of_headers_is_the_series_of_its_headers() {
        let list: Vec<BlockHeader> = (0..5_000).map(header).collect();

        let chunked = ChunkedHeaders::from(list.clone());

        assert_eq!(chunked, headers_up_to(5_000));
        assert_eq!(chunked.copied_from(0), list);
        assert!(!chunked.is_empty());
        assert!(ChunkedHeaders::from(Vec::new()).is_empty());
    }

    /// Of two series of one length, one header is enough to tell them apart.
    #[test]
    fn breaking_two_series_that_differ_are_not_equal() {
        let mut other = headers_up_to(9);
        other.push(header(77));

        assert_ne!(other, headers_up_to(10));
        assert_ne!(headers_up_to(9), headers_up_to(10));
    }

    #[test]
    fn breaking_an_index_past_the_end_reads_nothing() {
        let mut chunked = headers_up_to(10);
        chunked.truncate(5);

        assert_eq!(chunked.get(5), None);
        assert_eq!(chunked.get(HEADER_CHUNK_LEN), None);
        assert_eq!(ChunkedHeaders::new().last(), None);
    }

    /// A copy taken before more headers are appended stays as it was: the appends copy
    /// the last chunk, never change a shared one.
    #[test]
    fn neutral_a_copy_keeps_its_headers_when_the_original_grows() {
        let mut original = headers_up_to(HEADER_CHUNK_LEN + 3);
        let copy = original.clone();

        original.push(header(99_999));
        original.truncate(2);
        original.push(header(77_777));

        assert_eq!(copy.len(), HEADER_CHUNK_LEN + 3);
        assert_eq!(copy.get(2), Some(&header(2)));
        assert_eq!(copy.last(), Some(&header(4_098)));
    }

    #[test]
    fn inverse_pop_and_truncate_undo_pushes() {
        let mut chunked = headers_up_to(HEADER_CHUNK_LEN + 1);

        let popped = chunked.pop();
        assert_eq!(popped, Some(header(4_096)));
        assert_eq!(chunked, headers_up_to(HEADER_CHUNK_LEN));

        chunked.truncate(3);
        chunked.push(header(5));
        assert_eq!(chunked.len(), 4);
        assert_eq!(chunked.copied_from(2), vec![header(2), header(5)]);
    }

    /// A cut inside the third chunk leaves nothing of what was after it: the next header takes its place.
    #[test]
    fn inverse_a_header_pushed_after_a_cut_in_a_later_chunk_takes_its_place() {
        let cut = HEADER_CHUNK_LEN * 2 + 5;
        let mut chunked = headers_up_to(cut + 10);

        chunked.truncate(cut);
        chunked.push(header(77));

        assert_eq!(chunked.len(), cut + 1);
        assert_eq!(
            chunked.copied_from(cut - 1),
            vec![header(8_196), header(77)]
        );
    }

    /// A copy shares every chunk with its original: no header is copied, whatever the
    /// length; the first append after it copies the last chunk only.
    #[test]
    fn derived_a_copy_shares_every_chunk_and_an_append_copies_the_last_only() {
        let mut original = headers_up_to(HEADER_CHUNK_LEN * 3 + 7);
        let copy = original.clone();
        let shared_before = original.shared_chunk_count(&copy);

        original.push(header(1));

        assert_eq!(shared_before, 4);
        assert_eq!(original.shared_chunk_count(&copy), 3);
        assert!(headers_up_to(10).capacity() <= HEADER_CHUNK_LEN);
        let mut budgeted = ChunkedHeaders::new();
        budgeted.push_within(header(1), 3);
        assert_eq!(budgeted.capacity(), 3);
    }

    /// A series synced on its own takes the full chunks another holds with the same
    /// headers: they become shared, and the series reads the same headers.
    #[test]
    fn passing_equal_full_chunks_are_taken_and_shared() {
        let active = headers_up_to(HEADER_CHUNK_LEN * 3 + 7);
        let mut background = headers_up_to(HEADER_CHUNK_LEN * 2 + 9);

        let taken_count = background.share_equal_chunks_of(&active);

        assert_eq!(taken_count, 2);
        assert_eq!(background.shared_chunk_count(&active), 2);
        assert_eq!(background, headers_up_to(HEADER_CHUNK_LEN * 2 + 9));
    }

    /// A chunk that differs by one header, or that is not full, is not taken: each series
    /// keeps its own.
    #[test]
    fn breaking_a_differing_or_partial_chunk_is_not_taken() {
        let active = headers_up_to(HEADER_CHUNK_LEN * 2);
        let mut forked = headers_up_to(HEADER_CHUNK_LEN - 1);
        forked.push(header(u32::MAX));
        let mut partial = headers_up_to(HEADER_CHUNK_LEN - 1);

        let taken_from_forked = forked.share_equal_chunks_of(&active);
        let taken_from_partial = partial.share_equal_chunks_of(&active);

        assert_eq!((taken_from_forked, taken_from_partial), (0, 0));
        assert_eq!(forked.get(HEADER_CHUNK_LEN - 1), Some(&header(u32::MAX)));
    }

    /// Taking the chunks changes no header of either series, and taking them again takes
    /// nothing more.
    #[test]
    fn neutral_taking_shared_chunks_changes_no_header() {
        let active = headers_up_to(HEADER_CHUNK_LEN * 2 + 1);
        let mut background = headers_up_to(HEADER_CHUNK_LEN * 2 + 1);

        background.share_equal_chunks_of(&active);
        let taken_again = background.share_equal_chunks_of(&active);

        assert_eq!(taken_again, 0);
        assert_eq!(background, active);
        assert_eq!(active, headers_up_to(HEADER_CHUNK_LEN * 2 + 1));
    }

    /// After the sharing, the series that grows copies its last chunk only: the other keeps
    /// its headers.
    #[test]
    fn inverse_a_series_growing_after_the_sharing_leaves_the_other_unchanged() {
        let active = headers_up_to(HEADER_CHUNK_LEN * 2);
        let mut background = headers_up_to(HEADER_CHUNK_LEN * 2);
        background.share_equal_chunks_of(&active);

        background.truncate(HEADER_CHUNK_LEN + 3);
        background.push(header(u32::MAX));

        assert_eq!(active, headers_up_to(HEADER_CHUNK_LEN * 2));
        assert_eq!(background.shared_chunk_count(&active), 1);
    }

    /// The heap of headers held: whole chunks at their capacity, and their list.
    #[test]
    fn derived_the_heap_counts_whole_chunks_shared_or_not() {
        let chunked = headers_up_to(HEADER_CHUNK_LEN + 1);
        let shared = chunked.clone();

        let chunk_bytes = 2 * HEADER_CHUNK_LEN * size_of::<BlockHeader>();

        // A copy counts the same chunks; only its list of them may hold another capacity.
        for series in [&chunked, &shared] {
            let list_bytes = series.chunks.capacity() * size_of::<HeaderChunk>();
            assert!(list_bytes > 0);
            assert_eq!(series.heap_bytes(), chunk_bytes + list_bytes);
        }
        assert_eq!(ChunkedHeaders::new().heap_bytes(), 0);
    }

    /// A full chunk let go reads nothing any more, and the headers after it keep their places.
    #[test]
    fn passing_a_released_chunk_reads_nothing_and_the_others_keep_their_places() {
        let mut chunked = headers_up_to(HEADER_CHUNK_LEN * 3);

        let is_released = chunked.release_chunk(1);

        assert!(is_released);
        assert!(!chunked.release_chunk(1), "it is gone already");
        assert_eq!(chunked.get(HEADER_CHUNK_LEN), None);
        assert_eq!(chunked.get(HEADER_CHUNK_LEN - 1), Some(&header(4_095)));
        assert_eq!(chunked.get(HEADER_CHUNK_LEN * 2), Some(&header(8_192)));
        assert_eq!(chunked.len(), HEADER_CHUNK_LEN * 3);
    }

    /// The last chunk, and a chunk past the end, are never let go.
    #[test]
    fn breaking_the_last_chunk_is_never_released() {
        let mut chunked = headers_up_to(HEADER_CHUNK_LEN + 10);

        assert!(!chunked.release_chunk(1));
        assert!(!chunked.release_chunk(9));
        assert_eq!(chunked.last(), Some(&header(4_105)));
    }

    /// A cut inside a chunk let go, then more headers: each is found at its place, until the
    /// chunk is whole again and can be let go again.
    #[test]
    fn breaking_headers_pushed_after_a_cut_in_a_released_chunk_are_found() {
        let mut chunked = headers_up_to(HEADER_CHUNK_LEN * 2 + 5);
        chunked.release_chunk(0);

        chunked.truncate(10);
        chunked.push(header(77));

        assert_eq!(chunked.len(), 11);
        assert_eq!(chunked.get(9), None);
        assert_eq!(chunked.last(), Some(&header(77)));
        chunked.truncate(5);
        for nonce in 5..=4_096 {
            chunked.push(header(nonce));
        }
        assert_eq!(chunked.get(5), Some(&header(5)));
        assert_eq!(chunked.last(), Some(&header(4_096)));
        assert!(chunked.release_chunk(0));
        assert_eq!(chunked.get(5), None);
    }

    /// A cut at the end of a chunk changes none of the chunks kept: they stay shared.
    #[test]
    fn neutral_a_cut_between_two_chunks_copies_none() {
        let original = headers_up_to(HEADER_CHUNK_LEN * 2 + 5);
        let mut shortened = original.clone();

        shortened.truncate(HEADER_CHUNK_LEN);

        assert_eq!(shortened.shared_chunk_count(&original), 1);
    }

    /// Sharing chunks already shared compares nothing again and takes nothing.
    #[test]
    fn neutral_sharing_again_takes_no_chunk() {
        let original = headers_up_to(HEADER_CHUNK_LEN * 2);
        let mut copy = headers_up_to(HEADER_CHUNK_LEN * 2);
        copy.share_equal_chunks_of(&original);

        let taken_again = copy.share_equal_chunks_of(&original);

        assert_eq!(taken_again, 0);
        assert_eq!(copy.shared_chunk_count(&original), 2);
    }

    /// The unshared bytes of two series sharing their chunks hold only their lists; once
    /// one grows a chunk of its own, that chunk counts as its own.
    #[test]
    fn inverse_shared_chunks_leave_the_unshared_bytes_and_a_new_chunk_comes_back() {
        let original = headers_up_to(HEADER_CHUNK_LEN * 2);
        let mut copy = headers_up_to(HEADER_CHUNK_LEN * 2);
        let alone_bytes = copy.unshared_heap_bytes();

        copy.share_equal_chunks_of(&original);
        let shared_bytes = copy.unshared_heap_bytes();
        copy.push(header(99));

        let chunk_bytes = HEADER_CHUNK_LEN * size_of::<BlockHeader>();
        assert!(alone_bytes >= 2 * chunk_bytes);
        assert!(shared_bytes < chunk_bytes);
        assert!(copy.unshared_heap_bytes() >= chunk_bytes);
    }

    /// A released chunk no longer counts in the bytes, shared or not.
    #[test]
    fn derived_a_released_chunk_leaves_the_heap() {
        let mut chunked = headers_up_to(HEADER_CHUNK_LEN * 3);
        let bytes_before = chunked.heap_bytes();

        chunked.release_chunk(0);

        let chunk_bytes = HEADER_CHUNK_LEN * size_of::<BlockHeader>();
        assert_eq!(chunked.heap_bytes(), bytes_before - chunk_bytes);
        assert_eq!(chunked.unshared_heap_bytes(), chunked.heap_bytes());
    }
}
