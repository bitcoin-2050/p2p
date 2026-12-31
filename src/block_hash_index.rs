// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A compact, exact index from a block's hash to a number of its owner (its height, or
//! its place in a list): an open-addressing table of eight bytes a slot, 31 bits of the
//! hash beside the number plus one (zero for an empty slot). The owner keeps each block's
//! hash: a match on the 31 bits is checked against it, so the index is exact.
//!
//! The standard library's `HashMap<BlockHash, u32>` takes 37 bytes a bucket, about 75 MiB for
//! the headers of the main network, where this index takes 16 MiB. Several chains share one
//! through [`crate::shared_block_heights`].
//!
//! The slot's 31 bits of the hash also give its first position, so that a removal shifts
//! back the slots after it without asking the owner for any hash (linear probing's
//! backward-shift deletion).

use bitcoin2050_primitives::BlockHash;

/// An empty slot.
const EMPTY_SLOT: u64 = 0;
/// The slots are filled to seven eighths at most, as the standard library's tables are.
const LOAD_NUMERATOR: usize = 7;
const LOAD_DENOMINATOR: usize = 8;
/// The fewest slots.
const MINIMUM_SLOTS: usize = 8;
/// The bits of a slot holding the number plus one, which takes one bit more than the number; the others hold 31 bits of
/// the hash.
const NUMBER_BITS: u32 = u32::BITS + 1;
const NUMBER_MASK: u64 = (1 << NUMBER_BITS) - 1;
/// The bytes of the hash a slot keeps, but for one bit: its first four, as random as any (a block hash's
/// zeros are at its other end in the order it is stored).
const FRAGMENT_BYTES: usize = 4;
const FRAGMENT_MASK: u32 = u32::MAX >> (NUMBER_BITS - u32::BITS);

/// A compact, exact index from block hashes to numbers ([module](self)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockHashIndex {
    slots: Vec<u64>,
    entry_count: usize,
}

impl BlockHashIndex {
    /// An empty index with room for `entry_count` entries.
    #[must_use]
    pub fn with_capacity(entry_count: usize) -> BlockHashIndex {
        BlockHashIndex {
            slots: vec![EMPTY_SLOT; slots_for(entry_count)],
            entry_count: 0,
        }
    }

    /// The entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// Whether it has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// The heap bytes of its slots.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.slots.capacity().saturating_mul(size_of::<u64>())
    }

    /// Makes room for `additional` more entries.
    pub fn reserve(&mut self, additional: usize) {
        let wanted = self.entry_count.saturating_add(additional);
        if slots_for(wanted) > self.slots.len() {
            self.rebuild(slots_for(wanted));
        }
    }

    /// Makes room for `total_entries` entries in all, whatever it holds already: an index
    /// shared by several owners already holds most of what one of them reserves for.
    pub fn reserve_total(&mut self, total_entries: usize) {
        let wanted = total_entries.max(self.entry_count);
        if slots_for(wanted) > self.slots.len() {
            self.rebuild(slots_for(wanted));
        }
    }

    /// Adds `block_hash` with `number`; the caller knows the hash is not indexed yet.
    pub fn insert_new(&mut self, block_hash: &BlockHash, number: u32) {
        self.make_room_for_one_more();
        self.place(slot_of(fragment_of(block_hash), number));
    }

    /// Adds the pair of `block_hash`'s 31 bits and `number`, unless the index holds that
    /// pair already; whether it was added. Two blocks whose hashes share their 31 bits at
    /// the same number share the slot: an owner that checks its own hash at the number
    /// tells them apart, so that the index stays exact for every owner while a pair
    /// recorded twice takes one slot.
    pub fn insert_pair(&mut self, block_hash: &BlockHash, number: u32) -> bool {
        let slot = slot_of(fragment_of(block_hash), number);
        if self.holds_slot(slot) {
            return false;
        }
        self.make_room_for_one_more();
        self.place(slot);
        true
    }

    /// Doubles the slots when one more entry would fill them past seven eighths.
    fn make_room_for_one_more(&mut self) {
        if self.is_full_for_one_more() {
            let doubled = self.slots.len().saturating_mul(2).max(MINIMUM_SLOTS);
            self.rebuild(doubled);
        }
    }

    /// Whether a slot equal to `wanted` stands in its probe sequence.
    fn holds_slot(&self, wanted: u64) -> bool {
        let Some(mask) = self.slots.len().checked_sub(1) else {
            return false;
        };
        let mut position = home_of(fragment_in(wanted), mask);
        for _ in 0..self.slots.len() {
            let Some(&slot) = self.slots.get(position) else {
                return false;
            };
            if slot == EMPTY_SLOT {
                return false;
            }
            if slot == wanted {
                return true;
            }
            position = (position + 1) & mask;
        }
        false
    }

    /// The number of `block_hash`: the first whose owner's hash `is_entry` accepts.
    pub fn get(&self, block_hash: &BlockHash, is_entry: impl Fn(u32) -> bool) -> Option<u32> {
        let position = self.position_of(block_hash, is_entry)?;
        number_of(*self.slots.get(position)?)
    }

    /// Removes `block_hash`, the entry `is_entry` accepts; its number, if it was indexed.
    pub fn remove(
        &mut self,
        block_hash: &BlockHash,
        is_entry: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        let position = self.position_of(block_hash, is_entry)?;
        let number = number_of(*self.slots.get(position)?)?;
        self.shift_back_from(position);
        self.entry_count = self.entry_count.saturating_sub(1);
        Some(number)
    }

    /// Every entry gone.
    pub fn clear(&mut self) {
        self.slots.fill(EMPTY_SLOT);
        self.entry_count = 0;
    }

    /// The slot of `block_hash`'s entry.
    fn position_of(&self, block_hash: &BlockHash, is_entry: impl Fn(u32) -> bool) -> Option<usize> {
        let mask = self.slots.len().checked_sub(1)?;
        let fragment = fragment_of(block_hash);
        let mut position = home_of(fragment, mask);
        for _ in 0..self.slots.len() {
            let slot = *self.slots.get(position)?;
            if slot == EMPTY_SLOT {
                return None;
            }
            let is_candidate = fragment_in(slot) == fragment;
            if is_candidate && number_of(slot).is_some_and(&is_entry) {
                return Some(position);
            }
            position = (position + 1) & mask;
        }
        None
    }

    /// Places `slot` at the first empty position of its probe sequence; the caller made
    /// room.
    fn place(&mut self, slot: u64) {
        let mask = self.slots.len().saturating_sub(1);
        let mut position = home_of(fragment_in(slot), mask);
        while let Some(current) = self.slots.get_mut(position) {
            if *current == EMPTY_SLOT {
                *current = slot;
                self.entry_count = self.entry_count.saturating_add(1);
                return;
            }
            position = (position + 1) & mask;
        }
    }

    /// Empties the slot at `hole`, then moves back each later slot of the run whose first
    /// position does not lie after the hole, so that every probe sequence stays unbroken.
    fn shift_back_from(&mut self, removed_position: usize) {
        let mask = self.slots.len().saturating_sub(1);
        let mut hole = removed_position;
        let mut position = (hole + 1) & mask;
        loop {
            let Some(&slot) = self.slots.get(position) else {
                return;
            };
            if slot == EMPTY_SLOT {
                break;
            }
            let first_position = home_of(fragment_in(slot), mask);
            let distance_to_hole = hole.wrapping_sub(first_position) & mask;
            let distance_to_slot = position.wrapping_sub(first_position) & mask;
            if distance_to_hole < distance_to_slot {
                if let Some(target) = self.slots.get_mut(hole) {
                    *target = slot;
                }
                hole = position;
            }
            position = (position + 1) & mask;
        }
        if let Some(emptied) = self.slots.get_mut(hole) {
            *emptied = EMPTY_SLOT;
        }
    }

    /// Whether one more entry needs more slots.
    fn is_full_for_one_more(&self) -> bool {
        let filled_after = self.entry_count.saturating_add(1);
        filled_after.saturating_mul(LOAD_DENOMINATOR)
            > self.slots.len().saturating_mul(LOAD_NUMERATOR)
    }

    /// Every entry placed again in `slot_count` slots.
    fn rebuild(&mut self, slot_count: usize) {
        let old_slots = std::mem::replace(&mut self.slots, vec![EMPTY_SLOT; slot_count]);
        self.entry_count = 0;
        for slot in old_slots {
            if slot != EMPTY_SLOT {
                self.place(slot);
            }
        }
    }
}

/// The slots for `entry_count` entries: a power of two, filled to seven eighths at most.
fn slots_for(entry_count: usize) -> usize {
    let needed = entry_count
        .saturating_mul(LOAD_DENOMINATOR)
        .div_ceil(LOAD_NUMERATOR)
        .saturating_add(1);
    needed.next_power_of_two().max(MINIMUM_SLOTS)
}

/// The 31 bits of `block_hash` a slot keeps.
fn fragment_of(block_hash: &BlockHash) -> u32 {
    let bytes = block_hash.as_hash().as_bytes();
    let mut fragment = [0_u8; FRAGMENT_BYTES];
    for (target, source) in fragment.iter_mut().zip(bytes.iter()) {
        *target = *source;
    }
    u32::from_le_bytes(fragment) & FRAGMENT_MASK
}

/// The slot holding `number` of a hash of `fragment`.
fn slot_of(fragment: u32, number: u32) -> u64 {
    (u64::from(fragment) << NUMBER_BITS) | (u64::from(number) + 1)
}

/// The fragment a slot keeps.
fn fragment_in(slot: u64) -> u32 {
    u32::try_from(slot >> NUMBER_BITS).unwrap_or(u32::MAX)
}

/// The number a slot holds.
fn number_of(slot: u64) -> Option<u32> {
    let number_plus_one = slot & NUMBER_MASK;
    u32::try_from(number_plus_one.checked_sub(1)?).ok()
}

/// The first position of a fragment's probe sequence.
fn home_of(fragment: u32, mask: usize) -> usize {
    usize::try_from(fragment).unwrap_or(usize::MAX) & mask
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::BlockHashIndex;

    /// A hash told apart by `number`, its first four bytes `fragment`.
    fn hash_of(number: u32, fragment: u32) -> BlockHash {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&fragment.to_le_bytes());
        bytes[4..8].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    /// The owner's hashes by number, the index built over them.
    fn indexed(hashes: &[BlockHash]) -> BlockHashIndex {
        let mut index = BlockHashIndex::default();
        for (number, block_hash) in (0_u32..).zip(hashes) {
            index.insert_new(block_hash, number);
        }
        index
    }

    fn owner_accepts(hashes: &[BlockHash], wanted: BlockHash) -> impl Fn(u32) -> bool + '_ {
        move |number| hashes.get(usize::try_from(number).unwrap()) == Some(&wanted)
    }

    #[test]
    fn passing_every_hash_is_found_with_its_number() {
        let hashes: Vec<BlockHash> = (0..1_000)
            .map(|number| hash_of(number, number * 7_919))
            .collect();
        let index = indexed(&hashes);

        for (number, block_hash) in (0_u32..).zip(&hashes) {
            assert_eq!(
                index.get(block_hash, owner_accepts(&hashes, *block_hash)),
                Some(number)
            );
        }
        assert_eq!(index.len(), 1_000);
        assert!(!index.is_empty());
    }

    /// Hashes sharing their 31 bits are told apart by the owner's hashes; a hash with the
    /// same bits as an indexed one, but not indexed, is not found.
    #[test]
    fn breaking_a_hash_sharing_the_bits_of_another_is_not_mistaken_for_it() {
        let hashes = vec![hash_of(1, 42), hash_of(2, 42), hash_of(3, 42)];
        let index = indexed(&hashes);
        let stranger = hash_of(4, 42);

        assert_eq!(
            index.get(&hashes[1], owner_accepts(&hashes, hashes[1])),
            Some(1)
        );
        assert_eq!(index.get(&stranger, owner_accepts(&hashes, stranger)), None);
    }

    /// Growing far past its first slots, the index still finds every hash.
    #[test]
    fn neutral_growth_keeps_every_entry() {
        let hashes: Vec<BlockHash> = (0..20_000)
            .map(|number| hash_of(number, number % 512))
            .collect();
        let index = indexed(&hashes);

        for (number, block_hash) in (0_u32..).zip(&hashes) {
            assert_eq!(
                index.get(block_hash, owner_accepts(&hashes, *block_hash)),
                Some(number)
            );
        }
    }

    /// A hash removed is gone, the others of its run still found (the slots after it
    /// shifted back).
    #[test]
    fn inverse_a_removed_hash_is_gone_and_its_neighbours_stay() {
        let hashes: Vec<BlockHash> = (0..64).map(|number| hash_of(number, number % 4)).collect();
        let mut index = indexed(&hashes);

        for removed in [10_u32, 11, 30, 0] {
            let block_hash = hashes[usize::try_from(removed).unwrap()];
            assert_eq!(
                index.remove(&block_hash, owner_accepts(&hashes, block_hash)),
                Some(removed)
            );
        }

        for (number, block_hash) in (0_u32..).zip(&hashes) {
            let found = index.get(block_hash, owner_accepts(&hashes, *block_hash));
            let is_removed = [10, 11, 30, 0].contains(&number);
            assert_eq!(found, (!is_removed).then_some(number), "{number}");
        }
        assert_eq!(index.len(), 60);
    }

    /// At most 20 bytes per entry: eight-byte slots, at most 16/7 of them per entry (a
    /// power of two filled to seven eighths). The standard library's table took 37 bytes a
    /// bucket, 78 bytes per entry at this count.
    #[test]
    fn derived_the_index_takes_at_most_20_bytes_per_entry() {
        let mut index = BlockHashIndex::with_capacity(1_000_000);
        let bytes_with_room = index.heap_bytes();
        for number in 0..1_000_000 {
            index.insert_new(&hash_of(number, number.wrapping_mul(2_654_435_761)), number);
        }
        assert_eq!(index.heap_bytes(), bytes_with_room, "room was made at once");

        assert!(
            index.heap_bytes() <= 20 * 1_000_000,
            "{}",
            index.heap_bytes()
        );
    }

    /// Seven entries in eight slots, then fourteen in sixteen: it grows for the next one, not before.
    #[test]
    fn derived_the_index_grows_once_seven_eighths_are_filled() {
        let mut index = BlockHashIndex::default();
        let mut slot_counts = Vec::new();
        for number in 0..15 {
            index.insert_new(&hash_of(number, number * 7_919), number);
            slot_counts.push(index.heap_bytes() / size_of::<u64>());
        }
        assert_eq!(slot_counts, [[8; 7].as_slice(), &[16; 7], &[32]].concat());
    }

    /// A pair inserted is found by the owner that holds the hash at that number.
    #[test]
    fn passing_a_pair_inserted_is_found_by_its_owner() {
        let hashes: Vec<BlockHash> = (0..100)
            .map(|number| hash_of(number, number * 31))
            .collect();
        let mut index = BlockHashIndex::default();

        for (number, block_hash) in (0_u32..).zip(&hashes) {
            assert!(index.insert_pair(block_hash, number));
        }

        assert_eq!(
            index.get(&hashes[42], owner_accepts(&hashes, hashes[42])),
            Some(42)
        );
        assert_eq!(index.len(), 100);
    }

    /// The same pair inserted twice takes one slot; the second insertion says so.
    #[test]
    fn breaking_a_pair_inserted_twice_takes_one_slot() {
        let block_hash = hash_of(7, 99);
        let mut index = BlockHashIndex::default();

        assert!(index.insert_pair(&block_hash, 7));
        assert!(!index.insert_pair(&block_hash, 7));

        assert_eq!(index.len(), 1);
    }

    /// Making room for fewer entries than the index holds changes nothing.
    #[test]
    fn neutral_room_for_fewer_entries_than_held_changes_nothing() {
        let hashes: Vec<BlockHash> = (0..1_000).map(|number| hash_of(number, number)).collect();
        let mut index = indexed(&hashes);
        let bytes_before = index.heap_bytes();

        index.reserve_total(10);

        assert_eq!(index.heap_bytes(), bytes_before);
        assert_eq!(
            index.get(&hashes[500], owner_accepts(&hashes, hashes[500])),
            Some(500)
        );
    }

    /// Two blocks whose hashes share their 31 bits at one number share the slot, and each
    /// owner tells its own apart: the pair is recorded once, found by both.
    #[test]
    fn inverse_two_blocks_sharing_bits_and_number_share_one_slot() {
        let first = hash_of(1, 77);
        let second = hash_of(2, 77);
        let mut index = BlockHashIndex::default();

        assert!(index.insert_pair(&first, 5));
        assert!(!index.insert_pair(&second, 5));

        let first_owner = |number: u32| number == 5;
        assert_eq!(index.get(&first, first_owner), Some(5));
        assert_eq!(index.get(&second, first_owner), Some(5));
        assert_eq!(index.get(&second, |_| false), None);
    }

    /// Room for a hundred more, beside those held: they come without another table.
    #[test]
    fn passing_room_made_for_more_entries_is_enough_for_them() {
        let hashes: Vec<BlockHash> = (0..1_100).map(|number| hash_of(number, number)).collect();
        let mut index = indexed(&hashes[..1_000]);

        index.reserve(800);
        let bytes_with_room = index.heap_bytes();
        for (number, block_hash) in (1_000..).zip(&hashes[1_000..]) {
            index.insert_new(block_hash, number);
        }

        assert_eq!(bytes_with_room, 4_096 * size_of::<u64>());
        assert_eq!(index.heap_bytes(), bytes_with_room);
        for wanted in [0, 999, 1_099] {
            let block_hash = hashes[wanted];
            let found = index.get(&block_hash, owner_accepts(&hashes, block_hash));
            assert_eq!(found, u32::try_from(wanted).ok());
        }
    }

    /// Emptied, the index finds nothing, keeps its table, and takes entries again.
    #[test]
    fn inverse_an_index_emptied_starts_again() {
        let hashes = vec![hash_of(1, 1), hash_of(2, 2)];
        let mut index = indexed(&hashes);
        let bytes_before = index.heap_bytes();

        index.clear();
        assert_eq!((index.len(), index.heap_bytes()), (0, bytes_before));
        assert_eq!(index.get(&hashes[0], |_| true), None);

        assert!(index.insert_pair(&hashes[0], 0));
        assert_eq!(index.get(&hashes[0], |_| true), Some(0));
    }

    /// Room made for a total takes the slots that total needs, whatever was inserted.
    #[test]
    fn derived_room_for_a_total_takes_the_slots_it_needs() {
        let mut index = BlockHashIndex::default();

        index.reserve_total(1_000);

        assert_eq!(index.heap_bytes(), 2_048 * size_of::<u64>());
        assert!(index.is_empty());
    }
    #[test]
    fn derived_the_index_gives_back_the_largest_number() {
        let block_hash = hash_of(9, u32::MAX);
        let mut index = BlockHashIndex::default();

        index.insert_new(&block_hash, u32::MAX);

        assert_eq!(index.get(&block_hash, |_| true), Some(u32::MAX));
    }
}
