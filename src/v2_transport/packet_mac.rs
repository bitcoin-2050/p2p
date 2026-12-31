// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The tag of a packet: Poly1305 (RFC 8439, section 2.5) over what its section 2.8 lays out.
//!
//! Two ways, one tag. The first goes block by block, on the field arithmetic of `fiat-crypto`, which a machine wrote and
//! proved. The second is the `poly1305` crate, which takes four blocks at a time on an x86-64 processor, once it has
//! prepared the powers of the key: that alone lasts as long as a whole message of 1,300 bytes by the first way, so only
//! the longer ones go there. Elsewhere it goes block by block too, and the first way is the shorter at any size.

use fiat_crypto::poly1305_64::{
    fiat_poly1305_add, fiat_poly1305_carry_mul, fiat_poly1305_loose_field_element,
    fiat_poly1305_relax, fiat_poly1305_tight_field_element, fiat_poly1305_to_bytes,
};
use poly1305::Poly1305;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use zeroize::{Zeroize, Zeroizing};

use super::super::AEAD_TAG_SIZE_BYTES;

#[cfg(test)]
#[path = "packet_mac_tests.rs"]
mod tests;

/// Size of the one-time key: the multiplier, then what is added at the end.
pub(super) const ONE_TIME_KEY_SIZE_BYTES: usize = 32;
/// Size of a block.
const BLOCK_SIZE_BYTES: usize = 16;
/// Whether the `poly1305` crate takes several blocks at a time.
const HAS_BLOCKS_IN_PARALLEL: bool = cfg!(target_arch = "x86_64");
/// The size from which taking them in parallel is the shorter way, measured on that processor.
const LONG_PACKET_SIZE_BYTES: usize = 2_560;
/// The bits that the RFC leaves in the multiplier.
const MULTIPLIER_MASK: u128 = 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;

/// A number below 2^130 is held in three parts, of 44, 43 and 43 bits, as `fiat-crypto` wants them.
const LOW_PART_BITS: u32 = 44;
const MIDDLE_PART_BITS: u32 = 43;
const LOW_PART_MASK: u64 = (1 << LOW_PART_BITS) - 1;
const MIDDLE_PART_MASK: u64 = (1 << MIDDLE_PART_BITS) - 1;
/// The bit that the RFC adds above each block, 2^128, in the high part.
const BIT_ABOVE_A_BLOCK: u64 = 1 << (128 - LOW_PART_BITS - MIDDLE_PART_BITS);

/// The tag of `ciphertext` and of the data that goes with it in clear, under a key used once.
pub(super) fn tag_of(
    one_time_key: &[u8; ONE_TIME_KEY_SIZE_BYTES],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_SIZE_BYTES] {
    if HAS_BLOCKS_IN_PARALLEL && ciphertext.len() >= LONG_PACKET_SIZE_BYTES {
        tag_by_the_crate(one_time_key, associated_data, ciphertext)
    } else {
        tag_block_by_block(one_time_key, associated_data, ciphertext)
    }
}

fn tag_block_by_block(
    one_time_key: &[u8; ONE_TIME_KEY_SIZE_BYTES],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_SIZE_BYTES] {
    let mut mac = ShortPacketMac::new(one_time_key);
    mac.add_padded(associated_data);
    mac.add_padded(ciphertext);
    mac.add_block(sizes_block(associated_data, ciphertext));
    mac.tag()
}

fn tag_by_the_crate(
    one_time_key: &[u8; ONE_TIME_KEY_SIZE_BYTES],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_SIZE_BYTES] {
    let sizes = sizes_block(associated_data, ciphertext).to_le_bytes();
    let mut mac = Poly1305::new(one_time_key.into());
    mac.update_padded(associated_data);
    mac.update_padded(ciphertext);
    mac.update(&[sizes.into()]);
    mac.finalize().into()
}

/// Whether two tags are the same, compared whole: the time taken tells nothing of where they differ.
pub(super) fn is_same_tag(
    computed: &[u8; AEAD_TAG_SIZE_BYTES],
    received: &[u8; AEAD_TAG_SIZE_BYTES],
) -> bool {
    let difference = u128::from_le_bytes(*computed) ^ u128::from_le_bytes(*received);
    difference == 0
}

/// The last block: the two sizes, eight bytes each.
fn sizes_block(associated_data: &[u8], ciphertext: &[u8]) -> u128 {
    let associated_size = associated_data.len() as u128;
    let ciphertext_size = ciphertext.len() as u128;
    associated_size | (ciphertext_size << 64)
}

/// Poly1305 over whole blocks, one after the other. Its state is wiped on drop, by `Zeroizing`.
struct ShortPacketMac(Zeroizing<MacState>);

/// Whoever knows it computes the tag of other bytes.
struct MacState {
    multiplier: fiat_poly1305_loose_field_element,
    sum: fiat_poly1305_tight_field_element,
    added_at_the_end: u128,
}

impl Zeroize for MacState {
    fn zeroize(&mut self) {
        let MacState {
            multiplier,
            sum,
            added_at_the_end,
        } = self;
        multiplier.0.zeroize();
        sum.0.zeroize();
        added_at_the_end.zeroize();
    }
}

impl ShortPacketMac {
    fn new(one_time_key: &[u8; ONE_TIME_KEY_SIZE_BYTES]) -> ShortPacketMac {
        let (multiplier, added_at_the_end) = in_two_blocks(one_time_key);
        let clamped = multiplier & MULTIPLIER_MASK;
        let mut mac = ShortPacketMac(Zeroizing::new(MacState {
            multiplier: fiat_poly1305_loose_field_element([0; 3]),
            sum: fiat_poly1305_tight_field_element([0; 3]),
            added_at_the_end,
        }));
        fiat_poly1305_relax(&mut mac.0.multiplier, &in_three_parts(clamped, 0));
        mac
    }

    /// Adds `bytes`, the last block filled up with zeros.
    fn add_padded(&mut self, bytes: &[u8]) {
        let (blocks, end) = bytes.as_chunks::<BLOCK_SIZE_BYTES>();
        for block in blocks {
            self.add_block(u128::from_le_bytes(*block));
        }
        if !end.is_empty() {
            let mut last_block = [0_u8; BLOCK_SIZE_BYTES];
            for (place, byte) in last_block.iter_mut().zip(end) {
                *place = *byte;
            }
            self.add_block(u128::from_le_bytes(last_block));
        }
    }

    /// The sum, plus the block, times the multiplier, modulo 2^130 - 5.
    #[inline]
    fn add_block(&mut self, block: u128) {
        let addend = in_three_parts(block, BIT_ABOVE_A_BLOCK);
        let mut raised = fiat_poly1305_loose_field_element([0; 3]);
        let MacState {
            multiplier, sum, ..
        } = &mut *self.0;
        fiat_poly1305_add(&mut raised, sum, &addend);
        fiat_poly1305_carry_mul(sum, &raised, multiplier);
    }

    fn tag(&self) -> [u8; AEAD_TAG_SIZE_BYTES] {
        let mut reduced = [0_u8; BLOCK_SIZE_BYTES + 1];
        fiat_poly1305_to_bytes(&mut reduced, &self.0.sum);
        // The tag is the sum modulo 2^128: what is above goes.
        let [low_bytes @ .., _above] = reduced;
        let tag = u128::from_le_bytes(low_bytes).wrapping_add(self.0.added_at_the_end);
        tag.to_le_bytes()
    }
}

/// The two halves of a key, the least significant byte of each first.
fn in_two_blocks(one_time_key: &[u8; ONE_TIME_KEY_SIZE_BYTES]) -> (u128, u128) {
    let mut halves = [0_u128; 2];
    let (blocks, _none_left) = one_time_key.as_chunks::<BLOCK_SIZE_BYTES>();
    for (half, block) in halves.iter_mut().zip(blocks) {
        *half = u128::from_le_bytes(*block);
    }
    let [first, second] = halves;
    (first, second)
}

/// `number`, with `above` in its high part, cut as the field arithmetic holds it. The masks keep each part in its bounds.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "each part is cut out of the number by its mask"
)]
fn in_three_parts(number: u128, above: u64) -> fiat_poly1305_tight_field_element {
    let low = number as u64 & LOW_PART_MASK;
    let middle = (number >> LOW_PART_BITS) as u64 & MIDDLE_PART_MASK;
    let high = (number >> (LOW_PART_BITS + MIDDLE_PART_BITS)) as u64 | above;
    fiat_poly1305_tight_field_element([low, middle, high])
}
