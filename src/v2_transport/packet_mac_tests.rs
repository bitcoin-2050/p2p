// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The two ways to a tag against each other, and against the vectors of the RFC.

use proptest::prelude::{ProptestConfig, any, proptest};

use serde_json::Value;

use super::*;

/// The vectors of the RFC, transcribed from its text.
const RFC_VECTORS_FILE: &str = include_str!("../../tests/data/crypto/rfc8439_vectors.json");

/// Past the size where the way changes, and past the four blocks that the crate takes at a time.
const LONGEST_COMPARED_SIZE_BYTES: usize = LONG_PACKET_SIZE_BYTES + 5 * BLOCK_SIZE_BYTES;

/// The sum the hardest to reduce: every part at its largest.
fn extreme_keys() -> [[u8; ONE_TIME_KEY_SIZE_BYTES]; 4] {
    let mut smallest_multiplier = [0_u8; ONE_TIME_KEY_SIZE_BYTES];
    smallest_multiplier[0] = 1;
    let mut nothing_added = [0xff_u8; ONE_TIME_KEY_SIZE_BYTES];
    nothing_added[BLOCK_SIZE_BYTES..].fill(0);
    [
        [0xff; ONE_TIME_KEY_SIZE_BYTES],
        [0; ONE_TIME_KEY_SIZE_BYTES],
        smallest_multiplier,
        nothing_added,
    ]
}

fn hex_field(object: &Value, name: &str) -> Vec<u8> {
    let digits = object[name].as_str().unwrap();
    let (pairs, _) = digits.as_bytes().as_chunks::<2>();
    let mut bytes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(pair, 16).unwrap());
    }
    bytes
}

/// The state is held in the `Zeroizing` of the `zeroize` crate, which wipes it on drop, and nothing of it is left then.
#[test]
fn derived_the_state_of_a_tag_wipes_itself() {
    fn assert_held_in_zeroizing<T: Zeroize>(_field: &Zeroizing<T>) {}
    let mut mac = ShortPacketMac::new(&[0xff; ONE_TIME_KEY_SIZE_BYTES]);
    mac.add_padded(b"some bytes");
    let ShortPacketMac(state) = &mut mac;
    assert_held_in_zeroizing(state);
    assert_ne!(state.sum.0, [0; 3]);

    state.zeroize();

    assert_eq!(state.multiplier.0, [0; 3]);
    assert_eq!(state.sum.0, [0; 3]);
    assert_eq!(state.added_at_the_end, 0);
}

/// The vectors of RFC 8439, appendix A.3, whose messages are whole blocks: those that a wrong reduction fails are among
/// them.
#[test]
fn passing_the_vectors_of_the_rfc_in_whole_blocks_give_their_tags() {
    let mut whole_messages = 0;
    let document: Value = serde_json::from_str(RFC_VECTORS_FILE).unwrap();
    for case in document["poly1305"].as_array().unwrap() {
        let message = hex_field(case, "text");
        if !message.len().is_multiple_of(BLOCK_SIZE_BYTES) {
            continue;
        }
        let one_time_key = hex_field(case, "key").try_into().unwrap();
        let mut mac = ShortPacketMac::new(&one_time_key);
        mac.add_padded(&message);
        assert_eq!(mac.tag().to_vec(), hex_field(case, "tag"), "{case}");
        whole_messages += 1;
    }
    assert!(whole_messages >= 7, "{whole_messages} vectors");
}

/// Each of the 128 bits counts.
#[test]
fn breaking_a_tag_that_differs_by_one_bit_is_not_the_same() {
    let tag = tag_of(&[0x42; ONE_TIME_KEY_SIZE_BYTES], b"header", b"contents");
    for bit in 0..8 * AEAD_TAG_SIZE_BYTES {
        let mut changed = tag;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!is_same_tag(&tag, &changed), "bit {bit}");
    }
}

/// Zeros after the last byte change nothing in the blocks, and the sizes tell them apart.
#[test]
fn neutral_zeros_added_to_a_packet_do_not_leave_its_tag() {
    let one_time_key = [0x42; ONE_TIME_KEY_SIZE_BYTES];
    let tag = tag_block_by_block(&one_time_key, &[], &[7; 20]);
    let mut longer = vec![7; 20];
    longer.push(0);
    assert!(is_same_tag(
        &tag,
        &tag_block_by_block(&one_time_key, &[], &[7; 20])
    ));
    assert!(!is_same_tag(
        &tag,
        &tag_block_by_block(&one_time_key, &[], &longer)
    ));
}

/// The first sizes, one by one, and those around the one where the way changes, with the keys and the contents that
/// carry the most.
#[test]
fn inverse_both_ways_give_the_same_tag_at_every_size() {
    let contents = [0xff_u8; LONGEST_COMPARED_SIZE_BYTES];
    let first_sizes = 0..=10 * BLOCK_SIZE_BYTES;
    let around_the_change = LONG_PACKET_SIZE_BYTES - 1..=LONG_PACKET_SIZE_BYTES + 1;
    for one_time_key in extreme_keys() {
        for size_bytes in first_sizes.clone().chain(around_the_change.clone()) {
            let ciphertext = &contents[..size_bytes];
            let associated_data = &contents[..size_bytes % 40];
            assert_eq!(
                tag_block_by_block(&one_time_key, associated_data, ciphertext),
                tag_by_the_crate(&one_time_key, associated_data, ciphertext),
                "{size_bytes} bytes"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn derived_both_ways_give_the_same_tag_whatever_the_bytes(
        one_time_key in any::<[u8; ONE_TIME_KEY_SIZE_BYTES]>(),
        associated_data in proptest::collection::vec(any::<u8>(), 0..40),
        ciphertext in proptest::collection::vec(any::<u8>(), 0..LONGEST_COMPARED_SIZE_BYTES),
    ) {
        let expected = tag_by_the_crate(&one_time_key, &associated_data, &ciphertext);
        assert_eq!(tag_block_by_block(&one_time_key, &associated_data, &ciphertext), expected);
        assert_eq!(tag_of(&one_time_key, &associated_data, &ciphertext), expected);
    }
}
