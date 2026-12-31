// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The packet cipher against the `chacha20poly1305` crate, a composition written by others, at every size
//! around the keystream drawn at once.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use proptest::prelude::{ProptestConfig, any, proptest};

use super::*;

const KEY: [u8; KEY_SIZE_BYTES] = [0x42; KEY_SIZE_BYTES];
const NONCE: [u8; NONCE_SIZE_BYTES] = [7, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0];

/// Nothing, around one block, around the contents of the first draw, and past the second one.
fn sizes_around_each_draw() -> impl Iterator<Item = usize> {
    let around = |size: usize| size.saturating_sub(2)..=size.saturating_add(2);
    [
        0,
        16,
        64,
        128,
        HEAD_CONTENTS_SIZE_BYTES,
        HEAD_SIZE_BYTES,
        960,
        // The tag of a long packet is computed another way on some processors.
        2_560,
        70_000,
    ]
    .into_iter()
    .flat_map(around)
}

/// Bytes that all differ from their neighbours.
fn contents_of(size_bytes: usize) -> Vec<u8> {
    (0..=250_u8).cycle().take(size_bytes).collect()
}

/// The same packet sealed by the crate of others: the ciphertext, then the tag.
fn sealed_by_the_reference(
    key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    associated_data: &[u8],
    contents: &[u8],
) -> (Vec<u8>, [u8; AEAD_TAG_SIZE_BYTES]) {
    let mut sealed = contents.to_vec();
    let tag = ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(nonce.into(), associated_data, sealed.as_mut_slice().into())
        .unwrap();
    (sealed, tag.into())
}

#[test]
fn passing_every_size_is_sealed_as_the_reference_seals_it() {
    for size_bytes in sizes_around_each_draw() {
        let contents = contents_of(size_bytes);
        let mut sealed = contents.clone();
        let tag = PacketKey::new(&KEY).seal(&NONCE, b"garbage", &mut sealed);
        let (expected, expected_tag) = sealed_by_the_reference(&KEY, &NONCE, b"garbage", &contents);
        assert_eq!(tag, Ok(expected_tag), "{size_bytes} bytes");
        assert_eq!(sealed, expected, "{size_bytes} bytes");
    }
}

/// One bit anywhere: in the ciphertext, the tag or the associated data. What was received stays as it was.
#[test]
fn breaking_a_changed_packet_is_refused_and_left_as_it_was() {
    let key = PacketKey::new(&KEY);
    for size_bytes in sizes_around_each_draw() {
        let mut sealed = contents_of(size_bytes);
        let tag = key.seal(&NONCE, b"garbage", &mut sealed).unwrap();
        let mut wrong_tag = tag;
        wrong_tag[AEAD_TAG_SIZE_BYTES - 1] ^= 0x80;
        let refused = [
            (sealed.clone(), wrong_tag, &b"garbage"[..]),
            (sealed.clone(), tag, &b"garbagf"[..]),
            (sealed.clone(), tag, &b"garbage\0"[..]),
        ];
        let changed_contents = [0, size_bytes / 2, size_bytes.saturating_sub(1)]
            .into_iter()
            .filter(|position| *position < size_bytes)
            .map(|position| {
                let mut changed = sealed.clone();
                changed[position] ^= 1;
                (changed, tag, &b"garbage"[..])
            });
        for (received, its_tag, associated_data) in refused.into_iter().chain(changed_contents) {
            let mut opened = received.clone();
            let verdict = key.open(&NONCE, associated_data, &mut opened, &its_tag);
            assert_eq!(verdict, Err(SealError::NotAuthentic), "{size_bytes} bytes");
            assert_eq!(opened, received, "{size_bytes} bytes");
        }
    }
}

/// Another key or another nonce opens nothing.
#[test]
fn breaking_a_packet_of_another_key_or_nonce_is_refused() {
    let mut sealed = contents_of(250);
    let tag = PacketKey::new(&KEY).seal(&NONCE, &[], &mut sealed).unwrap();
    let mut other_nonce = NONCE;
    other_nonce[0] ^= 1;
    let mut other_key = KEY;
    other_key[0] ^= 1;
    for (key, nonce) in [(KEY, other_nonce), (other_key, NONCE)] {
        let verdict = PacketKey::new(&key).open(&nonce, &[], &mut sealed.clone(), &tag);
        assert_eq!(verdict, Err(SealError::NotAuthentic));
    }
}

/// The key is held in the `Zeroizing` of the `zeroize` crate, which wipes it on drop: a mark of our own would prove nothing.
#[test]
fn derived_the_key_of_the_packets_wipes_itself() {
    fn assert_held_in_zeroizing<T: Zeroize>(_field: &Zeroizing<T>) {}
    let PacketKey(key) = &PacketKey::new(&KEY);
    assert_held_in_zeroizing(key);
    assert_eq!(**key, KEY);
}

/// A key serves many packets: one does not change the next.
#[test]
fn neutral_a_packet_does_not_change_the_one_after() {
    let key = PacketKey::new(&KEY);
    let mut before = contents_of(600);
    let tag_before = key.seal(&NONCE, &[], &mut before);
    key.seal(&[0; NONCE_SIZE_BYTES], b"other", &mut contents_of(70))
        .unwrap();
    let mut after = contents_of(600);
    assert_eq!(key.seal(&NONCE, &[], &mut after), tag_before);
    assert_eq!(after, before);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// What the reference seals, we open, and we seal the same.
    #[test]
    fn inverse_what_either_side_seals_is_opened(
        key in any::<[u8; KEY_SIZE_BYTES]>(),
        nonce in any::<[u8; NONCE_SIZE_BYTES]>(),
        associated_data in proptest::collection::vec(any::<u8>(), 0..40),
        contents in proptest::collection::vec(any::<u8>(), 0..1_500),
    ) {
        let (mut sealed, tag) = sealed_by_the_reference(&key, &nonce, &associated_data, &contents);
        let ours = PacketKey::new(&key);
        let mut sealed_by_us = contents.clone();
        assert_eq!(ours.seal(&nonce, &associated_data, &mut sealed_by_us), Ok(tag));
        assert_eq!(sealed_by_us, sealed);
        assert_eq!(ours.open(&nonce, &associated_data, &mut sealed, &tag), Ok(()));
        assert_eq!(sealed, contents);
    }
}

/// The example of RFC 8439, section 2.8.2.
#[test]
fn derived_the_example_of_the_rfc_gives_its_tag() {
    let key: [u8; KEY_SIZE_BYTES] =
        std::array::from_fn(|index| 0x80 + u8::try_from(index).unwrap());
    let nonce = [
        0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let associated_data = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let mut contents =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for \
                         the future, sunscreen would be it."
            .to_vec();
    let tag = PacketKey::new(&key).seal(&nonce, &associated_data, &mut contents);
    assert_eq!(
        tag,
        Ok([
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91
        ])
    );
    assert_eq!(contents[..4], [0xd3, 0x1a, 0x8d, 0x34]);
}
