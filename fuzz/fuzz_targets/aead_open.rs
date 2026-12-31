// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The cipher that every v2 packet goes through, with hostile tags and lengths, beside the `chacha20poly1305` crate, a
//! composition written by others:
//!
//! - both open the same packets, and a refused one leaves its buffer as it was: no unauthenticated plaintext is released;
//! - both seal to the same bytes, which open back to the same plaintext;
//! - one flipped bit anywhere in the associated data, the ciphertext or the tag makes the
//!   open fail.
//!
//! Input: 32 bytes of key, 12 of nonce, one byte of associated data length, one byte that
//! picks the bit to flip (with the next two bytes), then the associated data and the
//! message.

#![no_main]

use bitcoin2050_p2p::v2_transport::testing::PacketSealer;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use libfuzzer_sys::fuzz_target;

const KEY_SIZE_BYTES: usize = 32;
const NONCE_SIZE_BYTES: usize = 12;
const TAG_SIZE_BYTES: usize = 16;

/// The parts of one input.
struct Case<'a> {
    key: &'a [u8; KEY_SIZE_BYTES],
    nonce: &'a [u8; NONCE_SIZE_BYTES],
    associated_data: &'a [u8],
    message: &'a [u8],
    flipped_bit_selector: u16,
}

fn parse(bytes: &[u8]) -> Option<Case<'_>> {
    let (key, after_key) = bytes.split_first_chunk::<KEY_SIZE_BYTES>()?;
    let (nonce, after_nonce) = after_key.split_first_chunk::<NONCE_SIZE_BYTES>()?;
    let (&associated_data_length, after_length) = after_nonce.split_first()?;
    let (selector, rest) = after_length.split_first_chunk::<2>()?;
    let associated_data_size = usize::from(associated_data_length).min(rest.len());
    let (associated_data, message) = rest.split_at(associated_data_size);
    Some(Case {
        key,
        nonce,
        associated_data,
        message,
        flipped_bit_selector: u16::from_le_bytes(*selector),
    })
}

/// Opening the input's own bytes, read as ciphertext and tag, must leave them untouched
/// when it fails, and fail for the reference too.
fn check_hostile_open(case: &Case<'_>, ours: &PacketSealer, reference: &ChaCha20Poly1305) {
    let Some((ciphertext, tag)) = case.message.split_last_chunk::<TAG_SIZE_BYTES>() else {
        return;
    };
    let mut buffer = ciphertext.to_vec();
    let is_opened = ours.open(case.nonce, case.associated_data, &mut buffer, tag);
    let mut opened_by_the_reference = ciphertext.to_vec();
    let verdict = reference.decrypt_inout_detached(
        case.nonce.into(),
        case.associated_data,
        opened_by_the_reference.as_mut_slice().into(),
        tag.into(),
    );
    assert_eq!(
        is_opened,
        verdict.is_ok(),
        "one opens it, the other does not"
    );
    assert_eq!(
        buffer, opened_by_the_reference,
        "a refused packet released plaintext"
    );
}

/// Seals the message, as the reference does, checks that it opens back, then flips one bit of the associated
/// data, the ciphertext or the tag and checks that it no longer opens.
fn check_seal_then_tamper(case: &Case<'_>, ours: &PacketSealer, reference: &ChaCha20Poly1305) {
    let mut ciphertext = case.message.to_vec();
    let Some(mut tag) = ours.seal(case.nonce, case.associated_data, &mut ciphertext) else {
        return;
    };
    let mut sealed_by_the_reference = case.message.to_vec();
    let its_tag = reference.encrypt_inout_detached(
        case.nonce.into(),
        case.associated_data,
        sealed_by_the_reference.as_mut_slice().into(),
    );
    assert_eq!(
        its_tag.map(<[u8; TAG_SIZE_BYTES]>::from),
        Ok(tag),
        "another tag"
    );
    assert_eq!(ciphertext, sealed_by_the_reference, "another ciphertext");

    let mut opened = ciphertext.clone();
    let is_opened = ours.open(case.nonce, case.associated_data, &mut opened, &tag);
    assert!(is_opened, "a sealed packet did not open");
    assert_eq!(
        opened, case.message,
        "a sealed packet opened to other bytes"
    );

    let mut associated_data = case.associated_data.to_vec();
    let total_bits = (associated_data.len() + ciphertext.len() + TAG_SIZE_BYTES) * 8;
    let bit_index = usize::from(case.flipped_bit_selector) % total_bits;
    let mut every_byte = associated_data
        .iter_mut()
        .chain(ciphertext.iter_mut())
        .chain(tag.iter_mut());
    let Some(flipped_byte) = every_byte.nth(bit_index / 8) else {
        return;
    };
    *flipped_byte ^= 1 << (bit_index % 8);
    let mut tampered = ciphertext.clone();
    let is_accepted = ours.open(case.nonce, &associated_data, &mut tampered, &tag);
    assert!(!is_accepted, "a packet with bit {bit_index} flipped opened");
    assert_eq!(tampered, ciphertext, "a refused packet released plaintext");
}

fuzz_target!(|bytes: &[u8]| {
    let Some(case) = parse(bytes) else {
        return;
    };
    let ours = PacketSealer::new(*case.key);
    let reference = ChaCha20Poly1305::new(case.key.into());
    check_hostile_open(&case, &ours, &reference);
    check_seal_then_tamper(&case, &ours, &reference);
});
