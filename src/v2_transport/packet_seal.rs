// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! ChaCha20-Poly1305 (RFC 8439, section 2.8), composed for packets of any size from the `ChaCha20` of `RustCrypto` and the
//! tag of [`packet_mac`].
//!
//! `ChaCha20` draws its keystream by several blocks at a time, eight on a 64-bit ARM processor, and one
//! block alone costs as much as eight. The usual composition asks for the block of the one-time key,
//! then for the contents, whose last blocks come one by one: a packet of 250 bytes costs five draws.
//! Here the one-time key and the first contents are drawn together: that packet costs one.
//!
//! The rest is the RFC, and the vectors of BIP324, of the RFC, of Project Wycheproof and of OpenSSL judge it.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{AEAD_TAG_SIZE_BYTES, KEY_SIZE_BYTES, NONCE_SIZE_BYTES};

#[path = "packet_mac.rs"]
mod packet_mac;
use packet_mac::{ONE_TIME_KEY_SIZE_BYTES, is_same_tag, tag_of};

#[cfg(test)]
#[path = "packet_seal_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "packet_vectors_tests.rs"]
mod vectors_tests;

/// Size of a `ChaCha20` block, and what the one-time key takes of the keystream.
const BLOCK_SIZE_BYTES: usize = 64;
/// The keystream drawn at once at the start of a packet: eight blocks.
const HEAD_SIZE_BYTES: usize = 8 * BLOCK_SIZE_BYTES;
/// The contents that go with the one-time key.
const HEAD_CONTENTS_SIZE_BYTES: usize = HEAD_SIZE_BYTES - BLOCK_SIZE_BYTES;

/// Why a packet was not sealed or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SealError {
    /// The contents are longer than the keystream of one nonce.
    KeystreamExhausted,
    /// The tag is not that of these bytes under this key.
    NotAuthentic,
}

/// The key of the packets of one direction, wiped on drop by its `Zeroizing`.
pub(super) struct PacketKey(Zeroizing<[u8; KEY_SIZE_BYTES]>);

impl ZeroizeOnDrop for PacketKey {}

impl PacketKey {
    pub(super) fn new(key: &[u8; KEY_SIZE_BYTES]) -> PacketKey {
        PacketKey(Zeroizing::new(*key))
    }

    /// Encrypts `contents` in place, and gives the tag that authenticates them with `associated_data`.
    pub(super) fn seal(
        &self,
        nonce: &[u8; NONCE_SIZE_BYTES],
        associated_data: &[u8],
        contents: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_SIZE_BYTES], SealError> {
        let (one_time_key, mut stream, head) = self.draw_head(nonce, contents)?;
        let (first, rest) = contents.split_at_mut(contents.len().min(HEAD_CONTENTS_SIZE_BYTES));
        copy_start(&head, first);
        stream
            .try_apply_keystream(rest)
            .map_err(|_| SealError::KeystreamExhausted)?;
        Ok(tag_of(&one_time_key, associated_data, contents))
    }

    /// Decrypts `contents` in place if `tag` authenticates them with `associated_data`; leaves them as they
    /// are otherwise.
    pub(super) fn open(
        &self,
        nonce: &[u8; NONCE_SIZE_BYTES],
        associated_data: &[u8],
        contents: &mut [u8],
        tag: &[u8; AEAD_TAG_SIZE_BYTES],
    ) -> Result<(), SealError> {
        let (one_time_key, mut stream, head) = self.draw_head(nonce, contents)?;
        if !is_same_tag(&tag_of(&one_time_key, associated_data, contents), tag) {
            return Err(SealError::NotAuthentic);
        }
        let (first, rest) = contents.split_at_mut(contents.len().min(HEAD_CONTENTS_SIZE_BYTES));
        copy_start(&head, first);
        stream
            .try_apply_keystream(rest)
            .map_err(|_| SealError::KeystreamExhausted)
    }

    /// The start of the contents whose encryption starts with `sealed_start`, as many bytes as both the start and the first
    /// keystream hold. Nothing authenticates them: the tag comes last.
    pub(super) fn start_of(
        &self,
        nonce: &[u8; NONCE_SIZE_BYTES],
        sealed_start: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let (_one_time_key, _stream, head) = self.draw_head(nonce, sealed_start)?;
        let known_bytes = sealed_start.len().min(head.len());
        Ok(head.get(..known_bytes).unwrap_or_default().to_vec())
    }

    /// Draws the first keystream of `nonce`: the key that authenticates this packet, the stream that goes
    /// on with the contents after the first ones, and the first ones with the keystream applied.
    fn draw_head(
        &self,
        nonce: &[u8; NONCE_SIZE_BYTES],
        contents: &[u8],
    ) -> Result<PacketHead, SealError> {
        let mut head = head_holding(contents);
        let mut stream = ChaCha20::new((&*self.0).into(), nonce.into());
        stream
            .try_apply_keystream(&mut head)
            .map_err(|_| SealError::KeystreamExhausted)?;
        let (key_block, head_contents) = head.split_at_mut(BLOCK_SIZE_BYTES);
        let mut one_time_key = Zeroizing::new([0_u8; ONE_TIME_KEY_SIZE_BYTES]);
        copy_start(key_block, one_time_key.as_mut_slice());
        key_block.zeroize();
        let mut first_contents = [0_u8; HEAD_CONTENTS_SIZE_BYTES];
        first_contents.copy_from_slice(head_contents);
        Ok((one_time_key, stream, first_contents))
    }
}

/// What the first keystream of a packet gives: see [`PacketKey::draw_head`].
type PacketHead = (
    Zeroizing<[u8; ONE_TIME_KEY_SIZE_BYTES]>,
    ChaCha20,
    [u8; HEAD_CONTENTS_SIZE_BYTES],
);

/// Zeros where the block of the one-time key goes, then the first contents, and zeros after the last one.
fn head_holding(contents: &[u8]) -> [u8; HEAD_SIZE_BYTES] {
    let mut head = [0_u8; HEAD_SIZE_BYTES];
    let (_, head_contents) = head.split_at_mut(BLOCK_SIZE_BYTES);
    copy_start(contents, head_contents);
    head
}

/// Copies the bytes of `source` to `target`, as many as both hold.
fn copy_start(source: &[u8], target: &mut [u8]) {
    let size_bytes = source.len().min(target.len());
    if let (Some(bytes), Some(place)) = (source.get(..size_bytes), target.get_mut(..size_bytes)) {
        place.copy_from_slice(bytes);
    }
}
