// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! BIP324 packet encryption, composed from the primitives of other crates: none is written
//! here.
//!
//! - `ChaCha20` (RFC 8439) for the length stream: `RustCrypto` `chacha20`.
//! - ChaCha20-Poly1305 (RFC 8439) for the contents, put together in [`packet_seal`]: `chacha20` again, and for the tag the
//!   field arithmetic of `fiat-crypto`, or `RustCrypto` `poly1305` for the long packets on x86-64.
//! - HKDF-SHA256 (RFC 5869) for the keys: `RustCrypto` `hkdf` and `sha2`.
//!
//! What is written here is BIP324's composition, from its pseudocode
//! (`bitcoin/bips@01b72c1d bip-0324.mediawiki`, "Rekeying wrappers" and "Keys and session
//! ID derivation"): the two rekeying wrappers, `FSChaCha20` and `FSChaCha20Poly1305`, the key
//! derivation, and the packet layout. The official test vectors judge it to the byte.

#![warn(clippy::arithmetic_side_effects)]

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use sha2::Sha256;

use std::num::NonZeroU64;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::secrets::SharedSecret;
use crate::constants::{
    AEAD_TAG_SIZE_BYTES, GARBAGE_TERMINATOR_SIZE_BYTES, MAX_V2_CONTENTS_FIELD_BYTES,
    REKEY_INTERVAL, SESSION_ID_SIZE_BYTES, V2_IGNORE_BIT, V2_LENGTH_FIELD_SIZE_BYTES,
    V2_PACKET_HEADER_SIZE_BYTES,
};
#[path = "packet_seal.rs"]
mod packet_seal;
#[cfg(test)]
#[path = "cipher_reference_tests.rs"]
mod reference_tests;
#[cfg(test)]
#[path = "cipher_tests.rs"]
mod tests;
use self::packet_seal::{PacketKey, SealError};
use crate::network::NetworkMagic;
use crate::transport::{TransportDefect, TransportError};

/// Size of every key of the transport.
const KEY_SIZE_BYTES: usize = 32;

/// Size of a `ChaCha20` block (RFC 8439): keystreams are drawn block by block.
const CHACHA20_BLOCK_SIZE_BYTES: usize = 64;

/// The `ChaCha20` blocks one nonce serves after the block of the Poly1305 key: `chacha20` gives
/// `u32::MAX - position` (`chacha20-0.10.2/src/variants.rs:50-53`).
const AEAD_KEYSTREAM_BLOCK_LIMIT: usize = (u32::MAX - 1) as usize;

// BIP324's `FSChaCha20` keeps the unused keystream of the old key after a rekeying, while ours,
// as nodes do, starts a fresh stream. The two agree because 224 length fields and the 32-byte
// next key fill whole blocks: nothing is ever left over.
const _: () = assert!(
    (REKEY_INTERVAL * V2_LENGTH_FIELD_SIZE_BYTES as u64 + KEY_SIZE_BYTES as u64)
        .is_multiple_of(CHACHA20_BLOCK_SIZE_BYTES as u64),
    "the length keystream of one key must fill whole ChaCha20 blocks"
);

// The largest packet the length field describes stays far below what one nonce can encrypt.
const _: () = assert!(
    (MAX_V2_CONTENTS_FIELD_BYTES + V2_PACKET_HEADER_SIZE_BYTES) / CHACHA20_BLOCK_SIZE_BYTES
        < AEAD_KEYSTREAM_BLOCK_LIMIT,
    "a v2 packet must fit the keystream of one AEAD nonce"
);

/// Size of an RFC 8439 nonce: 4 bytes of counter within the key, 8 bytes of rekey count.
const NONCE_SIZE_BYTES: usize = 12;

/// The first field of the nonce: the 32-bit counter within the current key (BIP324).
const NONCE_COUNTER_FIELD_SIZE_BYTES: usize = 4;

// The two fields fill the nonce exactly.
const _: () = assert!(NONCE_COUNTER_FIELD_SIZE_BYTES + 8 == NONCE_SIZE_BYTES);

/// [`REKEY_INTERVAL`] as a divisor that cannot be zero.
const REKEY_INTERVAL_DIVISOR: NonZeroU64 = match NonZeroU64::new(REKEY_INTERVAL) {
    Some(divisor) => divisor,
    None => NonZeroU64::MIN,
};

/// The first nonce field of the rekeying encryption of `FSChaCha20Poly1305`.
const REKEY_PACKET_FIELD: u32 = u32::MAX;

/// The first nonce field of `FSChaCha20`, always zero.
const LENGTH_STREAM_PACKET_FIELD: u32 = 0;

/// The HKDF salt starts with this text, followed by the network magic.
const SALT_PREFIX: &[u8] = b"bitcoin_v2_shared_secret";

/// The HKDF labels of BIP324.
const INFO_SESSION_ID: &[u8] = b"session_id";
const INFO_INITIATOR_LENGTH_KEY: &[u8] = b"initiator_L";
const INFO_INITIATOR_PACKET_KEY: &[u8] = b"initiator_P";
const INFO_RESPONDER_LENGTH_KEY: &[u8] = b"responder_L";
const INFO_RESPONDER_PACKET_KEY: &[u8] = b"responder_P";
const INFO_GARBAGE_TERMINATORS: &[u8] = b"garbage_terminators";

/// Which side of the connection we are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// We opened the connection.
    Initiator,
    /// The peer opened the connection.
    Responder,
}

impl Role {
    /// The other side.
    #[must_use]
    pub const fn opposite(self) -> Role {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }
}

/// Whether a packet carries a message or is a decoy to be ignored (BIP324 header bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketKind {
    /// Carries a message, or the transport version packet.
    Genuine,
    /// To be ignored by the receiver.
    Decoy,
}

impl PacketKind {
    fn header_byte(self) -> u8 {
        match self {
            PacketKind::Genuine => 0,
            PacketKind::Decoy => V2_IGNORE_BIT,
        }
    }

    fn from_header_byte(header_byte: u8) -> PacketKind {
        if header_byte & V2_IGNORE_BIT == 0 {
            PacketKind::Genuine
        } else {
            PacketKind::Decoy
        }
    }
}

/// Every secret derived from the shared secret (BIP324 `initialize_v2_transport`). Neither
/// `Clone` nor `PartialEq`, and wiped on drop: each field is a `Zeroizing`, whose destructor
/// wipes it, so no erasure is written by hand (checked field by field by
/// `derived_every_field_of_every_secret_holder_wipes_itself`).
pub(crate) struct SessionKeys {
    pub(crate) initiator_length_key: Zeroizing<[u8; KEY_SIZE_BYTES]>,
    pub(crate) initiator_packet_key: Zeroizing<[u8; KEY_SIZE_BYTES]>,
    pub(crate) responder_length_key: Zeroizing<[u8; KEY_SIZE_BYTES]>,
    pub(crate) responder_packet_key: Zeroizing<[u8; KEY_SIZE_BYTES]>,
    pub(crate) initiator_garbage_terminator: Zeroizing<[u8; GARBAGE_TERMINATOR_SIZE_BYTES]>,
    pub(crate) responder_garbage_terminator: Zeroizing<[u8; GARBAGE_TERMINATOR_SIZE_BYTES]>,
    pub(crate) session_id: Zeroizing<[u8; SESSION_ID_SIZE_BYTES]>,
}

impl SessionKeys {
    /// HKDF-SHA256 with the salt `bitcoin_v2_shared_secret` followed by the magic. The HMAC
    /// states of `key_derivation`, keyed by the pseudorandom key, are wiped on drop through
    /// `sha2`'s `zeroize` feature.
    pub(crate) fn derive(
        shared_secret: &SharedSecret,
        magic: NetworkMagic,
    ) -> Result<Self, TransportError> {
        let mut salt = SALT_PREFIX.to_vec();
        salt.extend_from_slice(magic.as_bytes());
        let key_derivation = Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes());
        let expand = |info: &[u8], output: &mut [u8]| {
            key_derivation
                .expand(info, output)
                .map_err(|_| TransportError::KeyDerivationRefused)
        };
        let mut keys = SessionKeys::zeroed();
        expand(INFO_SESSION_ID, keys.session_id.as_mut_slice())?;
        expand(
            INFO_INITIATOR_LENGTH_KEY,
            keys.initiator_length_key.as_mut_slice(),
        )?;
        expand(
            INFO_INITIATOR_PACKET_KEY,
            keys.initiator_packet_key.as_mut_slice(),
        )?;
        expand(
            INFO_RESPONDER_LENGTH_KEY,
            keys.responder_length_key.as_mut_slice(),
        )?;
        expand(
            INFO_RESPONDER_PACKET_KEY,
            keys.responder_packet_key.as_mut_slice(),
        )?;
        let mut terminators = Zeroizing::new([0_u8; 2 * GARBAGE_TERMINATOR_SIZE_BYTES]);
        expand(INFO_GARBAGE_TERMINATORS, terminators.as_mut_slice())?;
        let (initiator_terminator, responder_terminator) =
            terminators.split_at(GARBAGE_TERMINATOR_SIZE_BYTES);
        keys.initiator_garbage_terminator
            .copy_from_slice(initiator_terminator);
        keys.responder_garbage_terminator
            .copy_from_slice(responder_terminator);
        Ok(keys)
    }

    fn zeroed() -> Self {
        SessionKeys {
            initiator_length_key: Zeroizing::new([0; KEY_SIZE_BYTES]),
            initiator_packet_key: Zeroizing::new([0; KEY_SIZE_BYTES]),
            responder_length_key: Zeroizing::new([0; KEY_SIZE_BYTES]),
            responder_packet_key: Zeroizing::new([0; KEY_SIZE_BYTES]),
            initiator_garbage_terminator: Zeroizing::new([0; GARBAGE_TERMINATOR_SIZE_BYTES]),
            responder_garbage_terminator: Zeroizing::new([0; GARBAGE_TERMINATOR_SIZE_BYTES]),
            session_id: Zeroizing::new([0; SESSION_ID_SIZE_BYTES]),
        }
    }
}

impl ZeroizeOnDrop for SessionKeys {}

/// The 12-byte nonce of BIP324: a 32-bit counter within the key, then the 64-bit count
/// of rekeyings, both little-endian.
fn nonce(counter_within_key: u32, rekey_count: u64) -> [u8; NONCE_SIZE_BYTES] {
    let mut nonce = [0_u8; NONCE_SIZE_BYTES];
    let (counter_field, rekey_field) = nonce.split_at_mut(NONCE_COUNTER_FIELD_SIZE_BYTES);
    counter_field.copy_from_slice(&counter_within_key.to_le_bytes());
    rekey_field.copy_from_slice(&rekey_count.to_le_bytes());
    nonce
}

/// Splits a message counter into its place within the current key and the number of
/// rekeyings before it.
///
/// # Errors
///
/// [`TransportDefect::CounterOutOfRange`] if the place within the key did not fit 32
/// bits, which a remainder below 224 excludes: a defect, reported rather than hidden.
fn split_counter(counter: u64) -> Result<(u32, u64), TransportError> {
    let rekey_count = counter / REKEY_INTERVAL_DIVISOR;
    let within_key = counter % REKEY_INTERVAL_DIVISOR;
    let within_key_u32 = u32::try_from(within_key)
        .map_err(|_| TransportError::InternalDefect(TransportDefect::CounterOutOfRange))?;
    Ok((within_key_u32, rekey_count))
}

/// The number of the message after `counter`.
///
/// # Errors
///
/// [`TransportError::PacketCounterExhausted`] after the last of 2^64 messages: the next one
/// would reuse a nonce, so the cipher refuses it rather than saturate or wrap (2^64 packets are
/// out of reach in practice).
fn next_counter(counter: u64) -> Result<u64, TransportError> {
    counter
        .checked_add(1)
        .ok_or(TransportError::PacketCounterExhausted)
}

/// Whether the message of number `counter` is the first one of a new key.
fn starts_a_new_key(counter: u64) -> bool {
    counter % REKEY_INTERVAL_DIVISOR == 0
}

/// `FSChaCha20`: the stream cipher of the packet lengths. Its keystream runs on across chunks,
/// and every 224 chunks its next 32 bytes become the new key. The `ChaCha20` state and its
/// keystream buffer wipe themselves on drop (features `zeroize` of `chacha20` and `cipher`).
pub(crate) struct LengthCipher {
    stream: ChaCha20,
    chunk_counter: u64,
}

impl LengthCipher {
    pub(crate) fn new(key: &[u8; KEY_SIZE_BYTES]) -> Self {
        LengthCipher {
            stream: length_stream(key, 0),
            chunk_counter: 0,
        }
    }

    /// Encrypts or decrypts one chunk in place (the same operation).
    pub(crate) fn crypt(&mut self, chunk: &mut [u8]) -> Result<(), TransportError> {
        let next_chunk_counter = next_counter(self.chunk_counter)?;
        self.stream
            .try_apply_keystream(chunk)
            .map_err(|_| TransportError::KeystreamExhausted)?;
        if starts_a_new_key(next_chunk_counter) {
            let mut next_key = Zeroizing::new([0_u8; KEY_SIZE_BYTES]);
            self.stream
                .try_apply_keystream(next_key.as_mut_slice())
                .map_err(|_| TransportError::KeystreamExhausted)?;
            let (_, rekey_count) = split_counter(next_chunk_counter)?;
            self.stream = length_stream(&next_key, rekey_count);
        }
        self.chunk_counter = next_chunk_counter;
        Ok(())
    }
}

fn length_stream(key: &[u8; KEY_SIZE_BYTES], rekey_count: u64) -> ChaCha20 {
    let stream_nonce = nonce(LENGTH_STREAM_PACKET_FIELD, rekey_count);
    ChaCha20::new(key.into(), &stream_nonce.into())
}

/// `FSChaCha20Poly1305`: the AEAD of the packet contents, with a nonce per packet and a new key
/// every 224 packets. The key is held once, and wiped on drop.
pub(crate) struct PacketAead {
    aead: PacketKey,
    packet_counter: u64,
}

impl PacketAead {
    pub(crate) fn new(key: &[u8; KEY_SIZE_BYTES]) -> Self {
        PacketAead {
            aead: PacketKey::new(key),
            packet_counter: 0,
        }
    }

    /// Encrypts `buffer` in place and returns its tag.
    pub(crate) fn encrypt(
        &mut self,
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_SIZE_BYTES], TransportError> {
        let next_packet_counter = next_counter(self.packet_counter)?;
        let (counter_within_key, rekey_count) = split_counter(self.packet_counter)?;
        let packet_nonce = nonce(counter_within_key, rekey_count);
        let tag = self
            .aead
            .seal(&packet_nonce, associated_data, buffer)
            .map_err(|_| TransportError::EncryptionRefused)?;
        self.advance(next_packet_counter, rekey_count)?;
        Ok(tag)
    }

    /// Decrypts `buffer` in place, or fails if it does not authenticate. The counter
    /// advances either way, as in BIP324: a failure ends the connection.
    pub(crate) fn decrypt(
        &mut self,
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &[u8; AEAD_TAG_SIZE_BYTES],
    ) -> Result<(), TransportError> {
        let packet_index = self.packet_counter;
        let next_packet_counter = next_counter(packet_index)?;
        let (counter_within_key, rekey_count) = split_counter(packet_index)?;
        let packet_nonce = nonce(counter_within_key, rekey_count);
        let verdict = self.aead.open(&packet_nonce, associated_data, buffer, tag);
        self.advance(next_packet_counter, rekey_count)?;
        verdict.map_err(|error| match error {
            SealError::NotAuthentic => TransportError::PacketAuthenticationFailed { packet_index },
            SealError::KeystreamExhausted => TransportError::KeystreamExhausted,
        })
    }

    /// The start of the packet [`PacketAead::decrypt`] will open next, from the `sealed_start` of its bytes: not
    /// authenticated. The counter does not move.
    pub(crate) fn start_of_next(&self, sealed_start: &[u8]) -> Result<Vec<u8>, TransportError> {
        let (counter_within_key, rekey_count) = split_counter(self.packet_counter)?;
        let packet_nonce = nonce(counter_within_key, rekey_count);
        self.aead
            .start_of(&packet_nonce, sealed_start)
            .map_err(|_| TransportError::KeystreamExhausted)
    }

    /// Moves to the next packet; after the 224th of a key, the key becomes the first 32
    /// bytes of the encryption of 32 zero bytes under the nonce `(0xffffffff, rekeys)`.
    fn advance(
        &mut self,
        next_packet_counter: u64,
        rekey_count: u64,
    ) -> Result<(), TransportError> {
        if starts_a_new_key(next_packet_counter) {
            let rekey_nonce = nonce(REKEY_PACKET_FIELD, rekey_count);
            let mut next_key = Zeroizing::new([0_u8; KEY_SIZE_BYTES]);
            self.aead
                .seal(&rekey_nonce, &[], next_key.as_mut_slice())
                .map_err(|_| TransportError::EncryptionRefused)?;
            self.aead = PacketKey::new(&next_key);
        }
        self.packet_counter = next_packet_counter;
        Ok(())
    }
}

impl ZeroizeOnDrop for PacketAead {}

/// What a packet to send carries, in two parts: a message is then copied once, to where it is
/// encrypted.
pub(crate) struct PacketContents<'bytes> {
    pub(crate) message_type: &'bytes [u8],
    pub(crate) payload: &'bytes [u8],
}

/// A packet once decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecryptedPacket {
    pub(crate) kind: PacketKind,
    pub(crate) contents: Vec<u8>,
}

/// The ciphers of both directions of one connection, and its session secrets. Every field wipes
/// itself on drop (checked field by field by
/// `derived_every_field_of_every_secret_holder_wipes_itself`).
pub(crate) struct PacketCipher {
    send_length: LengthCipher,
    send_packet: PacketAead,
    receive_length: LengthCipher,
    receive_packet: PacketAead,
    send_garbage_terminator: Zeroizing<[u8; GARBAGE_TERMINATOR_SIZE_BYTES]>,
    receive_garbage_terminator: Zeroizing<[u8; GARBAGE_TERMINATOR_SIZE_BYTES]>,
    session_id: Zeroizing<[u8; SESSION_ID_SIZE_BYTES]>,
}

impl PacketCipher {
    /// The ciphers of `role`, from the keys both sides derive.
    pub(crate) fn new(keys: &SessionKeys, role: Role) -> Self {
        let (send_length_key, send_packet_key, receive_length_key, receive_packet_key) = match role
        {
            Role::Initiator => (
                &keys.initiator_length_key,
                &keys.initiator_packet_key,
                &keys.responder_length_key,
                &keys.responder_packet_key,
            ),
            Role::Responder => (
                &keys.responder_length_key,
                &keys.responder_packet_key,
                &keys.initiator_length_key,
                &keys.initiator_packet_key,
            ),
        };
        let (send_garbage_terminator, receive_garbage_terminator) = match role {
            Role::Initiator => (
                &keys.initiator_garbage_terminator,
                &keys.responder_garbage_terminator,
            ),
            Role::Responder => (
                &keys.responder_garbage_terminator,
                &keys.initiator_garbage_terminator,
            ),
        };
        PacketCipher {
            send_length: LengthCipher::new(send_length_key),
            send_packet: PacketAead::new(send_packet_key),
            receive_length: LengthCipher::new(receive_length_key),
            receive_packet: PacketAead::new(receive_packet_key),
            send_garbage_terminator: send_garbage_terminator.clone(),
            receive_garbage_terminator: receive_garbage_terminator.clone(),
            session_id: keys.session_id.clone(),
        }
    }

    /// The start of the contents of the packet being received, from the first of its bytes after the length: `None` for a
    /// decoy. Not authenticated.
    pub(crate) fn start_of_packet(&self, sealed_start: &[u8]) -> Option<Vec<u8>> {
        let mut start = self.receive_packet.start_of_next(sealed_start).ok()?;
        let header_byte = *start.first()?;
        if PacketKind::from_header_byte(header_byte) == PacketKind::Decoy {
            return None;
        }
        start.drain(..V2_PACKET_HEADER_SIZE_BYTES);
        Some(start)
    }

    /// The terminator that ends our garbage.
    pub(crate) fn send_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_SIZE_BYTES] {
        &self.send_garbage_terminator
    }

    pub(crate) fn receive_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_SIZE_BYTES] {
        &self.receive_garbage_terminator
    }

    pub(crate) fn session_id(&self) -> &[u8; SESSION_ID_SIZE_BYTES] {
        &self.session_id
    }

    /// Appends one packet to `packets`: the encrypted 3-byte length, then the encrypted header
    /// byte and contents, then the tag (BIP324 `v2_enc_packet`). The caller bounds the
    /// contents to what the length field holds. A refusal leaves `packets` as it was: nothing
    /// unencrypted stays among the bytes to send.
    pub(crate) fn append_packet(
        &mut self,
        packets: &mut Vec<u8>,
        contents: &PacketContents<'_>,
        associated_data: &[u8],
        kind: PacketKind,
    ) -> Result<(), TransportError> {
        let contents_size_bytes = contents
            .message_type
            .len()
            .saturating_add(contents.payload.len());
        let length_bytes = contents_length_field(contents_size_bytes)?;
        let packet_start = packets.len();
        packets.reserve(
            V2_LENGTH_FIELD_SIZE_BYTES
                .saturating_add(V2_PACKET_HEADER_SIZE_BYTES)
                .saturating_add(contents_size_bytes)
                .saturating_add(AEAD_TAG_SIZE_BYTES),
        );
        packets.extend_from_slice(&length_bytes);
        packets.push(kind.header_byte());
        packets.extend_from_slice(contents.message_type);
        packets.extend_from_slice(contents.payload);
        let (_, packet) = packets.split_at_mut(packet_start);
        match self.encrypt_in_place(packet, associated_data) {
            Ok(tag) => packets.extend_from_slice(&tag),
            Err(refusal) => {
                packets.truncate(packet_start);
                return Err(refusal);
            }
        }
        Ok(())
    }

    /// Encrypts the length field and the plaintext of `packet`; the tag that must follow them.
    fn encrypt_in_place(
        &mut self,
        packet: &mut [u8],
        associated_data: &[u8],
    ) -> Result<[u8; AEAD_TAG_SIZE_BYTES], TransportError> {
        let (length_field, plaintext) = packet.split_at_mut(V2_LENGTH_FIELD_SIZE_BYTES);
        let tag = self.send_packet.encrypt(associated_data, plaintext)?;
        self.send_length.crypt(length_field)?;
        Ok(tag)
    }

    /// The bytes of one packet that carries `contents` as they are.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn encrypt_packet(
        &mut self,
        contents: &[u8],
        associated_data: &[u8],
        kind: PacketKind,
    ) -> Result<Vec<u8>, TransportError> {
        let contents = PacketContents {
            message_type: &[],
            payload: contents,
        };
        let mut packet = Vec::new();
        self.append_packet(&mut packet, &contents, associated_data, kind)?;
        Ok(packet)
    }

    /// Decrypts the length field of the next packet: the size of its contents.
    pub(crate) fn decrypt_length(
        &mut self,
        mut length_field: [u8; V2_LENGTH_FIELD_SIZE_BYTES],
    ) -> Result<usize, TransportError> {
        self.receive_length.crypt(&mut length_field)?;
        let [low_byte, middle_byte, high_byte] = length_field;
        let contents_size = u32::from_le_bytes([low_byte, middle_byte, high_byte, 0]);
        usize::try_from(contents_size)
            .map_err(|_| TransportError::InternalDefect(TransportDefect::LengthOutOfRange))
    }

    /// Decrypts what follows a length field: the header byte, the contents and the tag. The
    /// contents stay in the memory they were received in.
    pub(crate) fn decrypt_packet(
        &mut self,
        mut sealed: Vec<u8>,
        associated_data: &[u8],
    ) -> Result<DecryptedPacket, TransportError> {
        // The state machine reads header, contents and tag together: a shorter buffer is a
        // defect of this crate, not a packet that failed to authenticate.
        let header_missing = TransportError::InternalDefect(TransportDefect::PacketHeaderMissing);
        let Some((plaintext, tag)) = sealed.split_last_chunk_mut::<AEAD_TAG_SIZE_BYTES>() else {
            return Err(header_missing);
        };
        if plaintext.is_empty() {
            return Err(header_missing);
        }
        self.receive_packet
            .decrypt(associated_data, plaintext, tag)?;
        let Some(&header_byte) = plaintext.first() else {
            return Err(header_missing);
        };
        let contents_end = plaintext.len();
        sealed.truncate(contents_end);
        sealed.drain(..V2_PACKET_HEADER_SIZE_BYTES);
        Ok(DecryptedPacket {
            kind: PacketKind::from_header_byte(header_byte),
            contents: sealed,
        })
    }
}

impl ZeroizeOnDrop for PacketCipher {}

/// The 3-byte little-endian length of the contents.
fn contents_length_field(
    contents_size_bytes: usize,
) -> Result<[u8; V2_LENGTH_FIELD_SIZE_BYTES], TransportError> {
    let too_large = TransportError::MessageTooLargeToSend {
        size_bytes: contents_size_bytes,
        limit_bytes: MAX_V2_CONTENTS_FIELD_BYTES,
    };
    if contents_size_bytes > MAX_V2_CONTENTS_FIELD_BYTES {
        return Err(too_large);
    }
    let Ok(contents_size) = u32::try_from(contents_size_bytes) else {
        return Err(too_large);
    };
    let [low_byte, middle_byte, high_byte, _] = contents_size.to_le_bytes();
    Ok([low_byte, middle_byte, high_byte])
}

/// Seals bytes under a key and a nonce given in full: see [`super::testing::PacketSealer`].
#[cfg(any(test, feature = "test-support"))]
pub(super) fn seal_packet_bytes(
    key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    associated_data: &[u8],
    contents: &mut [u8],
) -> Option<[u8; AEAD_TAG_SIZE_BYTES]> {
    PacketKey::new(key)
        .seal(nonce, associated_data, contents)
        .ok()
}

/// Opens what [`seal_packet_bytes`] sealed.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn open_packet_bytes(
    key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    associated_data: &[u8],
    contents: &mut [u8],
    tag: &[u8; AEAD_TAG_SIZE_BYTES],
) -> bool {
    PacketKey::new(key)
        .open(nonce, associated_data, contents, tag)
        .is_ok()
}
