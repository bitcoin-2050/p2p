// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A complicit v2 initiator for tests and fuzzing (feature `test-support`): it completes the
//! key exchange with one of our responders, then encrypts any contents, even those our own
//! transport would never send. A hostile peer holds the session keys too, so whatever it
//! encrypts reaches our decoders.

use super::cipher::{
    PacketCipher, PacketKind, Role, SessionKeys, open_packet_bytes, seal_packet_bytes,
};
use super::secrets::HandshakeSecrets;
use crate::constants::ELLSWIFT_ENCODING_SIZE_BYTES;
use crate::network::Network;
use crate::transport::{TransportDefect, TransportError};

#[cfg(any(test, feature = "insecure-fixed-secrets"))]
mod hostile_session;

#[cfg(any(test, feature = "insecure-fixed-secrets"))]
pub use hostile_session::deliver_hostile_contents;

/// An initiator that encrypts what it is given.
pub struct ComplicitInitiator {
    network: Network,
    secrets: HandshakeSecrets,
    cipher: Option<PacketCipher>,
}

impl ComplicitInitiator {
    /// An initiator with `secrets`, on `network`.
    #[must_use]
    pub fn new(network: Network, secrets: HandshakeSecrets) -> Self {
        ComplicitInitiator {
            network,
            secrets,
            cipher: None,
        }
    }

    /// Our key and garbage, the first bytes to send.
    #[must_use]
    pub fn key_and_garbage(&self) -> Vec<u8> {
        let mut bytes = self.secrets.ellswift_bytes().to_vec();
        bytes.extend_from_slice(self.secrets.garbage());
        bytes
    }

    /// Derives the session from the responder's key, and returns our garbage terminator
    /// and our version packet.
    ///
    /// # Errors
    ///
    /// A refusal of a cipher.
    pub fn complete(
        &mut self,
        responder_ellswift: [u8; ELLSWIFT_ENCODING_SIZE_BYTES],
    ) -> Result<Vec<u8>, TransportError> {
        let shared_secret = self
            .secrets
            .shared_secret(responder_ellswift, Role::Initiator);
        let keys = SessionKeys::derive(&shared_secret, self.network.magic())?;
        let mut cipher = PacketCipher::new(&keys, Role::Initiator);
        let mut bytes = cipher.send_garbage_terminator().to_vec();
        bytes.extend(cipher.encrypt_packet(&[], self.secrets.garbage(), PacketKind::Genuine)?);
        self.cipher = Some(cipher);
        Ok(bytes)
    }

    /// One genuine packet carrying `contents` as they are, message type included.
    ///
    /// # Errors
    ///
    /// [`TransportError::MessageTooLargeToSend`] above the 24-bit length field, or
    /// [`TransportDefect::CipherMissing`] before [`ComplicitInitiator::complete`].
    pub fn seal_contents(&mut self, contents: &[u8]) -> Result<Vec<u8>, TransportError> {
        let Some(cipher) = self.cipher.as_mut() else {
            return Err(TransportError::InternalDefect(
                TransportDefect::CipherMissing,
            ));
        };
        cipher.encrypt_packet(contents, &[], PacketKind::Genuine)
    }
}

/// The cipher that packets go through, under a key and nonces of the caller's.
pub struct PacketSealer {
    key: [u8; 32],
}

impl PacketSealer {
    /// The cipher under `key`.
    #[must_use]
    pub fn new(key: [u8; 32]) -> PacketSealer {
        PacketSealer { key }
    }

    /// Encrypts `contents` in place, and gives the tag that authenticates them with `associated_data`; `None` past what one
    /// nonce encrypts.
    #[must_use]
    pub fn seal(
        &self,
        nonce: &[u8; 12],
        associated_data: &[u8],
        contents: &mut [u8],
    ) -> Option<[u8; 16]> {
        seal_packet_bytes(&self.key, nonce, associated_data, contents)
    }

    /// Decrypts `contents` in place, and says whether `tag` authenticates them: they are as they were otherwise.
    #[must_use]
    pub fn open(
        &self,
        nonce: &[u8; 12],
        associated_data: &[u8],
        contents: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        open_packet_bytes(&self.key, nonce, associated_data, contents, tag)
    }
}

/// Splits a fuzzing input into packet contents: each is a length byte, then that many
/// bytes (fewer at the very end).
#[must_use]
pub fn contents_from_fuzz_input(input: &[u8]) -> Vec<&[u8]> {
    let mut contents = Vec::new();
    let mut unread = input;
    while let Some((&length_bytes, rest)) = unread.split_first() {
        let (packet_contents, after) = rest.split_at(usize::from(length_bytes).min(rest.len()));
        contents.push(packet_contents);
        unread = after;
    }
    contents
}
