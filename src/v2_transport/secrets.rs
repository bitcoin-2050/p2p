// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The ephemeral secrets of a BIP324 key exchange, and the shared secret.
//!
//! The elliptic curve work is libsecp256k1's, through the `secp256k1` crate: the
//! `ElligatorSwift` encoding (`secp256k1_ellswift_create`) and the x-only ECDH hashed the
//! BIP324 way (`secp256k1_ellswift_xdh` with `secp256k1_ellswift_xdh_hash_function_bip324`).
//! Randomness comes from the operating system (`getrandom`).

use std::error::Error;
use std::fmt;

use secp256k1::ellswift::{ElligatorSwift, Party};
use secp256k1::{SecretKey, rerandomize_global_context};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::cipher::Role;
use crate::constants::{ELLSWIFT_ENCODING_SIZE_BYTES, MAX_GARBAGE_BYTES, SESSION_ID_SIZE_BYTES};
use crate::hex::encode_lower_hex;

#[cfg(test)]
#[path = "secrets_reference_tests.rs"]
mod reference_tests;
#[cfg(test)]
#[path = "secrets_tests.rs"]
mod tests;

/// Size of a secret key and of the `ElligatorSwift` auxiliary randomness.
const SECRET_SIZE_BYTES: usize = 32;

/// Draws of 32 random bytes before giving up on finding a valid secret key. A draw is
/// invalid with probability about 2^-128, so a second failure means a broken source.
const MAX_SECRET_KEY_DRAWS: usize = 2;

/// The blinding seed of the contexts that encode fixed secrets: randomization changes no
/// result, only the side channels of the computation.
#[cfg(any(test, feature = "insecure-fixed-secrets"))]
const TEST_BLINDING_SEED: [u8; SECRET_SIZE_BYTES] = [0x42; SECRET_SIZE_BYTES];

/// Why the secrets of a key exchange could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretsError {
    /// The operating system gave no random bytes.
    RandomSourceFailed,
    /// 32 bytes that are not a valid secp256k1 secret key (zero, or not below the curve
    /// order).
    InvalidSecretKey,
    /// More garbage than BIP324 allows.
    GarbageTooLong {
        /// The garbage length asked for, in bytes.
        length_bytes: usize,
        /// [`MAX_GARBAGE_BYTES`].
        limit_bytes: usize,
    },
}

impl fmt::Display for SecretsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretsError::RandomSourceFailed => {
                formatter.write_str("the operating system gave no random bytes")
            }
            SecretsError::InvalidSecretKey => {
                formatter.write_str("32 bytes that are not a valid secp256k1 secret key")
            }
            SecretsError::GarbageTooLong {
                length_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "{length_bytes} bytes of garbage asked, BIP324 allows {limit_bytes}"
            ),
        }
    }
}

impl Error for SecretsError {}

/// Our side of a key exchange: an ephemeral secret key, its `ElligatorSwift` encoding, and the
/// garbage sent after it. Neither `Clone` nor `PartialEq`: a secret is never copied nor
/// compared.
pub struct HandshakeSecrets {
    secret_key: Zeroizing<EphemeralKey>,
    ellswift: ElligatorSwift,
    garbage: Vec<u8>,
}

/// The secret key of one connection. libsecp256k1's bindings call its erasure "non secure": `SecretKey` is `Copy`, and the
/// copies passed by value to libsecp256k1 are not reached.
struct EphemeralKey(SecretKey);

impl Zeroize for EphemeralKey {
    fn zeroize(&mut self) {
        self.0.non_secure_erase();
    }
}

impl fmt::Debug for HandshakeSecrets {
    /// The secret key is never printed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandshakeSecrets")
            .field("ellswift", &self.ellswift)
            .field("garbage_length_bytes", &self.garbage.len())
            .finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for HandshakeSecrets {}

/// The BIP324 shared secret, from which every session key derives. Wiped on drop, as nodes wipe
/// it right after the derivation (BIP324), by its `Zeroizing` field.
pub(crate) struct SharedSecret(Zeroizing<[u8; SECRET_SIZE_BYTES]>);

impl SharedSecret {
    /// The 32 bytes, for the key derivation only.
    pub(crate) fn as_bytes(&self) -> &[u8; SECRET_SIZE_BYTES] {
        &self.0
    }

    /// Wraps 32 bytes of a published test vector.
    #[cfg(test)]
    pub(crate) fn from_vector(bytes: [u8; SECRET_SIZE_BYTES]) -> Self {
        SharedSecret(Zeroizing::new(bytes))
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl HandshakeSecrets {
    /// Fresh secrets from the operating system's random source, with a garbage length drawn
    /// between 0 and [`MAX_GARBAGE_BYTES`], as nodes do.
    ///
    /// # Errors
    ///
    /// [`SecretsError::RandomSourceFailed`], or [`SecretsError::InvalidSecretKey`] if two
    /// draws in a row were invalid keys.
    pub fn generate() -> Result<Self, SecretsError> {
        let secret_key = draw_secret_key()?;
        let auxiliary_randomness: [u8; SECRET_SIZE_BYTES] = random_array()?;
        let mut blinding_seed = Zeroizing::new([0_u8; SECRET_SIZE_BYTES]);
        getrandom::fill(blinding_seed.as_mut_slice())
            .map_err(|_| SecretsError::RandomSourceFailed)?;
        let ellswift = encode_ellswift(secret_key, auxiliary_randomness, &blinding_seed);
        let garbage_length_draw: [u8; 2] = random_array()?;
        let garbage_length_bytes = usize::from(u16::from_le_bytes(garbage_length_draw))
            .checked_rem(MAX_GARBAGE_BYTES.saturating_add(1))
            .unwrap_or(0);
        let mut garbage = vec![0_u8; garbage_length_bytes];
        getrandom::fill(&mut garbage).map_err(|_| SecretsError::RandomSourceFailed)?;
        Ok(HandshakeSecrets {
            secret_key: Zeroizing::new(EphemeralKey(secret_key)),
            ellswift,
            garbage,
        })
    }

    /// **Insecure: never on a connection to a peer.** Whoever knows these secrets reads and
    /// forges everything the connection carries. [`Self::generate`] is the one to use.
    ///
    /// Secrets given in full, for test vectors, fuzzing and reproducible tests (feature
    /// `insecure-fixed-secrets`). The encoding is used as given, as the BIP324 vectors require.
    ///
    /// # Errors
    ///
    /// [`SecretsError::InvalidSecretKey`] or [`SecretsError::GarbageTooLong`].
    #[cfg(any(test, feature = "insecure-fixed-secrets"))]
    pub fn from_parts(
        secret_key_bytes: [u8; SECRET_SIZE_BYTES],
        ellswift_bytes: [u8; ELLSWIFT_ENCODING_SIZE_BYTES],
        garbage: Vec<u8>,
    ) -> Result<Self, SecretsError> {
        if garbage.len() > MAX_GARBAGE_BYTES {
            return Err(SecretsError::GarbageTooLong {
                length_bytes: garbage.len(),
                limit_bytes: MAX_GARBAGE_BYTES,
            });
        }
        let secret_key = SecretKey::from_secret_bytes(secret_key_bytes)
            .map_err(|_| SecretsError::InvalidSecretKey)?;
        Ok(HandshakeSecrets {
            secret_key: Zeroizing::new(EphemeralKey(secret_key)),
            ellswift: ElligatorSwift::from_array(ellswift_bytes),
            garbage,
        })
    }

    /// **Insecure: never on a connection to a peer.** Whoever knows these secrets reads and
    /// forges everything the connection carries. [`Self::generate`] is the one to use.
    ///
    /// Secrets for `secret_key_bytes`, with an encoding made by libsecp256k1 from
    /// `auxiliary_randomness`: the same at each run, for tests and fuzzing (feature
    /// `insecure-fixed-secrets`).
    ///
    /// # Errors
    ///
    /// [`SecretsError::InvalidSecretKey`] or [`SecretsError::GarbageTooLong`].
    #[cfg(any(test, feature = "insecure-fixed-secrets"))]
    pub fn from_seed(
        secret_key_bytes: [u8; SECRET_SIZE_BYTES],
        auxiliary_randomness: [u8; SECRET_SIZE_BYTES],
        garbage: Vec<u8>,
    ) -> Result<Self, SecretsError> {
        let secret_key = SecretKey::from_secret_bytes(secret_key_bytes)
            .map_err(|_| SecretsError::InvalidSecretKey)?;
        let ellswift = encode_ellswift(secret_key, auxiliary_randomness, &TEST_BLINDING_SEED);
        HandshakeSecrets::from_parts(secret_key_bytes, ellswift.to_array(), garbage)
    }

    /// The 64 bytes of our public key encoding, as sent.
    #[must_use]
    pub fn ellswift_bytes(&self) -> [u8; ELLSWIFT_ENCODING_SIZE_BYTES] {
        self.ellswift.to_array()
    }

    /// The garbage sent after the key.
    #[must_use]
    pub fn garbage(&self) -> &[u8] {
        &self.garbage
    }

    /// The BIP324 shared secret with the peer whose encoding is `their_ellswift`: the
    /// x-only ECDH point hashed with both encodings, the initiator's first.
    pub(crate) fn shared_secret(
        &self,
        their_ellswift: [u8; ELLSWIFT_ENCODING_SIZE_BYTES],
        role: Role,
    ) -> SharedSecret {
        let theirs = ElligatorSwift::from_array(their_ellswift);
        let (initiator_encoding, responder_encoding, party) = match role {
            Role::Initiator => (self.ellswift, theirs, Party::Initiator),
            Role::Responder => (theirs, self.ellswift, Party::Responder),
        };
        // `ElligatorSwiftSharedSecret` is `Copy` and has no destructor: the bindings' copies
        // stay out of our reach, as `SecretKey`'s do. Ours is wiped.
        let shared_secret = ElligatorSwift::shared_secret(
            initiator_encoding,
            responder_encoding,
            self.secret_key.0,
            party,
        );
        SharedSecret(Zeroizing::new(*shared_secret.as_secret_bytes()))
    }
}

/// The BIP324 session identifier: equal on both sides of a connection, and shown by the
/// network's `getpeerinfo` as `session_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub(crate) [u8; SESSION_ID_SIZE_BYTES]);

impl SessionId {
    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SESSION_ID_SIZE_BYTES] {
        &self.0
    }

    /// Lowercase hexadecimal, in byte order, as nodes print it.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }
}

/// `ElligatorSwift` encoding of our public key, by this thread's context, randomized with `blinding_seed`
/// first, as nodes randomize the context of their own encoding: a defence against side channels on the
/// secret key; the encoding is the same.
pub(crate) fn encode_ellswift(
    secret_key: SecretKey,
    auxiliary_randomness: [u8; SECRET_SIZE_BYTES],
    blinding_seed: &[u8; SECRET_SIZE_BYTES],
) -> ElligatorSwift {
    rerandomize_global_context(blinding_seed);
    ElligatorSwift::from_seckey(secret_key, Some(auxiliary_randomness))
}

fn draw_secret_key() -> Result<SecretKey, SecretsError> {
    for _ in 0..MAX_SECRET_KEY_DRAWS {
        // Drawn in place and wiped on drop: the bytes are the secret key.
        let mut candidate = Zeroizing::new([0_u8; SECRET_SIZE_BYTES]);
        getrandom::fill(candidate.as_mut_slice()).map_err(|_| SecretsError::RandomSourceFailed)?;
        if let Ok(secret_key) = SecretKey::from_secret_bytes(*candidate) {
            return Ok(secret_key);
        }
    }
    Err(SecretsError::InvalidSecretKey)
}

/// Random bytes that are not secret: auxiliary randomness of the encoding, garbage length.
fn random_array<const SIZE: usize>() -> Result<[u8; SIZE], SecretsError> {
    let mut bytes = [0_u8; SIZE];
    getrandom::fill(&mut bytes).map_err(|_| SecretsError::RandomSourceFailed)?;
    Ok(bytes)
}
