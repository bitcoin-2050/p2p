// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Our calls to the `secp256k1` bindings: the BIP324 hash of the x-only ECDH, recomputed apart,
//! for the edge-case encodings of BIP324's own decoding vectors; agreement of both sides on any
//! peer encoding; and the context randomization, which must not change any result.

use secp256k1::SecretKey;
use secp256k1::ellswift::{ElligatorSwift, ElligatorSwiftSharedSecret, Party};
use sha2::{Digest, Sha256};

use zeroize::{Zeroize, Zeroizing};

use super::{
    EphemeralKey, HandshakeSecrets, SecretsError, SessionId, SharedSecret, draw_secret_key,
    encode_ellswift,
};
use crate::constants::MAX_GARBAGE_BYTES;
use crate::v2_transport::cipher::Role;

/// BIP324's decoding vectors (`bitcoin/bips@01b72c1d bip-0324/ellswift_decode_test_vectors.csv`):
/// every edge case of the encoding (u = 0, t = 0, u and t at or above p).
const DECODE_VECTORS: &str =
    include_str!("../../tests/data/bip324_ellswift_decode_test_vectors.csv");

/// The tag of BIP324's shared secret hash (`bip-0324.mediawiki`, `v2_ecdh`).
const ECDH_HASH_TAG: &[u8] = b"bip324_ellswift_xonly_ecdh";

fn decode_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode_vector_encodings() -> Vec<[u8; 64]> {
    DECODE_VECTORS
        .lines()
        .skip(1)
        .map(|line| {
            decode_hex(line.split(',').next().unwrap())
                .try_into()
                .unwrap()
        })
        .collect()
}

/// `sha256_tagged(tag, a || b || x)` of BIP340, written apart from libsecp256k1's own
/// `secp256k1_ellswift_xdh_hash_function_bip324`.
fn tagged_ecdh_hash(
    x32: [u8; 32],
    initiator_encoding: [u8; 64],
    responder_encoding: [u8; 64],
) -> ElligatorSwiftSharedSecret {
    let tag_hash = Sha256::digest(ECDH_HASH_TAG);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(initiator_encoding);
    hasher.update(responder_encoding);
    hasher.update(x32);
    ElligatorSwiftSharedSecret::from_secret_bytes(hasher.finalize().into())
}

#[test]
fn passing_the_bip324_ecdh_hash_matches_a_tagged_hash_computed_apart() {
    let our_secret_bytes = [0x3c_u8; 32];
    let ours = HandshakeSecrets::from_seed(our_secret_bytes, [0x11; 32], Vec::new()).unwrap();
    let our_encoding = ElligatorSwift::from_array(ours.ellswift_bytes());
    let secret_key = SecretKey::from_secret_bytes(our_secret_bytes).unwrap();
    for their_bytes in decode_vector_encodings() {
        let theirs = ElligatorSwift::from_array(their_bytes);
        for role in [Role::Initiator, Role::Responder] {
            let (initiator, responder, party) = match role {
                Role::Initiator => (our_encoding, theirs, Party::Initiator),
                Role::Responder => (theirs, our_encoding, Party::Responder),
            };
            let reference = ElligatorSwift::shared_secret_with_hasher(
                initiator,
                responder,
                secret_key,
                party,
                tagged_ecdh_hash,
            );
            let computed = ours.shared_secret(their_bytes, role);
            assert_eq!(computed.as_bytes(), reference.as_secret_bytes(), "{role:?}");
        }
    }
}

#[test]
fn neutral_any_peer_encoding_gives_both_sides_the_same_secret() {
    for seed in 1_u8..=32 {
        let initiator = HandshakeSecrets::from_seed([seed; 32], [seed ^ 0x5a; 32], Vec::new());
        let responder = HandshakeSecrets::from_seed(
            [seed.wrapping_mul(7).wrapping_add(1); 32],
            [seed ^ 0xa5; 32],
            Vec::new(),
        );
        let (initiator, responder) = (initiator.unwrap(), responder.unwrap());
        let initiator_view = initiator.shared_secret(responder.ellswift_bytes(), Role::Initiator);
        let responder_view = responder.shared_secret(initiator.ellswift_bytes(), Role::Responder);
        assert_eq!(
            initiator_view.as_bytes(),
            responder_view.as_bytes(),
            "seed {seed}"
        );
    }
}

#[test]
fn breaking_a_secret_key_of_zero_or_of_the_curve_order_is_refused() {
    // The bindings check the ECDH result with `debug_assert` only; a valid secret key is
    // what keeps a release build from ever reaching an unchecked failure.
    let curve_order: [u8; 32] =
        decode_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .try_into()
            .unwrap();
    for invalid_key in [[0_u8; 32], curve_order, [0xff_u8; 32]] {
        let outcome = HandshakeSecrets::from_seed(invalid_key, [1; 32], Vec::new());
        assert!(
            matches!(outcome, Err(SecretsError::InvalidSecretKey)),
            "{invalid_key:02x?}"
        );
    }
}

/// A peer stops reading our garbage at its limit: longer, it would never find what ends it.
#[test]
fn breaking_more_garbage_than_a_peer_reads_is_refused() {
    let encoding = decode_vector_encodings()[0];
    let with_garbage =
        |length_bytes| HandshakeSecrets::from_parts([1; 32], encoding, vec![0; length_bytes]);
    assert!(with_garbage(MAX_GARBAGE_BYTES).is_ok());
    assert_eq!(
        with_garbage(MAX_GARBAGE_BYTES + 1).err(),
        Some(SecretsError::GarbageTooLong {
            length_bytes: MAX_GARBAGE_BYTES + 1,
            limit_bytes: MAX_GARBAGE_BYTES,
        })
    );
}

#[test]
fn inverse_our_encoding_decodes_back_to_the_public_key_of_our_secret() {
    for seed in 1_u8..=16 {
        let secret_key = SecretKey::from_secret_bytes([seed; 32]).unwrap();
        let encoding = encode_ellswift(secret_key, [seed ^ 0x33; 32], &[seed; 32]);
        let decoded = secp256k1::PublicKey::from_ellswift(encoding);
        let (decoded_x, _) = decoded.x_only_public_key();
        let (expected_x, _) = secret_key.public_key().x_only_public_key();
        assert_eq!(decoded_x, expected_x, "seed {seed}");
    }
}

/// The randomized context of `ellswift_create` is a side-channel defence only; the encoding it
/// produces is the one of an unrandomized context.
#[test]
fn neutral_the_context_randomization_changes_no_encoding() {
    for seed in 1_u8..=16 {
        let secret_key = SecretKey::from_secret_bytes([seed; 32]).unwrap();
        let auxiliary_randomness = [seed ^ 0x77; 32];
        // A new thread has a context of its own, that nothing has randomized yet.
        let unrandomized = std::thread::spawn(move || {
            ElligatorSwift::from_seckey(secret_key, Some(auxiliary_randomness))
        })
        .join()
        .unwrap();
        for blinding_seed in [[0_u8; 32], [seed; 32], [0xff; 32]] {
            let randomized = encode_ellswift(secret_key, auxiliary_randomness, &blinding_seed);
            assert_eq!(randomized, unrandomized, "seed {seed}");
        }
    }
}

/// The debug output names the secrets' public parts and never prints the secret key, in any
/// notation.
#[test]
fn derived_the_debug_output_never_shows_the_secret_key() {
    let secrets = HandshakeSecrets::from_seed([0x3c; 32], [0x11; 32], vec![0; 5]).unwrap();
    let debug_text = format!("{secrets:?}");
    assert!(debug_text.starts_with("HandshakeSecrets"), "{debug_text}");
    assert!(
        debug_text.contains("garbage_length_bytes: 5"),
        "{debug_text}"
    );
    for secret_notation in ["3c3c3c3c", "60, 60, 60", "0x3c", "secret_key"] {
        assert!(
            !debug_text.contains(secret_notation),
            "{secret_notation} in {debug_text}"
        );
    }
}

/// Each refusal says what failed and why.
#[test]
fn derived_each_secrets_error_says_what_failed() {
    let messages = [
        (
            SecretsError::RandomSourceFailed,
            "the operating system gave no random bytes",
        ),
        (
            SecretsError::InvalidSecretKey,
            "32 bytes that are not a valid secp256k1 secret key",
        ),
        (
            SecretsError::GarbageTooLong {
                length_bytes: 4_096,
                limit_bytes: 4_095,
            },
            "4096 bytes of garbage asked, BIP324 allows 4095",
        ),
    ];
    for (error, expected) in messages {
        assert_eq!(error.to_string(), expected);
    }
}

/// Lowercase hexadecimal, in byte order, as `getpeerinfo` prints it.
#[test]
fn derived_the_session_id_prints_as_nodes_print_it() {
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from(index * 8 + 7).unwrap();
    }
    let mut expected = String::new();
    for byte in bytes {
        expected.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        expected.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    assert_eq!(SessionId(bytes).to_hex(), expected);
    assert!(expected.starts_with("070f171f"));
}

/// Every handshake draws its own key and its own garbage length from the operating system.
/// Sixty-four equal garbage lengths would happen by chance with probability 4096^-63.
#[test]
fn passing_each_handshake_draws_its_own_key_and_garbage_length() {
    let mut encodings = std::collections::BTreeSet::new();
    let mut garbage_lengths = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let secrets = HandshakeSecrets::generate().unwrap();
        encodings.insert(secrets.ellswift_bytes());
        garbage_lengths.insert(secrets.garbage().len());
    }
    assert_eq!(encodings.len(), 64, "no two handshakes share a key");
    assert!(garbage_lengths.len() > 1, "garbage lengths are drawn");
    assert!(
        garbage_lengths
            .iter()
            .all(|length| *length <= MAX_GARBAGE_BYTES)
    );
}

/// The garbage hides the size of the key exchange, and looks like the rest: random bytes.
#[test]
fn derived_the_garbage_of_a_handshake_is_drawn_at_random() {
    let garbage = loop {
        let secrets = HandshakeSecrets::generate().unwrap();
        if secrets.garbage().len() >= 1_000 {
            break secrets.garbage().to_vec();
        }
    };
    let values: std::collections::BTreeSet<u8> = garbage.into_iter().collect();
    // A thousand random bytes take about 251 of the 256 values.
    assert!(values.len() > 200, "{} values", values.len());
}

/// The shared secret and the key of the connection are held in `Zeroizing`, which wipes them on drop.
#[test]
fn derived_the_shared_secret_field_wipes_itself() {
    fn assert_held_in_zeroizing<T: Zeroize>(_field: &Zeroizing<T>) {}
    let secret = SharedSecret::from_vector([0x77; 32]);
    let SharedSecret(secret_bytes) = &secret;
    assert_held_in_zeroizing(secret_bytes);
    let secrets = HandshakeSecrets::generate().unwrap();
    assert_held_in_zeroizing(&secrets.secret_key);
}

/// What `Zeroizing` calls on the key leaves nothing of it.
#[test]
fn breaking_a_wiped_key_is_no_longer_there() {
    let secret_key = draw_secret_key().unwrap();
    let mut ephemeral_key = EphemeralKey(secret_key);
    ephemeral_key.zeroize();
    let left = ephemeral_key.0.to_secret_bytes();
    let before = secret_key.to_secret_bytes();
    let pairs = left.iter().zip(&before);
    let kept_count = pairs
        .filter(|(byte_left, byte_before)| byte_left == byte_before)
        .count();
    // One byte in 256 is the same by chance.
    assert!(kept_count < 8, "{kept_count} bytes left");
}
