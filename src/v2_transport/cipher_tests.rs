// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The composition of BIP324 against an independent run of the BIP's own pseudocode, and the
//! limits of its counters.
//!
//! The vector files come from `tests/data/crypto/generate_differential_vectors.py`: HKDF-SHA256
//! from OpenSSL, and `FSChaCha20`, `FSChaCha20Poly1305` and `v2_enc_packet` transcribed from
//! `bitcoin/bips@01b72c1d bip-0324.mediawiki`, run on OpenSSL's `ChaCha20` and
//! ChaCha20-Poly1305. A thousand packets each way cross four rekeyings of both ciphers.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic on small indices and lengths, far from any bound"
)]

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    CHACHA20_BLOCK_SIZE_BYTES, KEY_SIZE_BYTES, LengthCipher, PacketAead, PacketCipher, PacketKey,
    PacketKind, Role, SessionKeys, contents_length_field,
};
use crate::constants::{
    AEAD_TAG_SIZE_BYTES, MAX_V2_CONTENTS_FIELD_BYTES, REKEY_INTERVAL, V2_LENGTH_FIELD_SIZE_BYTES,
    V2_PACKET_HEADER_SIZE_BYTES,
};
use crate::hex::encode_lower_hex;
use crate::network::Network;
use crate::transport::{TransportDefect, TransportError};
use crate::v2_transport::secrets::SharedSecret;

const KEY_DERIVATION_FILE: &str =
    include_str!("../../tests/data/crypto/bip324_key_derivation.json");
const PACKET_STREAM_FILE: &str = include_str!("../../tests/data/crypto/bip324_packet_stream.json");

fn decode_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_field(object: &Value, name: &str) -> Vec<u8> {
    decode_hex(object[name].as_str().unwrap())
}

fn network_named(name: &str) -> Network {
    match name {
        "mainnet" => Network::Mainnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        other => panic!("unknown network {other}"),
    }
}

fn keys_from_secret(shared_secret_hex: &str, network: Network) -> SessionKeys {
    let secret_bytes: [u8; 32] = decode_hex(shared_secret_hex).try_into().unwrap();
    SessionKeys::derive(&SharedSecret::from_vector(secret_bytes), network.magic()).unwrap()
}

/// Contents of packet `index` of length `length` (`contents_rule` of the stream file).
fn rule_contents(length: usize, index: usize) -> Vec<u8> {
    (0..length)
        .map(|position| u8::try_from((position * 7 + length + index) % 256).unwrap())
        .collect()
}

fn packet_kind(packet: &Value) -> PacketKind {
    if packet["decoy"].as_bool().unwrap() {
        PacketKind::Decoy
    } else {
        PacketKind::Genuine
    }
}

fn stream_role(stream: &Value) -> Role {
    match stream["sender"].as_str().unwrap() {
        "initiator" => Role::Initiator,
        "responder" => Role::Responder,
        other => panic!("unknown sender {other}"),
    }
}

fn packet_stream_document() -> (Value, SessionKeys) {
    let document: Value = serde_json::from_str(PACKET_STREAM_FILE).unwrap();
    let keys = keys_from_secret(
        document["shared_secret"].as_str().unwrap(),
        Network::Mainnet,
    );
    (document, keys)
}

/// Every packet of one stream, as our sender encrypts it.
fn encrypt_stream(stream: &Value, keys: &SessionKeys) -> Vec<Vec<u8>> {
    let mut sender = PacketCipher::new(keys, stream_role(stream));
    let garbage = hex_field(stream, "garbage");
    let mut packets = Vec::new();
    for (index, packet) in stream["packets"].as_array().unwrap().iter().enumerate() {
        let length = usize::try_from(packet["length"].as_u64().unwrap()).unwrap();
        let associated_data: &[u8] = if index == 0 { &garbage } else { &[] };
        let contents = rule_contents(length, index);
        packets.push(
            sender
                .encrypt_packet(&contents, associated_data, packet_kind(packet))
                .unwrap(),
        );
    }
    packets
}

#[test]
fn passing_the_key_derivation_matches_openssl_hkdf_on_every_network() {
    let document: Value = serde_json::from_str(KEY_DERIVATION_FILE).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 48, "16 shared secrets on each of 3 networks");
    for case in cases {
        let network = network_named(case["network"].as_str().unwrap());
        let keys = keys_from_secret(case["shared_secret"].as_str().unwrap(), network);
        let terminators = hex_field(case, "garbage_terminators");
        assert_eq!(keys.session_id.to_vec(), hex_field(case, "session_id"));
        assert_eq!(
            keys.initiator_length_key.to_vec(),
            hex_field(case, "initiator_L")
        );
        assert_eq!(
            keys.initiator_packet_key.to_vec(),
            hex_field(case, "initiator_P")
        );
        assert_eq!(
            keys.responder_length_key.to_vec(),
            hex_field(case, "responder_L")
        );
        assert_eq!(
            keys.responder_packet_key.to_vec(),
            hex_field(case, "responder_P")
        );
        let (initiator_terminator, responder_terminator) = terminators.split_at(16);
        assert_eq!(
            keys.initiator_garbage_terminator.as_slice(),
            initiator_terminator
        );
        assert_eq!(
            keys.responder_garbage_terminator.as_slice(),
            responder_terminator
        );
    }
}

#[test]
fn passing_a_thousand_packets_each_way_match_the_bip324_pseudocode_run_on_openssl() {
    let (document, keys) = packet_stream_document();
    for stream in document["streams"].as_array().unwrap() {
        let expected_packets = stream["packets"].as_array().unwrap();
        assert_eq!(expected_packets.len(), 1_000);
        let packets = encrypt_stream(stream, &keys);
        for (index, (packet, expected)) in packets.iter().zip(expected_packets).enumerate() {
            let digest = encode_lower_hex(&Sha256::digest(packet));
            let expected_digest = expected["packet_sha256"].as_str().unwrap();
            assert_eq!(
                digest, expected_digest,
                "{} packet {index}",
                stream["sender"]
            );
        }
    }
}

#[test]
fn inverse_the_other_side_opens_the_thousand_packets_in_order() {
    let (document, keys) = packet_stream_document();
    for stream in document["streams"].as_array().unwrap() {
        let packets = encrypt_stream(stream, &keys);
        let mut receiver = PacketCipher::new(&keys, stream_role(stream).opposite());
        let garbage = hex_field(stream, "garbage");
        let expected_packets = stream["packets"].as_array().unwrap();
        for (index, (packet, expected)) in packets.iter().zip(expected_packets).enumerate() {
            let length_field: [u8; 3] = packet[..3].try_into().unwrap();
            let length = receiver.decrypt_length(length_field).unwrap();
            assert_eq!(u64::try_from(length).ok(), expected["length"].as_u64());
            let associated_data: &[u8] = if index == 0 { &garbage } else { &[] };
            let opened = receiver
                .decrypt_packet(packet[3..].to_vec(), associated_data)
                .unwrap();
            assert_eq!(opened.kind, packet_kind(expected), "packet {index}");
            assert_eq!(
                opened.contents,
                rule_contents(length, index),
                "packet {index}"
            );
        }
    }
}

/// A packet sealed by the initiator at `index`, and a fresh responder positioned to open
/// it: every earlier packet was opened in order.
fn packet_and_receiver_at(index: usize, keys: &SessionKeys) -> (Vec<u8>, PacketCipher) {
    let mut sender = PacketCipher::new(keys, Role::Initiator);
    let mut receiver = PacketCipher::new(keys, Role::Responder);
    for _ in 0..index {
        let earlier = sender.encrypt_packet(&[], &[], PacketKind::Decoy).unwrap();
        let length_field: [u8; 3] = earlier[..3].try_into().unwrap();
        receiver.decrypt_length(length_field).unwrap();
        receiver.decrypt_packet(earlier[3..].to_vec(), &[]).unwrap();
    }
    let packet = sender
        .encrypt_packet(b"\x12ping-contents", &[], PacketKind::Genuine)
        .unwrap();
    (packet, receiver)
}

#[test]
fn breaking_every_single_bit_flip_of_a_sealed_packet_is_refused() {
    let (_, keys) = packet_stream_document();
    let last_before_rekey = usize::try_from(REKEY_INTERVAL).unwrap() - 1;
    for index in [0, last_before_rekey, last_before_rekey + 1] {
        let (packet, _) = packet_and_receiver_at(index, &keys);
        let sealed_size_bytes = packet.len() - V2_LENGTH_FIELD_SIZE_BYTES;
        for bit_index in 0..sealed_size_bytes * 8 {
            // A refused packet ends the connection: each flip gets a fresh receiver.
            let (_, mut receiver) = packet_and_receiver_at(index, &keys);
            let (length_field, sealed) = packet.split_at(V2_LENGTH_FIELD_SIZE_BYTES);
            receiver
                .decrypt_length(length_field.try_into().unwrap())
                .unwrap();
            let mut tampered = sealed.to_vec();
            tampered[bit_index / 8] ^= 1 << (bit_index % 8);
            let outcome = receiver.decrypt_packet(tampered, &[]);
            let expected_error = TransportError::PacketAuthenticationFailed {
                packet_index: u64::try_from(index).unwrap(),
            };
            assert_eq!(
                outcome,
                Err(expected_error),
                "packet {index}, bit {bit_index}"
            );
        }
    }
}

#[test]
fn inverse_a_packet_opened_with_the_senders_own_receive_cipher_fails() {
    let (_, keys) = packet_stream_document();
    let mut initiator = PacketCipher::new(&keys, Role::Initiator);
    let packet = initiator
        .encrypt_packet(b"\x12own-packet", &[], PacketKind::Genuine)
        .unwrap();
    let opened_by_its_sender = initiator.decrypt_packet(packet[3..].to_vec(), &[]);
    assert_eq!(
        opened_by_its_sender,
        Err(TransportError::PacketAuthenticationFailed { packet_index: 0 })
    );
}

#[test]
fn derived_the_length_keystream_is_used_up_exactly_at_each_rekey() {
    // BIP324's `FSChaCha20` keeps the unused keystream of the old key after a rekeying; ours,
    // as nodes do, starts a fresh stream. Both agree only because 224 length fields and the
    // 32-byte next key fill whole blocks, leaving nothing over.
    let rekey_interval = usize::try_from(REKEY_INTERVAL).unwrap();
    let keystream_per_key_bytes = rekey_interval * V2_LENGTH_FIELD_SIZE_BYTES + KEY_SIZE_BYTES;
    assert_eq!(keystream_per_key_bytes, 704);
    assert_eq!(keystream_per_key_bytes % CHACHA20_BLOCK_SIZE_BYTES, 0);
}

#[test]
fn breaking_a_packet_counter_at_its_end_refuses_to_reuse_a_nonce() {
    let key = [0x5a_u8; KEY_SIZE_BYTES];
    let mut aead = PacketAead::new(&key);
    aead.packet_counter = u64::MAX - 1;
    let mut last_packet = [0_u8; 8];
    aead.encrypt(&[], &mut last_packet).unwrap();
    let mut packet_after_the_last = [0_u8; 8];
    let outcome = aead.encrypt(&[], &mut packet_after_the_last);
    assert_eq!(outcome, Err(TransportError::PacketCounterExhausted));
}

#[test]
fn breaking_a_length_counter_at_its_end_refuses_to_go_on() {
    let key = [0xa5_u8; KEY_SIZE_BYTES];
    let mut length_cipher = LengthCipher::new(&key);
    length_cipher.chunk_counter = u64::MAX - 1;
    let mut last_chunk = [0_u8; V2_LENGTH_FIELD_SIZE_BYTES];
    length_cipher.crypt(&mut last_chunk).unwrap();
    let mut chunk_after_the_last = [0_u8; V2_LENGTH_FIELD_SIZE_BYTES];
    let outcome = length_cipher.crypt(&mut chunk_after_the_last);
    assert_eq!(outcome, Err(TransportError::PacketCounterExhausted));
}

/// Three bytes hold the length: one byte more would be written as zero, and the peer would read the
/// rest of the stream at the wrong place.
#[test]
fn breaking_contents_whose_length_does_not_fit_its_field_are_refused() {
    let longest = MAX_V2_CONTENTS_FIELD_BYTES;
    assert_eq!(contents_length_field(longest), Ok([0xff; 3]));
    assert_eq!(
        contents_length_field(longest + 1),
        Err(TransportError::MessageTooLargeToSend {
            size_bytes: longest + 1,
            limit_bytes: longest,
        })
    );
}

#[test]
fn breaking_a_sealed_packet_shorter_than_its_header_and_tag_is_a_defect() {
    let (_, keys) = packet_stream_document();
    let mut receiver = PacketCipher::new(&keys, Role::Responder);
    let too_short = vec![0_u8; V2_PACKET_HEADER_SIZE_BYTES + AEAD_TAG_SIZE_BYTES - 1];
    let outcome = receiver.decrypt_packet(too_short, &[]);
    assert_eq!(
        outcome,
        Err(TransportError::InternalDefect(
            TransportDefect::PacketHeaderMissing
        ))
    );
}

/// Compiles only if `T` wipes itself on drop.
fn assert_wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// The `RustCrypto` states inside our ciphers and our key derivation wipe themselves: none of these marks is ours.
/// `Hmac` has no marker of its own (hmac 0.13.0); its two states are `Sha256VarCore`, checked here. `Poly1305` has none
/// either: `tests/repository.rs` checks the feature that wipes it.
#[test]
fn derived_every_rustcrypto_state_of_the_session_is_wiped_on_drop() {
    assert_wiped_on_drop::<chacha20::ChaCha20>();
    assert_wiped_on_drop::<sha2::block_api::Sha256VarCore>();
    assert_wiped_on_drop::<Sha256>();
}

/// The largest packet that the length field describes goes through the cipher, both ways: the keystream of one nonce is long
/// enough for it.
#[test]
fn derived_the_largest_packet_that_a_length_describes_is_sealed_and_opened() {
    let (_, keys) = packet_stream_document();
    let mut sender = PacketCipher::new(&keys, Role::Initiator);
    let mut receiver = PacketCipher::new(&keys, Role::Responder);
    let contents = rule_contents(MAX_V2_CONTENTS_FIELD_BYTES, 0);
    let packet = sender
        .encrypt_packet(&contents, &[], PacketKind::Genuine)
        .unwrap();
    let sealed = packet[V2_LENGTH_FIELD_SIZE_BYTES..].to_vec();
    let opened = receiver.decrypt_packet(sealed, &[]).unwrap();
    assert_eq!(opened.kind, PacketKind::Genuine);
    assert!(opened.contents == contents, "other contents came out");
}

/// Compiles only if `field` is held in the `Zeroizing` of the `zeroize` crate: a mark of our own would prove nothing.
fn assert_held_in_zeroizing<T: zeroize::Zeroize>(_field: &zeroize::Zeroizing<T>) {}

/// Compiles only if `field` is the `ChaCha20` of `RustCrypto`, which wipes itself.
fn assert_is_a_rustcrypto_stream(_field: &chacha20::ChaCha20) {}

/// Every field of every holder of session secrets wipes itself, by a type of others whose destructor does
/// it (`Zeroizing`, or a `RustCrypto` state with its `zeroize` feature). The destructuring
/// lists every field, so a field added later must be checked here before the code compiles;
/// only the packet counters, which are not secret, are left out by name. The key inside `PacketKey` is looked at in
/// `packet_seal_tests.rs`, and the state of the tag in `packet_mac_tests.rs`.
#[test]
fn derived_every_field_of_every_secret_holder_wipes_itself() {
    let keys = SessionKeys::zeroed();
    let SessionKeys {
        initiator_length_key,
        initiator_packet_key,
        responder_length_key,
        responder_packet_key,
        initiator_garbage_terminator,
        responder_garbage_terminator,
        session_id,
    } = &keys;
    assert_held_in_zeroizing(initiator_length_key);
    assert_held_in_zeroizing(initiator_packet_key);
    assert_held_in_zeroizing(responder_length_key);
    assert_held_in_zeroizing(responder_packet_key);
    assert_held_in_zeroizing(initiator_garbage_terminator);
    assert_held_in_zeroizing(responder_garbage_terminator);
    assert_held_in_zeroizing(session_id);
    let cipher = PacketCipher::new(&keys, Role::Initiator);
    let PacketCipher {
        send_length,
        send_packet,
        receive_length,
        receive_packet,
        send_garbage_terminator,
        receive_garbage_terminator,
        session_id: cipher_session_id,
    } = &cipher;
    for length_cipher in [send_length, receive_length] {
        let LengthCipher {
            stream,
            chunk_counter: _,
        } = length_cipher;
        assert_is_a_rustcrypto_stream(stream);
    }
    for packet_aead in [send_packet, receive_packet] {
        let PacketAead {
            aead: PacketKey { .. },
            packet_counter: _,
        } = packet_aead;
    }
    assert_held_in_zeroizing(send_garbage_terminator);
    assert_held_in_zeroizing(receive_garbage_terminator);
    assert_held_in_zeroizing(cipher_session_id);
}
