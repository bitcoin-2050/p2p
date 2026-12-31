// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The official BIP324 packet vectors (`bitcoin/bips@01b72c1d
//! bip-0324/packet_encoding_test_vectors.csv`), run the way nodes run them (BIP324): encrypt
//! `in_idx` empty decoys, then the vector's packet, and compare; then decrypt it with the other
//! side's cipher.

use secp256k1::ellswift::ElligatorSwift;
use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use super::cipher::{PacketCipher, PacketKind, Role, SessionKeys};
use super::secrets::{HandshakeSecrets, SharedSecret};
use crate::hex::encode_lower_hex;
use crate::network::Network;
use crate::transport::TransportError;

const VECTOR_FILE: &str = include_str!("../../tests/data/bip324_packet_encoding_test_vectors.csv");

/// SHA-256 of the file as fetched from `bitcoin/bips@01b72c1d`.
const VECTOR_FILE_SHA256_HEX: &str =
    "61704507945e2fa99e6c799fab888593eb7a2c3d2018f42ee4a3c3abe0684269";

struct PacketVector {
    index: u32,
    our_secret_key: [u8; 32],
    our_ellswift: [u8; 64],
    their_ellswift: [u8; 64],
    role: Role,
    contents: Vec<u8>,
    associated_data: Vec<u8>,
    kind: PacketKind,
    our_x: Vec<u8>,
    their_x: Vec<u8>,
    shared_secret: [u8; 32],
    initiator_length_key: Vec<u8>,
    initiator_packet_key: Vec<u8>,
    responder_length_key: Vec<u8>,
    responder_packet_key: Vec<u8>,
    send_terminator: Vec<u8>,
    receive_terminator: Vec<u8>,
    session_id: Vec<u8>,
    ciphertext: Vec<u8>,
    ciphertext_suffix: Vec<u8>,
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_array<const SIZE: usize>(hex: &str) -> [u8; SIZE] {
    hex_bytes(hex).try_into().unwrap()
}

fn parse_vector(line: &str) -> PacketVector {
    let fields: Vec<&str> = line.trim_end().split(',').collect();
    assert_eq!(fields.len(), 22, "22 columns per vector");
    let multiply: usize = fields[6].parse().unwrap();
    let role = if fields[4] == "1" {
        Role::Initiator
    } else {
        Role::Responder
    };
    let kind = if fields[8] == "1" {
        PacketKind::Decoy
    } else {
        PacketKind::Genuine
    };
    PacketVector {
        index: fields[0].parse().unwrap(),
        our_secret_key: hex_array(fields[1]),
        our_ellswift: hex_array(fields[2]),
        their_ellswift: hex_array(fields[3]),
        role,
        contents: hex_bytes(fields[5]).repeat(multiply),
        associated_data: hex_bytes(fields[7]),
        kind,
        our_x: hex_bytes(fields[9]),
        their_x: hex_bytes(fields[10]),
        shared_secret: hex_array(fields[12]),
        initiator_length_key: hex_bytes(fields[13]),
        initiator_packet_key: hex_bytes(fields[14]),
        responder_length_key: hex_bytes(fields[15]),
        responder_packet_key: hex_bytes(fields[16]),
        send_terminator: hex_bytes(fields[17]),
        receive_terminator: hex_bytes(fields[18]),
        session_id: hex_bytes(fields[19]),
        ciphertext: hex_bytes(fields[20]),
        ciphertext_suffix: hex_bytes(fields[21]),
    }
}

fn vectors() -> Vec<PacketVector> {
    VECTOR_FILE.lines().skip(1).map(parse_vector).collect()
}

fn keys_of(vector: &PacketVector) -> SessionKeys {
    SessionKeys::derive(
        &SharedSecret::from_vector(vector.shared_secret),
        Network::Mainnet.magic(),
    )
    .unwrap()
}

/// The vector's cipher after `index` empty decoys, as nodes seek to the packet.
fn encrypt_vector_packet(vector: &PacketVector) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut cipher = PacketCipher::new(&keys_of(vector), vector.role);
    let mut dummies = Vec::new();
    for _ in 0..vector.index {
        dummies.push(cipher.encrypt_packet(&[], &[], PacketKind::Decoy).unwrap());
    }
    let ciphertext = cipher
        .encrypt_packet(&vector.contents, &vector.associated_data, vector.kind)
        .unwrap();
    (dummies, ciphertext)
}

/// Decrypts one packet with `cipher`: its length, then the rest.
fn decrypt_one(
    cipher: &mut PacketCipher,
    packet: &[u8],
    associated_data: &[u8],
) -> Result<(PacketKind, Vec<u8>), TransportError> {
    let length_field: [u8; 3] = packet[..3].try_into().unwrap();
    let contents_size = cipher.decrypt_length(length_field)?;
    let sealed = packet[3..].to_vec();
    assert_eq!(
        sealed.len(),
        contents_size.checked_add(17).unwrap(),
        "length field decrypts to the contents size"
    );
    let decrypted = cipher.decrypt_packet(sealed, associated_data)?;
    Ok((decrypted.kind, decrypted.contents))
}

#[test]
fn derived_the_vector_file_is_the_pinned_copy() {
    let digest = Sha256::digest(VECTOR_FILE.as_bytes());
    let digest_hex = encode_lower_hex(&digest);
    assert_eq!(digest_hex, VECTOR_FILE_SHA256_HEX);
    assert_eq!(vectors().len(), 7);
}

#[test]
fn passing_each_vector_gives_the_published_shared_secret() {
    for vector in vectors() {
        let secrets =
            HandshakeSecrets::from_parts(vector.our_secret_key, vector.our_ellswift, Vec::new())
                .unwrap();
        let shared_secret = secrets.shared_secret(vector.their_ellswift, vector.role);
        assert_eq!(
            shared_secret.as_bytes(),
            &vector.shared_secret,
            "vector {}",
            vector.index
        );
    }
}

#[test]
fn passing_each_vector_derives_the_published_keys_and_session_id() {
    for vector in vectors() {
        let keys = keys_of(&vector);
        assert_eq!(
            keys.initiator_length_key.to_vec(),
            vector.initiator_length_key
        );
        assert_eq!(
            keys.initiator_packet_key.to_vec(),
            vector.initiator_packet_key
        );
        assert_eq!(
            keys.responder_length_key.to_vec(),
            vector.responder_length_key
        );
        assert_eq!(
            keys.responder_packet_key.to_vec(),
            vector.responder_packet_key
        );
        assert_eq!(keys.session_id.to_vec(), vector.session_id);
        let cipher = PacketCipher::new(&keys, vector.role);
        assert_eq!(
            cipher.send_garbage_terminator().to_vec(),
            vector.send_terminator
        );
        assert_eq!(
            cipher.receive_garbage_terminator().to_vec(),
            vector.receive_terminator
        );
    }
}

#[test]
fn passing_each_vector_encrypts_to_the_published_ciphertext() {
    for vector in vectors() {
        let (_, ciphertext) = encrypt_vector_packet(&vector);
        if vector.ciphertext.is_empty() {
            assert!(
                ciphertext.ends_with(&vector.ciphertext_suffix),
                "vector {} suffix",
                vector.index
            );
        } else {
            assert_eq!(ciphertext, vector.ciphertext, "vector {}", vector.index);
        }
    }
}

#[test]
fn inverse_the_other_side_decrypts_each_vector_back() {
    for vector in vectors() {
        let (dummies, ciphertext) = encrypt_vector_packet(&vector);
        let mut other_side = PacketCipher::new(&keys_of(&vector), vector.role.opposite());
        for dummy in &dummies {
            let (kind, contents) = decrypt_one(&mut other_side, dummy, &[]).unwrap();
            assert_eq!((kind, contents.len()), (PacketKind::Decoy, 0));
        }
        let (kind, contents) =
            decrypt_one(&mut other_side, &ciphertext, &vector.associated_data).unwrap();
        assert_eq!(kind, vector.kind, "vector {}", vector.index);
        assert!(
            contents == vector.contents,
            "vector {} contents",
            vector.index
        );
    }
}

#[test]
fn breaking_a_flipped_bit_or_a_wrong_associated_data_fails_authentication() {
    let vector = vectors().into_iter().next().unwrap();
    let (dummies, ciphertext) = encrypt_vector_packet(&vector);
    let expected_error = TransportError::PacketAuthenticationFailed {
        packet_index: u64::from(vector.index),
    };
    for damage in ["flipped bit", "wrong associated data"] {
        let mut other_side = PacketCipher::new(&keys_of(&vector), vector.role.opposite());
        for dummy in &dummies {
            decrypt_one(&mut other_side, dummy, &[]).unwrap();
        }
        let mut damaged = ciphertext.clone();
        let mut associated_data = vector.associated_data.clone();
        if damage == "flipped bit" {
            *damaged.last_mut().unwrap() ^= 1;
        } else {
            associated_data.push(0);
        }
        let result = decrypt_one(&mut other_side, &damaged, &associated_data);
        assert_eq!(result, Err(expected_error), "{damage}");
    }
}

#[test]
fn breaking_a_packet_read_out_of_order_fails_authentication() {
    let vector = vectors().into_iter().next().unwrap();
    assert_eq!(vector.index, 1, "the first vector is the second packet");
    let (_, ciphertext) = encrypt_vector_packet(&vector);
    let mut other_side = PacketCipher::new(&keys_of(&vector), vector.role.opposite());
    let length_field: [u8; 3] = ciphertext[..3].try_into().unwrap();
    other_side.decrypt_length(length_field).unwrap();
    let result = other_side.decrypt_packet(ciphertext[3..].to_vec(), &vector.associated_data);
    assert_eq!(
        result,
        Err(TransportError::PacketAuthenticationFailed { packet_index: 0 })
    );
}

#[test]
fn derived_the_vector_keys_are_what_libsecp256k1_derives() {
    for vector in vectors() {
        let secret_key = SecretKey::from_secret_bytes(vector.our_secret_key).unwrap();
        let our_public_key = PublicKey::from_secret_key(&secret_key);
        let (our_x_only, _) = our_public_key.x_only_public_key();
        assert_eq!(our_x_only.to_byte_array().to_vec(), vector.our_x);
        let their_public_key =
            PublicKey::from_ellswift(ElligatorSwift::from_array(vector.their_ellswift));
        let (their_x_only, _) = their_public_key.x_only_public_key();
        assert_eq!(their_x_only.to_byte_array().to_vec(), vector.their_x);
    }
}

/// The identifier the transport exposes, and that both ends of a connection compare, is the one
/// of the vectors, not only equal on our two sides.
#[test]
fn derived_the_transport_exposes_the_session_id_of_the_vectors() {
    for vector in vectors() {
        let secrets =
            HandshakeSecrets::from_parts(vector.our_secret_key, vector.our_ellswift, Vec::new())
                .unwrap();
        let mut transport = match vector.role {
            Role::Initiator => super::V2Transport::new_initiator(Network::Mainnet, secrets),
            Role::Responder => super::V2Transport::new_responder(Network::Mainnet, secrets),
        };
        let super::V2Step::Received(outcome) = transport.receive_bytes(&vector.their_ellswift)
        else {
            panic!("vector {}: no fall back to v1", vector.index);
        };
        assert_eq!(outcome.failure, None);
        let session_id = transport.session_id().unwrap();
        assert_eq!(
            session_id.as_bytes().to_vec(),
            vector.session_id,
            "vector {}",
            vector.index
        );
    }
}
