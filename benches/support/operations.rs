// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The operations `benches/comparison.rs` times, written once for this crate and once for
//! the other one. `tests/measured_operations.rs` checks that both give the same result.

use std::io;

use bip324::io::Protocol;
use bip324::{InboundCipher, OutboundCipher, PacketType};
use bitcoin::consensus::encode;
use bitcoin::p2p::Magic;
use bitcoin::p2p::message::{NetworkMessage as TheirMessage, RawNetworkMessage};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{HeadersMessage, MessageFrame, NetworkMessage};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportEvent;
use bitcoin2050_p2p::v1_transport::{V1Transport, encode_v1_message};
use bitcoin2050_p2p::v2_transport::{HandshakeSecrets, V2Step, V2Transport};
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

const NETWORK: Network = Network::Regtest;
/// The one-byte name of `tx` in BIP324.
const TX_MESSAGE_TYPE: u8 = 21;
const PACKET_LENGTH_BYTES: usize = 3;

/// As many headers as a `headers` message holds.
pub(crate) const HEADER_COUNT: u32 = 2_000;

pub(crate) fn sample_headers() -> Vec<BlockHeader> {
    let mut headers = Vec::new();
    for nonce in 0..HEADER_COUNT {
        headers.push(BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::from_hash(Hash256::double_sha256(&nonce.to_le_bytes())),
            merkle_root: MerkleRoot::default(),
            time: 1_700_000_000 + nonce,
            bits: 0x207f_ffff,
            nonce,
        });
    }
    headers
}

/// The same headers, as rust-bitcoin holds them.
pub(crate) fn their_headers(headers: &[BlockHeader]) -> Vec<bitcoin::block::Header> {
    headers
        .iter()
        .map(|header| encode::deserialize(&header.encode()).unwrap())
        .collect()
}

pub(crate) fn encode_headers_with_ours(headers: &[BlockHeader]) -> Vec<u8> {
    let message = HeadersMessage::new(headers.to_vec()).unwrap();
    encode_v1_message(NETWORK, &NetworkMessage::Headers(message).into_frame()).unwrap()
}

pub(crate) fn encode_headers_with_rust_bitcoin(headers: &[bitcoin::block::Header]) -> Vec<u8> {
    let message = TheirMessage::Headers(headers.to_vec());
    encode::serialize(&RawNetworkMessage::new(Magic::REGTEST, message))
}

/// The message, its checksum verified.
pub(crate) fn decode_headers_with_ours(bytes: &[u8]) -> NetworkMessage {
    let outcome = V1Transport::new(NETWORK).receive_bytes(bytes);
    let Some(TransportEvent::Message(frame)) = outcome.events.first() else {
        panic!("one whole message was given");
    };
    NetworkMessage::decode(frame).unwrap()
}

pub(crate) fn decode_headers_with_rust_bitcoin(bytes: &[u8]) -> RawNetworkMessage {
    encode::deserialize(bytes).unwrap()
}

/// Two ends of an encrypted connection, with this crate.
pub(crate) struct OurConnection {
    initiator: V2Transport,
    responder: V2Transport,
}

impl OurConnection {
    pub(crate) fn established() -> OurConnection {
        let mut initiator =
            V2Transport::new_initiator(NETWORK, HandshakeSecrets::generate().unwrap());
        let mut responder =
            V2Transport::new_responder(NETWORK, HandshakeSecrets::generate().unwrap());
        while !(initiator.is_established() && responder.is_established()) {
            responder.receive_bytes(&initiator.take_bytes_to_send());
            initiator.receive_bytes(&responder.take_bytes_to_send());
        }
        OurConnection {
            initiator,
            responder,
        }
    }

    /// Encrypts a `tx` message at one end, and decrypts it at the other: its payload.
    pub(crate) fn send(&mut self, payload: Vec<u8>) -> Vec<u8> {
        let frame = MessageFrame {
            command: CommandName::from_text("tx").unwrap(),
            payload,
        };
        self.initiator.queue_message(&frame).unwrap();
        let packet = self.initiator.take_bytes_to_send();
        let V2Step::Received(outcome) = self.responder.receive_bytes(&packet) else {
            panic!("an established connection goes on");
        };
        match outcome.events.into_iter().next() {
            Some(TransportEvent::Message(received)) => received.payload,
            _ => panic!("one whole message was given"),
        }
    }
}

/// Two ends of an encrypted connection, with `bip324`.
pub(crate) struct TheirConnection {
    sending: OutboundCipher,
    receiving: InboundCipher,
}

impl TheirConnection {
    pub(crate) fn established() -> TheirConnection {
        let (initiator_reader, responder_writer) = io::pipe().unwrap();
        let (responder_reader, initiator_writer) = io::pipe().unwrap();
        let responder = std::thread::spawn(move || {
            let role = bip324::Role::Responder;
            Protocol::new(
                magic(),
                role,
                None,
                None,
                responder_reader,
                responder_writer,
            )
            .unwrap()
        });
        let role = bip324::Role::Initiator;
        let initiator = Protocol::new(
            magic(),
            role,
            None,
            None,
            initiator_reader,
            initiator_writer,
        )
        .unwrap();
        let (_reader, sending_end) = initiator.into_split();
        let (receiving_end, _writer) = responder.join().unwrap().into_split();
        TheirConnection {
            sending: sending_end.into_inner().0,
            receiving: receiving_end.into_inner().0,
        }
    }

    /// The same as [`OurConnection::send`].
    pub(crate) fn send(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut contents = Vec::with_capacity(1 + payload.len());
        contents.push(TX_MESSAGE_TYPE);
        contents.extend_from_slice(payload);
        let genuine = PacketType::Genuine;
        let packet = self.sending.encrypt_to_vec(&contents, genuine, None);

        let (length_bytes, rest) = packet.split_first_chunk::<PACKET_LENGTH_BYTES>().unwrap();
        let rest_bytes = self.receiving.decrypt_packet_len(*length_bytes);
        assert_eq!(rest_bytes, rest.len());
        let (_genuine, mut decrypted) = self.receiving.decrypt_to_vec(rest, None).unwrap();
        // The header of the packet, then the message type.
        assert_eq!(decrypted.get(1), Some(&TX_MESSAGE_TYPE));
        decrypted.split_off(2)
    }
}

/// The magic bytes of the network.
pub(crate) fn magic() -> [u8; 4] {
    *NETWORK.magic().as_bytes()
}
