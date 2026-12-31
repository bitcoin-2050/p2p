// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Message payloads: what decodes, what is refused and how, what the network's leniency leaves
//! unchanged, the round trip, and agreement with rust-bitcoin's encoder.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

use std::net::{Ipv6Addr, SocketAddr};

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::p2p::message::{NetworkMessage as ReferenceMessage, RawNetworkMessage};
use bitcoin::p2p::message_blockdata::{
    GetBlocksMessage as ReferenceGetBlocks, GetHeadersMessage as ReferenceGetHeaders,
    Inventory as ReferenceInventory,
};
use bitcoin::p2p::message_compact_blocks::SendCmpct as ReferenceSendCompact;
use bitcoin::p2p::message_network::VersionMessage as ReferenceVersion;
use bitcoin::p2p::{Address as ReferenceAddress, Magic, ServiceFlags as ReferenceServices};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::{
    MAX_HEADERS_PER_MESSAGE, MAX_INVENTORY_ENTRIES, MAX_LOCATOR_HASHES, MAX_USER_AGENT_BYTES,
};
use bitcoin2050_p2p::message::{
    BlockLocator, FeeFilterMessage, GetHeadersMessage, HeadersMessage, InventoryEntry,
    InventoryKind, InventoryList, MessageError, MessageFrame, MessageKind, NetworkMessage,
    PeerAddress, PingNonce, RelayField, SendCompactMessage, ServiceFlags, UserAgent,
    VersionMessage,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::v1_transport::encode_v1_message;
use bitcoin2050_primitives::{BlockHash, BlockHeader, DecodeErrorKind, Hash256, MerkleRoot};
use proptest::prelude::*;

fn frame(kind: MessageKind, payload: Vec<u8>) -> MessageFrame {
    MessageFrame {
        command: kind.command(),
        payload,
    }
}

fn sample_version() -> VersionMessage {
    VersionMessage {
        protocol_version: 70_016,
        services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
        timestamp_seconds: 1_766_000_000,
        receiver: PeerAddress::from_socket_address(
            SocketAddr::from(([127, 0, 0, 1], 18_444)),
            ServiceFlags::NONE,
        ),
        sender: PeerAddress::UNSPECIFIED,
        nonce: 0x0102_0304_0506_0708,
        user_agent: UserAgent::new(b"/Satoshi:32.1.0/".to_vec()).unwrap(),
        start_height: 166_867,
        relay: RelayField::Present(1),
    }
}

fn header_with_nonce(nonce: u32) -> BlockHeader {
    BlockHeader {
        version: 0x2000_0000,
        previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([3; 32])),
        merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([4; 32])),
        time: 1_714_777_860,
        bits: 0x1d00_ffff,
        nonce,
    }
}

fn decode(kind: MessageKind, payload: Vec<u8>) -> Result<NetworkMessage, MessageError> {
    NetworkMessage::decode(&frame(kind, payload))
}

/// A `CompactSize` count followed by nothing: the bound must refuse it without reading.
fn count_only(count: u16) -> Vec<u8> {
    let mut payload = vec![0xfd];
    payload.extend_from_slice(&count.to_le_bytes());
    payload
}

#[test]
fn passing_a_version_message_round_trips() {
    let version = NetworkMessage::Version(sample_version());
    let decoded = decode(MessageKind::Version, version.encode_payload()).unwrap();
    assert_eq!(decoded, version);
}

#[test]
fn passing_a_full_headers_message_decodes() {
    let headers: Vec<BlockHeader> = (0..2_000).map(header_with_nonce).collect();
    let message = NetworkMessage::Headers(HeadersMessage::new(headers.clone()).unwrap());
    let payload = message.encode_payload();
    assert_eq!(payload.len(), 3 + 2_000 * 81);
    let NetworkMessage::Headers(decoded) = decode(MessageKind::Headers, payload).unwrap() else {
        panic!("not a headers message");
    };
    assert_eq!(decoded.headers(), headers.as_slice());
}

/// A peer that sends one more is disconnected: no such message of ours can be made.
#[test]
fn breaking_a_message_above_its_limit_cannot_be_made() {
    let locator = BlockLocator::new(vec![
        BlockHash::from_hash(Hash256::from_bytes([7; 32]));
        102
    ]);
    assert_eq!(
        locator,
        Err(MessageError::TooManyLocatorHashes {
            count: 102,
            limit: 101
        })
    );
    let headers = HeadersMessage::new(vec![header_with_nonce(1); 2_001]);
    assert_eq!(
        headers,
        Err(MessageError::TooManyHeaders {
            count: 2_001,
            limit: 2_000
        })
    );
    let entry = InventoryEntry::witness_block(header_with_nonce(1).block_hash());
    let inventory = InventoryList::new(vec![entry; 50_001]);
    assert_eq!(
        inventory,
        Err(MessageError::TooManyInventoryEntries {
            count: 50_001,
            limit: 50_000
        })
    );
}

#[test]
fn breaking_too_many_headers_are_refused_before_reading_them() {
    let result = decode(MessageKind::Headers, count_only(2_001));
    assert_eq!(
        result,
        Err(MessageError::TooManyHeaders {
            count: 2_001,
            limit: MAX_HEADERS_PER_MESSAGE
        })
    );
}

/// Whatever the size of the count, the header after it is read where it starts.
#[test]
fn neutral_the_transaction_count_of_a_header_is_read_and_ignored() {
    let headers = [5, 6, 7].map(header_with_nonce);
    let transaction_counts: [&[u8]; 3] = [&[1], &[0xfd, 0x34, 0x12], &[0]];
    let mut payload = vec![3];
    for (header, transaction_count) in headers.iter().zip(transaction_counts) {
        header.encode_into(&mut payload);
        payload.extend_from_slice(transaction_count);
    }

    let result = decode(MessageKind::Headers, payload);

    let expected = HeadersMessage::new(headers.to_vec()).unwrap();
    assert_eq!(result, Ok(NetworkMessage::Headers(expected)));
}

/// Ignored, it is a count all the same: none is above 32 MiB.
#[test]
fn breaking_a_header_whose_transaction_count_is_no_count_is_refused() {
    let largest_count: u32 = 0x0200_0000;
    let headers_followed_by = |transaction_count: u32| {
        let mut payload = vec![1];
        header_with_nonce(5).encode_into(&mut payload);
        payload.push(0xfe);
        payload.extend_from_slice(&transaction_count.to_le_bytes());
        decode(MessageKind::Headers, payload)
    };

    assert!(headers_followed_by(largest_count).is_ok());
    let Err(MessageError::Decode(decode_error)) = headers_followed_by(largest_count + 1) else {
        panic!("a count above the largest must not decode");
    };

    assert_eq!(
        decode_error.kind,
        DecodeErrorKind::SizeOrCountAboveLimit {
            value: u64::from(largest_count) + 1,
            limit: u64::from(largest_count)
        }
    );
}

#[test]
fn breaking_a_header_whose_transaction_count_is_cut_is_refused() {
    let mut payload = vec![1];
    header_with_nonce(5).encode_into(&mut payload);
    payload.extend_from_slice(&[0xfd, 0x34]);

    let Err(MessageError::Decode(decode_error)) = decode(MessageKind::Headers, payload) else {
        panic!("a count of one byte out of two must not decode");
    };

    assert_eq!(
        decode_error.kind,
        DecodeErrorKind::UnexpectedEnd {
            needed_bytes: 2,
            available_bytes: 1
        }
    );
}

#[test]
fn breaking_a_truncated_ping_reports_where_it_ends() {
    let Err(MessageError::Decode(decode_error)) = decode(MessageKind::Ping, vec![1, 2, 3]) else {
        panic!("a three-byte ping must not decode");
    };
    assert_eq!(
        decode_error.kind,
        DecodeErrorKind::UnexpectedEnd {
            needed_bytes: 8,
            available_bytes: 3
        }
    );
    assert_eq!(decode_error.position_bytes, 0);
}

#[test]
fn breaking_a_non_canonical_count_is_refused() {
    let Err(MessageError::Decode(decode_error)) =
        decode(MessageKind::Headers, vec![0xfd, 0x01, 0x00])
    else {
        panic!("a non-canonical count must not decode");
    };
    assert_eq!(
        decode_error.kind,
        DecodeErrorKind::NonCanonicalCompactSize { value: 1 }
    );
}

#[test]
fn breaking_limits_of_user_agent_locator_and_inventory_are_refused() {
    let long_user_agent = UserAgent::new(vec![b'a'; MAX_USER_AGENT_BYTES + 1]);
    assert_eq!(
        long_user_agent,
        Err(MessageError::UserAgentTooLong {
            length_bytes: 257,
            limit_bytes: MAX_USER_AGENT_BYTES
        })
    );
    let mut getheaders_payload = 70_016_i32.to_le_bytes().to_vec();
    getheaders_payload.push(102);
    assert_eq!(
        decode(MessageKind::GetHeaders, getheaders_payload),
        Err(MessageError::TooManyLocatorHashes {
            count: 102,
            limit: MAX_LOCATOR_HASHES
        })
    );
    assert_eq!(
        decode(MessageKind::GetData, count_only(50_001)),
        Err(MessageError::TooManyInventoryEntries {
            count: 50_001,
            limit: MAX_INVENTORY_ENTRIES
        })
    );
}

#[test]
fn breaking_a_user_agent_above_the_limit_in_a_version_payload_is_refused() {
    let mut payload = version_payload_before_user_agent(&sample_version());
    payload.extend_from_slice(&[0xfd, 0x01, 0x01]);
    payload.extend(vec![b'a'; 257]);
    assert_eq!(
        decode(MessageKind::Version, payload),
        Err(MessageError::UserAgentTooLong {
            length_bytes: 257,
            limit_bytes: MAX_USER_AGENT_BYTES
        })
    );
}

/// Protocol version, services, time and the receiver's address.
const VERSION_BYTES_UP_TO_THE_RECEIVER: usize = 4 + 8 + 8 + 26;
/// The same, then the sender's address and the nonce.
const VERSION_BYTES_UP_TO_THE_NONCE: usize = VERSION_BYTES_UP_TO_THE_RECEIVER + 26 + 8;
/// What follows the user agent: the start height and the relay flag.
const VERSION_BYTES_AFTER_THE_USER_AGENT: usize = 4 + RELAY_FIELD_BYTES;
/// The relay flag, the only field after the start height.
const RELAY_FIELD_BYTES: usize = 1;

/// The three places where nodes let the message stop before the start height.
#[test]
fn breaking_a_version_message_that_stops_before_the_start_height_is_refused() {
    let complete_payload = NetworkMessage::Version(sample_version()).encode_payload();
    let up_to_the_user_agent = complete_payload.len() - VERSION_BYTES_AFTER_THE_USER_AGENT;

    for kept_bytes in [
        VERSION_BYTES_UP_TO_THE_RECEIVER,
        VERSION_BYTES_UP_TO_THE_NONCE,
        up_to_the_user_agent,
    ] {
        let payload = complete_payload[..kept_bytes].to_vec();
        let Err(MessageError::Decode(error)) = decode(MessageKind::Version, payload) else {
            panic!("a version message of {kept_bytes} bytes was read");
        };

        assert_eq!(error.position_bytes, kept_bytes);
        let DecodeErrorKind::UnexpectedEnd {
            available_bytes, ..
        } = error.kind
        else {
            panic!("a version message of {kept_bytes} bytes gave {error}");
        };
        assert_eq!(available_bytes, 0);
    }
}

#[test]
fn breaking_a_version_message_cut_inside_the_start_height_is_refused() {
    let mut payload = NetworkMessage::Version(sample_version()).encode_payload();
    let missing_bytes = RELAY_FIELD_BYTES + 1;
    payload.truncate(payload.len() - missing_bytes);

    let Err(MessageError::Decode(error)) = decode(MessageKind::Version, payload) else {
        panic!("a version message without its start height was read");
    };

    assert_eq!(
        error.kind,
        DecodeErrorKind::UnexpectedEnd {
            needed_bytes: 4,
            available_bytes: 3
        }
    );
}

/// The payload of `version` up to its user agent: version, services, time, two
/// addresses of 26 bytes, nonce.
fn version_payload_before_user_agent(version: &VersionMessage) -> Vec<u8> {
    let payload = NetworkMessage::Version(version.clone()).encode_payload();
    let prefix_size_bytes = 4 + 8 + 8 + 26 + 26 + 8;
    payload[..prefix_size_bytes].to_vec()
}

#[test]
fn neutral_bytes_after_the_last_field_are_ignored() {
    let mut payload = 42_u64.to_le_bytes().to_vec();
    payload.extend_from_slice(b"future field");
    assert_eq!(
        decode(MessageKind::Ping, payload),
        Ok(NetworkMessage::Ping(PingNonce(42)))
    );
    let mut version_payload = NetworkMessage::Version(sample_version()).encode_payload();
    version_payload.extend_from_slice(&[9, 9, 9]);
    assert_eq!(
        decode(MessageKind::Version, version_payload),
        Ok(NetworkMessage::Version(sample_version()))
    );
}

#[test]
fn neutral_an_unknown_message_is_kept_as_received() {
    let unknown = MessageFrame {
        command: CommandName::from_text("addrv2").unwrap(),
        payload: vec![1, 2, 3],
    };
    let decoded = NetworkMessage::decode(&unknown).unwrap();
    assert_eq!(decoded, NetworkMessage::Unknown(unknown.clone()));
    assert_eq!(decoded.to_frame(), unknown);
    assert_eq!(decoded.kind(), None);
}

#[test]
fn neutral_a_version_without_relay_field_means_relay_wanted() {
    let mut version = sample_version();
    version.relay = RelayField::Absent;
    let payload = NetworkMessage::Version(version.clone()).encode_payload();
    let Ok(NetworkMessage::Version(decoded)) = decode(MessageKind::Version, payload) else {
        panic!("version without relay must decode");
    };
    assert_eq!(decoded.relay, RelayField::Absent);
    assert!(decoded.relay.wants_transactions());
    assert!(!RelayField::Present(0).wants_transactions());
    assert!(
        RelayField::Present(2).wants_transactions(),
        "nodes read any non-zero byte"
    );
}

fn arbitrary_header() -> impl Strategy<Value = BlockHeader> {
    (
        any::<i32>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(
            |(version, previous, merkle, time, bits, nonce)| BlockHeader {
                version,
                previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(previous)),
                merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(merkle)),
                time,
                bits,
                nonce,
            },
        )
}

fn arbitrary_message() -> impl Strategy<Value = NetworkMessage> {
    prop_oneof![
        any::<u64>().prop_map(|nonce| NetworkMessage::Ping(PingNonce(nonce))),
        any::<u64>().prop_map(|nonce| NetworkMessage::Pong(PingNonce(nonce))),
        Just(NetworkMessage::Verack),
        Just(NetworkMessage::SendHeaders),
        prop::collection::vec(arbitrary_header(), 0..50)
            .prop_map(|headers| { NetworkMessage::Headers(HeadersMessage::new(headers).unwrap()) }),
        (
            prop::collection::vec(any::<[u8; 32]>(), 0..=101),
            any::<[u8; 32]>()
        )
            .prop_map(|(hashes, stop)| {
                let locator = hashes
                    .into_iter()
                    .map(|bytes| BlockHash::from_hash(Hash256::from_bytes(bytes)))
                    .collect();
                NetworkMessage::GetHeaders(GetHeadersMessage {
                    locator_version: 70_016,
                    locator: BlockLocator::new(locator).unwrap(),
                    stop_hash: BlockHash::from_hash(Hash256::from_bytes(stop)),
                })
            }),
        prop::collection::vec(any::<[u8; 32]>(), 0..20).prop_map(|hashes| {
            let entries = hashes
                .into_iter()
                .map(|bytes| {
                    InventoryEntry::witness_block(BlockHash::from_hash(Hash256::from_bytes(bytes)))
                })
                .collect();
            NetworkMessage::GetData(InventoryList::new(entries).unwrap())
        }),
        (
            any::<u64>(),
            prop::collection::vec(any::<u8>(), 0..=256),
            any::<Option<u8>>()
        )
            .prop_map(|(nonce, user_agent, relay)| {
                let mut version = sample_version();
                version.nonce = nonce;
                version.user_agent = UserAgent::new(user_agent).unwrap();
                version.relay = relay.map_or(RelayField::Absent, RelayField::Present);
                NetworkMessage::Version(version)
            }),
    ]
}

proptest! {
    #[test]
    fn inverse_every_message_decodes_back_from_its_encoding(message in arbitrary_message()) {
        let frame = message.to_frame();
        let decoded = NetworkMessage::decode(&frame).unwrap();
        prop_assert_eq!(&decoded, &message);
        prop_assert_eq!(message.payload_size_bytes(), frame.payload.len());
        prop_assert_eq!(decoded.encode_payload(), frame.payload);
    }
}

/// The largest messages are encoded in the room reserved for them, never moved as they
/// grow: the payload's capacity is the one reserved, 9 bytes for its count at most.
#[test]
fn derived_the_largest_messages_are_encoded_in_one_allocation() {
    const HEADER_ENTRY_BYTES: usize = 81;
    const INVENTORY_ENTRY_BYTES: usize = 36;
    let headers = vec![header_with_nonce(1); MAX_HEADERS_PER_MESSAGE];
    let entry = InventoryEntry::witness_block(header_with_nonce(2).block_hash());
    let entries = vec![entry; MAX_INVENTORY_ENTRIES];

    let headers = NetworkMessage::Headers(HeadersMessage::new(headers).unwrap());
    let inventory = NetworkMessage::Inventory(InventoryList::new(entries).unwrap());

    let headers_capacity = headers.encode_payload().capacity();
    let inventory_capacity = inventory.encode_payload().capacity();
    assert!(headers_capacity <= MAX_HEADERS_PER_MESSAGE * HEADER_ENTRY_BYTES + 9);
    assert!(inventory_capacity <= MAX_INVENTORY_ENTRIES * INVENTORY_ENTRY_BYTES + 9);
}

/// A message framed already is given back as it is: the same bytes, at the same place.
#[test]
fn neutral_a_framed_message_is_framed_without_a_copy() {
    let payload = vec![7; 1_000];
    let payload_place = payload.as_ptr();
    let framed = frame(MessageKind::Block, payload);

    let given_back = NetworkMessage::Unknown(framed.clone()).into_frame();
    let moved = NetworkMessage::Unknown(MessageFrame {
        payload: framed.payload,
        ..given_back.clone()
    });

    assert_eq!(given_back.payload, [7; 1_000]);
    assert_eq!(moved.into_frame().payload.as_ptr(), payload_place);
}

#[test]
fn derived_every_kind_has_a_valid_name_that_maps_back_to_it() {
    for kind in MessageKind::ALL {
        let command = CommandName::from_text(kind.command_text()).unwrap();
        assert_eq!(command, kind.command());
        assert_eq!(MessageKind::from_command(&command), Some(kind));
    }
}

fn reference_address(address: &PeerAddress) -> ReferenceAddress {
    ReferenceAddress {
        services: ReferenceServices::from(address.services.bits()),
        address: address.ip_address.segments(),
        port: address.port,
    }
}

#[test]
fn derived_our_v1_bytes_equal_rust_bitcoin_for_version_ping_and_getheaders() {
    let version = sample_version();
    let reference_version = ReferenceVersion {
        version: 70_016,
        services: ReferenceServices::from(version.services.bits()),
        timestamp: version.timestamp_seconds,
        receiver: reference_address(&version.receiver),
        sender: reference_address(&version.sender),
        nonce: version.nonce,
        user_agent: "/Satoshi:32.1.0/".to_owned(),
        start_height: version.start_height,
        relay: true,
    };
    let locator_hash = BlockHash::from_hash(Hash256::from_bytes([8; 32]));
    let ours_and_reference = [
        (
            NetworkMessage::Version(version),
            ReferenceMessage::Version(reference_version),
        ),
        (
            NetworkMessage::Ping(PingNonce(77)),
            ReferenceMessage::Ping(77),
        ),
        (
            NetworkMessage::GetHeaders(GetHeadersMessage {
                locator_version: 70_016,
                locator: BlockLocator::new(vec![locator_hash]).unwrap(),
                stop_hash: BlockHash::default(),
            }),
            ReferenceMessage::GetHeaders(ReferenceGetHeaders {
                version: 70_016,
                locator_hashes: vec![bitcoin::BlockHash::from_byte_array([8; 32])],
                stop_hash: bitcoin::BlockHash::all_zeros(),
            }),
        ),
    ];
    for (ours, reference) in ours_and_reference {
        let our_bytes = encode_v1_message(Network::Regtest, &ours.to_frame()).unwrap();
        let reference_bytes = serialize(&RawNetworkMessage::new(Magic::REGTEST, reference));
        assert_eq!(our_bytes, reference_bytes, "{:?}", ours.kind());
    }
}

/// An inventory of a transaction, a block and a block with its witnesses.
fn sample_inventory() -> (InventoryList, Vec<ReferenceInventory>) {
    let hash = Hash256::from_bytes([9; 32]);
    let kinds = [
        InventoryKind::TRANSACTION,
        InventoryKind::BLOCK,
        InventoryKind::WITNESS_BLOCK,
    ];
    let entries = kinds.map(|kind| InventoryEntry { kind, hash }).to_vec();
    let block_hash = bitcoin::BlockHash::from_byte_array([9; 32]);
    let reference = vec![
        ReferenceInventory::Transaction(bitcoin::Txid::from_byte_array([9; 32])),
        ReferenceInventory::Block(block_hash),
        ReferenceInventory::WitnessBlock(block_hash),
    ];
    (InventoryList::new(entries).unwrap(), reference)
}

#[test]
fn derived_our_v1_bytes_equal_rust_bitcoin_for_announcements_and_inventories() {
    let locator_hash = BlockHash::from_hash(Hash256::from_bytes([8; 32]));
    let request = GetHeadersMessage {
        locator_version: 70_016,
        locator: BlockLocator::new(vec![locator_hash]).unwrap(),
        stop_hash: locator_hash,
    };
    let reference_hash = bitcoin::BlockHash::from_byte_array([8; 32]);
    let reference_request = ReferenceGetBlocks {
        version: 70_016,
        locator_hashes: vec![reference_hash],
        stop_hash: reference_hash,
    };
    let compact = SendCompactMessage {
        high_bandwidth_byte: 1,
        version: 2,
    };
    let reference_compact = ReferenceSendCompact {
        send_compact: true,
        version: 2,
    };
    let fee_filter = FeeFilterMessage {
        fee_rate_sats_per_kilo_vbyte: -1_000,
    };
    let (inventory, reference_inventory) = sample_inventory();
    let ours_and_reference = [
        (
            NetworkMessage::FeeFilter(fee_filter),
            ReferenceMessage::FeeFilter(-1_000),
        ),
        (
            NetworkMessage::SendCompact(compact),
            ReferenceMessage::SendCmpct(reference_compact),
        ),
        (
            NetworkMessage::GetBlocks(request),
            ReferenceMessage::GetBlocks(reference_request),
        ),
        (
            NetworkMessage::Inventory(inventory.clone()),
            ReferenceMessage::Inv(reference_inventory.clone()),
        ),
        (
            NetworkMessage::GetData(inventory.clone()),
            ReferenceMessage::GetData(reference_inventory.clone()),
        ),
        (
            NetworkMessage::NotFound(inventory),
            ReferenceMessage::NotFound(reference_inventory),
        ),
    ];
    for (ours, reference) in ours_and_reference {
        let our_frame = ours.to_frame();
        let our_bytes = encode_v1_message(Network::Regtest, &our_frame).unwrap();
        let reference_bytes = serialize(&RawNetworkMessage::new(Magic::REGTEST, reference));
        assert_eq!(our_bytes, reference_bytes, "{:?}", ours.kind());
        let kind_command = ours.kind().map(MessageKind::command);
        assert_eq!(kind_command, Some(our_frame.command));
        assert_eq!(ours.payload_size_bytes(), our_frame.payload.len());
        assert_eq!(NetworkMessage::decode(&our_frame).unwrap(), ours);
    }
}

/// A kind of object, or a service, that this version does not name is kept as it came.
#[test]
fn neutral_bits_without_a_name_are_kept() {
    assert_eq!(InventoryKind::from_bits(0xdead_beef).bits(), 0xdead_beef);
    assert_eq!(ServiceFlags::from_bits(1 << 40).bits(), 1 << 40);
}

/// Of two services asked for, one is not enough.
#[test]
fn breaking_a_peer_with_a_part_of_the_services_does_not_have_them_all() {
    let wanted = ServiceFlags::NETWORK.union(ServiceFlags::WITNESS);
    let more = wanted.union(ServiceFlags::P2P_V2);
    assert_eq!(wanted.union(ServiceFlags::WITNESS), wanted);

    assert!(more.contains(wanted));
    assert!(wanted.contains(wanted));
    assert!(!ServiceFlags::NETWORK.contains(wanted));
    assert!(ServiceFlags::NETWORK.contains(ServiceFlags::NONE));
}

/// What a peer calls itself is shown whatever its bytes are, and kept as it came.
#[test]
fn neutral_a_user_agent_that_is_no_text_is_still_shown() {
    let user_agent = UserAgent::new(vec![b'/', 0xff, b'/']).unwrap();

    assert_eq!(user_agent.as_bytes(), [b'/', 0xff, b'/']);
    assert_eq!(user_agent.to_display_text(), "/\u{fffd}/");
}

#[test]
fn inverse_the_headers_of_a_message_are_given_back() {
    let headers = vec![header_with_nonce(1), header_with_nonce(2)];
    let message = HeadersMessage::new(headers.clone()).unwrap();

    assert_eq!(message.into_headers(), headers);
}

/// A message without a name here says its size without being encoded.
#[test]
fn neutral_the_size_of_an_unknown_message_is_that_of_its_bytes() {
    let unknown = MessageFrame {
        command: CommandName::from_text("mystery").unwrap(),
        payload: vec![1; 300],
    };

    assert_eq!(NetworkMessage::Unknown(unknown).payload_size_bytes(), 300);
}

#[test]
fn derived_an_ipv6_address_is_written_as_it_is() {
    let ip_address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let address = PeerAddress::from_socket_address(
        SocketAddr::from((ip_address, 18_333)),
        ServiceFlags::WITNESS,
    );

    assert_eq!((address.ip_address, address.port), (ip_address, 18_333));
    assert_eq!(address.services, ServiceFlags::WITNESS);
}

#[test]
fn derived_mapped_ipv4_addresses_are_written_as_nodes_write_them() {
    let address = PeerAddress::from_socket_address(
        SocketAddr::from(([10, 0, 0, 1], 8_333)),
        ServiceFlags::NONE,
    );
    assert_eq!(
        address.ip_address,
        Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001)
    );
}

/// The bit of each service is the one that the other nodes read.
#[test]
fn derived_every_service_has_the_bit_of_the_reference() {
    for (ours, reference) in [
        (ServiceFlags::NONE, ReferenceServices::NONE),
        (ServiceFlags::NETWORK, ReferenceServices::NETWORK),
        (ServiceFlags::WITNESS, ReferenceServices::WITNESS),
        (
            ServiceFlags::COMPACT_FILTERS,
            ReferenceServices::COMPACT_FILTERS,
        ),
        (
            ServiceFlags::NETWORK_LIMITED,
            ReferenceServices::NETWORK_LIMITED,
        ),
        (ServiceFlags::P2P_V2, ReferenceServices::P2P_V2),
    ] {
        assert_eq!(ours.bits(), reference.to_u64(), "{reference}");
    }
}

#[test]
fn passing_the_longest_user_agent_nodes_accept_is_read() {
    let mut version = sample_version();
    version.user_agent = UserAgent::new(vec![b'a'; MAX_USER_AGENT_BYTES]).unwrap();
    let message = NetworkMessage::Version(version);
    assert_eq!(NetworkMessage::decode(&message.to_frame()), Ok(message));
}

/// The name that a stranger gives itself is printed on the screen of whoever follows its node: it clears no screen, writes no
/// title, and starts no line that looks like another one.
#[test]
fn breaking_a_user_agent_for_display_holds_no_command_for_the_screen() {
    let hostile = UserAgent::new(b"/node:30.0/\x1b[2J\x1b]0;owned\x07\r\nheight 900000".to_vec());

    let shown = hostile.unwrap().to_display_text();

    assert_eq!(
        shown,
        "/node:30.0/\u{fffd}[2J\u{fffd}]0;owned\u{fffd}\u{fffd}\u{fffd}height 900000"
    );
}
