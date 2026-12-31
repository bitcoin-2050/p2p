// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The addresses that nodes check their `addr` and `addrv2` messages against (`tests/data/encoded_addresses.json` and
//! `tests/data/gossiped_addresses.json`): every row is played, and counted.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::net::{IpAddr, Ipv6Addr};

use bitcoin2050_p2p::message::ServiceFlags;
use bitcoin2050_p2p::message::addresses::{
    AddressEncoding, AddressMessage, AddressMessageError, BIP155_CJDNS, BIP155_I2P, BIP155_IPV4,
    BIP155_IPV6, BIP155_TORV3, GossipedAddress, NetworkAddress,
};
use bitcoin2050_primitives::DecodeErrorKind;
use serde_json::Value;

const WRITTEN_COUNT: usize = 5;
/// Those of the Internet: this crate gives the bytes of the others as they are.
const WRITTEN_INTERNET_COUNT: usize = 2;
const READ_COUNT: usize = 20;
const REFUSED_COUNT: usize = 8;
const PORT: u16 = 8_333;
const PORT_SIZE_BYTES: usize = 2;

fn table(json_text: &str) -> Value {
    serde_json::from_str(json_text).unwrap()
}

fn rows(list: &Value, expected_count: usize) -> &[Value] {
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), expected_count);
    rows
}

fn bytes(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in value.as_str().unwrap().as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}

fn encoded_addresses() -> Value {
    table(include_str!("data/encoded_addresses.json"))
}

fn at_no_time(address: NetworkAddress) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 0,
        services: ServiceFlags::from_bits(0),
        address,
        port: PORT,
    }
}

#[test]
fn passing_every_known_address_of_the_internet_is_written_as_its_bytes() {
    let tables = encoded_addresses();
    for (name, encoding, size_before_address) in [
        ("v1", AddressEncoding::Addr, 1 + 4 + 8),
        ("v2", AddressEncoding::AddrV2, 1 + 4 + 1),
    ] {
        let mut played = 0;
        for row in rows(&tables[name], WRITTEN_COUNT) {
            let address = match row[1].as_str().unwrap().parse() {
                Ok(IpAddr::V4(ipv4_address)) => NetworkAddress::Ipv4(ipv4_address),
                Ok(IpAddr::V6(ipv6_address)) => NetworkAddress::Ipv6(ipv6_address),
                Err(_) => continue,
            };
            let message = AddressMessage::new(encoding, vec![at_no_time(address)]).unwrap();
            let payload = message.encode();
            let address_bytes = &payload[size_before_address..payload.len() - PORT_SIZE_BYTES];
            assert_eq!(address_bytes, bytes(&row[2]), "{row}");
            played += 1;
        }
        assert_eq!(played, WRITTEN_INTERNET_COUNT, "{name}");
    }
}

/// A message of `addrv2` whose only address is the bytes of a row; the port comes after them when they are whole.
fn message_around(encoded: &[u8]) -> Vec<u8> {
    let mut payload = vec![1, 0, 0, 0, 0, 0];
    payload.extend_from_slice(encoded);
    payload
}

/// What the message of a refusal says, from the refusal itself.
fn told_of(refusal: AddressMessageError) -> String {
    match refusal {
        AddressMessageError::Decode(error) => {
            assert!(matches!(error.kind, DecodeErrorKind::UnexpectedEnd { .. }));
            "end of data".to_owned()
        }
        AddressMessageError::AddressTooLong {
            length_bytes,
            limit_bytes,
        } => format!("Address too long: {length_bytes} > {limit_bytes}"),
        AddressMessageError::WrongAddressLength {
            network_id,
            length_bytes,
            expected_bytes,
        } => {
            let network = match network_id {
                BIP155_IPV4 => "IPv4",
                BIP155_IPV6 => "IPv6",
                BIP155_TORV3 => "TORv3",
                BIP155_I2P => "I2P",
                BIP155_CJDNS => "CJDNS",
                other => panic!("no length is asked of the network {other}"),
            };
            format!(
                "BIP155 {network} address with length {length_bytes} (should be {expected_bytes})"
            )
        }
        other @ (AddressMessageError::TooManyAddresses { .. }
        | AddressMessageError::NotEncodableInAddr) => {
            panic!("not about one address: {other:?}")
        }
    }
}

#[test]
fn breaking_every_known_wrong_address_is_refused_for_its_reason() {
    let tables = encoded_addresses();
    let mut refused = 0;
    for row in rows(&tables["read"], READ_COUNT) {
        let Some(reason) = row["refused_for"].as_str() else {
            continue;
        };
        let payload = message_around(&bytes(&row["encoded"]));
        let refusal = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap_err();
        assert_eq!(told_of(refusal), reason, "{row}");
        refused += 1;
    }
    assert_eq!(refused, REFUSED_COUNT);
}

/// The address of IPv4, IPv6 or CJDNS as a text; the others are shown by the program that dials them.
fn shown(address: &NetworkAddress) -> Option<String> {
    match address {
        NetworkAddress::Ipv4(ipv4_address) => Some(ipv4_address.to_string()),
        NetworkAddress::Ipv6(ipv6_address) => Some(ipv6_address.to_string()),
        NetworkAddress::Other {
            network_id: BIP155_CJDNS,
            address_bytes,
        } => {
            let octets: [u8; 16] = address_bytes.as_slice().try_into().unwrap();
            Some(Ipv6Addr::from(octets).to_string())
        }
        NetworkAddress::Other { .. } => None,
    }
}

#[test]
fn inverse_every_known_address_is_read_and_written_back_whatever_its_network() {
    let tables = encoded_addresses();
    let mut read_count = 0;
    for row in rows(&tables["read"], READ_COUNT) {
        if row["refused_for"].is_string() {
            continue;
        }
        let mut payload = message_around(&bytes(&row["encoded"]));
        payload.extend_from_slice(&PORT.to_be_bytes());
        let message = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap();
        assert_eq!(message.encode(), payload, "{row}");
        let [gossiped] = message.addresses() else {
            panic!("one address was written: {row}");
        };
        let is_valid = row["is_valid"] == true;
        if let (true, Some(text)) = (is_valid, shown(&gossiped.address)) {
            assert_eq!(text, row["shown"].as_str().unwrap());
        }
        read_count += 1;
    }
    assert_eq!(read_count, READ_COUNT - REFUSED_COUNT);
}

/// The three addresses of the two messages: `::1` at three times, with three sets of services and three ports.
fn gossiped_addresses() -> Vec<GossipedAddress> {
    let of_one = |time_seconds, services, port| GossipedAddress {
        time_seconds,
        services: ServiceFlags::from_bits(services),
        address: NetworkAddress::Ipv6(Ipv6Addr::LOCALHOST),
        port,
    };
    vec![
        of_one(0x4966_bc61, 0, 0),
        of_one(0x8376_6279, 1, 0x00f1),
        of_one(u32::MAX, 0x0448, 0xf1f2),
    ]
}

#[test]
fn inverse_the_known_messages_hold_their_addresses_and_are_written_from_them() {
    let messages = table(include_str!("data/gossiped_addresses.json"));
    for (name, encoding) in [
        ("addr", AddressEncoding::Addr),
        ("addrv2", AddressEncoding::AddrV2),
    ] {
        let payload = bytes(&messages[name]);
        let read = AddressMessage::decode(encoding, &payload).unwrap();
        assert_eq!(read.addresses(), gossiped_addresses(), "{name}");
        let written = AddressMessage::new(encoding, gossiped_addresses()).unwrap();
        assert_eq!(written.encode(), payload, "{name}");
    }
}
