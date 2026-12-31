// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The `addr` and `addrv2` messages: the addresses of other nodes that a peer gossips, decoded as
//! untrusted data and encoded back exactly.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use bitcoin2050_primitives::{ByteReader, ByteSink, DecodeError, write_compact_size};

use super::{MessageFrame, ServiceFlags};

/// The type name of an `addr` message.
pub const ADDR_COMMAND: &str = "addr";
/// The type name of an `addrv2` message (BIP155).
pub const ADDRV2_COMMAND: &str = "addrv2";
/// The type name of a `getaddr` message: no payload, asks the peer for addresses.
pub const GETADDR_COMMAND: &str = "getaddr";

/// The most addresses one message may carry: nodes punish a peer that announces more.
pub const MAX_ADDRESSES_PER_MESSAGE: usize = 1_000;

/// The longest address an `addrv2` entry may carry, in bytes.
pub const MAX_ADDRV2_ADDRESS_BYTES: usize = 512;

/// The number of a network in BIP155: IPv4.
pub const BIP155_IPV4: u8 = 1;
/// IPv6.
pub const BIP155_IPV6: u8 = 2;
/// The onion services of Tor, version 3: the 32 bytes of their public key.
pub const BIP155_TORV3: u8 = 4;
/// I2P.
pub const BIP155_I2P: u8 = 5;
/// CJDNS.
pub const BIP155_CJDNS: u8 = 6;
const IPV4_ADDRESS_BYTES: usize = 4;
const IPV6_ADDRESS_BYTES: usize = 16;
const TORV3_ADDRESS_BYTES: usize = 32;
const I2P_ADDRESS_BYTES: usize = 32;
const CJDNS_ADDRESS_BYTES: usize = 16;

/// An `addr` entry: time, services, IPv6 address and port.
const ADDR_ENTRY_BYTES: usize = 4 + 8 + IPV6_ADDRESS_BYTES + 2;
/// The smallest `addrv2` entry: time, one-byte services, network, one-byte length, no address byte,
/// port.
const SMALLEST_ADDRV2_ENTRY_BYTES: usize = 4 + 1 + 1 + 1 + 2;

/// Which of the two messages carries the addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressEncoding {
    /// `addr`: IPv4 and IPv6 only.
    Addr,
    /// `addrv2` (BIP155): any network.
    AddrV2,
}

impl AddressEncoding {
    /// Both encodings.
    pub const ALL: [AddressEncoding; 2] = [AddressEncoding::Addr, AddressEncoding::AddrV2];

    /// The message type name.
    #[must_use]
    pub const fn command_text(self) -> &'static str {
        match self {
            AddressEncoding::Addr => ADDR_COMMAND,
            AddressEncoding::AddrV2 => ADDRV2_COMMAND,
        }
    }

    /// The encoding a message type name stands for, if it carries addresses.
    #[must_use]
    pub fn from_command_text(command_text: &str) -> Option<AddressEncoding> {
        AddressEncoding::ALL
            .into_iter()
            .find(|encoding| encoding.command_text() == command_text)
    }

    /// The smallest entry of this encoding, to bound what a short payload reserves.
    const fn smallest_entry_bytes(self) -> usize {
        match self {
            AddressEncoding::Addr => ADDR_ENTRY_BYTES,
            AddressEncoding::AddrV2 => SMALLEST_ADDRV2_ENTRY_BYTES,
        }
    }
}

/// The address of a gossiped node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NetworkAddress {
    /// IPv4 (`addr` maps it into IPv6 on the wire).
    Ipv4(Ipv4Addr),
    /// IPv6.
    Ipv6(Ipv6Addr),
    /// Another network of BIP155 (Tor v3, I2P, CJDNS, or one added later): kept as received so that
    /// it encodes back.
    Other {
        /// Its number, [`BIP155_TORV3`] for instance.
        network_id: u8,
        /// The address bytes, at most [`MAX_ADDRV2_ADDRESS_BYTES`].
        address_bytes: Vec<u8>,
    },
}

/// One gossiped address, with what the peer says of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GossipedAddress {
    /// When the node was last seen, in seconds since the Unix epoch, as the peer claims.
    pub time_seconds: u32,
    /// The services the node is said to offer.
    pub services: ServiceFlags,
    /// Where it is.
    pub address: NetworkAddress,
    /// The port it listens on.
    pub port: u16,
}

/// Why an `addr` or `addrv2` payload is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressMessageError {
    /// The bytes end early or a `CompactSize` is not canonical.
    Decode(DecodeError),
    /// More addresses than nodes accept in one message: a misbehaviour.
    TooManyAddresses {
        /// The count announced.
        count: usize,
        /// How many are allowed.
        limit: usize,
    },
    /// An `addrv2` address longer than nodes read.
    AddressTooLong {
        /// The length announced.
        length_bytes: usize,
        /// The longest allowed.
        limit_bytes: usize,
    },
    /// An `addrv2` address of a known network with another length than that network's.
    WrongAddressLength {
        /// The BIP155 network identifier.
        network_id: u8,
        /// The length announced.
        length_bytes: usize,
        /// The length of that network's addresses.
        expected_bytes: usize,
    },
    /// An address `addr` cannot carry (only IPv4 and IPv6 fit): a fault of the caller.
    NotEncodableInAddr,
}

impl AddressMessageError {
    /// Whether the peer is punished for it; a message that only fails to decode is dropped.
    #[must_use]
    pub const fn is_misbehaviour(&self) -> bool {
        match self {
            AddressMessageError::TooManyAddresses { .. } => true,
            AddressMessageError::Decode(_)
            | AddressMessageError::AddressTooLong { .. }
            | AddressMessageError::WrongAddressLength { .. }
            | AddressMessageError::NotEncodableInAddr => false,
        }
    }
}

impl fmt::Display for AddressMessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressMessageError::Decode(decode_error) => write!(formatter, "{decode_error}"),
            AddressMessageError::TooManyAddresses { count, limit } => {
                write!(
                    formatter,
                    "{count} addresses in one message, more than {limit}"
                )
            }
            AddressMessageError::AddressTooLong {
                length_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "address of {length_bytes} bytes, longer than {limit_bytes}"
            ),
            AddressMessageError::WrongAddressLength {
                network_id,
                length_bytes,
                expected_bytes,
            } => write!(
                formatter,
                "address of network {network_id} has {length_bytes} bytes, not {expected_bytes}"
            ),
            AddressMessageError::NotEncodableInAddr => {
                formatter.write_str("only IPv4 and IPv6 addresses fit in `addr`")
            }
        }
    }
}

impl std::error::Error for AddressMessageError {}

impl From<DecodeError> for AddressMessageError {
    fn from(decode_error: DecodeError) -> AddressMessageError {
        AddressMessageError::Decode(decode_error)
    }
}

/// The addresses of one `addr` or `addrv2` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressMessage {
    encoding: AddressEncoding,
    addresses: Vec<GossipedAddress>,
}

impl GossipedAddress {
    /// The address to call, when it is of IPv4 or IPv6; `None` for another network, which needs a program of its own.
    #[must_use]
    pub fn socket_address(&self) -> Option<SocketAddr> {
        match self.address {
            NetworkAddress::Ipv4(address) => Some((address, self.port).into()),
            NetworkAddress::Ipv6(address) => Some((address, self.port).into()),
            NetworkAddress::Other { .. } => None,
        }
    }
}

impl AddressMessage {
    /// The addresses that `frame` carries; `None` when it is neither `addr` nor `addrv2`.
    ///
    /// # Errors
    ///
    /// Those of [`AddressMessage::decode`].
    pub fn of_frame(frame: &MessageFrame) -> Result<Option<AddressMessage>, AddressMessageError> {
        let Some(encoding) = AddressEncoding::from_command_text(frame.command.as_text()) else {
            return Ok(None);
        };
        AddressMessage::decode(encoding, &frame.payload).map(Some)
    }

    /// A message of `addresses` in `encoding`, which the peer reads back the same. An address of IPv4 or IPv6 given as
    /// [`NetworkAddress::Other`] becomes the [`NetworkAddress::Ipv4`] or [`NetworkAddress::Ipv6`] that it is.
    ///
    /// # Errors
    ///
    /// [`AddressMessageError::TooManyAddresses`] above the limit,
    /// [`AddressMessageError::NotEncodableInAddr`] for another network than IPv4 or IPv6 in `addr`,
    /// [`AddressMessageError::AddressTooLong`] for an `addrv2` address longer than nodes read,
    /// [`AddressMessageError::WrongAddressLength`] for one that has not the length of its network.
    pub fn new(
        encoding: AddressEncoding,
        mut addresses: Vec<GossipedAddress>,
    ) -> Result<AddressMessage, AddressMessageError> {
        check_address_count(addresses.len())?;
        for gossiped in &mut addresses {
            if let Some(read_back) = named_otherwise_by_the_decoder(encoding, &gossiped.address)? {
                gossiped.address = read_back;
            }
        }
        Ok(AddressMessage {
            encoding,
            addresses,
        })
    }

    /// Decodes a payload of `encoding`; bytes after the last address are ignored.
    ///
    /// # Errors
    ///
    /// The first [`AddressMessageError`] met; the count is checked before anything is reserved for
    /// it.
    pub fn decode(
        encoding: AddressEncoding,
        payload: &[u8],
    ) -> Result<AddressMessage, AddressMessageError> {
        let mut reader = ByteReader::new(payload);
        let count = reader.read_size_or_count()?;
        check_address_count(count)?;
        let fitting_in_the_input = reader
            .unread_byte_count()
            .checked_div(encoding.smallest_entry_bytes())
            .unwrap_or(0);
        let mut addresses = Vec::with_capacity(count.min(fitting_in_the_input));
        for _ in 0..count {
            addresses.push(decode_entry(encoding, &mut reader)?);
        }
        Ok(AddressMessage {
            encoding,
            addresses,
        })
    }

    /// Whether `payload` holds every address that it announces, however many; nothing is kept of them.
    ///
    /// Nodes read a list whole before they count it: they leave the peer that sent one too long, and ignore one that is cut short,
    /// whatever it announces. Asked after [`AddressMessageError::TooManyAddresses`], this tells the two apart.
    #[must_use]
    pub fn is_whole(encoding: AddressEncoding, payload: &[u8]) -> bool {
        let mut reader = ByteReader::new(payload);
        let Ok(count) = reader.read_size_or_count() else {
            return false;
        };
        (0..count).all(|_| decode_entry(encoding, &mut reader).is_ok())
    }

    /// Which of the two messages it is.
    #[must_use]
    pub fn encoding(&self) -> AddressEncoding {
        self.encoding
    }

    /// The addresses, in the order received.
    #[must_use]
    pub fn addresses(&self) -> &[GossipedAddress] {
        &self.addresses
    }

    /// The addresses, taken.
    #[must_use]
    pub fn into_addresses(self) -> Vec<GossipedAddress> {
        self.addresses
    }

    /// The payload, exactly as it was decoded up to its last address.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        let count = u64::try_from(self.addresses.len()).unwrap_or(u64::MAX);
        write_compact_size(&mut payload, count);
        for gossiped in &self.addresses {
            match self.encoding {
                AddressEncoding::Addr => encode_addr_entry(&mut payload, gossiped),
                AddressEncoding::AddrV2 => encode_addrv2_entry(&mut payload, gossiped),
            }
        }
        payload
    }
}

fn decode_entry(
    encoding: AddressEncoding,
    reader: &mut ByteReader<'_>,
) -> Result<GossipedAddress, AddressMessageError> {
    match encoding {
        AddressEncoding::Addr => decode_addr_entry(reader),
        AddressEncoding::AddrV2 => decode_addrv2_entry(reader),
    }
}

fn check_address_count(count: usize) -> Result<(), AddressMessageError> {
    if count > MAX_ADDRESSES_PER_MESSAGE {
        return Err(AddressMessageError::TooManyAddresses {
            count,
            limit: MAX_ADDRESSES_PER_MESSAGE,
        });
    }
    Ok(())
}

/// The address that the decoder gives for the bytes of `address` in `encoding`, when it names it otherwise.
///
/// # Errors
///
/// An address that the decoder would refuse, or that has no place in `encoding`.
fn named_otherwise_by_the_decoder(
    encoding: AddressEncoding,
    address: &NetworkAddress,
) -> Result<Option<NetworkAddress>, AddressMessageError> {
    match address {
        NetworkAddress::Ipv4(_) => Ok(None),
        NetworkAddress::Ipv6(ipv6_address) => {
            let ipv4_inside = ipv6_address.to_ipv4_mapped().map(NetworkAddress::Ipv4);
            Ok(ipv4_inside.filter(|_| encoding == AddressEncoding::Addr))
        }
        NetworkAddress::Other {
            network_id,
            address_bytes,
        } => {
            let is_in_addr = matches!(*network_id, BIP155_IPV4 | BIP155_IPV6);
            if encoding == AddressEncoding::Addr && !is_in_addr {
                return Err(AddressMessageError::NotEncodableInAddr);
            }
            check_address_length(*network_id, address_bytes.len())?;
            let read_back = address_of_network(*network_id, address_bytes)?;
            Ok(Some(read_back))
        }
    }
}

fn decode_addr_entry(reader: &mut ByteReader<'_>) -> Result<GossipedAddress, AddressMessageError> {
    let time_seconds = reader.read_u32_le()?;
    let services = ServiceFlags::from_bits(reader.read_u64_le()?);
    let ipv6_address = Ipv6Addr::from(reader.read_array::<IPV6_ADDRESS_BYTES>()?);
    let address = match ipv6_address.to_ipv4_mapped() {
        Some(ipv4_address) => NetworkAddress::Ipv4(ipv4_address),
        None => NetworkAddress::Ipv6(ipv6_address),
    };
    let port = read_port(reader)?;
    Ok(GossipedAddress {
        time_seconds,
        services,
        address,
        port,
    })
}

fn decode_addrv2_entry(
    reader: &mut ByteReader<'_>,
) -> Result<GossipedAddress, AddressMessageError> {
    let time_seconds = reader.read_u32_le()?;
    let services = ServiceFlags::from_bits(reader.read_compact_size()?);
    let address = decode_addrv2_address(reader)?;
    let port = read_port(reader)?;
    Ok(GossipedAddress {
        time_seconds,
        services,
        address,
        port,
    })
}

/// A BIP155 address: network identifier, length, bytes.
fn decode_addrv2_address(
    reader: &mut ByteReader<'_>,
) -> Result<NetworkAddress, AddressMessageError> {
    let network_id = reader.read_u8()?;
    let length_bytes = reader.read_size_or_count()?;
    check_address_length(network_id, length_bytes)?;
    address_of_network(network_id, reader.read_bytes(length_bytes)?)
}

/// The length that BIP155 gives to the addresses of `network_id`, or at most what nodes read.
fn check_address_length(network_id: u8, length_bytes: usize) -> Result<(), AddressMessageError> {
    if length_bytes > MAX_ADDRV2_ADDRESS_BYTES {
        return Err(AddressMessageError::AddressTooLong {
            length_bytes,
            limit_bytes: MAX_ADDRV2_ADDRESS_BYTES,
        });
    }
    let required_bytes = required_address_bytes(network_id);
    if let Some(expected_bytes) = required_bytes
        && length_bytes != expected_bytes
    {
        return Err(AddressMessageError::WrongAddressLength {
            network_id,
            length_bytes,
            expected_bytes,
        });
    }
    Ok(())
}

/// The address of `network_id` that these bytes are.
fn address_of_network(
    network_id: u8,
    address_bytes: &[u8],
) -> Result<NetworkAddress, AddressMessageError> {
    let address = match network_id {
        BIP155_IPV4 => {
            NetworkAddress::Ipv4(Ipv4Addr::from(fixed_bytes(network_id, address_bytes)?))
        }
        BIP155_IPV6 => {
            NetworkAddress::Ipv6(Ipv6Addr::from(fixed_bytes(network_id, address_bytes)?))
        }
        _ => NetworkAddress::Other {
            network_id,
            address_bytes: address_bytes.to_vec(),
        },
    };
    Ok(address)
}

/// The size a known BIP155 network requires of its addresses; `None` for Tor v2 and unknown
/// networks, whose addresses nodes skip whatever their length.
const fn required_address_bytes(network_id: u8) -> Option<usize> {
    match network_id {
        BIP155_IPV4 => Some(IPV4_ADDRESS_BYTES),
        BIP155_IPV6 => Some(IPV6_ADDRESS_BYTES),
        BIP155_TORV3 => Some(TORV3_ADDRESS_BYTES),
        BIP155_I2P => Some(I2P_ADDRESS_BYTES),
        BIP155_CJDNS => Some(CJDNS_ADDRESS_BYTES),
        _ => None,
    }
}

/// The bytes of a fixed-size address, whose length was checked just before.
fn fixed_bytes<const SIZE: usize>(
    network_id: u8,
    address_bytes: &[u8],
) -> Result<[u8; SIZE], AddressMessageError> {
    <[u8; SIZE]>::try_from(address_bytes).map_err(|_| AddressMessageError::WrongAddressLength {
        network_id,
        length_bytes: address_bytes.len(),
        expected_bytes: SIZE,
    })
}

fn read_port(reader: &mut ByteReader<'_>) -> Result<u16, AddressMessageError> {
    let port_bytes = reader.read_array::<2>()?;
    Ok(u16::from_be_bytes(port_bytes))
}

fn encode_addr_entry(sink: &mut Vec<u8>, gossiped: &GossipedAddress) {
    sink.write_bytes(&gossiped.time_seconds.to_le_bytes());
    sink.write_bytes(&gossiped.services.bits().to_le_bytes());
    let ipv6_address = match &gossiped.address {
        NetworkAddress::Ipv4(ipv4_address) => ipv4_address.to_ipv6_mapped(),
        NetworkAddress::Ipv6(ipv6_address) => *ipv6_address,
        // `AddressMessage::new` and `decode` keep other networks out of `addr`.
        NetworkAddress::Other { .. } => Ipv6Addr::UNSPECIFIED,
    };
    sink.write_bytes(&ipv6_address.octets());
    sink.write_bytes(&gossiped.port.to_be_bytes());
}

fn encode_addrv2_entry(sink: &mut Vec<u8>, gossiped: &GossipedAddress) {
    sink.write_bytes(&gossiped.time_seconds.to_le_bytes());
    write_compact_size(sink, gossiped.services.bits());
    match &gossiped.address {
        NetworkAddress::Ipv4(ipv4_address) => {
            write_addrv2_address(sink, BIP155_IPV4, &ipv4_address.octets());
        }
        NetworkAddress::Ipv6(ipv6_address) => {
            write_addrv2_address(sink, BIP155_IPV6, &ipv6_address.octets());
        }
        NetworkAddress::Other {
            network_id,
            address_bytes,
        } => write_addrv2_address(sink, *network_id, address_bytes),
    }
    sink.write_bytes(&gossiped.port.to_be_bytes());
}

fn write_addrv2_address(sink: &mut Vec<u8>, network_id: u8, address_bytes: &[u8]) {
    sink.write_bytes(&[network_id]);
    let length_bytes = u64::try_from(address_bytes.len()).unwrap_or(u64::MAX);
    write_compact_size(sink, length_bytes);
    sink.write_bytes(address_bytes);
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::message::ServiceFlags;

    use super::{
        AddressEncoding, AddressMessage, AddressMessageError, GossipedAddress,
        MAX_ADDRESSES_PER_MESSAGE, MAX_ADDRV2_ADDRESS_BYTES, NetworkAddress,
    };

    /// The sizes of BIP155, written here from its table: a byte more or less is refused, for each network that it names.
    #[test]
    fn derived_each_network_of_bip155_has_its_size() {
        const IPV4: (u8, u8) = (1, 4);
        const IPV6: (u8, u8) = (2, 16);
        const TOR_V3: (u8, u8) = (4, 32);
        const I2P: (u8, u8) = (5, 32);
        const CJDNS: (u8, u8) = (6, 16);
        for (network_id, size_bytes) in [IPV4, IPV6, TOR_V3, I2P, CJDNS] {
            let payload_of = |length: u8| {
                let mut payload = vec![1, 0, 0, 0, 0, 9, network_id, length];
                payload.extend(vec![7; usize::from(length)]);
                payload.extend([0x20, 0x8d]);
                payload
            };
            let decode =
                |length| AddressMessage::decode(AddressEncoding::AddrV2, &payload_of(length));

            assert_eq!(decode(size_bytes).unwrap().encode(), payload_of(size_bytes));
            for length in [size_bytes - 1, size_bytes + 1] {
                let refusal = AddressMessageError::WrongAddressLength {
                    network_id,
                    length_bytes: length.into(),
                    expected_bytes: size_bytes.into(),
                };
                assert_eq!(decode(length), Err(refusal));
            }
        }
    }

    fn testnet4_node(address: NetworkAddress) -> GossipedAddress {
        GossipedAddress {
            time_seconds: 1_766_000_000,
            services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
            address,
            port: 48_333,
        }
    }

    fn ipv4_node() -> GossipedAddress {
        testnet4_node(NetworkAddress::Ipv4(Ipv4Addr::new(203, 0, 114, 7)))
    }

    fn ipv6_node() -> GossipedAddress {
        testnet4_node(NetworkAddress::Ipv6(Ipv6Addr::new(
            0x2a01, 0x4f8, 0, 0, 0, 0, 0, 0x10,
        )))
    }

    fn onion_node() -> GossipedAddress {
        testnet4_node(NetworkAddress::Other {
            network_id: 4,
            address_bytes: vec![0xab; 32],
        })
    }

    /// The `addr` payload of one entry, written field by field from the layout.
    fn handwritten_addr_payload() -> Vec<u8> {
        let mut payload = vec![1];
        payload.extend_from_slice(&1_766_000_000_u32.to_le_bytes());
        payload.extend_from_slice(&9_u64.to_le_bytes());
        payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 114, 7]);
        payload.extend_from_slice(&[0xbc, 0xcd]);
        payload
    }

    #[test]
    fn passing_an_addr_entry_written_by_hand_decodes_to_its_ipv4_node() {
        let message =
            AddressMessage::decode(AddressEncoding::Addr, &handwritten_addr_payload()).unwrap();

        assert_eq!(message.addresses(), &[ipv4_node()]);
    }

    #[test]
    fn passing_an_addrv2_message_of_three_networks_decodes_each() {
        let addresses = vec![ipv4_node(), ipv6_node(), onion_node()];
        let payload = AddressMessage::new(AddressEncoding::AddrV2, addresses.clone())
            .unwrap()
            .encode();

        let decoded = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap();

        assert_eq!(decoded.into_addresses(), addresses);
    }

    #[test]
    fn breaking_more_addresses_than_accepted_is_a_misbehaviour_refused_before_reading_them() {
        let mut payload = vec![0xfd];
        let count = u16::try_from(MAX_ADDRESSES_PER_MESSAGE + 1).unwrap();
        payload.extend_from_slice(&count.to_le_bytes());

        let refusal = AddressMessage::decode(AddressEncoding::Addr, &payload).unwrap_err();

        assert_eq!(
            refusal,
            AddressMessageError::TooManyAddresses {
                count: MAX_ADDRESSES_PER_MESSAGE + 1,
                limit: MAX_ADDRESSES_PER_MESSAGE
            }
        );
        assert!(refusal.is_misbehaviour());
    }

    #[test]
    fn inverse_a_list_too_long_is_whole_until_its_last_byte_is_missing() {
        let count = MAX_ADDRESSES_PER_MESSAGE + 1;
        for (encoding, address) in [
            (AddressEncoding::Addr, ipv4_node()),
            (AddressEncoding::AddrV2, onion_node()),
        ] {
            let one = AddressMessage::new(encoding, vec![address])
                .unwrap()
                .encode();
            let mut payload = vec![0xfd];
            payload.extend_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
            for _ in 0..count {
                payload.extend_from_slice(&one[1..]);
            }

            assert!(AddressMessage::is_whole(encoding, &payload));
            payload.pop();
            assert!(!AddressMessage::is_whole(encoding, &payload));
        }
    }

    #[test]
    fn breaking_an_ipv4_address_of_five_bytes_is_refused() {
        let mut payload = vec![1];
        payload.extend_from_slice(&0_u32.to_le_bytes());
        payload.extend_from_slice(&[9, 1, 5, 1, 2, 3, 4, 5, 0, 1]);

        let refusal = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap_err();

        assert_eq!(
            refusal,
            AddressMessageError::WrongAddressLength {
                network_id: 1,
                length_bytes: 5,
                expected_bytes: 4
            }
        );
        assert!(!refusal.is_misbehaviour());
    }

    #[test]
    fn breaking_an_address_longer_than_the_limit_is_refused_before_reading_it() {
        let mut payload = vec![1];
        payload.extend_from_slice(&0_u32.to_le_bytes());
        payload.extend_from_slice(&[9, 7, 0xfd]);
        let length = u16::try_from(MAX_ADDRV2_ADDRESS_BYTES + 1).unwrap();
        payload.extend_from_slice(&length.to_le_bytes());

        assert_eq!(
            AddressMessage::decode(AddressEncoding::AddrV2, &payload),
            Err(AddressMessageError::AddressTooLong {
                length_bytes: MAX_ADDRV2_ADDRESS_BYTES + 1,
                limit_bytes: MAX_ADDRV2_ADDRESS_BYTES
            })
        );
    }

    #[test]
    fn breaking_an_onion_address_cannot_be_put_in_addr() {
        assert_eq!(
            AddressMessage::new(AddressEncoding::Addr, vec![onion_node()]),
            Err(AddressMessageError::NotEncodableInAddr)
        );
    }

    #[test]
    fn breaking_a_truncated_entry_is_a_decode_error() {
        let mut payload = handwritten_addr_payload();
        payload.pop();

        assert!(matches!(
            AddressMessage::decode(AddressEncoding::Addr, &payload),
            Err(AddressMessageError::Decode(_))
        ));
    }

    #[test]
    fn neutral_bytes_after_the_last_address_are_ignored() {
        let mut payload = handwritten_addr_payload();
        payload.extend_from_slice(b"appended");

        let message = AddressMessage::decode(AddressEncoding::Addr, &payload).unwrap();

        assert_eq!(message.addresses(), &[ipv4_node()]);
    }

    #[test]
    fn neutral_an_unknown_network_of_any_length_is_kept_as_received() {
        let unknown = testnet4_node(NetworkAddress::Other {
            network_id: 42,
            address_bytes: vec![7; 3],
        });
        let payload = AddressMessage::new(AddressEncoding::AddrV2, vec![unknown.clone()])
            .unwrap()
            .encode();

        let decoded = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap();

        assert_eq!(decoded.addresses(), &[unknown]);
    }

    #[test]
    fn inverse_an_addr_payload_encodes_back_to_its_bytes() {
        let payload = handwritten_addr_payload();

        let message = AddressMessage::decode(AddressEncoding::Addr, &payload).unwrap();

        assert_eq!(message.encode(), payload);
    }

    #[test]
    fn inverse_an_ipv4_mapped_ipv6_address_in_addrv2_stays_ipv6_both_ways() {
        let mapped = testnet4_node(NetworkAddress::Ipv6(
            Ipv4Addr::new(203, 0, 114, 7).to_ipv6_mapped(),
        ));
        let payload = AddressMessage::new(AddressEncoding::AddrV2, vec![mapped.clone()])
            .unwrap()
            .encode();

        let decoded = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap();

        assert_eq!(decoded.addresses(), &[mapped]);
        assert_eq!(decoded.encode(), payload);
    }

    /// Every command name maps back to its encoding, and `getaddr` is none of them.
    #[test]
    fn derived_each_encoding_is_found_by_its_command_name() {
        for encoding in AddressEncoding::ALL {
            assert_eq!(
                AddressEncoding::from_command_text(encoding.command_text()),
                Some(encoding)
            );
        }
        assert_eq!(
            AddressEncoding::from_command_text(super::GETADDR_COMMAND),
            None
        );
    }
    /// An address that the decoder of a peer would refuse cannot be put in a message.
    #[test]
    fn breaking_an_address_that_nobody_would_read_is_refused() {
        let wrong_length =
            |network_id, length_bytes, expected_bytes| AddressMessageError::WrongAddressLength {
                network_id,
                length_bytes,
                expected_bytes,
            };
        let too_long = AddressMessageError::AddressTooLong {
            length_bytes: MAX_ADDRV2_ADDRESS_BYTES + 1,
            limit_bytes: MAX_ADDRV2_ADDRESS_BYTES,
        };
        let cases = [
            (4, 3, wrong_length(4, 3, 32)),
            (1, 16, wrong_length(1, 16, 4)),
            (42, MAX_ADDRV2_ADDRESS_BYTES + 1, too_long),
        ];
        for (network_id, size_bytes, refusal) in cases {
            let address = testnet4_node(NetworkAddress::Other {
                network_id,
                address_bytes: vec![7; size_bytes],
            });

            let message = AddressMessage::new(AddressEncoding::AddrV2, vec![address]);

            assert_eq!(message, Err(refusal), "network {network_id}");
        }
    }

    /// An IPv4 address given by the number of its network is the one that the decoder gives.
    #[test]
    fn inverse_an_address_named_by_its_number_reads_back_the_same() {
        let named_by_its_number = testnet4_node(NetworkAddress::Other {
            network_id: 1,
            address_bytes: vec![203, 0, 114, 7],
        });
        for encoding in AddressEncoding::ALL {
            let message = AddressMessage::new(encoding, vec![named_by_its_number.clone()]).unwrap();

            let read = AddressMessage::decode(encoding, &message.encode());

            assert_eq!(message.addresses(), &[ipv4_node()]);
            assert_eq!(read, Ok(message));
        }
    }
}
