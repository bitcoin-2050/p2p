// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The `version` message: who the peer is, what it serves, and what it wants.
//!
//! Layout, in the network's order: protocol version, services, time, the receiver's address
//! without time (services, 16-byte IPv6 address, big-endian port), the sender's address in the
//! same form, a nonce, the user agent, the start height, and the optional relay flag (BIP37).
//!
//! Nodes read some messages that stop before the start height, which this decoder refuses:
//! [`VersionMessage`] says which, and why.

#![warn(clippy::arithmetic_side_effects)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use bitcoin2050_primitives::{ByteReader, ByteSink, write_compact_size};

use super::MessageError;
use crate::constants::MAX_USER_AGENT_BYTES;

/// Size of an IPv6 address on the wire; IPv4 is sent mapped into IPv6.
const IP_ADDRESS_SIZE_BYTES: usize = 16;

/// The services a node announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ServiceFlags(u64);

impl ServiceFlags {
    /// No service: a client that serves nothing.
    pub const NONE: ServiceFlags = ServiceFlags(0);
    /// Serves the full block chain (`NODE_NETWORK`).
    pub const NETWORK: ServiceFlags = ServiceFlags(1);
    /// Serves blocks and transactions with witnesses (`NODE_WITNESS`, BIP144).
    pub const WITNESS: ServiceFlags = ServiceFlags(1 << 3);
    /// `NODE_COMPACT_FILTERS`: serves BIP157's basic block filters (BIP157, bit 6).
    pub const COMPACT_FILTERS: ServiceFlags = ServiceFlags(1 << 6);
    /// Serves the last 288 blocks (`NODE_NETWORK_LIMITED`, BIP159).
    pub const NETWORK_LIMITED: ServiceFlags = ServiceFlags(1 << 10);
    /// Accepts the v2 transport (`NODE_P2P_V2`, BIP324).
    pub const P2P_V2: ServiceFlags = ServiceFlags(1 << 11);

    /// Wraps the 64 bits received.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        ServiceFlags(bits)
    }

    /// The 64 bits, as sent.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Whether every flag of `other` is set here.
    #[must_use]
    pub const fn contains(self, other: ServiceFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// The flags of both.
    #[must_use]
    pub const fn union(self, other: ServiceFlags) -> Self {
        ServiceFlags(self.0 | other.0)
    }
}

/// An address without its time, as `version` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerAddress {
    /// The services this address is said to offer.
    pub services: ServiceFlags,
    /// The IPv6 address; IPv4 is mapped (`::ffff:a.b.c.d`).
    pub ip_address: Ipv6Addr,
    /// The port, sent big-endian.
    pub port: u16,
}

impl PeerAddress {
    /// The empty address nodes send for themselves: no service, `::`, port 0.
    pub const UNSPECIFIED: PeerAddress = PeerAddress {
        services: ServiceFlags::NONE,
        ip_address: Ipv6Addr::UNSPECIFIED,
        port: 0,
    };

    /// The address of a socket, IPv4 mapped into IPv6.
    #[must_use]
    pub fn from_socket_address(socket_address: SocketAddr, services: ServiceFlags) -> Self {
        let ip_address = match socket_address.ip() {
            IpAddr::V4(ipv4_address) => ipv4_address.to_ipv6_mapped(),
            IpAddr::V6(ipv6_address) => ipv6_address,
        };
        PeerAddress {
            services,
            ip_address,
            port: socket_address.port(),
        }
    }

    fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let services = ServiceFlags(reader.read_u64_le()?);
        let ip_bytes: [u8; IP_ADDRESS_SIZE_BYTES] = reader.read_array()?;
        let port_bytes: [u8; 2] = reader.read_array()?;
        Ok(PeerAddress {
            services,
            ip_address: Ipv6Addr::from(ip_bytes),
            port: u16::from_be_bytes(port_bytes),
        })
    }

    fn encode_into(&self, sink: &mut impl ByteSink) {
        sink.write_bytes(&self.services.0.to_le_bytes());
        sink.write_bytes(&self.ip_address.octets());
        sink.write_bytes(&self.port.to_be_bytes());
    }
}

/// The user agent ("subversion"), at most [`MAX_USER_AGENT_BYTES`] bytes, kept as received:
/// nodes sanitize it only for display.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserAgent(Vec<u8>);

impl UserAgent {
    /// A user agent of at most [`MAX_USER_AGENT_BYTES`] bytes.
    ///
    /// # Errors
    ///
    /// [`MessageError::UserAgentTooLong`] above the limit.
    pub fn new(bytes: Vec<u8>) -> Result<Self, MessageError> {
        if bytes.len() > MAX_USER_AGENT_BYTES {
            return Err(MessageError::UserAgentTooLong {
                length_bytes: bytes.len(),
                limit_bytes: MAX_USER_AGENT_BYTES,
            });
        }
        Ok(UserAgent(bytes))
    }

    /// The bytes, as received.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The text, for a screen or a log: a peer names itself as it likes, and could command a terminal. Whatever is not
    /// printable ASCII, which is all that the software of nodes uses, shows as `\u{fffd}`.
    #[must_use]
    pub fn to_display_text(&self) -> String {
        let text = String::from_utf8_lossy(&self.0);
        text.chars().map(as_shown).collect()
    }

    fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let length_bytes = reader.read_size_or_count()?;
        if length_bytes > MAX_USER_AGENT_BYTES {
            return Err(MessageError::UserAgentTooLong {
                length_bytes,
                limit_bytes: MAX_USER_AGENT_BYTES,
            });
        }
        let bytes = reader.read_bytes(length_bytes)?;
        Ok(UserAgent(bytes.to_vec()))
    }

    fn encode_into(&self, sink: &mut impl ByteSink) {
        // A length in memory always fits in a u64: no processor has more bits of address.
        let length = u64::try_from(self.0.len()).unwrap_or(u64::MAX);
        write_compact_size(sink, length);
        sink.write_bytes(&self.0);
    }
}

fn as_shown(character: char) -> char {
    let is_printable = character == ' ' || character.is_ascii_graphic();
    if is_printable {
        character
    } else {
        char::REPLACEMENT_CHARACTER
    }
}

/// The optional last field of `version` (BIP37): whether the peer wants transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayField {
    /// The message ends before the field: the peer wants transactions (BIP37).
    Absent,
    /// The byte as received. Nodes read any non-zero byte as "relay", so the byte is kept to
    /// re-encode exactly what was received.
    Present(u8),
}

impl RelayField {
    /// Whether the peer asks for transaction announcements.
    #[must_use]
    pub const fn wants_transactions(self) -> bool {
        match self {
            RelayField::Absent => true,
            RelayField::Present(byte) => byte != 0,
        }
    }
}

/// A decoded `version` message.
///
/// # Where this decoder departs from nodes
///
/// Nodes also read a message that stops after the receiver's address, the nonce or the
/// user agent, and leave the fields after it at their defaults. This decoder asks for every
/// field up to the start height, and refuses a shorter message with [`MessageError::Decode`].
/// No peer that nodes keep is lost: nodes disconnect a protocol older than 31800, and every
/// later one sends the start height.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VersionMessage {
    /// The highest protocol version the sender speaks.
    pub protocol_version: i32,
    /// The services the sender offers.
    pub services: ServiceFlags,
    /// The sender's clock, in seconds since the Unix epoch.
    pub timestamp_seconds: i64,
    /// The address the sender sees for the receiver.
    pub receiver: PeerAddress,
    /// The sender's own address; nodes send [`PeerAddress::UNSPECIFIED`].
    pub sender: PeerAddress,
    /// A random number that reveals a connection to oneself.
    pub nonce: u64,
    /// The sender's software and version.
    pub user_agent: UserAgent,
    /// The height of the sender's best chain.
    pub start_height: i32,
    /// Whether the sender wants transactions announced.
    pub relay: RelayField,
}

impl VersionMessage {
    pub(super) fn decode(reader: &mut ByteReader<'_>) -> Result<Self, MessageError> {
        let protocol_version = reader.read_i32_le()?;
        let services = ServiceFlags(reader.read_u64_le()?);
        let timestamp_seconds = reader.read_i64_le()?;
        let receiver = PeerAddress::decode(reader)?;
        let sender = PeerAddress::decode(reader)?;
        let nonce = reader.read_u64_le()?;
        let user_agent = UserAgent::decode(reader)?;
        let start_height = reader.read_i32_le()?;
        let relay = if reader.unread_byte_count() == 0 {
            RelayField::Absent
        } else {
            RelayField::Present(reader.read_u8()?)
        };
        Ok(VersionMessage {
            protocol_version,
            services,
            timestamp_seconds,
            receiver,
            sender,
            nonce,
            user_agent,
            start_height,
            relay,
        })
    }

    pub(super) fn encode_into(&self, sink: &mut impl ByteSink) {
        sink.write_bytes(&self.protocol_version.to_le_bytes());
        sink.write_bytes(&self.services.0.to_le_bytes());
        sink.write_bytes(&self.timestamp_seconds.to_le_bytes());
        self.receiver.encode_into(sink);
        self.sender.encode_into(sink);
        sink.write_bytes(&self.nonce.to_le_bytes());
        self.user_agent.encode_into(sink);
        sink.write_bytes(&self.start_height.to_le_bytes());
        match self.relay {
            RelayField::Absent => {}
            RelayField::Present(byte) => sink.write_bytes(&[byte]),
        }
    }
}
