// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Protocol constants, and the bounds the decoders derive from them.
//!
//! BIP324 is cited at `bitcoin/bips@01b72c1d` (`01b72c1d9261c9c8fef2708387824180c217ee4f`).
//!
//! Only the message size limit derives from consensus: no message can be larger than the
//! largest block. The other bounds are P2P limits nodes enforce on their peers; each is the
//! network's value, so that we never refuse what nodes send.

use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;

/// The protocol version we announce: the version of `wtxidrelay` (BIP339), which nodes of the
/// last three years share. The latest announce 70017, which only adds the `feature`
/// negotiation, not spoken here.
pub const PROTOCOL_VERSION: i32 = 70_016;

/// The oldest protocol version nodes keep a connection with.
pub const MIN_PEER_PROTOCOL_VERSION: i32 = 31_800;

/// The four bytes that start every v1 message and salt the v2 keys of a network.
pub const NETWORK_MAGIC_SIZE_BYTES: usize = 4;

/// A message type name ("command") is 12 ASCII bytes, padded with zeros.
pub const COMMAND_SIZE_BYTES: usize = 12;

/// The v1 checksum: the first four bytes of the payload's double SHA-256.
pub const CHECKSUM_SIZE_BYTES: usize = 4;

/// The v1 payload length field.
pub const PAYLOAD_LENGTH_SIZE_BYTES: usize = 4;

/// A v1 message header: magic, command, payload length and checksum.
pub const V1_HEADER_SIZE_BYTES: usize =
    NETWORK_MAGIC_SIZE_BYTES + COMMAND_SIZE_BYTES + PAYLOAD_LENGTH_SIZE_BYTES + CHECKSUM_SIZE_BYTES;

// The proof the cast below never truncates: the block weight limit fits in a `usize`.
const _: () = assert!(
    MAX_BLOCK_WEIGHT_UNITS <= usize::MAX as u64,
    "the block weight limit must fit in a usize"
);

/// The largest message payload accepted, in bytes, the limit of the network (4,000,000), which
/// is the block weight limit. A block's serialized size never exceeds its weight, since every
/// byte weighs at least one unit (BIP141), so the largest valid message, a block, always fits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion above proves the block weight limit fits in a usize"
)]
pub const MAX_MESSAGE_PAYLOAD_BYTES: usize = MAX_BLOCK_WEIGHT_UNITS as usize;

/// Payload memory reserved ahead of the bytes actually received. A peer that announces a
/// 4 MB message and sends nothing more costs us this much, not 4 MB.
pub const PAYLOAD_RESERVE_STEP_BYTES: usize = 256 * 1024;

/// The most headers one `headers` message may carry; nodes send exactly this many while more
/// follow.
pub const MAX_HEADERS_PER_MESSAGE: usize = 2_000;

/// The most hashes a block locator may hold: nodes disconnect a peer whose `getheaders` locator
/// is longer.
pub const MAX_LOCATOR_HASHES: usize = 101;

/// The most entries of an inventory list (`getdata`, `inv`).
pub const MAX_INVENTORY_ENTRIES: usize = 50_000;

/// The longest user agent nodes read from a `version` message.
pub const MAX_USER_AGENT_BYTES: usize = 256;

/// Size of an `ElligatorSwift` public key encoding (BIP324).
pub const ELLSWIFT_ENCODING_SIZE_BYTES: usize = 64;

/// The most garbage a v2 peer may send after its key (BIP324: `garbage_len < 4096`).
pub const MAX_GARBAGE_BYTES: usize = 4_095;

/// The garbage terminator that ends the garbage (BIP324).
pub(crate) const GARBAGE_TERMINATOR_SIZE_BYTES: usize = 16;

/// The bytes a v2 responder reads before it knows whether the peer speaks v1: the
/// network magic and `version` padded to 12 bytes.
pub(crate) const V1_PREFIX_SIZE_BYTES: usize = NETWORK_MAGIC_SIZE_BYTES + COMMAND_SIZE_BYTES;

/// The encrypted length field of a v2 packet (BIP324 `LENGTH_FIELD_LEN`).
pub(crate) const V2_LENGTH_FIELD_SIZE_BYTES: usize = 3;

/// The encrypted header byte of a v2 packet (BIP324 `HEADER_LEN`).
pub(crate) const V2_PACKET_HEADER_SIZE_BYTES: usize = 1;

/// The Poly1305 tag that ends every v2 packet (BIP324 `CHACHA20POLY1305_EXPANSION`).
pub(crate) const AEAD_TAG_SIZE_BYTES: usize = 16;

/// The header bit that marks a decoy packet, to be ignored (BIP324 `IGNORE_BIT_POS`).
pub(crate) const V2_IGNORE_BIT: u8 = 1 << 7;

/// Packets (or length chunks) encrypted with one key before it is replaced (BIP324
/// `REKEY_INTERVAL`).
pub(crate) const REKEY_INTERVAL: u64 = 224;

/// The largest contents a v2 packet can describe: its length field has 24 bits (BIP324,
/// `v2_enc_packet`).
pub(crate) const MAX_V2_CONTENTS_FIELD_BYTES: usize = (1 << (8 * V2_LENGTH_FIELD_SIZE_BYTES)) - 1;

/// The largest contents of a received v2 packet: the long message type encoding (one
/// zero byte and 12 bytes of type) and the largest payload.
pub(crate) const MAX_V2_RECEIVED_CONTENTS_BYTES: usize =
    1 + COMMAND_SIZE_BYTES + MAX_MESSAGE_PAYLOAD_BYTES;

// Every packet nodes accept fits the 24-bit length field.
const _: () = assert!(
    MAX_V2_RECEIVED_CONTENTS_BYTES < MAX_V2_CONTENTS_FIELD_BYTES,
    "the received contents limit must fit the v2 length field"
);

/// Size of the BIP324 session identifier.
pub const SESSION_ID_SIZE_BYTES: usize = 32;

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;

    use super::{
        MAX_MESSAGE_PAYLOAD_BYTES, MAX_V2_CONTENTS_FIELD_BYTES, MAX_V2_RECEIVED_CONTENTS_BYTES,
        V1_HEADER_SIZE_BYTES, V1_PREFIX_SIZE_BYTES,
    };

    #[test]
    fn derived_message_limit_is_the_block_weight_limit() {
        assert_eq!(MAX_MESSAGE_PAYLOAD_BYTES, 4_000_000);
        assert_eq!(MAX_MESSAGE_PAYLOAD_BYTES as u64, MAX_BLOCK_WEIGHT_UNITS);
    }

    #[test]
    fn derived_frame_sizes_match_the_wire_layout() {
        assert_eq!(V1_HEADER_SIZE_BYTES, 24, "the header of a v1 message");
        assert_eq!(V1_PREFIX_SIZE_BYTES, 16, "the bytes that tell v1 from v2");
        assert_eq!(MAX_V2_CONTENTS_FIELD_BYTES, 16_777_215, "2^24 - 1");
        assert_eq!(
            MAX_V2_RECEIVED_CONTENTS_BYTES, 4_000_013,
            "a zero, a type of 12 bytes, and the largest payload"
        );
    }
}
