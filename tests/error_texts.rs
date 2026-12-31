// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Every error a caller may log says what went wrong and with which values, and is a standard
//! error, so that it goes through `Box<dyn Error>`.

use std::error::Error;
use std::io;

use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::connection::{ConnectionError, SocketOperation};
use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_p2p::message::MessageError;
use bitcoin2050_p2p::message::addresses::AddressMessageError;
use bitcoin2050_p2p::network::NetworkMagic;
use bitcoin2050_p2p::proof_of_work::{CompactTargetError, ProofOfWorkError};
use bitcoin2050_p2p::session::{Expectation, SessionError};
use bitcoin2050_p2p::transport::{DroppedMessage, TransportDefect, TransportError};
use bitcoin2050_p2p::v2_transport::SecretsError;
use bitcoin2050_primitives::{BlockHash, DecodeError, DecodeErrorKind, Hash256};

const TRAILING: DecodeError = DecodeError {
    kind: DecodeErrorKind::TrailingBytes { unread_bytes: 3 },
    position_bytes: 80,
};

fn block(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

/// `text`, with the names of the blocks 0x11 and 0x22 in the place of `FIRST` and `SECOND`.
fn with_the_blocks(text: &str) -> String {
    text.replace("FIRST", &"11".repeat(32))
        .replace("SECOND", &"22".repeat(32))
}

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), with_the_blocks(expected_text));
    }
}

#[test]
fn derived_a_dropped_message_says_why_it_was_dropped() {
    assert_texts(&[
        (
            &DroppedMessage::ChecksumMismatch {
                command_field: *b"headers\0\0\0\0\0",
                payload_size_bytes: 82,
                expected: [1; 4],
                received: [2; 4],
            },
            "v1 message \"headers\" of 82 payload bytes dropped: wrong checksum",
        ),
        (
            &DroppedMessage::InvalidCommandName {
                reason: CommandNameError::DataAfterPadding { position: 5 },
            },
            "message dropped: message type byte 5 is not zero although padding started before it",
        ),
        (
            &DroppedMessage::UnknownShortMessageId { message_id: 200 },
            "v2 message dropped: unknown one-byte message type 200",
        ),
        (
            &DroppedMessage::EmptyContents,
            "v2 packet dropped: its contents hold no message type",
        ),
        (
            &DroppedMessage::TruncatedLongMessageType {
                contents_size_bytes: 7,
            },
            "v2 packet of 7 content bytes dropped: its message type is cut short",
        ),
    ]);
}

/// The command field comes from the peer: written as received, it could forge a line of a log
/// or drive a terminal.
#[test]
fn breaking_the_bytes_of_a_peer_never_reach_a_log_as_they_are() {
    let dropped = DroppedMessage::ChecksumMismatch {
        command_field: *b"\x1b[2J\nok\0\xff\0\0\0",
        payload_size_bytes: 0,
        expected: [1; 4],
        received: [2; 4],
    };

    assert_eq!(
        dropped.to_string(),
        "v1 message \"\\x1b[2J\\nok\\x00\\xff\" of 0 payload bytes dropped: wrong checksum"
    );
}

#[test]
fn derived_a_transport_defect_says_which_state_was_met() {
    assert_texts(&[
        (
            &TransportDefect::CipherMissing,
            "the v2 ciphers were needed before the key exchange",
        ),
        (
            &TransportDefect::SecretsMissing,
            "the ephemeral secrets were needed after they were dropped",
        ),
        (
            &TransportDefect::PacketHeaderMissing,
            "a v2 packet had no header byte",
        ),
        (
            &TransportDefect::CounterOutOfRange,
            "the place of a v2 packet within its key did not fit 32 bits",
        ),
        (
            &TransportDefect::LengthOutOfRange,
            "a decrypted v2 length did not fit a usize",
        ),
        (
            &TransportError::InternalDefect(TransportDefect::PacketHeaderMissing),
            "transport defect: a v2 packet had no header byte",
        ),
    ]);
}

#[test]
fn derived_an_unusable_target_gives_its_bits() {
    let above_limit = CompactTargetError::AboveNetworkLimit { bits: 0x2100_ffff };
    assert_texts(&[
        (
            &CompactTargetError::Negative { bits: 0x0180_0001 },
            "bits 0x01800001 encode a negative target",
        ),
        (
            &CompactTargetError::Overflow { bits: 0xff00_0001 },
            "bits 0xff000001 encode a target above 2^256",
        ),
        (
            &CompactTargetError::Zero { bits: 0 },
            "bits 0x00000000 encode a zero target",
        ),
        (
            &above_limit,
            "bits 0x2100ffff encode a target above the network's limit",
        ),
        (
            &ProofOfWorkError::InvalidTarget(above_limit),
            "bits 0x2100ffff encode a target above the network's limit",
        ),
    ]);
}

#[test]
fn derived_a_message_type_refused_says_which_byte() {
    assert_texts(&[
        (
            &CommandNameError::NotPrintable {
                position: 2,
                byte: 0x07,
            },
            "message type byte 2 is 0x07, not printable ASCII",
        ),
        (
            &CommandNameError::TooLong { length_bytes: 13 },
            "message type of 13 bytes is longer than 12",
        ),
    ]);
}

/// A name is shown as its text, in a log or in a failed test.
#[test]
fn derived_a_message_type_prints_as_its_text() {
    let command = CommandName::from_text("getdata").unwrap();

    assert_eq!(command.to_string(), "getdata");
    assert_eq!(format!("{command:?}"), "CommandName(\"getdata\")");
}

#[test]
fn derived_a_message_refused_says_what_passed_which_limit() {
    assert_texts(&[
        (
            &MessageError::Decode(TRAILING),
            "payload: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &MessageError::TooManyHeaders {
                count: 2_001,
                limit: 2_000,
            },
            "2001 headers announced, more than 2000",
        ),
        (
            &MessageError::TooManyLocatorHashes {
                count: 102,
                limit: 101,
            },
            "102 locator hashes, more than 101",
        ),
        (
            &MessageError::TooManyInventoryEntries {
                count: 50_001,
                limit: 50_000,
            },
            "50001 inventory entries, more than 50000",
        ),
        (
            &MessageError::UserAgentTooLong {
                length_bytes: 257,
                limit_bytes: 256,
            },
            "user agent of 257 bytes, longer than 256",
        ),
    ]);
}

#[test]
fn derived_bytes_refused_by_the_transport_say_why() {
    assert_texts(&[
        (
            &TransportError::WrongNetworkMagic {
                expected: NetworkMagic::from_bytes([0xf9, 0xbe, 0xb4, 0xd9]),
                received: [0, 1, 2, 3],
            },
            "v1 message starts with [00, 01, 02, 03], expected magic [f9, be, b4, d9]",
        ),
        (
            &TransportError::PayloadTooLarge {
                command_field: *b"block\0\0\0\0\0\0\0",
                announced_bytes: 4_000_001,
                limit_bytes: 4_000_000,
            },
            "v1 payload of 4000001 bytes announced, limit 4000000",
        ),
        (
            &TransportError::PacketTooLarge {
                announced_contents_bytes: 5_000_000,
                limit_bytes: 4_000_013,
            },
            "v2 packet of 5000000 content bytes announced, limit 4000013",
        ),
        (
            &TransportError::MessageTooLargeToSend {
                size_bytes: 4_000_001,
                limit_bytes: 4_000_000,
            },
            "message of 4000001 bytes cannot be sent, limit 4000000",
        ),
    ]);
}

#[test]
fn derived_an_encrypted_connection_that_cannot_go_on_says_why() {
    assert_texts(&[
        (
            &TransportError::V1PeerOnAnotherNetwork {
                received_magic: [0x0b, 0x11, 0x09, 0x07],
            },
            "v1 peer of another network, magic [0b, 11, 09, 07]",
        ),
        (
            &TransportError::MissingGarbageTerminator {
                received_bytes: 4_111,
            },
            "no v2 garbage terminator in the 4111 bytes after the key",
        ),
        (
            &TransportError::PacketAuthenticationFailed { packet_index: 6 },
            "v2 packet 6 does not authenticate",
        ),
        (
            &TransportError::KeyDerivationRefused,
            "HKDF refused the v2 key derivation",
        ),
        (
            &TransportError::KeystreamExhausted,
            "the v2 length keystream ran out",
        ),
        (
            &TransportError::EncryptionRefused,
            "the AEAD refused to encrypt a v2 packet",
        ),
        (
            &TransportError::PacketCounterExhausted,
            "a v2 packet counter used its last nonce",
        ),
    ]);
}

#[test]
fn derived_a_connection_that_fails_says_in_what() {
    let secrets_text = SecretsError::RandomSourceFailed.to_string();
    let refused = MessageError::Decode(TRAILING);
    assert_texts(&[
        (
            &ConnectionError::Socket {
                operation: SocketOperation::Connect,
                kind: io::ErrorKind::ConnectionRefused,
            },
            "the connection could not be opened: connection refused",
        ),
        (
            &ConnectionError::PeerClosed,
            "the peer closed the connection",
        ),
        (
            &ConnectionError::from(TransportError::EncryptionRefused),
            "the AEAD refused to encrypt a v2 packet",
        ),
        (
            &ConnectionError::Message {
                command: CommandName::from_text("ping").unwrap(),
                error: refused,
            },
            "message `ping`: payload: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &ConnectionError::Secrets(SecretsError::RandomSourceFailed),
            &secrets_text,
        ),
        (
            &ConnectionError::DeadlinePassed,
            "the deadline passed before the socket operation ended",
        ),
    ]);
}

#[test]
fn derived_a_header_refused_says_which_and_why() {
    let height = 840_000;
    let above_target = ProofOfWorkError::HashAboveTarget {
        block_hash: block(0x11),
        bits: 0x1d00_ffff,
    };
    assert_texts(&[
        (
            &HeaderChainError::DoesNotExtendTip {
                height,
                previous_block_hash: block(0x11),
                tip_hash: block(0x22),
            },
            "header at height 840000 follows FIRST, our tip is SECOND",
        ),
        (
            &above_target,
            "hash FIRST is above the target of bits 0x1d00ffff",
        ),
        (
            &HeaderChainError::InvalidProofOfWork {
                height,
                error: above_target,
            },
            "header at height 840000: hash FIRST is above the target of bits 0x1d00ffff",
        ),
        (
            &HeaderChainError::TimeTooOld {
                height,
                time: 100,
                median_time_past: 200,
            },
            "header at height 840000 has time 100, not after the median time past 200",
        ),
        (
            &HeaderChainError::HeaderBudgetExceeded { limit: 5 },
            "the chain already holds its budget of 5 headers",
        ),
        (&HeaderChainError::HeightOverflow, "chain height overflow"),
        (
            &HeaderChainError::Locator(MessageError::Decode(TRAILING)),
            "locator: payload: byte 80: 3 unexpected trailing bytes",
        ),
    ]);
}

#[test]
fn derived_a_session_that_fails_says_why() {
    assert_texts(&[
        (
            &SessionError::Connection(ConnectionError::PeerClosed),
            "the peer closed the connection",
        ),
        (
            &SessionError::PeerTooOld {
                protocol_version: 31_799,
                minimum: 31_800,
            },
            "peer speaks protocol 31799, older than 31800",
        ),
        (
            &SessionError::HeaderChain(HeaderChainError::HeightOverflow),
            "chain height overflow",
        ),
        (
            &SessionError::OwnMessage(MessageError::Decode(TRAILING)),
            "our own message is invalid: payload: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &SessionError::NoHeaderProgress { tip_height: 7 },
            "a full headers message added nothing at height 7",
        ),
        (
            &SessionError::Timeout {
                expected: Expectation::Headers,
            },
            "the headers did not come in time",
        ),
        (
            &SessionError::RandomSourceFailed,
            "the operating system gave no random nonce",
        ),
        (
            &SessionError::Addresses(AddressMessageError::TooManyAddresses {
                count: 1_001,
                limit: 1_000,
            }),
            "the addresses of other nodes: 1001 addresses in one message, more than 1000",
        ),
    ]);
}

#[test]
fn derived_a_block_refused_is_named_with_the_reason() {
    let block_hash = block(0x11);
    assert_texts(&[
        (
            &SessionError::BlockNotFound { block_hash },
            "the peer does not have block FIRST",
        ),
        (
            &SessionError::UnexpectedBlock {
                expected: block_hash,
                received: block(0x22),
            },
            "expected block FIRST, received SECOND",
        ),
        (
            &SessionError::BlockNotInChain { block_hash },
            "block FIRST is not in our chain of headers",
        ),
        (
            &SessionError::MissingCoinbase { block_hash },
            "block FIRST does not start with a coinbase",
        ),
        (
            &SessionError::MerkleRootMismatch { block_hash },
            "block FIRST does not match its Merkle root",
        ),
        (
            &SessionError::WitnessReservedValueInvalid { block_hash },
            "block FIRST: the coinbase witness is not one 32-byte item",
        ),
        (
            &SessionError::WitnessCommitmentMismatch { block_hash },
            "block FIRST: the witnesses do not match the coinbase commitment",
        ),
        (
            &SessionError::UnexpectedWitness { block_hash },
            "block FIRST: a witness in a block without commitment",
        ),
    ]);
}
