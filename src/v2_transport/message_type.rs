// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The message type at the start of v2 contents: one byte for the frequent messages
//! (BIP324 table of short identifiers, and the identifier BIP434 adds), or a zero byte and the 12-byte v1 name.

#![warn(clippy::arithmetic_side_effects)]

use crate::command::CommandName;
use crate::constants::COMMAND_SIZE_BYTES;
use crate::message::MessageFrame;
use crate::transport::{DroppedMessage, TransportEvent};

/// The first byte of a long message type: the 12-byte name follows.
const LONG_MESSAGE_TYPE_MARKER: u8 = 0;

/// A short message type: its identifier.
const SHORT_MESSAGE_TYPE_SIZE_BYTES: usize = 1;

/// A long message type: the marker, then the name.
const LONG_MESSAGE_TYPE_SIZE_BYTES: usize = 1 + COMMAND_SIZE_BYTES;

/// The message type names of identifiers 1 to 28, in order; index 0 is the long form.
const SHORT_MESSAGE_TYPES: [&str; 29] = [
    "",
    "addr",
    "block",
    "blocktxn",
    "cmpctblock",
    "feefilter",
    "filteradd",
    "filterclear",
    "filterload",
    "getblocks",
    "getblocktxn",
    "getdata",
    "getheaders",
    "headers",
    "inv",
    "mempool",
    "merkleblock",
    "notfound",
    "ping",
    "pong",
    "sendcmpct",
    "tx",
    "getcfilters",
    "cfilter",
    "getcfheaders",
    "cfheaders",
    "getcfcheckpt",
    "cfcheckpt",
    "addrv2",
];

/// The identifier of `feature` (BIP434), past those of BIP324: the ones between are nobody's.
const FEATURE_MESSAGE_ID: u8 = 37;
const FEATURE_MESSAGE_TYPE: &str = "feature";

/// The message type of the short identifier `message_id`, if it is one's.
fn short_message_type(message_id: u8) -> Option<&'static str> {
    if message_id == FEATURE_MESSAGE_ID {
        return Some(FEATURE_MESSAGE_TYPE);
    }
    SHORT_MESSAGE_TYPES.get(usize::from(message_id)).copied()
}

/// The short identifier of a message type, if it has one.
fn short_message_id(command: &CommandName) -> Option<u8> {
    let text = command.as_text();
    if text.is_empty() {
        return None;
    }
    if text == FEATURE_MESSAGE_TYPE {
        return Some(FEATURE_MESSAGE_ID);
    }
    let position = SHORT_MESSAGE_TYPES.iter().position(|name| *name == text)?;
    u8::try_from(position).ok()
}

/// The bytes that start the contents of a message, before its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncodedMessageType {
    /// The identifier of a frequent message.
    Short([u8; SHORT_MESSAGE_TYPE_SIZE_BYTES]),
    /// The marker, then the 12-byte name.
    Long([u8; LONG_MESSAGE_TYPE_SIZE_BYTES]),
}

impl EncodedMessageType {
    /// The type of `command`, short when it can be.
    pub(crate) fn for_command(command: &CommandName) -> EncodedMessageType {
        if let Some(message_id) = short_message_id(command) {
            return EncodedMessageType::Short([message_id]);
        }
        let mut long_form = [LONG_MESSAGE_TYPE_MARKER; LONG_MESSAGE_TYPE_SIZE_BYTES];
        let (_marker, name) = long_form.split_at_mut(SHORT_MESSAGE_TYPE_SIZE_BYTES);
        name.copy_from_slice(command.as_field());
        EncodedMessageType::Long(long_form)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            EncodedMessageType::Short(identifier) => identifier,
            EncodedMessageType::Long(long_form) => long_form,
        }
    }
}

/// The contents of the packet that carries `frame`: its message type, then its payload.
#[cfg(test)]
pub(crate) fn encode_contents(frame: &MessageFrame) -> Vec<u8> {
    let message_type = EncodedMessageType::for_command(&frame.command);
    [message_type.as_bytes(), &frame.payload].concat()
}

/// The message carried by decrypted contents, or the reason nodes would drop it. The payload
/// stays in the memory of the contents.
pub(crate) fn decode_contents(mut contents: Vec<u8>) -> TransportEvent {
    let Some(&first_byte) = contents.first() else {
        return TransportEvent::Dropped(DroppedMessage::EmptyContents);
    };
    if first_byte != LONG_MESSAGE_TYPE_MARKER {
        return decode_short_form(first_byte, contents);
    }
    let contents_size_bytes = contents.len();
    let Some(field_bytes) = contents.get(1..=COMMAND_SIZE_BYTES) else {
        return TransportEvent::Dropped(DroppedMessage::TruncatedLongMessageType {
            contents_size_bytes,
        });
    };
    let mut field = [0_u8; COMMAND_SIZE_BYTES];
    field.copy_from_slice(field_bytes);
    match CommandName::from_field(field) {
        Ok(command) => {
            contents.drain(..LONG_MESSAGE_TYPE_SIZE_BYTES);
            TransportEvent::Message(MessageFrame {
                command,
                payload: contents,
            })
        }
        Err(reason) => TransportEvent::Dropped(DroppedMessage::InvalidCommandName { reason }),
    }
}

/// The type of the message whose contents start with `contents_start`, and what of its payload is in there; `None` when
/// the type is cut, or is none.
pub(crate) fn split_start(contents_start: &[u8]) -> Option<(CommandName, &[u8])> {
    let first_byte = *contents_start.first()?;
    if first_byte != LONG_MESSAGE_TYPE_MARKER {
        let text = short_message_type(first_byte)?;
        let payload_start = contents_start.get(SHORT_MESSAGE_TYPE_SIZE_BYTES..)?;
        return Some((CommandName::from_known_text(text), payload_start));
    }
    let field: [u8; COMMAND_SIZE_BYTES] = contents_start
        .get(SHORT_MESSAGE_TYPE_SIZE_BYTES..LONG_MESSAGE_TYPE_SIZE_BYTES)?
        .try_into()
        .ok()?;
    let command = CommandName::from_field(field).ok()?;
    Some((command, contents_start.get(LONG_MESSAGE_TYPE_SIZE_BYTES..)?))
}

fn decode_short_form(message_id: u8, mut contents: Vec<u8>) -> TransportEvent {
    let Some(text) = short_message_type(message_id) else {
        return TransportEvent::Dropped(DroppedMessage::UnknownShortMessageId { message_id });
    };
    contents.drain(..SHORT_MESSAGE_TYPE_SIZE_BYTES);
    TransportEvent::Message(MessageFrame {
        command: CommandName::from_known_text(text),
        payload: contents,
    })
}

#[cfg(test)]
mod tests {
    use super::{SHORT_MESSAGE_TYPES, decode_contents, encode_contents, short_message_id};
    use crate::command::CommandName;
    use crate::message::MessageFrame;
    use crate::transport::{DroppedMessage, TransportEvent};

    fn frame(command_text: &str, payload: &[u8]) -> MessageFrame {
        MessageFrame {
            command: CommandName::from_text(command_text).unwrap(),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn passing_a_frequent_message_takes_one_type_byte() {
        let contents = encode_contents(&frame("ping", &[7; 8]));
        assert_eq!(contents.first(), Some(&18), "BIP324 identifier of ping");
        assert_eq!(contents.len(), 9);
    }

    #[test]
    fn passing_a_message_without_identifier_takes_the_long_form() {
        let contents = encode_contents(&frame("version", &[1, 2]));
        assert_eq!(contents.first(), Some(&0));
        assert_eq!(contents.get(1..8), Some(&b"version"[..]));
        assert_eq!(contents.len(), 1 + 12 + 2);
    }

    #[test]
    fn inverse_decode_gives_back_every_encoded_frame() {
        let mut frames = vec![frame("version", b"payload"), frame("", b"")];
        for name in SHORT_MESSAGE_TYPES.iter().skip(1) {
            frames.push(frame(name, b"x"));
        }
        for original in frames {
            let decoded = decode_contents(encode_contents(&original));
            assert_eq!(decoded, TransportEvent::Message(original));
        }
    }

    #[test]
    fn neutral_the_long_form_of_a_short_type_is_the_same_message() {
        let mut long_form = vec![0];
        long_form.extend_from_slice(CommandName::from_text("headers").unwrap().as_field());
        long_form.push(0);
        let short_form = vec![13, 0];
        assert_eq!(decode_contents(long_form), decode_contents(short_form));
    }

    #[test]
    fn breaking_an_unknown_identifier_is_dropped() {
        assert_eq!(
            decode_contents(vec![29, 1, 2]),
            TransportEvent::Dropped(DroppedMessage::UnknownShortMessageId { message_id: 29 })
        );
        for message_id in [36, 38] {
            assert_eq!(
                decode_contents(vec![message_id]),
                TransportEvent::Dropped(DroppedMessage::UnknownShortMessageId { message_id })
            );
        }
    }

    /// "a message with a 1-byte `message_type` equal to `37` [...] as the `feature` message" (BIP434).
    #[test]
    fn passing_a_feature_takes_the_identifier_that_its_bip_gives_it() {
        let feature = frame("feature", &[4, b't', b'e', b's', b't', 0]);
        let contents = encode_contents(&feature);
        assert_eq!(contents.first(), Some(&37));
        assert_eq!(decode_contents(contents), TransportEvent::Message(feature));
    }

    #[test]
    fn breaking_empty_and_truncated_contents_are_dropped() {
        assert_eq!(
            decode_contents(Vec::new()),
            TransportEvent::Dropped(DroppedMessage::EmptyContents)
        );
        assert_eq!(
            decode_contents(vec![0, b'p', b'i']),
            TransportEvent::Dropped(DroppedMessage::TruncatedLongMessageType {
                contents_size_bytes: 3
            })
        );
    }

    /// The table of BIP324, "Application layer specification", row by row as the BIP lays it out: the identifiers 0 to 28.
    const TABLE_OF_THE_BIP: &str = "
        (12 bytes follow)   addr           block           blocktxn
        cmpctblock          feefilter      filteradd       filterclear
        filterload          getblocks      getblocktxn     getdata
        getheaders          headers        inv             mempool
        merkleblock         notfound       ping            pong
        sendcmpct           tx             getcfilters     cfilter
        getcfheaders        cfheaders      getcfcheckpt    cfcheckpt
        addrv2";

    #[test]
    fn passing_every_identifier_is_the_one_of_the_bip() {
        let rows = TABLE_OF_THE_BIP.replace("(12 bytes follow)", "");
        let names: Vec<&str> = rows.split_whitespace().collect();
        assert_eq!(names.len(), 28);
        for (message_id, name) in (1_u8..).zip(names) {
            let contents = encode_contents(&frame(name, b""));
            assert_eq!(contents, [message_id], "{name}");
            let read = decode_contents(vec![message_id]);
            assert_eq!(read, TransportEvent::Message(frame(name, b"")));
        }
    }

    #[test]
    fn derived_the_table_matches_bip324() {
        assert_eq!(
            short_message_id(&CommandName::from_text("addr").unwrap()),
            Some(1)
        );
        assert_eq!(
            short_message_id(&CommandName::from_text("getheaders").unwrap()),
            Some(12)
        );
        assert_eq!(
            short_message_id(&CommandName::from_text("addrv2").unwrap()),
            Some(28)
        );
        assert_eq!(
            short_message_id(&CommandName::from_text("version").unwrap()),
            None
        );
        for name in SHORT_MESSAGE_TYPES.iter().skip(1) {
            assert!(
                CommandName::from_text(name).is_ok(),
                "{name} is a valid name"
            );
        }
    }
}
