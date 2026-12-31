// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Message payloads on arbitrary bytes:
//!
//! - decoding never panics, whatever the type and the bytes;
//! - what decodes re-encodes to the bytes it was read from (the payload's start: bytes after
//!   the last field are ignored, as nodes ignore them);
//! - decoding the re-encoding gives the same message.

#![no_main]

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, MessageKind, NetworkMessage};
use libfuzzer_sys::fuzz_target;

/// The name used for the "unknown message" case: no kind of the crate has it.
const UNKNOWN_COMMAND_TEXT: &str = "unknown";

fuzz_target!(|bytes: &[u8]| {
    let Some((selector, payload)) = bytes.split_first() else {
        return;
    };
    let Some(command) = command_for(*selector) else {
        return;
    };
    let frame = MessageFrame {
        command,
        payload: payload.to_vec(),
    };
    let Ok(message) = NetworkMessage::decode(&frame) else {
        return;
    };
    let encoded = message.encode_payload();
    assert!(
        payload.starts_with(&encoded),
        "re-encoding gives back the bytes read"
    );
    let decoded_again = NetworkMessage::decode(&message.to_frame());
    assert_eq!(decoded_again, Ok(message), "decoding the re-encoding");
});

/// One of the crate's kinds, or a name it does not know.
fn command_for(selector: u8) -> Option<CommandName> {
    let kind_count = MessageKind::ALL.len();
    let choice = usize::from(selector).checked_rem(kind_count.checked_add(1)?)?;
    match MessageKind::ALL.get(choice) {
        Some(kind) => Some(kind.command()),
        None => CommandName::from_text(UNKNOWN_COMMAND_TEXT).ok(),
    }
}
