// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Message type names ("commands"): 12 bytes of printable ASCII, padded with zeros.

use std::error::Error;
use std::fmt;

use crate::constants::COMMAND_SIZE_BYTES;

/// Lowest byte of a printable ASCII character (space).
const FIRST_PRINTABLE_BYTE: u8 = b' ';
/// Highest byte of a printable ASCII character (`~`).
const LAST_PRINTABLE_BYTE: u8 = b'~';
/// The padding byte after the name.
const PADDING_BYTE: u8 = 0;

/// Why 12 bytes are not a valid message type name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandNameError {
    /// A byte of the name is not printable ASCII.
    NotPrintable {
        /// Position of the byte in the 12-byte field.
        position: usize,
        /// The byte.
        byte: u8,
    },
    /// A non-zero byte follows the zero padding.
    DataAfterPadding {
        /// Position of the byte in the 12-byte field.
        position: usize,
    },
    /// The text is longer than the 12-byte field.
    TooLong {
        /// Length of the text, in bytes.
        length_bytes: usize,
    },
}

impl fmt::Display for CommandNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandNameError::NotPrintable { position, byte } => write!(
                formatter,
                "message type byte {position} is {byte:#04x}, not printable ASCII"
            ),
            CommandNameError::DataAfterPadding { position } => write!(
                formatter,
                "message type byte {position} is not zero although padding started before it"
            ),
            CommandNameError::TooLong { length_bytes } => write!(
                formatter,
                "message type of {length_bytes} bytes is longer than {COMMAND_SIZE_BYTES}"
            ),
        }
    }
}

impl Error for CommandNameError {}

/// A valid message type name: printable ASCII characters, then zeros to the end of the 12-byte
/// field. The empty name is valid.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandName([u8; COMMAND_SIZE_BYTES]);

impl CommandName {
    /// Checks the 12 bytes of the field, as received.
    ///
    /// # Errors
    ///
    /// [`CommandNameError::NotPrintable`] or [`CommandNameError::DataAfterPadding`].
    pub fn from_field(field: [u8; COMMAND_SIZE_BYTES]) -> Result<Self, CommandNameError> {
        let name_length = field
            .iter()
            .position(|byte| *byte == PADDING_BYTE)
            .unwrap_or(COMMAND_SIZE_BYTES);
        let (name, padding) = field.split_at(name_length);
        for (position, byte) in name.iter().enumerate() {
            let is_printable = (FIRST_PRINTABLE_BYTE..=LAST_PRINTABLE_BYTE).contains(byte);
            if !is_printable {
                return Err(CommandNameError::NotPrintable {
                    position,
                    byte: *byte,
                });
            }
        }
        if let Some(offset) = padding.iter().position(|byte| *byte != PADDING_BYTE) {
            let position = name_length.saturating_add(offset);
            return Err(CommandNameError::DataAfterPadding { position });
        }
        Ok(CommandName(field))
    }

    /// The name for `text`, padded with zeros.
    ///
    /// # Errors
    ///
    /// [`CommandNameError::TooLong`] above 12 bytes, and the errors of
    /// [`CommandName::from_field`] for a character that is not printable ASCII.
    pub fn from_text(text: &str) -> Result<Self, CommandNameError> {
        let text_bytes = text.as_bytes();
        if text_bytes.len() > COMMAND_SIZE_BYTES {
            return Err(CommandNameError::TooLong {
                length_bytes: text_bytes.len(),
            });
        }
        let mut field = [PADDING_BYTE; COMMAND_SIZE_BYTES];
        for (slot, byte) in field.iter_mut().zip(text_bytes) {
            *slot = *byte;
        }
        // A zero inside the text would read back as a shorter name: refused as padding
        // followed by data, or accepted when nothing follows it, which is the same name.
        let command = CommandName::from_field(field)?;
        if command.as_text().len() != text_bytes.len() {
            return Err(CommandNameError::NotPrintable {
                position: command.as_text().len(),
                byte: PADDING_BYTE,
            });
        }
        Ok(command)
    }

    /// The name of a message type this crate knows (`MessageKind::command_text`). The
    /// text is a constant of the crate; a test checks that every such text is a valid
    /// name, so no check is repeated here. Bytes past the field are dropped.
    pub(crate) fn from_known_text(text: &'static str) -> CommandName {
        let mut field = [PADDING_BYTE; COMMAND_SIZE_BYTES];
        for (slot, byte) in field.iter_mut().zip(text.as_bytes()) {
            *slot = *byte;
        }
        CommandName(field)
    }

    /// The 12 bytes of the field, padding included.
    #[must_use]
    pub const fn as_field(&self) -> &[u8; COMMAND_SIZE_BYTES] {
        &self.0
    }

    /// The name without its padding. Printable ASCII is valid UTF-8, so this never
    /// fails on a [`CommandName`]; the empty fallback is unreachable.
    #[must_use]
    pub fn as_text(&self) -> &str {
        let name_length = self
            .0
            .iter()
            .position(|byte| *byte == PADDING_BYTE)
            .unwrap_or(COMMAND_SIZE_BYTES);
        let name_bytes = self.0.get(..name_length).unwrap_or_default();
        std::str::from_utf8(name_bytes).unwrap_or_default()
    }
}

impl fmt::Debug for CommandName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "CommandName({:?})", self.as_text())
    }
}

impl fmt::Display for CommandName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_text())
    }
}

#[cfg(test)]
mod tests {
    use super::{CommandName, CommandNameError};

    fn field_of(text: &[u8]) -> [u8; 12] {
        let mut field = [0_u8; 12];
        field[..text.len()].copy_from_slice(text);
        field
    }

    #[test]
    fn passing_a_padded_name_reads_back_without_its_padding() {
        let command = CommandName::from_field(field_of(b"version")).unwrap();
        assert_eq!(command.as_text(), "version");
        assert_eq!(command.as_field(), &field_of(b"version"));
    }

    #[test]
    fn passing_twelve_characters_need_no_padding() {
        let command = CommandName::from_field(*b"abcdefghijkl").unwrap();
        assert_eq!(command.as_text(), "abcdefghijkl");
    }

    #[test]
    fn neutral_the_empty_name_is_valid() {
        let command = CommandName::from_field([0; 12]).unwrap();
        assert_eq!(command.as_text(), "");
    }

    #[test]
    fn breaking_a_control_character_is_refused_with_its_position() {
        let result = CommandName::from_field(field_of(b"ver\x01ion"));
        assert_eq!(
            result,
            Err(CommandNameError::NotPrintable {
                position: 3,
                byte: 0x01
            })
        );
    }

    #[test]
    fn breaking_a_byte_above_tilde_is_refused() {
        let result = CommandName::from_field(field_of(b"ping\x7f"));
        assert_eq!(
            result,
            Err(CommandNameError::NotPrintable {
                position: 4,
                byte: 0x7f
            })
        );
    }

    #[test]
    fn breaking_data_after_the_padding_is_refused() {
        let mut field = field_of(b"ping");
        field[7] = b'x';
        let result = CommandName::from_field(field);
        assert_eq!(
            result,
            Err(CommandNameError::DataAfterPadding { position: 7 })
        );
    }

    #[test]
    fn breaking_text_longer_than_the_field_is_refused() {
        let result = CommandName::from_text("thirteen_char");
        assert_eq!(result, Err(CommandNameError::TooLong { length_bytes: 13 }));
    }

    #[test]
    fn breaking_a_zero_inside_the_text_is_refused() {
        let result = CommandName::from_text("pi\0ng");
        assert_eq!(
            result,
            Err(CommandNameError::DataAfterPadding { position: 3 })
        );
        let trailing_zero = CommandName::from_text("ping\0");
        assert_eq!(
            trailing_zero,
            Err(CommandNameError::NotPrintable {
                position: 4,
                byte: 0
            })
        );
    }

    #[test]
    fn inverse_from_text_then_as_text_gives_the_text_back() {
        for text in ["", "verack", "sendaddrv2", "abcdefghijkl"] {
            let command = CommandName::from_text(text).unwrap();
            assert_eq!(command.as_text(), text);
            let reread = CommandName::from_field(*command.as_field()).unwrap();
            assert_eq!(reread, command);
        }
    }
}
