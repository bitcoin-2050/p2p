// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The messages queued before the keys are there. Their size is asked for at each of them: it is kept up to date.

use crate::constants::COMMAND_SIZE_BYTES;
use crate::message::MessageFrame;

/// Messages in the order they are to leave.
#[derive(Default)]
pub(super) struct WaitingMessages {
    frames: Vec<MessageFrame>,
    size_bytes: usize,
}

impl WaitingMessages {
    pub(super) fn push(&mut self, frame: MessageFrame) {
        let size_bytes = frame.payload.len().saturating_add(COMMAND_SIZE_BYTES);
        self.size_bytes = self.size_bytes.saturating_add(size_bytes);
        self.frames.push(frame);
    }

    /// Their names and their payloads.
    pub(super) fn size_bytes(&self) -> usize {
        self.size_bytes
    }

    /// All of them: none waits any more.
    pub(super) fn take(&mut self) -> Vec<MessageFrame> {
        std::mem::take(self).frames
    }
}

#[cfg(test)]
mod tests {
    use super::WaitingMessages;
    use crate::command::CommandName;
    use crate::message::MessageFrame;

    fn message_of(size_bytes: usize) -> MessageFrame {
        MessageFrame {
            command: CommandName::from_text("ping").unwrap(),
            payload: vec![7; size_bytes],
        }
    }

    #[test]
    fn passing_messages_leave_in_their_order_and_none_waits_after() {
        let mut waiting = WaitingMessages::default();
        waiting.push(message_of(8));
        waiting.push(message_of(0));
        // The name takes twelve bytes, and an empty message has one too.
        assert_eq!(waiting.size_bytes(), 8 + 12 + 12);

        assert_eq!(waiting.take(), [message_of(8), message_of(0)]);

        assert_eq!(waiting.size_bytes(), 0);
        assert_eq!(waiting.take(), []);
    }
}
