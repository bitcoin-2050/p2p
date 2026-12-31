// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The messages that a peer sent and that nobody has asked for yet, with the memory they take: a peer chooses how many
//! there are, and an empty one takes room too.

use std::collections::VecDeque;

use crate::message::MessageFrame;

/// What a message takes beside its payload. The queue doubles when it is full, so that up to half of its places are empty.
const PLACE_BYTES: usize = 2 * size_of::<MessageFrame>();
/// The places that an empty queue keeps: a burst does not leave its room behind.
const PLACES_KEPT: usize = 64;

/// Messages in the order they came.
#[derive(Default)]
pub(crate) struct HeardMessages {
    frames: VecDeque<MessageFrame>,
    held_bytes: usize,
}

impl HeardMessages {
    pub(crate) fn push(&mut self, frame: MessageFrame) {
        self.held_bytes = self.held_bytes.saturating_add(bytes_taken_by(&frame));
        self.frames.push_back(frame);
    }

    /// The oldest message.
    pub(crate) fn pop(&mut self) -> Option<MessageFrame> {
        let frame = self.frames.pop_front()?;
        self.held_bytes = self.held_bytes.saturating_sub(bytes_taken_by(&frame));
        if self.frames.is_empty() {
            self.frames.shrink_to(PLACES_KEPT);
        }
        Some(frame)
    }

    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// The memory that they take: a count kept up to date, as it is asked for between any two reads.
    pub(crate) fn held_bytes(&self) -> usize {
        self.held_bytes
    }
}

fn bytes_taken_by(frame: &MessageFrame) -> usize {
    frame.payload.capacity().saturating_add(PLACE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::{HeardMessages, PLACE_BYTES, PLACES_KEPT};
    use crate::command::CommandName;
    use crate::message::MessageFrame;

    fn message_of(payload: Vec<u8>) -> MessageFrame {
        MessageFrame {
            command: CommandName::from_text("x").unwrap(),
            payload,
        }
    }

    #[test]
    fn passing_messages_come_out_in_the_order_they_came() {
        let mut heard = HeardMessages::default();
        for number in 0..5 {
            heard.push(message_of(vec![number]));
        }

        assert_eq!(heard.len(), 5);
        for number in 0..5 {
            assert_eq!(heard.pop(), Some(message_of(vec![number])));
        }
        assert_eq!(heard.pop(), None);
        assert!(heard.is_empty());
    }

    /// An empty message counts for its place, and a payload for the room that it holds, filled or not.
    #[test]
    fn breaking_an_empty_message_counts_too() {
        let mut heard = HeardMessages::default();
        heard.push(message_of(Vec::new()));
        assert_eq!(heard.held_bytes(), PLACE_BYTES);

        heard.push(message_of(Vec::with_capacity(1_000)));
        assert_eq!(heard.held_bytes(), 2 * PLACE_BYTES + 1_000);
    }

    #[test]
    fn inverse_what_goes_out_is_counted_no_more() {
        let mut heard = HeardMessages::default();
        for size_bytes in [0, 1, 70_000] {
            heard.push(message_of(vec![7; size_bytes]));
        }
        while heard.pop().is_some() {}
        assert_eq!(heard.held_bytes(), 0);
    }

    #[test]
    fn derived_a_burst_leaves_no_room_behind() {
        let mut heard = HeardMessages::default();
        for _ in 0..100_000 {
            heard.push(message_of(Vec::new()));
        }
        let room_of_the_burst = heard.frames.capacity() * size_of::<MessageFrame>();
        assert!(
            room_of_the_burst <= heard.held_bytes(),
            "{room_of_the_burst}"
        );

        while heard.pop().is_some() {}
        assert!(heard.frames.capacity() <= 2 * PLACES_KEPT);
    }

    /// Asking for what is not there changes nothing.
    #[test]
    fn neutral_an_empty_queue_gives_nothing_and_counts_nothing() {
        let mut heard = HeardMessages::default();
        assert_eq!(heard.pop(), None);
        assert_eq!((heard.len(), heard.held_bytes()), (0, 0));
    }
}
