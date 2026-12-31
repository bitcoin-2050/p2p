// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Bitcoin's peer-to-peer protocol, as a client speaks it: the v1 and v2 (BIP324) transports,
//! the messages, the version handshake, header sync and block download.
//!
//! From the wire up:
//!
//! - [`message`]: the payloads, every size compared with its limit before any allocation;
//! - [`v1_transport`] and [`v2_transport`]: bytes to messages and back, without a socket;
//!   [`transport`] holds either;
//! - [`connection`]: a blocking TCP connection over a transport;
//! - [`session`]: the handshake, header sync and block download;
//! - [`client`]: the shortest way in, a call and a block by its hash;
//! - [`header_chain`]: the headers synced, each linked to the previous one and checked for
//!   proof of work.
//!
//! What a peer sends is untrusted, and nothing here panics on it. Consensus is not checked
//! beyond the headers' links, times and proof of work.

pub mod block_hash_index;
pub mod chunked_headers;
pub mod client;
pub mod command;
pub mod connection;
pub mod constants;
pub mod hashed_header;
pub mod header_chain;
mod heard_messages;
mod hex;
pub mod message;
pub mod network;
pub mod proof_of_work;
pub mod session;
pub mod shared_block_heights;
pub mod transport;
pub mod v1_transport;
pub mod v2_transport;

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
