// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A header with its hash, computed once: whoever checks a header reads its hash five or six times.

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

/// A header, and the hash that this module computed from it: the two always go together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashedHeader {
    header: BlockHeader,
    block_hash: BlockHash,
}

impl HashedHeader {
    /// Hashes one header.
    #[must_use]
    pub fn new(header: BlockHeader) -> HashedHeader {
        HashedHeader {
            block_hash: header.block_hash(),
            header,
        }
    }

    /// Hashes each of `headers`, several at once where the processor does it: a `headers` message takes up to five times less.
    ///
    /// ```
    /// use bitcoin2050_p2p::hashed_header::HashedHeader;
    /// use bitcoin2050_p2p::network::Network;
    ///
    /// let genesis = Network::Mainnet.genesis_header();
    /// let hashed = HashedHeader::of_each(&[genesis]);
    /// assert_eq!(hashed[0].block_hash(), genesis.block_hash());
    /// ```
    #[must_use]
    pub fn of_each(headers: &[BlockHeader]) -> Vec<HashedHeader> {
        let mut encoded = Vec::with_capacity(headers.len().saturating_mul(BLOCK_HEADER_SIZE_BYTES));
        for header in headers {
            header.encode_into(&mut encoded);
        }
        let (messages, _) = encoded.as_chunks::<BLOCK_HEADER_SIZE_BYTES>();
        let hashes = Hash256::double_sha256_many(messages);
        headers
            .iter()
            .zip(hashes)
            .map(|(header, hash)| HashedHeader {
                header: *header,
                block_hash: BlockHash::from_hash(hash),
            })
            .collect()
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Its hash.
    #[must_use]
    pub const fn block_hash(&self) -> BlockHash {
        self.block_hash
    }
}
