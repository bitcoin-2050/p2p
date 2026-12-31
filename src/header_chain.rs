// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The chain of headers synced from a peer, anchored on the network's genesis.
//!
//! Each header appended must extend the tip (chaining), carry valid proof of work, and be later
//! than the median time of the eleven before it (nodes refuse it as `time-too-old`). The chain
//! stores at most a budget of headers: one chosen by the caller, or a default sized for a whole
//! real chain.
//!
//! This is **not** a validation of headers: the expected difficulty (`bad-diffbits`), the
//! future-time limit and, above all, the network's defence against long chains of little work
//! (a minimum of work, checked in a first pass that keeps no header) are missing. Without them, a
//! peer can fill the whole budget with headers at the network's minimum difficulty. The budget
//! only bounds the memory this costs.
//!
//! A chain is one branch: [`HeaderChain::append`] refuses a header that connects anywhere but the tip. When
//! the network reorganizes, [`HeaderChain::branch_for`] gives the chain as it was where the new branch
//! starts, and [`HeaderChain::work_above`] says which branch to keep.
//! [`sync_headers`](crate::session::sync_headers) does it all.

#![warn(clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

use bitcoin2050_primitives::{BlockHash, BlockHeader, ChainWork};

use crate::chunked_headers::ChunkedHeaders;
use crate::hashed_header::HashedHeader;
use crate::message::{BlockLocator, MessageError};
use crate::network::Network;
use crate::proof_of_work::{ProofOfWorkError, check_proof_of_work_of_hashed};
use crate::shared_block_heights::SharedBlockHeights;

/// Entries of a locator taken one by one from the tip before the steps double.
const DENSE_LOCATOR_ENTRIES: usize = 10;

/// A block height: the number of blocks between a header and the genesis.
pub type BlockHeight = u32;

/// The headers whose times give the median time past of the next one.
const MEDIAN_TIME_SPAN: usize = 11;

/// The most headers a chain stores, genesis included: a memory budget chosen by the caller,
/// since nothing here bounds a chain by its work (module documentation). About 100 bytes per
/// header in memory ([`HeaderChain::heap_bytes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderBudget(NonZeroUsize);

/// Headers in [`HeaderBudget::DEFAULT`]: 2^21. At one block per ten minutes, that is
/// about 40 years of blocks, more than twice the main network's height at the end of
/// 2026 (under 1,000,000, *inferred* from 144 blocks a day since January 2009), and
/// about 200 MB at 100 bytes per header.
const DEFAULT_MAXIMUM_HEADER_COUNT: usize = 1 << 21;

impl HeaderBudget {
    /// The budget of [`HeaderChain::new`]: room for a whole real chain, so that a caller that
    /// syncs one never meets it, while a peer that streams headers without end still stops
    /// there.
    pub const DEFAULT: HeaderBudget = match NonZeroUsize::new(DEFAULT_MAXIMUM_HEADER_COUNT) {
        Some(maximum_header_count) => HeaderBudget(maximum_header_count),
        None => HeaderBudget(NonZeroUsize::MIN),
    };

    /// A budget of `maximum_header_count` headers.
    #[must_use]
    pub const fn new(maximum_header_count: NonZeroUsize) -> Self {
        HeaderBudget(maximum_header_count)
    }

    /// The most headers the chain stores.
    #[must_use]
    pub const fn maximum_header_count(self) -> usize {
        self.0.get()
    }
}

/// Why headers cannot be appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderChainError {
    /// The header does not extend our tip, and is not already in the chain.
    DoesNotExtendTip {
        /// The height it would have had.
        height: BlockHeight,
        /// The block it claims to follow.
        previous_block_hash: BlockHash,
        /// Our tip.
        tip_hash: BlockHash,
    },
    /// The header's proof of work is invalid.
    InvalidProofOfWork {
        /// The height it would have had.
        height: BlockHeight,
        /// What is wrong.
        error: ProofOfWorkError,
    },
    /// The header is not later than the median time of the eleven before it.
    TimeTooOld {
        /// The height it would have had.
        height: BlockHeight,
        /// Its time.
        time: u32,
        /// The median time past it must exceed.
        median_time_past: u32,
    },
    /// The chain already holds its whole budget of headers.
    HeaderBudgetExceeded {
        /// The budget, in headers.
        limit: usize,
    },
    /// The chain is longer than a height can count.
    HeightOverflow,
    /// The locator could not be built (more than nodes accept; not reachable).
    Locator(MessageError),
}

impl fmt::Display for HeaderChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderChainError::DoesNotExtendTip {
                height,
                previous_block_hash,
                tip_hash,
            } => write!(
                formatter,
                "header at height {height} follows {previous_block_hash}, our tip is {tip_hash}"
            ),
            HeaderChainError::InvalidProofOfWork { height, error } => {
                write!(formatter, "header at height {height}: {error}")
            }
            HeaderChainError::TimeTooOld {
                height,
                time,
                median_time_past,
            } => write!(
                formatter,
                "header at height {height} has time {time}, not after the median time past {median_time_past}"
            ),
            HeaderChainError::HeaderBudgetExceeded { limit } => {
                write!(
                    formatter,
                    "the chain already holds its budget of {limit} headers"
                )
            }
            HeaderChainError::HeightOverflow => formatter.write_str("chain height overflow"),
            HeaderChainError::Locator(message_error) => {
                write!(formatter, "locator: {message_error}")
            }
        }
    }
}

impl Error for HeaderChainError {}

/// How many of the headers given were new.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AppendOutcome {
    /// Headers that extended the chain.
    pub appended_count: usize,
    /// Headers already in the chain, skipped.
    pub already_known_count: usize,
}

/// Headers from the genesis to the tip, each checked for chaining, proof of work and
/// median time past, within a budget.
#[derive(Debug, Clone)]
pub struct HeaderChain {
    network: Network,
    budget: HeaderBudget,
    /// In chunks that a copy of the chain shares.
    headers: ChunkedHeaders,
    /// The hash of the last header. The others are computed from their headers when
    /// asked: a list of every hash would take 32 bytes a header more, 32 MiB on the main
    /// network.
    tip_hash: BlockHash,
    /// The headers the index has room for, grown by doubling within the budget.
    reserved_header_count: usize,
    /// The height of each header, by its hash, a candidate checked against the hash of
    /// the header at its height: 16 MiB on the main network, where a `HashMap` would take 74 bytes
    /// a header. Its own, or the index other chains share ([`SharedBlockHeights`], [`HeaderChain::with_shared_heights`]).
    heights_by_hash: SharedBlockHeights,
}

impl HeaderChain {
    /// A chain holding only the genesis header of `network`, within
    /// [`HeaderBudget::DEFAULT`].
    #[must_use]
    pub fn new(network: Network) -> Self {
        HeaderChain::with_budget(network, HeaderBudget::DEFAULT)
    }

    /// A chain holding only the genesis header of `network`, that stores at most
    /// `budget` headers.
    #[must_use]
    pub fn with_budget(network: Network, budget: HeaderBudget) -> Self {
        HeaderChain::with_shared_heights(network, budget, SharedBlockHeights::new())
    }

    /// A chain holding only the genesis header of `network`, within `budget`, whose heights are
    /// recorded in `heights`, an index other chains share: the chain finds its own headers in
    /// it, checked against their hashes, whatever the others recorded
    /// ([`crate::shared_block_heights`]).
    #[must_use]
    pub fn with_shared_heights(
        network: Network,
        budget: HeaderBudget,
        heights: SharedBlockHeights,
    ) -> Self {
        let genesis_header = network.genesis_header();
        let genesis_hash = genesis_header.block_hash();
        let mut headers = ChunkedHeaders::new();
        headers.push_within(genesis_header, budget.maximum_header_count());
        heights.record(&genesis_hash, 0);
        HeaderChain {
            network,
            budget,
            headers,
            tip_hash: genesis_hash,
            reserved_header_count: 1,
            heights_by_hash: heights,
        }
    }

    /// A chain holding only the genesis header again, of the same network and budget,
    /// recording its heights in the same index: what a sync that forgets its chain
    /// starts from, without a second index while the chains it published still read the
    /// first.
    #[must_use]
    pub fn restarted(&self) -> HeaderChain {
        HeaderChain::with_shared_heights(self.network, self.budget, self.heights_by_hash.clone())
    }

    /// The same chain up to `height`, its full chunks of headers shared with this one, and its index of heights, which keeps
    /// what either records: [`Self::branch_for`] gives a branch that may be let go. `None` above the tip.
    #[must_use]
    pub fn up_to(&self, height: BlockHeight) -> Option<HeaderChain> {
        let tip_hash = self.hash_at(height)?;
        let header_count = usize::try_from(height).ok()?.checked_add(1)?;
        let mut shortened = self.clone();
        shortened.headers.truncate(header_count);
        shortened.tip_hash = tip_hash;
        Some(shortened)
    }

    /// The chain that `headers` extend, when they leave this one below its tip: this chain up to the block
    /// that the first header it does not hold follows. `None` when that header follows the tip, or a
    /// block that is not here.
    ///
    /// It has an index of heights of its own, 16 MiB at most on the main network: a branch that is not kept leaves nothing in
    /// memory.
    #[must_use]
    pub fn branch_for(&self, headers: &[BlockHeader]) -> Option<HeaderChain> {
        let first_unknown = headers
            .iter()
            .find(|header| self.height_of(&header.block_hash()).is_none())?;
        if first_unknown.previous_block_hash == self.tip_hash {
            return None;
        }
        let fork_height = self.height_of(&first_unknown.previous_block_hash)?;
        let mut branch = self.up_to(fork_height)?;
        branch.heights_by_hash = self.heights_by_hash.apart_for(&branch.headers);
        Some(branch)
    }

    /// The work of the blocks above `height`: between two chains that share their blocks up to there, the
    /// one with more is the one nodes follow. Each header met the target it states ([`Self::append`]).
    #[must_use]
    pub fn work_above(&self, height: BlockHeight) -> ChainWork {
        let mut work = ChainWork::ZERO;
        let mut last_target = 0;
        let mut work_of_last_target = ChainWork::ZERO;
        for block_height in height.saturating_add(1)..=self.tip_height() {
            let Some(header) = self.header_at(block_height) else {
                break;
            };
            // Two thousand blocks in a row have one target: it is worked out once.
            if header.bits != last_target {
                last_target = header.bits;
                work_of_last_target = ChainWork::of_target(header.bits);
            }
            work = work.plus(work_of_last_target);
        }
        work
    }

    /// The index its heights are recorded in, which the chains built from its headers
    /// share.
    #[must_use]
    pub fn block_heights(&self) -> &SharedBlockHeights {
        &self.heights_by_hash
    }

    /// The network of the chain.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The most headers the chain stores.
    #[must_use]
    pub fn budget(&self) -> HeaderBudget {
        self.budget
    }

    /// The height of the tip; the genesis is at height 0.
    #[must_use]
    pub fn tip_height(&self) -> BlockHeight {
        let header_count = self.headers.len();
        BlockHeight::try_from(header_count.saturating_sub(1)).unwrap_or(BlockHeight::MAX)
    }

    /// The hash of the tip.
    #[must_use]
    pub fn tip_hash(&self) -> BlockHash {
        self.tip_hash
    }

    /// The header at `height`, if the chain is that long.
    #[must_use]
    pub fn header_at(&self, height: BlockHeight) -> Option<&BlockHeader> {
        self.headers.get(usize::try_from(height).ok()?)
    }

    /// The bytes it holds: its header chunks (shared with the chains that copied them, counted
    /// here) and its index of hashes (shared with other chains, counted here too).
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.headers
            .heap_bytes()
            .saturating_add(self.heights_by_hash.heap_bytes())
    }

    /// Every header from the genesis to the tip, in chunks a copy shares: enough to serve them
    /// to peers without a second copy.
    #[must_use]
    pub fn headers(&self) -> &ChunkedHeaders {
        &self.headers
    }

    /// Takes from `other` the full chunks of headers it holds the same as this chain, at
    /// the same heights ([`ChunkedHeaders::share_equal_chunks_of`]); returns the chunks
    /// taken.
    pub fn share_header_chunks_of(&mut self, other: &ChunkedHeaders) -> usize {
        self.headers.share_equal_chunks_of(other)
    }

    /// The hash of the header at `height`, if the chain is that long: computed from the
    /// header, the chain keeping no list of hashes.
    #[must_use]
    pub fn hash_at(&self, height: BlockHeight) -> Option<BlockHash> {
        let header = self.header_at(height)?;
        Some(header.block_hash())
    }

    /// Headers stored, genesis included: never more than the budget.
    #[must_use]
    pub fn stored_header_count(&self) -> usize {
        self.headers.len()
    }

    /// Room reserved for headers: never more than the budget, so that the budget bounds
    /// the memory and not only the count.
    #[must_use]
    pub fn reserved_header_capacity(&self) -> usize {
        self.headers.capacity().max(self.reserved_header_count)
    }

    /// The height of the header whose hash is `block_hash`, if it is in the chain.
    #[must_use]
    pub fn height_of(&self, block_hash: &BlockHash) -> Option<BlockHeight> {
        let is_held_at = |height: u32| self.hash_at(height).as_ref() == Some(block_hash);
        self.heights_by_hash.height_of(block_hash, is_held_at)
    }

    /// Appends headers in order. Headers already in the chain are skipped; each other
    /// header must follow the tip, carry valid proof of work and be later than the
    /// median time past, and the chain must have room for it.
    ///
    /// # Errors
    ///
    /// [`HeaderChainError::DoesNotExtendTip`], [`HeaderChainError::InvalidProofOfWork`],
    /// [`HeaderChainError::TimeTooOld`] or [`HeaderChainError::HeaderBudgetExceeded`]
    /// for the first header at fault; the headers before it stay appended.
    pub fn append(&mut self, headers: &[BlockHeader]) -> Result<AppendOutcome, HeaderChainError> {
        self.append_hashed(&HashedHeader::of_each(headers))
    }

    /// [`HeaderChain::append`] of headers whose hashes are known.
    ///
    /// # Errors
    ///
    /// Those of [`HeaderChain::append`].
    pub fn append_hashed(
        &mut self,
        headers: &[HashedHeader],
    ) -> Result<AppendOutcome, HeaderChainError> {
        let mut outcome = AppendOutcome::default();
        for hashed in headers {
            if self.height_of(&hashed.block_hash()).is_some() {
                outcome.already_known_count = outcome.already_known_count.saturating_add(1);
                continue;
            }
            self.append_one(hashed)?;
            outcome.appended_count = outcome.appended_count.saturating_add(1);
        }
        Ok(outcome)
    }

    fn append_one(&mut self, hashed: &HashedHeader) -> Result<(), HeaderChainError> {
        let (header, block_hash) = (hashed.header(), hashed.block_hash());
        let height = self
            .tip_height()
            .checked_add(1)
            .ok_or(HeaderChainError::HeightOverflow)?;
        let tip_hash = self.tip_hash();
        if header.previous_block_hash != tip_hash {
            return Err(HeaderChainError::DoesNotExtendTip {
                height,
                previous_block_hash: header.previous_block_hash,
                tip_hash,
            });
        }
        check_proof_of_work_of_hashed(hashed, self.network)
            .map_err(|error| HeaderChainError::InvalidProofOfWork { height, error })?;
        let median_time_past = self.median_time_past_of_tip();
        if header.time <= median_time_past {
            return Err(HeaderChainError::TimeTooOld {
                height,
                time: header.time,
                median_time_past,
            });
        }
        self.reserve_one_within_budget()?;
        let room_left = self
            .budget
            .maximum_header_count()
            .saturating_sub(self.headers.len());
        self.headers.push_within(*header, room_left);
        self.tip_hash = block_hash;
        self.heights_by_hash.record(&block_hash, height);
        Ok(())
    }

    /// The median of the times of the tip and of the ten headers before it, or of all of them
    /// near the genesis.
    fn median_time_past_of_tip(&self) -> u32 {
        let first_index = self.headers.len().saturating_sub(MEDIAN_TIME_SPAN);
        let mut times = Vec::with_capacity(MEDIAN_TIME_SPAN);
        for index in first_index..self.headers.len() {
            if let Some(header) = self.headers.get(index) {
                times.push(header.time);
            }
        }
        times.sort_unstable();
        let middle_index = times.len() / 2;
        times.get(middle_index).copied().unwrap_or(0)
    }

    /// Makes room for one more header, growing by doubling but never past the budget.
    fn reserve_one_within_budget(&mut self) -> Result<(), HeaderChainError> {
        let limit = self.budget.maximum_header_count();
        let stored = self.headers.len();
        if stored >= limit {
            return Err(HeaderChainError::HeaderBudgetExceeded { limit });
        }
        if stored == self.reserved_header_count {
            let room_left = limit.saturating_sub(stored);
            let growth = stored.max(1).min(room_left);
            self.reserved_header_count = self.reserved_header_count.saturating_add(growth);
            self.heights_by_hash
                .reserve_total(self.reserved_header_count);
        }
        Ok(())
    }

    /// The locator of the tip: [`HeaderChain::locator_from`].
    ///
    /// # Errors
    ///
    /// As [`HeaderChain::locator_from`].
    pub fn locator(&self) -> Result<BlockLocator, HeaderChainError> {
        self.locator_from(self.tip_height())
    }

    /// The locator of the block at `start_height`, or of the tip when the chain ends before,
    /// built as nodes build it: the ten newest hashes, then steps that double, then the
    /// genesis.
    ///
    /// # Errors
    ///
    /// [`HeaderChainError::Locator`] if it held more hashes than nodes accept, which a 32-bit
    /// height cannot reach (at most 10 + 32 + 1 entries).
    pub fn locator_from(
        &self,
        start_height: BlockHeight,
    ) -> Result<BlockLocator, HeaderChainError> {
        let mut hashes = Vec::new();
        let mut height = start_height.min(self.tip_height());
        let mut step: BlockHeight = 1;
        while let Some(hash) = self.hash_at(height) {
            hashes.push(hash);
            if height == 0 {
                break;
            }
            height = height.saturating_sub(step);
            if hashes.len() > DENSE_LOCATOR_ENTRIES {
                step = step.saturating_mul(2);
            }
        }
        BlockLocator::new(hashes).map_err(HeaderChainError::Locator)
    }
}
