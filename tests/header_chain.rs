// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The chain of synced headers: chaining, proof of work, already known headers, and the locator
//! nodes expect.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a failing unwrap or panic is the test failure, with its location"
)]

use bitcoin2050_p2p::chunked_headers::HEADER_CHUNK_LEN;
use bitcoin2050_p2p::constants::MAX_LOCATOR_HASHES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};
use std::num::NonZeroUsize;

use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::header_chain::{AppendOutcome, HeaderBudget, HeaderChain, HeaderChainError};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::{
    ProofOfWorkError, check_proof_of_work, check_proof_of_work_of_hashed,
};

const NETWORK: Network = Network::Regtest;
const REGTEST_BITS: u32 = 0x207f_ffff;

fn budget(maximum_header_count: usize) -> HeaderBudget {
    HeaderBudget::new(NonZeroUsize::new(maximum_header_count).unwrap())
}

/// `header` with the first nonce, from its own, that gives valid regtest proof of work
/// (about two tries).
fn with_valid_proof_of_work(mut header: BlockHeader) -> BlockHeader {
    while check_proof_of_work(&header, NETWORK).is_err() {
        header.nonce += 1;
    }
    header
}

/// A regtest header on top of `previous`, mined by trying nonces (about two tries).
fn mine_on(previous: &BlockHeader, salt: u8) -> BlockHeader {
    with_valid_proof_of_work(BlockHeader {
        version: 0x2000_0000,
        previous_block_hash: previous.block_hash(),
        merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([salt; 32])),
        time: previous.time + 600,
        bits: REGTEST_BITS,
        nonce: 0,
    })
}

fn mined_headers(count: usize) -> Vec<BlockHeader> {
    let mut headers = Vec::with_capacity(count);
    let mut previous = NETWORK.genesis_header();
    for index in 0..count {
        let header = mine_on(&previous, u8::try_from(index % 251).unwrap());
        headers.push(header);
        previous = header;
    }
    headers
}

#[test]
fn passing_mined_headers_extend_the_chain_in_order() {
    let headers = mined_headers(300);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    let outcome = chain.append(&headers).unwrap();
    assert_eq!(
        outcome,
        AppendOutcome {
            appended_count: 300,
            already_known_count: 0
        }
    );
    assert_eq!(chain.tip_height(), 300);
    assert_eq!(chain.tip_hash(), headers[299].block_hash());
    assert_eq!(chain.height_of(&headers[9].block_hash()), Some(10));
    assert_eq!(chain.header_at(0), Some(&NETWORK.genesis_header()));
}

#[test]
fn breaking_a_header_that_does_not_follow_the_tip_is_refused() {
    let headers = mined_headers(3);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    let result = chain.append(&headers[1..]);
    assert_eq!(
        result,
        Err(HeaderChainError::DoesNotExtendTip {
            height: 1,
            previous_block_hash: headers[0].block_hash(),
            tip_hash: NETWORK.genesis_block_hash()
        })
    );
    assert_eq!(chain.tip_height(), 0, "nothing appended");
}

#[test]
fn breaking_a_header_without_proof_of_work_is_refused_after_the_valid_ones() {
    let mut headers = mined_headers(5);
    let mut bad_header = headers[4];
    while check_proof_of_work(&bad_header, NETWORK).is_ok() {
        bad_header.nonce += 1;
    }
    headers[4] = bad_header;
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    let result = chain.append(&headers);
    assert_eq!(
        result,
        Err(HeaderChainError::InvalidProofOfWork {
            height: 5,
            error: ProofOfWorkError::HashAboveTarget {
                block_hash: bad_header.block_hash(),
                bits: REGTEST_BITS
            }
        })
    );
    assert_eq!(chain.tip_height(), 4, "the four valid headers stay");
}

#[test]
fn neutral_headers_already_known_are_skipped() {
    let headers = mined_headers(20);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers[..15]).unwrap();
    let outcome = chain.append(&headers[10..]).unwrap();
    assert_eq!(
        outcome,
        AppendOutcome {
            appended_count: 5,
            already_known_count: 5
        }
    );
    assert_eq!(chain.tip_height(), 20);
}

/// The locator of the network, written on heights: the reference the locator must match.
fn network_locator_heights(tip_height: u32) -> Vec<u32> {
    let mut heights = Vec::new();
    let mut height = tip_height;
    let mut step = 1;
    loop {
        heights.push(height);
        if height == 0 {
            return heights;
        }
        height = height.saturating_sub(step);
        if heights.len() > 10 {
            // The step never gets this far on a real chain; saturating keeps the model defined
            // for the 32-bit extreme checked below.
            step = step.saturating_mul(2);
        }
    }
}

#[test]
fn derived_the_locator_is_the_one_nodes_build() {
    let headers = mined_headers(1_500);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers).unwrap();
    let locator = chain.locator().unwrap();
    let expected: Vec<BlockHash> = network_locator_heights(1_500)
        .into_iter()
        .map(|height| chain.hash_at(height).unwrap())
        .collect();
    assert_eq!(locator.hashes(), expected.as_slice());
    assert_eq!(locator.hashes().first(), Some(&chain.tip_hash()));
    assert_eq!(locator.hashes().last(), Some(&NETWORK.genesis_block_hash()));
    assert!(network_locator_heights(u32::MAX).len() <= MAX_LOCATOR_HASHES);
}

#[test]
fn inverse_a_genesis_only_chain_has_a_one_hash_locator() {
    let chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    let locator = chain.locator().unwrap();
    assert_eq!(locator.hashes(), &[NETWORK.genesis_block_hash()]);
}

/// The chain stores no more headers than its budget, and reserves no more room than it either;
/// the header past the budget is refused before it is stored.
#[test]
fn derived_header_chain_memory_stays_under_its_budget() {
    let limit = 1_000;
    let headers = mined_headers(1_500);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(limit));
    let result = chain.append(&headers);
    assert_eq!(
        result,
        Err(HeaderChainError::HeaderBudgetExceeded { limit })
    );
    assert_eq!(chain.stored_header_count(), limit, "genesis included");
    assert!(
        chain.reserved_header_capacity() <= limit,
        "room reserved: {}",
        chain.reserved_header_capacity()
    );
}

/// The main network's height stays under a million blocks at the end of 2026 (*inferred*
/// from 144 blocks a day since January 2009): the default budget must hold twice that.
const MAINNET_HEIGHT_UPPER_BOUND_END_2026: usize = 1_000_000;

/// A chain built with [`HeaderChain::new`] can hold a whole real chain: the default budget is
/// bounded yet holds twice the main network's height.
#[test]
fn derived_a_chain_built_without_a_budget_gets_the_default_bounded_budget() {
    let chain = HeaderChain::new(NETWORK);
    assert_eq!(chain.budget(), HeaderBudget::DEFAULT);
    let default_header_count = HeaderBudget::DEFAULT.maximum_header_count();
    assert!(
        default_header_count >= 2 * MAINNET_HEIGHT_UPPER_BOUND_END_2026,
        "default budget: {default_header_count} headers"
    );
}

/// The default constructor and an explicit budget append the same headers the same way.
#[test]
fn neutral_the_default_constructor_appends_like_an_explicit_budget() {
    let headers = mined_headers(30);
    let mut default_chain = HeaderChain::new(NETWORK);
    let mut explicit_chain = HeaderChain::with_budget(NETWORK, budget(100));
    assert_eq!(
        default_chain.append(&headers),
        explicit_chain.append(&headers)
    );
    assert_eq!(default_chain.tip_hash(), explicit_chain.tip_hash());
    assert_eq!(default_chain.tip_height(), 30);
}

/// Nodes refuse it as `time-too-old`. A header whose time is not after the median of the eleven
/// before it is refused, so a chain of headers dated 0 stops at its first header.
#[test]
fn breaking_a_header_older_than_the_median_time_past_is_refused() {
    let headers = mined_headers(12);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100));
    chain.append(&headers).unwrap();
    let mut sorted_times: Vec<u32> = headers[1..].iter().map(|header| header.time).collect();
    sorted_times.sort_unstable();
    let median_time_past = sorted_times[sorted_times.len() / 2];
    let too_old = with_valid_proof_of_work(BlockHeader {
        time: median_time_past,
        ..mine_on(headers.last().unwrap(), 7)
    });
    let result = chain.append(&[too_old]);
    assert_eq!(
        result,
        Err(HeaderChainError::TimeTooOld {
            height: 13,
            time: median_time_past,
            median_time_past
        })
    );
    let dated_zero = with_valid_proof_of_work(BlockHeader {
        time: 0,
        ..mine_on(&NETWORK.genesis_header(), 1)
    });
    let mut fresh_chain = HeaderChain::with_budget(NETWORK, budget(100));
    let genesis_time = NETWORK.genesis_header().time;
    assert_eq!(
        fresh_chain.append(&[dated_zero]),
        Err(HeaderChainError::TimeTooOld {
            height: 1,
            time: 0,
            median_time_past: genesis_time
        })
    );
}

/// The heights are indexed by 31 bits of each hash, checked against the chain's own
/// hashes: a hash that shares those bits with a header of the chain, and no other, is
/// not in the chain, while every header's own hash gives its height.
#[test]
fn breaking_a_hash_sharing_the_indexed_bits_of_a_header_is_not_in_the_chain() {
    let headers = mined_headers(50);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(1_000));
    chain.append(&headers).unwrap();
    let known_hash = headers[20].block_hash();
    let mut lookalike_bytes = *known_hash.as_hash().as_bytes();
    lookalike_bytes[31] ^= 0xff;
    let lookalike = BlockHash::from_hash(Hash256::from_bytes(lookalike_bytes));

    assert_eq!(chain.height_of(&lookalike), None);
    for (height, header) in (1_u32..).zip(&headers) {
        assert_eq!(chain.height_of(&header.block_hash()), Some(height));
    }
    assert_eq!(
        chain.height_of(&NETWORK.genesis_header().block_hash()),
        Some(0)
    );
}

/// Headers of the tests of the hashes computed from their headers: the chain keeps no list of
/// hashes beside its headers.
const COMPUTED_HASH_HEADER_COUNT: usize = 600;

#[test]
fn passing_every_hash_is_computed_from_its_header_and_found_again() {
    let headers = mined_headers(COMPUTED_HASH_HEADER_COUNT);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers).unwrap();

    for (index, header) in headers.iter().enumerate() {
        let height = u32::try_from(index + 1).unwrap();
        assert_eq!(chain.hash_at(height), Some(header.block_hash()));
        assert_eq!(chain.height_of(&header.block_hash()), Some(height));
    }
    assert_eq!(
        chain.hash_at(0),
        Some(NETWORK.genesis_header().block_hash())
    );
}

#[test]
fn breaking_a_height_past_the_tip_has_no_hash() {
    let headers = mined_headers(5);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers).unwrap();

    assert_eq!(chain.hash_at(6), None);
    assert_eq!(chain.hash_at(u32::MAX), None);
    assert!(chain.hash_at(5).is_some());
}

/// Headers already known change neither the tip nor its hash, kept beside the headers.
#[test]
fn neutral_headers_already_known_leave_the_tip_hash_as_it_was() {
    let headers = mined_headers(20);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers).unwrap();
    let tip_hash_before = chain.tip_hash();

    let outcome = chain.append(&headers[..10]).unwrap();

    assert_eq!(outcome.already_known_count, 10);
    assert_eq!(chain.tip_hash(), tip_hash_before);
    assert_eq!(chain.tip_hash(), headers[19].block_hash());
}

/// The height of each hash gives the hash back, and the hash of each height its height.
#[test]
fn inverse_the_height_of_each_hash_gives_the_hash_back() {
    let headers = mined_headers(COMPUTED_HASH_HEADER_COUNT);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100_000));
    chain.append(&headers).unwrap();

    for height in 0..=chain.tip_height() {
        let block_hash = chain.hash_at(height).unwrap();
        assert_eq!(chain.height_of(&block_hash), Some(height));
    }
}

/// The room the chain reserves doubles as it grows, never past its budget, with no list
/// of hashes to size: what bounds the memory is the budget.
#[test]
fn derived_the_reserved_room_doubles_within_the_budget() {
    let headers = mined_headers(100);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(70));

    let refused = chain.append(&headers);

    assert_eq!(
        refused,
        Err(HeaderChainError::HeaderBudgetExceeded { limit: 70 })
    );
    assert_eq!(chain.stored_header_count(), 70);
    assert!(chain.reserved_header_capacity() <= 70);
    assert!(chain.reserved_header_capacity() >= chain.stored_header_count());
}

/// The heap a chain reports is its header chunks and its index, and grows with it.
#[test]
fn derived_the_heap_of_a_chain_grows_with_its_headers_and_counts_them() {
    let mut chain = HeaderChain::new(Network::Regtest);
    let genesis_only = chain.heap_bytes();

    chain.append(&mined_headers(5_000)).unwrap();

    let header_bytes = 5_001 * size_of::<BlockHeader>();
    assert!(chain.heap_bytes() > genesis_only);
    assert!(chain.heap_bytes() >= header_bytes);
    assert!(chain.heap_bytes() >= chain.headers().heap_bytes());
}

/// Two chains that synced the same headers apart keep one copy of them, a full chunk at a time.
#[test]
fn derived_two_chains_of_the_same_headers_share_their_full_chunks() {
    let headers = mined_headers(HEADER_CHUNK_LEN + 10);
    let mut first = HeaderChain::new(Network::Regtest);
    let mut second = HeaderChain::new(Network::Regtest);
    first.append(&headers).unwrap();
    second.append(&headers).unwrap();
    assert_eq!(first.headers().len(), headers.len() + 1);
    assert_eq!(first.headers().last(), headers.last());

    assert_eq!(second.share_header_chunks_of(first.headers()), 1);
    assert_eq!(second.headers().shared_chunk_count(first.headers()), 1);
    assert_eq!(second.share_header_chunks_of(first.headers()), 0);
    assert_eq!(second.headers(), first.headers());
}

/// What `HeaderBudget` tells whoever chooses one: about 100 bytes a header.
#[test]
fn derived_a_header_takes_the_memory_the_budget_is_counted_with() {
    const HEADER_COUNT: usize = 1 << 16;
    const DOCUMENTED_BYTES: usize = 100;
    let mut chain = HeaderChain::new(Network::Regtest);
    for headers in mined_headers(HEADER_COUNT - 1).chunks(2_000) {
        chain.append(headers).unwrap();
    }

    let bytes_per_header = chain.heap_bytes() / chain.stored_header_count();

    assert_eq!(chain.stored_header_count(), HEADER_COUNT);
    assert!(
        bytes_per_header.abs_diff(DOCUMENTED_BYTES) <= DOCUMENTED_BYTES / 10,
        "{bytes_per_header} bytes"
    );
}

/// Chains recording their heights in one index: two chains synced apart, copies of them, and a
/// chain started again.
mod shared_heights {
    use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;

    use super::*;

    #[test]
    fn passing_a_chain_on_a_shared_index_finds_its_headers() {
        let headers = mined_headers(40);
        let heights = SharedBlockHeights::new();
        let mut chain = HeaderChain::with_shared_heights(NETWORK, budget(1_000), heights.clone());

        chain.append(&headers).unwrap();

        assert_eq!(chain.height_of(&headers[29].block_hash()), Some(30));
        assert!(chain.block_heights().is_shared_with(&heights));
        assert_eq!(heights.len(), 41);
    }

    /// A shorter chain sharing the index does not take a header beyond its tip for one of
    /// its own, and still refuses a header that does not follow its tip.
    #[test]
    fn breaking_a_header_only_the_other_chain_holds_is_not_known_here() {
        let headers = mined_headers(40);
        let heights = SharedBlockHeights::new();
        let mut long_chain =
            HeaderChain::with_shared_heights(NETWORK, budget(1_000), heights.clone());
        long_chain.append(&headers).unwrap();
        let mut short_chain = HeaderChain::with_shared_heights(NETWORK, budget(1_000), heights);
        short_chain.append(&headers[..10]).unwrap();

        assert_eq!(short_chain.height_of(&headers[20].block_hash()), None);
        let refused = short_chain.append(&headers[20..21]);
        assert!(matches!(
            refused,
            Err(HeaderChainError::DoesNotExtendTip { height: 11, .. })
        ));
    }

    /// The second chain appending the same headers records nothing more.
    #[test]
    fn neutral_a_second_chain_appending_the_same_headers_records_nothing_more() {
        let headers = mined_headers(40);
        let mut first = HeaderChain::new(NETWORK);
        first.append(&headers).unwrap();
        let bytes_before = first.block_heights().heap_bytes();
        let mut second = HeaderChain::with_shared_heights(
            NETWORK,
            HeaderBudget::DEFAULT,
            first.block_heights().clone(),
        );

        let outcome = second.append(&headers).unwrap();

        assert_eq!(outcome.appended_count, 40);
        assert_eq!(first.block_heights().len(), 41);
        assert_eq!(first.block_heights().heap_bytes(), bytes_before);
    }

    /// A chain started again holds only the genesis block, on the same index, and syncs
    /// its headers anew as a fresh chain would.
    #[test]
    fn inverse_a_restarted_chain_keeps_the_index_and_appends_again() {
        let headers = mined_headers(30);
        let mut chain = HeaderChain::with_budget(NETWORK, budget(500));
        chain.append(&headers).unwrap();

        let mut restarted = chain.restarted();

        assert_eq!(restarted.tip_height(), 0);
        assert_eq!(restarted.height_of(&headers[5].block_hash()), None);
        assert_eq!(restarted.budget(), chain.budget());
        assert!(
            restarted
                .block_heights()
                .is_shared_with(chain.block_heights())
        );
        restarted.append(&headers).unwrap();
        assert_eq!(restarted.tip_hash(), chain.tip_hash());
        assert_eq!(chain.block_heights().len(), 31);
    }

    /// A chain's own index and a shared one answer alike, header for header.
    #[test]
    fn derived_an_own_index_and_a_shared_one_answer_alike() {
        let headers = mined_headers(60);
        let mut own = HeaderChain::with_budget(NETWORK, budget(1_000));
        let mut shared = HeaderChain::with_shared_heights(
            NETWORK,
            budget(1_000),
            SharedBlockHeights::recording(&own.headers().clone()),
        );

        own.append(&headers).unwrap();
        shared.append(&headers).unwrap();

        for header in &headers {
            let block_hash = header.block_hash();
            assert_eq!(own.height_of(&block_hash), shared.height_of(&block_hash));
        }
        assert_eq!(own.locator().unwrap(), shared.locator().unwrap());
    }
}

/// A chain cut at a height is the chain that never went further: it takes the same headers
/// again, or another branch, and the chain it came from stays as it was.
#[test]
fn passing_a_chain_cut_at_a_height_goes_on_from_there() {
    let headers = mined_headers(20);
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&headers).unwrap();
    let other_branch = mine_on(&headers[11], 200);

    let mut cut = chain.up_to(12).unwrap();
    assert_eq!(cut.tip_height(), 12);
    assert_eq!(cut.tip_hash(), headers[11].block_hash());
    assert_eq!(cut.height_of(&headers[12].block_hash()), None);
    cut.append(&[other_branch]).unwrap();

    assert_eq!(cut.tip_hash(), other_branch.block_hash());
    assert_eq!(chain.tip_hash(), headers[19].block_hash());
    assert_eq!(chain.height_of(&headers[12].block_hash()), Some(13));
}

#[test]
fn breaking_a_chain_is_not_cut_above_its_tip() {
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&mined_headers(3)).unwrap();

    assert!(chain.up_to(4).is_none());
}

#[test]
fn neutral_a_chain_cut_at_its_tip_is_the_same_chain() {
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&mined_headers(3)).unwrap();

    let cut = chain.up_to(3).unwrap();

    assert_eq!(cut.tip_hash(), chain.tip_hash());
    assert_eq!(cut.stored_header_count(), chain.stored_header_count());
}

/// The other end: cut at the genesis block, a chain starts again.
#[test]
fn inverse_a_chain_cut_at_the_genesis_block_takes_every_header_again() {
    let headers = mined_headers(5);
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&headers).unwrap();

    let mut cut = chain.up_to(0).unwrap();
    let outcome = cut.append(&headers).unwrap();

    assert_eq!(outcome.appended_count, 5);
    assert_eq!(cut.tip_hash(), chain.tip_hash());
}

/// The locator of a chain cut at a height is the one of a chain synced that far.
#[test]
fn derived_a_chain_cut_at_a_height_has_the_locator_of_one_synced_to_it() {
    let headers = mined_headers(40);
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&headers).unwrap();
    let mut synced_that_far = HeaderChain::new(NETWORK);
    synced_that_far.append(&headers[..25]).unwrap();

    let cut = chain.up_to(25).unwrap();

    let expected = synced_that_far.locator().unwrap();
    assert_eq!(cut.locator().unwrap(), expected);
    assert_eq!(chain.locator_from(25).unwrap(), expected);
}

#[test]
fn neutral_a_locator_from_above_the_tip_is_the_tips() {
    let mut chain = HeaderChain::new(NETWORK);
    chain.append(&mined_headers(15)).unwrap();

    assert_eq!(chain.locator_from(1_000).unwrap(), chain.locator().unwrap());
}

/// Each header keeps its own hash, however many are hashed together, and the chain that takes them is the same.
#[test]
fn derived_headers_hashed_together_are_those_hashed_alone() {
    let headers = mined_headers(37);
    for count in [0, 1, 7, 8, 9, 37] {
        let hashed = HashedHeader::of_each(&headers[..count]);

        let alone: Vec<_> = headers[..count]
            .iter()
            .copied()
            .map(HashedHeader::new)
            .collect();
        assert_eq!(hashed, alone);
        for (one, header) in hashed.iter().zip(&headers) {
            assert_eq!(
                (one.header(), one.block_hash()),
                (header, header.block_hash())
            );
        }
    }
    let (mut by_hashed, mut by_headers) = (HeaderChain::new(NETWORK), HeaderChain::new(NETWORK));
    by_headers.append(&headers).unwrap();
    by_hashed
        .append_hashed(&HashedHeader::of_each(&headers))
        .unwrap();
    assert_eq!(by_hashed.tip_hash(), by_headers.tip_hash());
    assert_eq!(by_hashed.tip_height(), 37);
}

/// A header without its proof of work is refused with the same words, whether its hash was known or not.
#[test]
fn breaking_a_known_hash_above_the_target_is_refused_alike() {
    let mut header = mined_headers(1)[0];
    while check_proof_of_work(&header, NETWORK).is_ok() {
        header.nonce += 1;
    }

    let refusal = check_proof_of_work_of_hashed(&HashedHeader::new(header), NETWORK);

    let expected = ProofOfWorkError::HashAboveTarget {
        block_hash: header.block_hash(),
        bits: header.bits,
    };
    assert_eq!(refusal, Err(expected));
    assert_eq!(check_proof_of_work(&header, NETWORK), Err(expected));
}

/// Two hashes are enough for a header of [`REGTEST_BITS`]; one of these takes 512.
const HARDER_BITS: u32 = 0x1f7f_ffff;

/// The clocks of miners disagree, and a real chain goes back in time now and then: the median is that of the times in order.
#[test]
fn breaking_the_median_of_times_that_go_back_and_forth_is_the_limit() {
    let genesis_time = NETWORK.genesis_header().time;
    let mined_at = |previous: &BlockHeader, time: u32| {
        with_valid_proof_of_work(BlockHeader {
            time,
            ..mine_on(previous, 0)
        })
    };
    // The eleven last are 5 to 11, then 50, 8, 60 and 9: the sixth of them in order is 9, and 10 stands in the middle.
    let minutes = (1..=11).chain([50, 8, 60, 9]);
    let mut chain = HeaderChain::new(NETWORK);
    let mut last = NETWORK.genesis_header();
    for minute in minutes {
        last = mined_at(&last, genesis_time + 60 * minute);
        chain.append(&[last]).unwrap();
    }
    let median_time_past = genesis_time + 60 * 9;

    let refused = chain.append(&[mined_at(&last, median_time_past)]);
    let accepted = chain.append(&[mined_at(&last, median_time_past + 1)]);

    let too_old = HeaderChainError::TimeTooOld {
        height: 16,
        time: median_time_past,
        median_time_past,
    };
    assert_eq!(refused, Err(too_old));
    assert_eq!(accepted.map(|outcome| outcome.appended_count), Ok(1));
}

/// One hard block between easy ones: each counts for its own work.
#[test]
fn derived_the_work_of_a_chain_whose_difficulty_changes_is_the_sum() {
    let mut chain = HeaderChain::new(NETWORK);
    let mut last = NETWORK.genesis_header();
    for bits in [REGTEST_BITS, HARDER_BITS, REGTEST_BITS] {
        last = with_valid_proof_of_work(BlockHeader {
            bits,
            ..mine_on(&last, 0)
        });
        chain.append(&[last]).unwrap();
    }

    assert_eq!(chain.work_above(0).hashes(), 2 + 512 + 2);
    assert_eq!(chain.work_above(1).hashes(), 512 + 2);
}

/// A stranger gives a branch with less work, again and again: each is let go, and leaves nothing behind.
#[test]
fn breaking_branches_that_are_not_kept_leave_nothing_in_memory() {
    const BRANCHES: u8 = 40;
    const BRANCH_LENGTH: usize = 500;
    let genesis_header = NETWORK.genesis_header();
    let mut chain = HeaderChain::with_budget(NETWORK, budget(1_000));
    chain.append(&mined_headers(900)).unwrap();
    let bytes_before = chain.heap_bytes();

    for salt in 0..BRANCHES {
        let first = with_valid_proof_of_work(BlockHeader {
            time: genesis_header.time + 1,
            ..mine_on(&genesis_header, salt)
        });
        let mut headers = vec![first];
        while headers.len() < BRANCH_LENGTH {
            headers.push(mine_on(&headers[headers.len() - 1], salt));
        }
        let mut branch = chain.branch_for(&headers).unwrap();
        branch.append(&headers).unwrap();
        assert_eq!(branch.tip_height(), 500);
        assert!(branch.work_above(0) < chain.work_above(0));
    }

    assert_eq!(chain.stored_header_count(), 901);
    assert_eq!(chain.heap_bytes(), bytes_before);
}

/// The budget bounds the memory, and not only the count, for a chain that was copied too.
#[test]
fn derived_the_room_of_a_copied_chain_stays_within_the_budget() {
    let headers = mined_headers(61);
    let mut chain = HeaderChain::with_budget(NETWORK, budget(100));
    chain.append(&headers[..60]).unwrap();
    let published = chain.clone();

    chain.append(&headers[60..]).unwrap();

    let reserved = chain.reserved_header_capacity();
    assert!(reserved <= 100, "{reserved}");
    assert_eq!(published.tip_height(), 60);
}
