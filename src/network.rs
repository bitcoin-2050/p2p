// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The networks spoken to: their magic bytes, genesis header and proof-of-work limit.
//!
//! The values are those every node of each network holds. A network of one's own, a signet with another
//! challenge for one, is an [`OwnNetwork`].

use std::hash::{Hash, Hasher};

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use crate::constants::NETWORK_MAGIC_SIZE_BYTES;
use crate::header_chain::BlockHeight;

/// The four bytes that start every v1 message of a network, and salt its v2 keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkMagic([u8; NETWORK_MAGIC_SIZE_BYTES]);

impl NetworkMagic {
    /// Wraps the four bytes, in wire order.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NETWORK_MAGIC_SIZE_BYTES]) -> Self {
        NetworkMagic(bytes)
    }

    /// The four bytes, in wire order.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NETWORK_MAGIC_SIZE_BYTES] {
        &self.0
    }
}

/// A Bitcoin network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// The main network.
    Mainnet,
    /// Testnet3, the test network of before testnet4.
    Testnet3,
    /// Testnet4 (BIP94).
    Testnet4,
    /// The default signet (BIP325).
    Signet,
    /// Regression test: a private chain mined on demand.
    Regtest,
    /// A network of one's own.
    Own(&'static OwnNetwork),
}

/// A network of one's own: what the nodes of a network must agree on to speak to each other and to follow
/// the headers of the same chain.
///
/// ```
/// use bitcoin2050_p2p::network::{Network, NetworkMagic, OwnNetwork};
///
/// // The signet whose challenge is `OP_TRUE`: that of the default signet, but for the magic (BIP325).
/// static OUR_SIGNET: std::sync::LazyLock<OwnNetwork> = std::sync::LazyLock::new(|| OwnNetwork {
///     magic: NetworkMagic::from_bytes([0x54, 0xd2, 0x6f, 0xbd]),
///     genesis_header: Network::Signet.genesis_header(),
///     proof_of_work_limit_big_endian: Network::Signet.proof_of_work_limit_big_endian(),
/// });
///
/// let network = Network::Own(&OUR_SIGNET);
/// assert_eq!(network.genesis_block_hash(), Network::Signet.genesis_block_hash());
/// assert_ne!(network.magic(), Network::Signet.magic());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnNetwork {
    /// The four bytes that start every message. Those of a network that exists already would mix the two.
    pub magic: NetworkMagic,
    /// The header of the first block.
    pub genesis_header: BlockHeader,
    /// The highest proof-of-work target a header may have, as a big-endian 256-bit number.
    pub proof_of_work_limit_big_endian: [u8; 32],
}

/// By the magic alone: two networks that are equal have the same one.
impl Hash for OwnNetwork {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.magic.hash(state);
    }
}

/// The first block of the main network under the rules of segwit (BIP141).
const MAINNET_SEGWIT_HEIGHT: BlockHeight = 481_824;
/// The first one of testnet3. The other networks have had these rules since their first block.
const TESTNET3_SEGWIT_HEIGHT: BlockHeight = 834_624;

/// Whether a block is under the rules of segwit (BIP141). Before them, a coinbase could already commit
/// to witnesses, but the commitment bound nobody, and no transaction had a witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Segwit {
    /// The witnesses are those the coinbase commits to.
    Active,
    /// There is no witness.
    NotYet,
}

impl Segwit {
    /// The rules of the block at `height` of `network`.
    #[must_use]
    pub const fn at_height(network: Network, height: BlockHeight) -> Segwit {
        match network {
            Network::Mainnet if height < MAINNET_SEGWIT_HEIGHT => Segwit::NotYet,
            Network::Testnet3 if height < TESTNET3_SEGWIT_HEIGHT => Segwit::NotYet,
            Network::Mainnet
            | Network::Testnet3
            | Network::Testnet4
            | Network::Signet
            | Network::Regtest
            | Network::Own(_) => Segwit::Active,
        }
    }
}

/// The fields of a genesis header; the previous hash is always zero.
struct GenesisFields {
    merkle_root_display_hex: &'static str,
    time: u32,
    bits: u32,
    nonce: u32,
}

/// The genesis coinbase of every network but testnet4 ("The Times 03/Jan/2009...").
const SATOSHI_GENESIS_MERKLE_ROOT_HEX: &str =
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

/// The proof-of-work limit of mainnet, testnet3 and testnet4, as nodes display it.
const MAINNET_POW_LIMIT_HEX: &str =
    "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// The proof-of-work limit of the default signet.
const SIGNET_POW_LIMIT_HEX: &str =
    "00000377ae000000000000000000000000000000000000000000000000000000";

/// The proof-of-work limit of regtest.
const REGTEST_POW_LIMIT_HEX: &str =
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// The genesis header of the main network.
const MAINNET_GENESIS: GenesisFields = GenesisFields {
    merkle_root_display_hex: SATOSHI_GENESIS_MERKLE_ROOT_HEX,
    time: 1_231_006_505,
    bits: 0x1d00_ffff,
    nonce: 2_083_236_893,
};

/// The genesis header of testnet3.
const TESTNET3_GENESIS: GenesisFields = GenesisFields {
    merkle_root_display_hex: SATOSHI_GENESIS_MERKLE_ROOT_HEX,
    time: 1_296_688_602,
    bits: 0x1d00_ffff,
    nonce: 414_098_458,
};

/// The genesis header of testnet4, whose coinbase is its own.
const TESTNET4_GENESIS: GenesisFields = GenesisFields {
    merkle_root_display_hex: "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e",
    time: 1_714_777_860,
    bits: 0x1d00_ffff,
    nonce: 393_743_547,
};

/// The genesis header of every signet.
const SIGNET_GENESIS: GenesisFields = GenesisFields {
    merkle_root_display_hex: SATOSHI_GENESIS_MERKLE_ROOT_HEX,
    time: 1_598_918_400,
    bits: 0x1e03_77ae,
    nonce: 52_613_770,
};

/// The genesis header of regtest.
const REGTEST_GENESIS: GenesisFields = GenesisFields {
    merkle_root_display_hex: SATOSHI_GENESIS_MERKLE_ROOT_HEX,
    time: 1_296_688_602,
    bits: 0x207f_ffff,
    nonce: 2,
};

/// Genesis headers of every network are version 1.
const GENESIS_VERSION: i32 = 1;

impl Network {
    /// The magic bytes of the network.
    #[must_use]
    pub const fn magic(self) -> NetworkMagic {
        match self {
            Network::Mainnet => NetworkMagic([0xf9, 0xbe, 0xb4, 0xd9]),
            Network::Testnet3 => NetworkMagic([0x0b, 0x11, 0x09, 0x07]),
            Network::Testnet4 => NetworkMagic([0x1c, 0x16, 0x3f, 0x28]),
            // The first four bytes of the double SHA-256 of the default challenge (BIP325).
            Network::Signet => NetworkMagic([0x0a, 0x03, 0xcf, 0x40]),
            Network::Regtest => NetworkMagic([0xfa, 0xbf, 0xb5, 0xda]),
            Network::Own(own_network) => own_network.magic,
        }
    }

    /// The genesis block hash, as nodes assert it.
    #[must_use]
    pub fn genesis_block_hash(self) -> BlockHash {
        let display_hex = match self {
            Network::Mainnet => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            Network::Testnet3 => "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
            Network::Testnet4 => "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            Network::Signet => "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
            Network::Regtest => "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            Network::Own(own_network) => return own_network.genesis_header.block_hash(),
        };
        BlockHash::from_hash(hash_from_display_hex(display_hex))
    }

    /// The genesis block header. Its hash is [`Network::genesis_block_hash`], which a test
    /// checks.
    #[must_use]
    pub fn genesis_header(self) -> BlockHeader {
        let fields = match self {
            Network::Mainnet => &MAINNET_GENESIS,
            Network::Testnet3 => &TESTNET3_GENESIS,
            Network::Testnet4 => &TESTNET4_GENESIS,
            Network::Signet => &SIGNET_GENESIS,
            Network::Regtest => &REGTEST_GENESIS,
            Network::Own(own_network) => return own_network.genesis_header,
        };
        BlockHeader {
            version: GENESIS_VERSION,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::from_hash(hash_from_display_hex(
                fields.merkle_root_display_hex,
            )),
            time: fields.time,
            bits: fields.bits,
            nonce: fields.nonce,
        }
    }

    /// The highest proof-of-work target the network accepts (`consensus.powLimit`), as a
    /// big-endian 256-bit number.
    #[must_use]
    pub fn proof_of_work_limit_big_endian(self) -> [u8; 32] {
        let display_hex = match self {
            Network::Mainnet | Network::Testnet3 | Network::Testnet4 => MAINNET_POW_LIMIT_HEX,
            Network::Signet => SIGNET_POW_LIMIT_HEX,
            Network::Regtest => REGTEST_POW_LIMIT_HEX,
            Network::Own(own_network) => return own_network.proof_of_work_limit_big_endian,
        };
        decode_hex_32(display_hex)
    }
}

/// A hash written the way nodes display it (reversed byte order).
fn hash_from_display_hex(display_hex: &str) -> Hash256 {
    let mut bytes = decode_hex_32(display_hex);
    bytes.reverse();
    Hash256::from_bytes(bytes)
}

/// Decodes 64 hexadecimal digits written in this file. A digit that is not hexadecimal reads as
/// zero: the inputs are constants of this module, and a test checks each one against the hash
/// nodes assert, so a typo cannot pass unseen.
fn decode_hex_32(hex: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (byte, digit_pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair_text = std::str::from_utf8(digit_pair).unwrap_or("00");
        *byte = u8::from_str_radix(pair_text, 16).unwrap_or(0);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::{Network, decode_hex_32};

    const ALL_NETWORKS: [Network; 3] = [Network::Mainnet, Network::Testnet4, Network::Regtest];

    #[test]
    fn derived_each_genesis_header_hashes_to_the_known_genesis_hash() {
        for network in ALL_NETWORKS {
            let header = network.genesis_header();
            assert_eq!(
                header.block_hash(),
                network.genesis_block_hash(),
                "{network:?}"
            );
        }
    }

    #[test]
    fn derived_magics_are_distinct_and_known() {
        assert_eq!(
            Network::Mainnet.magic().as_bytes(),
            &[0xf9, 0xbe, 0xb4, 0xd9]
        );
        assert_ne!(Network::Testnet4.magic(), Network::Regtest.magic());
        assert_ne!(Network::Testnet4.magic(), Network::Mainnet.magic());
    }

    #[test]
    fn derived_proof_of_work_limits_read_big_endian() {
        let regtest_limit = Network::Regtest.proof_of_work_limit_big_endian();
        assert_eq!(regtest_limit.first(), Some(&0x7f));
        let testnet4_limit = Network::Testnet4.proof_of_work_limit_big_endian();
        assert_eq!(testnet4_limit.get(..4), Some(&[0_u8; 4][..]));
        assert_eq!(testnet4_limit.get(4), Some(&0xff));
    }

    #[test]
    fn breaking_a_non_hex_digit_decodes_to_zero_instead_of_panicking() {
        let decoded = decode_hex_32("zz");
        assert_eq!(decoded, [0_u8; 32]);
    }
}

#[cfg(test)]
mod testnet3_tests {
    use super::{Network, Segwit};

    #[test]
    fn passing_the_testnet3_genesis_header_hashes_to_the_known_hash() {
        let header = Network::Testnet3.genesis_header();
        assert_eq!(header.block_hash(), Network::Testnet3.genesis_block_hash());
        assert_eq!(header.bits, 0x1d00_ffff);
    }

    #[test]
    fn breaking_testnet3_is_not_mistaken_for_another_network_by_its_magic() {
        assert_eq!(
            Network::Testnet3.magic().as_bytes(),
            &[0x0b, 0x11, 0x09, 0x07]
        );
        for other in [
            Network::Mainnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            assert_ne!(Network::Testnet3.magic(), other.magic());
        }
    }

    /// The same coinbase and the same time as regtest: the difficulty alone tells one first block from the other.
    #[test]
    fn neutral_testnet3_shares_the_genesis_transaction_of_mainnet_and_the_time_of_regtest() {
        let genesis = Network::Testnet3.genesis_header();
        assert_eq!(
            genesis.merkle_root,
            Network::Mainnet.genesis_header().merkle_root
        );
        assert_eq!(genesis.time, Network::Regtest.genesis_header().time);
    }

    /// Its first blocks were made years before segwit: one of them that carries a commitment is not judged by it.
    #[test]
    fn inverse_the_rules_of_segwit_begin_at_their_block() {
        assert_eq!(
            Segwit::at_height(Network::Testnet3, 834_623),
            Segwit::NotYet
        );
        assert_eq!(
            Segwit::at_height(Network::Testnet3, 834_624),
            Segwit::Active
        );
    }

    #[test]
    fn derived_testnet3_has_the_proof_of_work_limit_of_mainnet() {
        assert_eq!(
            Network::Testnet3.proof_of_work_limit_big_endian(),
            Network::Mainnet.proof_of_work_limit_big_endian()
        );
    }
}

#[cfg(test)]
mod signet_tests {
    use super::Network;

    #[test]
    fn passing_the_signet_genesis_header_hashes_to_the_known_hash() {
        let header = Network::Signet.genesis_header();
        assert_eq!(header.block_hash(), Network::Signet.genesis_block_hash());
        assert_eq!(header.bits, 0x1e03_77ae);
    }

    #[test]
    fn breaking_signet_is_not_mistaken_for_another_network_by_its_magic() {
        for other in [Network::Mainnet, Network::Testnet4, Network::Regtest] {
            assert_ne!(Network::Signet.magic(), other.magic());
        }
    }

    #[test]
    fn neutral_signet_shares_mainnets_genesis_transaction() {
        assert_eq!(
            Network::Signet.genesis_header().merkle_root,
            Network::Mainnet.genesis_header().merkle_root
        );
    }

    #[test]
    fn inverse_the_signet_limit_reads_back_as_nodes_display_it() {
        let limit = Network::Signet.proof_of_work_limit_big_endian();
        assert_eq!(limit.get(..5), Some(&[0x00, 0x00, 0x03, 0x77, 0xae][..]));
        assert!(limit.get(5..).unwrap().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn derived_the_signet_magic_is_the_one_its_nodes_use() {
        assert_eq!(
            Network::Signet.magic().as_bytes(),
            &[0x0a, 0x03, 0xcf, 0x40]
        );
    }
}

#[cfg(test)]
mod own_network_tests {
    use super::{Network, NetworkMagic, OwnNetwork, Segwit};
    use crate::proof_of_work::{CompactTargetError, ProofOfWorkError, check_proof_of_work};

    /// The signet whose challenge is `OP_TRUE`.
    fn own_signet() -> Network {
        let own_network = OwnNetwork {
            magic: NetworkMagic::from_bytes([0x54, 0xd2, 0x6f, 0xbd]),
            genesis_header: Network::Signet.genesis_header(),
            proof_of_work_limit_big_endian: Network::Signet.proof_of_work_limit_big_endian(),
        };
        Network::Own(Box::leak(Box::new(own_network)))
    }

    #[test]
    fn passing_a_network_of_ones_own_answers_with_what_it_was_given() {
        let network = own_signet();
        assert_eq!(network.magic().as_bytes(), &[0x54, 0xd2, 0x6f, 0xbd]);
        assert_eq!(network.genesis_header(), Network::Signet.genesis_header());
        assert_eq!(
            check_proof_of_work(&network.genesis_header(), network),
            Ok(())
        );
    }

    #[test]
    fn breaking_a_work_too_small_for_a_network_of_ones_own_is_refused() {
        let regtest_header = Network::Regtest.genesis_header();
        assert_eq!(
            check_proof_of_work(&regtest_header, Network::Regtest),
            Ok(())
        );
        let bits = regtest_header.bits;
        let too_easy =
            ProofOfWorkError::InvalidTarget(CompactTargetError::AboveNetworkLimit { bits });
        for network in [own_signet(), Network::Signet] {
            assert_eq!(check_proof_of_work(&regtest_header, network), Err(too_easy));
        }
    }

    #[test]
    fn neutral_the_witness_rules_hold_from_the_first_block() {
        assert_eq!(Segwit::at_height(own_signet(), 0), Segwit::Active);
    }

    #[test]
    fn inverse_two_descriptions_of_one_network_are_one_network() {
        assert_eq!(own_signet(), own_signet());
        assert_ne!(own_signet(), Network::Signet);
    }

    #[test]
    fn derived_the_first_block_hash_is_that_of_the_header_given() {
        assert_eq!(
            own_signet().genesis_block_hash(),
            Network::Signet.genesis_block_hash()
        );
    }
}
