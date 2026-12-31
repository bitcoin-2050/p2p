// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Proof of work of a header: its hash, read as a number, must not exceed the target
//! its `bits` field encodes, and that target must not exceed the network's limit.
//!
//! The compact encoding is the one nodes read, sign bit and overflow included. Targets are kept
//! as 32 big-endian bytes, so that comparing two of them is comparing their bytes in order.
//! This is a consensus rule: its tests reproduce the known vectors of the encoding (see
//! NOTICE).
//!
//! Only the rule above is checked. The expected value of `bits` (difficulty adjustment, BIP94
//! on testnet4) is a contextual rule left to the caller.

#![warn(clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt;

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::hashed_header::HashedHeader;
use crate::network::Network;

/// Size of a 256-bit number.
const TARGET_SIZE_BYTES: usize = 32;

/// The exponent is the top byte of `bits`: the size of the number in bytes.
const EXPONENT_SHIFT_BITS: u32 = 24;

/// The 23 bits of the mantissa.
const MANTISSA_MASK: u32 = 0x007f_ffff;

/// The sign bit of the mantissa: a negative target is invalid.
const SIGN_BIT: u32 = 0x0080_0000;

/// The mantissa holds three bytes.
const MANTISSA_SIZE_BYTES: u32 = 3;

/// The exponents past which a byte of the mantissa leaves the 256 bits of a target: the mantissa's lowest byte sits
/// at position `exponent - 3` from the end, the middle one at `exponent - 2`, the highest at
/// `exponent - 1`, and 32 bytes fit.
const LOWEST_BYTE_OVERFLOW_EXPONENT: u32 = 34;
const MIDDLE_BYTE_OVERFLOW_EXPONENT: u32 = 33;
const HIGHEST_BYTE_OVERFLOW_EXPONENT: u32 = 32;

/// The largest mantissas held by one and by two bytes: above them, the middle and the
/// highest bytes are not zero.
const ONE_BYTE_MANTISSA_MAX: u32 = 0xff;
const TWO_BYTE_MANTISSA_MAX: u32 = 0xffff;

/// Bits per byte, for the shifts of the compact encoding.
const BITS_PER_BYTE: u32 = 8;

/// Why `bits` does not encode a usable target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactTargetError {
    /// The sign bit is set on a non-zero mantissa.
    Negative {
        /// The `bits` field.
        bits: u32,
    },
    /// The number does not fit in 256 bits.
    Overflow {
        /// The `bits` field.
        bits: u32,
    },
    /// The target is zero: no hash can meet it.
    Zero {
        /// The `bits` field.
        bits: u32,
    },
    /// The target is easier than the network allows.
    AboveNetworkLimit {
        /// The `bits` field.
        bits: u32,
    },
}

impl fmt::Display for CompactTargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompactTargetError::Negative { bits } => {
                write!(formatter, "bits {bits:#010x} encode a negative target")
            }
            CompactTargetError::Overflow { bits } => {
                write!(formatter, "bits {bits:#010x} encode a target above 2^256")
            }
            CompactTargetError::Zero { bits } => {
                write!(formatter, "bits {bits:#010x} encode a zero target")
            }
            CompactTargetError::AboveNetworkLimit { bits } => write!(
                formatter,
                "bits {bits:#010x} encode a target above the network's limit"
            ),
        }
    }
}

impl Error for CompactTargetError {}

/// Why a header's proof of work is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofOfWorkError {
    /// `bits` does not encode a usable target.
    InvalidTarget(CompactTargetError),
    /// The header's hash is above its target.
    HashAboveTarget {
        /// The hash of the header.
        block_hash: BlockHash,
        /// The `bits` field.
        bits: u32,
    },
}

impl fmt::Display for ProofOfWorkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofOfWorkError::InvalidTarget(target_error) => write!(formatter, "{target_error}"),
            ProofOfWorkError::HashAboveTarget { block_hash, bits } => write!(
                formatter,
                "hash {block_hash} is above the target of bits {bits:#010x}"
            ),
        }
    }
}

impl Error for ProofOfWorkError {}

/// A proof-of-work target: a 256-bit number, as 32 big-endian bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target([u8; TARGET_SIZE_BYTES]);

impl Target {
    /// The target `bits` encodes, refused when it is negative or overflowing, or when it is
    /// zero.
    ///
    /// # Errors
    ///
    /// [`CompactTargetError::Negative`], [`CompactTargetError::Overflow`] or
    /// [`CompactTargetError::Zero`].
    pub fn from_compact(bits: u32) -> Result<Target, CompactTargetError> {
        let exponent_bytes = bits >> EXPONENT_SHIFT_BITS;
        let mantissa = shifted_mantissa(bits, exponent_bytes);
        let is_negative = mantissa != 0 && bits & SIGN_BIT != 0;
        if is_negative {
            return Err(CompactTargetError::Negative { bits });
        }
        let is_overflow = mantissa != 0
            && (exponent_bytes > LOWEST_BYTE_OVERFLOW_EXPONENT
                || (mantissa > ONE_BYTE_MANTISSA_MAX
                    && exponent_bytes > MIDDLE_BYTE_OVERFLOW_EXPONENT)
                || (mantissa > TWO_BYTE_MANTISSA_MAX
                    && exponent_bytes > HIGHEST_BYTE_OVERFLOW_EXPONENT));
        if is_overflow {
            return Err(CompactTargetError::Overflow { bits });
        }
        let target = place_mantissa(mantissa, exponent_bytes);
        if target == [0; TARGET_SIZE_BYTES] {
            return Err(CompactTargetError::Zero { bits });
        }
        Ok(Target(target))
    }

    /// Wraps 32 big-endian bytes.
    #[must_use]
    pub const fn from_big_endian(bytes: [u8; TARGET_SIZE_BYTES]) -> Self {
        Target(bytes)
    }

    /// The 32 big-endian bytes.
    #[must_use]
    pub const fn to_big_endian(self) -> [u8; TARGET_SIZE_BYTES] {
        self.0
    }

    /// Whether `block_hash`, read as a little-endian number as nodes do, is at most this
    /// target.
    #[must_use]
    pub fn is_met_by(&self, block_hash: &BlockHash) -> bool {
        let mut hash_big_endian = *block_hash.as_hash().as_bytes();
        hash_big_endian.reverse();
        hash_big_endian <= self.0
    }
}

/// The mantissa of `bits`, already shifted right when the exponent is below three bytes.
fn shifted_mantissa(bits: u32, exponent_bytes: u32) -> u32 {
    let mantissa = bits & MANTISSA_MASK;
    let Some(missing_bytes) = MANTISSA_SIZE_BYTES.checked_sub(exponent_bytes) else {
        return mantissa;
    };
    let shift_bits = missing_bytes.saturating_mul(BITS_PER_BYTE);
    mantissa.checked_shr(shift_bits).unwrap_or(0)
}

/// The 256-bit number `mantissa * 256^(exponent - 3)`, as big-endian bytes; mantissa
/// bytes that would land past bit 256 are dropped (the caller has refused that case).
fn place_mantissa(mantissa: u32, exponent_bytes: u32) -> [u8; TARGET_SIZE_BYTES] {
    let mut target = [0_u8; TARGET_SIZE_BYTES];
    let shift_bytes = exponent_bytes.saturating_sub(MANTISSA_SIZE_BYTES);
    let mantissa_bytes_low_first = mantissa.to_le_bytes();
    for (significance, byte) in mantissa_bytes_low_first.iter().enumerate() {
        let Ok(significance) = u32::try_from(significance) else {
            continue;
        };
        let position_from_end = shift_bytes.saturating_add(significance);
        let Ok(position_from_end) = usize::try_from(position_from_end) else {
            continue;
        };
        let Some(index) = (TARGET_SIZE_BYTES - 1).checked_sub(position_from_end) else {
            continue;
        };
        if let Some(slot) = target.get_mut(index) {
            *slot = *byte;
        }
    }
    target
}

/// Checks the proof of work of `header` on `network`.
///
/// # Errors
///
/// [`ProofOfWorkError::InvalidTarget`] when `bits` is unusable or above the network's
/// limit, [`ProofOfWorkError::HashAboveTarget`] when the hash does not meet it.
pub fn check_proof_of_work(header: &BlockHeader, network: Network) -> Result<(), ProofOfWorkError> {
    check_target_met_by(header, || header.block_hash(), network)
}

/// [`check_proof_of_work`] of a header whose hash is known.
///
/// # Errors
///
/// Those of [`check_proof_of_work`].
pub fn check_proof_of_work_of_hashed(
    hashed: &HashedHeader,
    network: Network,
) -> Result<(), ProofOfWorkError> {
    check_target_met_by(hashed.header(), || hashed.block_hash(), network)
}

fn check_target_met_by(
    header: &BlockHeader,
    hash_of_header: impl FnOnce() -> BlockHash,
    network: Network,
) -> Result<(), ProofOfWorkError> {
    let target = Target::from_compact(header.bits).map_err(ProofOfWorkError::InvalidTarget)?;
    let limit = Target::from_big_endian(network.proof_of_work_limit_big_endian());
    if target > limit {
        return Err(ProofOfWorkError::InvalidTarget(
            CompactTargetError::AboveNetworkLimit { bits: header.bits },
        ));
    }
    let block_hash = hash_of_header();
    if !target.is_met_by(&block_hash) {
        return Err(ProofOfWorkError::HashAboveTarget {
            block_hash,
            bits: header.bits,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CompactTargetError, ProofOfWorkError, Target, check_proof_of_work};
    use crate::hex::encode_lower_hex;
    use crate::network::Network;

    fn target_hex(target: Target) -> String {
        encode_lower_hex(&target.to_big_endian())
    }

    fn hex_of_low_bytes(low_bytes_hex: &str) -> String {
        format!("{low_bytes_hex:0>64}")
    }

    /// Vectors whose value is zero without a flag: the target is refused because
    /// it is zero.
    #[test]
    fn breaking_zero_vectors_are_refused_as_zero() {
        let zero_vectors = [
            0x0000_0000,
            0x0012_3456,
            0x0100_3456,
            0x0200_0056,
            0x0300_0000,
            0x0400_0000,
            0x0092_3456,
            0x0180_3456,
            0x0280_0056,
            0x0380_0000,
            0x0480_0000,
        ];
        for bits in zero_vectors {
            assert_eq!(
                Target::from_compact(bits),
                Err(CompactTargetError::Zero { bits }),
                "{bits:#010x}"
            );
        }
    }

    #[test]
    fn passing_value_vectors_give_the_known_values() {
        let value_vectors = [
            (0x0112_3456, "12"),
            (0x0212_3456, "1234"),
            (0x0312_3456, "123456"),
            (0x0412_3456, "12345600"),
            (0x0500_9234, "92340000"),
            (
                0x2012_3456,
                "1234560000000000000000000000000000000000000000000000000000000000",
            ),
        ];
        for (bits, expected_low_hex) in value_vectors {
            let target = Target::from_compact(bits).unwrap();
            assert_eq!(
                target_hex(target),
                hex_of_low_bytes(expected_low_hex),
                "{bits:#010x}"
            );
        }
    }

    #[test]
    fn breaking_negative_vectors_are_refused_as_negative() {
        for bits in [0x01fe_dcba, 0x0492_3456] {
            assert_eq!(
                Target::from_compact(bits),
                Err(CompactTargetError::Negative { bits }),
                "{bits:#010x}"
            );
        }
    }

    #[test]
    fn breaking_the_overflow_vector_is_refused_as_overflow() {
        let bits = 0xff12_3456;
        assert_eq!(
            Target::from_compact(bits),
            Err(CompactTargetError::Overflow { bits })
        );
    }

    /// Every exponent with the mantissas around each byte: the number is written down digit by digit, and what
    /// it is follows from its size alone.
    #[test]
    fn derived_every_exponent_gives_what_the_number_written_down_says() {
        let mantissas = [
            0, 1, 0xff, 0x100, 0xffff, 0x1_0000, 0x7f_ffff, 0x80_0000, 0x80_0001, 0x80_ffff,
            0xff_ffff,
        ];
        for exponent in 0..=0xff_u32 {
            for mantissa in mantissas {
                let bits = (exponent << 24) | mantissa;
                let digits = format!("{:06x}", mantissa & 0x7f_ffff);
                let number = match usize::try_from(exponent).unwrap() {
                    byte_count @ 0..3 => digits[..2 * byte_count].to_owned(),
                    byte_count => digits + &"00".repeat(byte_count - 3),
                };
                let number = number.trim_start_matches('0');
                let expected = match number.len() {
                    0 => Err(CompactTargetError::Zero { bits }),
                    _ if mantissa & 0x80_0000 != 0 => Err(CompactTargetError::Negative { bits }),
                    65.. => Err(CompactTargetError::Overflow { bits }),
                    _ => Ok(format!("{number:0>64}")),
                };
                assert_eq!(
                    Target::from_compact(bits).map(target_hex),
                    expected,
                    "{bits:#010x}"
                );
            }
        }
    }

    #[test]
    fn neutral_overflow_edges_follow_the_byte_that_leaves_256_bits() {
        assert!(
            Target::from_compact(0x2101_0000).is_err(),
            "byte 2 at position 32"
        );
        assert!(
            Target::from_compact(0x2100_ffff).is_ok(),
            "bytes 0 and 1 stay inside"
        );
        assert!(
            Target::from_compact(0x2200_00ff).is_ok(),
            "byte 0 at position 31"
        );
        assert!(
            Target::from_compact(0x2300_00ff).is_err(),
            "byte 0 at position 32"
        );
    }

    #[test]
    fn passing_each_genesis_header_meets_its_target() {
        for network in [Network::Mainnet, Network::Testnet4, Network::Regtest] {
            assert_eq!(
                check_proof_of_work(&network.genesis_header(), network),
                Ok(())
            );
        }
    }

    #[test]
    fn breaking_a_changed_nonce_leaves_the_hash_above_the_target() {
        let mut header = Network::Testnet4.genesis_header();
        header.nonce = header.nonce.wrapping_add(1);
        let result = check_proof_of_work(&header, Network::Testnet4);
        assert_eq!(
            result,
            Err(ProofOfWorkError::HashAboveTarget {
                block_hash: header.block_hash(),
                bits: header.bits
            })
        );
    }

    #[test]
    fn breaking_a_target_easier_than_the_network_limit_is_refused() {
        let header = Network::Regtest.genesis_header();
        let result = check_proof_of_work(&header, Network::Testnet4);
        assert_eq!(
            result,
            Err(ProofOfWorkError::InvalidTarget(
                CompactTargetError::AboveNetworkLimit { bits: header.bits }
            ))
        );
    }

    #[test]
    fn derived_the_mainnet_limit_is_the_target_of_its_genesis_bits_or_above() {
        let genesis_target = Target::from_compact(0x1d00_ffff).unwrap();
        let limit = Target::from_big_endian(Network::Mainnet.proof_of_work_limit_big_endian());
        assert!(genesis_target <= limit);
        assert_eq!(
            target_hex(genesis_target),
            "00000000ffff0000000000000000000000000000000000000000000000000000"
        );
    }
}
