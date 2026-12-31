// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Lowercase hexadecimal, in byte order: how nodes print a session identifier, and how the
//! tests compare bytes with published vectors.

use std::fmt::Write as _;

/// The bytes as lowercase hexadecimal, two digits each, first byte first.
#[must_use]
pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing into a `String` cannot fail.
        let _infallible = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::encode_lower_hex;

    #[test]
    fn passing_bytes_print_as_two_lowercase_digits_each() {
        assert_eq!(encode_lower_hex(&[0x00, 0x0f, 0xab]), "000fab");
    }

    #[test]
    fn neutral_no_bytes_print_as_nothing() {
        assert_eq!(encode_lower_hex(&[]), "");
    }
}
