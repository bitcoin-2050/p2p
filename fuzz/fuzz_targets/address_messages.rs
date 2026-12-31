// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The `addr` and `addrv2` decoders on any payload.

#![no_main]

use bitcoin2050_p2p::message::addresses::{
    AddressEncoding, AddressMessage, MAX_ADDRESSES_PER_MESSAGE,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((selector, payload)) = input.split_first() else {
        return;
    };
    let encoding = if selector % 2 == 0 {
        AddressEncoding::Addr
    } else {
        AddressEncoding::AddrV2
    };
    let Ok(message) = AddressMessage::decode(encoding, payload) else {
        return;
    };
    assert!(message.addresses().len() <= MAX_ADDRESSES_PER_MESSAGE);
    let encoded = message.encode();
    assert!(
        payload.starts_with(&encoded),
        "the round trip gives back the bytes read"
    );
    let decoded_again = AddressMessage::decode(encoding, &encoded);
    assert_eq!(decoded_again.as_ref(), Ok(&message));
});
