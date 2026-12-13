// SPDX-License-Identifier: Apache-2.0
// Carrier framing: the length-prefix obfuscation layer pads and masks in
// place. Byte-driven packet vectors must never panic the mask derivation or
// the in-place rewrite, whatever their length.
#![no_main]
use libfuzzer_sys::fuzz_target;
use vallum_protocol::carrier::lwo::{derive_mask, pad_and_mask_in_place};

fuzz_target!(|data: &[u8]| {
    let mut packet = data.to_vec();
    if packet.len() >= 32 {
        let tail: &[u8; 8] = packet[packet.len() - 8..].try_into().unwrap();
        let _ = derive_mask(tail, packet.len());
        let _ = pad_and_mask_in_place(&mut packet, 1500);
    } else {
        let _ = pad_and_mask_in_place(&mut packet, 1500);
    }
});
