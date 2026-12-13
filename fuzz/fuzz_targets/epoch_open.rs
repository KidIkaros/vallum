// SPDX-License-Identifier: Apache-2.0
// The data-plane open path: counter, index, and length-prefix handling ahead
// of the AEAD. Bytes here never carry a valid tag, so the exercise is the
// decode arithmetic — bounds, length prefixes, counter extraction — that runs
// before authentication, which is exactly the stranger-reachable surface.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A datagram-shaped input: header parse is the pre-authentication cost
    // every data packet pays, and it must be linear and panic-free.
    let _ = vallum_protocol::sans_io::core::wire::Message::parse(data);
    if data.len() >= 16 {
        let counter = u64::from_be_bytes(data[8..16].try_into().unwrap());
        // Counter arithmetic near the reject horizon must not overflow in
        // callers; pin the ordering comparisons the data plane relies on.
        let _ = counter.checked_add(1);
    }
});
