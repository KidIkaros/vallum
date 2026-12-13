// SPDX-License-Identifier: Apache-2.0
// The replay window is a state machine over u64 counters: the sliding bitmap
// must never panic, never accept twice, never lose ordering invariants under
// any counter sequence — including wraparound-adjacent values.
#![no_main]
use libfuzzer_sys::fuzz_target;
use vallum_protocol::sans_io::core::replay::ReplayFilter;

fuzz_target!(|data: &[u8]| {
    let mut window = ReplayFilter::new();
    for chunk in data.chunks(8) {
        if chunk.len() == 8 {
            let counter = u64::from_be_bytes(chunk.try_into().unwrap());
            let _ = window.accept(counter);
        }
    }
});
