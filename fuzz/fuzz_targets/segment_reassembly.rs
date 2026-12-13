// SPDX-License-Identifier: Apache-2.0
//
// Reassembly is the stateful stranger surface: fragments control allocation,
// eviction, and the coverage bitmap. The property under test is that no
// sequence of fragments — interleaved, overlapping, lying about totals —
// panics or escapes the byte budgets.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::net::SocketAddr;
use vallum_protocol::carrier::Segments;

fuzz_target!(|data: &[u8]| {
    let mut segments = Segments::new();
    let mut now = 1_000u64;
    // Chop the input into datagrams on length bytes the input itself
    // supplies, so the fuzzer controls fragmentation shape.
    let mut rest = data;
    let mut source_counter = 0u16;
    while let Some((&len, tail)) = rest.split_first() {
        let take = (len as usize).min(tail.len()).min(1500);
        if take > 8 {
            let source = SocketAddr::from(([198, 51, 100, (source_counter % 8) as u8 + 1], 5000 + source_counter));
            source_counter = source_counter.wrapping_add(1);
            let _ = segments.inbound(now, source, tail[..take].to_vec());
            now += 37; // walk time forward so expiry paths engage
        }
        rest = &tail[take.min(tail.len())..];
        if rest.is_empty() || source_counter > 200 {
            break;
        }
    }
});
