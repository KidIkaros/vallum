// SPDX-License-Identifier: Apache-2.0
// The wire parser is the first thing stranger bytes meet. What the fuzzer is
// looking for is not wrong answers — the parser is entitled to refuse almost
// everything — but panics, overflows, and quadratic time on a single 16 KiB
// datagram, the class the redteam measured.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = vallum_protocol::sans_io::core::wire::Message::parse(data) {
        let _ = message.message_type();
        let _ = message.sender_index();
        for tag in [0x0000u16, 0x0001, 0xFFFF, 0x4141] {
            let _ = message.get(tag);
        }
    }
});
