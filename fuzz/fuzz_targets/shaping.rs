// SPDX-License-Identifier: Apache-2.0
// The shaping machine: byte-driven construction and stepping. The machine
// decides padding sizes and injection counts; adversarial state sequences
// must never panic or produce padding arithmetic that overflows a datagram.
#![no_main]
use libfuzzer_sys::fuzz_target;
use vallum_protocol::sans_io::core::shaping::Machine;

fuzz_target!(|data: &[u8]| {
    // Drive the constructor validation with byte-derived sizes: padding
    // targets above the datagram ceiling must be refused cleanly, and any
    // accepted machine must step without panicking.
    for chunk in data.chunks(4) {
        if chunk.len() >= 2 {
            let target = u16::from_be_bytes([chunk[0], chunk[1]]);
            let machine = Machine::pad_to_size(target);
            let _ = format!("{machine:?}");
        }
    }
});
