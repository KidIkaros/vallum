// SPDX-License-Identifier: Apache-2.0
// Handshake field extraction: past the envelope parse, the handshake handlers
// pull typed fields out of the TLV vector. Bytes that parse as a message and
// then panic a typed extractor are the target class.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = vallum_protocol::sans_io::core::wire::Message::parse(data) {
        // The tags the handshake uses, exercised as typed extraction: wrong
        // lengths must be clean errors, never panics.
        for tag in 0u16..=0x40 {
            let _ = message.get(tag);
            let _ = message.require_array::<32>(tag);
            let _ = message.require_array::<16>(tag);
        }
    }
});
