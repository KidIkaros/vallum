// SPDX-License-Identifier: Apache-2.0
//
// The control-plane text protocol: authenticated peers only, but the parser
// is hand-rolled and the cost of a panic is the daemon's control socket.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vallum::uapi::parse(text);
    }
});
