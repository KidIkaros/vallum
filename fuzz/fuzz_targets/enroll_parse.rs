// SPDX-License-Identifier: Apache-2.0
// The enrolment text surfaces: join tickets and tokens, typed in by hand or
// pasted, parsed before any network use. Panics and index arithmetic on
// truncated or multibyte input are the target class.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vallum::enroll::Token::parse(text);
        let _ = vallum::enroll::JoinTicket::parse(text);
    }
});
