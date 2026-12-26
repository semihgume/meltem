//! SOCKS5 request: any input must parse or fail without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = meltem_proto::socks5::parse_request(data);
});
