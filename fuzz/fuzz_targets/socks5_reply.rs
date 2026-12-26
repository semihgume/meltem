//! SOCKS5 answers of an upstream proxy (the method choice, the answer to a user name and password, and the reply):
//! any input must parse or fail without panicking, and a parsed reply's
//! length lies within the input.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = meltem_proto::socks5::parse_method(data);
    let _ = meltem_proto::socks5::parse_auth_status(data);
    if let Ok(reply) = meltem_proto::socks5::parse_reply(data) {
        assert!(reply.len <= data.len());
    }
});
