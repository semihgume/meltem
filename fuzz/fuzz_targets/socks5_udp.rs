//! The header of a client's datagram to the UDP relay: any input must parse
//! or fail without panicking, and a parsed header lies within the input.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = meltem_proto::socks5::parse_udp_header(data) {
        assert!(header.len <= data.len());
    }
});
