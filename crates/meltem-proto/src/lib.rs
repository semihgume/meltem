//! Pure parsers for meltem: the TLS ClientHello, HTTP/1.x request heads,
//! SOCKS5 messages and position markers, and DNS messages (the query meltem
//! sends to its DNS server and the parsing of the response, and their
//! length prefix on a stream), and the ClientHello in QUIC Initial packets.
//!
//! Nothing here does I/O or reads the clock. Inputs are byte slices received
//! from the network; outputs are offsets and small structs (and, for DNS, the
//! query bytes). No input may make these functions panic: they return an
//! error instead. Every parser has a fuzz target under `fuzz/`.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

pub mod dns;
pub mod dns_stream;
pub mod http;
pub mod http_response;
pub mod marker;
pub mod quic;
pub mod socks5;
pub mod tls;
