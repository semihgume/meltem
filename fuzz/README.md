# meltem fuzz targets

A separate [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html)
workspace for the parsers in `meltem-proto` and the block page reader of
`meltem-engine`. The root workspace excludes this
directory; it builds with nightly only.

| Target | What it checks |
|---|---|
| `tls_client_hello` | `tls::parse_client_hello` never panics; on success the record ranges, `end()`, the SNI bytes and every marker satisfy the documented invariants, trailing bytes are ignored and the buffer one byte short asks for no more than the hello's length |
| `http_request` | `http::parse_request` never panics; on success the ranges are ordered and inside the head, every marker is within it, trailing bytes are ignored, the buffer one byte short is `Incomplete`, and an error other than `Incomplete` stays an error when a byte is appended |
| `socks5_greeting` | `socks5::parse_greeting` never panics |
| `socks5_request` | `socks5::parse_request` never panics |
| `socks5_reply` | `socks5::parse_method`, `socks5::parse_auth_status` and `socks5::parse_reply` (the answers of an upstream proxy) never panic; the length of a parsed reply lies within the input |
| `socks5_udp` | `socks5::parse_udp_header` (a client's datagram to the UDP relay) never panics; a parsed header lies within the input |
| `quic_initial` | `quic::Reader` never panics, on datagrams and on what they hold inside the encryption, several in a row; a ClientHello it gives has the length its header says, its name lies where `Sni::host` says, and the same input again gives the same one |
| `dns_response` | `dns::parse_response` never panics, for an A and an AAAA question; on success the RCODE, the aliases (count and form), the addresses (family, no duplicates) and the TTL satisfy the documented invariants |
| `dns_stream` | `dns_stream::decode` never panics; every message it takes off the input has the length its prefix gives (a DNS header at least), encodes back to the same bytes and ends where `dns_stream::span` says; an incomplete message is shorter than its prefix says |
| `http_response` | the readers of an HTTP response (`http_response::status`, `head_len`, `fields`, `has`, `expected_len`, `dechunk`) never panic; the header ends at the first empty line whatever follows, a length covers the header, a body put together from chunks is shorter than they are |
| `http_block` | `BlockSigns::look` (is this HTTP answer a block page?) never panics, with and without signs; it always decides once nothing more is read, and an early decision stays |

## Running

```sh
cargo install cargo-fuzz        # once
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run tls_client_hello -- -max_total_time=300
```

## Seeding from the ClientHello corpus

libFuzzer writes new inputs into the **first** corpus directory it is given,
so never pass `testdata/` first. Give a scratch directory first and the
samples after it; the samples are then only read:

```sh
cd fuzz
mkdir -p corpus/tls_client_hello
cargo +nightly fuzz run tls_client_hello \
    corpus/tls_client_hello ../crates/meltem-proto/testdata/client-hello \
    -- -max_total_time=300
```

The HTTP request seeds work the same way:

```sh
mkdir -p corpus/http_request
cargo +nightly fuzz run http_request \
    corpus/http_request ../crates/meltem-proto/testdata/http-request \
    -- -max_total_time=300
```

The HTTP response seeds are for both response targets:

```sh
mkdir -p corpus/http_response
cargo +nightly fuzz run http_response \
    corpus/http_response ../crates/meltem-proto/testdata/http-response \
    -- -max_total_time=300
```

And the DNS response seeds (all answer id `0x2a2a`, `www.example.com`, the
query the target parses for):

```sh
mkdir -p corpus/dns_response
cargo +nightly fuzz run dns_response \
    corpus/dns_response ../crates/meltem-proto/testdata/dns-response \
    -- -max_total_time=300
```

`corpus/`, `artifacts/` and `coverage/` are git-ignored.

## When it finds a crash

```sh
cargo +nightly fuzz tmin tls_client_hello artifacts/tls_client_hello/crash-<hash>
```

Fix the bug, then turn the minimised input into a regression test in
`crates/meltem-proto` with the same bytes. Review a crash input before
committing it: it must not contain captured traffic.
