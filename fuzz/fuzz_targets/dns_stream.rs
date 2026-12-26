//! DNS messages on a stream: no input may panic; every message taken off
//! the input is what its prefix says, of a length a DNS message can have,
//! encodes back to the same bytes, and ends where `span` says; `span`
//! stops after a prefix `decode` refuses.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::dns::HEADER_LEN;
use meltem_proto::dns_stream::{self, Frame, MAX_MESSAGE_LEN, PREFIX_LEN};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut n = 0;
    loop {
        match dns_stream::decode(rest) {
            Ok(Frame::Message {
                message,
                rest: after,
            }) => {
                assert!((HEADER_LEN..=MAX_MESSAGE_LEN).contains(&message.len()));
                let taken = PREFIX_LEN + message.len();
                assert_eq!(after.len(), rest.len() - taken);
                assert_eq!(dns_stream::encode(message).unwrap(), rest[..taken]);
                n += 1;
                assert_eq!(dns_stream::span(data, n), Some(data.len() - after.len()));
                rest = after;
            }
            Ok(Frame::Incomplete { len: None }) => {
                assert!(rest.len() < PREFIX_LEN);
                assert_eq!(dns_stream::span(data, n + 1), None);
                break;
            }
            Ok(Frame::Incomplete { len: Some(len) }) => {
                assert!(usize::from(len) >= HEADER_LEN);
                assert!(rest.len() < PREFIX_LEN + usize::from(len));
                let end = dns_stream::span(data, n + 1).unwrap();
                assert_eq!(end, data.len() - rest.len() + PREFIX_LEN + usize::from(len));
                assert!(end > data.len());
                break;
            }
            Err(_) => {
                assert!(rest.len() >= PREFIX_LEN);
                let end = data.len() - rest.len() + PREFIX_LEN;
                assert_eq!(dns_stream::span(data, n + 1), Some(end));
                break;
            }
        }
    }
});
