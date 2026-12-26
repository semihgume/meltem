//! DNS response parser: no input may panic, and every parsed answer must
//! satisfy the documented invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::dns::{self, Answer, RecordType};

/// The query the seeds under `testdata/dns-response` answer.
const ID: u16 = 0x2a2a;
const NAME: &str = "www.example.com";

fuzz_target!(|data: &[u8]| {
    for rtype in [RecordType::A, RecordType::Aaaa] {
        if let Ok(answer) = dns::parse_response(data, ID, NAME, rtype) {
            check(&answer, rtype);
        }
    }
});

fn check(answer: &Answer, rtype: RecordType) {
    assert!(answer.rcode <= 15);
    if answer.rcode != 0 {
        assert!(answer.addrs.is_empty() && answer.cnames.is_empty() && answer.ttl.is_none());
    }
    assert!(answer.cnames.len() <= dns::MAX_ALIASES);
    for name in &answer.cnames {
        assert!(!name.is_empty() && !name.ends_with('.') && name.len() <= 253);
        for label in name.split('.') {
            assert!(!label.is_empty() && label.len() <= dns::MAX_LABEL_LEN);
            assert!(
                label.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'_')
            );
        }
    }
    assert!(answer.addrs.len() <= dns::MAX_ANSWERS);
    for (i, addr) in answer.addrs.iter().enumerate() {
        assert_eq!(addr.is_ipv4(), rtype == RecordType::A);
        assert!(!answer.addrs[..i].contains(addr));
    }
    assert_eq!(
        answer.ttl.is_some(),
        !answer.addrs.is_empty() || !answer.cnames.is_empty()
    );
    assert!(answer.ttl.is_none_or(|t| t <= 0x7fff_ffff));
}
