//! The search for a block page in the first bytes of a plain HTTP answer:
//! no input may panic; once nothing more is read there is a decision, and
//! so there is one when the window is full.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use meltem_engine::{BlockSigns, Event, Look};

static SIGNS: LazyLock<[BlockSigns; 4]> = LazyLock::new(|| {
    let (hosts, marks) = (["block.example", "10.0.2.8"], ["blocked by"]);
    [
        BlockSigns::default(),
        BlockSigns::new(hosts, <[&str; 0]>::default()),
        BlockSigns::new(<[&str; 0]>::default(), marks),
        BlockSigns::new(hosts, marks),
    ]
});

fuzz_target!(|data: &[u8]| {
    for signs in &*SIGNS {
        let open = signs.look(data, false);
        let ended = signs.look(data, true);
        assert!(matches!(ended, Look::Done(_)));
        // What is decided early is a block, or stays what it is.
        if let Look::Done(event) = open {
            assert_eq!(ended, Look::Done(event));
        }
        if let Look::Done(Event::HttpBlock(status)) = ended {
            assert!(status <= 999);
            assert!(data.starts_with(b"HTTP/1."));
        }
    }
});
