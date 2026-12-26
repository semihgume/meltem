//! Property tests for the ClientHello parser and markers.
//!
//! The default case count is small so `cargo test` stays fast; set
//! `PROPTEST_CASES` for a longer run.

mod common;

use std::collections::BTreeSet;

use common::{
    SAMPLES, SNI, Sample, check_invariants, expected_markers, message_bytes, parse_checked,
    reframe, reframed_offset,
};
use meltem_proto::marker::{self, Markers};
use meltem_proto::tls::{self, Error, parse_client_hello};
use proptest::collection::{btree_set, vec};
use proptest::prelude::*;

fn config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

/// A sample and 0..=4 split points of its payload (1..=5 records).
fn reframed_sample() -> impl Strategy<Value = (&'static Sample, Vec<usize>)> {
    prop::sample::select(SAMPLES.to_vec()).prop_flat_map(|sample| {
        let payload = sample.bytes.len() - 5;
        (
            Just(sample),
            btree_set(1..payload, 0..=4).prop_map(|s| s.into_iter().collect()),
        )
    })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn arbitrary_bytes_never_panic(buf in vec(any::<u8>(), 0..2048)) {
        let _ = parse_checked(&buf);
    }

    #[test]
    fn bytes_after_a_handshake_header_never_panic(
        version in any::<u8>(),
        len in 0u16..600,
        hs_len in 0u32..700,
        body in vec(any::<u8>(), 0..700),
    ) {
        let mut buf = vec![22, 3, version];
        buf.extend_from_slice(&len.to_be_bytes());
        buf.push(1);
        buf.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        buf.extend_from_slice(&body);
        let _ = parse_checked(&buf);
    }

    #[test]
    fn mutated_samples_never_panic(
        (sample, splits) in reframed_sample(),
        edits in vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut buf = reframe(sample.bytes, &splits);
        for (index, value) in edits {
            let i = index.index(buf.len());
            buf[i] = value;
        }
        if truncate {
            buf.truncate(cut.index(buf.len()));
        }
        let _ = parse_checked(&buf);
    }

    #[test]
    fn reframed_samples_parse_the_same(
        (sample, splits) in reframed_sample(),
        prefixes in vec(any::<prop::sample::Index>(), 4),
    ) {
        let buf = reframe(sample.bytes, &splits);
        let hello = parse_checked(&buf).unwrap();
        prop_assert_eq!(hello.records.len(), splits.len() + 1);
        prop_assert_eq!(hello.end(), buf.len());
        prop_assert_eq!(&hello.sni.as_ref().unwrap().name[..], SNI);
        // Every message byte is where the mapping says.
        let message = &sample.bytes[5..];
        prop_assert_eq!(hello.message_len, message.len());
        for (m, &byte) in message.iter().enumerate() {
            let at = hello.stream_offset(m).unwrap();
            prop_assert_eq!(at, reframed_offset(m, &splits));
            prop_assert_eq!(buf[at], byte);
        }
        prop_assert_eq!(
            marker::from_client_hello(&hello),
            expected_markers(sample, &splits)
        );
        for prefix in prefixes {
            let len = prefix.index(buf.len());
            match parse_client_hello(&buf[..len]) {
                Err(Error::Incomplete { needed }) => {
                    prop_assert!(len < needed && needed <= buf.len());
                }
                other => prop_assert!(false, "prefix {}: {:?}", len, other),
            }
        }
    }

    #[test]
    fn built_hellos_round_trip(spec in hello_spec(), splits_seed in vec(any::<prop::sample::Index>(), 0..=4)) {
        let built = spec.build();
        let payload = &built.message;
        let splits: Vec<usize> = if payload.len() > 1 {
            let set: BTreeSet<usize> = splits_seed
                .iter()
                .map(|i| 1 + i.index(payload.len() - 1))
                .collect();
            set.into_iter().collect()
        } else {
            Vec::new()
        };
        let mut single = vec![22, 3, 1];
        single.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        single.extend_from_slice(payload);
        let buf = reframe(&single, &splits);

        let result = parse_client_hello(&buf);
        check_invariants(&buf, &result);
        let hello = result.unwrap();
        prop_assert_eq!(hello.message_len, payload.len());
        prop_assert_eq!(message_bytes(&buf, &hello), payload.clone());
        match (&hello.sni, &built.sni) {
            (None, None) => {
                prop_assert_eq!(marker::from_client_hello(&hello), Markers::default());
            }
            (Some(got), Some((ext, host))) => {
                prop_assert_eq!(got.ext, *ext);
                prop_assert_eq!(got.host.clone(), host.clone());
                prop_assert_eq!(&got.name[..], &payload[host.clone()]);
                let m = marker::from_client_hello(&hello);
                prop_assert_eq!(m.sniext, Some(reframed_offset(*ext, &splits)));
                if !host.is_empty() {
                    prop_assert_eq!(m.host, Some(reframed_offset(host.start, &splits)));
                    prop_assert_eq!(m.endhost, Some(reframed_offset(host.end - 1, &splits) + 1));
                }
            }
            (got, want) => prop_assert!(false, "sni {:?}, expected {:?}", got, want),
        }
        // Prefixes of a valid hello ask for more, within bounds.
        let len = splits_seed.first().map_or(0, |i| i.index(buf.len()));
        match parse_client_hello(&buf[..len]) {
            Err(Error::Incomplete { needed }) => prop_assert!(len < needed && needed <= buf.len()),
            other => prop_assert!(false, "prefix {}: {:?}", len, other),
        }
    }
}

/// An extension other than `server_name`.
fn other_extension() -> impl Strategy<Value = (u16, Vec<u8>)> {
    (1u16..=u16::MAX, vec(any::<u8>(), 0..40))
}

fn host_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "[a-zA-Z0-9-]{1,12}(\\.[a-zA-Z0-9-]{1,12}){0,4}\\.?".prop_map(String::into_bytes),
        vec(any::<u8>(), 0..64),
    ]
}

#[derive(Debug, Clone)]
struct SniSpec {
    entries_before: Vec<(u8, Vec<u8>)>,
    host: Vec<u8>,
    entries_after: Vec<(u8, Vec<u8>)>,
    /// Append a second, malformed `server_name` extension (ignored).
    duplicate: bool,
}

#[derive(Debug, Clone)]
struct HelloSpec {
    session_id: Vec<u8>,
    suites: Vec<u16>,
    compression: Vec<u8>,
    before: Vec<(u16, Vec<u8>)>,
    sni: Option<SniSpec>,
    after: Vec<(u16, Vec<u8>)>,
    /// Omit an empty extensions block altogether.
    omit_empty_extensions: bool,
}

/// A built ClientHello message and where its SNI lies (message offsets).
struct Built {
    message: Vec<u8>,
    sni: Option<(usize, core::ops::Range<usize>)>,
}

fn hello_spec() -> impl Strategy<Value = HelloSpec> {
    let sni = (
        vec((1u8..=255, vec(any::<u8>(), 0..20)), 0..3),
        host_name(),
        vec((any::<u8>(), vec(any::<u8>(), 0..20)), 0..3),
        any::<bool>(),
    )
        .prop_map(|(entries_before, host, entries_after, duplicate)| SniSpec {
            entries_before,
            host,
            entries_after,
            duplicate,
        });
    (
        vec(any::<u8>(), 0..=32),
        vec(any::<u16>(), 1..20),
        vec(any::<u8>(), 1..4),
        vec(other_extension(), 0..5),
        proptest::option::weighted(0.8, sni),
        vec(other_extension(), 0..5),
        any::<bool>(),
    )
        .prop_map(
            |(session_id, suites, compression, before, sni, after, omit_empty_extensions)| {
                HelloSpec {
                    session_id,
                    suites,
                    compression,
                    before,
                    sni,
                    after,
                    omit_empty_extensions,
                }
            },
        )
}

fn put_u16(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
}

impl HelloSpec {
    fn build(&self) -> Built {
        let mut msg = vec![tls::HANDSHAKE_CLIENT_HELLO, 0, 0, 0, 3, 3];
        msg.extend_from_slice(&[0x5a; 32]);
        msg.push(u8::try_from(self.session_id.len()).unwrap());
        msg.extend_from_slice(&self.session_id);
        put_u16(&mut msg, self.suites.len() * 2);
        for suite in &self.suites {
            msg.extend_from_slice(&suite.to_be_bytes());
        }
        msg.push(u8::try_from(self.compression.len()).unwrap());
        msg.extend_from_slice(&self.compression);

        let no_extensions = self.before.is_empty() && self.sni.is_none() && self.after.is_empty();
        let mut sni_at = None;
        if !(no_extensions && self.omit_empty_extensions) {
            let block_start = msg.len();
            put_u16(&mut msg, 0); // patched below
            let put_ext = |msg: &mut Vec<u8>, ext_type: u16, data: &[u8]| {
                msg.extend_from_slice(&ext_type.to_be_bytes());
                put_u16(msg, data.len());
                msg.extend_from_slice(data);
            };
            for (ext_type, data) in &self.before {
                put_ext(&mut msg, *ext_type, data);
            }
            if let Some(sni) = &self.sni {
                let ext = msg.len();
                let mut list = Vec::new();
                let mut host_at = 0;
                for (i, (name_type, name)) in sni
                    .entries_before
                    .iter()
                    .chain([(0u8, sni.host.clone())].iter())
                    .chain(sni.entries_after.iter())
                    .enumerate()
                {
                    list.push(*name_type);
                    put_u16(&mut list, name.len());
                    if i == sni.entries_before.len() {
                        host_at = list.len();
                    }
                    list.extend_from_slice(name);
                }
                let mut data = Vec::new();
                put_u16(&mut data, list.len());
                data.extend_from_slice(&list);
                put_ext(&mut msg, tls::EXT_SERVER_NAME, &data);
                // ext type (2) + ext length (2) + list length (2).
                let host_start = ext + 6 + host_at;
                sni_at = Some((ext, host_start..host_start + sni.host.len()));
                if sni.duplicate {
                    put_ext(&mut msg, tls::EXT_SERVER_NAME, &[0xff]);
                }
            }
            for (ext_type, data) in &self.after {
                put_ext(&mut msg, *ext_type, data);
            }
            let block_len = msg.len() - block_start - 2;
            msg[block_start..block_start + 2]
                .copy_from_slice(&u16::try_from(block_len).unwrap().to_be_bytes());
        }
        let body_len = u32::try_from(msg.len() - 4).unwrap().to_be_bytes();
        msg[1..4].copy_from_slice(&body_len[1..]);
        Built {
            message: msg,
            sni: sni_at,
        }
    }
}
