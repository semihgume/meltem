//! Properties of plan compilation over the ClientHello corpus and over
//! arbitrary bytes.

use std::path::Path;

use meltem_proto::http::parse_request;
use meltem_proto::tls::parse_client_hello;
use meltem_strategy::{
    Base, DEFAULT_FAKE_TTL, Fake, FakePayload, FakeTtl, HttpMod, MAX_FAKE_DATAGRAM, Marker, Op,
    Plan, Position, RandomKind, Step, TlsMod, compile, has_auto_ttl, parse_short, with_auto_ttl,
};
use proptest::prelude::*;

fn sample(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../meltem-proto/testdata/client-hello");
    std::fs::read(dir.join(name)).unwrap()
}

fn http_sample(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../meltem-proto/testdata/http-request");
    std::fs::read(dir.join(name)).unwrap()
}

/// Number of `tlsrec` operations the plan applied.
fn records_added(ops: &[Op], applied: &[usize]) -> usize {
    applied
        .iter()
        .filter(|&&i| matches!(ops.get(i), Some(Op::Tlsrec { .. })))
        .count()
}

fn position() -> impl Strategy<Value = Position> {
    let abs = (-40i64..2000).prop_map(Base::Abs);
    let marker = proptest::sample::select(Marker::ALL.to_vec()).prop_map(Base::Marker);
    (prop_oneof![abs, marker], -8i64..8).prop_map(|(base, delta)| Position { base, delta })
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        position().prop_map(|at| Op::Split { at }),
        (position(), 1u8..6).prop_map(|(at, ttl)| Op::Disorder { at, ttl }),
        position().prop_map(|at| Op::Tlsrec { at }),
        (position(), any::<u8>()).prop_map(|(at, byte)| Op::Oob { at, byte }),
        (position(), 1u8..6, any::<u8>()).prop_map(|(at, ttl, byte)| Op::Disoob { at, ttl, byte }),
        (position(), 1u8..10, 0usize..3, 0usize..5, any::<bool>()).prop_map(
            |(at, ttl, drop, payload, rand)| Op::Fake(Fake {
                at,
                // The three ways to keep a fake from the server.
                ttl: (drop != 1).then_some(match ttl {
                    9 => FakeTtl::Auto,
                    ttl => FakeTtl::Fixed(ttl),
                }),
                md5sig: drop != 0,
                payload: match payload {
                    0 => FakePayload::Auto { sni: None },
                    1 => FakePayload::Auto {
                        sni: Some("www.example.org".to_owned()),
                    },
                    2 => FakePayload::Random,
                    payload => FakePayload::File {
                        path: "x".to_owned(),
                        bytes: vec![0xAB; 700].into(),
                        offset: (payload == 4).then_some(699),
                    },
                },
                tls_mod: if rand { TlsMod::Rand } else { TlsMod::Orig },
            })
        ),
        any::<u8>().prop_map(|value| Op::Tlsminor { value }),
        (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
            |(header_case, domain_case, remove_space)| {
                Op::HttpMod(HttpMod {
                    header_case,
                    domain_case,
                    remove_space,
                })
            }
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn corpus_plans_are_valid(ops in proptest::collection::vec(op(), 0..5), small in any::<bool>()) {
        let input = sample(if small {
            "curl-8.24-openssl-4.1.1-x25519.bin"
        } else {
            "curl-8.24-openssl-4.1.1-default.bin"
        });
        let plan = compile(&ops, &input);
        prop_assert_eq!(plan.validate(), Ok(()));
        prop_assert_eq!(plan.applied.len() + plan.skipped.len() <= ops.len(), true);
        let added = records_added(&ops, &plan.applied);
        prop_assert_eq!(plan.data.len(), input.len() + 5 * added);
        if plan.applied.is_empty() {
            prop_assert_eq!(&plan.data, &input);
        }
        // tlsrec and tlsminor keep a valid ClientHello with the same name.
        let hello = parse_client_hello(&plan.data).expect("transformed hello parses");
        prop_assert_eq!(hello.records.len(), 1 + added);
        prop_assert_eq!(hello.sni.map(|s| s.name), Some(b"blocked.example".to_vec()));
        // http-mod never applies to TLS.
        for &i in &plan.applied {
            prop_assert!(!matches!(ops[i], Op::HttpMod(_)));
        }
    }

    #[test]
    fn http_plans_are_valid(ops in proptest::collection::vec(op(), 0..5), which in 0usize..3) {
        let name = ["get-host.txt", "host-port.txt", "post-body.txt"][which];
        let input = http_sample(name);
        let before = parse_request(&input).expect("sample parses");
        let plan = compile(&ops, &input);
        prop_assert_eq!(plan.validate(), Ok(()));
        // Only http-mod applies, and it keeps the length and the request.
        for &i in &plan.applied {
            prop_assert!(matches!(ops[i], Op::HttpMod(_)), "{:?} applied", ops[i]);
        }
        prop_assert_eq!(plan.data.len(), input.len());
        let after = parse_request(&plan.data).expect("modified request parses");
        prop_assert_eq!(after.head_len, before.head_len);
        let (a, b) = (after.host_name(&plan.data).unwrap(), before.host_name(&input).unwrap());
        prop_assert!(a.eq_ignore_ascii_case(b), "{:?} vs {:?}", a, b);
        prop_assert_eq!(&plan.data[before.head_len..], &input[before.head_len..]);
    }

    #[test]
    fn any_bytes_compile_to_valid_plans(
        ops in proptest::collection::vec(op(), 0..5),
        input in proptest::collection::vec(any::<u8>(), 0..600),
    ) {
        let plan = compile(&ops, &input);
        prop_assert_eq!(plan.validate(), Ok(()));
    }
}

// ---- fake ----

const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";

/// The plan of `strategy` for `input`, with every random byte of the fake
/// set to `fill`.
fn fake_plan(strategy: &str, input: &[u8], fill: u8) -> meltem_strategy::Plan {
    let mut plan = compile(&parse_short(strategy).unwrap(), input);
    assert_eq!(plan.validate(), Ok(()));
    plan.fill_random(|part| part.fill(fill));
    plan
}

/// The fake bytes of the plan's only `SendFake`, and its range.
fn fake_bytes(plan: &meltem_strategy::Plan) -> (std::ops::Range<usize>, &[u8]) {
    let ranges: Vec<_> = plan
        .steps
        .iter()
        .filter_map(|s| match s {
            Step::SendFake(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(ranges.len(), 1, "{:?}", plan.steps);
    (ranges[0].clone(), &plan.fake[ranges[0].clone()])
}

/// The positions that are known to hold no fake name are those whose fake
/// is the real message, byte for byte.
#[test]
fn a_fake_that_ends_before_the_name_is_told() {
    for (at, told) in [
        ("method", None),
        ("host", Some(true)),
        ("host+1", Some(true)),
        ("host-3", Some(true)),
        ("host+2", Some(false)),
        ("midsld", Some(false)),
        ("endhost", Some(false)),
    ] {
        let short = format!("fake@{at};sni=q.test");
        let ops = parse_short(&short).unwrap();
        let warned = meltem_strategy::fake_warnings(&ops).count() == 1;
        // `fake@method` has no part at all.
        assert_eq!(warned, told.unwrap_or(true), "{at}");
        if told.is_some() {
            let plan = fake_plan(&short, HTTP, 0);
            let (range, fake) = fake_bytes(&plan);
            assert_eq!(fake == &plan.data[range], warned, "{at}");
        }
    }
    let random = parse_short("fake@host+1;payload=random").unwrap();
    assert_eq!(meltem_strategy::fake_warnings(&random).count(), 0);
}

#[test]
fn fake_steps_and_listing() {
    let plan = fake_plan("fake@endhost;ttl=5", HTTP, 0);
    assert_eq!(
        plan.steps,
        [
            Step::SetTtl(5),
            Step::SendFake(0..37),
            Step::WaitSent,
            Step::Restore,
            Step::Send(37..41),
        ]
    );
    assert!(plan.has_fake());
    assert_eq!(plan.part_lengths(), [37, 4]);
    assert_eq!(plan.fake.len(), plan.data.len());
    // Nothing of the fake is set outside its part.
    assert!(plan.fake[37..].iter().all(|b| *b == 0));
    assert!(plan.listing().contains("send_fake       0..37\n"));
    // The default TTL is 8.
    let plan = fake_plan("fake@endhost", HTTP, 0);
    assert_eq!(plan.steps[0], Step::SetTtl(8));
}

/// A client that shuffles its extensions can put the name last: the fake
/// covers it but for its last byte, which follows as a part of its own.
#[test]
fn a_fake_up_to_the_end_of_the_data_leaves_its_last_byte() {
    let name = b"blocked.example";
    let list = [&[0, 0, 15][..], name].concat();
    let ext = [&[0, 0, 0, 20, 0, 18][..], &list].concat();
    let body = [
        &[3, 3][..],
        &[7; 32],
        &[0, 0, 2, 0x13, 1, 1, 0, 0, 24],
        &ext,
    ]
    .concat();
    let n = u8::try_from(body.len()).unwrap();
    let hello = [&[22, 3, 1, 0, n + 4, 1, 0, 0, n][..], &body].concat();
    let end = hello.len();
    assert!(hello.ends_with(name));

    let plan = fake_plan("fake@endhost;ttl=5", &hello, 1);
    assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
    let (part, fake) = fake_bytes(&plan);
    assert_eq!(part, 0..end - 1);
    // Both the part's last byte (it ends inside the name) and the one left.
    assert!(fake.ends_with(&[b"bbbbbbb.bbbbb", &name[name.len() - 2..name.len() - 1]].concat()));
    assert_eq!(plan.steps.last(), Some(&Step::Send(end - 1..end)));
    // Past the end there is nothing to fake, and a cut at the end is none.
    for ops in ["fake@endhost+1", "split@endhost"] {
        assert_eq!(fake_plan(ops, &hello, 1).skipped.len(), 1, "{ops}");
    }
}

/// With `md5sig` the signature keeps the fake from the server, so the
/// default TTL is the socket's own; a given one is used besides.
#[test]
fn md5sig_signs_the_fake_and_leaves_the_ttl_alone() {
    let rest = [
        Step::SetMd5Sig,
        Step::SendFake(0..37),
        Step::WaitSent,
        Step::Restore,
        Step::Send(37..41),
    ];
    let plan = fake_plan("fake@endhost;md5sig", HTTP, 0);
    assert_eq!(plan.steps, rest);
    assert!(
        plan.listing()
            .contains("\nset_md5sig\nsend_fake       0..37\n")
    );
    let plan = fake_plan("fake@endhost;ttl=8;md5sig", HTTP, 0);
    assert_eq!(plan.steps[0], Step::SetTtl(8));
    assert_eq!(plan.steps[1..], rest);
    // Only the fake is signed, not the operations beside it.
    let plan = fake_plan("split@4,fake@endhost;md5sig,disorder@39", HTTP, 0);
    assert_eq!(
        plan.steps,
        [
            Step::Send(0..4),
            Step::WaitSent,
            Step::SetMd5Sig,
            Step::SendFake(4..37),
            Step::WaitSent,
            Step::Restore,
            Step::SetTtl(1),
            Step::Send(37..39),
            Step::WaitSent,
            Step::Restore,
            Step::Send(39..41),
        ]
    );
}

#[test]
fn auto_fake_without_a_name_has_random_letters_for_the_real_ones() {
    // Random byte 2 becomes the letter `c`.
    let plan = fake_plan("fake@endhost", HTTP, 2);
    let (_, fake) = fake_bytes(&plan);
    assert_eq!(fake, b"GET / HTTP/1.1\r\nHost: ccccccc.ccccccc");
    assert_eq!(
        plan.fake_random,
        [(22..29, RandomKind::Letters), (30..37, RandomKind::Letters)]
    );
    // Before the fill the placeholders make the plan the same every time.
    let plain = compile(&parse_short("fake@endhost").unwrap(), HTTP);
    assert_eq!(&plain.fake[22..37], b"xxxxxxx.xxxxxxx");
}

/// A fake that ends before the name does ends with the real byte; one that
/// covers the end of the name keeps the whole fake name.
#[test]
fn a_fake_inside_the_name_ends_with_the_real_byte() {
    let input = b"GET / HTTP/1.1\r\nHost: www.blocked.example\r\n\r\n";
    let at = 22;
    assert_eq!(&input[at..at + 19], b"www.blocked.example");
    for (strategy, end, real) in [
        ("fake@host;ttl=8;sni=aaa.aaaaaaa.aaaaaaa", 0, true),
        ("fake@midsld;ttl=8;sni=aaa.aaaaaaa.aaaaaaa", 7, true),
        ("fake@endhost;ttl=8;sni=aaa.aaaaaaa.aaaaaaa", 19, false),
        ("fake@midsld;ttl=8", 7, true),
    ] {
        let plan = fake_plan(strategy, input, b'z');
        let (part, bytes) = fake_bytes(&plan);
        assert_eq!(part, 0..at + end, "{strategy}");
        let last = *bytes.last().unwrap();
        assert_eq!(last == input[at + end - 1], real, "{strategy}");
        if end > 1 {
            assert_ne!(bytes[at], input[at], "{strategy}");
        }
    }
}

#[test]
fn auto_fake_fits_the_given_name_to_the_length_of_the_real_one() {
    let name = |sni: &str| {
        let plan = fake_plan(&format!("fake@endhost;sni={sni}"), HTTP, 2);
        let (_, fake) = fake_bytes(&plan);
        String::from_utf8(fake[22..].to_vec()).unwrap()
    };
    // `blocked.example` is 15 bytes.
    assert_eq!(name("www.example.org"), "www.example.org");
    // Shorter: a label of random letters before it; one letter if one byte
    // is missing.
    assert_eq!(name("example.org"), "ccc.example.org");
    assert_eq!(name("ww.example.org"), "cww.example.org");
    // Longer: its end; a first byte that cannot begin a name is a letter.
    assert_eq!(name("long-name.www.example.org"), "www.example.org");
    assert_eq!(name("a.long-name.example.org"), "ame.example.org");
    assert_eq!(name("abcdefgh.ab.example.org"), "cab.example.org");
    // Upper case is folded, as names are compared.
    assert_eq!(name("WWW.Example.ORG"), "www.example.org");
}

#[test]
fn auto_fake_of_a_client_hello_differs_only_in_the_name() {
    let input = sample("curl-8.24-openssl-4.1.1-x25519.bin");
    let hello = parse_client_hello(&input).unwrap();
    let real = hello.sni.as_ref().unwrap().name.clone();
    let plan = fake_plan("fake@endhost;sni=www.example.org", &input, 2);
    let (range, fake) = fake_bytes(&plan);
    let differing: Vec<usize> = range
        .clone()
        .filter(|i| plan.fake[*i] != plan.data[*i])
        .collect();
    assert!(!differing.is_empty());
    assert!(differing.len() <= real.len());
    // The fake is still a ClientHello prefix that carries another name of
    // the same length; the real one is not in it.
    assert!(!fake.windows(real.len()).any(|w| w == real));
    let mut whole = plan.fake[range.clone()].to_vec();
    whole.extend_from_slice(&plan.data[range.end..]);
    let fake_hello = parse_client_hello(&whole).unwrap();
    let fake_name = fake_hello.sni.unwrap().name;
    assert_eq!(fake_name.len(), real.len());
    assert_ne!(fake_name, real);

    // tls_mod=rand: the client random and the session id are random too.
    let plan = fake_plan("fake@endhost;sni=www.example.org;tls_mod=rand", &input, 2);
    let id_len = usize::from(input[5 + 38]);
    let bytes: usize = plan
        .fake_random
        .iter()
        .filter(|(_, k)| *k == RandomKind::Bytes)
        .map(|(r, _)| r.len())
        .sum();
    assert_eq!(bytes, 32 + id_len);
    assert_eq!(plan.fake_random[0].0.start, 5 + 6);
}

#[test]
fn a_name_split_by_tlsrec_is_still_replaced() {
    let input = sample("curl-8.24-openssl-4.1.1-x25519.bin");
    let real = parse_client_hello(&input).unwrap().sni.unwrap().name;
    let plan = fake_plan("tlsrec@host+1,fake@endhost", &input, 2);
    let (range, fake) = fake_bytes(&plan);
    let mut whole = fake.to_vec();
    whole.extend_from_slice(&plan.data[range.end..]);
    let name = parse_client_hello(&whole).unwrap().sni.unwrap().name;
    assert_eq!(name.len(), real.len());
    // Every letter and digit of the real name was replaced; the record
    // header between its first two bytes was not.
    for (fake, real) in name.iter().zip(&real) {
        if real.is_ascii_alphanumeric() {
            assert_eq!(*fake, b'c');
        } else {
            assert_eq!(fake, real);
        }
    }
}

#[test]
fn random_and_file_fakes() {
    let plan = fake_plan("fake@endhost;payload=random", HTTP, 7);
    let (range, fake) = fake_bytes(&plan);
    assert_eq!(fake, vec![7u8; 37]);
    assert_eq!(plan.fake_random, [(range, RandomKind::Bytes)]);

    // A first message that is neither TLS nor HTTP: `auto` is random too.
    let plan = fake_plan("fake@3", b"hello there", 7);
    assert_eq!(fake_bytes(&plan).1, [7u8; 3]);

    // A file: its bytes at the same offsets, zeros past its end.
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake-payload.bin");
    std::fs::write(&path, b"0123456789").unwrap();
    let strategy = format!(
        "fake@5;payload=file:{},fake@12;payload=file:{0}",
        path.display()
    );
    let mut plan = compile(&parse_short(&strategy).unwrap(), HTTP);
    plan.fill_random(|_| panic!("a file has no random part"));
    assert_eq!(&plan.fake[..12], b"0123456789\0\0");
    assert!(plan.fake_random.is_empty());

    // With an offset the fake part begins with that byte of the file.
    let strategy = format!(
        "fake@5;payload=file:{};offset=2,fake@12;payload=file:{0};offset=0",
        path.display()
    );
    let plan = compile(&parse_short(&strategy).unwrap(), HTTP);
    assert_eq!(&plan.fake[..12], b"234560123456");
    let strategy = format!("fake@5;payload=file:{};offset=8", path.display());
    let plan = compile(&parse_short(&strategy).unwrap(), HTTP);
    assert_eq!(&plan.fake[..5], b"89\0\0\0");
    let strategy = format!("fake@5;payload=file:{};offset=10", path.display());
    let e = parse_short(&strategy).unwrap_err().to_string();
    assert!(
        e.contains("less than the length of the file, got 10"),
        "{e}"
    );
}

/// `ttl=auto`: the default until the program puts a measured one in.
#[test]
fn an_automatic_ttl_is_replaced_by_the_measured_one() {
    let ttls = |plan: &Plan| -> Vec<u8> {
        plan.steps
            .iter()
            .filter_map(|s| match *s {
                Step::SetTtl(t) => Some(t),
                _ => None,
            })
            .collect()
    };
    let ops = parse_short("fake@4;ttl=auto,fake@8;ttl=5,disorder@12,fake@20;md5sig").unwrap();
    assert!(has_auto_ttl(&ops));
    assert_eq!(ttls(&compile(&ops, HTTP)), [8, 5, 1]);
    let ready = with_auto_ttl(&ops, 11);
    assert!(!has_auto_ttl(&ready));
    assert_eq!(ttls(&compile(&ready, HTTP)), [11, 5, 1]);
    assert!(!has_auto_ttl(&parse_short("fake@4;md5sig").unwrap()));
}

#[test]
fn udp_fake() {
    let one = |s: &str| match parse_short(s).unwrap().as_slice() {
        [Op::UdpFake(fake)] => fake.clone(),
        other => panic!("{s}: {other:?}"),
    };
    let plain = one("udp-fake");
    assert_eq!((plain.count, plain.ttl), (1, DEFAULT_FAKE_TTL));
    assert_eq!(plain.payload.bytes(), [0; 64]);
    assert_eq!(one("udp-fake;count=1;ttl=8;payload=zero64"), plain);
    // It has no part in the plan of a connection.
    let ops = parse_short("udp-fake;count=3;ttl=5").unwrap();
    assert_eq!(compile(&ops, HTTP), Plan::passthrough(HTTP.to_vec()));
    assert_eq!(ops[0].to_string(), "udp-fake;count=3;ttl=5");

    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake-datagram.bin");
    let size = |n: u64| {
        std::fs::write(&path, vec![7; usize::try_from(n).unwrap()]).unwrap();
        parse_short(&format!("udp-fake;ttl=3;payload=file:{}", path.display()))
    };
    let ops = size(MAX_FAKE_DATAGRAM).unwrap();
    assert!(matches!(&ops[..], [Op::UdpFake(f)] if f.payload.bytes() == [7; 1452]));
    assert!(size(0).unwrap_err().to_string().contains("1 to 1452"));
    let large = size(MAX_FAKE_DATAGRAM + 1).unwrap_err().to_string();
    assert!(large.contains("it is 1453 bytes; 1 to 1452"), "{large}");

    for (s, why) in [
        ("udp-fake@1", "takes no position"),
        ("udp-fake;count=0", "`count` of `udp-fake` must be 1 to 10"),
        ("udp-fake;count=11", "`count` of `udp-fake` must be 1 to 10"),
        ("udp-fake;ttl=0", "`ttl` of `udp-fake` must be 1 to 255"),
        ("udp-fake;ttl=auto", "only `fake` takes \"auto\""),
        ("udp-fake;md5sig", "has no parameter `md5sig`"),
        ("udp-fake;payload=random", "must be \"zero64\" or"),
        ("udp-fake;payload=file:", "must be \"zero64\" or"),
        ("fake@1;count=2", "has no parameter `count`"),
        ("udp-fake,udp-fake", "must be the only operation"),
        ("udp-fake,split@1", "must be the only operation"),
        ("split@1,udp-fake", "must be the only operation"),
    ] {
        let e = parse_short(s).unwrap_err().to_string();
        assert!(e.contains(why), "{s}: {e}");
    }
}

#[test]
fn fake_parameters_are_checked() {
    let err = |s: &str| parse_short(s).unwrap_err().to_string();
    assert!(err("fake").contains("needs a position"));
    assert!(err("fake@1;payload=zero").contains("must be \"auto\", \"random\" or \"file:PATH\""));
    assert!(err("fake@1;payload=file:").contains("file:PATH"));
    assert!(err("fake@1;payload=random;sni=a.example").contains("only allowed with the `auto`"));
    assert!(err("fake@1;payload=random;tls_mod=rand").contains("only allowed with the `auto`"));
    assert!(err("fake@1;tls_mod=other").contains("\"orig\" or \"rand\""));
    assert!(err("fake@1;sni=bad_name").contains("must be a host name"));
    assert!(err("fake@1;sni=.example").contains("must be a host name"));
    assert!(err("fake@1;ttl=0").contains("1 to 255"));
    assert!(err("fake@1;ttl=near").contains("invalid parameter `ttl=near`"));
    assert!(err("fake@1;ttl=auto;ttl=5").contains("invalid parameter `ttl=5`"));
    assert!(err("fake@1;ttl=5;ttl=auto").contains("invalid parameter `ttl=auto`"));
    assert!(err("disorder@1;ttl=auto").contains("only `fake` takes"));
    assert!(err("fake@1;offset=3").contains("only allowed with a `file:` payload"));
    assert!(err("split@1;offset=3").contains("no parameter `offset`"));
    assert!(err("fake@1;byte=3").contains("no parameter `byte`"));
    assert!(err("fake@1:2:3").contains("no parameter `repeat`"));
    assert!(err("fake@1;md5sig=1").contains("invalid parameter `md5sig=1`"));
    assert!(err("fake@1;md5sig;md5sig").contains("invalid parameter `md5sig`"));
    assert!(err("disorder@1;md5sig").contains("no parameter `md5sig`"));
    let missing = err("fake@1;payload=file:/nonexistent/meltem-fake");
    assert!(
        missing.contains("cannot use the file `/nonexistent/meltem-fake`"),
        "{missing}"
    );
    let dir = err(&format!(
        "fake@1;payload=file:{}",
        env!("CARGO_TARGET_TMPDIR")
    ));
    assert!(dir.contains("not a regular file"), "{dir}");
    let empty = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake-empty.bin");
    std::fs::write(&empty, b"").unwrap();
    let empty = err(&format!("fake@1;payload=file:{}", empty.display()));
    assert!(empty.contains("it is 0 bytes"), "{empty}");
}

#[test]
fn fake_short_form_round_trips() {
    for s in [
        "fake@endhost",
        "fake@host+1;ttl=5",
        "fake@-1;sni=www.example.org",
        "fake@1;payload=random",
        "fake@endhost;ttl=3;sni=a.example;tls_mod=rand",
        "fake@endhost;md5sig",
        // The default TTL of a plain fake is no default here.
        "fake@endhost;ttl=8;md5sig",
        "fake@endhost;ttl=3;md5sig;sni=a.example;tls_mod=rand",
        "fake@endhost;ttl=auto",
        "fake@endhost;ttl=auto;md5sig",
    ] {
        let ops = parse_short(s).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].to_string(), s);
        assert_eq!(ops[0].level(), 4);
    }
}
