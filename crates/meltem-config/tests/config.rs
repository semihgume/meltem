use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use meltem_config::{
    Acl, Cidr, Config, Dns, DnsProto, DnsUpstream, Engine, EngineCache, Error, Facts, Hostnames,
    Limits, Listen, Log, LogFormat, LogLevel, Match, MatchProto, OutcomeLog, Profile, Protocol,
    ReplayMethod, SocketOptions, Strategy, Udp, check_listen, default_path_from, load, parse,
    parse_in, search_snippet, state_dir_from,
};
use meltem_config::{Upstream, UpstreamAuth, check_upstream_loop};
use meltem_strategy::{Op, parse_short};

/// Parse `text` and expect an error: `(line, message)`.
fn err(text: &str) -> (Option<usize>, String) {
    match parse(text) {
        Err(Error::Invalid {
            line,
            message,
            path: None,
        }) => (line, message),
        Err(other) => panic!("unexpected error kind: {other}"),
        Ok(_) => panic!("expected an error for:\n{text}"),
    }
}

fn ok(text: &str) -> meltem_config::Loaded {
    match parse(text) {
        Ok(l) => l,
        Err(e) => panic!("unexpected error: {e}\nfor:\n{text}"),
    }
}

fn expect_err(text: &str, line: usize, needle: &str) {
    let (l, m) = err(text);
    assert!(m.contains(needle), "message {m:?} lacks {needle:?}");
    assert_eq!(l, Some(line), "line of {m:?}");
}

#[test]
fn example_file_parses_clean() {
    let text = include_str!("../config.example.toml");
    let loaded = ok(text);
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    assert_eq!(loaded.config.strategies.len(), 3);
    assert_eq!(loaded.config.profiles.len(), 2);
    // The file shows the defaults.
    let d = Config::default();
    assert_eq!(loaded.config.listen, d.listen);
    assert_eq!(loaded.config.acl, d.acl);
    assert_eq!(loaded.config.limits, d.limits);
    assert_eq!(loaded.config.log, d.log);
    assert_eq!(loaded.config.engine, d.engine);
    assert_eq!(loaded.config.dns, None);

    // The commented-out [dns] example at the end is valid uncommented: the
    // example's https profile takes its DNS-over-HTTPS upstreams, and its
    // DNS-over-TLS upstream is warned of, as the example says.
    let start = text.find("\n# [dns]\n").expect("the [dns] example");
    let dns: Vec<&str> = text[start..]
        .lines()
        .map(|l| l.strip_prefix("# ").or(l.strip_prefix('#')).unwrap_or(l))
        .collect();
    let base = PathBuf::from("/etc/meltem");
    let loaded = parse_in(&format!("{text}{}\n", dns.join("\n")), Some(&base)).unwrap();
    assert_eq!(loaded.warnings.len(), 1, "{:?}", loaded.warnings);
    assert!(
        loaded.warnings[0].ends_with(
            ": dns.upstream `tls`: no profile matches a TLS connection to the server on port 853, so its DNS over TLS connections are sent plain, without a strategy"
        ),
        "{:?}",
        loaded.warnings
    );
    let dns = loaded.config.dns.unwrap();
    assert_eq!(dns.cacerts, [base.join("extra-roots.pem")]);
    let shown: Vec<(&str, DnsProto, &str, u16, usize)> = dns
        .upstreams
        .iter()
        .map(|u| {
            (
                u.name.as_str(),
                u.proto,
                u.host.as_str(),
                u.port,
                u.bootstrap.len(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("home", DnsProto::Doh, "dns.example", 443, 2),
            ("backup", DnsProto::Doh, "dns2.example", 443, 1),
            ("tls", DnsProto::Dot, "dns3.example", 853, 1)
        ]
    );
}

#[test]
fn minimal_file_is_default() {
    let loaded = ok("schema = 1\n");
    assert_eq!(loaded.config, Config::default());
    assert!(loaded.warnings.is_empty());
}

#[test]
fn full_file() {
    let text = r#"
schema = 1
[listen]
addrs = ["127.0.0.1:2000", "[::1]:2001"]
protocols = ["http-connect"]
[acl]
deny_private = true
allow = ["10.0.2.0/24", "192.0.2.7"]
[limits]
max_connections = 8
max_per_source = 2
handshake_timeout = "500ms"
connect_timeout = "2m"
idle_timeout = "90s"
[udp]
enable = false
max_associations = 3
idle_timeout = "150s"
[log]
level = "debug"
log_hostnames = true
[engine]
first_data_wait = "300ms"
first_data_max = 4096
no_response_timeout = "3s"
attempt_budget = { attempts = 2, total = "10s" }
cache = { max_entries = 500, ttl_ok = "2h", ttl_fail = "10m", ttl_plain_ok = "5m", ttl_tunnel = "1h" }
replay_http_methods = ["HEAD", "GET"]
block_hosts = ["Warning.Example.", "[2001:DB8::1]", "192.0.2.9"]
block_marks = ["Accès bloqué", "<title>blocked</title>"]
plain_interval = "0s"
cache_file = "/var/lib/meltem/cache.v1.json"

[[strategy]]
name = "a"
ops = [ { op = "tlsrec", at = "host+1" }, { op = "disorder", at = "1", ttl = 2 }, { op = "split", at = "-1" } ]
[[strategy]]
name = "none-op"
ops = []

[[profile]]
name = "web"
match = { ports = [80, 443] }
chain = ["a"]
[[profile]]
name = "rest"
chain = ["none-op"]
"#;
    let loaded = ok(text);
    assert!(loaded.warnings.is_empty());
    let a = |s: &str| s.parse().unwrap();
    let want = Config {
        listen: Listen {
            addrs: vec![
                "127.0.0.1:2000".parse::<SocketAddr>().unwrap(),
                "[::1]:2001".parse().unwrap(),
            ],
            protocols: vec![Protocol::HttpConnect],
        },
        acl: Acl {
            deny_private: true,
            allow: vec![a("10.0.2.0/24"), a("192.0.2.7")],
        },
        limits: Limits {
            max_connections: 8,
            max_per_source: Some(2),
            handshake_timeout: Duration::from_millis(500),
            connect_timeout: Duration::from_secs(120),
            idle_timeout: Duration::from_secs(90),
        },
        udp: Udp {
            enable: false,
            max_associations: 3,
            idle_timeout: Duration::from_secs(150),
        },
        log: Log {
            level: LogLevel::Debug,
            log_hostnames: Hostnames::Plain,
            outcome_log: OutcomeLog::Off,
            format: LogFormat::Text,
        },
        engine: Engine {
            first_data_wait: Duration::from_millis(300),
            first_data_max: 4096,
            no_response_timeout: Duration::from_secs(3),
            attempts: 2,
            attempt_total: Duration::from_secs(10),
            cache: EngineCache {
                max_entries: 500,
                ttl_ok: Duration::from_secs(7200),
                ttl_fail: Duration::from_secs(600),
                ttl_plain_ok: Duration::from_secs(300),
                ttl_tunnel: Duration::from_secs(3600),
                persist: false,
            },
            replay_http_methods: vec![ReplayMethod::Head, ReplayMethod::Get],
            block_hosts: vec![
                "warning.example".into(),
                "2001:db8::1".into(),
                "192.0.2.9".into(),
            ],
            block_marks: vec!["Accès bloqué".into(), "<title>blocked</title>".into()],
            plain_interval: Duration::ZERO,
            cache_file: Some(PathBuf::from("/var/lib/meltem/cache.v1.json")),
        },
        strategies: vec![
            Strategy {
                name: "a".into(),
                ops: parse_short("tlsrec@host+1,disorder@1;ttl=2,split@-1").unwrap(),
            },
            Strategy {
                name: "none-op".into(),
                ops: vec![],
            },
        ],
        profiles: vec![
            Profile {
                name: "web".into(),
                matcher: Match {
                    ports: Some(vec![80, 443]),
                    ..Match::default()
                },
                chain: vec!["a".into()],
                upstream: vec![],
                on_unsolvable: vec![],
                socket: SocketOptions::default(),
                udp: false,
            },
            Profile {
                name: "rest".into(),
                matcher: Match::default(),
                chain: vec!["none-op".into()],
                upstream: vec![],
                on_unsolvable: vec![],
                socket: SocketOptions::default(),
                udp: false,
            },
        ],
        upstreams: vec![],
        dns: None,
    };
    let _: Cidr = a("10.0.0.0/8");
    assert_eq!(loaded.config, want);
    assert_eq!(loaded.config.strategy("a").unwrap().ops.len(), 3);
    assert!(loaded.config.strategy("zzz").is_none());
}

#[test]
fn toml_matches_short_form() {
    let cases = [
        ("split@host+1", r#"{ op = "split", at = "host+1" }"#),
        (
            "tlsrec@host+1,disorder@1",
            r#"{ op = "tlsrec", at = "host+1" }, { op = "disorder", at = "1" }"#,
        ),
        (
            "disorder@1;ttl=3",
            r#"{ op = "disorder", at = "1", ttl = 3 }"#,
        ),
        ("split@-1", r#"{ op = "split", at = "-1" }"#),
        (
            "tlsrec@sniext+12,split@midsld-2",
            r#"{ op = "tlsrec", at = "sniext+12" }, { op = "split", at = "midsld-2" }"#,
        ),
        (
            "split@host+1:3:5",
            r#"{ op = "split", at = "host+1", repeat = 3, step = 5 }"#,
        ),
        (
            "oob@host+1;byte=98",
            r#"{ op = "oob", at = "host+1", byte = 98 }"#,
        ),
        (
            "disoob@1;ttl=2;byte=0x61",
            r#"{ op = "disoob", at = "1", ttl = 2, byte = 0x61 }"#,
        ),
        ("tlsminor;value=1", r#"{ op = "tlsminor", value = 1 }"#),
        (
            "http-mod;header_case;remove_space",
            r#"{ op = "http-mod", header_case = true, remove_space = true, domain_case = false }"#,
        ),
    ];
    for (short, ops) in cases {
        let text = format!("schema = 1\n[[strategy]]\nname = \"s\"\nops = [ {ops} ]\n");
        let loaded = ok(&text);
        let got: Vec<Op> = loaded.config.strategies[0].ops.clone();
        assert_eq!(got, parse_short(short).unwrap(), "{short}");
    }
}

#[test]
fn unknown_keys_at_every_level() {
    let cases: [(&str, usize); 16] = [
        ("schema = 1\nbogus = 1\n", 2),
        ("schema = 1\n[listen]\nbogus = 1\n", 3),
        ("schema = 1\n[acl]\nbogus = 1\n", 3),
        ("schema = 1\n[limits]\nbogus = 1\n", 3),
        ("schema = 1\n[log]\nbogus = 1\n", 3),
        (
            "schema = 1\n[[strategy]]\nname = \"a\"\nops = []\nbogus = 1\n",
            5,
        ),
        (
            "schema = 1\n[[strategy]]\nname = \"a\"\nops = [\n  { op = \"split\", at = \"1\",\n    bogus = 1 },\n]\n",
            6,
        ),
        (
            "schema = 1\n[[strategy]]\nname = \"a\"\nops = []\n[[profile]]\nname = \"p\"\nchain = [\"a\"]\nbogus = 1\n",
            8,
        ),
        (
            "schema = 1\n[[strategy]]\nname = \"a\"\nops = []\n[[profile]]\nname = \"p\"\nchain = [\"a\"]\nmatch = { ports = [1],\n  bogus = 1 }\n",
            9,
        ),
        ("schema = 1\n[engine]\nbogus = 1\n", 3),
        (
            "schema = 1\n[engine]\nattempt_budget = { attempts = 2,\n  bogus = 1 }\n",
            4,
        ),
        ("schema = 1\n[engine.cache]\nbogus = 1\n", 3),
        ("schema = 1\n[udp]\nbogus = 1\n", 3),
        ("schema = 1\n[dns]\nbogus = 1\n", 3),
        ("schema = 1\n[[dns.upstream]]\nname = \"a\"\nbogus = 1\n", 4),
        (
            "schema = 1\n[dns]\nupstream = [ { name = \"a\",\n  bogus = 1 } ]\n",
            4,
        ),
    ];
    for (text, line) in cases {
        expect_err(text, line, "bogus");
    }
}

#[test]
fn not_supported_keys() {
    let strat = "[[strategy]]\nname = \"a\"\nops = []\n";
    let prof = |extra: &str| {
        format!("schema = 1\n{strat}[[profile]]\nname = \"p\"\nchain = [\"a\"]\n{extra}\n")
    };
    let op = |o: &str| format!("schema = 1\n[[strategy]]\nname = \"a\"\nops = [ {o} ]\n");
    let cases: Vec<(String, &str)> = vec![
        (
            "schema = 1\n[listen]\nauth = \"x\"\n".into(),
            "`listen.auth`",
        ),
        (prof("drop_sack = true"), "`drop_sack`"),
        (op("{ op = \"quic-split\", at = \"1\" }"), "quic-split"),
    ];
    for (text, needle) in &cases {
        let (line, m) = err(text);
        assert!(
            m.contains("not supported in this version"),
            "{m:?} for {text}"
        );
        assert!(m.contains(needle), "{m:?} lacks {needle:?}");
        assert!(line.is_some(), "no line for {m:?}");
    }
    // The line of a refused key is exact.
    expect_err("schema = 1\n\n[listen]\nauth = \"x\"\n", 4, "not supported");
}

const UDP_FAKE: &str = "schema = 1
[[strategy]]
name = \"quic\"
ops = [{ op = \"udp-fake\", count = 3, ttl = 5 }]
[[strategy]]
name = \"tls\"
ops = [{ op = \"split\", at = \"host+1\" }]
";

#[test]
fn a_profile_for_udp_datagrams() {
    let text = |profiles: &str| format!("{UDP_FAKE}[udp]\nenable = true\n{profiles}");
    let loaded = ok(&text(
        "[[profile]]
name = \"quic\"
match = { ports = [443], proto = \"quic\", hostlist = [\"site.example\"] }
chain = [\"quic\"]
[[profile]]
name = \"any-udp\"
chain = [\"quic\"]
[[profile]]
name = \"all\"
chain = [\"tls\"]
",
    ));
    // The profile for all of UDP hides none for TCP.
    assert_eq!(loaded.warnings, Vec::<String>::new());
    let config = loaded.config;
    let udp: Vec<bool> = config.profiles.iter().map(|p| p.udp).collect();
    assert_eq!(udp, [true, true, false]);
    // A TCP connection passes over them.
    let facts = Facts {
        port: 443,
        name: Some("site.example"),
        ip: None,
        proto: Some(MatchProto::Tls),
    };
    assert_eq!(config.profile_for(&facts).unwrap().name, "all");
    let datagram = |proto| Facts {
        proto: Some(proto),
        ..facts
    };
    let quic = &config.profiles[0].matcher;
    assert!(quic.accepts(&datagram(MatchProto::Quic)));
    assert!(!quic.accepts(&datagram(MatchProto::Udp)));

    // What `meltem search` would print reads back.
    let ops = &config.strategies[0].ops;
    let again = format!("schema = 1\n{}", search_snippet("q", ops, "a.b", 443));
    assert_eq!(&ok(&again).config.strategies[0].ops, ops);
}

#[test]
fn every_datagram_is_udp_also_quics() {
    let text = format!(
        "{UDP_FAKE}[[profile]]\nname = \"u\"\nmatch = {{ proto = \"udp\" }}\nchain = [\"quic\"]\n"
    );
    let config = ok(&text).config;
    for (proto, want) in [
        (MatchProto::Quic, true),
        (MatchProto::Udp, true),
        (MatchProto::Tls, false),
    ] {
        let facts = Facts {
            port: 1,
            name: None,
            ip: None,
            proto: Some(proto),
        };
        assert_eq!(
            config.profiles[0].matcher.accepts(&facts),
            want,
            "{proto:?}"
        );
    }
}

#[test]
fn a_profile_is_for_udp_or_for_tcp() {
    let line = UDP_FAKE.lines().count();
    for (profile, at, needle) in [
        (
            "chain = [\"tls\", \"quic\"]",
            3,
            "has strategies for TCP connections and for UDP datagrams",
        ),
        (
            "chain = [\"quic\", \"tls\"]",
            3,
            "has strategies for TCP connections and for UDP datagrams",
        ),
        (
            "chain = [\"tls\"]\nmatch = { proto = [\"tls\", \"quic\"] }",
            4,
            "match.proto = \"quic\": only a profile with a strategy for UDP datagrams",
        ),
        (
            "chain = [\"tls\"]\nmatch = { proto = \"udp\" }",
            4,
            "match.proto = \"udp\": only a profile with",
        ),
        (
            "chain = [\"quic\"]\nmatch = { proto = \"tls\" }",
            4,
            "match.proto = \"tls\": its strategy works on UDP datagrams",
        ),
        (
            "chain = [\"quic\"]\ndefault_ttl = 64",
            4,
            "default_ttl is for TCP connections",
        ),
        (
            "chain = [\"quic\"]\ntcp_user_timeout = \"30s\"",
            4,
            "tcp_user_timeout is for TCP connections",
        ),
        (
            "chain = [\"quic\", \"again\"]",
            3,
            "`chain` takes one strategy for UDP datagrams",
        ),
    ] {
        let text = format!(
            "{UDP_FAKE}[[profile]]\nname = \"p\"\n{profile}\n[[strategy]]\nname = \"again\"\nops = [{{ op = \"udp-fake\" }}]\n"
        );
        expect_err(&text, line + at, needle);
    }
    let text = format!(
        "{UDP_FAKE}[[upstream]]\nname = \"u\"\naddr = \"192.0.2.1:1080\"\n[[profile]]\nname = \"p\"\nchain = [\"quic\"]\non_unsolvable = \"u\"\n"
    );
    expect_err(&text, line + 7, "on_unsolvable is for TCP connections");
}

#[test]
fn a_udp_profile_that_never_acts_is_told() {
    let profile = |name: &str, how: &str| format!("[[profile]]\nname = \"{name}\"\n{how}\n");
    let quic = profile("q", "chain = [\"quic\"]");
    let warnings = |text: &str| ok(text).warnings;

    let off = warnings(&format!("{UDP_FAKE}{quic}"));
    assert_eq!(off.len(), 1, "{off:?}");
    assert!(off[0].contains("profile `q` has no effect"), "{off:?}");

    let on = format!("{UDP_FAKE}[udp]\nenable = true\n");
    let tunnel = format!(
        "[[upstream]]\nname = \"u\"\naddr = \"192.0.2.1:1080\"\n{}",
        profile("t", "upstream = \"u\"")
    );
    for earlier in [profile("first", "chain = [\"quic\"]"), tunnel] {
        let w = warnings(&format!("{on}{earlier}{quic}"));
        assert!(
            w.iter().any(|w| w.contains("profile `q` can never match")),
            "{w:?}"
        );
    }
}

#[test]
fn the_udp_relay_is_off_unless_enabled() {
    let udp = |body: &str| {
        parse(&format!("schema = 1\n[udp]\n{body}"))
            .unwrap()
            .config
            .udp
    };
    let default = parse("schema = 1\n").unwrap().config.udp;
    assert!(!default.enable);
    assert_eq!(default.max_associations, 64);
    assert_eq!(default.idle_timeout, Duration::from_secs(300));
    // The section alone turns nothing on.
    assert_eq!(udp(""), default);
    let all = udp("enable = true\nmax_associations = 2\nidle_timeout = \"2m\"\n");
    assert!(all.enable);
    assert_eq!(all.max_associations, 2);
    assert_eq!(all.idle_timeout, Duration::from_secs(120));

    for (body, needle) in [
        (
            "max_associations = 0",
            "udp.max_associations must be 1 to 4096",
        ),
        (
            "max_associations = 4097",
            "udp.max_associations must be 1 to 4096",
        ),
        (
            "idle_timeout = \"9s\"",
            "udp.idle_timeout must be 10s to 24h",
        ),
    ] {
        expect_err(&format!("schema = 1\n[udp]\n{body}\n"), 3, needle);
    }
}

#[test]
fn the_udp_relay_tells_what_it_cannot_send() {
    let warnings = |head: &str, matcher: &str| {
        parse(&format!(
            "schema = 1\n{head}\n[[upstream]]\nname = \"t\"\nproto = \"socks5\"\naddr = \"127.0.0.1:2080\"\n\
             [[profile]]\nname = \"far\"\nupstream = \"t\"\n{matcher}\n"
        ))
        .unwrap()
        .warnings
        .into_iter()
        .filter(|w| w.contains("udp"))
        .collect::<Vec<_>>()
    };
    let on = "[udp]\nenable = true";
    assert_eq!(warnings("", ""), [""; 0]);
    let by_port = warnings(on, "match = { ports = [443] }");
    assert_eq!(by_port.len(), 1, "{by_port:?}");
    assert!(
        by_port[0].contains("profile `far` are dropped"),
        "{by_port:?}"
    );
    let by_name = warnings(on, "match = { hostlist = [\"far.example\"] }");
    assert_eq!(by_name.len(), 2, "{by_name:?}");
    assert!(
        by_name[1].contains("only QUIC is recognised"),
        "{by_name:?}"
    );
    let no_socks = warnings(
        "[listen]\nprotocols = [\"http-connect\"]\n[udp]\nenable = true",
        "match = { ports = [443] }",
    );
    assert!(no_socks[0].contains("has no effect"), "{no_socks:?}");
}

#[test]
fn other_errors_for_refused_values() {
    expect_err(
        "schema = 1\n[log]\nlog_hostnames = \"yes\"\n",
        3,
        "log.log_hostnames must be true, false or \"hash\"",
    );
    expect_err(
        "schema = 1\n[log]\nlog_hostnames = 1\n",
        3,
        "true, false or \"hash\"",
    );
    expect_err(
        "schema = 1\n[listen]\nprotocols = [\"smtp\"]\n",
        3,
        "unknown protocol `smtp` (known: socks5, http-connect)",
    );
    expect_err(
        "schema = 1\n[listen]\nprotocols = [\"socks5\",\n  \"socks5\"]\n",
        4,
        "protocol `socks5` is listed twice",
    );
    expect_err(
        "schema = 1\n[listen]\nprotocols = []\n",
        3,
        "at least one protocol",
    );
    expect_err(
        "schema = 1\n[[strategy]]\nname = \"a\"\nops = [ { op = \"warp\", at = \"1\" } ]\n",
        4,
        "unknown operation `warp`",
    );
}

#[test]
fn schema_rules() {
    let (line, m) = err("[listen]\n");
    assert!(m.contains("missing `schema = 1`"));
    assert_eq!(line, None);
    expect_err("schema = \"1\"\n", 1, "integer");
    expect_err("\nschema = 0\n", 2, "invalid schema 0");
    expect_err("schema = -3\n", 1, "invalid schema -3");
    expect_err(
        "schema = 2\n[brand_new]\nx = 1\n",
        1,
        "schema 2 is newer than this meltem supports (1)",
    );
}

#[test]
fn toml_syntax_error_has_line() {
    let (line, _) = err("schema = 1\n[listen\n");
    assert_eq!(line, Some(2));
    // A type error from serde.
    expect_err("schema = 1\n[limits]\nmax_connections = \"many\"\n", 3, "");
}

#[test]
fn durations() {
    let good = [
        ("500ms", Duration::from_millis(500)),
        ("10s", Duration::from_secs(10)),
        ("5m", Duration::from_secs(300)),
        ("1h", Duration::from_secs(3600)),
    ];
    for (s, want) in good {
        let l = ok(&format!(
            "schema = 1\n[limits]\nconnect_timeout = \"{s}\"\n"
        ));
        assert_eq!(l.config.limits.connect_timeout, want, "{s}");
    }
    for s in [
        "10",
        "0s",
        "0ms",
        "1.5s",
        "10 s",
        "s",
        "10d",
        "-1s",
        "",
        "10S",
        "99999999999999999999s",
        "18446744073709551615h",
        "18446744073709551615s",
    ] {
        let (line, m) = err(&format!(
            "schema = 1\n[limits]\nhandshake_timeout = \"{s}\"\n"
        ));
        assert_eq!(line, Some(3), "{s}");
        assert!(m.contains("invalid duration"), "{s}: {m}");
    }
    let (_, m) = err("schema = 1\n[limits]\nconnect_timeout = \"10\"\n");
    assert!(m.contains("expected a number and a unit (ms, s, m, h), e.g. 10s"));
    // A bare integer is a type error, not a duration.
    let (line, _) = err("schema = 1\n[limits]\nconnect_timeout = 10\n");
    assert_eq!(line, Some(3));
}

#[test]
fn engine_defaults_and_bounds() {
    let c = Config::default();
    assert_eq!(c.limits.idle_timeout, Duration::from_secs(300));
    let e = &c.engine;
    assert_eq!(e.first_data_wait, Duration::from_millis(200));
    assert_eq!(e.first_data_max, 16_389);
    assert_eq!(e.no_response_timeout, Duration::from_secs(4));
    assert_eq!((e.attempts, e.attempt_total), (3, Duration::from_secs(8)));
    assert_eq!(e.cache.max_entries, 10_000);
    assert_eq!(e.cache.ttl_ok, Duration::from_secs(6 * 3600));
    assert_eq!(e.cache.ttl_fail, Duration::from_secs(1800));
    assert_eq!(e.cache.ttl_plain_ok, Duration::from_secs(900));
    assert_eq!(e.replay_http_methods, ReplayMethod::ALL);
    assert_eq!(e.plain_interval, Duration::from_secs(10));
    // An empty [engine] changes nothing.
    assert_eq!(ok("schema = 1\n[engine]\n").config, c);

    let eng = |body: &str| format!("schema = 1\n[engine]\n{body}\n");
    let bounds = [
        (
            "first_data_wait = \"11s\"",
            "engine.first_data_wait must be 50ms to 10s, got 11s",
        ),
        (
            "first_data_max = 516",
            "engine.first_data_max must be 517 to 16389, got 516",
        ),
        (
            "first_data_max = 16390",
            "engine.first_data_max must be 517 to 16389",
        ),
        (
            "no_response_timeout = \"61s\"",
            "engine.no_response_timeout must be 1s to 1m",
        ),
        (
            "attempt_budget = { attempts = 0 }",
            "engine.attempt_budget.attempts must be 1 to 10, got 0",
        ),
        ("attempt_budget = { attempts = 11 }", "must be 1 to 10"),
        (
            "attempt_budget = { total = \"2m\" }",
            "engine.attempt_budget.total must be 2s to 1m",
        ),
        (
            "cache = { max_entries = 0 }",
            "engine.cache.max_entries must be 1 to 1048576",
        ),
        (
            "cache = { ttl_ok = \"169h\" }",
            "engine.cache.ttl_ok must be 10s to 168h",
        ),
        (
            "cache = { ttl_plain_ok = \"0s\" }",
            "must be greater than zero",
        ),
        // The lower bounds catch `1ms` written for `1s`.
        (
            "first_data_wait = \"1ms\"",
            "engine.first_data_wait must be 50ms to 10s, got 1ms",
        ),
        (
            "no_response_timeout = \"999ms\"",
            "engine.no_response_timeout must be 1s to 1m",
        ),
        (
            "attempt_budget = { total = \"1s\" }",
            "engine.attempt_budget.total must be 2s to 1m",
        ),
        (
            "cache = { ttl_fail = \"9s\" }",
            "engine.cache.ttl_fail must be 10s to 168h",
        ),
        (
            "replay_http_methods = [\"POST\"]",
            "`POST` cannot be replayed: only GET, HEAD and OPTIONS",
        ),
        (
            "replay_http_methods = [\"get\"]",
            "`get` cannot be replayed",
        ),
        (
            "replay_http_methods = [\"GET\", \"GET\"]",
            "`GET` is listed twice",
        ),
        (
            "block_hosts = [\"*.warning.example\"]",
            "engine.block_hosts: `*.warning.example` is not a host name or an IP address",
        ),
        (
            "block_hosts = [\"\"]",
            "engine.block_hosts: `` is not a host name",
        ),
        (
            "block_hosts = [\"http://warning.example/\"]",
            "is not a host name",
        ),
        (
            "block_hosts = [\"warning.example\", \"WARNING.example.\"]",
            "engine.block_hosts: `WARNING.example.` is listed twice",
        ),
        (
            "block_marks = [\"\"]",
            "engine.block_marks: a mark must not be empty",
        ),
        (
            "block_marks = [\"x\", \"x\"]",
            "engine.block_marks: `x` is listed twice",
        ),
        (
            "plain_interval = \"2h\"",
            "engine.plain_interval must be 1s to 1h, or 0s for no limit, got 2h",
        ),
        (
            "plain_interval = \"999ms\"",
            "engine.plain_interval must be 1s to 1h",
        ),
        ("plain_interval = \"0\"", "expected a number and a unit"),
        ("plain_interval = \"-1s\"", "expected a number and a unit"),
        ("plain_interval = \"0x\"", "expected a number and a unit"),
    ];
    for (body, needle) in bounds {
        expect_err(&eng(body), 3, needle);
    }
    expect_err(
        "schema = 1\n[limits]\nidle_timeout = \"9s\"\n",
        3,
        "limits.idle_timeout must be 10s to 24h, got 9s",
    );
    expect_err(
        "schema = 1\n[limits]\nidle_timeout = \"25h\"\n",
        3,
        "must be 10s to 24h",
    );

    // no_response_timeout must leave room for another attempt; the error
    // points at the later of the two keys.
    let msg =
        "engine.no_response_timeout (8s) must be shorter than engine.attempt_budget.total (8s)";
    expect_err(&eng("no_response_timeout = \"8s\""), 3, msg);
    expect_err(
        &eng("attempt_budget = { total = \"5s\" }\nno_response_timeout = \"6s\""),
        4,
        "(6s) must be shorter than engine.attempt_budget.total (5s)",
    );
    expect_err(
        &eng("attempt_budget = { total = \"4s\" }"),
        3,
        "(4s) must be shorter",
    );
    let l = ok(&eng(
        "no_response_timeout = \"2s\"\nattempt_budget = { total = \"3s\" }",
    ));
    assert_eq!(l.config.engine.attempt_total, Duration::from_secs(3));

    // The bounds themselves are accepted; replay_http_methods may be empty.
    let l = ok(&eng(
        "first_data_max = 517\nfirst_data_wait = \"10s\"\nreplay_http_methods = []\n[engine.cache]\nttl_ok = \"168h\"\nttl_fail = \"10s\"\nmax_entries = 1048576",
    ));
    ok(&eng(
        "first_data_wait = \"50ms\"\nno_response_timeout = \"1s\"\nattempt_budget = { total = \"2s\" }",
    ));
    assert_eq!(l.config.engine.first_data_max, 517);
    assert!(l.config.engine.replay_http_methods.is_empty());
    assert_eq!(l.config.engine.cache.max_entries, 1 << 20);

    // The block lists: their bounds, and the longest mark.
    let list = |n: usize, f: &dyn Fn(usize) -> String| {
        (0..n)
            .map(|i| format!("\"{}\"", f(i)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let host = |i: usize| format!("h{i}.example");
    let l = ok(&eng(&format!("block_hosts = [{}]", list(1024, &host))));
    assert_eq!(l.config.engine.block_hosts.len(), 1024);
    expect_err(
        &eng(&format!("block_hosts = [{}]", list(1025, &host))),
        3,
        "engine.block_hosts: at most 1024 entries, got 1025",
    );
    let mark = |i: usize| format!("mark {i}");
    let l = ok(&eng(&format!("block_marks = [{}]", list(32, &mark))));
    assert_eq!(l.config.engine.block_marks.len(), 32);
    expect_err(
        &eng(&format!("block_marks = [{}]", list(33, &mark))),
        3,
        "engine.block_marks: at most 32 entries, got 33",
    );
    let l = ok(&eng(&format!("block_marks = [\"{}\"]", "m".repeat(256))));
    assert_eq!(l.config.engine.block_marks[0].len(), 256);
    expect_err(
        &eng(&format!("block_marks = [\"{}\"]", "m".repeat(257))),
        3,
        "engine.block_marks: a mark is at most 256 bytes, got 257",
    );
    // plain_interval: its bounds, and zero in any unit for no limit.
    for (text, want) in [
        ("1s", Duration::from_secs(1)),
        ("1h", Duration::from_secs(3600)),
        ("0s", Duration::ZERO),
        ("0ms", Duration::ZERO),
        ("00m", Duration::ZERO),
    ] {
        let l = ok(&eng(&format!("plain_interval = \"{text}\"")));
        assert_eq!(l.config.engine.plain_interval, want, "{text}");
    }
}

#[test]
fn the_chain_warning_follows_replay_http_methods() {
    let chain = format!(
        "{A}[[strategy]]\nname = \"b\"\nops = []\n[[profile]]\nname = \"p\"\nchain = [\"a\", \"b\"]\n"
    );
    let warning = |engine: &str| {
        ok(&format!("schema = 1\n{engine}{chain}"))
            .warnings
            .join("\n")
    };
    assert!(warning("").contains("only TLS and HTTP GET, HEAD and OPTIONS requests fall back"));
    let w = warning("[engine]\nreplay_http_methods = [\"HEAD\", \"GET\"]\n");
    assert!(
        w.contains("only TLS and HTTP HEAD and GET requests fall back"),
        "{w}"
    );
    let w = warning("[engine]\nreplay_http_methods = [\"GET\"]\n");
    assert!(
        w.contains("only TLS and HTTP GET requests fall back"),
        "{w}"
    );
    let w = warning("[engine]\nreplay_http_methods = []\n");
    assert!(
        w.contains("only TLS connections fall back along the chain"),
        "{w}"
    );
}

#[test]
fn a_fake_without_a_fake_name_warns() {
    let warnings = |at: &str| {
        ok(&format!(
            "schema = 1\n[[strategy]]\nname = \"f\"\nops = [ {{ op = \"fake\", at = \"{at}\" }} ]\n"
        ))
        .warnings
    };
    let told = warnings("host+1");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].starts_with("line 3: strategy `f`: the fake at `host+1` holds no fake name"),
        "{told:?}"
    );
    assert!(warnings("endhost").is_empty());
}

#[test]
fn a_chain_longer_than_the_attempt_budget_warns() {
    let strategies: String = ["a", "b", "c", "d"]
        .iter()
        .map(|n| format!("[[strategy]]\nname = \"{n}\"\nops = []\n"))
        .collect();
    let warnings = |engine: &str, chain: &str| {
        ok(&format!(
            "schema = 1\n{engine}{strategies}[[profile]]\nname = \"p\"\nchain = [{chain}]\n"
        ))
        .warnings
        .join("\n")
    };
    let long = "\"a\", \"b\", \"c\", \"d\"";
    let w = warnings("", long);
    assert!(
        w.contains("profile `p`: the chain has 4 strategies but engine.attempt_budget.attempts is 3: one connection never gets past the first 3"),
        "{w}"
    );
    assert_eq!(w.matches("never gets past").count(), 1, "{w}");
    let w = warnings("", "\"a\", \"b\", \"c\"");
    assert!(!w.contains("never gets past"), "{w}");
    let w = warnings(
        "[engine]\nattempt_budget = { attempts = 4, total = \"8s\" }\n",
        long,
    );
    assert!(!w.contains("never gets past"), "{w}");
}

#[test]
fn a_chain_with_a_heavier_strategy_first_warns() {
    let strategies = [
        ("plain", ""),
        ("split", "{ op = \"split\", at = \"host+1\" }"),
        (
            "mix",
            "{ op = \"http-mod\", header_case = true }, { op = \"split\", at = \"host+1\" }",
        ),
        ("tlsrec", "{ op = \"tlsrec\", at = \"host+1\" }"),
        ("disorder", "{ op = \"disorder\", at = \"1\" }"),
    ]
    .map(|(name, ops)| format!("[[strategy]]\nname = \"{name}\"\nops = [{ops}]\n"))
    .concat();
    let told = |chain: &str| -> Vec<String> {
        ok(&format!(
            "schema = 1\n{strategies}[[profile]]\nname = \"p\"\nchain = [\n{chain}\n]\n"
        ))
        .warnings
        .into_iter()
        .filter(|w| w.contains("not ordered"))
        .collect()
    };
    // In order; equal levels in either order; one strategy alone.
    for chain in [
        "\"plain\", \"split\", \"tlsrec\", \"disorder\"",
        "\"split\", \"mix\"",
        "\"mix\", \"split\"",
        "\"disorder\"",
    ] {
        assert_eq!(told(chain), [""; 0], "{chain}");
    }
    // The line is that of the lighter strategy.
    assert_eq!(
        told("\"plain\",\n\"disorder\",\n\"split\""),
        [
            "line 22: profile `p`: `chain` is not ordered from the lightest strategy to the heaviest: `disorder` (level 3) comes before `split` (level 1); after a block the engine goes on to the next one in the list, here a lighter one"
        ]
    );
    // One line per profile, for the first such pair.
    let w = told("\"disorder\", \"tlsrec\", \"plain\"");
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("`disorder` (level 3) comes before `tlsrec` (level 2)"),
        "{w:?}"
    );
}

#[test]
fn limits_and_listen_values() {
    expect_err(
        "schema = 1\n[limits]\nmax_connections = 0\n",
        3,
        "must be 1 to 1048576",
    );
    // tokio's semaphore panics above its MAX_PERMITS: the file is capped.
    expect_err(
        "schema = 1\n[limits]\nmax_connections = 9223372036854775807\n",
        3,
        "must be 1 to 1048576",
    );
    expect_err(
        "schema = 1\n[limits]\nmax_connections = 1048577\n",
        3,
        "must be 1 to 1048576",
    );
    assert_eq!(
        ok("schema = 1\n[limits]\nmax_connections = 1048576\n")
            .config
            .limits
            .max_connections,
        meltem_config::MAX_CONNECTIONS_LIMIT
    );
    expect_err(
        "schema = 1\n[limits]\nmax_connections = -4\n",
        3,
        "must be 1 to 1048576",
    );
    expect_err("schema = 1\n[listen]\naddrs = []\n", 3, "no listen address");
    expect_err(
        "schema = 1\n[listen]\naddrs = [\"0.0.0.0:1080\"]\n",
        3,
        "refusing to listen on 0.0.0.0:1080",
    );
    expect_err(
        "schema = 1\n[listen]\naddrs = [\"nope\"]\n",
        3,
        "invalid listen address",
    );
    expect_err(
        "schema = 1\n[acl]\nallow = [\"10.0.0.0/99\"]\n",
        3,
        "invalid network",
    );
    expect_err(
        "schema = 1\n[log]\nlevel = \"loud\"\n",
        3,
        "invalid log level `loud`",
    );
}

const A: &str = "[[strategy]]\nname = \"a\"\nops = []\n";

#[test]
fn upstreams_and_upstream_profiles() {
    const UP: &str =
        "[[upstream]]\nname = \"tunnel\"\nproto = \"socks5\"\naddr = \"127.0.0.1:2080\"\n";
    let text = format!(
        "schema = 1\n{A}{UP}[[upstream]]\nname = \"six\"\naddr = \"[::1]:9\"\n\
         [[profile]]\nname = \"direct\"\nmatch = {{ hostlist = [\"direct.example\"] }}\nchain = [\"a\"]\n\
         [[profile]]\nname = \"away\"\nmatch = {{ hostlist = [\"far.example\"], ports = [443] }}\nupstream = \"tunnel\"\n\
         [[profile]]\nname = \"ips\"\nmatch = {{ ipset = [\"192.0.2.0/24\"] }}\nupstream = \"six\"\n\
         [[profile]]\nname = \"web\"\nmatch = {{ ports = [443], proto = \"tls\" }}\nchain = [\"a\"]\n\
         [[profile]]\nname = \"rest\"\nupstream = \"tunnel\"\n"
    );
    let l = ok(&text);
    let c = &l.config;
    assert_eq!(
        c.upstreams,
        [
            Upstream {
                name: "tunnel".into(),
                addr: "127.0.0.1:2080".parse().unwrap(),
                auth: None,
            },
            Upstream {
                name: "six".into(),
                addr: "[::1]:9".parse().unwrap(),
                auth: None,
            },
        ]
    );
    let away = &c.profiles[1];
    assert_eq!(
        (&away.upstream[..], away.chain.len()),
        (&["tunnel".to_owned()][..], 0)
    );

    // Before a connection is made: what the client asked for decides.
    let by_name = |name: &'static str, port| Facts {
        port,
        name: Some(name),
        ..Facts::default()
    };
    let pick = |f: &Facts<'_>| {
        c.upstream_for(f)
            .map(|(p, u)| (p.name.as_str(), u[0].name.as_str()))
    };
    assert_eq!(
        pick(&by_name("www.far.example", 443)),
        Some(("away", "tunnel"))
    );
    assert_eq!(
        pick(&by_name("FAR.example.", 443)),
        Some(("away", "tunnel"))
    );
    // A direct profile before it in the file takes its own names.
    assert_eq!(pick(&by_name("direct.example", 443)), None);
    // Port 443 of any other name: `web` takes it, its proto not looked at.
    assert_eq!(pick(&by_name("other.example", 443)), None);
    // Another port: the catch-all upstream profile at the end.
    assert_eq!(pick(&by_name("far.example", 80)), Some(("rest", "tunnel")));
    // Asked by address: `ipset` can answer, `hostlist` cannot.
    let by_ip = |ip: &str, port| Facts {
        port,
        ip: Some(ip.parse().unwrap()),
        ..Facts::default()
    };
    assert_eq!(pick(&by_ip("192.0.2.7", 443)), Some(("ips", "six")));
    assert_eq!(pick(&by_ip("198.51.100.7", 443)), None);
    assert_eq!(pick(&by_ip("198.51.100.7", 22)), Some(("rest", "tunnel")));
    // A name is never resolved for `ipset`.
    assert_eq!(
        pick(&by_name("unknown.example", 22)),
        Some(("rest", "tunnel"))
    );

    // After the first data only the direct profiles are asked.
    let tls = Facts {
        port: 443,
        name: Some("far.example"),
        proto: Some(MatchProto::Tls),
        ..Facts::default()
    };
    assert_eq!(c.profile_for(&tls).map(|p| p.name.as_str()), Some("web"));
    assert_eq!(c.profile_for(&by_name("far.example", 22)), None);

    // Errors.
    let with = |profile: &str| format!("schema = 1\n{A}{UP}[[profile]]\nname = \"p\"\n{profile}\n");
    for (text, needle) in [
        (
            with("upstream = \"nope\""),
            "upstream `nope` is not defined",
        ),
        (
            with("upstream = \"tunnel\"\nchain = [\"a\"]"),
            "give `chain` or `upstream`, not both",
        ),
        (
            with("upstream = \"tunnel\"\nmatch = { proto = \"tls\" }"),
            "match.proto cannot be used with `upstream`",
        ),
        (
            with(""),
            "`chain` must name at least one strategy (or `upstream` an upstream)",
        ),
        (
            format!("schema = 1\n{UP}{UP}"),
            "duplicate upstream name `tunnel`",
        ),
        (
            "schema = 1\n[[upstream]]\nname = \"t\"\nproto = \"http\"\naddr = \"127.0.0.1:1\"\n"
                .to_owned(),
            "proto `http` is not supported",
        ),
        (
            "schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"localhost:2080\"\n".to_owned(),
            "is not an address and a port",
        ),
        (
            "schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"127.0.0.1:0\"\n".to_owned(),
            "the port must not be 0",
        ),
    ] {
        let (_, m) = err(&text);
        assert!(m.contains(needle), "{m}\nfor:\n{text}");
    }
}

#[test]
fn on_unsolvable_names_an_upstream() {
    const UP: &str = "[[upstream]]\nname = \"tunnel\"\naddr = \"127.0.0.1:2080\"\n";
    let with = |profile: &str| format!("schema = 1\n{A}{UP}[[profile]]\nname = \"p\"\n{profile}\n");
    let c = ok(&with("chain = [\"a\"]\non_unsolvable = \"tunnel\"")).config;
    assert_eq!(c.profiles[0].on_unsolvable, ["tunnel"]);
    // Such a profile is a direct one.
    assert_eq!(c.upstream_for(&Facts::default()), None);
    // `fail` is the default written out.
    let c = ok(&with("chain = [\"a\"]\non_unsolvable = \"fail\"")).config;
    assert!(c.profiles[0].on_unsolvable.is_empty());
    assert_eq!(c.engine.cache.ttl_tunnel, Duration::from_secs(6 * 3600));
    for (text, needle) in [
        (
            with("chain = [\"a\"]\non_unsolvable = \"nope\""),
            "on_unsolvable names the upstream `nope`, which is not defined",
        ),
        (
            with("upstream = \"tunnel\"\non_unsolvable = \"tunnel\""),
            "on_unsolvable cannot be used with `upstream`",
        ),
        (
            "schema = 1\n[engine]\ncache = { ttl_tunnel = \"9s\" }\n".to_owned(),
            "engine.cache.ttl_tunnel must be 10s to 168h",
        ),
    ] {
        let (_, m) = err(&text);
        assert!(m.contains(needle), "{m}\nfor:\n{text}");
    }
}

#[test]
fn upstream_auth_and_the_loop_check() {
    let up = |auth: &str| {
        format!("schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"127.0.0.1:2080\"\n{auth}\n")
    };
    let c = ok(&up("auth = { user = \"me\", pass_env = \"TUNNEL_PASS\" }")).config;
    assert_eq!(
        c.upstreams[0].auth,
        Some(UpstreamAuth {
            user: "me".into(),
            pass_env: "TUNNEL_PASS".into()
        })
    );
    for (text, needle) in [
        (
            up("auth = { user = \"me\", pass = \"secret\" }"),
            "a password is not written in the file",
        ),
        (up("auth = { user = \"me\" }"), "auth needs pass_env"),
        (
            up("auth = { user = \"\", pass_env = \"P\" }"),
            "auth.user must be 1 to 255 bytes",
        ),
        (
            up("auth = { user = \"me\", pass_env = \"my secret!\" }"),
            "is not the name of an environment variable",
        ),
        (up("auth = { pass_env = \"P\" }"), "user"),
    ] {
        let (_, m) = err(&text);
        assert!(m.contains(needle), "{m}\nfor:\n{text}");
        assert!(!m.contains("secret\""), "{m}");
    }

    let listen = |a: &str| vec![a.parse().unwrap()];
    let ups = &c.upstreams;
    assert!(check_upstream_loop(&listen("127.0.0.1:1080"), ups).is_ok());
    assert!(check_upstream_loop(&listen("[::1]:2080"), ups).is_ok());
    let m = check_upstream_loop(&listen("127.0.0.1:2080"), ups).unwrap_err();
    assert!(
        m.contains("upstream `t`: addr 127.0.0.1:2080 is this proxy's own listen address"),
        "{m}"
    );
    assert!(check_upstream_loop(&listen("0.0.0.0:2080"), ups).is_err());
    assert!(check_upstream_loop(&listen("[::]:2080"), ups).is_ok());
}

#[test]
fn names_and_duplicates() {
    for bad in [
        "",
        "has space",
        "ü",
        "a/b",
        "-",
        ".a",
        "_a",
        &"x".repeat(65),
    ] {
        let (line, m) = err(&format!(
            "schema = 1\n[[strategy]]\nname = \"{bad}\"\nops = []\n"
        ));
        assert_eq!(line, Some(3));
        assert!(m.contains("invalid strategy name"), "{m}");
    }
    ok(&format!(
        "schema = 1\n[[strategy]]\nname = \"{}\"\nops = []\n",
        "x".repeat(64)
    ));
    ok("schema = 1\n[[strategy]]\nname = \"A.b_c-9\"\nops = []\n");
    expect_err(
        "schema = 1\n[[strategy]]\nname = \"none\"\nops = []\n",
        3,
        "`none` is reserved",
    );
    expect_err(
        &format!("schema = 1\n{A}{A}"),
        6,
        "duplicate strategy name `a`",
    );
    expect_err(
        &format!("schema = 1\n{A}[[profile]]\nname = \"p x\"\nchain = [\"a\"]\n"),
        6,
        "invalid profile name",
    );
    // `-` is what the result line prints for "no profile".
    expect_err(
        &format!("schema = 1\n{A}[[profile]]\nname = \"-\"\nchain = [\"a\"]\n"),
        6,
        "starting with a letter or digit",
    );
    let p = "[[profile]]\nname = \"p\"\nchain = [\"a\"]\n";
    expect_err(
        &format!("schema = 1\n{A}{p}{p}"),
        9,
        "duplicate profile name `p`",
    );
}

#[test]
fn strategy_op_errors() {
    let op = |o: &str| format!("schema = 1\n[[strategy]]\nname = \"a\"\nops = [\n{o}\n]\n");
    expect_err(
        &op(r#"{ op = "disorder", at = "1", ttl = 0 }"#),
        5,
        "1 to 255",
    );
    expect_err(
        &op(r#"{ op = "disorder", at = "1", ttl = 256 }"#),
        5,
        "1 to 255",
    );
    expect_err(
        &op(r#"{ op = "split", at = "1", ttl = 2 }"#),
        5,
        "no parameter `ttl`",
    );
    expect_err(
        &op(r#"{ op = "split", at = "host+" }"#),
        5,
        "invalid position `host+`",
    );
    expect_err(
        &op("{ op = \"split\", at = \"1\" },\n{ op = \"disorder\", at = \"1\" }"),
        6,
        "same position `1`",
    );
    expect_err(
        &op("{ op = \"split\", at = \"host+1\" },\n{ op = \"split\", at = \"host+1\" }"),
        6,
        "same position",
    );
    expect_err(
        &op(
            "{ op = \"split\", at = \"1\" },\n{ op = \"split\", at = \"host\", repeat = 2, step = 1 },\n{ op = \"split\", at = \"host+1\" }",
        ),
        7,
        "same position `host+1`",
    );
    expect_err(
        &op("{ op = \"oob\", at = \"1\" },\n{ op = \"disoob\", at = \"2\" }"),
        6,
        "at most one oob or disoob",
    );
    expect_err(&op(r#"{ op = "split" }"#), 5, "`split` needs a position");
    expect_err(
        &op("{ op = \"tlsminor\",\n  at = \"1\", value = 1 }"),
        6,
        "`tlsminor` takes no position",
    );
    expect_err(&op(r#"{ op = "tlsminor" }"#), 5, "`tlsminor` needs `value`");
    expect_err(
        &op("{ op = \"oob\", at = \"1\",\n  byte = 300 }"),
        6,
        "`byte` of `oob` must be 0 to 255, got 300",
    );
    expect_err(
        &op("{ op = \"split\", at = \"1\",\n  repeat = 2 }"),
        5,
        "needs `step`",
    );
    expect_err(
        &op("{ op = \"split\", at = \"1\",\n  step = 2 }"),
        6,
        "only allowed with a `repeat` greater than 1",
    );
    expect_err(
        &op("{ op = \"tlsrec\", at = \"1\",\n  repeat = 2, step = 1 }"),
        6,
        "no parameter `repeat`",
    );
    expect_err(
        &op(r#"{ op = "http-mod", header_case = false }"#),
        5,
        "at least one of header_case",
    );
    expect_err(
        &op("{ op = \"split\", at = \"1\",\n  remove_space = true }"),
        6,
        "no parameter `remove_space`",
    );
    // tlsrec may share a position with a segment operation.
    ok(&op(
        "{ op = \"tlsrec\", at = \"1\" },\n{ op = \"split\", at = \"1\" }",
    ));
}

#[test]
fn profile_errors() {
    let p = |body: &str| format!("schema = 1\n{A}[[profile]]\nname = \"p\"\n{body}\n");
    expect_err(
        &p("chain = [\"missing\"]"),
        7,
        "profile `p`: strategy `missing` is not defined",
    );
    expect_err(&p("chain = []"), 6, "at least one strategy");
    expect_err(&p("chain = [\"a\", \"a\"]"), 7, "appears twice");
    expect_err(&p("match = { ports = [0] }\nchain = [\"a\"]"), 7, "port 0");
    expect_err(
        &p("match = { ports = [70000] }\nchain = [\"a\"]"),
        7,
        "out of range",
    );
    expect_err(
        &p("match = { ports = [80, 80] }\nchain = [\"a\"]"),
        7,
        "port 80 is listed twice",
    );
    expect_err(
        &p("match = { ports = [] }\nchain = [\"a\"]"),
        6,
        "must not be empty",
    );
    let l = ok(&p("match = {}\nchain = [\"a\"]"));
    assert_eq!(l.config.profiles[0].matcher, Match::default());
}

#[test]
fn warnings() {
    let two = "[[strategy]]\nname = \"b\"\nops = []\n";
    let l = ok(&format!(
        "schema = 1\n{A}{two}[[profile]]\nname = \"p\"\nchain = [\"a\", \"b\"]\n"
    ));
    assert_eq!(
        l.warnings,
        vec![
            "line 9: profile `p`: only TLS and HTTP GET, HEAD and OPTIONS requests fall back along the chain; other connections use the strategy that last worked for their target, or the first (`a`)"
        ]
    );

    let l = ok(&format!(
        "schema = 1\n{A}[[profile]]\nname = \"all\"\nchain = [\"a\"]\n[[profile]]\nname = \"late\"\nmatch = {{ ports = [80] }}\nchain = [\"a\"]\n"
    ));
    assert_eq!(l.warnings.len(), 1);
    assert!(l.warnings[0].starts_with("line 9: "));
    assert!(
        l.warnings[0]
            .contains("profile `late` can never match: earlier profiles cover all its ports")
    );

    let l = ok(&format!(
        "schema = 1\n{A}[[profile]]\nname = \"x\"\nmatch = {{ ports = [80] }}\nchain = [\"a\"]\n[[profile]]\nname = \"y\"\nmatch = {{ ports = [443] }}\nchain = [\"a\"]\n[[profile]]\nname = \"z\"\nmatch = {{ ports = [443, 80] }}\nchain = [\"a\"]\n[[profile]]\nname = \"w\"\nmatch = {{ ports = [80, 8080] }}\nchain = [\"a\"]\n"
    ));
    assert_eq!(l.warnings.len(), 1, "{:?}", l.warnings);
    assert!(l.warnings[0].contains("profile `z` can never match"));

    let l = ok("schema = 1\n[acl]\ndeny_private = false\n");
    assert_eq!(
        l.warnings,
        vec![
            "line 3: acl.deny_private = false: loopback and private networks are reachable through the proxy"
        ]
    );
    assert!(!l.config.acl.deny_private);
}

#[test]
fn profile_for_selection() {
    let text = format!(
        "schema = 1\n{A}[[profile]]\nname = \"web\"\nmatch = {{ ports = [443, 80] }}\nchain = [\"a\"]\n[[profile]]\nname = \"any\"\nchain = [\"a\"]\n[[profile]]\nname = \"late\"\nmatch = {{ ports = [22] }}\nchain = [\"a\"]\n"
    );
    let c = ok(&text).config;
    let port = |port| Facts {
        port,
        ..Facts::default()
    };
    assert_eq!(c.profile_for(&port(443)).unwrap().name, "web");
    assert_eq!(c.profile_for(&port(80)).unwrap().name, "web");
    assert_eq!(c.profile_for(&port(22)).unwrap().name, "any");
    assert_eq!(c.profile_for(&port(1)).unwrap().name, "any");
    let c = ok(&format!(
        "schema = 1\n{A}[[profile]]\nname = \"web\"\nmatch = {{ ports = [80] }}\nchain = [\"a\"]\n"
    ))
    .config;
    assert!(c.profile_for(&port(81)).is_none());
    assert!(Config::default().profile_for(&port(80)).is_none());
}

/// A profile `NAME` with `match = { MATCH }` and chain `a`.
fn matched(name: &str, matcher: &str) -> String {
    format!("[[profile]]\nname = \"{name}\"\nmatch = {{ {matcher} }}\nchain = [\"a\"]\n")
}

#[test]
fn hostlist_ipset_and_proto_select_profiles() {
    let text = format!(
        "schema = 1\n{A}{}{}{}{}[[profile]]\nname = \"rest\"\nchain = [\"a\"]\n",
        matched(
            "blocked",
            "hostlist = [\"blocked.example\", \"*.cdn.example\"]"
        ),
        matched(
            "lab",
            "ipset = [\"10.0.2.0/24\", \"2001:db8::1\"], ports = [443]"
        ),
        matched("http", "proto = \"http\""),
        matched("tls", "proto = [\"tls\"]"),
    );
    let l = ok(&text);
    assert!(l.warnings.is_empty(), "{:?}", l.warnings);
    let c = l.config;
    let pick = |name: Option<&str>, ip: &str, port, proto| {
        let facts = Facts {
            port,
            name,
            ip: Some(ip.parse().unwrap()),
            proto,
        };
        c.profile_for(&facts).unwrap().name.clone()
    };
    let tls = Some(MatchProto::Tls);
    let http = Some(MatchProto::Http);
    assert_eq!(
        pick(Some("www.Blocked.example"), "192.0.2.1", 443, tls),
        "blocked"
    );
    assert_eq!(pick(Some("cdn.example"), "192.0.2.1", 443, tls), "tls");
    assert_eq!(
        pick(Some("a.cdn.example"), "192.0.2.1", 80, None),
        "blocked"
    );
    assert_eq!(pick(Some("x.example"), "10.0.2.2", 443, None), "lab");
    assert_eq!(pick(Some("x.example"), "2001:db8::1", 443, None), "lab");
    assert_eq!(pick(Some("x.example"), "10.0.2.2", 80, http), "http");
    assert_eq!(pick(None, "192.0.2.1", 443, tls), "tls");
    assert_eq!(pick(None, "192.0.2.1", 443, None), "rest");
}

#[test]
fn list_files_are_read_from_the_config_directory() {
    let dir = tmp("meltem-config-lists");
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(
        dir.join("lists/hosts.txt"),
        "# names\nblocked.example\n\n  *.cdn.example\n",
    )
    .unwrap();
    std::fs::write(dir.join("lists/nets.txt"), "10.0.2.0/24\n192.0.2.7\n").unwrap();
    std::fs::write(dir.join("lists/empty.txt"), "# nothing yet\n").unwrap();
    std::fs::write(dir.join("lists/bad.txt"), "blocked.example\nsecret name\n").unwrap();
    let file = dir.join("config.toml");
    let write = |profiles: &str| {
        std::fs::write(&file, format!("schema = 1\n{A}{profiles}")).unwrap();
    };

    write(&format!(
        "{}{}",
        matched("h", "hostlist = \"lists/hosts.txt\""),
        matched("n", "ipset = \"lists/nets.txt\""),
    ));
    let l = load(&file).unwrap();
    let hosts = l.config.profiles[0].matcher.hosts.as_ref().unwrap();
    assert_eq!(hosts.len(), 2);
    assert!(hosts.contains("x.cdn.example") && !hosts.contains("cdn.example"));
    assert_eq!(l.config.profiles[1].matcher.ips.as_ref().unwrap().len(), 2);

    // An empty file is a warning: the profile never matches.
    write(&matched("e", "hostlist = \"lists/empty.txt\""));
    let l = load(&file).unwrap();
    assert_eq!(l.warnings.len(), 1);
    assert!(l.warnings[0].contains("match.hostlist has no entry"));

    // A bad entry names the list line, not the entry.
    write(&matched("b", "hostlist = \"lists/bad.txt\""));
    let shown = load(&file).unwrap_err().to_string();
    assert!(
        shown.contains(":7: profile `b`: match.hostlist: lists/bad.txt:2: invalid host name"),
        "{shown}"
    );
    assert!(!shown.contains("secret"), "{shown}");

    write(&matched("m", "ipset = \"lists/missing.txt\""));
    let shown = load(&file).unwrap_err().to_string();
    assert!(
        shown.contains("match.ipset: cannot read `lists/missing.txt`"),
        "{shown}"
    );

    // Without a file, a relative path has no directory.
    let text = format!(
        "schema = 1\n{A}{}",
        matched("h", "hostlist = \"lists/hosts.txt\"")
    );
    let (_, m) = err(&text);
    assert!(m.contains("must be absolute here"), "{m}");
    assert!(parse_in(&text, Some(&dir)).is_ok());
}

#[test]
fn match_errors() {
    let p = |m: &str| format!("schema = 1\n{A}{}", matched("p", m));
    expect_err(&p("hostlist = []"), 7, "match.hostlist: must not be empty");
    expect_err(
        &p("hostlist = [\"ok.example\", \"bad name\"]"),
        7,
        "match.hostlist: entry 2: invalid host name",
    );
    expect_err(&p("hostlist = [1]"), 7, "entry 1 is not a string");
    expect_err(
        &p("hostlist = 3"),
        7,
        "expected a list file path or an array",
    );
    expect_err(
        &p("ipset = [\"10.0.0.0/33\"]"),
        7,
        "match.ipset: entry 1: invalid address or network",
    );
    expect_err(&p("ipset = []"), 7, "match.ipset: must not be empty");
    expect_err(
        &p("proto = \"smtp\""),
        7,
        "unknown protocol `smtp` (known: tls, http, quic, udp)",
    );
    expect_err(&p("proto = [\"tls\", \"tls\"]"), 7, "`tls` is listed twice");
    expect_err(&p("proto = []"), 7, "match.proto: must not be empty");
    expect_err(&p("proto = 1"), 7, "expected a protocol name");
}

#[test]
fn only_port_profiles_hide_later_ones() {
    // A restricted profile on every port hides nothing.
    let l = ok(&format!(
        "schema = 1\n{A}{}{}",
        matched("tls", "proto = \"tls\""),
        matched("web", "ports = [443]"),
    ));
    assert!(l.warnings.is_empty(), "{:?}", l.warnings);
    // A restricted profile after a port-only one for its ports is hidden.
    let l = ok(&format!(
        "schema = 1\n{A}{}{}",
        matched("web", "ports = [443]"),
        matched("listed", "hostlist = [\"a.example\"], ports = [443]"),
    ));
    assert_eq!(l.warnings.len(), 1, "{:?}", l.warnings);
    assert!(l.warnings[0].contains("profile `listed` can never match"));
}

#[test]
fn log_hostnames_and_outcome_log() {
    let log = |body: &str| ok(&format!("schema = 1\n[log]\n{body}\n")).config.log;
    assert_eq!(
        log("log_hostnames = \"hash\"").log_hostnames,
        Hostnames::Hashed
    );
    assert_eq!(
        log("log_hostnames = false").log_hostnames,
        Hostnames::Redacted
    );
    assert_eq!(Config::default().log.outcome_log, OutcomeLog::Off);
    assert_eq!(log("outcome_log = false").outcome_log, OutcomeLog::Off);
    assert_eq!(log("outcome_log = true").outcome_log, OutcomeLog::Default);
    assert_eq!(
        log("outcome_log = \"/var/tmp/o.jsonl\"").outcome_log,
        OutcomeLog::Path(PathBuf::from("/var/tmp/o.jsonl"))
    );
    // A relative path is taken from the config file's directory.
    let text = "schema = 1\n[log]\noutcome_log = \"logs/o.jsonl\"\n";
    let (line, m) = err(text);
    assert_eq!(line, Some(3));
    assert!(m.contains("must be absolute here"), "{m}");
    let base = PathBuf::from("/etc/meltem");
    assert_eq!(
        parse_in(text, Some(&base)).unwrap().config.log.outcome_log,
        OutcomeLog::Path(base.join("logs/o.jsonl"))
    );
    for bad in ["\"\"", "1", "[\"a\"]"] {
        expect_err(
            &format!("schema = 1\n[log]\noutcome_log = {bad}\n"),
            3,
            "log.outcome_log must be true, false or a file path",
        );
    }
}

#[test]
fn engine_cache_file() {
    assert_eq!(Config::default().engine.cache_file, None);
    let text = "schema = 1\n[engine]\ncache_file = \"state/cache.v1.json\"\n";
    // A relative path is taken from the config file's directory; without
    // one it is refused.
    let base = PathBuf::from("/etc/meltem");
    assert_eq!(
        parse_in(text, Some(&base))
            .unwrap()
            .config
            .engine
            .cache_file,
        Some(base.join("state/cache.v1.json"))
    );
    expect_err(
        text,
        3,
        "engine.cache_file: the path `state/cache.v1.json` must be absolute here",
    );
    // `~` is not expanded, so it is refused, with or without a file.
    for (section, key) in [("engine", "cache_file"), ("log", "outcome_log")] {
        for p in ["~", "~/c.json", "~user/c.json"] {
            let text = format!("schema = 1\n[{section}]\n{key} = \"{p}\"\n");
            let want = format!("{section}.{key}: `~` is not expanded here; write the full path");
            expect_err(&text, 3, &want);
            let e = parse_in(&text, Some(&base)).unwrap_err().to_string();
            assert!(e.contains(&want), "{e}");
        }
    }
    // A `~` further in is an ordinary name.
    assert_eq!(
        parse_in(
            "schema = 1\n[engine]\ncache_file = \"/var/~x/c.json\"\n",
            Some(&base)
        )
        .unwrap()
        .config
        .engine
        .cache_file,
        Some(PathBuf::from("/var/~x/c.json"))
    );
    for bad in ["\"\"", "true", "false", "1", "[\"a\"]"] {
        expect_err(
            &format!("schema = 1\n[engine]\ncache_file = {bad}\n"),
            3,
            "engine.cache_file must be a file path",
        );
    }
}

/// A file with `[dns]` holding `head`, then one `[[dns.upstream]]` (line
/// `3 + lines of head`) with `body`.
fn dns_file(head: &str, body: &str) -> String {
    format!("schema = 1\n[dns]\n{head}[[dns.upstream]]\n{body}")
}

/// The body of an upstream: name (line +1), url (+2), bootstrap (+3).
fn upstream(url: &str, bootstrap: &str) -> String {
    format!("name = \"home\"\nurl = \"{url}\"\nbootstrap = [{bootstrap}]\n")
}

const DOH: &str = "https://dns.example/dns-query";
const BOOT: &str = "\"192.0.2.53\"";

#[test]
fn dns_ipv6_and_happy_eyeballs_delay() {
    let with = |lines: &str| {
        format!(
            "schema = 1\n[dns]\n{lines}\n[[dns.upstream]]\nname = \"home\"\nurl = \"https://dns.example/dns-query\"\nbootstrap = [{BOOT}]\n"
        )
    };
    let dns = ok(&with("ipv6 = false\nhappy_eyeballs_delay = \"100ms\""))
        .config
        .dns
        .unwrap();
    assert!(!dns.ipv6);
    assert_eq!(dns.happy_eyeballs_delay, Duration::from_millis(100));
    // The bounds of RFC 8305.
    for good in ["10ms", "2s"] {
        ok(&with(&format!("happy_eyeballs_delay = \"{good}\"")));
    }
    for bad in ["9ms", "3s"] {
        let (_, m) = err(&with(&format!("happy_eyeballs_delay = \"{bad}\"")));
        assert!(
            m.contains("dns.happy_eyeballs_delay must be 10ms to 2s"),
            "{m}"
        );
    }
    err(&with("ipv6 = \"no\""));
}

#[test]
fn dns_section() {
    assert_eq!(Config::default().dns, None);
    assert_eq!(ok(&format!("schema = 1\n{A}")).config.dns, None);

    let text = "schema = 1\n[dns]\ncacert = [\"/etc/meltem/roots.pem\", \"/usr/local/share/extra.pem\"]\n[[dns.upstream]]\nname = \"home\"\nurl = \"https://Dns.Example:8443/dns-query?ct=1\"\nbootstrap = [\"192.0.2.53\"]\nproto = \"doh\"\n";
    let l = ok(text);
    let want = Dns {
        upstreams: vec![DnsUpstream {
            name: "home".into(),
            proto: DnsProto::Doh,
            host: "dns.example".into(),
            port: 8443,
            path: "/dns-query?ct=1".into(),
            bootstrap: vec!["192.0.2.53".parse().unwrap()],
        }],
        cacerts: vec![
            PathBuf::from("/etc/meltem/roots.pem"),
            PathBuf::from("/usr/local/share/extra.pem"),
        ],
        ipv6: true,
        happy_eyeballs_delay: Duration::from_millis(250),
        fallback: false,
        bogus_ips: vec![],
        cache: meltem_config::DnsCache::default(),
    };
    assert_eq!(l.config.dns.as_ref(), Some(&want));
    // Nothing else changes.
    assert_eq!(
        Config {
            dns: None,
            ..l.config.clone()
        },
        Config::default()
    );
    // What a profile's match sees of the connection to the server.
    let facts = want.upstreams[0].facts("192.0.2.53".parse().unwrap());
    assert_eq!(facts.port, 8443);
    assert_eq!(facts.name, Some("dns.example"));
    assert_eq!(facts.ip, Some("192.0.2.53".parse().unwrap()));
    assert_eq!(facts.proto, Some(MatchProto::Tls));

    // Without `[dns]` itself, proto, port and cacert: the defaults. An
    // IPv6 bootstrap address, with or without brackets.
    for boot in ["\"2001:db8::53\"", "\"[2001:db8::53]\""] {
        let text = format!(
            "schema = 1\n[[dns.upstream]]\nname = \"home\"\nurl = \"HTTPS://dns.example/dns-query\"\nbootstrap = [{boot}]\n"
        );
        let dns = ok(&text).config.dns.unwrap();
        assert_eq!(
            dns,
            Dns {
                upstreams: vec![DnsUpstream {
                    name: "home".into(),
                    proto: DnsProto::Doh,
                    host: "dns.example".into(),
                    port: 443,
                    path: "/dns-query".into(),
                    bootstrap: vec!["2001:db8::53".parse().unwrap()],
                }],
                cacerts: vec![],
                ipv6: true,
                happy_eyeballs_delay: Duration::from_millis(250),
                fallback: false,
                bogus_ips: vec![],
                cache: meltem_config::DnsCache::default(),
            },
            "{boot}"
        );
    }
    // An IPv4-mapped address is matched as its IPv4 address.
    let dns = ok(&dns_file("", &upstream(DOH, "\"::ffff:192.0.2.53\"")))
        .config
        .dns
        .unwrap();
    let u = &dns.upstreams[0];
    assert_eq!(
        u.facts(u.bootstrap[0]).ip,
        Some("192.0.2.53".parse().unwrap())
    );
    // The upstream as an inline array, and an empty cacert.
    let l = ok(&format!(
        "schema = 1\n[dns]\ncacert = []\nupstream = [ {{ name = \"home\", url = \"{DOH}\", bootstrap = [{BOOT}] }} ]\n"
    ));
    assert_eq!(l.config.dns.unwrap().upstreams[0].path, "/dns-query");
}

#[test]
fn dns_failover_between_upstreams_and_addresses() {
    // Up to four upstreams, in file order, each with up to four addresses
    // in their order: the order of failover.
    let text = "schema = 1
[[dns.upstream]]
name = \"home\"
url = \"https://dns.example/dns-query\"
bootstrap = [\"192.0.2.53\", \"2001:db8::53\", \"192.0.2.54\", \"[2001:db8::54]\"]
[[dns.upstream]]
name = \"work\"
url = \"https://dns.work.example:8443/q\"
bootstrap = [\"198.51.100.53\"]
[[dns.upstream]]
name = \"third\"
url = \"https://dns.example/dns-query\"
bootstrap = [\"192.0.2.53\"]
[[dns.upstream]]
name = \"fourth\"
url = \"https://dns.example/other\"
bootstrap = [\"192.0.2.55\"]
";
    let dns = ok(text).config.dns.unwrap();
    let names: Vec<&str> = dns.upstreams.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["home", "work", "third", "fourth"]);
    let ips =
        |u: &DnsUpstream| -> Vec<String> { u.bootstrap.iter().map(|ip| ip.to_string()).collect() };
    assert_eq!(
        ips(&dns.upstreams[0]),
        ["192.0.2.53", "2001:db8::53", "192.0.2.54", "2001:db8::54"]
    );
    assert_eq!(
        (dns.upstreams[1].host.as_str(), dns.upstreams[1].port),
        ("dns.work.example", 8443)
    );
    // Another upstream may use the same address, or the same URL.
    assert_eq!(ips(&dns.upstreams[2]), ["192.0.2.53"]);
    // The facts of each address.
    let u = &dns.upstreams[0];
    assert_eq!(
        u.facts(u.bootstrap[1]).ip,
        Some("2001:db8::53".parse().unwrap())
    );

    // Limits: a fifth upstream, a fifth address.
    let mut five = text.to_owned();
    five.push_str("[[dns.upstream]]\nname = \"fifth\"\nurl = \"https://dns.example/q\"\nbootstrap = [\"192.0.2.56\"]\n");
    expect_err(
        &five,
        18,
        "`[dns]` takes at most 4 `[[dns.upstream]]`, asked in file order",
    );
    expect_err(
        &dns_file(
            "",
            &upstream(
                DOH,
                "\"192.0.2.1\", \"192.0.2.2\", \"192.0.2.3\", \"192.0.2.4\",\n  \"192.0.2.5\"",
            ),
        ),
        7,
        "dns.upstream `home`: at most 4 `bootstrap` addresses, tried in order",
    );
    // Names differ.
    let one = upstream(DOH, BOOT);
    expect_err(
        &format!(
            "{}[[dns.upstream]]\n{}",
            dns_file("", &one),
            one.replace("192.0.2.53", "192.0.2.54")
        ),
        8,
        "duplicate upstream name `home`",
    );
    // No address twice in one upstream, however it is written.
    for (list, dup) in [
        ("\"192.0.2.53\", \"192.0.2.53\"", "192.0.2.53"),
        ("\"192.0.2.53\", \"::ffff:192.0.2.53\"", "::ffff:192.0.2.53"),
        ("\"2001:db8::53\", \"[2001:db8::53]\"", "[2001:db8::53]"),
        ("\"2001:db8::53\",\n  \"2001:DB8:0::53\"", "2001:DB8:0::53"),
    ] {
        let (line, m) = err(&dns_file("", &upstream(DOH, list)));
        assert_eq!(
            m,
            format!("dns.upstream `home`: bootstrap: `{dup}` is listed twice"),
            "{list}"
        );
        assert_eq!(line, Some(6 + usize::from(list.contains('\n'))), "{list}");
    }
}

#[test]
fn dns_errors() {
    // Rule: at least one upstream (more: `dns_failover_...`).
    expect_err(
        "schema = 1\n\n[dns]\n",
        3,
        "`[dns]` needs at least one `[[dns.upstream]]`: there is no default server",
    );
    expect_err(
        "schema = 1\n[dns]\ncacert = [\"/etc/meltem/roots.pem\"]\n",
        2,
        "needs at least one `[[dns.upstream]]`",
    );
    expect_err(
        "schema = 1\n[dns]\nupstream = []\n",
        2,
        "needs at least one",
    );
    let one = upstream(DOH, BOOT);
    let two = ok(&format!(
        "{}\n[[dns.upstream]]\n{}",
        dns_file("", &one),
        one.replace("home", "work")
    ));
    assert_eq!(two.config.dns.unwrap().upstreams.len(), 2);

    // Rule: name, as for profiles and strategies.
    expect_err(
        &dns_file(
            "",
            "url = \"https://dns.example/q\"\nbootstrap = [\"192.0.2.53\"]\n",
        ),
        3,
        "missing field `name`",
    );
    for bad in ["", "has space", "-x", "ü", &"x".repeat(65)] {
        expect_err(
            &dns_file("", &upstream(DOH, BOOT).replace("home", bad)),
            4,
            &format!("invalid upstream name `{bad}`: use 1 to 64 characters"),
        );
    }

    // Rule: bootstrap, usable IP addresses (more: `dns_failover_...`).
    expect_err(
        &dns_file("", &format!("name = \"home\"\nurl = \"{DOH}\"\n")),
        3,
        "dns.upstream `home`: `bootstrap` is required: the server's IP address (its name is never asked of the system resolver)",
    );
    expect_err(
        &dns_file("", &upstream(DOH, "")),
        6,
        "dns.upstream `home`: `bootstrap` must give the server's IP address",
    );
    for bad in [
        "dns.example",
        "192.0.2.53:53",
        "[192.0.2.53]",
        "[2001:db8::53",
        "",
        "10.0.0.0/8",
    ] {
        expect_err(
            &dns_file("", &upstream(DOH, &format!("\"{bad}\""))),
            6,
            &format!("dns.upstream `home`: bootstrap: `{bad}` is not an IP address"),
        );
    }
    for bad in ["0.0.0.0", "::", "[::]", "::ffff:0.0.0.0"] {
        expect_err(
            &dns_file("", &upstream(DOH, &format!("\"{bad}\""))),
            6,
            &format!(
                "dns.upstream `home`: bootstrap: `{bad}` is the unspecified address, not a server's"
            ),
        );
    }
    // A bad second address, on its line.
    expect_err(
        &dns_file("", &upstream(DOH, "\"192.0.2.53\",\n  \"192.0.2.300\"")),
        7,
        "dns.upstream `home`: bootstrap: `192.0.2.300` is not an IP address",
    );
    let two = ok(&dns_file(
        "",
        &upstream(DOH, "\"192.0.2.53\",\n  \"192.0.2.54\""),
    ));
    assert_eq!(two.config.dns.unwrap().upstreams[0].bootstrap.len(), 2);
    // A string for the list: a type error, with its line.
    expect_err(
        &dns_file(
            "",
            &format!("name = \"home\"\nurl = \"{DOH}\"\nbootstrap = \"192.0.2.53\"\n"),
        ),
        6,
        "expected a sequence",
    );

    // Rule: proto, "doh" (the default) or "dot" (`dns_over_tls`).
    let with_proto = |p: &str| dns_file("", &format!("{}proto = \"{p}\"\n", upstream(DOH, BOOT)));
    for bad in ["DoH", "DOT", "udp", "https", "tls", ""] {
        expect_err(
            &with_proto(bad),
            7,
            &format!("dns.upstream `home`: unknown protocol `{bad}` (known: doh, dot)"),
        );
    }
    // `host` and `port` are DNS over TLS's: refused with DNS over HTTPS,
    // with the key and the upstream, on their line.
    for proto in ["", "proto = \"doh\"\n"] {
        for (key, needle) in [
            (
                "host = \"dns.example\"",
                "dns.upstream `home`: `host` is for DNS over TLS (`proto = \"dot\"`); a DNS over HTTPS server is given by `url`",
            ),
            (
                "port = 853",
                "dns.upstream `home`: `port` is for DNS over TLS (`proto = \"dot\"`); the port of a DNS over HTTPS server goes in `url`",
            ),
        ] {
            expect_err(
                &dns_file("", &format!("{}{proto}{key}\n", upstream(DOH, BOOT))),
                7 + usize::from(!proto.is_empty()),
                needle,
            );
        }
    }

    // Rule: url, as `meltem diagnose --dns-upstream` takes it.
    expect_err(
        &dns_file("", "name = \"home\"\nbootstrap = [\"192.0.2.53\"]\n"),
        3,
        "dns.upstream `home`: `url` is required: https://SERVER[:PORT]/PATH",
    );
    let url_errors: &[(&str, &str)] = &[
        (
            "http://dns.example/dns-query",
            "`http`: only https is supported",
        ),
        (
            "tls://dns.example/dns-query",
            "`tls`: only https is supported in `url` (DNS over TLS takes `proto = \"dot\"` and `host`)",
        ),
        (
            "dns.example/dns-query",
            "expected https://SERVER[:PORT]/PATH, got `dns.example/dns-query`",
        ),
        ("", "expected https://SERVER[:PORT]/PATH, got ``"),
        (
            "https://dns.example",
            "`https://dns.example` has no path (e.g. /dns-query)",
        ),
        (
            "https://dns.example:443",
            "`https://dns.example:443` has no path",
        ),
        (
            "https://192.0.2.53/dns-query",
            "`192.0.2.53` is not a host name (the server's IP address goes in `bootstrap`)",
        ),
        (
            "https://[2001:db8::53]/dns-query",
            "`[2001:db8::53]` is not a host name",
        ),
        (
            "https://[2001:db8::53]:443/dns-query",
            "`[2001:db8::53]:443` is not a host name",
        ),
        ("https:///dns-query", "`` is not a host name"),
        (
            "https://user@dns.example/dns-query",
            "`user@dns.example` is not a host name",
        ),
        (
            "https://-dns.example/q",
            "`-dns.example` is not a host name",
        ),
        (
            "https://dns..example/q",
            "`dns..example` is not a host name",
        ),
        (
            "https://dns.example.53/q",
            "`dns.example.53` is not a host name",
        ),
        ("https://dns.0x35/q", "`dns.0x35` is not a host name"),
        ("https://dns.example:0/q", "`0` is not a TCP port"),
        ("https://dns.example:65536/q", "`65536` is not a TCP port"),
        ("https://dns.example:/q", "`` is not a TCP port"),
        ("https://dns.example:https/q", "`https` is not a TCP port"),
        (
            "https://dns.example/q#frag",
            "`/q#frag`: the path must not contain #",
        ),
        // Non-ASCII and invisible characters, wherever they are.
        (
            "https://dné.example/q",
            "the URL must be printable ASCII without spaces (a non-ASCII name in its xn-- form), found U+00E9",
        ),
        ("https://dns.example\\u200B/q", "found U+200B"),
        ("https://dns.example/dns query", "found U+0020"),
        ("https://dns.example/q\\t", "found U+0009"),
        (" https://dns.example/q", "found U+0020"),
        ("https://dns.example/q\\u00A0", "found U+00A0"),
    ];
    for (url, needle) in url_errors {
        let (line, m) = err(&dns_file("", &upstream(url, BOOT)));
        assert_eq!(line, Some(5), "{url}: {m}");
        assert!(m.starts_with("dns.upstream `home`: url: "), "{url}: {m}");
        assert!(m.contains(needle), "{url}: {m:?} lacks {needle:?}");
    }
    // What the same rules take.
    for (url, host, port, path) in [
        ("https://dns.example/", "dns.example", 443, "/"),
        ("https://DNS.example:853/a@b", "dns.example", 853, "/a@b"),
        ("https://1.dns-1.example/q", "1.dns-1.example", 443, "/q"),
        ("https://_doh.example/q", "_doh.example", 443, "/q"),
        (
            "https://dns.example:65535/q?x=1&y",
            "dns.example",
            65535,
            "/q?x=1&y",
        ),
        ("https://localhost/q", "localhost", 443, "/q"),
    ] {
        let u = ok(&dns_file("", &upstream(url, BOOT)))
            .config
            .dns
            .unwrap()
            .upstreams
            .remove(0);
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            (host, port, path),
            "{url}"
        );
    }
    // The longest name: 253 bytes.
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long.len(), 253);
    ok(&dns_file("", &upstream(&format!("https://{long}/q"), BOOT)));
    expect_err(
        &dns_file("", &upstream(&format!("https://{long}x/q"), BOOT)),
        5,
        "is not a host name",
    );
    expect_err(
        &dns_file(
            "",
            &upstream(&format!("https://{}.example/q", "a".repeat(64)), BOOT),
        ),
        5,
        "is not a host name",
    );
}

/// The body of a DNS-over-TLS upstream: name (line +1), proto (+2), host
/// (+3), bootstrap (+4), then `extra`.
fn dot_upstream(host: &str, extra: &str) -> String {
    format!("name = \"home\"\nproto = \"dot\"\nhost = \"{host}\"\nbootstrap = [{BOOT}]\n{extra}")
}

#[test]
fn dns_over_tls() {
    // `proto = "dot"`, `host`, `port` 853 unless given; no path.
    let l = ok(&dns_file("", &dot_upstream("DNS.Example.", "")));
    assert_eq!(l.warnings.len(), 1, "{:?}", l.warnings);
    let want = DnsUpstream {
        name: "home".into(),
        proto: DnsProto::Dot,
        host: "dns.example.".into(),
        port: 853,
        path: String::new(),
        bootstrap: vec!["192.0.2.53".parse().unwrap()],
    };
    assert_eq!(l.config.dns.unwrap().upstreams, std::slice::from_ref(&want));
    for (port, want_port) in [("853", 853), ("8853", 8853), ("1", 1), ("65535", 65535)] {
        let dns = ok(&dns_file(
            "",
            &dot_upstream("dns.example", &format!("port = {port}\n")),
        ))
        .config
        .dns
        .unwrap();
        assert_eq!(dns.upstreams[0].port, want_port, "{port}");
    }
    // What a profile's match sees: port 853 and TLS.
    let facts = want.facts(want.bootstrap[0]);
    assert_eq!(
        (facts.port, facts.name, facts.proto),
        (853, Some("dns.example."), Some(MatchProto::Tls))
    );
    // As an inline table too.
    let l = ok(&format!(
        "schema = 1\n[dns]\nupstream = [ {{ name = \"home\", proto = \"dot\", host = \"dns.example\", port = 8853, bootstrap = [{BOOT}] }} ]\n"
    ));
    assert_eq!(l.config.dns.unwrap().upstreams[0].port, 8853);
    assert_eq!(DnsProto::Dot.name(), "dot");
    assert_eq!(DnsProto::Dot.title(), "DNS over TLS");
    assert_eq!(DnsProto::Doh.title(), "DNS over HTTPS");
    assert_eq!(
        (DnsProto::Doh.default_port(), DnsProto::Dot.default_port()),
        (443, 853)
    );
}

#[test]
fn dns_over_tls_errors() {
    // `url` is DNS over HTTPS's.
    expect_err(
        &dns_file(
            "",
            &dot_upstream("dns.example", &format!("url = \"{DOH}\"\n")),
        ),
        8,
        "dns.upstream `home`: `url` is for DNS over HTTPS; a DNS over TLS server (`proto = \"dot\"`) is given by `host` and `port`",
    );
    // `host` is required.
    expect_err(
        &dns_file(
            "",
            &format!("name = \"home\"\nproto = \"dot\"\nbootstrap = [{BOOT}]\n"),
        ),
        3,
        "dns.upstream `home`: `host` is required: the DNS over TLS server's name (its IP address goes in `bootstrap`)",
    );
    // A DNS name, not an address, without a port, path or user.
    for (host, needle) in [
        (
            "192.0.2.53",
            "`192.0.2.53` is not a host name (the server's IP address goes in `bootstrap`, its port in `port`)",
        ),
        ("[2001:db8::53]", "`[2001:db8::53]` is not a host name"),
        ("2001:db8::53", "`2001:db8::53` is not a host name"),
        ("dns.example:853", "`dns.example:853` is not a host name"),
        ("dns.example/q", "`dns.example/q` is not a host name"),
        ("user@dns.example", "`user@dns.example` is not a host name"),
        (
            "tls://dns.example",
            "`tls://dns.example` is not a host name",
        ),
        ("", "`` is not a host name"),
        ("-dns.example", "`-dns.example` is not a host name"),
        ("dns.0x35", "`dns.0x35` is not a host name"),
        (
            "dné.example",
            "the name must be printable ASCII without spaces (a non-ASCII name in its xn-- form), found U+00E9",
        ),
        ("dns example", "found U+0020"),
    ] {
        let (line, m) = err(&dns_file("", &dot_upstream(host, "")));
        assert_eq!(line, Some(6), "{host}: {m}");
        assert!(m.starts_with("dns.upstream `home`: host: "), "{host}: {m}");
        assert!(m.contains(needle), "{host}: {m:?} lacks {needle:?}");
    }
    // A TCP port.
    for bad in ["0", "65536", "-1", "100000"] {
        expect_err(
            &dns_file("", &dot_upstream("dns.example", &format!("port = {bad}\n"))),
            8,
            &format!("dns.upstream `home`: port: `{bad}` is not a TCP port (1 to 65535)"),
        );
    }
    expect_err(
        &dns_file("", &dot_upstream("dns.example", "port = \"853\"\n")),
        8,
        "invalid type",
    );
    // `bootstrap` as for DNS over HTTPS.
    expect_err(
        &dns_file(
            "",
            "name = \"home\"\nproto = \"dot\"\nhost = \"dns.example\"\n",
        ),
        3,
        "dns.upstream `home`: `bootstrap` is required",
    );
}

#[test]
fn dns_over_https_and_tls_upstreams_mix_in_file_order() {
    let text = format!(
        "schema = 1\n[dns]\n\
         [[dns.upstream]]\n{}\
         [[dns.upstream]]\n{}\
         [[dns.upstream]]\n{}",
        dot_upstream("dns.example", "").replace("home", "first"),
        upstream(DOH, BOOT).replace("home", "second"),
        dot_upstream("dns2.example", "port = 8853\n").replace("home", "third"),
    );
    let dns = ok(&text).config.dns.unwrap();
    let shown: Vec<(&str, DnsProto, u16, &str)> = dns
        .upstreams
        .iter()
        .map(|u| (u.name.as_str(), u.proto, u.port, u.path.as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            ("first", DnsProto::Dot, 853, ""),
            ("second", DnsProto::Doh, 443, "/dns-query"),
            ("third", DnsProto::Dot, 8853, ""),
        ]
    );
    // Names differ across kinds too.
    let (_, m) = err(&format!(
        "{}[[dns.upstream]]\n{}",
        dns_file("", &upstream(DOH, BOOT)),
        dot_upstream("dns.example", "")
    ));
    assert_eq!(m, "duplicate upstream name `home`");
}

#[test]
fn dns_cacert_paths() {
    let text = |list: &str| dns_file(&format!("cacert = [{list}]\n"), &upstream(DOH, BOOT));
    let base = PathBuf::from("/etc/meltem");
    let cacerts = |list: &str| {
        parse_in(&text(list), Some(&base))
            .unwrap()
            .config
            .dns
            .unwrap()
            .cacerts
    };
    // Relative paths are taken from the config file's directory, like
    // engine.cache_file; the files are not opened here.
    assert_eq!(
        cacerts("\"roots/extra.pem\", \"/opt/ca/missing.pem\""),
        vec![
            base.join("roots/extra.pem"),
            PathBuf::from("/opt/ca/missing.pem")
        ]
    );
    expect_err(
        &text("\"roots/extra.pem\""),
        3,
        "dns.cacert: the path `roots/extra.pem` must be absolute here (relative paths are taken from the config file's directory)",
    );
    for p in ["~/ca.pem", "~"] {
        let want = "dns.cacert: `~` is not expanded here; write the full path";
        expect_err(&text(&format!("\"{p}\"")), 3, want);
        let e = parse_in(&text(&format!("\"{p}\"")), Some(&base))
            .unwrap_err()
            .to_string();
        assert!(e.contains(want), "{e}");
    }
    expect_err(
        &text("\"/etc/a.pem\",\n  \"\""),
        4,
        "dns.cacert: a path must not be empty",
    );
    // The same file twice, however it is written.
    let e = parse_in(&text("\"a.pem\",\n  \"/etc/meltem/a.pem\""), Some(&base))
        .unwrap_err()
        .to_string();
    assert_eq!(e, "line 4: dns.cacert: `/etc/meltem/a.pem` is listed twice");
    expect_err(&text("1"), 3, "");
    expect_err(
        &dns_file("cacert = \"/etc/a.pem\"\n", &upstream(DOH, BOOT)),
        3,
        "expected a sequence",
    );

    // Loaded from a file: its directory.
    let dir = tmp("meltem-config-dns");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.toml");
    std::fs::write(&file, text("\"extra-roots.pem\"")).unwrap();
    assert_eq!(
        load(&file).unwrap().config.dns.unwrap().cacerts,
        vec![dir.join("extra-roots.pem")]
    );
}

#[test]
fn dns_warns_when_no_profile_takes_the_upstream() {
    let up = upstream(DOH, BOOT);
    // `[[dns.upstream]]` is on the line after the profiles.
    let warnings = |profiles: &str| {
        let text = format!("schema = 1\n{A}{profiles}[[dns.upstream]]\n{up}");
        ok(&text).warnings
    };
    assert_eq!(
        warnings(""),
        vec![
            "line 5: dns.upstream `home`: no profile matches a TLS connection to the server, so its DNS over HTTPS connections are sent plain, without a strategy"
        ]
    );
    for m in [
        "ports = [443]",
        "hostlist = [\"dns.example\"]",
        "hostlist = [\"example\"]",
        "ipset = [\"192.0.2.0/24\"]",
        "proto = \"tls\"",
        "ports = [443], hostlist = [\"DNS.example.\"], proto = \"tls\", ipset = [\"192.0.2.53\"]",
    ] {
        assert!(warnings(&matched("p", m)).is_empty(), "{m}");
    }
    // A profile without `match` takes every connection.
    assert!(warnings("[[profile]]\nname = \"all\"\nchain = [\"a\"]\n").is_empty());
    for m in [
        "ports = [853]",
        "hostlist = [\"other.example\"]",
        "hostlist = [\"*.dns.example\"]",
        "ipset = [\"198.51.100.0/24\"]",
        "proto = \"http\"",
        "ports = [443], hostlist = [\"other.example\"]",
    ] {
        let w = warnings(&matched("p", m));
        assert_eq!(w.len(), 1, "{m}: {w:?}");
        assert!(
            w[0].starts_with("line 9: dns.upstream `home`: no profile matches"),
            "{m}: {w:?}"
        );
    }
    // The server's port counts.
    let text = format!(
        "schema = 1\n{A}{}{}",
        matched("p", "ports = [443]"),
        dns_file("", &upstream("https://dns.example:8443/q", BOOT)).replace("schema = 1\n", "")
    );
    assert_eq!(ok(&text).warnings.len(), 1);

    // Per upstream, by its address: one that no profile takes at any of
    // its addresses, one it takes at some, one it takes at all.
    let text = format!(
        "schema = 1\n{A}{}\
         [[dns.upstream]]\nname = \"none\"\nurl = \"https://dns.example:853/q\"\nbootstrap = [\"192.0.2.53\", \"198.51.100.53\"]\n\
         [[dns.upstream]]\nname = \"some\"\nurl = \"{DOH}\"\nbootstrap = [\"192.0.2.53\", \"198.51.100.53\", \"2001:db8::53\"]\n\
         [[dns.upstream]]\nname = \"all\"\nurl = \"{DOH}\"\nbootstrap = [\"192.0.2.54\"]\n",
        matched("p", "ports = [443], ipset = [\"192.0.2.0/24\"]"),
    );
    assert_eq!(
        ok(&text).warnings,
        vec![
            "line 9: dns.upstream `none`: no profile matches a TLS connection to the server, so its DNS over HTTPS connections are sent plain, without a strategy",
            "line 13: dns.upstream `some`: no profile matches a TLS connection to the server at 198.51.100.53, 2001:db8::53, so its DNS over HTTPS connections there are sent plain, without a strategy",
        ]
    );

    // DNS over TLS: port 853, which a profile for 443 does not take; the
    // warning names the port.
    let dot = |profiles: &str, bootstrap: &str| {
        let body = dot_upstream("dns.example", "").replace(BOOT, bootstrap);
        ok(&format!(
            "schema = 1\n{A}{profiles}[[dns.upstream]]\n{body}"
        ))
        .warnings
    };
    assert_eq!(
        dot(&matched("p", "ports = [443]"), BOOT),
        vec![
            "line 9: dns.upstream `home`: no profile matches a TLS connection to the server on port 853, so its DNS over TLS connections are sent plain, without a strategy"
        ]
    );
    assert_eq!(
        dot(
            &matched("p", "ports = [853], ipset = [\"192.0.2.0/24\"]"),
            "\"192.0.2.53\", \"198.51.100.53\""
        ),
        vec![
            "line 9: dns.upstream `home`: no profile matches a TLS connection to the server at 198.51.100.53 on port 853, so its DNS over TLS connections there are sent plain, without a strategy"
        ]
    );
    for m in [
        "ports = [443, 853]",
        "proto = \"tls\"",
        "hostlist = [\"dns.example\"]",
    ] {
        assert!(dot(&matched("p", m), BOOT).is_empty(), "{m}");
    }
}

#[test]
fn state_dirs() {
    let os = |s: &str| Some(OsString::from(s));
    assert_eq!(
        state_dir_from(os("/xdg"), os("/h")),
        Some(PathBuf::from("/xdg/meltem"))
    );
    for xdg in [os(""), os("rel/dir"), None] {
        assert_eq!(
            state_dir_from(xdg, os("/h")),
            Some(PathBuf::from("/h/.local/state/meltem"))
        );
    }
    assert_eq!(state_dir_from(None, None), None);
    assert_eq!(state_dir_from(None, os("relative")), None);
}

#[test]
fn default_paths() {
    let os = |s: &str| Some(OsString::from(s));
    assert_eq!(
        default_path_from(os("/xdg"), os("/h")),
        Some(PathBuf::from("/xdg/meltem/config.toml"))
    );
    for xdg in [os(""), os("rel/dir"), None] {
        assert_eq!(
            default_path_from(xdg, os("/h")),
            Some(PathBuf::from("/h/.config/meltem/config.toml"))
        );
    }
    assert_eq!(default_path_from(None, None), None);
    assert_eq!(default_path_from(os("x"), os("")), None);
    assert_eq!(default_path_from(None, os("relative")), None);
}

fn tmp(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn load_errors_and_success() {
    let missing = tmp("meltem-config-missing.toml");
    let _ = std::fs::remove_file(&missing);
    assert!(matches!(load(&missing), Err(Error::Io { .. })));

    let bad = tmp("meltem-config-bad.toml");
    std::fs::write(&bad, "schema = 1\n[limits]\nbogus = 1\n").unwrap();
    let e = load(&bad).unwrap_err();
    let shown = e.to_string();
    assert!(shown.starts_with(&bad.display().to_string()), "{shown}");
    assert!(shown.contains(":3:"), "{shown}");

    let nolines = tmp("meltem-config-noschema.toml");
    std::fs::write(&nolines, "[listen]\n").unwrap();
    let shown = load(&nolines).unwrap_err().to_string();
    assert!(
        shown.starts_with(&format!("{}: missing", nolines.display())),
        "{shown}"
    );

    let good = tmp("meltem-config-good.toml");
    std::fs::write(&good, "schema = 1\n").unwrap();
    assert_eq!(load(&good).unwrap().config, Config::default());
}

#[test]
fn listen_check() {
    assert_eq!(check_listen(&[]), Err("no listen address".to_owned()));
    let v4: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let v6: SocketAddr = "[::1]:1".parse().unwrap();
    assert_eq!(check_listen(&[v4, v6]), Ok(()));
    let bad: SocketAddr = "192.0.2.1:1080".parse().unwrap();
    assert_eq!(
        check_listen(&[v4, bad]),
        Err("refusing to listen on 192.0.2.1:1080: a non-loopback address requires client authentication, which this version does not have yet; use 127.0.0.1 or ::1".to_owned())
    );
}

#[test]
fn log_level_names() {
    for (l, s) in [
        (LogLevel::Error, "error"),
        (LogLevel::Warn, "warn"),
        (LogLevel::Info, "info"),
        (LogLevel::Debug, "debug"),
        (LogLevel::Trace, "trace"),
    ] {
        assert_eq!(l.as_str(), s);
        let c = ok(&format!("schema = 1\n[log]\nlevel = \"{s}\"\n")).config;
        assert_eq!(c.log.level, l);
    }
}

#[test]
fn max_per_source() {
    assert_eq!(ok("schema = 1\n").config.limits.max_per_source, None);
    let loaded = ok("schema = 1\n[limits]\nmax_per_source = 128\n");
    assert_eq!(loaded.config.limits.max_per_source, Some(128));
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    for bad in ["0", "-1", "1048577"] {
        expect_err(
            &format!("schema = 1\n[limits]\nmax_per_source = {bad}\n"),
            3,
            "limits.max_per_source must be 1 to 1048576",
        );
    }
    // Not below max_connections: accepted, with a warning.
    let loaded = ok("schema = 1\n[limits]\nmax_connections = 64\nmax_per_source = 64\n");
    assert_eq!(loaded.config.limits.max_per_source, Some(64));
    assert_eq!(loaded.warnings.len(), 1, "{:?}", loaded.warnings);
    assert!(
        loaded.warnings[0].starts_with("line 4: limits.max_per_source = 64 is not below"),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn search_snippet_shape() {
    let ops = parse_short("split@host+1").unwrap();
    assert_eq!(
        search_snippet("split-host", &ops, "blocked.example", 443),
        "[[strategy]]\nname = \"split-host\"\nops = [\n  { op = \"split\", at = \"host+1\" },\n]\n\n[[profile]]\nname = \"blocked.example\"\nmatch = { ports = [443], hostlist = [\"blocked.example\"] }\nchain = [\"split-host\"]\n"
    );
}

#[test]
fn search_snippet_round_trips_every_preset() {
    use meltem_strategy::{Capability, FirstData, candidates};
    let all = [
        Capability::SegmentBoundary,
        Capability::PerSendTtl,
        Capability::SendConfirm,
        Capability::Oob,
    ];
    for kind in [FirstData::Tls, FirstData::Http] {
        for c in candidates(kind, &all) {
            let text = format!(
                "schema = 1\n{}",
                search_snippet(c.name, &c.ops, "blocked.example", 443)
            );
            let loaded = ok(&text);
            assert!(
                loaded.warnings.is_empty(),
                "{}: {:?}",
                c.name,
                loaded.warnings
            );
            let config = loaded.config;
            let profile = &config.profiles[0];
            assert_eq!(profile.chain, [c.name]);
            let strategy = config
                .strategies
                .iter()
                .find(|s| s.name == profile.chain[0])
                .unwrap();
            assert_eq!(strategy.ops, c.ops, "{}", c.name);
            let facts = |name, port| meltem_config::Facts {
                port,
                name: Some(name),
                ip: None,
                proto: None,
            };
            assert!(profile.matcher.accepts(&facts("blocked.example", 443)));
            assert!(profile.matcher.accepts(&facts("www.blocked.example", 443)));
            assert!(!profile.matcher.accepts(&facts("blocked.example", 80)));
            assert!(!profile.matcher.accepts(&facts("other.example", 443)));
        }
    }
}

#[test]
fn search_snippet_writes_all_parameters() {
    let ops = parse_short("tlsminor;value=3,disoob@1;ttl=4;byte=7,http-mod;domain_case").unwrap();
    // http-mod with tlsrec-less strategy: only checks the text round trip.
    let text = format!(
        "schema = 1\n{}",
        search_snippet("all-params", &ops, "a.b", 80)
    );
    assert_eq!(ok(&text).config.strategies[0].ops, ops);
}

#[test]
fn fake_operation_in_the_file() {
    let text = "schema = 1\n[[strategy]]\nname = \"f\"\nops = [\n  { op = \"fake\", at = \"endhost\" },\n  { op = \"fake\", at = \"-1\", ttl = 5, sni = \"www.example.org\", tls_mod = \"rand\" },\n  { op = \"fake\", at = \"3\", payload = \"random\" },\n  { op = \"fake\", at = \"4\", md5sig = true },\n  { op = \"fake\", at = \"5\", ttl = 8, md5sig = true },\n  { op = \"fake\", at = \"6\", md5sig = false },\n  { op = \"fake\", at = \"7\", ttl = \"auto\" },\n]\n";
    let ops = ok(text).config.strategies[0].ops.clone();
    assert_eq!(
        ops,
        parse_short(
            "fake@endhost,fake@-1;ttl=5;sni=www.example.org;tls_mod=rand,fake@3;payload=random,\
             fake@4;md5sig,fake@5;ttl=8;md5sig,fake@6,\
             fake@7;ttl=auto"
        )
        .unwrap()
    );
    // What `meltem search` would print reads back as the same operations.
    let again = format!("schema = 1\n{}", search_snippet("f", &ops, "a.b", 443));
    assert_eq!(ok(&again).config.strategies[0].ops, ops);

    // Errors point at the parameter.
    let one = |op: &str| format!("schema = 1\n[[strategy]]\nname = \"f\"\nops = [\n  {op},\n]\n");
    for (op, needle) in [
        ("{ op = \"fake\" }", "needs a position"),
        (
            "{ op = \"fake\", at = \"1\", payload = \"zero\" }",
            "`payload` of `fake` must be",
        ),
        (
            "{ op = \"fake\", at = \"1\", payload = \"random\", sni = \"a.b\" }",
            "only allowed with the `auto` payload",
        ),
        (
            "{ op = \"fake\", at = \"1\", tls_mod = \"x\" }",
            "`tls_mod` of `fake` must be",
        ),
        (
            "{ op = \"fake\", at = \"1\", sni = \"a b\" }",
            "must be a host name",
        ),
        ("{ op = \"fake\", at = \"1\", ttl = 0 }", "1 to 255"),
        (
            "{ op = \"fake\", at = \"1\", ttl = \"near\" }",
            "`ttl` must be a number or, for `fake`, \"auto\"",
        ),
        (
            "{ op = \"disorder\", at = \"1\", ttl = \"auto\" }",
            "only `fake` takes \"auto\"",
        ),
        (
            "{ op = \"fake\", at = \"1\", offset = 4 }",
            "only allowed with a `file:` payload",
        ),
        (
            "{ op = \"fake\", at = \"1\", repeat = 2, step = 1 }",
            "no parameter `repeat`",
        ),
        (
            "{ op = \"disorder\", at = \"1\", md5sig = true }",
            "no parameter `md5sig`",
        ),
        (
            "{ op = \"split\", at = \"1\", sni = \"a.b\" }",
            "no parameter `sni`",
        ),
        (
            "{ op = \"fake\", at = \"1\", payload = \"file:/nonexistent/meltem-fake\" }",
            "cannot use the file",
        ),
    ] {
        expect_err(&one(op), 5, needle);
    }
}

#[test]
fn a_relative_fake_file_is_taken_from_the_directory_of_the_config() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake-file-config");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hello.bin"), b"fake bytes").unwrap();
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        "schema = 1\n[[strategy]]\nname = \"f\"\nops = [{ op = \"fake\", at = \"4\", payload = \"file:hello.bin\", offset = 5 }]\n",
    )
    .unwrap();
    let config = meltem_config::load(&path).unwrap().config;
    let plan = meltem_strategy::compile(&config.strategies[0].ops, b"0123456789");
    assert_eq!(&plan.fake[..4], b"byte");
    // As `meltem search` would write it.
    let again = search_snippet("f", &config.strategies[0].ops, "a.b", 443);
    assert!(again.contains("hello.bin\", offset = 5 }"), "{again}");
}

/// A `[dns]` section with `keys` and one server.
fn dns_with(keys: &str) -> String {
    format!(
        "schema = 1\n[dns]\n{keys}\n[[dns.upstream]]\nname = \"a\"\nurl = \"https://dns.example/q\"\nbootstrap = [\"192.0.2.53\"]\n"
    )
}

#[test]
fn the_dns_fallback_bogus_ips_and_cache_are_taken() {
    let dns = |keys: &str| parse(&dns_with(keys)).unwrap().config.dns.unwrap();
    let d = dns("");
    assert!(!d.fallback && d.bogus_ips.is_empty());
    assert_eq!(d.cache, meltem_config::DnsCache::default());
    assert!(!dns("fallback = \"none\"").fallback);

    let d = dns(
        "fallback = \"system\"\nbogus_ips = [\"192.0.2.1\", \"198.51.100.0/24\", \"192.0.2.1/32\"]\ncache = { max_entries = 10, min_ttl = \"5s\", max_ttl = \"1h\", negative_ttl = \"10s\" }",
    );
    assert!(d.fallback);
    let shown: Vec<String> = d.bogus_ips.iter().map(ToString::to_string).collect();
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert_eq!(
        d.cache,
        meltem_config::DnsCache {
            max_entries: 10,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(3600),
            negative_ttl: Duration::from_secs(10),
        }
    );
    // A longer shortest time takes the longest one along.
    let d = dns("cache = { min_ttl = \"48h\" }");
    assert_eq!(d.cache.max_ttl, d.cache.min_ttl);

    // bogus_ips alone does nothing.
    let w = parse(&dns_with("bogus_ips = [\"192.0.2.1\"]"))
        .unwrap()
        .warnings;
    assert!(
        w.iter().any(|w| w.contains("line 3: dns.bogus_ips")),
        "{w:?}"
    );

    for (keys, needle) in [
        (
            "fallback = \"isp\"",
            "unknown value `isp` (known: none, system)",
        ),
        ("bogus_ips = [\"x\"]", "dns.bogus_ips: "),
        ("cache = { max_entries = 0 }", "dns.cache.max_entries"),
        ("cache = { max_ttl = \"10s\" }", "max_ttl (10s) is below"),
        (
            "cache = { negative_ttl = \"500ms\" }",
            "dns.cache.negative_ttl",
        ),
        ("cache = { size = 1 }", "unknown field"),
    ] {
        expect_err(&dns_with(keys), 3, needle);
    }
}

#[test]
fn a_profile_can_list_several_upstreams() {
    const UP: &str = "[[upstream]]\nname = \"one\"\naddr = \"127.0.0.1:2080\"\n[[upstream]]\nname = \"two\"\naddr = \"127.0.0.1:2081\"\n";
    let with = |profile: &str| format!("schema = 1\n{A}{UP}[[profile]]\nname = \"p\"\n{profile}\n");
    let c = ok(&with("upstream = [\"two\", \"one\"]")).config;
    let (_, to) = c.upstream_for(&Facts::default()).unwrap();
    let names: Vec<&str> = to.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["two", "one"]);
    let c = ok(&with("chain = [\"a\"]\non_unsolvable = [\"one\", \"two\"]")).config;
    assert_eq!(c.profiles[0].on_unsolvable, ["one", "two"]);
    for (profile, needle) in [
        ("upstream = []", "upstream: the list is empty"),
        ("upstream = [\"one\", \"one\"]", "`one` is listed twice"),
        ("upstream = [\"one\", \"x\"]", "upstream `x` is not defined"),
        ("upstream = 3", "give the name of an upstream, or a list"),
        ("upstream = [3]", "a list holds the names of upstreams"),
        (
            "chain = [\"a\"]\non_unsolvable = [\"one\", \"fail\"]",
            "names the upstream `fail`",
        ),
    ] {
        let (_, m) = err(&with(profile));
        assert!(m.contains(needle), "{m}\nfor {profile}");
    }
}

#[test]
fn a_password_that_leaves_the_machine_is_warned_of() {
    let with = |addr: &str| {
        let text = format!(
            "schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"{addr}\"\nauth = {{ user = \"u\", pass_env = \"P\" }}\n"
        );
        ok(&text).warnings
    };
    assert!(with("127.0.0.1:2080").is_empty());
    assert!(with("[::1]:2080").is_empty());
    let w = with("192.0.2.1:2080");
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("line 4: upstream `t`: SOCKS5 sends the password in the clear"),
        "{w:?}"
    );
}

#[test]
fn a_dns_server_that_a_profile_sends_through_an_upstream_is_not_warned_of() {
    let text = "schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"127.0.0.1:2080\"\n[[profile]]\nname = \"all\"\nupstream = \"t\"\n";
    let l = ok(&format!(
        "{text}{}",
        dns_file("", &upstream(DOH, BOOT)).replace("schema = 1\n", "")
    ));
    assert!(l.warnings.is_empty(), "{:?}", l.warnings);
}

#[test]
fn a_profile_sets_socket_options() {
    let with = |profile: &str| {
        format!("schema = 1\n{A}[[profile]]\nname = \"p\"\nchain = [\"a\"]\n{profile}\n")
    };
    let l = ok(&with("default_ttl = 64\ntcp_user_timeout = \"30s\""));
    assert_eq!(
        l.config.profiles[0].socket,
        SocketOptions {
            ttl: Some(64),
            user_timeout: Some(Duration::from_secs(30)),
        }
    );
    assert!(l.warnings.is_empty(), "{:?}", l.warnings);
    let l = ok(&with("default_ttl = 5"));
    assert!(
        l.warnings[0].contains("default_ttl = 5 is low"),
        "{:?}",
        l.warnings
    );
    for (keys, needle) in [
        ("default_ttl = 0", "default_ttl must be 1 to 255, got 0"),
        ("default_ttl = 256", "default_ttl must be 1 to 255, got 256"),
        (
            "tcp_user_timeout = \"1s\"",
            "tcp_user_timeout must be 5s to 1h, got 1s",
        ),
        (
            "tcp_user_timeout = \"2h\"",
            "tcp_user_timeout must be 5s to 1h, got 2h",
        ),
    ] {
        let (_, m) = err(&with(keys));
        assert!(m.contains(needle), "{m}");
    }
    let (_, m) = err(
        "schema = 1\n[[upstream]]\nname = \"t\"\naddr = \"127.0.0.1:1\"\n[[profile]]\nname = \"p\"\nupstream = \"t\"\ndefault_ttl = 64\n",
    );
    assert!(
        m.contains("default_ttl cannot be used with `upstream`"),
        "{m}"
    );
}

#[test]
fn a_pattern_chooses_a_profile() {
    let text = format!(
        "schema = 1\n{A}[[strategy]]\nname = \"b\"\nops = []\n[[profile]]\nname = \"cdn\"\nmatch = {{ sni_regex = '^cdn\\d+\\.example$' }}\nchain = [\"a\"]\n[[profile]]\nname = \"rest\"\nchain = [\"b\"]\n"
    );
    let l = ok(&text);
    // It hides nothing: only some names are its own.
    assert!(l.warnings.is_empty(), "{:?}", l.warnings);
    let pick = |name| {
        let facts = Facts {
            port: 443,
            name: Some(name),
            ..Facts::default()
        };
        l.config.profile_for(&facts).unwrap().name.clone()
    };
    assert_eq!(pick("CDN7.example"), "cdn");
    assert_eq!(pick("www.example"), "rest");
    let (line, m) = err(&text.replace("cdn\\d+", "cdn("));
    assert!(
        m.contains("profile `cdn`: match.sni_regex: unclosed group"),
        "{m}"
    );
    assert!(line.is_some());
}

#[test]
fn the_cache_is_kept_on_request() {
    assert!(!ok("schema = 1\n").config.engine.cache.persist);
    let c = ok("schema = 1\n[engine]\ncache = { persist = true }\n").config;
    assert!(c.engine.cache.persist && c.engine.cache_file.is_none());
    // A file of its own beside it is no contradiction; `false` is.
    let with = |b| {
        format!("schema = 1\n[engine]\ncache_file = \"/x/c.json\"\ncache = {{ persist = {b} }}\n")
    };
    assert!(ok(&with(true)).config.engine.cache_file.is_some());
    let (_, m) = err(&with(false));
    assert!(m.contains("contradicts engine.cache_file"), "{m}");
}

#[test]
fn the_log_has_two_forms() {
    assert_eq!(ok("schema = 1\n").config.log.format, LogFormat::Text);
    let c = ok("schema = 1\n[log]\nformat = \"json\"\n").config;
    assert_eq!(c.log.format, LogFormat::Json);
    let (_, m) = err("schema = 1\n[log]\nformat = \"xml\"\n");
    assert!(m.contains("log.format `xml` is unknown"), "{m}");
}
