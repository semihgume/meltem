//! Building operations from their parts. The CLI short form and the
//! configuration file both go through [`Position::from_str`], [`Op::build`]
//! and [`check_strategy`], so they accept exactly the same language.

use core::str::FromStr;

use crate::{
    Base, DEFAULT_DISORDER_TTL, DEFAULT_FAKE_TTL, DEFAULT_OOB_BYTE, Fake, FakePayload, FakeTtl,
    HttpMod, Marker, Op, Position, TlsMod, UdpFake, UdpPayload,
};

/// Names of the operations this version implements.
pub const OP_NAMES: &[&str] = &[
    "split", "disorder", "oob", "disoob", "fake", "tlsrec", "tlsminor", "http-mod", "udp-fake",
];

/// [`OP_NAMES`] as one string, for error messages.
pub const KNOWN_OPS: &str =
    "split, disorder, oob, disoob, fake, tlsrec, tlsminor, http-mod, udp-fake";

/// Largest file a `fake` payload is read from.
pub const MAX_FAKE_FILE: u64 = 65_535;
/// Largest file a `udp-fake` payload is read from: one IPv6 packet of 1500
/// bytes holds it. A larger datagram would leave in fragments.
pub const MAX_FAKE_DATAGRAM: u64 = 1452;
/// Largest `count` of `udp-fake`.
pub const MAX_FAKE_DATAGRAMS: u8 = 10;

/// Largest `repeat`.
pub const MAX_REPEAT: i64 = 64;
/// Largest `step`.
pub const MAX_STEP: i64 = 16_384;

/// An invalid position expression, with the offending text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid position `{0}`: expected a number, a marker (host, endhost, sld, midsld, endsld, sniext, method) and an optional +N/-N"
)]
pub struct BadPosition(pub String);

impl FromStr for Position {
    type Err = BadPosition;

    /// `5`, `-1`, `host`, `host+1`, `midsld-2`, `-1-2`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || BadPosition(s.to_owned());
        let (base, rest) = if s.starts_with('-') || s.starts_with(|c: char| c.is_ascii_digit()) {
            let digits_end = s
                .char_indices()
                .skip(1)
                .find(|&(_, c)| !c.is_ascii_digit())
                .map_or(s.len(), |(i, _)| i);
            let (num, rest) = s.split_at(digits_end);
            (Base::Abs(num.parse().map_err(|_| bad())?), rest)
        } else {
            let name_end = s.find(|c: char| !c.is_ascii_lowercase()).unwrap_or(s.len());
            let (name, rest) = s.split_at(name_end);
            let marker: Marker = name.parse().map_err(|_| bad())?;
            (Base::Marker(marker), rest)
        };
        let delta = match rest.as_bytes().first() {
            None => 0,
            Some(b'+' | b'-') => {
                let digits = rest.get(1..).unwrap_or_default();
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad());
                }
                // `rest` keeps its sign, so it parses as a signed number.
                rest.trim_start_matches('+').parse().map_err(|_| bad())?
            }
            Some(_) => return Err(bad()),
        };
        Ok(Position { base, delta })
    }
}

/// The value of `ttl`, before validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlParam {
    Number(i64),
    Auto,
}

impl From<i64> for TtlParam {
    fn from(v: i64) -> TtlParam {
        TtlParam::Number(v)
    }
}

/// The optional parameters of an operation, before validation. A field is
/// `None` when the parameter was not given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpParams {
    /// `ttl` of `disorder` and `disoob`: 1 to 255, default
    /// [`DEFAULT_DISORDER_TTL`]; of `fake`: default [`DEFAULT_FAKE_TTL`],
    /// with `md5sig` the socket's own TTL; only there also `auto`. Of
    /// `udp-fake`: default [`DEFAULT_FAKE_TTL`].
    pub ttl: Option<TtlParam>,
    /// `md5sig` of `fake`: sign the fake segment (default false).
    pub md5sig: Option<bool>,
    /// `byte` of `oob` and `disoob`: 0 to 255, default [`DEFAULT_OOB_BYTE`].
    pub byte: Option<i64>,
    /// `count` of `udp-fake`: 1 to [`MAX_FAKE_DATAGRAMS`], default 1.
    pub count: Option<i64>,
    /// `value` of `tlsminor`: 0 to 255, required.
    pub value: Option<i64>,
    /// `repeat` of a positional operation: 1 to [`MAX_REPEAT`], default 1.
    pub repeat: Option<i64>,
    /// `step` between repeats: 1 to [`MAX_STEP`]; required when `repeat` is
    /// more than 1, refused otherwise.
    pub step: Option<i64>,
    /// Flags of `http-mod`; at least one must be true.
    pub header_case: Option<bool>,
    pub domain_case: Option<bool>,
    pub remove_space: Option<bool>,
    /// `payload` of `fake`: `auto` (default), `random` or `file:PATH`; of
    /// `udp-fake`: `zero64` (default) or `file:PATH`.
    pub payload: Option<String>,
    /// `sni` of `fake` with an `auto` payload: the name in the fake bytes.
    pub sni: Option<String>,
    /// `tls_mod` of `fake` with an `auto` payload: `orig` (default) or
    /// `rand`.
    pub tls_mod: Option<String>,
    /// `offset` of `fake` with a `file:` payload: the byte of the file the
    /// fake segment begins with.
    pub offset: Option<i64>,
}

impl OpParams {
    /// The parameters that are set, by name.
    fn given(&self) -> impl Iterator<Item = &'static str> {
        [
            ("ttl", self.ttl.is_some()),
            ("md5sig", self.md5sig.is_some()),
            ("byte", self.byte.is_some()),
            ("count", self.count.is_some()),
            ("value", self.value.is_some()),
            ("repeat", self.repeat.is_some()),
            ("step", self.step.is_some()),
            ("header_case", self.header_case.is_some()),
            ("domain_case", self.domain_case.is_some()),
            ("remove_space", self.remove_space.is_some()),
            ("payload", self.payload.is_some()),
            ("sni", self.sni.is_some()),
            ("tls_mod", self.tls_mod.is_some()),
            ("offset", self.offset.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
    }
}

/// Why [`Op::build`] refused an operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    #[error("unknown operation `{0}` (known: {KNOWN_OPS})")]
    UnknownOp(String),
    #[error("operation `{0}` needs a position")]
    MissingPosition(&'static str),
    #[error("operation `{0}` takes no position")]
    PositionNotAllowed(&'static str),
    #[error("operation `{op}` has no parameter `{param}`")]
    ParamNotAllowed {
        op: &'static str,
        param: &'static str,
    },
    #[error("operation `{op}` needs `{param}`")]
    MissingParam {
        op: &'static str,
        param: &'static str,
    },
    #[error("`{param}` of `{op}` must be {expected}, got {value}")]
    BadValue {
        op: &'static str,
        param: &'static str,
        expected: &'static str,
        value: i64,
    },
    #[error("`step` of `{0}` is only allowed with a `repeat` greater than 1")]
    StepWithoutRepeat(&'static str),
    #[error("`http-mod` needs at least one of header_case, domain_case, remove_space")]
    NoHttpChange,
    #[error("`payload` of `fake` must be \"auto\", \"random\" or \"file:PATH\", got `{0}`")]
    BadPayload(String),
    #[error("`payload` of `udp-fake` must be \"zero64\" or \"file:PATH\", got `{0}`")]
    BadUdpPayload(String),
    #[error("`payload`: cannot use the file `{path}`: {why}")]
    FakeFile { path: String, why: String },
    #[error("`tls_mod` of `fake` must be \"orig\" or \"rand\", got `{0}`")]
    BadTlsMod(String),
    #[error(
        "`sni` of `fake` must be a host name of 1 to 253 letters, digits, `-` and `.`, got `{0}`"
    )]
    BadSni(String),
    #[error("`{0}` of `fake` is only allowed with the `auto` payload")]
    OnlyWithAuto(&'static str),
    #[error("`offset` of `fake` is only allowed with a `file:` payload")]
    OffsetWithoutFile,
    #[error("`ttl` of `{0}` must be a number: only `fake` takes \"auto\"")]
    AutoTtl(&'static str),
}

/// The parameters each operation accepts.
fn accepts(op: &str) -> &'static [&'static str] {
    match op {
        "split" => &["repeat", "step"],
        // Each tlsrec inserts a record header, so a fixed step between
        // repeats would not mean a fixed payload size; not supported yet.
        "tlsrec" => &[],
        "disorder" => &["ttl", "repeat", "step"],
        "oob" => &["byte", "repeat", "step"],
        "disoob" => &["ttl", "byte", "repeat", "step"],
        "fake" => &["ttl", "md5sig", "payload", "sni", "tls_mod", "offset"],
        "tlsminor" => &["value"],
        "http-mod" => &["header_case", "domain_case", "remove_space"],
        "udp-fake" => &["count", "ttl", "payload"],
        _ => &[],
    }
}

/// `v` as a `u8` in `lo..=255`.
fn byte_param(
    op: &'static str,
    param: &'static str,
    expected: &'static str,
    lo: u8,
    v: i64,
) -> Result<u8, OpError> {
    u8::try_from(v)
        .ok()
        .filter(|b| *b >= lo)
        .ok_or(OpError::BadValue {
            op,
            param,
            expected,
            value: v,
        })
}

/// The payload of a `fake` from its parameters. Reads the file of a
/// `file:PATH` payload: a regular file of 1 to [`MAX_FAKE_FILE`] bytes.
fn fake_payload(params: &OpParams) -> Result<(FakePayload, TlsMod), OpError> {
    let payload = params.payload.as_deref().unwrap_or("auto");
    let auto = payload == "auto";
    for (param, given) in [
        ("sni", params.sni.is_some()),
        ("tls_mod", params.tls_mod.is_some()),
    ] {
        if given && !auto {
            return Err(OpError::OnlyWithAuto(param));
        }
    }
    if params.offset.is_some() && !payload.starts_with("file:") {
        return Err(OpError::OffsetWithoutFile);
    }
    let tls_mod = match params.tls_mod.as_deref() {
        None | Some("orig") => TlsMod::Orig,
        Some("rand") => TlsMod::Rand,
        Some(other) => return Err(OpError::BadTlsMod(other.to_owned())),
    };
    let payload = match payload {
        "auto" => {
            if let Some(sni) = &params.sni {
                let ok = (1..=253).contains(&sni.len())
                    && sni
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                    && !sni.starts_with('.');
                if !ok {
                    return Err(OpError::BadSni(sni.clone()));
                }
            }
            FakePayload::Auto {
                sni: params.sni.as_ref().map(|s| s.to_ascii_lowercase()),
            }
        }
        "random" => FakePayload::Random,
        other => match other.strip_prefix("file:") {
            Some(path) if !path.is_empty() => {
                let bytes = read_fake_file(path, MAX_FAKE_FILE)?;
                let offset = match params.offset {
                    None => None,
                    Some(v) => Some(usize::try_from(v).ok().filter(|o| *o < bytes.len()).ok_or(
                        OpError::BadValue {
                            op: "fake",
                            param: "offset",
                            expected: "0 or more and less than the length of the file",
                            value: v,
                        },
                    )?),
                };
                FakePayload::File {
                    path: path.to_owned(),
                    bytes,
                    offset,
                }
            }
            _ => return Err(OpError::BadPayload(other.to_owned())),
        },
    };
    Ok((payload, tls_mod))
}

/// The payload of a `udp-fake`: 64 zero bytes, or a regular file of 1 to
/// [`MAX_FAKE_DATAGRAM`] bytes.
fn udp_payload(params: &OpParams) -> Result<UdpPayload, OpError> {
    let payload = params.payload.as_deref().unwrap_or("zero64");
    match payload.strip_prefix("file:") {
        _ if payload == "zero64" => Ok(UdpPayload::Zero64),
        Some(path) if !path.is_empty() => Ok(UdpPayload::File {
            path: path.to_owned(),
            bytes: read_fake_file(path, MAX_FAKE_DATAGRAM)?,
        }),
        _ => Err(OpError::BadUdpPayload(payload.to_owned())),
    }
}

/// A regular file of 1 to `max` bytes.
fn read_fake_file(path: &str, max: u64) -> Result<std::sync::Arc<[u8]>, OpError> {
    read_file(path, max).map_err(|why| OpError::FakeFile {
        path: path.to_owned(),
        why,
    })
}

fn read_file(path: &str, max: u64) -> Result<std::sync::Arc<[u8]>, String> {
    use std::io::Read as _;
    // The kind and the size are checked on the open file, and the read is
    // bounded: a device or a pipe must not be read without end.
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    if meta.len() == 0 || meta.len() > max {
        return Err(format!(
            "it is {} bytes; 1 to {max} are allowed",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(max)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Err("it is empty".to_owned());
    }
    Ok(bytes.into())
}

impl Op {
    /// Build the operation `name` at `at` with `params`. A `repeat` of `n`
    /// yields `n` operations at `at`, `at + step`, `at + 2*step`, ... (byedpi
    /// `pos:repeat:skip`); otherwise the list has one element. Rejects
    /// unknown names, a missing or unexpected position, parameters that do
    /// not belong to the operation and values out of range.
    pub fn build(name: &str, at: Option<Position>, params: OpParams) -> Result<Vec<Op>, OpError> {
        let op: &'static str = crate::build::OP_NAMES
            .iter()
            .find(|n| **n == name)
            .copied()
            .ok_or_else(|| OpError::UnknownOp(name.to_owned()))?;
        let positional = !matches!(op, "tlsminor" | "http-mod" | "udp-fake");
        let at = match (positional, at) {
            (true, Some(at)) => Some(at),
            (true, None) => return Err(OpError::MissingPosition(op)),
            (false, Some(_)) => return Err(OpError::PositionNotAllowed(op)),
            (false, None) => None,
        };
        if let Some(param) = params.given().find(|p| !accepts(op).contains(p)) {
            return Err(OpError::ParamNotAllowed { op, param });
        }

        let ttl = match params.ttl {
            None => None,
            Some(TtlParam::Number(v)) => {
                Some(FakeTtl::Fixed(byte_param(op, "ttl", "1 to 255", 1, v)?))
            }
            Some(TtlParam::Auto) if op == "fake" => Some(FakeTtl::Auto),
            Some(TtlParam::Auto) => return Err(OpError::AutoTtl(op)),
        };
        let disorder_ttl = match ttl {
            Some(FakeTtl::Fixed(ttl)) => ttl,
            _ => DEFAULT_DISORDER_TTL,
        };
        let md5sig = params.md5sig.unwrap_or(false);
        let fake = match op {
            "fake" => Some(fake_payload(&params)?),
            _ => None,
        };
        let byte = match params.byte {
            None => DEFAULT_OOB_BYTE,
            Some(v) => byte_param(op, "byte", "0 to 255", 0, v)?,
        };
        let repeat = match params.repeat {
            None => 1,
            Some(v) if (1..=MAX_REPEAT).contains(&v) => v,
            Some(v) => {
                return Err(OpError::BadValue {
                    op,
                    param: "repeat",
                    expected: "1 to 64",
                    value: v,
                });
            }
        };
        let step = match (params.step, repeat) {
            (None, 1) => 0,
            (None, _) => return Err(OpError::MissingParam { op, param: "step" }),
            (Some(_), 1) => return Err(OpError::StepWithoutRepeat(op)),
            (Some(v), _) if (1..=MAX_STEP).contains(&v) => v,
            (Some(v), _) => {
                return Err(OpError::BadValue {
                    op,
                    param: "step",
                    expected: "1 to 16384",
                    value: v,
                });
            }
        };

        let single = |at: Option<Position>| -> Result<Op, OpError> {
            let at = at.unwrap_or(Position {
                base: Base::Abs(0),
                delta: 0,
            });
            Ok(match op {
                "split" => Op::Split { at },
                "disorder" => Op::Disorder {
                    at,
                    ttl: disorder_ttl,
                },
                "oob" => Op::Oob { at, byte },
                "disoob" => Op::Disoob {
                    at,
                    ttl: disorder_ttl,
                    byte,
                },
                "tlsrec" => Op::Tlsrec { at },
                "fake" => {
                    // Set above for this operation.
                    let (payload, tls_mod) = fake
                        .clone()
                        .unwrap_or((FakePayload::Auto { sni: None }, TlsMod::Orig));
                    Op::Fake(Fake {
                        at,
                        // Something must keep the server from taking the
                        // fake bytes: a TTL unless the signature does.
                        ttl: ttl.or((!md5sig).then_some(FakeTtl::Fixed(DEFAULT_FAKE_TTL))),
                        md5sig,
                        payload,
                        tls_mod,
                    })
                }
                "udp-fake" => Op::UdpFake(UdpFake {
                    count: match params.count {
                        None => 1,
                        Some(v) => u8::try_from(v)
                            .ok()
                            .filter(|n| (1..=MAX_FAKE_DATAGRAMS).contains(n))
                            .ok_or(OpError::BadValue {
                                op,
                                param: "count",
                                expected: "1 to 10",
                                value: v,
                            })?,
                    },
                    ttl: match ttl {
                        Some(FakeTtl::Fixed(ttl)) => ttl,
                        _ => DEFAULT_FAKE_TTL,
                    },
                    payload: udp_payload(&params)?,
                }),
                "tlsminor" => Op::Tlsminor {
                    value: match params.value {
                        None => return Err(OpError::MissingParam { op, param: "value" }),
                        Some(v) => byte_param(op, "value", "0 to 255", 0, v)?,
                    },
                },
                _ => {
                    let m = HttpMod {
                        header_case: params.header_case.unwrap_or(false),
                        domain_case: params.domain_case.unwrap_or(false),
                        remove_space: params.remove_space.unwrap_or(false),
                    };
                    if !(m.header_case || m.domain_case || m.remove_space) {
                        return Err(OpError::NoHttpChange);
                    }
                    Op::HttpMod(m)
                }
            })
        };
        let Some(at) = at else {
            return Ok(vec![single(None)?]);
        };
        (0..repeat)
            .map(|k| {
                // repeat <= 64 and step <= 16384: no overflow before saturation.
                let delta = at.delta.saturating_add(k.saturating_mul(step));
                single(Some(Position { delta, ..at }))
            })
            .collect()
    }
}

/// A strategy that is valid op by op but not as a whole.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrategyError {
    /// Two segment operations at the same position. `index` is the second one.
    #[error("two segment operations at the same position `{at}`")]
    DuplicatePosition { index: usize, at: Position },
    /// More than one `oob`/`disoob`: a second urgent byte may make the first
    /// one part of the stream, which is not checked yet.
    #[error("at most one oob or disoob per strategy in this version")]
    SecondOob { index: usize },
    /// `udp-fake` with anything else: the others work on a TCP connection,
    /// and a second one would only add to its count.
    #[error("`udp-fake` works on UDP datagrams: it must be the only operation of its strategy")]
    UdpNotAlone { index: usize },
}

impl StrategyError {
    /// Index of the offending operation in the list.
    pub fn index(&self) -> usize {
        match *self {
            StrategyError::DuplicatePosition { index, .. }
            | StrategyError::SecondOob { index }
            | StrategyError::UdpNotAlone { index } => index,
        }
    }
}

/// Check rules that span operations: no two segment operations at the same
/// position, at most one urgent-data operation, nothing beside `udp-fake`.
pub fn check_strategy(ops: &[Op]) -> Result<(), StrategyError> {
    for (index, op) in ops.iter().enumerate() {
        let earlier = ops.get(..index).unwrap_or_default();
        if op.is_segment()
            && let Some(at) = op.at()
            && earlier.iter().any(|o| o.is_segment() && o.at() == Some(at))
        {
            return Err(StrategyError::DuplicatePosition { index, at });
        }
        if op.is_oob() && earlier.iter().any(Op::is_oob) {
            return Err(StrategyError::SecondOob { index });
        }
        if index > 0 && (op.is_udp() || earlier.iter().any(Op::is_udp)) {
            return Err(StrategyError::UdpNotAlone { index });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(base: Base, delta: i64) -> Position {
        Position { base, delta }
    }

    #[test]
    fn positions() {
        let cases = [
            ("5", pos(Base::Abs(5), 0)),
            ("0", pos(Base::Abs(0), 0)),
            ("-1", pos(Base::Abs(-1), 0)),
            ("-1-2", pos(Base::Abs(-1), -2)),
            ("10+3", pos(Base::Abs(10), 3)),
            ("host", pos(Base::Marker(Marker::Host), 0)),
            ("host+1", pos(Base::Marker(Marker::Host), 1)),
            ("midsld-2", pos(Base::Marker(Marker::MidSld), -2)),
            ("sniext+12", pos(Base::Marker(Marker::SniExt), 12)),
        ];
        for (s, want) in cases {
            assert_eq!(s.parse::<Position>(), Ok(want), "{s}");
            assert_eq!(want.to_string(), s, "display of {s}");
        }
    }

    #[test]
    fn bad_positions() {
        for s in [
            "", "+5", "hos", "host+", "host+x", "host1", "1:3:5", "--1", "host++1", "HOST",
        ] {
            assert_eq!(
                s.parse::<Position>(),
                Err(BadPosition(s.to_owned())),
                "{s:?} should be rejected"
            );
        }
    }

    fn one(op: Result<Vec<Op>, OpError>) -> Result<Op, OpError> {
        op.map(|mut v| {
            assert_eq!(v.len(), 1, "{v:?}");
            v.remove(0)
        })
    }

    #[test]
    fn build() {
        let at = pos(Base::Abs(1), 0);
        let one_at = Some(at);
        let none = OpParams::default();
        let ttl = |v: i64| OpParams {
            ttl: Some(v.into()),
            ..OpParams::default()
        };
        assert_eq!(
            one(Op::build("split", one_at, none.clone())),
            Ok(Op::Split { at })
        );
        assert_eq!(
            one(Op::build("tlsrec", one_at, none.clone())),
            Ok(Op::Tlsrec { at })
        );
        assert_eq!(
            one(Op::build("disorder", one_at, none.clone())),
            Ok(Op::Disorder {
                at,
                ttl: DEFAULT_DISORDER_TTL
            })
        );
        assert_eq!(
            one(Op::build("disorder", one_at, ttl(255))),
            Ok(Op::Disorder { at, ttl: 255 })
        );
        for v in [0, 256, -1] {
            assert!(
                matches!(
                    Op::build("disorder", one_at, ttl(v)),
                    Err(OpError::BadValue { value, .. }) if value == v
                ),
                "ttl {v}"
            );
        }
        assert_eq!(
            Op::build("split", one_at, ttl(2)),
            Err(OpError::ParamNotAllowed {
                op: "split",
                param: "ttl"
            })
        );
        assert_eq!(
            Op::build("tlsrec", one_at, ttl(2)),
            Err(OpError::ParamNotAllowed {
                op: "tlsrec",
                param: "ttl"
            })
        );
        assert_eq!(
            Op::build("seqovl", one_at, none.clone()),
            Err(OpError::UnknownOp("seqovl".into()))
        );
        assert_eq!(
            Op::build("split", None, none),
            Err(OpError::MissingPosition("split"))
        );
    }

    #[test]
    fn urgent_data_ops() {
        let at = pos(Base::Marker(Marker::Host), 1);
        let byte = |v| OpParams {
            byte: Some(v),
            ..OpParams::default()
        };
        assert_eq!(
            one(Op::build("oob", Some(at), OpParams::default())),
            Ok(Op::Oob {
                at,
                byte: DEFAULT_OOB_BYTE
            })
        );
        assert_eq!(
            one(Op::build("oob", Some(at), byte(0))),
            Ok(Op::Oob { at, byte: 0 })
        );
        assert_eq!(
            one(Op::build(
                "disoob",
                Some(at),
                OpParams {
                    ttl: Some(3.into()),
                    byte: Some(255),
                    ..OpParams::default()
                }
            )),
            Ok(Op::Disoob {
                at,
                ttl: 3,
                byte: 255
            })
        );
        assert!(matches!(
            Op::build("oob", Some(at), byte(256)),
            Err(OpError::BadValue { param: "byte", .. })
        ));
        assert_eq!(
            Op::build("disorder", Some(at), byte(1)),
            Err(OpError::ParamNotAllowed {
                op: "disorder",
                param: "byte"
            })
        );
    }

    #[test]
    fn payload_ops() {
        let value = |v| OpParams {
            value: Some(v),
            ..OpParams::default()
        };
        assert_eq!(
            one(Op::build("tlsminor", None, value(1))),
            Ok(Op::Tlsminor { value: 1 })
        );
        assert_eq!(
            Op::build("tlsminor", None, OpParams::default()),
            Err(OpError::MissingParam {
                op: "tlsminor",
                param: "value"
            })
        );
        assert!(matches!(
            Op::build("tlsminor", None, value(-1)),
            Err(OpError::BadValue { param: "value", .. })
        ));
        assert_eq!(
            Op::build("tlsminor", Some(pos(Base::Abs(1), 0)), value(1)),
            Err(OpError::PositionNotAllowed("tlsminor"))
        );
        let flags = OpParams {
            header_case: Some(true),
            remove_space: Some(true),
            ..OpParams::default()
        };
        assert_eq!(
            one(Op::build("http-mod", None, flags)),
            Ok(Op::HttpMod(HttpMod {
                header_case: true,
                domain_case: false,
                remove_space: true
            }))
        );
        assert_eq!(
            Op::build("http-mod", None, OpParams::default()),
            Err(OpError::NoHttpChange)
        );
        let off = OpParams {
            domain_case: Some(false),
            ..OpParams::default()
        };
        assert_eq!(Op::build("http-mod", None, off), Err(OpError::NoHttpChange));
    }

    #[test]
    fn repeat_expands_positions() {
        let at = pos(Base::Marker(Marker::Host), 1);
        let rep = |r, s| OpParams {
            repeat: r,
            step: s,
            ..OpParams::default()
        };
        assert_eq!(
            Op::build("split", Some(at), rep(Some(3), Some(5))),
            Ok(vec![
                Op::Split { at },
                Op::Split {
                    at: pos(Base::Marker(Marker::Host), 6)
                },
                Op::Split {
                    at: pos(Base::Marker(Marker::Host), 11)
                },
            ])
        );
        assert_eq!(
            Op::build("split", Some(at), rep(Some(1), None)),
            Ok(vec![Op::Split { at }])
        );
        assert_eq!(
            Op::build("split", Some(at), rep(Some(2), None)),
            Err(OpError::MissingParam {
                op: "split",
                param: "step"
            })
        );
        assert_eq!(
            Op::build("split", Some(at), rep(None, Some(5))),
            Err(OpError::StepWithoutRepeat("split"))
        );
        for (r, s) in [(0, 1), (65, 1), (2, 0), (2, 16_385), (2, -1)] {
            assert!(
                matches!(
                    Op::build("split", Some(at), rep(Some(r), Some(s))),
                    Err(OpError::BadValue { .. })
                ),
                "repeat {r} step {s}"
            );
        }
        assert_eq!(
            Op::build("tlsrec", Some(at), rep(Some(2), Some(5))),
            Err(OpError::ParamNotAllowed {
                op: "tlsrec",
                param: "repeat"
            })
        );
    }

    #[test]
    fn every_op_name_builds() {
        let at = Some(pos(Base::Abs(1), 0));
        for name in OP_NAMES {
            let params = match *name {
                "tlsminor" => OpParams {
                    value: Some(1),
                    ..OpParams::default()
                },
                "http-mod" => OpParams {
                    header_case: Some(true),
                    ..OpParams::default()
                },
                _ => OpParams::default(),
            };
            let at = if matches!(*name, "tlsminor" | "http-mod" | "udp-fake") {
                None
            } else {
                at
            };
            let ops = Op::build(name, at, params).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(ops.first().map(Op::name), Some(*name));
        }
        assert_eq!(KNOWN_OPS, OP_NAMES.join(", "));
    }

    #[test]
    fn strategy_rules() {
        let at = |n| pos(Base::Abs(n), 0);
        let host = pos(Base::Marker(Marker::Host), 1);
        assert_eq!(
            check_strategy(&[Op::Split { at: host }, Op::Tlsrec { at: host }]),
            Ok(())
        );
        assert_eq!(
            check_strategy(&[
                Op::Split { at: at(1) },
                Op::Split { at: host },
                Op::Disorder { at: host, ttl: 1 },
            ]),
            Err(StrategyError::DuplicatePosition { index: 2, at: host })
        );
        assert_eq!(
            check_strategy(&[
                Op::Oob { at: at(1), byte: 1 },
                Op::Disoob {
                    at: at(2),
                    ttl: 1,
                    byte: 1
                },
            ]),
            Err(StrategyError::SecondOob { index: 1 })
        );
    }
}
