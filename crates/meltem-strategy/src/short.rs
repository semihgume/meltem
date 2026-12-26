//! The CLI short form of a strategy: `op[@pos[:repeat:step]][;key[=value]]...`,
//! comma-separated.

use crate::{
    BadPosition, Op, OpError, OpParams, Position, StrategyError, TtlParam, check_strategy,
};

/// Error in a short-form strategy, with the offending text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShortFormError {
    #[error("empty strategy")]
    Empty,
    #[error(transparent)]
    BadPosition(#[from] BadPosition),
    #[error("invalid repeat `{0}`: expected `<pos>:<repeat>:<step>` with whole numbers")]
    BadRepeat(String),
    #[error("invalid parameter `{0}` for `{1}`")]
    BadParameter(String, String),
    #[error(transparent)]
    Op(#[from] OpError),
    #[error(transparent)]
    Strategy(#[from] StrategyError),
}

/// Parse a short-form strategy such as `tlsrec@host+1,disorder@1;ttl=2`.
///
/// Parameters: `ttl=N`, `byte=N` (decimal or `0x..`), `value=N`, and the
/// flags `header_case`, `domain_case`, `remove_space` of `http-mod`; of
/// `fake` also `payload=`, `sni=`, `tls_mod=` and the flag `md5sig`; of
/// `udp-fake` `count=`, `ttl=` and `payload=`.
/// `split@host+1:3:5` repeats the operation (see [`Op::build`]). Operations
/// are built with [`Op::build`] and checked with [`check_strategy`], the
/// same as in the configuration file.
pub fn parse_short(s: &str) -> Result<Vec<Op>, ShortFormError> {
    if s.trim().is_empty() {
        return Err(ShortFormError::Empty);
    }
    let mut ops = Vec::new();
    for item in s.split(',') {
        ops.extend(parse_op(item.trim())?);
    }
    check_strategy(&ops)?;
    Ok(ops)
}

/// An integer: decimal, or hexadecimal with `0x`.
fn int(s: &str) -> Option<i64> {
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

fn parse_op(item: &str) -> Result<Vec<Op>, ShortFormError> {
    let mut fields = item.split(';');
    let head = fields.next().unwrap_or_default().trim();
    let (name, pos) = match head.split_once('@') {
        Some((n, p)) => (n.trim(), Some(p.trim())),
        None => (head, None),
    };

    let mut params = OpParams::default();
    let at: Option<Position> = match pos {
        None | Some("") => None,
        Some(pos) => {
            let mut parts = pos.split(':');
            let at = parts.next().unwrap_or_default().parse()?;
            match (parts.next(), parts.next(), parts.next()) {
                (None, _, _) => {}
                (Some(r), Some(st), None) => {
                    let bad = || ShortFormError::BadRepeat(pos.to_owned());
                    params.repeat = Some(r.trim().parse().map_err(|_| bad())?);
                    params.step = Some(st.trim().parse().map_err(|_| bad())?);
                }
                _ => return Err(ShortFormError::BadRepeat(pos.to_owned())),
            }
            Some(at)
        }
    };

    for field in fields {
        let field = field.trim();
        let bad = || ShortFormError::BadParameter(field.to_owned(), name.to_owned());
        let (key, value) = match field.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v)),
            None => (field, None),
        };
        let number = |slot: &mut Option<i64>| -> Result<(), ShortFormError> {
            if slot.is_some() {
                return Err(bad());
            }
            *slot = Some(value.and_then(int).ok_or_else(bad)?);
            Ok(())
        };
        let flag = |slot: &mut Option<bool>| -> Result<(), ShortFormError> {
            if slot.is_some() || value.is_some() {
                return Err(bad());
            }
            *slot = Some(true);
            Ok(())
        };
        let text = |slot: &mut Option<String>| -> Result<(), ShortFormError> {
            match value.map(str::trim) {
                Some(v) if slot.is_none() && !v.is_empty() => {
                    *slot = Some(v.to_owned());
                    Ok(())
                }
                _ => Err(bad()),
            }
        };
        match key {
            "payload" => text(&mut params.payload)?,
            "sni" => text(&mut params.sni)?,
            "tls_mod" => text(&mut params.tls_mod)?,
            "ttl" if value == Some("auto") && params.ttl.is_none() => {
                params.ttl = Some(TtlParam::Auto);
            }
            "ttl" => {
                let mut ttl = None;
                number(&mut ttl)?;
                if params.ttl.is_some() {
                    return Err(bad());
                }
                params.ttl = ttl.map(TtlParam::Number);
            }
            "offset" => number(&mut params.offset)?,
            "count" => number(&mut params.count)?,
            "byte" => number(&mut params.byte)?,
            "value" => number(&mut params.value)?,
            "md5sig" => flag(&mut params.md5sig)?,
            "header_case" => flag(&mut params.header_case)?,
            "domain_case" => flag(&mut params.domain_case)?,
            "remove_space" => flag(&mut params.remove_space)?,
            _ => return Err(bad()),
        }
    }
    Ok(Op::build(name, at, params)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Base, HttpMod, Marker};

    fn pos(base: Base, delta: i64) -> Position {
        Position { base, delta }
    }

    #[test]
    fn strategies() {
        let ops = parse_short("tlsrec@host+1, disorder@1;ttl=2,split@-1").unwrap();
        assert_eq!(
            ops,
            vec![
                Op::Tlsrec {
                    at: pos(Base::Marker(Marker::Host), 1)
                },
                Op::Disorder {
                    at: pos(Base::Abs(1), 0),
                    ttl: 2
                },
                Op::Split {
                    at: pos(Base::Abs(-1), 0)
                },
            ]
        );
        let back: Vec<String> = ops.iter().map(ToString::to_string).collect();
        assert_eq!(back.join(","), "tlsrec@host+1,disorder@1;ttl=2,split@-1");
    }

    /// Each strategy prints back exactly as written.
    #[test]
    fn display_round_trips() {
        for s in [
            "oob@host+1",
            "oob@host+1;byte=98",
            "disoob@3;ttl=2;byte=0",
            "tlsminor;value=1",
            "http-mod;header_case",
            "http-mod;header_case;domain_case;remove_space",
            "tlsminor;value=4,tlsrec@sniext+1,split@host+2",
        ] {
            let ops = parse_short(s).unwrap();
            let back: Vec<String> = ops.iter().map(ToString::to_string).collect();
            assert_eq!(back.join(","), s);
        }
        assert_eq!(
            parse_short("oob@1;byte=0x61"),
            Ok(vec![Op::Oob {
                at: pos(Base::Abs(1), 0),
                byte: b'a'
            }])
        );
        assert_eq!(
            parse_short("http-mod;remove_space;domain_case"),
            Ok(vec![Op::HttpMod(HttpMod {
                header_case: false,
                domain_case: true,
                remove_space: true
            })])
        );
    }

    #[test]
    fn repeat() {
        let ops = parse_short("split@host+1:3:5").unwrap();
        let back: Vec<String> = ops.iter().map(ToString::to_string).collect();
        assert_eq!(back.join(","), "split@host+1,split@host+6,split@host+11");
        assert_eq!(
            parse_short("disorder@1:2:1;ttl=3"),
            Ok(vec![
                Op::Disorder {
                    at: pos(Base::Abs(1), 0),
                    ttl: 3
                },
                Op::Disorder {
                    at: pos(Base::Abs(1), 1),
                    ttl: 3
                },
            ])
        );
        for s in ["split@1:3", "split@1:3:5:7", "split@1:x:5", "split@1::5"] {
            assert!(
                matches!(parse_short(s), Err(ShortFormError::BadRepeat(_))),
                "{s}"
            );
        }
        assert!(matches!(
            parse_short("split@1:0:5"),
            Err(ShortFormError::Op(OpError::BadValue { .. }))
        ));
    }

    #[test]
    fn errors() {
        assert_eq!(parse_short(""), Err(ShortFormError::Empty));
        assert_eq!(parse_short("  "), Err(ShortFormError::Empty));
        assert_eq!(
            parse_short("seqovl@1"),
            Err(ShortFormError::Op(OpError::UnknownOp("seqovl".into())))
        );
        assert_eq!(
            parse_short("split"),
            Err(ShortFormError::Op(OpError::MissingPosition("split")))
        );
        assert_eq!(
            parse_short("split@"),
            Err(ShortFormError::Op(OpError::MissingPosition("split")))
        );
        assert_eq!(
            parse_short("tlsminor@1;value=1"),
            Err(ShortFormError::Op(OpError::PositionNotAllowed("tlsminor")))
        );
        assert!(matches!(
            parse_short("split@host;ttl=1"),
            Err(ShortFormError::Op(OpError::ParamNotAllowed { .. }))
        ));
        for s in ["disorder@1;ttl=0", "disorder@1;ttl=256"] {
            assert!(
                matches!(
                    parse_short(s),
                    Err(ShortFormError::Op(OpError::BadValue { .. }))
                ),
                "{s}"
            );
        }
        for s in [
            "disorder@1;ttl",
            "disorder@1;ttl=x",
            "disorder@1;ttl=1;ttl=2",
            "http-mod;header_case=1",
            "http-mod;header_case;header_case",
            "split@1;repeat=2",
            "split@1;nope",
        ] {
            assert!(
                matches!(parse_short(s), Err(ShortFormError::BadParameter(..))),
                "{s}"
            );
        }
        assert!(matches!(
            parse_short("split@host+1,"),
            Err(ShortFormError::Op(OpError::UnknownOp(..)))
        ));
        assert_eq!(
            parse_short("split@host+1,"),
            Err(ShortFormError::Op(OpError::UnknownOp(String::new())))
        );
        assert!(matches!(
            parse_short("split@1,disorder@1"),
            Err(ShortFormError::Strategy(
                StrategyError::DuplicatePosition { .. }
            ))
        ));
        assert!(matches!(
            parse_short("oob@1,oob@2"),
            Err(ShortFormError::Strategy(StrategyError::SecondOob { .. }))
        ));
    }
}
