//! What `meltem diagnose` and `meltem search` conclude from their probes.
//! Pure: the binary connects, sends and reads; this module only judges what
//! came back.

use std::time::Duration;

use crate::Event;

/// Server bytes after which a fetch counts as working, as at run time
/// (the success criterion of otomatik-motor.md).
pub const SUCCESS_BYTES: u64 = 4096;

/// Server bytes the volume step wants to see on one connection.
pub const VOLUME_BYTES: u64 = 32 * 1024;

/// How a whole fetch ended: the first answer, the TLS handshake, then an
/// HTTP response read up to a number of bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetch {
    /// The connection or the first answer failed: `connect_error`, `rst`,
    /// `no_response`, `early_fin`, `tls_alert(N)` or `http_block(N)`, told
    /// as the engine tells them at run time.
    Refused(Event),
    /// The server's certificate did not verify: an interception, or a
    /// missing trust root.
    Certificate(String),
    /// The TLS handshake failed after the first answer.
    Handshake(String),
    /// A response. `status` is `None` when no status line arrived; `bytes`
    /// counts every server byte (handshake included, as the relay counts).
    Response {
        status: Option<u16>,
        bytes: u64,
        end: End,
    },
}

/// How reading a response ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The whole response: the body reached the end its header tells, or
    /// the server closed the connection of one that tells none.
    Complete,
    /// The wanted bytes arrived; the read stopped there.
    Enough,
    /// No byte for the stall time while more was expected.
    Stalled,
    /// A reset, a TLS error, or a close before the end the header tells.
    Cut,
}

impl End {
    pub fn name(self) -> &'static str {
        match self {
            End::Complete => "complete",
            End::Enough => "enough",
            End::Stalled => "stalled",
            End::Cut => "cut",
        }
    }
}

impl Fetch {
    /// The fetch got through: a status line that is not a block page, and
    /// either the whole response or [`SUCCESS_BYTES`] from the server.
    /// Stricter than the run-time criterion, which cannot see a status line
    /// inside TLS.
    pub fn works(&self) -> bool {
        match *self {
            Fetch::Response {
                status: Some(status),
                bytes,
                end,
            } => {
                status != 451
                    && (matches!(end, End::Complete | End::Enough) || bytes >= SUCCESS_BYTES)
            }
            _ => false,
        }
    }

    /// The path, not the server, may have refused: what a censor does
    /// (a reset, a silent drop, a close, a block page, a cut response).
    pub fn blocked(&self) -> bool {
        match *self {
            Fetch::Refused(e) => refusal(e),
            Fetch::Response { status, end, .. } => {
                status == Some(451) || (status.is_none() && matches!(end, End::Stalled | End::Cut))
            }
            Fetch::Certificate(_) | Fetch::Handshake(_) => false,
        }
    }
}

/// An event a censor causes: the connection never gets an answer.
pub fn refusal(e: Event) -> bool {
    matches!(
        e,
        Event::RstBeforeData | Event::NoResponse | Event::EarlyFin | Event::HttpBlock(_)
    )
}

/// The server answered a hello (a handshake record or an alert): the
/// path let it through.
pub fn reached(e: Event) -> bool {
    matches!(e, Event::Answered | Event::TlsAlert(_))
}

/// What blocks the target, judged from the probe with a harmless name
/// (`control`, a hello-only probe to the same address) and the plain fetch
/// of the target name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The target opens without a trick.
    Open,
    /// No TCP connection: an IP-level block, or the server is down.
    NoTcp,
    /// The harmless name fails as well (by this event): the block is not
    /// about the name (IP or port level).
    NotName(Event),
    /// The harmless name gets through and the target name does not: a
    /// block on the name (SNI or `Host`), by this event.
    Name(Event),
    /// The connection was cut after the first answer, before a status
    /// line.
    CutAfterHandshake,
    /// The response stopped after its status line, before
    /// [`SUCCESS_BYTES`] or its end: a volume rule, or a slow server.
    Stopped,
    /// The server itself answered 451.
    ServerBlockPage,
    /// The certificate did not verify: an interception, or a missing trust
    /// root (`--cacert`).
    Certificate,
    /// The server refused the plain hello with an alert while the harmless
    /// name got through, or the handshake failed: a server problem, or a
    /// censor that answers with an alert.
    Server,
}

impl Verdict {
    /// One line for the report.
    pub fn text(&self) -> String {
        match self {
            Verdict::Open => "open: the plain fetch works".to_owned(),
            Verdict::NoTcp => "no TCP connection: IP-level block or server down".to_owned(),
            Verdict::NotName(e) => {
                format!("not name-based: the harmless name fails too ({e}); IP or port block")
            }
            Verdict::Name(e) => format!("name-based block (SNI or Host): {}", how(*e)),
            Verdict::CutAfterHandshake => {
                "the connection is cut after the first answer, before a status line".to_owned()
            }
            Verdict::Stopped => {
                "the response stops early: a volume rule, or a slow server".to_owned()
            }
            Verdict::ServerBlockPage => "the server itself answers 451".to_owned(),
            Verdict::Certificate => {
                "the certificate does not verify: interception, or a missing --cacert".to_owned()
            }
            Verdict::Server => {
                "the server refuses the plain hello or the handshake fails".to_owned()
            }
        }
    }

    /// A short machine name for `--json`.
    pub fn name(&self) -> &'static str {
        match self {
            Verdict::Open => "open",
            Verdict::NoTcp => "no_tcp",
            Verdict::NotName(_) => "not_name_based",
            Verdict::Name(_) => "name_based",
            Verdict::CutAfterHandshake => "cut_after_handshake",
            Verdict::Stopped => "stopped",
            Verdict::ServerBlockPage => "server_block_page",
            Verdict::Certificate => "certificate",
            Verdict::Server => "server",
        }
    }
}

/// How a censor answered, in words.
fn how(e: Event) -> String {
    match e {
        Event::RstBeforeData => "reset injection".to_owned(),
        Event::NoResponse => "silent drop".to_owned(),
        Event::EarlyFin => "the connection is closed".to_owned(),
        Event::HttpBlock(s) => format!("block page ({s})"),
        e => e.to_string(),
    }
}

/// The verdict from the harmless-name probe and the plain fetch.
pub fn verdict(control: Event, plain: &Fetch) -> Verdict {
    if plain.works() {
        return Verdict::Open;
    }
    if control == Event::ConnectError || *plain == Fetch::Refused(Event::ConnectError) {
        return Verdict::NoTcp;
    }
    if !reached(control) {
        return Verdict::NotName(control);
    }
    match plain {
        Fetch::Refused(e) if refusal(*e) => Verdict::Name(*e),
        Fetch::Refused(_) | Fetch::Handshake(_) => Verdict::Server,
        Fetch::Certificate(_) => Verdict::Certificate,
        Fetch::Response {
            status: Some(451), ..
        } => Verdict::ServerBlockPage,
        Fetch::Response { status: None, .. } => Verdict::CutAfterHandshake,
        // A status line, but neither the whole response nor enough bytes.
        Fetch::Response { .. } => Verdict::Stopped,
    }
}

/// What the volume step saw on the plain fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volume {
    /// The plain fetch did not get far enough to tell.
    NotMeasured,
    /// [`VOLUME_BYTES`] or more arrived: no volume rule up to there.
    Clear(u64),
    /// The whole response was smaller than [`VOLUME_BYTES`]: not measured.
    Small(u64),
    /// The response stopped (stalled or cut) after this many bytes, before
    /// [`VOLUME_BYTES`]: a volume rule is likely.
    Frozen(u64),
}

impl Volume {
    pub fn text(self) -> String {
        match self {
            Volume::NotMeasured => "not measured: the plain fetch did not get through".to_owned(),
            Volume::Clear(n) => format!("no volume rule up to {n} bytes"),
            Volume::Small(n) => {
                format!("not measured: the whole response is {n} bytes; give --path a larger file")
            }
            Volume::Frozen(n) => format!("the response froze after {n} bytes: volume rule likely"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Volume::NotMeasured => "not_measured",
            Volume::Clear(_) => "clear",
            Volume::Small(_) => "small",
            Volume::Frozen(_) => "frozen",
        }
    }
}

/// The volume step's result from the plain fetch.
pub fn volume(plain: &Fetch) -> Volume {
    match *plain {
        Fetch::Response { bytes, .. } if bytes >= VOLUME_BYTES => Volume::Clear(bytes),
        Fetch::Response {
            status: Some(_),
            bytes,
            end: End::Complete,
        } => Volume::Small(bytes),
        Fetch::Response {
            status: Some(_),
            bytes,
            end: End::Stalled | End::Cut,
        } => Volume::Frozen(bytes),
        _ => Volume::NotMeasured,
    }
}

/// Whether the server takes a trick: sent with the harmless name, the
/// trick gets the same kind of answer as the plain hello did (`baseline`).
/// `None` when the baseline itself did not reach the server.
pub fn tolerated(baseline: Event, trick: Event) -> Option<bool> {
    reached(baseline).then_some(trick == baseline)
}

/// How long a block outlived the probe that triggered it, as the
/// harmless-name probe saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residual {
    /// Nothing was blocked, so nothing to wait for.
    NotChecked,
    /// The harmless name got through right after the block.
    None,
    /// The harmless name was blocked too, and got through after this long.
    Cleared(Duration),
    /// Still blocked after this long, when the wait gave up.
    Lasting(Duration),
}

impl Residual {
    pub fn text(self) -> String {
        match self {
            Residual::NotChecked => "not checked: nothing was blocked".to_owned(),
            Residual::None => {
                "none: the harmless name got through right after the block".to_owned()
            }
            Residual::Cleared(d) => format!(
                "about {} s: the address was blocked for every name after the block",
                d.as_secs()
            ),
            Residual::Lasting(d) => format!("still blocked after {} s (gave up)", d.as_secs()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Residual::NotChecked => "not_checked",
            Residual::None => "none",
            Residual::Cleared(_) => "cleared",
            Residual::Lasting(_) => "lasting",
        }
    }

    /// The seconds the block lasted (or was seen lasting), if any.
    pub fn secs(self) -> Option<u64> {
        match self {
            Residual::Cleared(d) | Residual::Lasting(d) => Some(d.as_secs()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: Option<u16>, bytes: u64, end: End) -> Fetch {
        Fetch::Response { status, bytes, end }
    }

    #[test]
    fn a_fetch_works_with_a_status_and_enough_bytes() {
        assert!(response(Some(200), 900, End::Complete).works());
        assert!(response(Some(301), 300, End::Complete).works());
        assert!(response(Some(200), 40_000, End::Enough).works());
        // A stalled response after the success bytes still worked, as at
        // run time.
        assert!(response(Some(200), SUCCESS_BYTES, End::Stalled).works());
        assert!(!response(Some(200), 3000, End::Stalled).works());
        assert!(!response(Some(200), 3000, End::Cut).works());
        assert!(!response(Some(451), 9000, End::Complete).works());
        assert!(!response(None, 9000, End::Cut).works());
        assert!(!Fetch::Refused(Event::Answered).works());
        assert!(!Fetch::Certificate("x".into()).works());
    }

    #[test]
    fn what_counts_as_blocked() {
        for e in [
            Event::RstBeforeData,
            Event::NoResponse,
            Event::EarlyFin,
            Event::HttpBlock(451),
        ] {
            assert!(Fetch::Refused(e).blocked(), "{e}");
        }
        assert!(!Fetch::Refused(Event::TlsAlert(50)).blocked());
        assert!(!Fetch::Refused(Event::ConnectError).blocked());
        assert!(response(None, 2000, End::Stalled).blocked());
        assert!(response(Some(451), 200, End::Complete).blocked());
        assert!(!response(Some(200), 2000, End::Stalled).blocked());
        assert!(!Fetch::Handshake("x".into()).blocked());
    }

    #[test]
    fn verdicts() {
        let ok = response(Some(200), 9000, End::Complete);
        let rst = Fetch::Refused(Event::RstBeforeData);
        assert_eq!(verdict(Event::Answered, &ok), Verdict::Open);
        assert_eq!(
            verdict(Event::Answered, &rst),
            Verdict::Name(Event::RstBeforeData)
        );
        // A server that answers an unknown name with an alert still shows
        // the path is open for it.
        assert_eq!(
            verdict(Event::TlsAlert(112), &Fetch::Refused(Event::NoResponse)),
            Verdict::Name(Event::NoResponse)
        );
        assert_eq!(
            verdict(Event::NoResponse, &Fetch::Refused(Event::NoResponse)),
            Verdict::NotName(Event::NoResponse)
        );
        assert_eq!(
            verdict(Event::ConnectError, &Fetch::Refused(Event::ConnectError)),
            Verdict::NoTcp
        );
        assert_eq!(
            verdict(Event::Answered, &Fetch::Refused(Event::TlsAlert(40))),
            Verdict::Server
        );
        assert_eq!(
            verdict(Event::Answered, &Fetch::Certificate("x".into())),
            Verdict::Certificate
        );
        assert_eq!(
            verdict(Event::Answered, &response(Some(451), 300, End::Complete)),
            Verdict::ServerBlockPage
        );
        assert_eq!(
            verdict(Event::Answered, &response(None, 3000, End::Cut)),
            Verdict::CutAfterHandshake
        );
        assert_eq!(
            verdict(Event::Answered, &response(Some(200), 1700, End::Stalled)),
            Verdict::Stopped
        );
        // The plain fetch working wins over a failed control.
        assert_eq!(verdict(Event::NoResponse, &ok), Verdict::Open);
    }

    #[test]
    fn volume_from_the_plain_fetch() {
        assert_eq!(
            volume(&response(Some(200), 40_000, End::Enough)),
            Volume::Clear(40_000)
        );
        assert_eq!(
            volume(&response(Some(200), 5000, End::Complete)),
            Volume::Small(5000)
        );
        assert_eq!(
            volume(&response(Some(200), 15_208, End::Stalled)),
            Volume::Frozen(15_208)
        );
        assert_eq!(
            volume(&response(None, 15_208, End::Stalled)),
            Volume::NotMeasured
        );
        assert_eq!(
            volume(&Fetch::Refused(Event::RstBeforeData)),
            Volume::NotMeasured
        );
    }

    #[test]
    fn tolerance_compares_with_the_plain_hello() {
        assert_eq!(tolerated(Event::Answered, Event::Answered), Some(true));
        assert_eq!(tolerated(Event::Answered, Event::TlsAlert(50)), Some(false));
        assert_eq!(
            tolerated(Event::TlsAlert(112), Event::TlsAlert(112)),
            Some(true)
        );
        assert_eq!(
            tolerated(Event::TlsAlert(112), Event::RstBeforeData),
            Some(false)
        );
        assert_eq!(tolerated(Event::NoResponse, Event::Answered), None);
    }
}
