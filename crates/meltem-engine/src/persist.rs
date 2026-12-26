//! The persisted cache: the working strategies of the result cache as a JSON
//! file, so a restart does not forget them. Only "this strategy worked" is
//! kept, with the success and failure counts; incompatibility marks and the
//! plain state are short-lived and stay in memory.
//!
//! ```json
//! {"format": "meltem-cache", "schema": 1, "entries": [
//! {"name": "example.org", "ip": "192.0.2.1", "port": 443,
//!  "strategy": "split-host", "ops": "split@host+1",
//!  "expires": "2026-12-19T03:04:05.000Z", "ok": 3, "fail": 1}],
//! "tunnels": [
//! {"host": "blocked.example", "port": 443, "profile": "web",
//!  "expires": "2026-12-19T09:04:05.000Z"}]}
//! ```
//!
//! `format` marks the file as meltem's: a file without it is someone
//! else's and is never replaced ([`Unreadable::Foreign`]); a marked file
//! that cannot be used is. `name` is empty for the unnamed `(-, IP, port)`
//! entry. Entries are written newest first, one per line. `tunnels` holds
//! the tunnel records ([`crate::handoff`]); a file without it (an older
//! one) has none. Pure: the binary reads and writes the file, and both
//! clocks are parameters.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache::{Counts, Key};
use crate::handoff::SavedHandoff;

/// The file's format version.
pub const SCHEMA: u64 = 1;

/// The value of the top-level `format` key that marks a cache file.
pub const FORMAT: &str = "meltem-cache";

/// One target's working strategy, as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub key: Key,
    /// The strategy's name in the chain.
    pub strategy: String,
    /// The short form of its operations when it was saved: a strategy
    /// whose definition changed since is not restored.
    pub ops: String,
    /// When the entry expires, by the wall clock.
    pub expires: SystemTime,
    pub counts: Counts,
}

/// Why a whole file is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// Not JSON, not an object, or without the [`FORMAT`] marker: not a
    /// cache file, so not ours to replace.
    Foreign,
    /// A cache file of another schema than [`SCHEMA`] (or of none).
    Schema,
    /// A cache file without an `entries` list.
    Entries,
}

impl Unreadable {
    pub fn name(self) -> &'static str {
        match self {
            Unreadable::Foreign => "not a meltem cache file",
            Unreadable::Schema => "unknown schema",
            Unreadable::Entries => "no entries list",
        }
    }

    /// Whether the file is meltem's own, and may be replaced.
    pub fn is_ours(self) -> bool {
        self != Unreadable::Foreign
    }
}

/// Why one entry of a file is not restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// It has expired.
    Expired,
    /// It expires later than the working lifetime allows: the clock jumped
    /// (or the lifetime was shortened).
    Future,
    /// Its strategy is in no configured chain.
    Unknown,
    /// Its strategy's operations are not what they were.
    Changed,
    /// A field is missing or wrong, or the key came before.
    Malformed,
}

impl Skip {
    pub const ALL: [Skip; 5] = [
        Skip::Expired,
        Skip::Future,
        Skip::Unknown,
        Skip::Changed,
        Skip::Malformed,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Skip::Expired => "expired",
            Skip::Future => "future",
            Skip::Unknown => "unknown",
            Skip::Changed => "changed",
            Skip::Malformed => "malformed",
        }
    }
}

/// What a file gave.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    /// The entries to restore, newest first.
    pub entries: Vec<Saved>,
    /// The entries left out: their place in the file and why.
    pub skipped: Vec<(usize, Skip)>,
}

impl Loaded {
    /// How many entries were left out for `why`.
    pub fn count(&self, why: Skip) -> usize {
        self.skipped.iter().filter(|(_, s)| *s == why).count()
    }
}

/// One entry as JSON.
#[derive(Serialize, Deserialize)]
struct Record {
    name: String,
    ip: IpAddr,
    port: u16,
    strategy: String,
    ops: String,
    expires: String,
    ok: u64,
    fail: u64,
}

/// The file's text for `entries` (newest first).
pub fn encode(entries: &[Saved], tunnels: &[SavedHandoff]) -> String {
    let records: Vec<Record> = entries
        .iter()
        .map(|s| Record {
            name: s.key.name.clone().unwrap_or_default(),
            ip: s.key.ip,
            port: s.key.port,
            strategy: s.strategy.clone(),
            ops: s.ops.clone(),
            expires: utc(s.expires),
            ok: s.counts.successes,
            fail: s.counts.failures,
        })
        .collect();
    // One entry per line: compact, and still readable. Strings, numbers
    // and addresses only: serializing cannot fail.
    let lines: Vec<String> = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap_or_default())
        .collect();
    let tunnels: Vec<String> = tunnels
        .iter()
        .map(|t| {
            serde_json::to_string(&TunnelRecord {
                host: t.host.clone(),
                port: t.port,
                profile: t.profile.clone(),
                expires: utc(t.expires),
            })
            .unwrap_or_default()
        })
        .collect();
    let list = |lines: Vec<String>| match lines.is_empty() {
        true => "[]".to_owned(),
        false => format!("[\n{}\n]", lines.join(",\n")),
    };
    let entries = list(lines);
    let mut text = format!("{{\"format\":\"{FORMAT}\",\"schema\":{SCHEMA},\"entries\":{entries}");
    if !tunnels.is_empty() {
        text.push_str(",\n\"tunnels\":");
        text.push_str(&list(tunnels));
    }
    text.push_str("}\n");
    text
}

/// A tunnel record in the file.
#[derive(Debug, Serialize, Deserialize)]
struct TunnelRecord {
    host: String,
    port: u16,
    profile: String,
    expires: String,
}

/// The tunnel records of a file's `text` that still hold at `wall_now` and
/// whose profile `known` takes. None from a file that is not a cache file,
/// or without the list: [`decode`] says what is wrong with it.
pub fn decode_tunnels(
    text: &str,
    wall_now: SystemTime,
    known: impl Fn(&str) -> bool,
) -> Vec<SavedHandoff> {
    let Ok(Value::Object(top)) = serde_json::from_str(text) else {
        return Vec::new();
    };
    let ours = top.get("format").and_then(Value::as_str) == Some(FORMAT)
        && top.get("schema").and_then(Value::as_u64) == Some(SCHEMA);
    let Some(Value::Array(list)) = top.get("tunnels").filter(|_| ours) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|value| {
            let r = TunnelRecord::deserialize(value).ok()?;
            let expires = parse_utc(&r.expires).filter(|t| *t > wall_now)?;
            (!r.host.is_empty() && r.port != 0 && known(&r.profile)).then_some(SavedHandoff {
                host: r.host,
                port: r.port,
                profile: r.profile,
                expires,
            })
        })
        .collect()
}

/// The entries of a file's `text` that may be restored at `wall_now`.
/// `working` is the working strategies' lifetime; `ops_of` gives the
/// short form of a configured strategy's operations by its name (`None`:
/// in no chain).
pub fn decode(
    text: &str,
    wall_now: SystemTime,
    working: Duration,
    ops_of: impl Fn(&str) -> Option<String>,
) -> Result<Loaded, Unreadable> {
    let top: Value = serde_json::from_str(text).map_err(|_| Unreadable::Foreign)?;
    let Value::Object(top) = top else {
        return Err(Unreadable::Foreign);
    };
    if top.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(Unreadable::Foreign);
    }
    if top.get("schema").and_then(Value::as_u64) != Some(SCHEMA) {
        return Err(Unreadable::Schema);
    }
    let Some(Value::Array(list)) = top.get("entries") else {
        return Err(Unreadable::Entries);
    };
    let mut loaded = Loaded::default();
    for (i, value) in list.iter().enumerate() {
        match entry(value, wall_now, working, &ops_of, &loaded.entries) {
            Ok(saved) => loaded.entries.push(saved),
            Err(why) => loaded.skipped.push((i, why)),
        }
    }
    Ok(loaded)
}

/// One entry of the file, checked.
fn entry(
    value: &Value,
    wall_now: SystemTime,
    working: Duration,
    ops_of: &impl Fn(&str) -> Option<String>,
    before: &[Saved],
) -> Result<Saved, Skip> {
    let r = Record::deserialize(value).map_err(|_| Skip::Malformed)?;
    let expires = parse_utc(&r.expires).ok_or(Skip::Malformed)?;
    if r.port == 0 || r.strategy.is_empty() {
        return Err(Skip::Malformed);
    }
    let key = Key {
        name: Some(r.name).filter(|n| !n.is_empty()),
        ip: r.ip,
        port: r.port,
    };
    match expires.duration_since(wall_now) {
        Err(_) => return Err(Skip::Expired),
        Ok(left) if left.is_zero() => return Err(Skip::Expired),
        Ok(left) if left > working => return Err(Skip::Future),
        Ok(_) => {}
    }
    match ops_of(&r.strategy) {
        None => return Err(Skip::Unknown),
        Some(ops) if ops != r.ops => return Err(Skip::Changed),
        Some(_) => {}
    }
    if before.iter().any(|s| s.key == key) {
        return Err(Skip::Malformed);
    }
    Ok(Saved {
        key,
        strategy: r.strategy,
        ops: r.ops,
        expires,
        counts: Counts {
            successes: r.ok,
            failures: r.fail,
        },
    })
}

/// `t` in UTC with milliseconds: `2026-12-18T19:04:11.123Z` (RFC 3339).
/// A time before 1970 is written as the epoch.
pub fn utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// The time [`utc`] writes: `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, from 1970
/// on. Other offsets than `Z` are not read.
pub fn parse_utc(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    let num = |from: usize, len: usize| -> Option<u64> {
        let part = b.get(from..from + len)?;
        part.iter().all(u8::is_ascii_digit).then_some(())?;
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let sep = |at: usize, c: u8| b.get(at) == Some(&c);
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hh, mm, ss) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let rest = &s[19..];
    let (fraction, zone) = match rest.strip_prefix('.') {
        Some(r) => {
            let digits = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
            (&r[..digits], &r[digits..])
        }
        None => ("", rest),
    };
    if zone != "Z" || fraction.len() > 9 || (rest.starts_with('.') && fraction.is_empty()) {
        return None;
    }
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59
    {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // A day past the month's end (February 30) comes back as another date.
    if civil_from_days(days) != (y, m, d) {
        return None;
    }
    let nanos = if fraction.is_empty() {
        0
    } else {
        let n: u32 = fraction.parse().ok()?;
        n * 10u32.pow(9 - fraction.len() as u32)
    };
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hh * 3600 + mm * 60 + ss)?;
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

/// The proleptic Gregorian date of a day count from 1970-01-01 (Howard
/// Hinnant's `civil_from_days`, for days on or after the epoch).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// The day count from 1970-01-01 of a date in 1970 or later (Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{Cache, Ttls};
    use std::time::Instant;

    const NAMES: &[&str] = &["plain", "split", "tlsrec"];

    fn ops_of(name: &str) -> Option<String> {
        match name {
            "plain" => Some("none".to_owned()),
            "split" => Some("split@host+1".to_owned()),
            "tlsrec" => Some("tlsrec@host+1".to_owned()),
            _ => None,
        }
    }

    fn key(name: &str) -> Key {
        Key {
            name: Some(name.to_owned()),
            ip: IpAddr::from([192, 0, 2, 1]),
            port: 443,
        }
    }

    fn unnamed() -> Key {
        Key {
            name: None,
            ..key("a")
        }
    }

    /// A wall clock reading at a whole millisecond (the file keeps
    /// milliseconds).
    fn wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(1_798_070_400_123)
    }

    const HOUR: Duration = Duration::from_secs(3600);

    fn decode_now(text: &str, at: SystemTime) -> Loaded {
        decode(text, at, Ttls::default().working, ops_of).unwrap()
    }

    #[test]
    fn a_cache_survives_a_round_trip_through_the_file() {
        let ttls = Ttls::default();
        let (t, w) = (Instant::now(), wall());
        let mut c = Cache::new(100, ttls);
        c.failure(&key("a"), t);
        c.success(&key("a"), Some("split"), t);
        c.success(&key("b"), Some("tlsrec"), t + HOUR);
        let saved = c.snapshot(t + HOUR, w, ops_of);
        // b and its unnamed copy, then a; the copy holds b's strategy.
        let keys: Vec<&Key> = saved.iter().map(|s| &s.key).collect();
        assert_eq!(keys, [&key("b"), &unnamed(), &key("a")]);
        assert_eq!(saved[1].strategy, "tlsrec");
        assert_eq!(saved[1].ops, "tlsrec@host+1");
        assert_eq!(saved[1].expires, w + ttls.working);
        assert_eq!(saved[2].expires, w + ttls.working - HOUR);
        let counts = Counts {
            successes: 1,
            failures: 1,
        };
        assert_eq!(saved[2].counts, counts);

        let text = encode(&saved, &[]);
        let loaded = decode_now(&text, w);
        assert!(loaded.skipped.is_empty());
        assert_eq!(loaded.entries, saved);
        assert!(text.starts_with(
            r#"{"format":"meltem-cache","schema":1,"entries":[
"#
        ));
        assert!(text.contains(r#""name":"""#), "{text}");
        assert_eq!(text.lines().count(), 5, "{text}");
        assert!(text.contains(r#""expires":"2026-12-24T06:00:00.123Z""#));

        // Restored on another clock: the same lifetimes left, the same
        // hints, counts and order.
        let (t2, w2) = (Instant::now() + HOUR, w + Duration::from_secs(60));
        let mut back = Cache::new(100, ttls);
        back.restore(&loaded.entries, w2, t2);
        assert_eq!(back.len(), 3);
        assert_eq!(back.counts(&key("a")), counts);
        assert_eq!(back.hint(&unnamed(), NAMES, t2).working, Some(2));
        let left = ttls.working - HOUR - Duration::from_secs(60);
        let a_ends = t2 + left;
        assert_eq!(
            back.hint(&key("a"), NAMES, a_ends - Duration::from_millis(1))
                .working,
            Some(1)
        );
        assert_eq!(back.hint(&key("a"), NAMES, a_ends).working, None);
        // Restoring wrote nothing new; the restored cache saves the same.
        let mut again = Cache::new(100, ttls);
        again.restore(&loaded.entries, w, t);
        assert_eq!(again.changes(), 0);
        assert_eq!(again.snapshot(t, w, ops_of), saved);
    }

    #[test]
    fn only_working_strategies_are_saved() {
        let (t, w) = (Instant::now(), wall());
        let mut c = Cache::new(100, Ttls::default());
        // Counts, a blocked plain state, an incompatible strategy, a plain
        // success: no working strategy, nothing saved.
        c.failure(&key("a"), t);
        c.learn(
            &key("b"),
            NAMES,
            &crate::Learned {
                plain: Some(crate::PlainState::Blocked),
                incompatible: vec![1],
                ..crate::Learned::default()
            },
            t,
        );
        c.success(&key("c"), None, t);
        assert!(c.snapshot(t, w, ops_of).is_empty());
        // An expired one is not saved, nor one no longer configured (its
        // unnamed copy is d's now).
        c.success(&key("e"), Some("gone"), t);
        c.success(&key("d"), Some("split"), t);
        let saved = c.snapshot(t, w, ops_of);
        assert_eq!(saved.len(), 2);
        assert!(saved.iter().all(|s| s.strategy == "split"));
        let later = t + Ttls::default().working;
        assert!(c.snapshot(later, w, ops_of).is_empty());
    }

    #[test]
    fn the_file_holds_the_newest_entries_up_to_the_cache_size() {
        let (t, w) = (Instant::now(), wall());
        let at = |port| Key { port, ..unnamed() };
        let mut c = Cache::new(3, Ttls::default());
        for port in 1..=5 {
            c.success(&at(port), Some("split"), t);
        }
        // Reading 3 makes it the newest.
        c.hint(&at(3), NAMES, t);
        let ports = |s: &[Saved]| s.iter().map(|s| s.key.port).collect::<Vec<_>>();
        let saved = c.snapshot(t, w, ops_of);
        assert_eq!(ports(&saved), [3, 5, 4]);

        // A file with more than the cache holds (it was made smaller):
        // the newest are kept, in their order.
        let five: Vec<Saved> = (1..=5)
            .rev()
            .map(|port| Saved {
                key: at(port),
                strategy: "split".to_owned(),
                ops: "split@host+1".to_owned(),
                expires: w + HOUR,
                counts: Counts::default(),
            })
            .collect();
        let mut small = Cache::new(3, Ttls::default());
        small.restore(&five, w, t);
        assert_eq!(small.len(), 3);
        assert_eq!(ports(&small.snapshot(t, w, ops_of)), [5, 4, 3]);
    }

    /// A file of `entries`.
    fn file_with(entries: &[Value]) -> String {
        serde_json::json!({ "format": "meltem-cache", "schema": 1, "entries": entries }).to_string()
    }

    fn good() -> Value {
        serde_json::json!({
            "name": "a", "ip": "192.0.2.1", "port": 443, "strategy": "split",
            "ops": "split@host+1", "expires": utc(wall() + HOUR), "ok": 2, "fail": 0
        })
    }

    /// [`good`] with `field` replaced by `value`.
    fn with(field: &str, value: Value) -> Value {
        let mut v = good();
        v[field] = value;
        v
    }

    #[test]
    fn entries_that_cannot_be_trusted_are_skipped() {
        let w = wall();
        let ttl = Ttls::default().working;
        // The same name on another port, at the lifetime's edge.
        let mut edge = with("port", 80.into());
        edge["expires"] = utc(w + ttl).into();
        let mut no_ops = good();
        no_ops.as_object_mut().unwrap().remove("ops");
        let list = [
            good(),
            // 1: expired, at the second it expires and before.
            with("expires", utc(w).into()),
            with("expires", utc(w - HOUR).into()),
            // 3: further ahead than the working lifetime: the clock jumped.
            with("expires", utc(w + ttl + Duration::from_secs(1)).into()),
            // 4: a strategy in no chain, one whose operations changed.
            with("strategy", "gone".into()),
            with("ops", "split@host+2".into()),
            // 6: malformed: the key again, a missing field, a wrong type,
            // a bad address, port 0, a bad time, an empty strategy, not an
            // object.
            good(),
            no_ops,
            with("port", "443".into()),
            with("ip", "192.0.2.300".into()),
            with("port", 0.into()),
            with("expires", "2026-02-30T00:00:00Z".into()),
            with("strategy", "".into()),
            Value::from(7),
            edge,
        ];
        let loaded = decode_now(&file_with(&list), w);
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].key, key("a"));
        assert_eq!(loaded.entries[1].key.port, 80);
        assert_eq!(
            loaded.entries[0].counts,
            Counts {
                successes: 2,
                failures: 0
            }
        );
        use Skip::*;
        let want = [
            (1, Expired),
            (2, Expired),
            (3, Future),
            (4, Unknown),
            (5, Changed),
            (6, Malformed),
            (7, Malformed),
            (8, Malformed),
            (9, Malformed),
            (10, Malformed),
            (11, Malformed),
            (12, Malformed),
            (13, Malformed),
        ];
        assert_eq!(loaded.skipped, want);
        assert_eq!(loaded.count(Malformed), 8);
        assert_eq!(loaded.count(Expired), 2);
    }

    #[test]
    fn the_unnamed_entry_is_an_empty_name() {
        let w = wall();
        let loaded = decode_now(&file_with(&[with("name", "".into())]), w);
        assert_eq!(loaded.entries[0].key, unnamed());
        assert!(encode(&loaded.entries, &[]).contains(r#""name":"""#));
        // Restored as it is: no named entry, no second copy.
        let t = Instant::now();
        let mut c = Cache::new(10, Ttls::default());
        c.restore(&loaded.entries, w, t);
        assert_eq!(c.len(), 1);
        assert_eq!(c.hint(&unnamed(), NAMES, t).working, Some(1));
        assert_eq!(c.hint(&key("a"), NAMES, t).working, None);
        // Its counts end with its strategy: a count after that starts anew.
        assert_eq!(c.counts(&unnamed()).successes, 2);
        c.failure(&key("b"), t + HOUR);
        assert_eq!(
            c.counts(&unnamed()),
            Counts {
                successes: 0,
                failures: 1
            }
        );
    }

    #[test]
    fn a_file_of_another_kind_is_not_read() {
        let w = wall();
        let ttl = Ttls::default().working;
        let read = |text: &str| decode(text, w, ttl, ops_of);
        // Someone else's: never replaced.
        for foreign in [
            "not json",
            "",
            "schema = 1\n[engine]\n",
            "[]",
            "7",
            r#"{"schema": 1, "entries": []}"#,
            r#"{"format": "other", "schema": 1, "entries": []}"#,
            r#"{"format": 1, "schema": 1, "entries": []}"#,
        ] {
            assert_eq!(read(foreign), Err(Unreadable::Foreign), "{foreign}");
            assert!(!Unreadable::Foreign.is_ours());
        }
        // Ours, but not usable: replaced on the next save.
        let ours = |rest: &str| read(&format!(r#"{{"format": "meltem-cache"{rest}}}"#));
        assert_eq!(ours(r#", "entries": []"#), Err(Unreadable::Schema));
        assert_eq!(
            ours(r#", "schema": 2, "entries": []"#),
            Err(Unreadable::Schema)
        );
        assert_eq!(
            ours(r#", "schema": "1", "entries": []"#),
            Err(Unreadable::Schema)
        );
        assert_eq!(ours(r#", "schema": 1"#), Err(Unreadable::Entries));
        assert_eq!(
            ours(r#", "schema": 1, "entries": {}"#),
            Err(Unreadable::Entries)
        );
        assert!(Unreadable::Schema.is_ours() && Unreadable::Entries.is_ours());
        assert_eq!(
            ours(r#", "schema": 1, "entries": []"#),
            Ok(Loaded::default())
        );
        // What an empty cache writes reads back empty.
        assert_eq!(read(&encode(&[], &[])), Ok(Loaded::default()));
    }

    #[test]
    fn times_are_utc_with_milliseconds() {
        let at = |s: u64, ms: u64| UNIX_EPOCH + Duration::from_secs(s) + Duration::from_millis(ms);
        for (t, text) in [
            (at(0, 0), "1970-01-01T00:00:00.000Z"),
            (at(951_782_400, 7), "2000-02-29T00:00:00.007Z"),
            (at(1_798_155_851, 999), "2026-12-24T23:44:11.999Z"),
            (at(4_107_542_400, 0), "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(utc(t), text);
            assert_eq!(parse_utc(text), Some(t), "{text}");
        }
        assert_eq!(
            parse_utc("2026-12-24T23:44:11Z"),
            Some(at(1_798_155_851, 0))
        );
        assert_eq!(
            parse_utc("2026-12-24T23:44:11.5Z"),
            Some(at(1_798_155_851, 500))
        );
        for bad in [
            "2026-12-24T23:44:11",
            "2026-12-24T23:44:11+00:00",
            "2026-12-24 23:44:11Z",
            "2026-12-24T23:44:11.Z",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-24T24:00:00Z",
            "1969-12-31T23:59:59Z",
            "+026-12-24T23:44:11Z",
            "2026-12-24T23:44:11.1234567890Z",
            "",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn tunnel_records_are_kept_beside_the_entries() {
        let w = wall();
        let saved = |host: &str, profile: &str, left: Duration| SavedHandoff {
            host: host.to_owned(),
            port: 443,
            profile: profile.to_owned(),
            expires: w + left,
        };
        let all = [
            saved("a.example", "web", HOUR),
            saved("b.example", "gone", HOUR),
        ];
        let text = encode(&[], &all);
        // An older meltem reads the entries and ignores the rest.
        assert!(decode_now(&text, w).entries.is_empty());
        let back = decode_tunnels(&text, w, |p| p == "web");
        assert_eq!(back, all[..1]);
        assert!(decode_tunnels(&text, w + HOUR, |_| true).is_empty());
        // Without records the file is as before, and has none.
        assert!(!encode(&[], &[]).contains("tunnels"));
        for text in [
            "",
            "[]",
            "{}",
            &encode(&[], &[]),
            &text.replace("meltem-cache", "x"),
        ] {
            assert!(decode_tunnels(text, w, |_| true).is_empty(), "{text}");
        }
        // A malformed record is left out, the others stay.
        let broken = text.replacen("\"port\":443", "\"port\":0", 1);
        assert_eq!(decode_tunnels(&broken, w, |_| true), all[1..]);
    }
}
