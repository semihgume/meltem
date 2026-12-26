//! `meltem ctl`: what a running `meltem run` answers over its control socket,
//! `$XDG_RUNTIME_DIR/meltem/PID.sock`.
//!
//! The socket is for this user alone: its directory is `0700`, the socket
//! `0600`, and the user id of whoever connects is checked too. Every
//! instance has its own, so two never fight over one. A request is one
//! line, the answer one JSON object; what the answer says is
//! [`crate::proxy`]'s. Without `XDG_RUNTIME_DIR` there is no socket, and
//! the proxy runs as well without.

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;
use tracing::debug;

use crate::out::{out, outln};

/// The longest request line.
const MAX_REQUEST: u64 = 64;
/// The longest answer read: 100 000 cache entries are about 20 MB.
const MAX_ANSWER: u64 = 64 << 20;
/// How long a whole exchange may take, on either side.
const PATIENCE: Duration = Duration::from_secs(5);

/// The directory of the sockets, made if `create`; `None` without
/// `XDG_RUNTIME_DIR`.
fn directory(create: bool) -> Result<Option<PathBuf>> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let Some(base) = base.filter(|p| p.is_absolute()) else {
        return Ok(None);
    };
    let dir = base.join("meltem");
    if create {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
    }
    let meta = match std::fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_dir() || meta.uid() != own_uid()? || meta.mode() & 0o077 != 0 {
        bail!("{} is not a directory of this user alone", dir.display());
    }
    Ok(Some(dir))
}

/// The user id this process connects with.
fn own_uid() -> Result<u32> {
    let (one, _other) = UnixStream::pair()?;
    Ok(one.peer_cred()?.uid())
}

/// The sockets in `dir`, with the process id each is named after.
fn sockets(dir: &Path) -> Vec<(u32, PathBuf)> {
    let mut found: Vec<(u32, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let pid = path.file_name()?.to_str()?.strip_suffix(".sock")?;
            Some((pid.parse().ok()?, path))
        })
        .collect();
    found.sort();
    found
}

/// The control socket of this process; its file goes when it is dropped.
pub struct Socket {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Socket {
    /// `None` without `XDG_RUNTIME_DIR`.
    pub fn bind() -> Result<Option<Socket>> {
        let Some(dir) = directory(true)? else {
            return Ok(None);
        };
        // What a killed instance left: its process is gone.
        for (pid, path) in sockets(&dir) {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                let _ = std::fs::remove_file(path);
            }
        }
        let pid = std::process::id();
        let path = dir.join(format!("{pid}.sock"));
        // No other process has this id: a file of the name is a leftover.
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let listener = UnixListener::bind(&path)?;
        let socket = Socket { listener, path };
        std::fs::set_permissions(&socket.path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Some(socket))
    }

    /// Answer requests, one after the other, for as long as it is polled.
    pub async fn serve(self, answer: impl Fn(&str) -> Value) {
        let Ok(uid) = own_uid() else {
            return;
        };
        loop {
            let stream = match self.listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    debug!(error = %e, "control socket: accept failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            if stream.peer_cred().map(|c| c.uid()).ok() != Some(uid) {
                debug!("control socket: refused another user");
                continue;
            }
            match timeout(PATIENCE, exchange(stream, &answer)).await {
                Ok(Ok(request)) => debug!(request, "control socket"),
                Ok(Err(e)) => debug!(error = %e, "control socket: failed"),
                Err(_) => debug!("control socket: timed out"),
            }
        }
    }
}

/// Read a request, write the answer; returns the request.
async fn exchange(
    mut stream: UnixStream,
    answer: &impl Fn(&str) -> Value,
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let (read, mut write) = stream.split();
    let mut read = read.take(MAX_REQUEST);
    while !line.contains(&b'\n') {
        if read.read_buf(&mut line).await? == 0 {
            break;
        }
    }
    let line = String::from_utf8_lossy(&line);
    let request = line.lines().next().unwrap_or_default().trim().to_owned();
    let mut text = answer(&request).to_string();
    text.push('\n');
    write.write_all(text.as_bytes()).await?;
    write.shutdown().await?;
    Ok(request)
}

#[derive(Debug, Args)]
pub struct CtlArgs {
    /// The process id of the instance to ask; needed only when several run.
    #[arg(long, value_name = "PID")]
    pid: Option<u32>,

    /// Print the answer as JSON.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    request: Request,
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum Request {
    /// What it runs with, and what is open, kept and set aside now.
    Status,
    /// Counts since it was started: connections, attempts per strategy,
    /// decisions, lookups.
    Stats,
    /// What it has learned about the sites.
    #[command(subcommand)]
    Cache(CacheRequest),
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum CacheRequest {
    /// List the strategies that worked and the targets that go to an
    /// upstream, with the sites' names.
    Ls,
    /// Forget all of it, and the DNS answers.
    Flush,
}

impl Request {
    fn line(self) -> &'static str {
        match self {
            Request::Status => "status",
            Request::Stats => "stats",
            Request::Cache(CacheRequest::Ls) => "cache ls",
            Request::Cache(CacheRequest::Flush) => "cache flush",
        }
    }
}

/// `meltem ctl`.
pub fn ctl(args: &CtlArgs) -> Result<()> {
    let answer = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?
        .block_on(ask(args))?;
    if let Some(e) = answer.get("error").and_then(Value::as_str) {
        bail!("the running meltem refused: {e}");
    }
    if args.json {
        outln!("{answer:#}");
    } else {
        out!("{}", text(args.request, &answer));
    }
    Ok(())
}

async fn ask(args: &CtlArgs) -> Result<Value> {
    let none = || anyhow!("no running `meltem run` with a control socket found");
    let dir = directory(false)?.ok_or_else(none)?;
    let mut live = Vec::new();
    for (pid, path) in sockets(&dir) {
        if args.pid.is_none_or(|p| p == pid) {
            // Refused: a leftover of one that was killed.
            if let Ok(stream) = UnixStream::connect(&path).await {
                live.push((pid, stream));
            }
        }
    }
    if live.len() > 1 {
        let pids: Vec<String> = live.iter().map(|(pid, _)| pid.to_string()).collect();
        bail!(
            "several are running: choose one with --pid ({})",
            pids.join(", ")
        );
    }
    let (_, mut stream) = live.pop().ok_or_else(none)?;
    let mut text = Vec::new();
    timeout(PATIENCE, async {
        stream
            .write_all(format!("{}\n", args.request.line()).as_bytes())
            .await?;
        stream.take(MAX_ANSWER).read_to_end(&mut text).await
    })
    .await
    .context("no answer in time")?
    .context("the control socket")?;
    serde_json::from_slice(&text).context("the answer is not JSON")
}

/// A span in the two largest units: `2h 3m`.
fn span(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m {}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d {}h", secs / 86400, secs % 86400 / 3600),
    }
}

/// A count of bytes: `1.4 MB`.
fn bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "kB", "MB", "GB"] {
        if value < 1000.0 {
            return if unit == "B" {
                format!("{n} B")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1000.0;
    }
    format!("{value:.1} TB")
}

/// The value at `path`, for people: a string plainly (escaped if it is not
/// printable: names come from the network), a list with commas.
fn show(v: &Value, path: &str) -> String {
    fn one(v: &Value) -> String {
        match v {
            Value::String(s) => crate::proxy::value(s),
            Value::Null => "-".to_owned(),
            other => other.to_string(),
        }
    }
    match v.pointer(path) {
        Some(Value::Array(list)) if list.is_empty() => "none".to_owned(),
        Some(Value::Array(list)) => list.iter().map(one).collect::<Vec<_>>().join(", "),
        Some(v) => one(v),
        None => "-".to_owned(),
    }
}

fn number(v: &Value, path: &str) -> u64 {
    v.pointer(path).and_then(Value::as_u64).unwrap_or(0)
}

fn list<'a>(v: &'a Value, path: &str) -> impl Iterator<Item = &'a Value> {
    v.pointer(path)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn map<'a>(v: &'a Value, path: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    v.pointer(path)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
}

/// `name count, name count`, the most frequent first.
fn counts(v: &Value, path: &str) -> String {
    let mut all: Vec<(&String, u64)> = map(v, path)
        .map(|(k, n)| (k, n.as_u64().unwrap_or(0)))
        .collect();
    all.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    if all.is_empty() {
        return "none".to_owned();
    }
    let all: Vec<String> = all.iter().map(|(k, n)| format!("{k} {n}")).collect();
    all.join(", ")
}

/// The answer for people.
fn text(request: Request, v: &Value) -> String {
    let mut out = String::new();
    let mut line = |name: &str, value: String| {
        // Writing to a string cannot fail.
        let _ = writeln!(out, "{name:<15}{value}");
    };
    // `name`, or `name (set aside for 20s)`.
    let servers = |path: &str| {
        let all: Vec<String> = list(v, path)
            .map(|s| match s.get("set_aside_s").and_then(Value::as_u64) {
                Some(left) => format!("{} (set aside for {})", show(s, "/name"), span(left)),
                None => show(s, "/name"),
            })
            .collect();
        all.join(", ")
    };
    match request {
        Request::Status => {
            line(
                "meltem",
                format!(
                    "{}, pid {}, up {}",
                    v["version"].as_str().unwrap_or("-"),
                    number(v, "/pid"),
                    span(number(v, "/uptime_s"))
                ),
            );
            line(
                "configuration",
                format!(
                    "read at {}, {} reloads",
                    v.pointer("/config/read_at")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    number(v, "/config/reloads")
                ),
            );
            line(
                "listening on",
                format!("{} ({})", show(v, "/listen"), show(v, "/protocols")),
            );
            line(
                "connections",
                format!(
                    "{} open, at most {}",
                    number(v, "/connections/open"),
                    number(v, "/connections/max")
                ),
            );
            if v.pointer("/udp/enabled").and_then(Value::as_bool) == Some(true) {
                line(
                    "udp relays",
                    format!(
                        "{} open, at most {}",
                        number(v, "/udp/open"),
                        number(v, "/udp/max")
                    ),
                );
            }
            line("profiles", show(v, "/profiles"));
            line(
                "names",
                match servers("/dns") {
                    s if s.is_empty() => "the system resolver".to_owned(),
                    s => s,
                },
            );
            let upstreams = servers("/upstreams");
            if !upstreams.is_empty() {
                line("upstreams", upstreams);
            }
            line(
                "learned",
                format!(
                    "{} strategies, {} tunnel records, {} DNS answers",
                    number(v, "/learned/strategies"),
                    number(v, "/learned/tunnels"),
                    number(v, "/learned/dns_answers")
                ),
            );
            line(
                "self-test",
                match v.pointer("/selftest/ok").and_then(Value::as_bool) {
                    Some(true) => "ok".to_owned(),
                    _ => format!("failed: {}", show(v, "/selftest/failed")),
                },
            );
        }
        Request::Stats => {
            line("since start", span(number(v, "/uptime_s")));
            line(
                "connections",
                format!(
                    "{} ok, {} failed, {} open",
                    number(v, "/connections/ok"),
                    number(v, "/connections/failed"),
                    number(v, "/connections/open")
                ),
            );
            line(
                "bytes",
                format!(
                    "{} up, {} down",
                    bytes(number(v, "/bytes/up")),
                    bytes(number(v, "/bytes/down"))
                ),
            );
            if number(v, "/udp/relays") > 0 {
                line(
                    "udp",
                    format!(
                        "{} relays ended, {} datagrams up, {} down, {} fakes, dropped: {}",
                        number(v, "/udp/relays"),
                        number(v, "/udp/datagrams/up"),
                        number(v, "/udp/datagrams/down"),
                        number(v, "/udp/datagrams/fakes"),
                        counts(v, "/udp/dropped")
                    ),
                );
            }
            line("decisions", counts(v, "/decisions"));
            for (name, _) in map(v, "/strategies") {
                line(
                    "strategy",
                    format!("{name}: {}", counts(v, &format!("/strategies/{name}"))),
                );
            }
            if map(v, "/classes").next().is_some() {
                line("classes", counts(v, "/classes"));
            }
            if map(v, "/names").next().is_some() {
                line("names", counts(v, "/names"));
            }
            for (name, s) in map(v, "/dns") {
                line(
                    "dns server",
                    format!(
                        "{name}: {} lookups, {} failed, {} ms on average",
                        number(s, "/lookups"),
                        number(s, "/failed"),
                        number(s, "/average_ms")
                    ),
                );
            }
            for (name, s) in map(v, "/upstreams") {
                line(
                    "upstream",
                    format!(
                        "{name}: {} ok, {} failed",
                        number(s, "/ok"),
                        number(s, "/failed")
                    ),
                );
            }
        }
        Request::Cache(CacheRequest::Ls) => {
            for e in list(v, "/strategies") {
                let _ = writeln!(
                    out,
                    "{} {} port {}: {} for {}, {} ok, {} failed",
                    match e.get("name") {
                        Some(Value::Null) | None => "(no name)".to_owned(),
                        _ => show(e, "/name"),
                    },
                    show(e, "/ip"),
                    number(e, "/port"),
                    show(e, "/strategy"),
                    span(number(e, "/expires_in_s")),
                    number(e, "/successes"),
                    number(e, "/failures")
                );
            }
            for e in list(v, "/tunnels") {
                let _ = writeln!(
                    out,
                    "{} port {}: to an upstream (profile {}) for {}",
                    show(e, "/host"),
                    number(e, "/port"),
                    show(e, "/profile"),
                    span(number(e, "/expires_in_s"))
                );
            }
            if out.is_empty() {
                out.push_str("nothing learned yet\n");
            }
        }
        Request::Cache(CacheRequest::Flush) => line(
            "forgotten",
            format!(
                "{} strategies, {} tunnel records, {} addresses' verdicts, {} DNS answers",
                number(v, "/flushed/strategies"),
                number(v, "/flushed/tunnels"),
                number(v, "/flushed/verdicts"),
                number(v, "/flushed/dns_answers")
            ),
        ),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_are_for_people() {
        assert_eq!(span(59), "59s");
        assert_eq!(span(125), "2m 5s");
        assert_eq!(span(7_380), "2h 3m");
        assert_eq!(span(90_000), "1d 1h");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_400_000), "1.4 MB");
        assert_eq!(bytes(2_000_000_000_000), "2.0 TB");
    }

    #[test]
    fn a_name_from_the_network_cannot_write_to_the_terminal() {
        let v = json!({"strategies": [{"name": "a\u{1b}[2Jb", "ip": "192.0.2.1", "port": 443,
            "strategy": "split", "expires_in_s": 60, "successes": 1, "failures": 0}]});
        let out = text(Request::Cache(CacheRequest::Ls), &v);
        assert!(!out.contains('\u{1b}'), "{out:?}");
        assert!(
            out.contains("192.0.2.1 port 443: split for 1m 0s, 1 ok, 0 failed"),
            "{out}"
        );
    }

    #[test]
    fn the_counts_start_with_the_largest() {
        let v = json!({"d": {"a": 1, "b": 3}, "e": {}});
        assert_eq!(counts(&v, "/d"), "b 3, a 1");
        assert_eq!(counts(&v, "/e"), "none");
    }
}
