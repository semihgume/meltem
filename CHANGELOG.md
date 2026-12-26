# Changes

What later 1.x versions keep is written in [USAGE.md](USAGE.md#what-stays-the-same-in-1x).
Changes to the defaults and to the JSON output are named here.

## 1.0.1 (2026-12-26)

- A command whose reader leaves early, as in `meltem config check | head`,
  ends without a word and with status 141. It used to print a panic message.
  Any other failure to write the output, such as a full disk, is an error
  with status 1.
- There is a ready-made binary for x86-64 on the
  [releases page](https://github.com/semihgume/meltem/releases).

## 1.0.0 (2026-12-26)

The first release.

### What it does

- **Proxy:** SOCKS5 and HTTP CONNECT on loopback, without privileges.
- **Techniques** on the first TLS ClientHello or HTTP request of a
  connection: `split`, `disorder`, `oob`, `disoob`, `fake`, `tlsrec`,
  `tlsminor`, `http-mod`. The kernel features they need are tested at start.
- **Engine:** walks a profile's chain when an attempt is reset, dropped,
  refused or answered with a block page, and remembers what worked. It tells
  apart what no strategy can help: a block on the address, a limit on the
  volume.
- **`diagnose` and `search`:** why a site does not open, and the lightest
  strategy that opens it.
- **DNS:** DNS over HTTPS and DNS over TLS through servers you choose. None is
  built in.
- **Tunnel hand-off:** a SOCKS5 upstream, always or only for what no strategy
  can help, and never a fall back to the direct path.
- **UDP** (off by default): a relay for SOCKS5 clients, and `udp-fake` against
  filters that read the server name of QUIC connections.
- **A running proxy:** a new configuration on `SIGHUP`, and `meltem ctl`.
- **A systemd user unit:** `contrib/meltem.service`.

### Known limits

- Only programs that are pointed at the proxy go through it. Capture for the
  whole machine is planned for version 2.
- No client authentication: every user of the machine can use the proxy.
- Browsers send no QUIC through a SOCKS5 proxy (Firefox and Brave were tried),
  so UDP does nothing for them.
- It was tried against real blocks on two networks, from one machine. Other
  network cards and kernels are untested, which matters most for `fake`.
- The tunnel hand-off was tried with sing-box and shadowsocks, for minutes and
  not for days.
- `drop_sack`, `quic-split` and `listen.auth` are refused with "not supported
  in this version".
