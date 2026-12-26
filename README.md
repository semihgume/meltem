# meltem

A local proxy for Linux that gets past Deep Packet Inspection (DPI): filters
that read the site's name in your traffic and then reset or drop the
connection.

You point a browser or another program at meltem. For each connection it sends
the first message, the one with the site's name, in a form the filter does not
recognise and the site's server still understands. When one way fails it tries
the next and remembers what worked. It needs no root and no server elsewhere.

meltem gives no privacy or anonymity: it does not encrypt your traffic, and
the network still sees which addresses you connect to. Whether you may use it
depends on the law where you are.

## What it does

- **Proxy:** SOCKS5 and HTTP CONNECT on this machine only.
- **Techniques:** splits the first TLS or HTTP message into segments or TLS
  records, sends parts out of order, adds urgent bytes, sends fake packets
  first. The kernel features they need are tested at start.
- **Engine:** walks a chain of strategies when a connection is reset, dropped,
  refused or answered with a block page, and caches what worked for each site.
- **`diagnose` and `search`:** tell why a site does not open and find the
  lightest strategy that opens it.
- **DNS:** DNS over HTTPS and DNS over TLS through servers you choose, for
  networks that forge DNS answers.
- **Tunnel hand-off:** sends what no strategy can open, such as a site blocked
  by its address, to a SOCKS5 proxy of yours, for example a tunnel client.
- **UDP** (off by default): a relay for SOCKS5 clients, with fake datagrams
  against filters that read the name in QUIC connections.

The socket-level techniques come from the ideas of
[byedpi](https://github.com/hufrea/byedpi); the code is its own.

## Limits

- Only programs that are pointed at the proxy go through it. Capture for the
  whole machine is planned for version 2.
- What works depends on the network. It has been tried against real blocks on
  two networks, from one machine; on another network, start with `search`.
- Firefox and Brave send no QUIC through a SOCKS5 proxy: they use TCP instead.
- The tunnel hand-off has been tried with sing-box and shadowsocks only, for
  minutes and not for days.

## Install

The rest of this page assumes that `~/.local/bin` is in your `PATH`.

### Ready-made binary

The [releases page](https://github.com/semihgume/meltem/releases) has one for
x86-64 Linux with glibc 2.34 or later (`ldd --version` tells yours). Download
the archive and `SHA256SUMS` into one directory, then:

    sha256sum -c SHA256SUMS
    tar -xzf meltem-*-x86_64-linux.tar.gz
    install -Dm755 meltem-*-x86_64-linux/meltem ~/.local/bin/meltem

### From source

You need git, Rust 1.100 or later (with rustup, `rust-toolchain.toml` picks
the version) and a C compiler.

    git clone https://github.com/semihgume/meltem
    cd meltem
    cargo build --release
    install -Dm755 target/release/meltem ~/.local/bin/meltem

## First steps

The quickest try, one strategy for every connection:

    meltem run --strategy "tlsrec@host+1"          # listens on 127.0.0.1:1080 and [::1]:1080
    curl --socks5-hostname 127.0.0.1:1080 https://example.com/

For daily use, let meltem find what a blocked site needs and put it in a
configuration file:

    meltem diagnose blocked.example     # is it a block on the name?
    meltem search blocked.example       # prints a [[strategy]] and a [[profile]]
    mkdir -p ~/.config/meltem
    $EDITOR ~/.config/meltem/config.toml

Write the line `schema = 1` first, then what `search` printed. Then:

    meltem config check
    meltem run

Sites that no profile names are relayed without a trick. For a second site
that needs the same strategy, add its name to the `hostlist` of that profile.
In a file with more profiles the first that matches wins, so put a new one
above those that take the same port.

`diagnose` and `search` contact the site from this machine: run them only
where that is safe.

### Browsers

- **Firefox:** manual proxy configuration, SOCKS host `127.0.0.1`, port `1080`,
  SOCKS v5, and "Proxy DNS when using SOCKS v5", so that meltem gets names and
  not only addresses.
- **Chromium and browsers built on it:** start them with
  `--proxy-server=socks5://127.0.0.1:1080`; they send names.

### Running it as a service

[`contrib/meltem.service`](contrib/meltem.service) is a systemd user unit, so
no root is needed. It starts `meltem run` with your configuration file and
lets it write to its state directory and its control socket only:

    install -Dm644 contrib/meltem.service ~/.config/systemd/user/meltem.service
    systemctl --user daemon-reload
    systemctl --user enable --now meltem
    systemctl --user reload meltem          # after a change to the configuration
    journalctl --user -u meltem             # the log

The unit has been tried with one version of systemd (263); its start at login
has not.

### Who can use the proxy

Loopback keeps other devices out, not other users: there is no client
authentication, so every program and every user of this machine can connect
through meltem, and through its tunnel if one is configured. On a machine you
share with people you do not trust, keep that in mind before running it.
Listening on other addresses, with authentication, is left for a later version.

## More

- [USAGE.md](USAGE.md): strategies, the configuration file, the engine,
  `diagnose` and `search`, tunnels, UDP, DNS, the log, and what stays the same
  in later 1.x versions.
- [`config.example.toml`](crates/meltem-config/config.example.toml): every key
  of the configuration file, with comments.
- [CHANGELOG.md](CHANGELOG.md): what changed in each version.

## Development

| Path | What it is |
|---|---|
| `crates/meltem` | the program |
| `crates/meltem-proto` | parsers for TLS, HTTP, SOCKS5, DNS and QUIC, no I/O |
| `crates/meltem-strategy` | the strategy language and its plans, no I/O |
| `crates/meltem-exec-socket` | puts a plan on the wire; kernel self-tests; the only crate with `unsafe` |
| `crates/meltem-engine` | the engine's decisions and cache, no I/O |
| `crates/meltem-dns` | the DNS comparison of `diagnose` and the answer cache, no I/O |
| `crates/meltem-frontend` | SOCKS5, HTTP CONNECT and the list of refused destinations |
| `crates/meltem-config` | the configuration file |
| `fuzz` | fuzz targets for the parsers ([README](fuzz/README.md)) |

The checks:

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo deny check

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or
the [MIT license](LICENSE-MIT), at your option.
