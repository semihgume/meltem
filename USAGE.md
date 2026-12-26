# Using meltem

The [README](README.md) has the first steps. This page has the details. The
commands assume that `meltem` is in your `PATH`; the annotated example
[`config.example.toml`](crates/meltem-config/config.example.toml) lists every
key of the configuration file.

- [Strategies](#strategies)
- [Addresses and destinations](#addresses-and-destinations)
- [The result line and the logs](#the-result-line-and-the-logs)
- [The configuration file](#the-configuration-file)
- [A running proxy](#a-running-proxy)
- [Finding out why a site does not open](#finding-out-why-a-site-does-not-open)
- [Tunnel hand-off](#tunnel-hand-off)
- [UDP for SOCKS5 clients](#udp-for-socks5-clients)
- [DNS over HTTPS and DNS over TLS](#dns-over-https-and-dns-over-tls)
- [What stays the same in 1.x](#what-stays-the-same-in-1x)

## Strategies

A strategy is a comma-separated list of operations,
`op[@pos[:repeat:step]][;key[=value]]`:

| Operation | Parameters | Effect |
|---|---|---|
| `split@POS` | | cut the stream into separate segments at POS |
| `disorder@POS` | `ttl` (1) | send the part ending at POS with a low TTL; the kernel retransmits it later |
| `oob@POS` | `byte` (0x61) | append one TCP urgent byte to the part ending at POS; the receiver drops it |
| `disoob@POS` | `ttl`, `byte` | `disorder` and `oob` together |
| `fake@POS` | `ttl` (8, or `auto`), `md5sig`, `payload` (`auto`), `offset`, `sni`, `tls_mod` (`orig`) | send other bytes in place of the part ending at POS, with a low TTL or signed so that the server drops them; the kernel's retransmission carries the real ones |
| `tlsrec@POS` | | split the TLS record of the ClientHello in two at POS |
| `tlsminor` | `value` | set the minor version byte of every TLS record header |
| `http-mod` | `header_case`, `domain_case`, `remove_space` | rewrite the HTTP `Host` header (`hOsT`, `BlOcKeD.ExAmPlE`, no space after the colon) |
| `udp-fake` | `count` (1), `ttl` (8), `payload` (`zero64`) | on UDP, not TCP: send other datagrams before the first one to a server ([below](#udp-for-socks5-clients)); the only operation of its strategy |

POS is an offset (`1`, `-1`) or a marker (`host`, `endhost`, `sld`, `midsld`,
`endsld`, `sniext`, `method`) with an optional `+N`/`-N`; markers work on a
ClientHello and on an HTTP request. `split@host+1:3:5` cuts at `host+1`,
`host+6` and `host+11`. Examples: `tlsrec@host+1,disorder@1`, `oob@host+1`,
`http-mod;header_case;remove_space,split@host+1`. The parts stay apart also
when the network loses them: the kernel would otherwise join small ones when it
sends them again.

`meltem plan` shows what a strategy does to a first message kept in a file, and
sends nothing:

    meltem plan --strategy "tlsrec@host+1,disorder@1" \
        crates/meltem-proto/testdata/client-hello/curl-8.24-openssl-4.1.1-default.bin

### Fake packets

`fake` sends a decoy for a DPI box that keeps the first copy of a byte range:
by default the real ClientHello or HTTP request with another host name of the
same length (`sni=NAME`, or random letters), or `payload=random`, or
`payload=file:PATH` (`offset=N` begins with the file's byte N); `tls_mod=rand`
also replaces the client random and the session id. Its `ttl` has to be high
enough to pass the DPI box and too low to reach the server (a fake that reaches
the server breaks the connection; one that dies before the box does nothing).
`ttl=auto` measures it: the first use on an address starts a search for the hop
distance in the background (eight or more TTL-limited SYNs to the server's
port, a few of which connect and are reset), and the fake then goes out with
one hop less, or two where the paths to the server differ in length. Until the
distance is known the TTL is 8. When a TLS handshake breaks after such a fake,
the next one gets one hop less (at most three below the distance), so where few
connections take a shorter path one of them can still fail first. The result
line shows `auto_ttl=N`, and `handshake=broken` for such a handshake.

`md5sig` needs no such number: the fake goes out with the normal TTL and a TCP
MD5 signature (RFC 2385) under a random key, and a Linux server, which has no
key for the connection, drops it. A server or a load balancer that ignores the
signature takes the fake, and the connection breaks; with `ttl=N;md5sig` the
fake has both.

A box that matches every packet on its own sees the whole name in the
retransmission of `fake@endhost`; `fake@midsld`, or a `split@midsld` or
`tlsrec@midsld` before the fake, leaves no packet with the whole name.
Examples: `fake@endhost;ttl=3;sni=www.example.org`, `fake@midsld;md5sig`,
`split@midsld,fake@endhost;md5sig`, `fake@midsld;ttl=auto`.

### Kernel self-tests

At start `meltem run` checks the kernel features the techniques rely on
(`TCP_INFO`, per-send TTL, `MSG_OOB`; `meltem selftest` prints the checks,
`meltem selftest --deep` also whether a retransmission carries a page rewritten
after its first transmission, which `fake` depends on, whether a signed segment
is dropped, which `md5sig` depends on, and whether a low TTL lands on its own
segment only; `--json` prints the results as JSON). `meltem run` makes the
first two of these deeper checks itself, in about 200 ms, when a strategy has a
`fake`, and keeps the results in `$XDG_STATE_HOME/meltem/selftest.v1.json`, so
it does not repeat them on the same kernel. The TTL check runs in a network
namespace of its own with a TUN device, without privileges, and only with
`selftest --deep`; where that is not possible it is reported as `skip` and
changes nothing. A strategy that needs a feature that failed is skipped for the
next one in its profile's chain, and `--strategy` with such a strategy refuses
to start. `--force-capability NAME` uses the feature all the same, with a
warning at every start; it is for debugging only. `meltem config check` and
`meltem run` refuse a file with a strategy the socket executor can never run.

## Addresses and destinations

`meltem run` listens on `127.0.0.1:1080` and `[::1]:1080` and serves SOCKS5 and
HTTP CONNECT on each address (the first byte tells them apart; `--protocols
socks5` keeps one). A program that only knows HTTP proxies is given
`http://127.0.0.1:1080`. Only loopback addresses are accepted; `--listen ADDR`
(repeatable) replaces the two. HTTP CONNECT accepts `CONNECT host:port` only: a
plain proxy request such as `GET http://...` gets `501`.

By default it refuses destinations in loopback, private (RFC 1918, IPv6 unique
local), link-local, CGNAT, unspecified (`0.0.0.0/8`, `::`) and multicast
ranges; open a range with `--allow CIDR`.

`--max-connections N` limits the open connections and `--max-per-source N`
those of one client address.

## The result line and the logs

Each connection ends with one `result` line on stderr (`MELTEM_LOG` sets the
log filter).

- Destination names and addresses are `<redacted>` in it unless you pass
  `--log-hostnames` (or set `log.log_hostnames` to `true`, or to `"hash"` for a
  keyed hash that links one run's records of a target without showing it). At
  debug level they are logged on a separate line.
- `--log-format json` (or `log.format`) writes the log as one JSON object per
  line.
- `--trace-plan` adds, for debugging, the plan each first message was sent with
  and how long every step took (offsets and lengths only).
- `--outcome-log FILE` or `log.outcome_log` also appends one JSON line per
  connection: its attempts with their milliseconds, a `decision` (`cache_ok`,
  `fallback_ok`, `chain_exhausted`, ...) and the byte counts. The file is
  private (`0600`), names in it follow `log.log_hostnames`, and it is rotated
  at 16 MiB.

What the fields say:

- `side=client` or `side=server` is added when the relay ends with an I/O error
  (`outcome="relay: Broken pipe ..."`): the client, often a browser closing a
  connection it no longer needs, or the server or the network cut it.
  `side=client` with `outcome="ok"` means the client dropped a connection that
  was already working, such as a cancelled download.
- `stall=N` (the server bytes so far): the server acknowledged nothing and sent
  nothing for `engine.no_response_timeout` after the TLS handshake. Some DPI
  boxes let the handshake pass and then drop the client's packets, so a
  connection counts as working only once 4 KB have come from the server and,
  for TLS, the server has acknowledged what the client sent after the
  handshake. The engine does not start with a strategy that stalled, for that
  target, for `engine.cache.ttl_fail`.
- `freeze=N`: a TLS stream from the server stopped inside a record
  ([below](#the-engine)).
- `class=` (`ip_block`, `residual`, `volume`, `chain_failed`, `dns_block`): the
  engine recognised a pattern of failures for the target.
- `dns=`: how the name was resolved
  ([below](#dns-over-https-and-dns-over-tls)).

## The configuration file

`meltem run` reads `$XDG_CONFIG_HOME/meltem/config.toml` (or
`~/.config/meltem/config.toml`) when it exists, another file with `--config
FILE`, and none with `--no-config`. A command-line option replaces the same
setting of the file; `--strategy` replaces its profiles. The annotated example
[`crates/meltem-config/config.example.toml`](crates/meltem-config/config.example.toml)
lists every key this version accepts. Keys that are planned but not implemented
yet, such as `listen.auth`, are refused with "not supported in this version",
and unknown keys are errors.

    meltem config check crates/meltem-config/config.example.toml
    meltem config check FILE --hello crates/meltem-proto/testdata/client-hello/curl-8.24-openssl-4.1.1-default.bin

`config check` prints the effective settings and warnings; with `--hello` it
also prints the plan of every strategy but the `udp-fake` ones for that first
message.

### Profiles

A profile matches by destination port, host list (the TLS SNI or HTTP Host
name, else the name the client asked for; `example.com` also covers its
subdomains, `*.example.com` only them), a regular expression on that same name
(`sni_regex`), address set (CIDR) or protocol (`tls`, `http`); host lists and
address sets are inline arrays or files, one entry per line (see
`config.example.toml`). A profile with a chain is chosen once the first data is
read, one with an [`upstream`](#tunnel-hand-off) before the connection is made.
A connection that no profile matches is relayed without a trick (`profile=-
strategy=none` in the result line). Two strategies cannot have one name. `default_ttl` and `tcp_user_timeout` set
the IP TTL and the kernel's time limit for unacknowledged data on a profile's
connections; the connection is made before the profile is chosen, so its SYN
has the system's TTL.

### The engine

A profile's chain lists strategies from lightest to heaviest. For a TLS
ClientHello or one whole HTTP GET, HEAD or OPTIONS head (data that is safe to
send twice) the engine starts with the strategy the cache remembers for (name,
IP, port), or the first one, and watches the server's first answer. On a
failure it sends the first data again on a new server connection: a reset, no
answer in 4 s or an HTTP block page moves to a heavier strategy, a TLS alert to
a lighter one or to plain sending. A reset is first compared with one plain
attempt, as a server that breaks on the trick also resets;
`engine.plain_interval` (10 s) limits how often one address and port gets a
plain attempt, as a censor may block it for minutes after one.

At most 3 attempts in 8 s. The result line lists them, for example
`attempts=[plain:rst,split-host:ok]`. A block page that the last attempt gets
too goes to the client. Other first data (a POST, an unknown protocol) gets one
attempt with the strategy that last worked for its target, or the first.

The cache lives in memory unless you set `engine.cache.persist = true`
(`cache.v1.json` in the state directory, `$XDG_STATE_HOME/meltem/`), or
`engine.cache_file` or `--cache-file` for another path: then it is read at
start, written at most once a minute and on shutdown (SIGINT, SIGTERM), and
holds site names in the clear. `--strategy` is always applied as given. These
values are the defaults of the `[engine]` section (timeouts, attempt budget,
cache size and lifetimes, which HTTP methods are replayed).

The relay ends a connection whose client has closed once the server stays
silent for 30 s, and any connection silent both ways for 5 minutes
(`limits.idle_timeout`); a TLS stream from the server that stops inside a
record for 10 s is reported as `freeze=N` (a volume-freeze candidate). A chain
longer than the attempt budget is never walked to its end, and heavier or
lighter means later or earlier in the list, whatever the strategies do (`config
check` warns about both, a chain that is too long and one with a heavier
strategy before a lighter one). Where a censor resets blocked connections, a
chain that starts with `plain` can fail: sending the same first data again with
a trick was blocked on one network, so the chain may do better without it.

## A running proxy

`kill -HUP PID` makes `meltem run` read its configuration again, with the same
command line over it. New connections use it at once; open ones end with the
one they started with. What was learned is kept where it still holds. A file
with an error, or one that is gone, changes nothing: a warning names the line
and the old configuration stays in use. `listen.addrs`,
`limits.max_connections`, `limits.max_per_source`, `log.format`,
`log.outcome_log` and the cache file change only with a restart (a warning says
so). A `SIGHUP` that comes because the terminal was closed ends the proxy as
before; one started with `nohup` runs on.

    meltem ctl status        # what it runs with, what is open and set aside
    meltem ctl stats         # connections, attempts per strategy, lookups
    meltem ctl cache ls      # what it learned, with the sites' names
    meltem ctl cache flush   # forget it

`meltem ctl` asks over a socket in `$XDG_RUNTIME_DIR/meltem/` that only this
user can open; every instance has its own, and `--pid` chooses one when several
run. `--json` prints the answer as JSON. Without `XDG_RUNTIME_DIR` there is no
socket, and the proxy runs without it.

## Finding out why a site does not open

    meltem diagnose blocked.example          # why does it not open?
    meltem search blocked.example            # the lightest strategy that opens it

`meltem diagnose` connects to the site's address, sends a hello with a harmless
name (`--control-name`, default `example.com`) to the same address, then
fetches the site without a trick (a TLS handshake with rustls and `GET
--path`).

If the harmless name does not get through at the start (a residual block left
by an earlier attempt, say a browser's, can even stop TCP), it waits for up to
`--residual-max` (3 minutes) before calling it an IP-level block. From these it
tells a block on the name (and how: reset, silent drop, block page) from an
IP-level block, waits out a residual block and reports how long it lasted,
checks which strategy families the server itself accepts (sent with the
harmless name, so a censor does not interfere) and whether a response freezes
before 32 KiB (a volume rule).

Last it measures the hop distance to the server and, for a blocked name, how
many hops away the DPI box answers (`--no-hops` skips that; the routers'
addresses are printed only with `--show-path`). For a reset or a block page
that place is a range, because an answer may not find its way back at the
lowest TTL that reaches the box: the resets of a box at hop 4 may be seen from
TTL 7 on only. `--gap` and `--recheck` set the pauses between its probes,
`--stall` how long a silence counts as a freeze; `-4` and `-6` keep to one
address family.

Like `meltem search`, it also looks the name up through a DNS server of yours
and compares the answer with the system resolver's: the first server of the
configuration's `[dns]`, or the one of `--dns-upstream
https://SERVER[:PORT]/PATH@IP`. Over DNS over HTTPS that is an A and an AAAA
query, each a POST over HTTP/1.1 to IP, the certificate checked for SERVER,
which is never resolved. A server of the configuration appears in the report
under its name there (`home`), not its host name, so a report can be shared. A
name whose address is given with `--resolve` is not looked up.

These connections go through the engine like a proxied one: the first profile
whose `match` takes a TLS connection to SERVER, IP and PORT gives the chain,
walked within `engine.attempt_budget` by the A query, and the AAAA query starts
with what worked; the `dns` line then says, for example, `DoH dns.example (with
tlsrec-host): ...`, and `--json` lists the A query's attempts. Without such a
profile, or with `--no-config`, the hello goes plain; a profile with an
`upstream` takes them through it. `--dns-upstream tls://SERVER[:PORT]@IP` (port
853 by default) asks over DNS over TLS instead: both queries on one connection,
one walk, `DoT dns.example: ...` in the `dns` line and `"transport": "dot"` in
`--json`'s `dns.lookup` (`"doh"` for DNS over HTTPS).

The verdict is one of:

- `agree`: both give a common address, or both give none;
- `cdn`: no shared address, but a verifying TLS handshake with the system
  resolver's address, the name as SNI, succeeds: a CDN, or a local rewrite to a
  private address;
- `filtered`: the system resolver gives no address or only `0.0.0.0`;
- `suspected`: that handshake fails on the certificate, or the system resolver
  gives a private address where DoH gives public ones and the handshake with it
  does not succeed: DNS poisoning suspected;
- `differs`: nothing proves either way;
- `no_answer`: no server answered the system resolver;
- `unknown`: the DoH lookup failed.

For `filtered`, `suspected` and `no_answer` the rest of the diagnosis, or the
search, uses the DoH address. Different addresses alone are normal: CDNs answer
each resolver differently, so they are never called poisoning.

`meltem search` tries plain sending, then the built-in candidates from lightest
to heaviest (the last ones are fakes: `fake@endhost;md5sig`,
`fake@midsld;md5sig`, `fake@midsld;ttl=auto`), each on fresh connections until
one works 3 times (`--tries`), for at most `--max-time`; before the first try
and after every failed one it waits until the harmless name gets through again,
so a residual block does not fail the next candidates. The winner is printed as
a `[[strategy]]` and `[[profile]]` snippet for the configuration file; nothing
is written to disk. `meltem search` exits with 1 when nothing won. Both take
`--json`, `--resolve NAME=IP`, `--cacert FILE` (an extra trust root, e.g. for a
test server) and `--port`/`--proto http` for plain HTTP. They contact the site
from this machine: run them only where that is safe.

## Tunnel hand-off

An `[[upstream]]` is a SOCKS5 proxy, for example the local port of a tunnel
client such as sing-box (the only one tried, with a shadowsocks outbound):

    [[upstream]]
    name = "tunnel"
    addr = "127.0.0.1:2080"
    # auth = { user = "me", pass_env = "MELTEM_TUNNEL_PASS" }

    [[profile]]
    name = "always-tunnel"
    match = { hostlist = ["far.example"] }
    upstream = "tunnel"

    [[profile]]
    name = "https-or-tunnel"
    match = { ports = [443] }
    chain = ["tlsrec-disorder"]     # a [[strategy]], as in config.example.toml
    on_unsolvable = "tunnel"

A profile with `upstream` sends everything it matches through the proxy, with
no trick; the name goes to the upstream as a name, so the upstream resolves it.
It is chosen before the connection is made, by what the client asked for (port,
and name or address), not by the SNI: `match.proto` is an error in it, and its
host list does not take a client that looks names up itself and asks for an
address (`curl --socks5`, a browser without remote DNS). Such a connection goes
on to the next profile, usually a direct one. The first profile in the file
that takes the connection decides.

Both keys take a list too (`upstream = ["tunnel", "spare"]`), asked in order,
the next one also when one answers that it could not reach the target (but not
that the target refused). One that cannot be reached itself, or that failed for
three targets in a row, is set aside: asked only after the others for 30 s,
twice as long after each further failure (up to 5 minutes).

A profile with `on_unsolvable` tries its chain first and hands a target over
only when the engine classes it as one no strategy can help (`ip_block`,
`volume`, `chain_failed`), before the client has received a byte from the
server; the target then keeps going to the upstream for
`engine.cache.ttl_tunnel` (6 hours; across restarts only with a cache file). An
address counts as blocked when connecting to it fails for two names, or for one
name four times over at least a minute, while other hosts answer.

The password of `auth` is read from the environment variable when meltem starts
and is never written to a file or a log; SOCKS5 itself sends it in the clear to
the upstream, so use it with a loopback upstream (another one gives a warning).
An upstream equal to one of meltem's own listen addresses is refused.

The result line and the outcome record name the upstream and the decision
(`upstream`, `handoff`, `tunnel`, `upstream_down`). A connection through an
upstream that got no data back is not `ok`, and three different destinations
failing in a row through one upstream are marked `upstream_down`: a guess that
its own path is down, which three dead destinations in a row also trigger. A
connection never falls back from an upstream to the direct path. The connection
to a DNS server goes through an upstream when the first profile that takes it
has one.

## UDP for SOCKS5 clients

`udp.enable = true` in the file, or `--udp`, lets SOCKS5 clients open a UDP
relay (UDP ASSOCIATE). It is off by default. Browsers do not use it: through a
SOCKS5 proxy they fall back from HTTP/3 to TCP. The datagrams go out as they
are, unless a `udp-fake` applies to them.

One relay reaches any number of destinations, by address or by name (looked up
like any other, IPv4 first). Each datagram's destination is held to the
`[acl]`. The relay takes datagrams only from the program that opened it (the
source port it declared, or that of its first datagram), and hands back only
what comes from an address it has sent to. It ends with the client's TCP
connection, or after 5 minutes without a datagram (`udp.idle_timeout`); at most
64 are open at once (`udp.max_associations`).

What a profile sends through an upstream does not go out directly: such a
datagram is dropped, since meltem does not speak UDP to an upstream. A profile
that matches names does not know a client that looks its names up itself and
sends to addresses. For QUIC meltem then reads the server name in the
connection's first datagrams, which are encrypted with keys anyone can derive,
and holds them until the name is complete; other datagrams to such addresses go
out directly. A pieced SOCKS5 datagram (`FRAG` other than 0) is dropped. The
result line counts the datagrams, and those dropped by reason
(`udp_dropped=[acl:2]`).

`udp-fake` is for a DPI box that judges a flow by its first datagram, as the
QUIC filter of the GFW was seen to do: `count` (1 to 10) datagrams with a low
`ttl` go out before the first real one, 64 zero bytes each or the contents of a
file (`payload=file:PATH`, at most 1452 bytes, for instance a recorded QUIC
Initial packet of another site). They go out again when nothing was sent to
that server for 15 seconds. A box that reads every datagram is not fooled. The
`ttl` has to be high enough to pass the box.

Zeros that reach a QUIC server are no valid packet and did no harm at the
public sites this was tried with. On one network that blocks QUIC by server
name, all 17 connections to six blocked names passed with a fake that reached
the box, and none of 14 without a fake. On a second network zeros did not help
(0 of 40), and a recorded Initial packet of a harmless site got all 54
connections through. A recorded Initial packet is valid, and a server it
reaches answers it: keep its `ttl` below the server's distance.

`--udp --strategy "udp-fake;count=2"` applies it to every server and leaves TCP
without a trick. In the file it has profiles of its own, which take no TCP
connection, as the others take no datagram:

    [udp]
    enable = true

    [[strategy]]
    name = "two-fakes"
    ops = [{ op = "udp-fake", count = 2, ttl = 5 }]

    [[profile]]
    name = "quic"
    match = { proto = "quic", hostlist = ["example.com"] }
    chain = ["two-fakes"]

`match.proto` is `"quic"` or `"udp"` (any datagram, QUIC too) there; with a
host list the name is read as described above. What belongs to a tunnel stays
dropped. A datagram whose fakes cannot be sent is not sent either: the system
refused them (`send`), or there were too many in a short time (`fakes`: 128 at
once, then 16 per second for each relay). `udp_fakes=N` in the result line
counts the fakes that were sent.

## DNS over HTTPS and DNS over TLS

By default `meltem run` resolves destination names with the system resolver.
With a `[dns]` section (up to four `[[dns.upstream]]`, each with up to four
`bootstrap` addresses, see `config.example.toml`) or `--dns-upstream` (up to
four times, one address each; they replace the file's upstreams) it looks every
name a client asks for up through those servers instead, an A and (unless IPv6
is off) an AAAA query each time:

- DNS over HTTPS, `url = "https://SERVER[:PORT]/PATH"` in the file or
  `--dns-upstream https://SERVER[:PORT]/PATH@IP`: each query a POST over
  HTTP/1.1;
- DNS over TLS, `proto = "dot"` and `host = "SERVER"` (`port`, 853 by default)
  in the file or `--dns-upstream tls://SERVER[:PORT]@IP`: each query with its
  two-byte length, the answers matched by id in any order. The hello offers no
  ALPN.

Both queries of a lookup go over one TLS connection, which is kept open for the
next lookups (up to 20 s without one). Queries are padded, so their length does
not tell the name's.

The certificate is checked for SERVER (the system's roots and the PEM files of
`dns.cacert` or `--dns-cacert FILE`, read at start). SERVER itself is never
resolved. The servers may be of both kinds. There is no default server: you
choose one.

A lookup asks the servers in order, every address of the first upstream, then
the next upstream's, until one gives a DNS answer. One that gives none (it
cannot be reached, every strategy is refused, a TLS, certificate, HTTP or DNS
message error, or an error code such as SERVFAIL) is set aside: for 30 s it is
asked only after the others, as a last resort, twice as long after each further
failure (up to 5 minutes), and an answer clears it. "No such name" and "no
address" are answers and do not move on, so a server that censors by answering
NXDOMAIN is not passed by: choose servers you trust. The whole lookup takes at
most the total of `engine.attempt_budget` (8 s), and a server that is not the
last to ask gets at most half of what is left (at least 1 s): with the
defaults, servers that stay silent take 4 s and 4 s when there are two, 4, 2, 1
and 1 s when there are four. Connections that ask for a name while it is being
looked up wait for that one lookup.

When the lookup fails or says the name has no address, the client gets "host
unreachable" (`502` over HTTP CONNECT) and the system resolver is not asked,
unless `dns.fallback = "system"`: then it is asked when every server was
unreachable or silent or completed no TLS handshake, also for a certificate
that does not verify (`dns=system` in the result line). One server that answers
with an error, such as SERVFAIL or an HTTP error, is enough for it not to be
asked, and it is not asked when this machine has a route to none of them
(`no_route`). Its answers can be forged, and the network sees the name;
`dns.bogus_ips` lists addresses that count as no answer. `--resolve NAME=IP`
still wins, an address (also one sent as a name) is not looked up, and the
destination ACL applies to the answer as before. A name that ends in a number
and is no plain address, such as `127.1`, is refused: only a resolver would
read it as one.

The connection to a server goes through the profiles like any other TLS
connection (the first whose `match` takes SERVER, IP, PORT and `tls`), and with
`--strategy` it gets that strategy, one attempt. Along a profile's chain the
engine walks it, `engine.plain_interval` holds for the server, and the result
cache remembers what worked, so the next lookup starts with it. Answers are
kept in memory for their TTL (at least a minute, at most a day), "no address"
(no such name, or no address of either type) for 5 minutes (`dns.cache` changes
these), a failure for 5 seconds. At start an info line names each server (each
address, in order) and the profile or strategy its connections get, and a
warning says when no profile matches one. With more than one server a warning
says when one is set aside (at most once per cooldown), and an info line when
it answers again; a certificate that does not verify is warned of as a possible
interception, with one server too. Check a server first with `meltem diagnose
NAME --dns-upstream URL@IP`.

A name with several addresses is connected to in turn, IPv6 and IPv4
alternating: when one has not answered within `dns.happy_eyeballs_delay` (250
ms, also `--happy-eyeballs-delay`), the next is tried beside it, and the first
to connect wins. `dns.ipv6 = false` or `--no-ipv6` leaves the IPv6 addresses
out.

    meltem run --no-config --strategy "tlsrec@host+1" \
        --dns-upstream https://dns.example/dns-query@10.0.2.7 --dns-cacert ca.pem
    meltem run --no-config --strategy "tlsrec@host+1" \
        --dns-upstream tls://dns.example@10.0.2.7 --dns-cacert ca.pem

A DNS-over-TLS connection goes to port 853, which a profile for port 443 does
not take: add 853 to its `ports` (`config check` and the start-up warning name
the port).

With these servers on, the result line (after `target=`) and the outcome log
(`"dns"`) say how the name was resolved: `dns=doh` or `dot` (looked up, also by
another connection's lookup it waited for), `cache` (the answer cache),
`static` (`--resolve`), `system` (the system resolver, by `dns.fallback`),
`upstream` (the name went to an upstream proxy as it is) or `-` (an address); a
failure is `doh:KIND` or `dot:KIND` (of the last server that answered with an
error, else of the last one asked that this machine has a route to), the kind
one of `connect_error`, `no_route` (this machine has none), `timeout`,
`refused`, `certificate`, `tls_error`, `http_status`, `bad_content_type`,
`unsupported` (these three DoH only), `bad_response`, `bad_message`,
`no_address`, `rcode(N)`, `bad_name` or `error`, and a kept "no address" or
failure is `cache:KIND`, such as `cache:no_address`. Without them the line is
as before. At debug level every lookup is logged with the strategy and the
attempts of its A query (DoT: of its one connection; `dns lookup ...
attempts=[plain:rst,tlsrec-host:ok]`), without the name; with more than one
server also the one asked last and the ones asked before it with their kinds
(`upstream=backup failed=[home@192.0.2.53:timeout]`). A connection that waited
for another's lookup logs `dns joined lookup`.

## What stays the same in 1.x

A configuration file (`schema = 1`) that one 1.x version accepts works in every
later 1.x version: no key and no strategy operation is removed or changes its
meaning. New ones may be added. Not part of the promise:

- the default values, such as timeouts and cache lifetimes; write a value in
  your file if you depend on it;
- keys and operations refused with "not supported in this version"
  (`listen.auth`, `drop_sack`, `quic-split`): the names are reserved, their
  form is open;
- the JSON output of `diagnose`, `search`, `selftest` and `ctl`, and the
  outcome log.

The same holds for the command line: a command, an option or an argument of one
1.x version stays in every later 1.x version, with its meaning. Not part of the
promise there: the default values, `--force-capability` and `--trace-plan`,
which are for debugging, and the wording and layout of what is printed for
people (the result line, `config check`, the text of `diagnose`, `search`,
`plan`, `selftest` and `ctl`, the log).

Changes to the defaults and to the JSON output are named in the [list of
changes](CHANGELOG.md) of the version that makes them.
