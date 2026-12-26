//! DNS over HTTPS (RFC 8484), the wire format of [`crate::lookup`]: each
//! query a `POST` over HTTP/1.1 on a verified TLS connection, a new one
//! ([`Client::exchange`]) or one that is open ([`Session::ask`]), the
//! response read whole within limits.

use std::borrow::Cow;

use anyhow::{Context, Result};
use meltem_engine::Proto;
use meltem_engine::diagnose::End;
use meltem_proto::dns::{self, Answer, RecordType};
use meltem_proto::http_response::{dechunk, fields, head_len, status};
use meltem_strategy::Op;

use crate::fetch::{Client, Exchange, Limits, Session, Speak, Target};
use crate::lookup::{Attempt, Failure, Kind, Upstream, response_end};

/// Longest response body: the longest DNS message.
const MAX_BODY: usize = 65535;
/// Longest response header.
const MAX_HEADER: usize = 16 * 1024;
/// Longest piece of a server's header shown in a failure.
const SHOWN: usize = 64;

/// One attempt of a query on a new connection, its hello sent with `ops`;
/// id 0 as RFC 8484 recommends (a cache can then share it). Also the
/// connection, if the server keeps it open.
pub(crate) async fn query(
    client: &Client,
    upstream: &Upstream,
    name: &str,
    rtype: RecordType,
    ops: Vec<Op>,
    limits: Limits,
) -> Result<(Attempt<Answer>, Option<Session>)> {
    let msg = message_of(name, rtype)?;
    let target = Target {
        name: upstream.name.clone(),
        ip: upstream.ip,
        port: upstream.port,
        proto: Proto::Tls,
        path: upstream.path.clone(),
    };
    let mut exchange = client
        .exchange(
            &target,
            &ops,
            &request(upstream, &msg),
            &limits,
            MAX_HEADER + MAX_BODY,
            Speak::Http,
        )
        .await?;
    let answer = message(&exchange, upstream, &limits, name, rtype);
    let session = exchange.session.take();
    Ok((Attempt::of(&exchange, answer), session))
}

/// The query on the open connection `session`: its result and the
/// connection, if it is still open. `None` when the server had closed it.
pub(crate) async fn query_on(
    session: Session,
    upstream: &Upstream,
    name: &str,
    rtype: RecordType,
    limits: &Limits,
) -> Result<Option<(Result<Answer, Failure>, Option<Session>)>> {
    let msg = message_of(name, rtype)?;
    let mut exchange = session
        .ask(
            &request(upstream, &msg),
            limits,
            MAX_HEADER + MAX_BODY,
            Speak::Http,
        )
        .await?;
    if exchange.no_byte() {
        return Ok(None);
    }
    let answer = message(&exchange, upstream, limits, name, rtype);
    Ok(Some((answer, exchange.session.take())))
}

/// The query for `name` and `rtype`, padded.
fn message_of(name: &str, rtype: RecordType) -> Result<Vec<u8>> {
    dns::query(0, name, rtype)
        .map(dns::pad)
        .with_context(|| format!("{name}: no DNS query"))
}

/// The answer an exchange carries for the query of `name` and `rtype`.
fn message(
    exchange: &Exchange,
    upstream: &Upstream,
    limits: &Limits,
    name: &str,
    rtype: RecordType,
) -> Result<Answer, Failure> {
    let body = body(exchange, upstream, limits)?;
    dns::parse_response(&body, 0, name, rtype)
        .map_err(|e| Failure::new(Kind::BadMessage, e.to_string()))
}

/// The `POST` of a query.
fn request(upstream: &Upstream, query: &[u8]) -> Vec<u8> {
    let host = if upstream.port == 443 {
        upstream.name.clone()
    } else {
        format!("{}:{}", upstream.name, upstream.port)
    };
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        upstream.path,
        query.len()
    )
    .into_bytes();
    request.extend_from_slice(query);
    request
}

/// The DNS message of an exchange, or why there is none.
fn body<'a>(
    exchange: &'a Exchange,
    upstream: &Upstream,
    limits: &Limits,
) -> Result<Cow<'a, [u8]>, Failure> {
    let end = response_end(exchange, upstream, limits)?;
    http_body(&exchange.response, end, exchange.close_notify, limits)
}

/// The body of a DoH response: status 200, type `application/dns-message`,
/// at most [`MAX_BODY`] bytes, whole. `response` is the response as it
/// came (or its first bytes, when `end` is `Enough`).
fn http_body<'a>(
    response: &'a [u8],
    end: End,
    close_notify: bool,
    limits: &Limits,
) -> Result<Cow<'a, [u8]>, Failure> {
    let stalled = || {
        Failure::new(
            Kind::Timeout,
            format!(
                "nothing from the server for {}",
                meltem_config::format_duration(limits.stall)
            ),
        )
    };
    let Some(header_len) = head_len(response) else {
        return Err(match end {
            End::Stalled => stalled(),
            End::Cut => Failure::new(Kind::TlsError, "the connection was cut before the response"),
            End::Complete => Failure::new(
                Kind::BadResponse,
                "the connection closed before the end of the response header",
            ),
            End::Enough => Failure::new(Kind::BadResponse, "no end of the response header"),
        });
    };
    if header_len > MAX_HEADER {
        return Err(Failure::new(
            Kind::BadResponse,
            format!("a response header over {MAX_HEADER} bytes"),
        ));
    }
    let header = &response[..header_len];
    let code = status(header)
        .ok_or_else(|| Failure::new(Kind::BadResponse, "not an HTTP/1.x response"))?;
    if code != 200 {
        return Err(Failure::new(Kind::HttpStatus, format!("HTTP {code}")));
    }
    let header = String::from_utf8_lossy(header);
    let field = |name| fields(&header, name);
    match field("content-type").next() {
        None => {
            return Err(Failure::new(Kind::BadContentType, "no Content-Type"));
        }
        Some(ctype) => {
            let media = ctype.split(';').next().unwrap_or_default().trim();
            if !media.eq_ignore_ascii_case("application/dns-message") {
                return Err(Failure::new(
                    Kind::BadContentType,
                    format!("Content-Type {}", shown(ctype)),
                ));
            }
        }
    }
    let coding = field("transfer-encoding").next();
    if let Some(coding) = coding.filter(|c| !c.eq_ignore_ascii_case("chunked")) {
        return Err(Failure::new(
            Kind::Unsupported,
            format!("Transfer-Encoding {} is not supported", shown(coding)),
        ));
    }
    if coding.is_some() {
        return match (dechunk(&response[header_len..]), end) {
            (Some(body), _) if body.len() > MAX_BODY => Err(Failure::new(
                Kind::BadResponse,
                format!("a body of {} bytes, over {MAX_BODY}", body.len()),
            )),
            (Some(body), _) => Ok(Cow::Owned(body)),
            (None, End::Stalled) => Err(stalled()),
            (None, End::Cut) => Err(Failure::new(
                Kind::TlsError,
                "the connection was cut in the body",
            )),
            (None, End::Complete | End::Enough) => Err(Failure::new(
                Kind::BadResponse,
                "a chunked body that is malformed or too long",
            )),
        };
    }
    let mut length = None;
    for value in field("content-length") {
        let Ok(n) = value.parse::<u64>() else {
            return Err(Failure::new(
                Kind::BadResponse,
                format!("Content-Length {}", shown(value)),
            ));
        };
        if length.is_some_and(|l| l != n) {
            return Err(Failure::new(
                Kind::BadResponse,
                "two different Content-Length values",
            ));
        }
        length = Some(n);
    }
    let too_large = |n: u64| {
        Failure::new(
            Kind::BadResponse,
            format!("a body of {n} bytes, over {MAX_BODY}"),
        )
    };
    let body = &response[header_len..];
    match length {
        Some(n) if n > MAX_BODY as u64 => Err(too_large(n)),
        Some(n) => {
            // At most MAX_BODY, so it fits.
            let n = n as usize;
            if body.len() >= n {
                return Ok(Cow::Borrowed(&body[..n]));
            }
            Err(match end {
                End::Stalled => stalled(),
                End::Cut => Failure::new(
                    Kind::TlsError,
                    format!(
                        "the connection was cut after {} of {n} body bytes",
                        body.len()
                    ),
                ),
                End::Complete | End::Enough => Failure::new(
                    Kind::BadResponse,
                    format!(
                        "the connection closed after {} of {n} body bytes",
                        body.len()
                    ),
                ),
            })
        }
        // The body ends with the connection.
        None => match end {
            End::Complete if body.len() > MAX_BODY => Err(too_large(body.len() as u64)),
            End::Complete if close_notify => Ok(Cow::Borrowed(body)),
            End::Complete => Err(Failure::new(
                Kind::BadResponse,
                "the body ends with the connection but without TLS close_notify: it may be cut",
            )),
            End::Enough => Err(Failure::new(
                Kind::BadResponse,
                format!("a body over {MAX_BODY} bytes"),
            )),
            End::Stalled => Err(stalled()),
            End::Cut => Err(Failure::new(
                Kind::TlsError,
                "the connection was cut in the body",
            )),
        },
    }
}

/// A header value from the server, safe to print: its start, with
/// anything but printable ASCII replaced.
fn shown(value: &str) -> String {
    value
        .chars()
        .take(SHOWN)
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use meltem_engine::diagnose::Fetch;
    use meltem_engine::{BlockSigns, Event};

    use super::*;

    fn upstream() -> Upstream {
        "https://dns.example/dns-query@10.0.2.7".parse().unwrap()
    }

    #[test]
    fn the_request_is_a_post_of_the_message() {
        let mut u = upstream();
        let r = request(&u, b"\x00\x00msg");
        assert_eq!(
            r,
            b"POST /dns-query HTTP/1.1\r\nHost: dns.example\r\n\
              Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n\
              Content-Length: 5\r\n\r\n\x00\x00msg"
        );
        u.port = 8443;
        let r = String::from_utf8_lossy(&request(&u, b"")).into_owned();
        assert!(r.contains("\r\nHost: dns.example:8443\r\n"), "{r}");
    }

    fn limits() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            answer: Duration::from_secs(4),
            stall: Duration::from_secs(10),
            signs: BlockSigns::default(),
            via: None,
            socket: meltem_config::SocketOptions::default(),
        }
    }

    /// The body of `response` read to its end (`close_notify` given).
    fn complete(response: &[u8]) -> Result<Cow<'_, [u8]>, Failure> {
        http_body(response, End::Complete, true, &limits())
    }

    fn kind(r: Result<Cow<'_, [u8]>, Failure>) -> Kind {
        r.unwrap_err().kind
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n";

    #[test]
    fn a_dns_message_with_its_length() {
        let r = [OK, b"Content-Length: 3\r\n\r\nabc"].concat();
        assert_eq!(*complete(&r).unwrap(), b"abc"[..]);
        // Parameters after `;`, any case; what follows the length is not
        // the body.
        let r = b"HTTP/1.1 200 OK\r\ncontent-type: Application/DNS-Message; x=1\r\n\
                  content-length:2\r\n\r\nabc";
        assert_eq!(*complete(r).unwrap(), b"ab"[..]);
        // The same length twice is still one length.
        let r = [OK, b"Content-Length: 1\r\nContent-Length: 1\r\n\r\na"].concat();
        assert_eq!(*complete(&r).unwrap(), b"a"[..]);
    }

    #[test]
    fn a_body_that_ends_with_the_connection() {
        let r = [OK, b"\r\nabc"].concat();
        assert_eq!(*complete(&r).unwrap(), b"abc"[..]);
        // Without close_notify the end may be a cut.
        let e = http_body(&r, End::Complete, false, &limits()).unwrap_err();
        assert_eq!(e.kind, Kind::BadResponse, "{e}");
        assert!(e.detail.contains("close_notify"), "{e}");
    }

    #[test]
    fn a_status_other_than_200() {
        let r = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        let e = complete(r).unwrap_err();
        assert_eq!((e.kind, e.detail.as_str()), (Kind::HttpStatus, "HTTP 500"));
        assert_eq!(
            kind(complete(b"HTTP/1.1 301 Moved\r\n\r\n")),
            Kind::HttpStatus
        );
        assert_eq!(kind(complete(b"SSH-2.0-x\r\n\r\n")), Kind::BadResponse);
    }

    #[test]
    fn a_body_of_another_type() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1\r\n\r\na";
        let e = complete(r).unwrap_err();
        assert_eq!(
            (e.kind, e.detail.as_str()),
            (Kind::BadContentType, "Content-Type text/html")
        );
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na";
        assert_eq!(kind(complete(r)), Kind::BadContentType);
        // A prefix is not the type; control characters are not shown.
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-messages\x1b[0m\r\n\r\na";
        let e = complete(r).unwrap_err();
        assert_eq!(e.detail, "Content-Type application/dns-messages?[0m", "{e}");
    }

    #[test]
    fn an_oversized_body() {
        let r = [OK, b"Content-Length: 65536\r\n\r\nabc"].concat();
        let e = http_body(&r, End::Enough, false, &limits()).unwrap_err();
        assert_eq!(e.kind, Kind::BadResponse, "{e}");
        assert!(e.detail.contains("65536 bytes, over 65535"), "{e}");
        let r = [OK, b"Content-Length: 65535\r\n\r\n", &[0; 65535]].concat();
        assert_eq!(complete(&r).unwrap().len(), 65535);
        // Without a length: more came than is kept, or the whole is longer.
        let r = [OK, b"\r\n", &[0; 65536]].concat();
        assert_eq!(
            kind(http_body(&r, End::Enough, false, &limits())),
            Kind::BadResponse
        );
        assert_eq!(kind(complete(&r)), Kind::BadResponse);
    }

    #[test]
    fn a_response_that_is_not_whole() {
        let r = [OK, b"Content-Length: 10\r\n\r\nabc"].concat();
        assert_eq!(kind(complete(&r)), Kind::BadResponse);
        assert_eq!(
            kind(http_body(&r, End::Stalled, false, &limits())),
            Kind::Timeout
        );
        assert_eq!(
            kind(http_body(&r, End::Cut, false, &limits())),
            Kind::TlsError
        );
        // No end of the header.
        assert_eq!(kind(complete(OK)), Kind::BadResponse);
        assert_eq!(
            kind(http_body(OK, End::Stalled, false, &limits())),
            Kind::Timeout
        );
        assert_eq!(
            kind(http_body(b"", End::Cut, false, &limits())),
            Kind::TlsError
        );
        let r = [OK, b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab"].concat();
        assert_eq!(kind(complete(&r)), Kind::BadResponse);
        let r = [OK, b"Content-Length: -1\r\n\r\n"].concat();
        assert_eq!(kind(complete(&r)), Kind::BadResponse);
    }

    #[test]
    fn a_chunked_body_is_put_together() {
        let chunked = |coding: &str, body: &str| {
            let head = format!("Transfer-Encoding: {coding}\r\n\r\n{body}");
            [OK, head.as_bytes()].concat()
        };
        let r = chunked("Chunked", "3\r\nabc\r\n0a;x=1\r\n0123456789\r\n0\r\n\r\n");
        assert_eq!(*complete(&r).unwrap(), b"abc0123456789"[..]);
        for body in [
            "3\r\nabc\r\n",
            "4\r\nabc\r\n0\r\n\r\n",
            "+3\r\nabc\r\n0\r\n\r\n",
        ] {
            let e = complete(&chunked("chunked", body)).unwrap_err();
            assert_eq!(e.kind, Kind::BadResponse, "{body:?}: {e}");
        }
        let e = complete(&chunked("gzip, chunked", "")).unwrap_err();
        assert_eq!(e.kind, Kind::Unsupported, "{e}");
        assert_eq!(e.detail, "Transfer-Encoding gzip, chunked is not supported");
    }

    fn exchange(fetch: Fetch, response: &[u8]) -> Exchange {
        Exchange {
            fetch,
            response: response.to_vec(),
            close_notify: false,
            unreached: None,
            session: None,
        }
    }

    #[test]
    fn a_body_that_is_not_a_dns_message() {
        let u = upstream();
        let read = |body: &[u8]| {
            let r = [
                OK,
                format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes(),
                body,
            ]
            .concat();
            let response = Fetch::Response {
                status: Some(200),
                bytes: 0,
                end: End::Complete,
            };
            message(
                &exchange(response, &r),
                &u,
                &limits(),
                "a.example",
                RecordType::A,
            )
        };
        let e = read(b"hello").unwrap_err();
        assert_eq!(e.kind, Kind::BadMessage);
        assert_eq!(e.detail, dns::Error::ShortHeader.to_string());
        // The answer to another question.
        let mut response = dns::query(0, "b.example", RecordType::A).unwrap();
        response[2] |= 0x80;
        assert_eq!(read(&response).unwrap_err().kind, Kind::BadMessage);
        // The one asked, as a response with no record.
        let mut response = dns::query(0, "a.example", RecordType::A).unwrap();
        response[2] |= 0x80;
        assert_eq!(read(&response).unwrap().addrs, Vec::<IpAddr>::new());
    }

    #[test]
    fn a_connection_without_a_response_fails_in_the_shared_words() {
        let u = upstream();
        let refused = exchange(Fetch::Refused(Event::ConnectError), b"");
        assert_eq!(
            body(&refused, &u, &limits()).unwrap_err().to_string(),
            "connect_error: no TCP connection to 10.0.2.7:443"
        );
    }
}
