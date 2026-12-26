//! DNS over TLS (RFC 7858), the wire format of [`crate::lookup`]: the A
//! and the AAAA query of a lookup both written on one verified TLS
//! connection ([`Client::exchange`]), each message with its two-byte length
//! ([`dns_stream`]), and the answers matched to the queries by their ids in
//! whatever order they come. The hello offers no ALPN ([`Speak`]).
//!
//! What the server sends must be answers to the two queries: a message
//! with an id neither query waits for (or one already answered), a length
//! of 0 or below a DNS header, or the connection's end inside a message is
//! `bad_response` for the queries still waiting, and reading stops there.
//! An answer of a query's id that is not a response to it is that query's
//! `bad_message`; a truncated one (TC) is its `bad_response`, as over TLS
//! the whole answer must come. A query the connection ended before is
//! failed, the other answered: a partial lookup, as for DNS over HTTPS.

use anyhow::{Context, Result};
use meltem_engine::Proto;
use meltem_engine::diagnose::End;
use meltem_proto::dns::{self, Answer, RecordType};
use meltem_proto::dns_stream::{self, Frame, MAX_FRAME_LEN};
use meltem_strategy::Op;

use crate::fetch::{Client, Exchange, Limits, Session, Speak, Target};
use crate::lookup::{
    Attempt, Both, Failure, Kind, Upstream, response_end, type_name, without_addresses,
};

/// The queries of a lookup, in the order they are written.
const TYPES: [RecordType; 2] = [RecordType::A, RecordType::Aaaa];

/// The queries of one lookup.
struct Queries {
    ids: [u16; 2],
    /// Of the first `count` of [`TYPES`], as they are written.
    request: Vec<u8>,
    count: usize,
}

impl Queries {
    /// For `name`: A, and AAAA too with `aaaa`.
    fn new(client: &Client, name: &str, aaaa: bool) -> Result<Queries> {
        let mut random = [0u8; 4];
        client.random(&mut random)?;
        let ids = ids(random);
        let count = if aaaa { 2 } else { 1 };
        let mut request = Vec::new();
        for (id, rtype) in ids.into_iter().zip(TYPES).take(count) {
            let msg = dns::query(id, name, rtype)
                .map(dns::pad)
                .with_context(|| format!("{name}: no DNS query"))?;
            request.extend(dns_stream::encode(&msg).context("a DNS query too long (bug)")?);
        }
        Ok(Queries {
            ids,
            request,
            count,
        })
    }

    fn speak(&self) -> Speak {
        Speak::DnsMessages {
            count: self.count,
            first: self.ids[0],
        }
    }

    /// The answers an exchange brought.
    fn answers(
        &self,
        exchange: &Exchange,
        upstream: &Upstream,
        limits: &Limits,
        name: &str,
    ) -> Result<Both, Failure> {
        let end = response_end(exchange, upstream, limits)?;
        Ok(answers(
            &exchange.response,
            end,
            limits,
            name,
            &self.ids[..self.count],
        ))
    }
}

/// The lookup's queries on the open connection `session`: the result and
/// the connection, if it is still open. `None` when the server had closed
/// it.
pub(crate) async fn query_on(
    session: Session,
    client: &Client,
    upstream: &Upstream,
    name: &str,
    aaaa: bool,
    limits: &Limits,
) -> Result<Option<(Both, Option<Session>)>> {
    let queries = Queries::new(client, name, aaaa)?;
    let mut exchange = session
        .ask(
            &queries.request,
            limits,
            TYPES.len() * MAX_FRAME_LEN,
            queries.speak(),
        )
        .await?;
    if exchange.no_byte() {
        return Ok(None);
    }
    let both = match queries.answers(&exchange, upstream, limits, name) {
        Ok(both) => both,
        Err(f) => (Err(f.clone()), Err(f)),
    };
    Ok(Some((both, exchange.session.take())))
}

/// One attempt of a lookup: its queries on one new connection, the hello
/// sent with `ops`. Also the connection, if the server keeps it open.
pub(crate) async fn query(
    client: &Client,
    upstream: &Upstream,
    name: &str,
    aaaa: bool,
    ops: Vec<Op>,
    limits: Limits,
) -> Result<(Attempt<Both>, Option<Session>)> {
    let queries = Queries::new(client, name, aaaa)?;
    let target = Target {
        name: upstream.name.clone(),
        ip: upstream.ip,
        port: upstream.port,
        proto: Proto::Tls,
        path: String::new(),
    };
    let mut exchange = client
        .exchange(
            &target,
            &ops,
            &queries.request,
            &limits,
            TYPES.len() * MAX_FRAME_LEN,
            queries.speak(),
        )
        .await?;
    let answers = queries.answers(&exchange, upstream, &limits, name);
    let session = exchange.session.take();
    Ok((Attempt::of(&exchange, answers), session))
}

/// The ids of the A and the AAAA query from four random bytes: neither 0,
/// not the same.
fn ids(random: [u8; 4]) -> [u16; 2] {
    let a = u16::from_be_bytes([random[0], random[1]]).max(1);
    let b = match u16::from_be_bytes([random[2], random[3]]) {
        b if b == 0 || b == a => a.wrapping_add(1).max(1),
        b => b,
    };
    [a, b]
}

/// The answers to the queries `ids` (A, AAAA) for `name` in `stream`, the
/// bytes that came for them, whose reading ended as `end` says. For an AAAA
/// query that was not made (one id), an answer without addresses.
fn answers(stream: &[u8], end: End, limits: &Limits, name: &str, ids: &[u16]) -> Both {
    let mut got: [Option<Result<Answer, Failure>>; 2] = [None, None];
    let mut rest = stream;
    // Why the queries still waiting got no answer.
    let unanswered = loop {
        if got[..ids.len()].iter().all(Option::is_some) {
            break None;
        }
        match dns_stream::decode(rest) {
            Err(e) => break Some(Failure::new(Kind::BadResponse, e.to_string())),
            Ok(Frame::Incomplete { len }) => break Some(ended(end, rest.len(), len, limits)),
            Ok(Frame::Message {
                message,
                rest: next,
            }) => {
                rest = next;
                // A message holds at least a header.
                let id = u16::from_be_bytes([message[0], message[1]]);
                let waiting = (0..ids.len()).find(|&i| ids[i] == id && got[i].is_none());
                let Some(i) = waiting else {
                    break Some(Failure::new(
                        Kind::BadResponse,
                        format!("an answer with id {id:#06x}, which no query waits for"),
                    ));
                };
                got[i] = Some(answer(message, id, name, TYPES[i]));
            }
        }
    };
    if ids.len() == 1 {
        got[1] = got[0].clone().map(|a| a.map(without_addresses));
    }
    let [a, aaaa] = got.map(|g| {
        g.unwrap_or_else(|| {
            Err(unanswered
                .clone()
                .unwrap_or_else(|| Failure::new(Kind::BadResponse, "no answer (bug)")))
        })
    });
    (a, aaaa)
}

/// The answer of the query `id` for `name` and `rtype`.
fn answer(message: &[u8], id: u16, name: &str, rtype: RecordType) -> Result<Answer, Failure> {
    match dns::parse_response(message, id, name, rtype) {
        Ok(a) if a.truncated => Err(Failure::new(
            Kind::BadResponse,
            format!(
                "the {} answer is truncated (TC): over TLS it must come whole",
                type_name(rtype)
            ),
        )),
        Ok(a) => Ok(a),
        Err(e) => Err(Failure::new(Kind::BadMessage, e.to_string())),
    }
}

/// Why a query got no answer before reading ended as `end` says, with
/// `have` bytes of the next message in (`len`: its length, once known).
fn ended(end: End, have: usize, len: Option<u16>, limits: &Limits) -> Failure {
    let inside = match (have, len) {
        (0, _) => String::new(),
        (n, Some(len)) => format!(" inside a message ({n} of its {} bytes)", 2 + len as usize),
        (n, None) => format!(" inside a message ({n} of its 2 length bytes)"),
    };
    match end {
        End::Stalled => Failure::new(
            Kind::Timeout,
            format!(
                "nothing from the server for {}{inside}",
                meltem_config::format_duration(limits.stall)
            ),
        ),
        End::Cut => Failure::new(
            Kind::TlsError,
            format!("the connection was cut before the answer{inside}"),
        ),
        End::Complete => Failure::new(
            Kind::BadResponse,
            format!("the connection closed before the answer{inside}"),
        ),
        // Two messages fit in what is kept: not reached.
        End::Enough => Failure::new(
            Kind::BadResponse,
            format!("more than {} bytes of answers", TYPES.len() * MAX_FRAME_LEN),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use meltem_engine::BlockSigns;

    use super::*;

    const NAME: &str = "a.example";
    const IDS: [u16; 2] = [0x1234, 0xbeef];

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

    /// The answer to the query `id` of `rtype`: `addr` (TTL 60), or none.
    fn response(id: u16, rtype: RecordType, addr: Option<&str>) -> Vec<u8> {
        let mut m = dns::query(id, NAME, rtype).unwrap();
        m[2] |= 0x80;
        if let Some(addr) = addr {
            let rdata = match addr.parse::<IpAddr>().unwrap() {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            m[7] = 1;
            m.extend_from_slice(&[0xc0, 12]);
            m.extend_from_slice(&rtype.code().to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
            m.extend_from_slice(&rdata);
        }
        m
    }

    fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
        messages
            .iter()
            .flat_map(|m| dns_stream::encode(m).unwrap())
            .collect()
    }

    fn a() -> Vec<u8> {
        response(IDS[0], RecordType::A, Some("192.0.2.1"))
    }

    fn aaaa() -> Vec<u8> {
        response(IDS[1], RecordType::Aaaa, Some("2001:db8::1"))
    }

    fn read(stream: &[u8], end: End) -> Both {
        answers(stream, end, &limits(), NAME, &IDS)
    }

    fn addrs(r: &Result<Answer, Failure>) -> Vec<String> {
        r.as_ref()
            .unwrap()
            .addrs
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn failure(r: &Result<Answer, Failure>) -> String {
        r.as_ref().unwrap_err().to_string()
    }

    #[test]
    fn the_ids_are_distinct_and_not_zero() {
        assert_eq!(ids([0x12, 0x34, 0xbe, 0xef]), [0x1234, 0xbeef]);
        assert_eq!(ids([0, 0, 0, 0]), [1, 2]);
        assert_eq!(ids([0, 7, 0, 7]), [7, 8]);
        assert_eq!(ids([0xff, 0xff, 0xff, 0xff]), [0xffff, 1]);
        assert_eq!(ids([0xff, 0xff, 0, 0]), [0xffff, 1]);
        for random in [[1, 2, 3, 4], [0, 1, 0, 0], [0, 0, 0, 1]] {
            let [x, y] = ids(random);
            assert!(x != 0 && y != 0 && x != y, "{random:?}");
        }
    }

    #[test]
    fn answers_are_matched_by_id_in_any_order() {
        for stream in [framed(&[a(), aaaa()]), framed(&[aaaa(), a()])] {
            let (x, y) = read(&stream, End::Complete);
            assert_eq!(addrs(&x), ["192.0.2.1"]);
            assert_eq!(addrs(&y), ["2001:db8::1"]);
        }
        // Bytes after both answers are not read.
        let mut stream = framed(&[a(), aaaa()]);
        stream.extend_from_slice(&[0, 0, 9]);
        assert!(read(&stream, End::Complete).1.is_ok());
    }

    #[test]
    fn an_answer_with_an_unknown_id_ends_the_reading() {
        let other = response(0x0bad, RecordType::A, Some("192.0.2.9"));
        let (x, y) = read(&framed(&[other.clone(), a()]), End::Complete);
        let why = "bad_response: an answer with id 0x0bad, which no query waits for";
        assert_eq!((failure(&x), failure(&y)), (why.to_owned(), why.to_owned()));
        // After the A answer: the AAAA query's failure only.
        let (x, y) = read(&framed(&[a(), other]), End::Complete);
        assert_eq!(addrs(&x), ["192.0.2.1"]);
        assert_eq!(failure(&y), why);
        // A second answer to the same query.
        let (x, y) = read(&framed(&[a(), a()]), End::Complete);
        assert!(x.is_ok());
        assert_eq!(
            failure(&y),
            "bad_response: an answer with id 0x1234, which no query waits for"
        );
    }

    #[test]
    fn a_stream_that_is_not_dns_messages_is_a_bad_response() {
        let (x, y) = read(&[0, 0, 1, 2], End::Complete);
        assert_eq!(failure(&x), "bad_response: a DNS message length of 0");
        assert_eq!(failure(&y), failure(&x));
        let (x, _) = read(&[0, 5, 1, 2, 3, 4, 5], End::Complete);
        assert_eq!(
            failure(&x),
            "bad_response: a DNS message length of 5, shorter than the 12-byte header"
        );
        // After the A answer.
        let stream = [framed(&[a()]), vec![0, 3, 1, 2, 3]].concat();
        let (x, y) = read(&stream, End::Complete);
        assert!(x.is_ok());
        assert!(failure(&y).contains("length of 3"), "{y:?}");
    }

    #[test]
    fn an_answer_that_does_not_answer_its_query_is_a_bad_message() {
        // The id of the A query, the question of another name.
        let mut wrong = dns::query(IDS[0], "b.example", RecordType::A).unwrap();
        wrong[2] |= 0x80;
        let (x, y) = read(&framed(&[wrong, aaaa()]), End::Complete);
        assert_eq!(x.unwrap_err().kind, Kind::BadMessage);
        assert!(y.is_ok());
        // A query, not a response.
        let query = dns::query(IDS[1], NAME, RecordType::Aaaa).unwrap();
        let (x, y) = read(&framed(&[a(), query]), End::Complete);
        assert!(x.is_ok());
        assert_eq!(
            failure(&y),
            format!("bad_message: {}", dns::Error::NotResponse)
        );
    }

    #[test]
    fn a_truncated_answer_is_a_bad_response() {
        let mut tc = aaaa();
        tc[2] |= 0x02;
        let (x, y) = read(&framed(&[a(), tc]), End::Complete);
        assert!(x.is_ok());
        assert_eq!(
            failure(&y),
            "bad_response: the AAAA answer is truncated (TC): over TLS it must come whole"
        );
    }

    #[test]
    fn a_connection_that_ends_after_one_answer_leaves_the_other_query_failed() {
        let (x, y) = read(&framed(&[a()]), End::Complete);
        assert_eq!(addrs(&x), ["192.0.2.1"]);
        assert_eq!(
            failure(&y),
            "bad_response: the connection closed before the answer"
        );
        // Reversed, and inside the second message.
        let stream = framed(&[aaaa(), a()]);
        let cut = &stream[..stream.len() - 3];
        let (x, y) = read(cut, End::Complete);
        assert!(y.is_ok());
        assert_eq!(
            failure(&x),
            format!(
                "bad_response: the connection closed before the answer inside a message ({} of its {} bytes)",
                a().len() - 1,
                a().len() + 2
            )
        );
        let (x, _) = read(&framed(&[a()])[..1], End::Complete);
        assert_eq!(
            failure(&x),
            "bad_response: the connection closed before the answer inside a message (1 of its 2 length bytes)"
        );
        // A reset, a stall.
        let (_, y) = read(&framed(&[a()]), End::Cut);
        assert_eq!(
            failure(&y),
            "tls_error: the connection was cut before the answer"
        );
        let (x, y) = read(&[], End::Stalled);
        assert_eq!(failure(&x), "timeout: nothing from the server for 10s");
        assert_eq!(failure(&y), failure(&x));
    }
}
