//! QUIC Initial packets: a client's datagrams, or (by the first byte) what
//! they hold inside the encryption, several in a row. The rest of the input
//! is cut up by two-byte lengths.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::quic::{CRYPTO_MAX, Reader, connection};

fuzz_target!(|data: &[u8]| {
    let Some((&kind, mut rest)) = data.split_first() else {
        return;
    };
    let mut reader = Reader::new();
    while let Some((len, more)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len)).min(more.len());
        let (piece, next) = more.split_at(len);
        rest = next;
        let mut read = |piece: &[u8]| {
            if kind & 1 == 0 {
                if let Some((id, _)) = connection(piece) {
                    assert!(id.len() <= 20);
                }
                reader.read(piece)
            } else {
                reader.read_payload(piece)
            }
        };
        let Ok(Some(hello)) = read(piece) else {
            continue;
        };
        let [1, a, b, c, ..] = hello.message[..] else {
            panic!("not a ClientHello");
        };
        let body = u32::from_be_bytes([0, a, b, c]) as usize;
        assert_eq!(hello.message.len(), body + 4);
        assert!(hello.message.len() <= CRYPTO_MAX);
        if let Some(sni) = &hello.sni {
            assert_eq!(hello.message[sni.host.clone()], sni.name);
        }
        assert_eq!(read(piece), Ok(Some(hello)));
    }
});
