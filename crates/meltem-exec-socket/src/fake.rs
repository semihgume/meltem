//! The "send, then rewrite" primitive behind fake packets: a page of memory is
//! spliced into the socket, so the kernel's send queue refers to the page
//! instead of holding a copy; what is written to the page afterwards is what a
//! retransmission carries. The first transmission is made to fail on purpose,
//! by a low TTL or by a `TCP_MD5SIG` signature the peer does not expect.
//!
//! `vmsplice(2)` says gifted memory must not be modified, so this relies on
//! behaviour the kernel does not promise: the deep self-test (ST7) checks it
//! on the running kernel.

use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::ptr::{self, NonNull};

use socket2::SockAddr;

/// Longest key `TCP_MD5SIG` takes (`TCP_MD5SIG_MAXKEYLEN`).
const MD5_KEY_MAX: usize = 80;

/// Whole pages of anonymous memory whose bytes can be spliced into a socket
/// and rewritten afterwards. Unmapped on drop, with the mapped length.
#[derive(Debug)]
pub struct FakePage {
    addr: NonNull<libc::c_void>,
    /// Mapped length: a multiple of the page size, never zero.
    mapped: usize,
}

// SAFETY: the struct owns its mapping and nothing else has the address, so
// it can move to another thread like any owned buffer.
unsafe impl Send for FakePage {}
// SAFETY: a shared reference only reads the address and the length; the
// one method that writes to the pages takes `&mut self`.
unsafe impl Sync for FakePage {}

impl FakePage {
    /// Map enough pages for `capacity` bytes.
    pub fn new(capacity: usize) -> io::Result<Self> {
        let page = page_size()?;
        let mapped = capacity
            .max(1)
            .checked_next_multiple_of(page)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "fake page too large"))?;
        // SAFETY: an anonymous private mapping at an address the kernel
        // picks touches no existing memory; `mapped` is a non-zero multiple
        // of the page size.
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let addr =
            NonNull::new(addr).ok_or_else(|| io::Error::other("mmap returned a null address"))?;
        Ok(FakePage { addr, mapped })
    }

    /// How many bytes the pages hold.
    pub fn capacity(&self) -> usize {
        self.mapped
    }

    /// Copy `data` to the start of the pages.
    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > self.mapped {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "data longer than the fake page",
            ));
        }
        // SAFETY: the mapping is `mapped` bytes long, readable and writable,
        // and lives until drop; `data` is at most that long and cannot
        // overlap a mapping only this struct has the address of.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), self.addr.as_ptr().cast(), data.len()) };
        Ok(())
    }

    /// Queue the first `len` bytes of the pages on a blocking `sock`
    /// without copying them; `more` as in [`FakePage::splice_some`].
    pub fn splice_to(&self, sock: BorrowedFd<'_>, len: usize, more: bool) -> io::Result<()> {
        let mut done = 0usize;
        while done < len {
            done = done.saturating_add(self.splice_some(sock, done..len, more)?);
        }
        Ok(())
    }

    /// Queue bytes `range` of the pages on `sock` without copying them, as
    /// far as one `splice` goes: `vmsplice` into a pipe, then `splice` from
    /// the pipe to the socket. Returns how many bytes the socket took, at
    /// least one; what stayed in the pipe is dropped with it and has to be
    /// queued again. A non-blocking socket with a full send buffer gives
    /// `WouldBlock`. With `more`, the kernel holds back a segment that is
    /// not full until the next send.
    pub fn splice_some(
        &self,
        sock: BorrowedFd<'_>,
        range: core::ops::Range<usize>,
        more: bool,
    ) -> io::Result<usize> {
        if range.end > self.mapped || range.start >= range.end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "range beyond the fake page",
            ));
        }
        let (reader, writer) = io::pipe()?;
        let iov = libc::iovec {
            // SAFETY: `start < end <= mapped`, so the address stays inside
            // the mapping.
            iov_base: unsafe { self.addr.as_ptr().byte_add(range.start) },
            iov_len: range.len(),
        };
        // SAFETY: `writer` is an open pipe end; `iov` is one live iovec that
        // describes memory inside the mapping, which outlives the call.
        // SPLICE_F_NONBLOCK: a range longer than the pipe is queued in
        // part instead of blocking with nobody reading the pipe.
        let queued = unsafe {
            libc::vmsplice(
                writer.as_fd().as_raw_fd(),
                &raw const iov,
                1,
                libc::SPLICE_F_GIFT | libc::SPLICE_F_NONBLOCK,
            )
        };
        let queued = positive(queued, "vmsplice")?;
        // SAFETY: both descriptors are open for the call; the null offsets
        // tell the kernel to use (and need) no file offsets.
        let moved = unsafe {
            libc::splice(
                reader.as_fd().as_raw_fd(),
                ptr::null_mut(),
                sock.as_raw_fd(),
                ptr::null_mut(),
                queued,
                if more { libc::SPLICE_F_MORE } else { 0 },
            )
        };
        positive(moved, "splice")
    }
}

impl Drop for FakePage {
    fn drop(&mut self) {
        // SAFETY: `addr` and `mapped` are exactly what `mmap` returned and
        // was asked for, and nothing else unmaps them. Pages the kernel
        // still refers to from a send queue stay alive until it lets go.
        unsafe { libc::munmap(self.addr.as_ptr(), self.mapped) };
    }
}

/// A system call's byte count: an error for -1, and for 0 too, which here
/// would mean no progress.
fn positive(n: isize, what: &str) -> io::Result<usize> {
    match usize::try_from(n) {
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("{what} moved no bytes"),
        )),
        Ok(n) => Ok(n),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

fn page_size() -> io::Result<usize> {
    // SAFETY: `sysconf` only reads its argument.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|s| *s > 0)
        .ok_or_else(|| io::Error::other("no page size"))
}

/// `struct tcp_md5sig` of `linux/tcp.h`.
#[repr(C)]
struct TcpMd5Sig {
    addr: libc::sockaddr_storage,
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: libc::c_int,
    key: [u8; MD5_KEY_MAX],
}

/// A key for [`set_md5`] that nobody else has. It protects nothing: the
/// segment is there to be dropped. But a box on the path that knew the key
/// could compute the signature itself and tell the fake from it, so it is
/// not a constant.
pub fn random_key() -> [u8; 8] {
    // Every `RandomState` hashes with keys of its own, taken from the
    // system's random bytes.
    RandomState::new().build_hasher().finish().to_ne_bytes()
}

/// Sign what `sock` sends to `peer` with `key` (`TCP_MD5SIG`, RFC 2385); an
/// empty key removes the signature. A peer that has no key for this
/// connection drops signed segments (Linux does; a system that ignores the
/// option takes them). While the key is set the kernel also drops what the
/// peer sends, which is not signed; it sends that again.
pub fn set_md5(sock: BorrowedFd<'_>, peer: SocketAddr, key: &[u8]) -> io::Result<()> {
    let keylen = u16::try_from(key.len())
        .ok()
        .filter(|l| usize::from(*l) <= MD5_KEY_MAX)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MD5 key too long"))?;
    // SAFETY: the struct is repr(C) and made of integers, byte arrays and
    // `sockaddr_storage`, for all of which all-zero is a valid value.
    let mut sig: TcpMd5Sig = unsafe { mem::zeroed() };
    let peer = SockAddr::from(peer);
    // SAFETY: `peer` holds `peer.len()` initialised bytes of a socket
    // address, which is never longer than `sockaddr_storage`; the two do
    // not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            peer.as_ptr().cast::<u8>(),
            (&raw mut sig.addr).cast::<u8>(),
            peer.len() as usize,
        );
    }
    sig.keylen = keylen;
    for (to, from) in sig.key.iter_mut().zip(key) {
        *to = *from;
    }
    // The struct is 216 bytes, so the conversion cannot truncate.
    const LEN: libc::socklen_t = mem::size_of::<TcpMd5Sig>() as libc::socklen_t;
    // SAFETY: `sock` is open for the borrow's lifetime; `sig` is a live
    // local of exactly `LEN` bytes that the kernel only reads.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MD5SIG,
            (&raw const sig).cast(),
            LEN,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_holds_whole_pages() {
        let page = page_size().unwrap();
        assert_eq!(FakePage::new(0).unwrap().capacity(), page);
        assert_eq!(FakePage::new(1).unwrap().capacity(), page);
        assert_eq!(FakePage::new(page).unwrap().capacity(), page);
        assert_eq!(FakePage::new(page + 1).unwrap().capacity(), 2 * page);
        assert!(FakePage::new(usize::MAX).is_err());
    }

    #[test]
    fn writes_and_lengths_past_the_page_are_refused() {
        let mut page = FakePage::new(1).unwrap();
        let too_long = vec![0u8; page.capacity() + 1];
        assert!(page.write(&too_long).is_err());
        assert!(page.write(&too_long[1..]).is_ok());
        let (_r, w) = io::pipe().unwrap();
        assert!(
            page.splice_to(w.as_fd(), page.capacity() + 1, false)
                .is_err()
        );
        assert!(page.splice_some(w.as_fd(), 3..3, false).is_err());
    }

    #[test]
    fn random_keys_differ() {
        assert_ne!(random_key(), random_key());
    }

    #[test]
    fn a_key_longer_than_the_kernel_takes_is_refused() {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = sock.local_addr().unwrap();
        let err = set_md5(sock.as_fd(), peer, &[1u8; MD5_KEY_MAX + 1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
