//! The open-file limit of the process (connection lifecycle, step 1: the
//! soft `RLIMIT_NOFILE` is raised to the hard limit at start-up). It lives
//! here because this is the only crate allowed to call `libc` unsafely.

use std::io;

/// The soft limit is never raised above this, even when the hard limit is
/// higher or unlimited: far more descriptors than `max_connections` can use.
pub const NOFILE_TARGET_MAX: u64 = 1 << 21;

/// `RLIMIT_NOFILE` around a [`raise_nofile_limit`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileLimit {
    /// Soft limit before the call.
    pub before: u64,
    /// Soft limit after the call.
    pub after: u64,
    /// Hard limit (`u64::MAX` for unlimited).
    pub hard: u64,
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit, capped at
/// [`NOFILE_TARGET_MAX`]. A soft limit that is already that high is left
/// alone; the hard limit is never changed, so no privilege is needed.
pub fn raise_nofile_limit() -> io::Result<NofileLimit> {
    let current = getrlimit_nofile()?;
    let target = current.rlim_max.min(NOFILE_TARGET_MAX);
    if target <= current.rlim_cur {
        return Ok(NofileLimit {
            before: current.rlim_cur,
            after: current.rlim_cur,
            hard: current.rlim_max,
        });
    }
    setrlimit_nofile(&libc::rlimit {
        rlim_cur: target,
        rlim_max: current.rlim_max,
    })?;
    Ok(NofileLimit {
        before: current.rlim_cur,
        after: getrlimit_nofile()?.rlim_cur,
        hard: current.rlim_max,
    })
}

fn getrlimit_nofile() -> io::Result<libc::rlimit> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable `rlimit` that lives for the whole
    // call; getrlimit(2) only writes one `rlimit` through the pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lim)
}

fn setrlimit_nofile(lim: &libc::rlimit) -> io::Result<()> {
    // SAFETY: `lim` points to a valid `rlimit` for the whole call;
    // setrlimit(2) only reads it.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, lim) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raises_the_soft_limit_to_the_hard_one() {
        let lim = raise_nofile_limit().unwrap();
        assert!(lim.after >= lim.before, "{lim:?}");
        assert!(lim.after <= lim.hard, "{lim:?}");
        assert_eq!(lim.after, lim.before.max(lim.hard.min(NOFILE_TARGET_MAX)));
        // A second call has nothing left to do.
        let again = raise_nofile_limit().unwrap();
        assert_eq!(again.before, again.after);
        assert_eq!(again.after, lim.after);
    }
}
