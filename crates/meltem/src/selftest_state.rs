//! The self-test at start, and its state file `selftest.v1.json` in the state
//! directory.
//!
//! The deep checks wait for a retransmission (about 200 ms), and what they
//! show changes with the kernel only. So once they have passed they are
//! taken from the file until the kernel's release string is another one.
//! The basic checks run at every start: they notice a sandbox that refuses
//! a system call. A failure is never taken from the file for ST7 and ST8
//! (they run again); ST6, which only `meltem selftest --deep` runs, is.
//!
//! The file holds the kernel's release string and the results, nothing of
//! the network. Without a state directory, or with a file that cannot be
//! read or written, the deep checks simply run at every start.

use std::path::{Path, PathBuf};

use meltem_exec_socket::selftest::{self, Check, DEEP_CAPABILITIES, Report, Status};
use meltem_strategy::Capability;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::cache_file;

/// Raised when a deep check changes, so that results of an older check do
/// not count.
const VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct State {
    version: u32,
    /// `/proc/sys/kernel/osrelease`.
    kernel: String,
    checks: Vec<Saved>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    id: String,
    pass: bool,
    detail: String,
}

/// The kernel's release string; empty if it cannot be read.
pub fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn path() -> Option<PathBuf> {
    Some(meltem_config::state_dir()?.join("selftest.v1.json"))
}

/// The self-test operations with these needs call for: the basic checks,
/// the deep ones too when a need is a deep capability (from the file if
/// they passed on this kernel), and the ST6 of the last `meltem selftest
/// --deep` on this kernel.
pub fn run_for<'a>(needs: impl IntoIterator<Item = &'a Capability>) -> Report {
    let deep = needs.into_iter().any(|c| DEEP_CAPABILITIES.contains(c));
    run_with(deep, path().as_deref(), &kernel())
}

fn run_with(deep: bool, path: Option<&Path>, kernel: &str) -> Report {
    let saved = path.map(|p| load(p, kernel)).unwrap_or_default();
    let take = |id: &str| saved.iter().find(|c| c.id == id).cloned();
    let passed = |id: &str| take(id).filter(|c| c.status == Status::Pass).map(noted);
    let mut report = match (deep, passed("ST8"), passed("ST7")) {
        (true, Some(st8), Some(st7)) => {
            let mut report = selftest::run_basic();
            report.checks.extend([st8, st7]);
            report
        }
        (true, ..) => {
            let report = selftest::run_deep();
            if let Some(path) = path {
                store(path, kernel, report.checks.iter().chain(take("ST6").iter()));
            }
            report
        }
        (false, ..) => selftest::run_basic(),
    };
    report.checks.extend(take("ST6").map(noted));
    report
}

/// A check of the file, marked as one; a failure with the way to test again.
fn noted(mut check: Check) -> Check {
    check.detail += match check.status {
        Status::Fail => " (saved result; `meltem selftest --deep` tests again)",
        _ => " (saved result)",
    };
    check
}

/// `meltem selftest --deep`: every check, now, and the results to the file.
/// Must be called before the process has a second thread.
pub fn run_all() -> Report {
    let mut report = selftest::run_all();
    if let Some(path) = path() {
        store_all(&path, &kernel(), &mut report);
    }
    report
}

/// Store the checks of a full run. An ST6 that could not be run says nothing
/// against the last one that could: its result stays in the file, and a
/// failure is shown.
fn store_all(path: &Path, kernel: &str, report: &mut Report) {
    let skipped = |c: &&mut Check| c.id == "ST6" && c.status == Status::Skipped;
    let last = load(path, kernel).into_iter().find(|c| c.id == "ST6");
    let kept = match (report.checks.iter_mut().find(skipped), last) {
        (Some(st6), Some(last)) => {
            if last.status == Status::Fail {
                st6.detail += &format!("; its last failure still counts: {}", last.detail);
            }
            Some(last)
        }
        _ => None,
    };
    store(path, kernel, report.checks.iter().chain(&kept));
}

/// The deep checks of the file; none if it is of another kernel, another
/// version, or cannot be used.
fn load(path: &Path, kernel: &str) -> Vec<Check> {
    let state: State = match cache_file::read(path) {
        Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
            Ok(state) => state,
            Err(e) => {
                debug!("self-test state file: {e}");
                return Vec::new();
            }
        },
        Ok(None) => return Vec::new(),
        Err(e) => {
            debug!("self-test state file: {e}");
            return Vec::new();
        }
    };
    if state.version != VERSION || state.kernel != kernel || kernel.is_empty() {
        debug!("self-test state file: from another kernel or version, not used");
        return Vec::new();
    }
    state
        .checks
        .into_iter()
        .filter_map(|c| {
            let status = if c.pass { Status::Pass } else { Status::Fail };
            Check::deep(&c.id, status, c.detail)
        })
        .collect()
}

/// Write the deep checks that gave a result.
fn store<'a>(path: &Path, kernel: &str, checks: impl Iterator<Item = &'a Check>) {
    let checks: Vec<Saved> = checks
        .filter(|c| c.deep && matches!(c.status, Status::Pass | Status::Fail))
        .map(|c| Saved {
            id: c.id.to_owned(),
            pass: c.status == Status::Pass,
            detail: c.detail.clone(),
        })
        .collect();
    let state = State {
        version: VERSION,
        kernel: kernel.to_owned(),
        checks,
    };
    let written = serde_json::to_string_pretty(&state)
        .map_err(std::io::Error::other)
        .and_then(|text| cache_file::write(path, &(text + "\n")));
    if let Err(e) = written {
        debug!("self-test state file: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("meltem-selftest-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Dir(d)
    }

    fn detail<'a>(r: &'a Report, id: &str) -> &'a str {
        r.checks
            .iter()
            .find(|c| c.id == id)
            .map_or("absent", |c| &c.detail)
    }

    #[test]
    fn a_passed_deep_test_is_not_repeated_on_the_same_kernel() {
        let d = dir("repeat");
        let path = d.0.join("meltem/selftest.v1.json");
        let first = run_with(true, Some(&path), "1.2.3");
        assert!(!detail(&first, "ST7").contains("saved"), "{first:?}");
        assert!(first.available().contains(&Capability::SpliceFake));

        let again = run_with(true, Some(&path), "1.2.3");
        assert!(
            detail(&again, "ST7").ends_with("(saved result)"),
            "{again:?}"
        );
        assert_eq!(again.available(), first.available());
        assert!(again.is_deep());
        // Without a need for them the deep checks stay out.
        let basic = run_with(false, Some(&path), "1.2.3");
        assert_eq!(detail(&basic, "ST7"), "absent");
        assert!(!basic.available().contains(&Capability::SpliceFake));
        // Another kernel, a file that is none, an unknown kernel, no file.
        let other = run_with(true, Some(&path), "1.2.4");
        assert!(!detail(&other, "ST7").contains("saved"));
        std::fs::write(&path, "{").unwrap();
        assert!(!detail(&run_with(true, Some(&path), "1.2.4"), "ST7").contains("saved"));
        assert!(load(&path, "").is_empty());
        assert!(
            run_with(true, None, "1.2.4")
                .available()
                .contains(&Capability::Md5Sig)
        );
    }

    #[test]
    fn a_saved_failure_counts_for_st6_only() {
        let d = dir("failed");
        let path = d.0.join("selftest.v1.json");
        let failed = |id| Check::deep(id, Status::Fail, "for the test".to_owned()).unwrap();
        store(
            &path,
            "k",
            [failed("ST6"), failed("ST7"), failed("ST8")].iter(),
        );
        let again = "for the test (saved result; `meltem selftest --deep` tests again)";
        // ST7 and ST8 run again and pass; ST6 takes its capability away.
        for deep in [true, false] {
            let r = run_with(deep, Some(&path), "k");
            assert_eq!(detail(&r, "ST6"), again);
            assert!(!r.available().contains(&Capability::PerSendTtl));
            assert_eq!(r.available().contains(&Capability::SpliceFake), deep);
            assert!(r.lost_a_capability());
        }
        // The deep run kept ST6 in the file, its note once.
        let r = run_with(true, Some(&path), "k");
        assert_eq!(detail(&r, "ST6"), again);
        assert!(detail(&r, "ST7").ends_with("(saved result)"));
        // An ST6 that could not run leaves the last result as it was.
        let mut report = selftest::run_basic();
        report.checks.extend(Check::deep(
            "ST6",
            Status::Skipped,
            "not tested: x".to_owned(),
        ));
        store_all(&path, "k", &mut report);
        assert_eq!(
            detail(&report, "ST6"),
            "not tested: x; its last failure still counts: for the test"
        );
        let r = run_with(false, Some(&path), "k");
        assert!(!r.available().contains(&Capability::PerSendTtl));
        // One that passes takes its place.
        report.checks.pop();
        report
            .checks
            .extend(Check::deep("ST6", Status::Pass, String::new()));
        store_all(&path, "k", &mut report);
        let r = run_with(false, Some(&path), "k");
        assert!(r.available().contains(&Capability::PerSendTtl));
        // A check that could not run is not saved.
        let skipped = Check::deep("ST6", Status::Skipped, String::new()).unwrap();
        store(&path, "k", [skipped].iter());
        assert!(load(&path, "k").is_empty());
    }
}
