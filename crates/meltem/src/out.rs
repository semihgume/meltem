//! What the commands print on standard output.
//!
//! `println!` panics when the write fails, and `meltem config check | head`
//! would end in a panic message. The macros here end the program instead:
//! without a word when the reader has gone, with an error for anything else,
//! such as a full disk.

use std::fmt::Arguments;
use std::io::{ErrorKind, Write as _};

/// The exit status a shell gives a program that `SIGPIPE` ended, as it ends
/// `cat` in `cat file | head`. Rust programs ignore that signal and get an
/// error from the write.
const READER_GONE: i32 = 128 + 13;

/// Write to standard output, or end the program.
pub fn write(text: Arguments<'_>) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_fmt(text).and_then(|()| out.flush()) {
        if e.kind() == ErrorKind::BrokenPipe {
            std::process::exit(READER_GONE);
        }
        eprintln!("Error: cannot write to standard output: {e}");
        std::process::exit(1);
    }
}

/// `print!` through [`write`].
macro_rules! out {
    ($($arg:tt)*) => { $crate::out::write(format_args!($($arg)*)) };
}

/// `println!` through [`write`].
macro_rules! outln {
    () => { $crate::out::write(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::out::write(format_args!("{}\n", format_args!($($arg)*))) };
}

pub(crate) use {out, outln};
