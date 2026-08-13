//! Keep panic output from carrying secrets off the process.
//!
//! A panic payload is an arbitrary string. Anything reached by
//! `expect("...{value}...")`, an `unwrap()` on a `Debug` type holding a secret,
//! or a slice index computed from decrypted data can end up on stderr, and from
//! there into a terminal scrollback, a log file, or a bug report.
//!
//! In release builds this replaces the default hook with one that reports *where*
//! the panic happened but never *what* it said. Debug builds keep the standard
//! hook, because a developer needs the message and has no secrets worth leaking.

/// Install the release panic hook. Call once, first thing in `main`.
pub fn install() {
    #[cfg(not(debug_assertions))]
    {
        std::panic::set_hook(Box::new(|info| {
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown location".to_string());
            eprintln!(
                "protector: internal error at {location}\n\
                 The message is withheld because panic payloads can contain secret \
                 material. Re-run a debug build to see it.\n\
                 Your vault file was not modified by this failure."
            );
        }));
    }
}
