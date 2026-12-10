//! Negative fixture: san must emit ZERO findings.
//! Signal handling without registering a handler closure: the forbidden-signal
//! table is read, and shutdown is signalled through an AtomicBool that the main
//! loop polls (the async-signal-safe flag pattern).
use std::sync::atomic::{AtomicBool, Ordering};

static TERM: AtomicBool = AtomicBool::new(false);

fn main() {
    let forbidden = signal_hook_registry::FORBIDDEN.contains(&libc::SIGKILL);
    TERM.store(true, Ordering::Relaxed);
    println!("{} {}", forbidden, TERM.load(Ordering::Relaxed));
}
