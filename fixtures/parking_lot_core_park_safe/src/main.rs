//! Negative fixture: san must emit ZERO findings.
//! Blocking through the safe parking_lot-style primitives in std (Condvar,
//! thread::park) instead of the raw parking-lot core.
use std::sync::{Condvar, Mutex};
use std::time::Duration;

fn main() {
    let pair = (Mutex::new(false), Condvar::new());
    let guard = pair.0.lock().unwrap();
    let (guard, timeout) = pair.1.wait_timeout(guard, Duration::from_millis(1)).unwrap();
    std::thread::park_timeout(Duration::from_millis(1));
    println!("{} {}", *guard, timeout.timed_out());
    let _ = parking_lot_core::SpinWait::new();
}
