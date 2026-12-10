//! Negative fixture: san must emit ZERO findings.
//! Poisoning handled explicitly: inspect `is_poisoned`, recover the guard with
//! `PoisonError::into_inner` and repair the state before use.
use std::sync::Mutex;

fn main() {
    let m = Mutex::new(0u32);
    let _ = std::panic::catch_unwind(|| {
        let mut guard = m.lock().unwrap();
        *guard = 42;
        panic!("poison");
    });
    let poisoned = m.is_poisoned();
    let mut guard = m.lock().unwrap_or_else(|e| e.into_inner());
    if poisoned {
        *guard = 0;
    }
    println!("{poisoned} {}", *guard);
}
