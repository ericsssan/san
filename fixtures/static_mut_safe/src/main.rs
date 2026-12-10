//! Negative fixture: san must emit ZERO findings.
//! Global state through atomics, Mutex, OnceLock and immutable statics;
//! no `static mut`.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

static COUNTER: AtomicU32 = AtomicU32::new(0);
static BUFFER: Mutex<[u8; 16]> = Mutex::new([0u8; 16]);
static CONFIG: OnceLock<String> = OnceLock::new();
static TABLE: [u8; 4] = [1, 2, 3, 4];

fn main() {
    COUNTER.fetch_add(1, Ordering::Relaxed);
    BUFFER.lock().unwrap()[0] = 42;
    let c = CONFIG.get_or_init(|| "cfg".to_string());
    println!("{} {} {}", COUNTER.load(Ordering::Relaxed), c, TABLE[0]);
}
