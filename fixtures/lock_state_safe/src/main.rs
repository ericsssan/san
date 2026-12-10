//! Negative fixture: san must emit ZERO findings.
//! `force_unlock_write` after the write guard of the same RwLock was forgotten.
use parking_lot::RwLock;

fn main() {
    let rw = RwLock::new(0u32);
    let guard = rw.write();
    std::mem::forget(guard);
    unsafe { rw.force_unlock_write() };
    println!("{}", *rw.read());
}
