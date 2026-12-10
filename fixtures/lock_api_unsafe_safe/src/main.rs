//! Negative fixture: san must emit ZERO findings.
//! parking_lot locks through RAII guards, and `force_unlock` only after the
//! guard of the same lock was forgotten on this path (the documented pairing).
use parking_lot::{Mutex, RwLock};

fn raii(m: &Mutex<u32>, rw: &RwLock<u32>) -> u32 {
    *m.lock() += 1;
    let r = *rw.read();
    *rw.write() = r + 1;
    if let Some(g) = m.try_lock() {
        return *g;
    }
    0
}

fn paired_force_unlock(m: &Mutex<u32>) {
    let guard = m.lock();
    std::mem::forget(guard);
    unsafe { m.force_unlock() };
}

fn main() {
    let m = Mutex::new(1u32);
    let rw = RwLock::new(2u32);
    println!("{}", raii(&m, &rw));
    paired_force_unlock(&m);
    println!("{}", *m.lock());
}
