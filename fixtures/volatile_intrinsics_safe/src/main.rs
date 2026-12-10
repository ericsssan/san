//! Negative fixture: san must emit ZERO findings.
//! Volatile access through the stable `ptr::read_volatile`/`write_volatile` on
//! a pointer to a live local, and ordinary loads and stores.
fn main() {
    let mut buf: [u8; 8] = [0u8; 8];
    buf[0] = 0xAA;
    let p: *mut u8 = &mut buf[1];
    unsafe { p.write_volatile(0xBB) };
    let v = unsafe { p.read_volatile() };
    println!("{v} {:?}", buf);
}
