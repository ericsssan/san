//! Negative fixture: san must emit ZERO findings.
//! Raw pointers used only while their allocation is alive: read before the
//! owning Box is rebuilt and dropped, and a Vec's pointer re-fetched after a
//! reallocating push.
fn box_use_then_free() -> u32 {
    let raw = Box::into_raw(Box::new(41u32));
    let v = unsafe { raw.read() } + 1;
    drop(unsafe { Box::from_raw(raw) });
    v
}

fn refetch_after_push() -> u32 {
    let mut v = vec![1u32, 2, 3];
    v.push(4);
    let p = v.as_ptr();
    unsafe { p.read() }
}

fn main() {
    println!("{} {}", box_use_then_free(), refetch_after_push());
}
