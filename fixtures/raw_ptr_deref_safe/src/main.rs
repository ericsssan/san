//! Negative fixture: san must emit ZERO findings.
//! Dereferences of references and Boxes (never raw), and a raw pointer read
//! right after it was created from a live local.
fn main() {
    let x = 5u32;
    let r = &x;
    let b = Box::new(7u32);
    let mut m = 1u32;
    let rm = &mut m;
    *rm += *r + *b;
    let p: *const u32 = &x;
    let v = unsafe { *p };
    println!("{m} {v}");
}
