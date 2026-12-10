//! Negative fixture: san must emit ZERO findings.
//! The checked `as_ref` (Option) and plain references, plus
//! `as_ref_unchecked` on a pointer that was just created from a reference.
fn main() {
    let x: i32 = 42;
    let p: *const i32 = &x;
    let checked: Option<&i32> = unsafe { p.as_ref() };
    let r: &i32 = unsafe { p.as_ref_unchecked() };
    println!("{:?} {r}", checked);
}
