//! Negative fixture: san must emit ZERO findings.
//! References taken directly, and `as_ref`/`as_mut` on pointers that were just
//! created from live references (non-null, aligned, valid).
fn main() {
    let x: i32 = 42;
    let direct: &i32 = &x;
    let p: *const i32 = &x;
    let r: Option<&i32> = unsafe { p.as_ref() };
    let mut y: i32 = 99;
    let pm: *mut i32 = &mut y;
    if let Some(m) = unsafe { pm.as_mut() } {
        *m += 1;
    }
    println!("{direct} {:?} {y}", r);
}
