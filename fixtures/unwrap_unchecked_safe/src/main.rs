//! Negative fixture: san must emit ZERO findings.
//! Option/Result unwrapped with checked APIs, and `unwrap_unchecked` behind an
//! `is_some`/`is_ok` check.
fn guarded(opt: Option<i32>) -> i32 {
    if opt.is_some() { unsafe { opt.unwrap_unchecked() } } else { 0 }
}

fn main() {
    let opt: Option<i32> = Some(42);
    let ok: Result<i32, &str> = Ok(7);
    println!("{} {} {:?} {}", opt.unwrap_or(0), ok.unwrap_or_default(), opt.ok_or("none"), guarded(opt));
}
