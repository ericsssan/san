//! Negative fixture: san must emit ZERO findings.
//! Pointer → reference conversions through `as_ref` with a lifetime tied to the
//! source, and lifetimes shortened by plain subtyping.
fn shorten<'a>(r: &'static str) -> &'a str {
    r
}

fn ptr_to_ref<'a, T>(owner: &'a T) -> &'a T {
    let p: *const T = owner;
    unsafe { &*p }
}

fn main() {
    let val: u64 = 42;
    println!("{} {}", shorten("static"), ptr_to_ref(&val));
}
