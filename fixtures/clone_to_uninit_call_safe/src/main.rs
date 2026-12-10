//! Negative fixture: san must emit ZERO findings.
//! Cloning through the safe APIs (`clone`, `clone_from`, `Rc::make_mut`,
//! `MaybeUninit::write(x.clone())`) rather than `clone_to_uninit`.
use std::mem::MaybeUninit;
use std::rc::Rc;

fn main() {
    let src = String::from("hello");
    let mut dst: MaybeUninit<String> = MaybeUninit::uninit();
    dst.write(src.clone());
    let cloned = unsafe { dst.assume_init() };
    let mut s2 = String::new();
    s2.clone_from(&src);
    let mut rc = Rc::new(src);
    Rc::make_mut(&mut rc).push('?');
    println!("{cloned} {s2} {rc}");
}
