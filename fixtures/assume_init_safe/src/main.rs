//! Negative fixture: san must emit ZERO findings.
//! `assume_init` only after the value was written, and the safe constructors.
use std::mem::MaybeUninit;

fn written() -> u32 {
    let mut x = MaybeUninit::<u32>::uninit();
    x.write(42);
    unsafe { x.assume_init() }
}

fn constructed() -> u64 {
    let x = MaybeUninit::new(7u64);
    unsafe { x.assume_init() }
}

fn array_written() -> [u8; 4] {
    let mut a = MaybeUninit::<[u8; 4]>::uninit();
    a.write([1, 2, 3, 4]);
    unsafe { a.assume_init() }
}

fn main() {
    println!("{} {} {:?}", written(), constructed(), array_written());
}
