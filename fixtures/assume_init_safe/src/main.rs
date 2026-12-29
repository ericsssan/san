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

struct Slot<'a>(&'a MaybeUninit<u32>);
struct Pair<'a>(Slot<'a>, Slot<'a>);

fn inspect(pair: Pair<'_>) {
    std::hint::black_box(pair.0.0);
    std::hint::black_box(pair.1.0);
}

fn read_after_shared_pair() -> u32 {
    let slot = MaybeUninit::new(5_u32);
    inspect(Pair(Slot(&slot), Slot(&slot)));
    unsafe { slot.assume_init() }
}

fn main() {
    println!("{} {} {:?}", written(), constructed(), array_written());
    println!("{}", read_after_shared_pair());
}
