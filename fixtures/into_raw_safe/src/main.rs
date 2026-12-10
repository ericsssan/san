//! Negative fixture: san must emit ZERO findings.
//! Every `into_raw` is matched by exactly one `from_raw` on the same pointer.
use std::sync::{Arc, Weak};

fn box_round_trip() -> u32 {
    let raw = Box::into_raw(Box::new(99u32));
    *unsafe { Box::from_raw(raw) }
}

fn arc_round_trip() -> usize {
    let raw = Arc::into_raw(Arc::new(String::from("shared")));
    let back = unsafe { Arc::from_raw(raw) };
    back.len()
}

fn weak_round_trip() -> bool {
    let a = Arc::new(1u8);
    let raw = Arc::downgrade(&a).into_raw();
    let w: Weak<u8> = unsafe { Weak::from_raw(raw) };
    w.upgrade().is_some()
}

fn main() {
    println!("{} {} {}", box_round_trip(), arc_round_trip(), weak_round_trip());
}
