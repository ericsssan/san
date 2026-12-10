#![feature(local_waker)]
use std::task::{RawWaker, RawWakerVTable, Waker, LocalWaker};

static VTABLE: RawWakerVTable = RawWakerVTable::new(
    |data| RawWaker::new(data, &VTABLE),
    |_| {},
    |_| {},
    |_| {},
);

struct Unparker;

fn unparker_to_raw_waker(u: std::sync::Arc<Unparker>) -> RawWaker {
    RawWaker::new(std::sync::Arc::into_raw(u).cast(), &VTABLE)
}

/// Bug (unsafe_fn_call): the data pointer is a live `Arc::into_raw`, which
/// waker_from_raw accepts, but nothing proves the vtable matches it (this
/// VTABLE's drop never releases the Arc), so the backstop must still report it.
fn into_waker(u: std::sync::Arc<Unparker>) -> Waker {
    unsafe {
        let raw = unparker_to_raw_waker(u);
        Waker::from_raw(raw)
    }
}

fn main() {
    // Bug: Waker::from_raw — vtable fn pointers and the data pointer must
    // uphold all safety requirements; vtable must be valid for Send+Sync.
    let raw = RawWaker::new(std::ptr::null(), &VTABLE);
    let _waker: Waker = unsafe { Waker::from_raw(raw) };

    // Bug: Waker::new (stable 1.83) — same safety requirements as from_raw.
    let _waker2: Waker = unsafe { Waker::new(std::ptr::null(), &VTABLE) };

    // Bug: LocalWaker::new (nightly local_waker) — same but not Send+Sync.
    let _lw: LocalWaker = unsafe { LocalWaker::new(std::ptr::null(), &VTABLE) };

    let _w3 = into_waker(std::sync::Arc::new(Unparker));
}
