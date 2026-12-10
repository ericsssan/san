//! Negative fixture: san must emit ZERO findings.
//! Installing the system allocator directly, and a GlobalAlloc impl that only
//! forwards to `System` with the caller's arguments (the canonical wrapper).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn main() {
    let v: Vec<u32> = vec![1, 2, 3];
    println!("{:?} {}", v, ALLOCS.load(Ordering::Relaxed) > 0);
}
