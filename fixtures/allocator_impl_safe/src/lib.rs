//! Negative fixture: san must emit ZERO findings.
//! A safe allocator wrapper that delegates to `Global` through the `Allocator`
//! trait without implementing it, and a struct merely *named* like an allocator.
#![feature(allocator_api)]
use std::alloc::{AllocError, Allocator, Global, Layout};
use std::ptr::NonNull;

/// Holds an allocator and forwards to it; no `unsafe impl Allocator`.
pub struct Counting<A: Allocator> {
    inner: A,
    pub calls: std::cell::Cell<usize>,
}

impl<A: Allocator> Counting<A> {
    pub fn new(inner: A) -> Self {
        Counting { inner, calls: std::cell::Cell::new(0) }
    }

    pub fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.allocate(layout)
    }
}

pub fn make() -> Counting<Global> {
    Counting::new(Global)
}

/// A plain struct with an `allocate` method that is not the Allocator trait.
pub struct Arena {
    used: usize,
}

impl Arena {
    pub fn allocate(&mut self, n: usize) -> usize {
        let at = self.used;
        self.used += n;
        at
    }
}
