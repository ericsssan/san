//! Negative fixture: san must emit ZERO findings.
//! `unsafe impl Send/Sync` that carry the right bounds on every type parameter,
//! a non-generic wrapper around a raw pointer that is only used by one owner,
//! and auto-derived Send/Sync with no `unsafe impl` at all.
use std::marker::PhantomData;

pub struct Bounded<T: Send + Sync> {
    inner: T,
}

unsafe impl<T: Send + Sync> Send for Bounded<T> {}
unsafe impl<T: Send + Sync> Sync for Bounded<T> {}

pub struct WhereBounded<T> {
    inner: *mut T,
    _marker: PhantomData<T>,
}

unsafe impl<T> Send for WhereBounded<T> where T: Send {}

pub struct Auto<T> {
    pub inner: Vec<T>,
}

impl<T: Send + Sync> Bounded<T> {
    pub fn get(&self) -> &T {
        &self.inner
    }
}

impl<T> WhereBounded<T> {
    pub fn is_null(&self) -> bool {
        self.inner.is_null()
    }
}
