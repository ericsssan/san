//! Values that can change without the local being assigned. Nothing known
//! about a local before such a write may be used after it: every call here is
//! a warning (unproven), never an error (violated) and never proven.
#![feature(core_intrinsics, integer_casts)]
#![allow(internal_features)]
use std::arch::asm;
use std::fs::File;
use std::intrinsics::ctlz_nonzero;
use std::os::fd::{FromRawFd, IntoRawFd};

fn set(x: &mut u32) {
    *x = 0x110000;
}

extern "C" fn set_raw(x: *mut u32) {
    unsafe { *x = 0x110000 }
}

mod out_parameter {
    #[unsafe(no_mangle)]
    pub extern "C" fn san_fixture_fill(x: *mut u32) {
        unsafe { *x = 0x110000 }
    }
}

unsafe extern "C" {
    fn san_fixture_fill(x: *mut u32);
}

fn set_fd(fd: &mut i32) {
    *fd = 0;
}

fn count(n: &mut u32) {
    *n += 1;
}

fn mut_argument_valid() {
    let mut x = 0xD800u32;
    set(&mut x);
    let _ = unsafe { char::from_u32_unchecked(x) };
}

/// The write turns a valid constant into an invalid one.
fn mut_argument_invalid() {
    let mut x = 65u32;
    set(&mut x);
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn ffi_out_parameter() {
    let mut x = 0xD800u32;
    unsafe { san_fixture_fill(&mut x) };
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn raw_mut() {
    let mut x = 65u32;
    set_raw(&raw mut x);
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn raw_const_cast_to_mut() {
    let mut x = 65u32;
    let p = &raw const x;
    set_raw(p.cast_mut());
    let _ = unsafe { char::from_u32_unchecked(x) };
    x = 66;
    set_raw(p.cast_mut());
    // Assigning again does not end the pointer's access.
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn closure_capture() {
    let mut x = 65u32;
    let mut write = || x = 0x110000;
    write();
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn swapped() {
    let mut x = 65u32;
    let mut y = 0x110000u32;
    std::mem::swap(&mut x, &mut y);
    let _ = unsafe { char::from_u32_unchecked(x) };
    let _ = unsafe { char::from_u32_unchecked(y) };
}

fn asm_output() {
    let mut x = 65u32;
    unsafe { asm!("/* {0} */", inout(reg) x) };
    let _ = unsafe { char::from_u32_unchecked(x) };
}

fn written_in_loop(turns: u32) {
    let mut x = 65u32;
    let mut y = 66u32;
    let mut target = &mut y;
    for _ in 0..turns {
        *target = 0x110000;
        let _ = unsafe { char::from_u32_unchecked(x) };
        target = &mut x;
    }
}

fn counted_then_used() {
    let mut n = 0u32;
    count(&mut n);
    let _ = unsafe { ctlz_nonzero(n) };
}

fn guard_after_borrow() {
    let mut x = 65u32;
    set(&mut x);
    // The comparison is of a value that `set` may change again.
    if x > 0x10FFFF {
        let _ = unsafe { char::from_u32_unchecked(x) };
    }
}

fn cast_after_borrow() {
    let mut v = 1000u32;
    set(&mut v);
    let _: u8 = unsafe { v.unchecked_cast() };
}

/// The write may replace the released descriptor with one owned elsewhere.
fn fd_after_borrow(f: File) {
    let mut fd = f.into_raw_fd();
    set_fd(&mut fd);
    let _ = unsafe { File::from_raw_fd(fd) };
}

/// A shift by 64 or more leaves the high half, which need not be zero.
fn wide_shift(x: u128) {
    let high = x >> 64;
    let _ = unsafe { ctlz_nonzero(high) };
}

/// Truncation can leave zero.
fn narrowed(x: u32) {
    if x != 0 {
        let low = x as u8;
        let _ = unsafe { ctlz_nonzero(low) };
    }
}

fn assigned_after_match(mut n: u32, next: u32) {
    match n {
        0 => {}
        _ => {
            n = next;
            let _ = unsafe { std::num::NonZero::<u32>::new_unchecked(n) };
        }
    }
}

fn borrowed_after_match(mut n: u32) {
    match n {
        0 => {}
        _ => {
            count(&mut n);
            let _ = unsafe { std::num::NonZero::<u32>::new_unchecked(n) };
        }
    }
}

fn match_after_borrow(mut n: u32) {
    let writer = &raw mut n;
    match n {
        0 => {}
        _ => {
            set_raw(writer);
            let _ = unsafe { std::num::NonZero::<u32>::new_unchecked(n) };
        }
    }
}

fn main() {
    let turns = std::env::args().count() as u32;
    mut_argument_valid();
    mut_argument_invalid();
    ffi_out_parameter();
    raw_mut();
    raw_const_cast_to_mut();
    closure_capture();
    swapped();
    asm_output();
    written_in_loop(turns);
    counted_then_used();
    guard_after_borrow();
    cast_after_borrow();
    wide_shift(u128::from(turns));
    narrowed(turns);
    assigned_after_match(turns, turns);
    borrowed_after_match(turns);
    match_after_borrow(turns);
    if let Ok(f) = File::open("/dev/null") {
        fd_after_borrow(f);
    }
}
