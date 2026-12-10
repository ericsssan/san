//! Negative fixture: san must emit ZERO findings.
//! File descriptors handled through owned types (`OwnedFd`, `File`), borrowed
//! with `as_fd`, and `from_raw_fd` only on an fd just released by `into_raw_fd`.
use std::fs::File;
use std::os::fd::{AsFd, FromRawFd, IntoRawFd, OwnedFd};

fn main() {
    let f = File::open("/etc/hosts").unwrap();
    let borrowed = f.as_fd();
    let dup: OwnedFd = borrowed.try_clone_to_owned().unwrap();
    let raw = f.into_raw_fd();
    let back = unsafe { File::from_raw_fd(raw) };
    println!("{:?} {:?}", dup, back.metadata().is_ok());
}
