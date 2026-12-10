//! Negative fixture: san must emit ZERO findings.
//! BorrowedBuf filled through `append` (which advances itself) and through
//! `Read::read_buf`; no manual `advance`.
#![feature(core_io_borrowed_buf, read_buf)]
use std::io::{BorrowedBuf, Read};

fn main() {
    let mut buf = [0u8; 64];
    let mut bb: BorrowedBuf<'_, u8> = buf.as_mut_slice().into();
    bb.unfilled().append(&[1u8, 2, 3, 4]);
    let mut src: &[u8] = b"more";
    src.read_buf(bb.unfilled()).unwrap();
    println!("filled: {}", bb.filled().len());
}
