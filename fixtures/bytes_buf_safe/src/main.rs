//! Negative fixture: san must emit ZERO findings.
//! BytesMut filled through the safe BufMut API (put_*, extend_from_slice) and
//! `advance_mut` only after the bytes were written.
use bytes::{Buf, BufMut, BytesMut};

fn main() {
    let mut buf = BytesMut::with_capacity(64);
    buf.put_u8(b'H');
    buf.put_slice(b"ello");
    buf.extend_from_slice(b", world");
    buf.put_u32(7);
    let mut frozen = buf.freeze();
    frozen.advance(1);
    println!("{} {}", frozen.len(), frozen.remaining());

    let mut buf2 = BytesMut::with_capacity(32);
    buf2.resize(8, 0);
    buf2[..2].copy_from_slice(b"Hi");
    buf2.truncate(2);
    println!("{:?}", &buf2[..]);
}
