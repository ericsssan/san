//! Negative fixture: san must emit ZERO findings.
//! rustix calls that are safe by construction: pipes returning OwnedFd and I/O
//! on borrowed fds.
use rustix::pipe::pipe;

fn main() {
    let (r, w) = pipe().unwrap();
    let n = rustix::io::write(&w, b"hi").unwrap();
    let mut buf = [0u8; 2];
    let m = rustix::io::read(&r, &mut buf).unwrap();
    println!("{n} {m} {:?}", buf);
}
