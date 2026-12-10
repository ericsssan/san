//! Negative fixture: san must emit ZERO findings.
//! Memory obtained from the Rust allocator (Vec/Box) instead of raw mmap, and
//! page protection flags only constructed, never applied to raw memory.
use nix::sys::mman::{MapFlags, ProtFlags};

fn main() {
    let prot = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
    let flags = MapFlags::MAP_PRIVATE | MapFlags::MAP_ANON;
    let mut buf = vec![0u8; 4096];
    buf[0] = 42;
    let boxed: Box<[u8]> = buf.into_boxed_slice();
    println!("{:?} {:?} {}", prot, flags, boxed[0]);
}
