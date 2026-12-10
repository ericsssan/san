//! Negative fixture: san must emit ZERO findings.
//! Heap memory through Box/Vec (which use the global allocator correctly),
//! and `Layout` computed with the checked constructors.
use std::alloc::Layout;

fn main() {
    let layout = Layout::array::<u32>(4).unwrap();
    let v: Vec<u32> = Vec::with_capacity(4);
    let b: Box<[u32]> = vec![0u32; 4].into_boxed_slice();
    let z: Box<[u8; 16]> = Box::new([0; 16]);
    println!("{} {} {} {}", layout.size(), v.capacity(), b.len(), z.len());
}
