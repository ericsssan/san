// allocator_api2 is the stable copy of std's allocator API (used by hashbrown
// and bumpalo); its unsafe entry points carry the same contracts as std's.
use allocator_api2::alloc::{AllocError, Allocator, Global, Layout};
use allocator_api2::vec::Vec;
use std::ptr::NonNull;

/// Bug-prone: an unsafe impl of the Allocator trait must return blocks that
/// stay valid until deallocated and honour the requested layout.
struct Forwarding;

unsafe impl Allocator for Forwarding {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        Global.allocate(layout)
    }
    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        // Bug-prone: ptr/layout must match the allocation exactly.
        unsafe { Global.deallocate(ptr, layout) }
    }
}

#[inline(never)]
fn release(ptr: NonNull<u8>, layout: Layout) {
    // Bug: nothing proves ptr came from Global with this layout.
    unsafe { Global.deallocate(ptr, layout) }
}

#[inline(never)]
fn adopt(ptr: *mut u32, len: usize, cap: usize) -> Vec<u32, Global> {
    // Bug: ptr/len/cap must describe a live allocation from Global.
    unsafe { Vec::from_raw_parts_in(ptr, len, cap, Global) }
}

fn main() {
    let layout = Layout::new::<u64>();
    let block = Forwarding.allocate(layout).unwrap();
    release(block.cast(), layout);

    let mut v: Vec<u32, Global> = Vec::new_in(Global);
    v.push(1);
    let (p, len, cap) = (v.as_mut_ptr(), v.len(), v.capacity());
    std::mem::forget(v);
    let back = adopt(p, len, cap);
    println!("{}", back.len());
}
