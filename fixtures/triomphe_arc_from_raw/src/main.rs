// triomphe::Arc::from_raw on a pointer of unknown origin. The pointer must come
// from triomphe::Arc::into_raw (not std::sync::Arc::into_raw: the layouts differ)
// and be reconstituted exactly once.
use triomphe::Arc;

#[inline(never)]
fn adopt(ptr: *const u32) -> Arc<u32> {
    // Bug: nothing here proves `ptr` came from triomphe::Arc::into_raw.
    unsafe { Arc::from_raw(ptr) }
}

fn main() {
    let a = Arc::new(7u32);
    let p = Arc::into_raw(a);
    let b = adopt(p);
    println!("{}", *b);
}
