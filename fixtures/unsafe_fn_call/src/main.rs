// Fixture: calls to an `unsafe fn` that no path-based checker covers. These are
// the recall gap the unsafe_fn_call backstop fills — e.g. a trait/user-defined
// `unsafe fn` like tokio's `Link::from_raw` or `LinkedList::remove`.

/// A user-defined unsafe fn with a safety contract.
unsafe fn reconstruct(ptr: *const u32) -> u32 {
    *ptr
}

/// Reads `count` values starting at `ptr`.
unsafe fn read_at(ptr: *const u32, count: usize) -> u32 {
    (0..count).map(|i| unsafe { *ptr.add(i) }).sum()
}

/// Bug: a nonzero count says nothing about the unchecked pointer `p`.
fn read_nonzero(p: *const u32, n: std::num::NonZeroUsize) -> u32 {
    unsafe { read_at(p, n.get()) }
}

fn safe_helper(x: u32) -> u32 {
    x + 1
}

fn main() {
    let x = 5u32;
    let p: *const u32 = &x;

    // san: unsafe_fn_call — calling a user-defined unsafe fn
    let _ = unsafe { reconstruct(p) };

    // Safe call — must NOT be flagged.
    let _ = safe_helper(x);

    // ptr::read is a known unsafe API: ptr_read fires here and the backstop
    // unsafe_fn_call finding is suppressed (overlap), so it is not double-reported.
    let _ = unsafe { std::ptr::read(p) };

    let _ = read_nonzero(p, std::num::NonZeroUsize::MIN);

    below(-5);
    between(5);
}

/// Callers must pass a multiple of 5.
unsafe fn fifth_i8(n: i8) -> i8 {
    n / 5
}
unsafe fn fifth_i32(n: i32) -> i32 {
    n / 5
}

/// Bug: a bound below zero says nothing about the contract.
fn below(n: i8) {
    if -5 >= n {
        let _ = unsafe { fifth_i8(n) };
    }
}

fn between(n: i32) {
    if n >= -5 && 0x10FFFF >= n {
        let _ = unsafe { fifth_i32(n) };
    }
}
