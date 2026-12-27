use std::mem;

fn main() {
    // Bug: transmute from u32 to f32 — only safe if all bit patterns are valid f32
    // (all are, since f32 has no validity constraints beyond NaN semantics, but
    // transmuting a pointer to/from integer is UB if pointer provenance is violated).
    let x: u32 = 0x3F80_0000u32; // 1.0f32 in IEEE 754
    let _f: f32 = unsafe { mem::transmute(x) };

    // Bug: transmuting &[u8] to &[u16] — alignment and length assumptions.
    let bytes: &[u8] = &[0u8, 1, 2, 3];
    let _shorts: &[u16] = unsafe { mem::transmute(bytes) };

    // Bug: transmute_copy — same issues without the size check.
    let pair: (u32, u32) = (1, 2);
    let _u64: u64 = unsafe { mem::transmute_copy(&pair) };
}

// The casts the compiler inserts on its own have these types too; written out,
// they are findings.
pub fn non_null_to_pointer(p: std::ptr::NonNull<u8>) -> *const u8 {
    unsafe { std::mem::transmute(p) }
}

pub fn unit_pointer_to_integer(p: *const ()) -> usize {
    unsafe { std::mem::transmute(p) }
}

pub fn in_a_closure(p: *const ()) -> usize {
    let f = || unsafe { std::mem::transmute::<*const (), usize>(p) };
    f()
}

pub fn through_an_alias(p: *const ()) -> usize {
    let f = std::mem::transmute::<*const (), usize>;
    unsafe { f(p) }
}
