/// Bug: a non-empty slice only guarantees index 0; index 1 can be out of bounds.
fn second_if_nonempty(s: &[u32]) -> Option<u32> {
    if s.len() != 0 {
        Some(unsafe { *s.get_unchecked(1) })
    } else {
        None
    }
}

/// Bug: the non-empty proof is stale once the vector was cleared.
fn first_after_clear(v: &mut Vec<u32>) -> u32 {
    if !v.is_empty() {
        v.clear();
        unsafe { *v.get_unchecked(0) }
    } else {
        0
    }
}

fn main() {
    let v = [10u32, 20, 30, 40, 50];

    // Bug: get_unchecked — index must be strictly < len; OOB is UB (no panic).
    let _elem: &u32 = unsafe { v.get_unchecked(2) };

    let mut buf = [0u8; 8];
    // Bug: get_unchecked_mut — index must be strictly < len.
    let slot: &mut u8 = unsafe { buf.get_unchecked_mut(5) };
    *slot = 0xFF;

    println!("{:?}", second_if_nonempty(&[7]));
    println!("{}", first_after_clear(&mut vec![1]));
}
