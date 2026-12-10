// hashbrown::HashTable::get_many_unchecked_mut: the caller must guarantee the
// N matched entries are pairwise distinct, otherwise two &mut alias (UB).
use hashbrown::HashTable;

fn hash(v: u64) -> u64 {
    v.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

#[inline(never)]
fn bump_two(t: &mut HashTable<u64>, a: u64, b: u64) {
    // Bug: nothing proves a != b; equal keys yield two aliasing &mut.
    let [x, y] = unsafe { t.get_many_unchecked_mut([hash(a), hash(b)], |i, v| *v == [a, b][i]) };
    if let (Some(x), Some(y)) = (x, y) {
        *x += 1;
        *y += 1;
    }
}

fn main() {
    let mut t = HashTable::new();
    for v in [1u64, 2, 3] {
        t.insert_unique(hash(v), v, |v| hash(*v));
    }
    bump_two(&mut t, 1, 2);
    println!("{}", t.len());
}
