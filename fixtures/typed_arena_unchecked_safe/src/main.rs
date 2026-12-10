//! Negative fixture: san must emit ZERO findings.
//! typed_arena allocation through the initialising APIs.
fn main() {
    let arena: typed_arena::Arena<u64> = typed_arena::Arena::new();
    let one: &mut u64 = arena.alloc(1);
    *one += 1;
    let many: &mut [u64] = arena.alloc_extend([2u64, 3, 4]);
    println!("{} {:?} {}", one, many, arena.len());
}
