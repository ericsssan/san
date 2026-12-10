//! Negative fixture: san must emit ZERO findings.
//! triomphe Arcs through the safe API: `borrow_arc`, `UniqueArc` for unique
//! mutation, and ThinArc without raw round trips.
use triomphe::{Arc, ArcBorrow, ThinArc, UniqueArc};

fn main() {
    let arc = Arc::new(42u32);
    let borrow: ArcBorrow<'_, u32> = arc.borrow_arc();
    let mut unique = UniqueArc::new(1u32);
    *unique += 1;
    let shared: Arc<u32> = unique.shareable();
    let thin = ThinArc::from_header_and_slice(0u32, &[1u8, 2, 3]);
    println!("{} {} {}", *borrow, shared, thin.slice.len());
}
