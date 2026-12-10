//! Negative fixture: san must emit ZERO findings.
//! zerovec through the validating constructors and safe conversions.
use potential_utf::PotentialCodePoint;
use zerovec::{ZeroSlice, ZeroVec};

fn main() {
    let bytes: &[u8] = &[1u8, 0, 0, 0, 2, 0, 0, 0];
    let zv = ZeroVec::<u32>::parse_bytes(bytes);
    let zs = ZeroSlice::<u32>::parse_bytes(bytes);
    let pcp = PotentialCodePoint::from_char('A');
    println!("{:?} {:?} {:?}", zv.is_ok(), zs.is_ok(), pcp.try_to_char());
}
