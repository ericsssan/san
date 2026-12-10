//! Negative fixture: san must emit ZERO findings.
//! Bit reinterpretation through the safe conversions (`from_bits`,
//! `to_ne_bytes`, `from_ne_bytes`), and one transmute between same-size plain
//! integer and float types, where every bit pattern is valid.
fn main() {
    let x: u32 = 0x3F80_0000;
    let f = f32::from_bits(x);
    let bytes = x.to_ne_bytes();
    let back = u32::from_ne_bytes(bytes);
    let g: f32 = unsafe { std::mem::transmute::<u32, f32>(x) };
    println!("{f} {:?} {back} {g}", bytes);
}
