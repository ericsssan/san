//! Negative fixture: san must emit ZERO findings.
//! Same-size reinterpretation via safe conversions and pointer-free reads, and
//! one `transmute_copy` between same-size plain types.
fn main() {
    let src: u64 = 0x3FF0_0000_0000_0000;
    let d = f64::from_bits(src);
    let lo = src as u32;
    let bytes: [u8; 8] = src.to_le_bytes();
    let same: f64 = unsafe { std::mem::transmute_copy::<u64, f64>(&src) };
    println!("{d} {lo} {:?} {same}", bytes);
}
