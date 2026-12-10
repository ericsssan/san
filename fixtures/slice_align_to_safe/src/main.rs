//! Negative fixture: san must emit ZERO findings.
//! Byte-to-integer views through safe conversions (`chunks_exact` +
//! `from_le_bytes`) and `align_to` between types where any bit pattern is valid.
fn main() {
    let bytes: &[u8] = &[1, 0, 2, 0, 3, 0, 4, 0];
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let (pre, mid, suf) = unsafe { bytes.align_to::<u16>() };
    println!("{:?} {} {} {}", words, pre.len(), mid.len(), suf.len());
}
