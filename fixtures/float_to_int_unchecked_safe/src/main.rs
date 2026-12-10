//! Negative fixture: san must emit ZERO findings.
//! Saturating `as` casts and checked conversions, and `to_int_unchecked` on a
//! value range-checked to fit the target type.
fn saturating(x: f32) -> i32 {
    x as i32
}

fn guarded(x: f64) -> Option<u8> {
    if x.is_finite() && x >= 0.0 && x < 256.0 {
        Some(unsafe { x.to_int_unchecked::<u8>() })
    } else {
        None
    }
}

fn main() {
    println!("{} {:?} {:?}", saturating(42.9), guarded(3.5), u8::try_from(300i32).ok());
}
