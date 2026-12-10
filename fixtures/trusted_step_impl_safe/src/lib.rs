//! Negative fixture: san must emit ZERO findings.
//! A newtype that iterates through a range of its inner integer (std's own
//! TrustedStep impl) instead of an `unsafe impl TrustedStep` of its own.
#[derive(Clone, Copy, PartialEq, PartialOrd, Eq, Ord, Debug)]
pub struct Ordinal(pub u32);

pub fn ordinals(start: Ordinal, end: Ordinal) -> impl Iterator<Item = Ordinal> {
    (start.0..end.0).map(Ordinal)
}
