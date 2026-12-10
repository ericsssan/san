//! Negative fixture: san must emit ZERO findings.
//! An iterator with an exact `size_hint` that relies on ExactSizeIterator
//! (a safe trait) instead of `unsafe impl TrustedLen`, and an adapter over a
//! std iterator that already implements TrustedLen.
pub struct CountingIter {
    items: Vec<u32>,
    pos: usize,
}

impl Iterator for CountingIter {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        let v = self.items.get(self.pos).copied();
        self.pos += v.is_some() as usize;
        v
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.items.len().saturating_sub(self.pos);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for CountingIter {}

pub fn doubled(v: &[u32]) -> Vec<u32> {
    v.iter().map(|x| x * 2).collect()
}
