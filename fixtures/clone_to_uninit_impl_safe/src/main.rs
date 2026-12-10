//! Negative fixture: san must emit ZERO findings.
//! Ordinary `Clone` implementations (derived and manual); CloneToUninit comes
//! from the standard library's blanket impl, not a hand-written `unsafe impl`.
#[derive(Clone, Debug)]
struct Handle {
    fd: i32,
    name: String,
}

struct Counter(u32);

impl Clone for Counter {
    fn clone(&self) -> Self {
        Counter(self.0)
    }
}

fn main() {
    let h = Handle { fd: 3, name: "x".into() };
    let c = Counter(7).clone();
    println!("{:?} {}", h.clone(), c.0);
}
