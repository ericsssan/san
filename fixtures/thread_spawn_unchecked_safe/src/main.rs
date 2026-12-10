//! Negative fixture: san must emit ZERO findings.
//! Borrowing across threads with scoped threads (the borrow checker enforces
//! the lifetime) and 'static data with `spawn`.
use std::thread;

fn main() {
    let data = vec![1i32, 2, 3];
    let sum = thread::scope(|s| s.spawn(|| data.iter().sum::<i32>()).join().unwrap());
    let owned = data.clone();
    let h = thread::Builder::new().spawn(move || owned.len()).unwrap();
    println!("{sum} {}", h.join().unwrap());
}
