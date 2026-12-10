//! Negative fixture: san must emit ZERO findings.
//! BinaryHeap built and edited through the heap-preserving API (`from`,
//! `push`, `peek_mut`, `into_sorted_vec`).
use std::collections::BinaryHeap;

fn main() {
    let mut heap: BinaryHeap<i32> = BinaryHeap::from(vec![9, 5, 4, 3, 1]);
    heap.push(7);
    if let Some(mut top) = heap.peek_mut() {
        *top = 0;
    }
    let v = heap.into_sorted_vec();
    let rebuilt: BinaryHeap<i32> = v.clone().into();
    println!("{:?} {:?}", v, rebuilt.peek());
}
