//! Negative fixture: san must emit ZERO findings.
//! Wakers built through the safe `Wake` trait and `Waker::noop`.
use std::sync::Arc;
use std::task::{Wake, Waker};

struct Flag;

impl Wake for Flag {
    fn wake(self: Arc<Self>) {}
}

fn main() {
    let w: Waker = Waker::from(Arc::new(Flag));
    let noop: &Waker = Waker::noop();
    w.wake_by_ref();
    println!("{}", w.will_wake(noop));
}
