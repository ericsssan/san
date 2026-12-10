//! Negative fixture: san must emit ZERO findings.
//! Mutable access to the contents of an Arc/Rc through the checked APIs.
use std::rc::Rc;
use std::sync::Arc;

fn main() {
    let mut arc: Arc<i32> = Arc::new(42);
    if let Some(r) = Arc::get_mut(&mut arc) {
        *r = 100;
    }
    *Arc::make_mut(&mut arc) += 1;

    let mut rc: Rc<String> = Rc::new(String::from("hello"));
    if let Some(s) = Rc::get_mut(&mut rc) {
        s.push_str(" world");
    }
    Rc::make_mut(&mut rc).push('!');
    println!("{arc} {rc}");
}
