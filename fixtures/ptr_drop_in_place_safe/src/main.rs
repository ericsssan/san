//! Negative fixture: san must emit ZERO findings.
//! Values dropped by scope, `drop`, `Vec::truncate`/`clear`, and ManuallyDrop
//! dropped exactly once through `into_inner`.
use std::mem::ManuallyDrop;

fn main() {
    let s = String::from("hello");
    drop(s);
    let mut v: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
    v.truncate(1);
    v.clear();
    let md = ManuallyDrop::new(String::from("once"));
    let inner = ManuallyDrop::into_inner(md);
    println!("{} {}", v.len(), inner);
}
