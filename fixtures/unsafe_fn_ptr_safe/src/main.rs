//! Negative fixture: san must emit ZERO findings.
//! Function pointers to safe functions (`fn`, not `unsafe fn`), closures and
//! trait objects for dynamic dispatch.
fn add(a: i32, b: i32) -> i32 {
    a + b
}

struct VTable {
    compute: fn(i32, i32) -> i32,
}

fn main() {
    let vt = VTable { compute: add };
    let fp: fn(i32, i32) -> i32 = add;
    let boxed: Box<dyn Fn(i32) -> i32> = Box::new(|x| x * 2);
    println!("{} {} {}", (vt.compute)(1, 2), fp(3, 4), boxed(5));
}
