//! Negative fixture: san must emit ZERO findings.
//! Yoke used through its safe API: attach, read, map the yokeable, and
//! convert the cart with the safe `wrap_cart_in_box`.
use yoke::{Yoke, Yokeable};

#[derive(Yokeable, Clone)]
struct MyStr<'a>(&'a str);

fn main() {
    let cart = String::from("hello world");
    let yoke: Yoke<MyStr<'static>, String> = Yoke::attach_to_cart(cart, |s| MyStr(s));
    let len = yoke.get().0.len();
    let boxed: Yoke<MyStr<'static>, Box<String>> = yoke.wrap_cart_in_box();
    println!("{} {}", len, boxed.get().0);
}
