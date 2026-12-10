//! Negative fixture: san must emit ZERO findings.
//! String edits through the UTF-8-preserving API (ASCII case mapping,
//! push_str, replace_range, retain).
fn main() {
    let mut s = String::from("hello");
    s.make_ascii_uppercase();
    s.push_str(", world");
    s.replace_range(0..1, "J");
    s.retain(|c| c != 'L');
    let mut t = String::from("abc");
    t.insert(0, '>');
    println!("{s} {t}");
}
