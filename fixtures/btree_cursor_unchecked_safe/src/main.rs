//! Negative fixture: san must emit ZERO findings.
//! BTreeMap edits through the order-checking cursor API (`insert_after`,
//! `insert_before` return an error when ordering would break) and `insert`.
#![feature(btree_cursors)]
use std::collections::BTreeMap;
use std::ops::Bound;

fn main() {
    let mut map: BTreeMap<i32, &str> = BTreeMap::new();
    map.insert(10, "ten");
    map.insert(30, "thirty");
    let mut cursor = map.lower_bound_mut(Bound::Included(&10));
    let a = cursor.insert_after(20, "twenty");
    let mut cursor2 = map.upper_bound_mut(Bound::Included(&20));
    let b = cursor2.insert_before(5, "five");
    println!("{:?} {:?} {:?}", a.is_ok(), b.is_err(), map);
}
