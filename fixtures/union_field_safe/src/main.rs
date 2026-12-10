//! Negative fixture: san must emit ZERO findings.
//! Unions read through the field last written, and a union whose fields are all
//! plain integers of the same size (any bit pattern valid for each).
union Bits {
    i: i32,
    u: u32,
}

fn main() {
    let mut u = Bits { i: -1 };
    let i = unsafe { u.i };
    u.u = 7;
    let v = unsafe { u.u };
    println!("{i} {v}");
}
