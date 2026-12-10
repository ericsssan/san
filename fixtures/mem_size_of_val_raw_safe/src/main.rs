//! Negative fixture: san must emit ZERO findings.
//! Size and alignment from references, and the raw variants on a pointer to a
//! live, fully-initialised value.
#![feature(layout_for_ptr)]
trait Animal {
    fn sound(&self) -> &'static str;
}

struct Dog;

impl Animal for Dog {
    fn sound(&self) -> &'static str {
        "woof"
    }
}

fn main() {
    let nums = [1u32, 2, 3, 4];
    let dog = Dog;
    let d: &dyn Animal = &dog;
    println!("{} {} {}", std::mem::size_of_val(&nums), std::mem::align_of_val(d), d.sound());
    let p: *const [u32] = &nums;
    println!("{}", unsafe { std::mem::size_of_val_raw(p) });
}
