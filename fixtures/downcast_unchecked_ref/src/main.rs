#![feature(downcast_unchecked)]
use std::any::Any;

#[inline(never)]
fn as_u32(v: &dyn Any) -> u32 {
    // Bug: nothing proves the concrete type is u32; a wrong type is
    // type-confusion UB.
    unsafe { *v.downcast_unchecked_ref::<u32>() }
}

#[inline(never)]
fn bump(v: &mut (dyn Any + Send)) {
    // Bug: same, through the `dyn Any + Send` impl.
    unsafe { *v.downcast_unchecked_mut::<u64>() += 1 };
}

fn main() {
    let mut n = 1u64;
    bump(&mut n);
    println!("{} {}", as_u32(&7u32), n);
}
