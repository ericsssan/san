pm::answer!();

pub fn total() -> usize {
    unsafe_dep::first(&[1, 2, 3]) as usize + safe_dep::double(answer())
}

// A finding in the workspace itself: `cargo san --deps` must not report it.
pub fn app_finding() -> Box<i32> {
    let x: i32 = 1;
    unsafe { Box::from_raw(&x as *const i32 as *mut i32) }
}
