pub fn first(v: &[u8]) -> u8 {
    unsafe { *v.get_unchecked(0) }
}

pub fn from_stack() -> Box<i32> {
    let x: i32 = 42;
    unsafe { Box::from_raw(&x as *const i32 as *mut i32) }
}

pub fn inner() -> Box<u8> {
    inner_dep::from_stack()
}

include!(concat!(env!("OUT_DIR"), "/gen.rs"));
