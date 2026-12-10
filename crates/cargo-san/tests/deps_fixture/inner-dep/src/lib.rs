pub fn from_stack() -> Box<u8> {
    let x: u8 = 7;
    unsafe { Box::from_raw(&x as *const u8 as *mut u8) }
}
