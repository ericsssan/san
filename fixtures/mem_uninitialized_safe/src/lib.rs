//! Negative fixture: san must emit ZERO findings.
//! Arrays initialised without `mem::uninitialized`: `from_fn`, `Default`, and
//! MaybeUninit filled element by element before `assume_init`.
use std::mem::MaybeUninit;

pub fn init_array<T: Default>() -> [T; 4] {
    std::array::from_fn(|_| T::default())
}

pub fn default_array() -> [u32; 4] {
    Default::default()
}

pub fn maybe_uninit_array() -> [u8; 4] {
    let mut arr = [MaybeUninit::<u8>::uninit(); 4];
    for (i, slot) in arr.iter_mut().enumerate() {
        slot.write(i as u8);
    }
    arr.map(|x| unsafe { x.assume_init() })
}
