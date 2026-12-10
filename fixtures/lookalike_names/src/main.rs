//! Negative fixture: user items whose *names* look like std's unsafe APIs.
//! None of these are the std items the checkers mean, and none is unsafe, so
//! san must report nothing. Matching callee paths by text (`contains("Box")`,
//! `ends_with("::from_raw")`, ...) used to flag several of them.

/// A user type whose name contains `Box`.
pub struct Mailbox {
    msgs: Vec<String>,
}

impl Mailbox {
    pub fn new() -> Self {
        Mailbox { msgs: Vec::new() }
    }
    pub fn from_raw(id: u64) -> Self {
        Mailbox { msgs: vec![id.to_string()] }
    }
    pub fn into_raw(self) -> u64 {
        self.msgs.len() as u64
    }
    pub fn leak(self) -> usize {
        self.msgs.len()
    }
    pub fn from_raw_parts(a: usize, b: usize, c: usize) -> Self {
        Mailbox { msgs: vec![format!("{a}/{b}/{c}")] }
    }
    pub fn set_len(&mut self, n: usize) {
        self.msgs.truncate(n);
    }
    pub fn new_unchecked(s: &str) -> Self {
        Mailbox { msgs: vec![s.to_string()] }
    }
    pub fn get_unchecked(&self, i: usize) -> Option<&String> {
        self.msgs.get(i)
    }
    pub fn assume_init(self) -> Self {
        self
    }
    pub fn unwrap_unchecked(self) -> Vec<String> {
        self.msgs
    }
    pub fn strong_count(&self) -> usize {
        1
    }
    pub fn get_mut_unchecked(&mut self) -> &mut Vec<String> {
        &mut self.msgs
    }
    pub fn as_ptr(&self) -> usize {
        self.msgs.len()
    }
    pub fn forget(self) {}
    pub fn from_bytes_unchecked(b: &[u8]) -> Self {
        Mailbox { msgs: vec![String::from_utf8_lossy(b).into_owned()] }
    }
}

/// A free user fn named like `Box::from_raw` / `Arc::from_raw`.
pub fn from_raw(x: u32) -> u32 {
    x + 1
}

/// A user module named `rc`, with an `Rc` and `Weak` of its own.
mod rc {
    pub struct Rc<T>(pub T);
    impl<T: Copy> Rc<T> {
        pub fn new(v: T) -> Self {
            Rc(v)
        }
        pub fn from_raw(v: T) -> Self {
            Rc(v)
        }
        pub fn into_raw(this: Self) -> T {
            this.0
        }
        pub fn strong_count(_this: &Self) -> usize {
            1
        }
        pub fn decrement_strong_count(_v: T) {}
        pub fn get_mut_unchecked(this: &mut Self) -> &mut T {
            &mut this.0
        }
    }
    pub struct Weak;
    impl Weak {
        pub fn from_raw(_v: u8) -> Self {
            Weak
        }
    }
}

/// User modules named like std's, holding safe look-alikes.
mod sync {
    pub struct Arc(pub u32);
    impl Arc {
        pub fn from_raw(v: u32) -> Self {
            Arc(v)
        }
        pub fn into_raw(self) -> u32 {
            self.0
        }
    }
}

mod ptr {
    pub fn read(x: &u32) -> u32 {
        *x
    }
    pub fn write(x: &mut u32, v: u32) {
        *x = v;
    }
    pub fn drop_in_place(x: &mut Vec<u32>) {
        x.clear();
    }
    pub fn copy(a: &[u8], b: &mut [u8]) {
        b.copy_from_slice(a);
    }
}

mod mem {
    pub fn forget<T>(_v: T) {}
    pub fn transmute(x: u32) -> i64 {
        x as i64
    }
    pub fn zeroed() -> u32 {
        0
    }
}

mod boxed {
    pub struct Box(pub u8);
    impl Box {
        pub fn from_raw(v: u8) -> Self {
            Box(v)
        }
        pub fn leak(self) -> u8 {
            self.0
        }
    }
}

mod cell {
    pub struct UnsafeCell(pub u32);
    impl UnsafeCell {
        pub fn get(&self) -> u32 {
            self.0
        }
    }
}

mod vec {
    pub struct Vec(pub std::vec::Vec<u8>);
    impl Vec {
        pub fn set_len(&mut self, n: usize) {
            self.0.truncate(n);
        }
        pub fn from_raw_parts(a: u8, len: usize) -> Self {
            Vec(vec![a; len])
        }
    }
}

mod ffi {
    pub struct CString(pub String);
    impl CString {
        pub fn from_raw(s: &str) -> Self {
            CString(s.to_string())
        }
        pub fn into_raw(self) -> String {
            self.0
        }
    }
}

mod thread {
    pub fn spawn(f: fn() -> u32) -> u32 {
        f()
    }
}

fn seven() -> u32 {
    7
}

fn main() {
    let mut m = Mailbox::from_raw(3);
    m.set_len(1);
    let _ = m.get_unchecked(0);
    let _ = m.strong_count();
    m.get_mut_unchecked().push("x".into());
    let _ = m.as_ptr();
    let m = m.assume_init();
    let _ = m.into_raw();
    let _ = Mailbox::new().leak();
    let _ = Mailbox::from_raw_parts(1, 2, 3).unwrap_unchecked();
    Mailbox::new_unchecked("hi").forget();
    let _ = Mailbox::from_bytes_unchecked(b"mail");

    let _ = from_raw(41);

    let mut r = rc::Rc::from_raw(5u32);
    *rc::Rc::get_mut_unchecked(&mut r) += 1;
    let _ = rc::Rc::strong_count(&r);
    let v = rc::Rc::into_raw(r);
    rc::Rc::decrement_strong_count(v);
    let _ = rc::Rc::new(1u8);
    let _ = rc::Weak::from_raw(0);

    let _ = sync::Arc::from_raw(9).into_raw();

    let mut n = 1u32;
    let next = ptr::read(&n) + 1;
    ptr::write(&mut n, next);
    let mut xs = vec![1u32, 2];
    ptr::drop_in_place(&mut xs);
    let mut dst = [0u8; 2];
    ptr::copy(&[1, 2], &mut dst);

    mem::forget(Mailbox::new());
    let _ = mem::transmute(mem::zeroed());

    let _ = boxed::Box::from_raw(1).leak();
    let _ = cell::UnsafeCell(2).get();

    let mut uv = vec::Vec::from_raw_parts(0, 4);
    uv.set_len(2);

    let _ = ffi::CString::from_raw("a").into_raw();
    let _ = thread::spawn(seven);

    println!("{}", n + dst[0] as u32);
}
