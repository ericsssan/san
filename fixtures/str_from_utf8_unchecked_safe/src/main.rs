//! Negative fixture: san must emit ZERO findings.
//! UTF-8 validated by `from_utf8`, and `from_utf8_unchecked` only on bytes that
//! came from a `&str`/`String` or were validated on this path.
fn checked(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b).ok()
}

fn validated(b: &[u8]) -> &str {
    if std::str::from_utf8(b).is_ok() {
        unsafe { std::str::from_utf8_unchecked(b) }
    } else {
        ""
    }
}

fn from_str_bytes(s: &str) -> &str {
    unsafe { std::str::from_utf8_unchecked(s.as_bytes()) }
}

fn main() {
    let owned = String::from_utf8(b"hello".to_vec());
    let lossy = String::from_utf8_lossy(b"w\xFForld");
    println!("{:?} {:?} {} {} {}", checked(b"hi"), owned, lossy, validated(b"ok"), from_str_bytes("x"));
}
