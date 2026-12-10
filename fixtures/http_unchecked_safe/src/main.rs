//! Negative fixture: san must emit ZERO findings.
//! Header values built with the validating constructors.
use bytes::Bytes;
use http::HeaderValue;

fn main() {
    let a = HeaderValue::from_static("application/json");
    let b = HeaderValue::from_str("text/plain");
    let c = HeaderValue::from_maybe_shared(Bytes::from("x-custom"));
    let d = HeaderValue::from_bytes(b"gzip");
    println!("{:?} {:?} {:?} {:?}", a, b, c, d);
}
