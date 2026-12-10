//! Negative fixture: san must emit ZERO findings.
//! Archived data accessed through the validating `check_archived_root`.
use rkyv::ser::{serializers::AllocSerializer, Serializer};
use rkyv::{Archive, Serialize};

#[derive(Archive, Serialize)]
#[archive(check_bytes)]
struct Config {
    timeout: u32,
    retries: u32,
}

fn main() {
    let config = Config { timeout: 30, retries: 3 };
    let mut serializer = AllocSerializer::<256>::default();
    serializer.serialize_value(&config).unwrap();
    let bytes = serializer.into_serializer().into_inner();
    match rkyv::check_archived_root::<Config>(&bytes) {
        Ok(a) => println!("timeout={} retries={}", a.timeout, a.retries),
        Err(_) => println!("invalid"),
    }
}
