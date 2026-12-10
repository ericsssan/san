//! Negative fixture: san must emit ZERO findings.
//! Anonymous mappings (no file to be modified underneath), built through the
//! safe `map_anon` constructors, and file reads through `std::fs`.
use memmap2::{MmapMut, MmapOptions};

fn main() {
    let mut anon = MmapMut::map_anon(4096).unwrap();
    anon[0] = 7;
    let opts = MmapOptions::new().len(4096).map_anon().unwrap();
    let ro = anon.make_read_only().unwrap();
    println!("{} {} {:?}", ro[0], opts.len(), std::fs::read("/etc/hosts").is_ok());
}
