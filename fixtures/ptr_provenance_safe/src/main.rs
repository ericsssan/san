//! Negative fixture: san must emit ZERO findings.
//! Strict-provenance APIs: `addr`, `with_addr`, `map_addr` keep the pointer's
//! provenance, so no exposed-provenance round trip is needed.
fn main() {
    let x: u32 = 42;
    let p: *const u32 = &x;
    let addr = p.addr();
    let same = p.with_addr(addr);
    let tagged = p.map_addr(|a| a | 1).map_addr(|a| a & !1);
    println!("{} {}", same == p, tagged == p);
}
