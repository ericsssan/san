// Third-party build scripts run during the audit; they must not see the
// caller's secrets. The e2e test sets SAN_E2E_SECRET for `cargo san`.
fn main() {
    if std::env::var_os("SAN_E2E_SECRET").is_some() {
        panic!("SAN_E2E_SECRET leaked into a dependency's build script");
    }
    // Generated code (like bindgen output): analyzed by san, but outside
    // the package, so not counted by geiger and reported without a location.
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        format!("{out}/gen.rs"),
        "pub fn generated(p: *mut u32) -> Box<u32> {\n    unsafe { Box::from_raw(p) }\n}\n",
    )
    .unwrap();
}
