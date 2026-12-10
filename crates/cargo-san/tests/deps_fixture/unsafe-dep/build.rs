// Third-party build scripts run during the audit; they must not see the
// caller's secrets. The e2e test sets SAN_E2E_SECRET for `cargo san`.
fn main() {
    if std::env::var_os("SAN_E2E_SECRET").is_some() {
        panic!("SAN_E2E_SECRET leaked into a dependency's build script");
    }
}
