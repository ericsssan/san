//! Negative fixture: san must emit ZERO findings.
//! Environment for a child process through `Command::env` (no global mutation),
//! reads through `env::var`, and `set_var` at the start of a single-threaded
//! `main` before any thread exists, which is the documented safe use.
use std::env;
use std::process::Command;

fn main() {
    unsafe { env::set_var("SAN_FIXTURE", "1") };
    let mut cmd = Command::new("true");
    cmd.env("CHILD_ONLY", "x").env_remove("PATH_UNUSED");
    println!("{:?} {:?}", env::var("SAN_FIXTURE"), cmd.get_program());
}
