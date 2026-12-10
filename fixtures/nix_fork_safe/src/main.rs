//! Negative fixture: san must emit ZERO findings.
//! Processes through `std::process::Command` (fork+exec handled by std) and
//! signal disposition queried, not changed, through safe nix APIs.
use nix::unistd::{getpid, getppid};
use std::process::Command;

fn main() {
    let out = Command::new("true").status();
    println!("{:?} {} {}", out.map(|s| s.success()), getpid(), getppid());
}
