//! Negative fixture: san must emit ZERO findings.
//! Child-process setup through the safe CommandExt options (uid/gid/process
//! group/arg0) instead of a `pre_exec` closure.
#[cfg(unix)]
fn main() {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("echo");
    cmd.arg0("echo").process_group(0).args(["hello"]);
    println!("{:?}", cmd.get_program());
}

#[cfg(not(unix))]
fn main() {}
