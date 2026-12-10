//! Negative fixture: san must emit ZERO findings.
//! Time-zone handling through the safe `time` API (UTC and fixed offsets) and
//! the soundness-checked local-offset query.
use time::{OffsetDateTime, UtcOffset};

fn main() {
    let now = OffsetDateTime::now_utc();
    let fixed = UtcOffset::from_hms(2, 0, 0).unwrap();
    let local = UtcOffset::current_local_offset();
    println!("{} {} {}", now.year() > 2000, fixed, local.is_ok() || local.is_err());
}
