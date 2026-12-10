//! Negative fixture: san must emit ZERO findings.
//! Deserialising a DFA with the validating `from_bytes`, and the unchecked
//! variant on bytes this program just serialised with `to_bytes_native_endian`
//! (the documented round trip).
use regex_automata::dfa::dense;

fn main() {
    let dfa = dense::DFA::new("foo|bar").unwrap();
    let (bytes, pad) = dfa.to_bytes_native_endian();
    let checked = dense::DFA::from_bytes(&bytes[pad..]);
    println!("{}", checked.is_ok());
    let trusted = unsafe { dense::DFA::from_bytes_unchecked(&bytes[pad..]) };
    println!("{}", trusted.is_ok());
}
