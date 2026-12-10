//! Negative fixture: san must emit ZERO findings.
//! Stack queries through psm's safe API, and deep recursion avoided by an
//! explicit work stack instead of switching stacks.
fn depth(n: u32) -> u32 {
    let mut stack = vec![n];
    let mut steps = 0;
    while let Some(x) = stack.pop() {
        steps += 1;
        if x > 0 {
            stack.push(x - 1);
        }
    }
    steps
}

fn main() {
    let sp = psm::stack_pointer();
    println!("{} {:?}", depth(40), !sp.is_null());
}
