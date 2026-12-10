use probe_derive::Sixth;

// Bug: the project's own derive reads index 5 of a 2-element slice.
#[derive(Sixth)]
struct Pair<'a>(&'a [u32]);

fn main() {
    println!("{}", Pair(&[1, 2]).sixth());
}
