//! Negative fixture: san must emit ZERO findings.
//! Chunking through the checked APIs (`as_chunks` returns the remainder,
//! `chunks_exact`), and the unchecked form on a length that is a multiple of N.
fn main() {
    let data: Vec<u8> = vec![1, 2, 3, 4, 5];
    let (chunks, rest) = data.as_chunks::<2>();
    let exact = data.chunks_exact(2).count();
    let even = [1u8, 2, 3, 4];
    let pairs: &[[u8; 2]] = unsafe { even.as_chunks_unchecked::<2>() };
    println!("{} {} {} {}", chunks.len(), rest.len(), exact, pairs.len());
}
