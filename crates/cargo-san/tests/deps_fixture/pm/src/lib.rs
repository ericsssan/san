use proc_macro::TokenStream;

/// Expands to `fn answer() -> usize { 42 }`.
#[proc_macro]
pub fn answer(_input: TokenStream) -> TokenStream {
    let src = unsafe { std::str::from_utf8_unchecked(b"fn answer() -> usize { 42 }") };
    src.parse().unwrap()
}
