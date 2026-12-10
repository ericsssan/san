//! A project-local derive: the code it generates is the project's own, so
//! san must analyze it rather than dropping it as third-party derive output.
use proc_macro::TokenStream;

/// For a tuple struct `S<'a>(&'a [u32])`, generates `fn sixth(&self) -> u32`
/// that reads index 5 of `self.0` without a bounds check: a bug for any slice
/// shorter than 6.
#[proc_macro_derive(Sixth)]
pub fn derive_sixth(input: TokenStream) -> TokenStream {
    let name = input
        .into_iter()
        .skip_while(|t| t.to_string() != "struct")
        .nth(1)
        .expect("a struct name")
        .to_string();
    format!(
        "impl {name}<'_> {{ fn sixth(&self) -> u32 {{ unsafe {{ *self.0.get_unchecked(5) }} }} }}"
    )
    .parse()
    .unwrap()
}
