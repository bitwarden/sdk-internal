//! Proc macros for the model checker in `bitwarden-model-check`. Use them through that crate:
//!
//! - `#[derive(Finite)]` lists every value of a finite type: `bitwarden_model_check::Finite`.
//! - `rules!` declares a set of rules: `bitwarden_model_check::rules`.

mod model_check;

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

/// Derives `bitwarden_model_check::Finite`, which lists every value of a type.
///
/// The `Finite` trait in `bitwarden_model_check` gives the order of the values, and shows the
/// same implementation written by hand.
#[proc_macro_derive(Finite)]
pub fn derive_finite(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    model_check::derive_finite(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Declares a set of rules for the model checker. `bitwarden_model_check::rules` has the docs and
/// the examples.
#[proc_macro]
pub fn rules(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as model_check::RulesInput);
    model_check::rules(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
