//! Proc macros for the test utilities in `bitwarden-test`.
//!
//! - `#[play_test]` writes E2E tests with automatic Play instance setup and cleanup.
//! - `#[derive(Finite)]` lists every value of a finite type, for the model-check harness. Use it
//!   through `bitwarden_test::model_check::Finite`.
//! - `rules!` declares a set of rules for the model-check harness. Use it through
//!   `bitwarden_test::model_check::rules`.

mod model_check;

use proc_macro::TokenStream;
use quote::quote;
use syn::{DeriveInput, ItemFn, parse_macro_input};

/// Derives `bitwarden_test::model_check::Finite`, which lists every value of a type.
///
/// The `Finite` trait in `bitwarden_test::model_check` gives the order of the values, and shows
/// the same implementation written by hand.
#[proc_macro_derive(Finite)]
pub fn derive_finite(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    model_check::derive_finite(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Declares a set of rules for the model-check harness. `bitwarden_test::model_check::rules` has
/// the docs and the examples.
#[proc_macro]
pub fn rules(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as model_check::RulesInput);
    model_check::rules(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Attribute macro for Play framework tests
///
/// Transforms an async test function that takes a `Play` parameter into a properly
/// configured tokio test with automatic cleanup.
///
/// # Example
///
/// ```ignore
/// use bitwarden_test::play::{play_test, Play, SingleUserArgs, SingleUserScene};
///
/// #[play_test]
/// async fn test_user_login(play: Play) {
///     let args = SingleUserArgs {
///         email: "test@example.com".to_string(),
///         ..Default::default()
///     };
///     let scene = play.scene::<SingleUserScene>(&args).await.unwrap();
///     // Cleanup happens automatically when the test completes
/// }
/// ```
///
/// The macro transforms the above into:
///
/// ```ignore
/// #[tokio::test]
/// async fn test_user_login() {
///     ::bitwarden_test::play::Play::builder()
///         .run(|play: Play| async move {
///             // original test body
///         })
///         .await;
/// }
/// ```
#[proc_macro_attribute]
pub fn play_test(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);

    let fn_name = &input.sig.ident;
    let fn_body = &input.block;
    let fn_vis = &input.vis;
    let fn_attrs = &input.attrs;

    // Extract the play parameter name and type from the function signature
    let (play_param, play_type) = input
        .sig
        .inputs
        .first()
        .and_then(|arg| {
            if let syn::FnArg::Typed(pat_type) = arg
                && let syn::Pat::Ident(pat_ident) = &*pat_type.pat
            {
                return Some((pat_ident.ident.clone(), pat_type.ty.clone()));
            }
            None
        })
        .unwrap_or_else(|| {
            let ident = syn::Ident::new("play", proc_macro2::Span::call_site());
            let ty: syn::Type = syn::parse_quote!(::bitwarden_test::play::Play);
            (ident, Box::new(ty))
        });

    let expanded = quote! {
        #(#fn_attrs)*
        #[::tokio::test]
        #fn_vis async fn #fn_name() {
            ::bitwarden_test::play::Play::builder()
                .run(|#play_param: #play_type| async move #fn_body)
                .await;
        }
    };

    TokenStream::from(expanded)
}
