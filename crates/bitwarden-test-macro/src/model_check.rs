//! Proc macros for the model-check harness in `bitwarden_test::model_check`.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Fields, parse_quote};

/// The path that the generated code uses to name the harness. When the harness moves, change
/// only this function.
fn harness_path() -> TokenStream {
    quote!(::bitwarden_test::model_check)
}

/// Expands `#[derive(Finite)]`.
pub(crate) fn derive_finite(input: DeriveInput) -> syn::Result<TokenStream> {
    let harness = harness_path();
    let name = &input.ident;

    let mut generics = input.generics.clone();
    for parameter in generics.type_params_mut() {
        parameter.bounds.push(parse_quote!(#harness::Finite));
        parameter.bounds.push(parse_quote!(::core::clone::Clone));
    }
    let (impl_generics, type_generics, where_clause) = generics.split_for_impl();

    let pushes = match &input.data {
        Data::Struct(data) => vec![combinations(&harness, quote!(Self), &data.fields)],
        Data::Enum(data) => data
            .variants
            .iter()
            .map(|variant| {
                let variant_name = &variant.ident;
                combinations(&harness, quote!(Self::#variant_name), &variant.fields)
            })
            .collect(),
        Data::Union(_) => {
            return Err(syn::Error::new_spanned(
                name,
                "`Finite` can be derived for structs and enums, not for unions",
            ));
        }
    };

    Ok(quote! {
        impl #impl_generics #harness::Finite for #name #type_generics #where_clause {
            fn all() -> ::std::vec::Vec<Self> {
                let mut all = ::std::vec::Vec::new();
                #(#pushes)*
                all
            }
        }
    })
}

/// Code that pushes every combination of the field values onto `all`. `constructor` makes each
/// value. The first field changes slowest.
fn combinations(harness: &TokenStream, constructor: TokenStream, fields: &Fields) -> TokenStream {
    let bindings: Vec<_> = (0..fields.len())
        .map(|index| format_ident!("field_{}", index))
        .collect();
    let value = match fields {
        Fields::Unit => constructor,
        Fields::Unnamed(_) => quote!(#constructor(#(::core::clone::Clone::clone(&#bindings)),*)),
        Fields::Named(named) => {
            let names = named.named.iter().map(|field| &field.ident);
            quote!(#constructor { #(#names: ::core::clone::Clone::clone(&#bindings)),* })
        }
    };
    let mut body = quote!(all.push(#value););
    for (binding, field) in bindings.iter().zip(fields.iter()).rev() {
        let field_type = &field.ty;
        body = quote! {
            for #binding in <#field_type as #harness::Finite>::all() {
                #body
            }
        };
    }
    body
}
