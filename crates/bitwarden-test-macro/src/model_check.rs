//! Proc macros for the model-check harness in `bitwarden_test::model_check`.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{
    Attribute, Data, DeriveInput, Expr, ExprLit, Fields, Ident, Lit, Meta, Token, Type, Visibility,
    parse::{Parse, ParseStream},
    parse_quote,
};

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

/// The input of `rules!`: the rule set, then one declaration for each rule.
///
/// ```text
/// /// Optional docs of the rule set.
/// pub DoorRules for Door, DoorInput;
/// /// The decision of a state rule.
/// sometimes door_locked: |s| *s == Door::Locked;
/// /// The decision of a step rule.
/// sometimes step door_unlocked: |before, after| *before == Door::Locked && *after == Door::Closed;
/// /// The decision of a step rule that reads the choice projection.
/// never step wrong_code_unlocks: |before, input, after| ...;
/// ```
pub(crate) struct RulesInput {
    attributes: Vec<Attribute>,
    visibility: Visibility,
    name: Ident,
    projection: Type,
    /// The choice projection type, when the header names it.
    choice_projection: Option<Type>,
    rules: Vec<RuleDeclaration>,
}

/// One rule in `rules!`.
struct RuleDeclaration {
    docs: Vec<Attribute>,
    kind: RuleKind,
    reads: Reads,
    name: Ident,
    check: Expr,
}

/// Where a rule must hold: everywhere, in at least one place, or in every end state. A `never`
/// rule is an `always` rule whose check names the bad outcome.
enum RuleKind {
    Always,
    Sometimes,
    Never,
    AtEnd,
}

/// Whether a rule reads one state or one step. A step rule has the marker `step` after its kind.
/// A step rule whose check is a closure with three arguments also reads the choice projection.
enum Reads {
    State,
    Step,
    StepWithInput,
}

impl Parse for RulesInput {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let attributes = input.call(Attribute::parse_outer)?;
        let visibility = input.parse()?;
        let name = input.parse()?;
        input.parse::<Token![for]>()?;
        let projection = input.parse()?;
        let choice_projection = if input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            Some(input.parse()?)
        } else {
            None
        };
        input.parse::<Token![;]>()?;
        let mut rules = Vec::new();
        while !input.is_empty() {
            rules.push(input.parse()?);
        }
        Ok(Self {
            attributes,
            visibility,
            name,
            projection,
            choice_projection,
            rules,
        })
    }
}

impl Parse for RuleDeclaration {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let docs = input.call(Attribute::parse_outer)?;
        let kind_name: Ident = input.parse()?;
        let mut name: Ident = input.parse()?;
        // `step` is the marker of a step rule when a rule name follows it. A rule can also have
        // the name `step`: then a colon follows it.
        let is_step = name == "step" && input.peek(Ident);
        if is_step {
            name = input.parse()?;
        }
        let kind = match kind_name.to_string().as_str() {
            "always" => RuleKind::Always,
            "sometimes" => RuleKind::Sometimes,
            "never" => RuleKind::Never,
            "at_end" => RuleKind::AtEnd,
            other => {
                return Err(syn::Error::new_spanned(
                    &kind_name,
                    format!(
                        "rule `{name}`: expected `always`, `sometimes`, `never`, or `at_end`, \
                         found `{other}`"
                    ),
                ));
            }
        };
        if let (RuleKind::AtEnd, true) = (&kind, is_step) {
            return Err(syn::Error::new_spanned(
                &name,
                format!(
                    "rule `{name}`: an `at_end` rule reads one state, so it cannot be a step rule"
                ),
            ));
        }
        input.parse::<Token![:]>()?;
        let check: Expr = input.parse()?;
        input.parse::<Token![;]>()?;
        let reads = if is_step {
            step_reads(&name, &check)?
        } else {
            Reads::State
        };
        Ok(Self {
            docs,
            kind,
            reads,
            name,
            check,
        })
    }
}

/// What the check of a step rule reads: a closure with two arguments reads the projections before
/// and after the step, and a closure with three arguments also reads the choice projection. A
/// check that is not a closure reads the two projections.
fn step_reads(name: &Ident, check: &Expr) -> syn::Result<Reads> {
    let Expr::Closure(closure) = check else {
        return Ok(Reads::Step);
    };
    match closure.inputs.len() {
        2 => Ok(Reads::Step),
        3 => Ok(Reads::StepWithInput),
        _ => Err(syn::Error::new_spanned(
            &closure.inputs,
            format!(
                "rule `{name}`: the check of a step rule takes `|before, after|` or \
                 `|before, input, after|`"
            ),
        )),
    }
}

/// Expands `rules!`: an enum with one variant for each rule, `all_rules`, and the `RuleId`
/// implementation.
pub(crate) fn rules(input: RulesInput) -> syn::Result<TokenStream> {
    let harness = harness_path();
    let RulesInput {
        attributes,
        visibility,
        name,
        projection,
        choice_projection,
        rules,
    } = input;

    // Without a choice projection type in the header, no rule reads the choice projection, and
    // `all_rules` is generic over it. So the rules work with every model.
    let (generics, choice_projection) = match choice_projection {
        Some(choice_projection) => (quote!(), quote!(#choice_projection)),
        None => {
            if let Some(rule) = rules
                .iter()
                .find(|rule| matches!(rule.reads, Reads::StepWithInput))
            {
                return Err(syn::Error::new_spanned(
                    &rule.name,
                    format!(
                        "rule `{rule_name}` reads the choice projection, so name its type in the \
                         header: `{name} for Projection, ChoiceProjection;`",
                        rule_name = rule.name,
                    ),
                ));
            }
            (quote!(<AnyChoiceProjection>), quote!(AnyChoiceProjection))
        }
    };

    let mut variants = Vec::new();
    let mut names = Vec::new();
    let mut constructors = Vec::new();
    let mut variant_docs = Vec::new();
    for rule in &rules {
        let decision = decision(rule)?;
        let rule_name = rule.name.to_string();
        let constructor = match (&rule.kind, &rule.reads) {
            (RuleKind::Always, Reads::State) => quote!(always),
            (RuleKind::Always, Reads::Step) => quote!(always_step),
            (RuleKind::Always, Reads::StepWithInput) => quote!(always_step_with_input),
            (RuleKind::Sometimes, Reads::State) => quote!(sometimes),
            (RuleKind::Sometimes, Reads::Step) => quote!(sometimes_step),
            (RuleKind::Sometimes, Reads::StepWithInput) => quote!(sometimes_step_with_input),
            (RuleKind::Never, Reads::State) => quote!(never),
            (RuleKind::Never, Reads::Step) => quote!(never_step),
            (RuleKind::Never, Reads::StepWithInput) => quote!(never_step_with_input),
            (RuleKind::AtEnd, Reads::State) => quote!(at_end),
            (RuleKind::AtEnd, Reads::Step | Reads::StepWithInput) => {
                unreachable!("the parser rejects an `at_end` step rule")
            }
        };
        let check = &rule.check;
        constructors.push(quote! {
            #harness::Rule::<#projection, #choice_projection>::#constructor(#rule_name, #decision, #check)
        });
        variants.push(Ident::new(&camel_case(&rule_name), rule.name.span()));
        names.push(rule_name);
        variant_docs.push(&rule.docs);
    }

    let match_body = if variants.is_empty() {
        quote!(match *self {})
    } else {
        quote!(match *self { #(Self::#variants => #names,)* })
    };

    Ok(quote! {
        #(#attributes)*
        #[allow(
            dead_code,
            reason = "a test names only the rules that have an exception or that it reads"
        )]
        #[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug,
                 ::core::cmp::PartialEq, ::core::cmp::Eq, ::core::hash::Hash)]
        #visibility enum #name {
            #(
                #(#variant_docs)*
                #variants,
            )*
        }

        impl #name {
            /// Every rule of the set, in the order of the declaration.
            #visibility fn all_rules #generics () -> #harness::RuleSet<#projection, #name, #choice_projection> {
                #harness::RuleSet::new(::std::vec![#(#constructors),*])
            }
        }

        impl #harness::RuleId for #name {
            fn name(&self) -> &str {
                #match_body
            }
        }
    })
}

/// The decision of a rule: its doc comment, with the lines joined by one space.
fn decision(rule: &RuleDeclaration) -> syn::Result<String> {
    let mut lines = Vec::new();
    for attribute in &rule.docs {
        let doc = match &attribute.meta {
            Meta::NameValue(pair) if pair.path.is_ident("doc") => match &pair.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) => text.value(),
                _ => {
                    return Err(syn::Error::new_spanned(
                        attribute,
                        "`rules!` reads the decision from a plain doc comment",
                    ));
                }
            },
            _ => {
                return Err(syn::Error::new_spanned(
                    attribute,
                    "`rules!` takes only doc comments on a rule",
                ));
            }
        };
        lines.extend(
            doc.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned),
        );
    }
    if lines.is_empty() {
        return Err(syn::Error::new_spanned(
            &rule.name,
            format!(
                "rule `{}` needs a doc comment: the doc comment is the decision that the rule \
                 checks",
                rule.name
            ),
        ));
    }
    Ok(lines.join(" "))
}

/// `door_locked` becomes `DoorLocked`.
fn camel_case(snake_case: &str) -> String {
    snake_case
        .split('_')
        .filter(|word| !word.is_empty())
        .map(|word| {
            let mut characters = word.chars();
            characters
                .next()
                .map(|first| first.to_uppercase().chain(characters).collect::<String>())
                .unwrap_or_default()
        })
        .collect()
}
