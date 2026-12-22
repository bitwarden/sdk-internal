/// A type with a small, fixed set of values, all listed by [`all`](Finite::all).
///
/// Most models have choices like "peer A or B sends a frame of kind X". Derive this trait on the
/// choice type and on its parts. Then the [`Model::choices`](super::Model::choices) function is
/// one line:
///
/// ```
/// use bitwarden_test::model_check::Finite;
///
/// #[derive(Clone, Debug, PartialEq, Finite)]
/// enum Peer {
///     A,
///     B,
/// }
///
/// #[derive(Clone, Debug, PartialEq, Finite)]
/// enum Choice {
///     Send { from: Peer, urgent: bool },
///     Deliver(Peer),
///     Tick,
/// }
///
/// let choices = Choice::all();
/// assert_eq!(choices.len(), 4 + 2 + 1);
/// assert_eq!(choices[0], Choice::Send { from: Peer::A, urgent: false });
/// ```
///
/// The derive lists the variants in declaration order. For a variant or struct with fields, it
/// lists every combination of the field values, and the first field changes slowest. The derived
/// `all` for `Peer` above is the same as this implementation written by hand:
///
/// ```
/// # use bitwarden_test::model_check::Finite;
/// # #[derive(Clone)]
/// # enum Peer { A, B }
/// impl Finite for Peer {
///     fn all() -> Vec<Self> {
///         vec![Peer::A, Peer::B]
///     }
/// }
/// ```
///
/// Every field type must implement `Finite` and `Clone`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not `Finite`, so the checker cannot list all its values",
    label = "not `Finite`",
    note = "derive `Finite` on `{Self}`, or implement `Finite::all` by hand"
)]
pub trait Finite: Sized {
    /// Every value of the type, in a fixed order.
    fn all() -> Vec<Self>;
}

impl Finite for bool {
    fn all() -> Vec<Self> {
        vec![false, true]
    }
}

impl Finite for () {
    fn all() -> Vec<Self> {
        vec![()]
    }
}

impl<Value: Finite> Finite for Option<Value> {
    fn all() -> Vec<Self> {
        std::iter::once(None)
            .chain(Value::all().into_iter().map(Some))
            .collect()
    }
}

macro_rules! finite_tuple {
    ($first:ident $(, $rest:ident)+) => {
        impl<$first: Finite + Clone $(, $rest: Finite + Clone)+> Finite for ($first, $($rest),+) {
            #[allow(non_snake_case, reason = "the bindings reuse the type parameter names")]
            fn all() -> Vec<Self> {
                let mut all = Vec::new();
                for $first in $first::all() {
                    for rest in <($($rest,)+) as Finite>::all() {
                        let ($($rest,)+) = rest;
                        all.push(($first.clone(), $($rest),+));
                    }
                }
                all
            }
        }
    };
}

impl<First: Finite + Clone> Finite for (First,) {
    fn all() -> Vec<Self> {
        First::all().into_iter().map(|first| (first,)).collect()
    }
}

finite_tuple!(First, Second);
finite_tuple!(First, Second, Third);
finite_tuple!(First, Second, Third, Fourth);
