//! The TypeScript type of a `BwStream`.

use syn::Type;

use super::{generic_args, ts_type, unmappable};

/// `BwStream<T>` is an `AsyncIterable<T>`. A `Result` item is handed out as a `BwResult` object,
/// as `BwStream::from_results` does, so it is not thrown.
pub(super) fn declare_stream(ty: &Type, args: &[&Type]) -> syn::Result<String> {
    let [item] = args else {
        return Err(unmappable(ty));
    };
    let item = match generic_args(item, "Result").as_deref() {
        Some([ok, err]) => format!("BwResult<{}, {}>", ts_type(ok)?, ts_type(err)?),
        _ => ts_type(item)?,
    };
    Ok(format!("AsyncIterable<{item}>"))
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::super::ts_type;

    #[test]
    fn types_a_stream_as_an_async_iterable() {
        assert_eq!(
            ts_type(&parse_quote!(BwStream<Cipher>)).unwrap(),
            "AsyncIterable<Cipher>"
        );
        assert_eq!(
            ts_type(&parse_quote!(bitwarden_ffi::BwStream<crate::Cipher>)).unwrap(),
            "AsyncIterable<Cipher>"
        );
    }

    #[test]
    fn types_result_items_as_bw_results() {
        assert_eq!(
            ts_type(&parse_quote!(BwStream<Result<CipherListView, Box<Cipher>>>)).unwrap(),
            "AsyncIterable<BwResult<CipherListView, Cipher>>"
        );
    }
}
