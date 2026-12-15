//! Builder methods for the generated bindings: query, header and form parameters, and sending the
//! request.

use reqwest::multipart::Form;
use reqwest_middleware::RequestBuilder;
use serde::de::DeserializeOwned;

use crate::{Error, process_with_empty_response, process_with_json_response};

/// A value the generated bindings can send as a query parameter, header or form field: a string,
/// number, boolean, UUID or generated enum, or an `Option` or `Vec` of those.
///
/// Models don't implement it, so a model-typed parameter doesn't compile:
///
/// ```compile_fail,E0277
/// use bitwarden_api_base::RequestBuilderExt;
/// use reqwest_middleware::RequestBuilder;
///
/// struct Filter {
///     id: u32,
/// }
///
/// fn add(request: RequestBuilder, filter: Option<Filter>) -> RequestBuilder {
///     request.with_query("filter", &filter)
/// }
/// ```
///
/// ```
/// use bitwarden_api_base::RequestBuilderExt;
/// use reqwest_middleware::RequestBuilder;
///
/// fn add(request: RequestBuilder, ids: Option<Vec<uuid::Uuid>>) -> RequestBuilder {
///     request.with_query("id", &ids)
/// }
/// ```
pub trait ParamValue {
    /// Appends the value as a string. `None` appends nothing, and a `Vec` appends each item.
    fn append_to(&self, values: &mut Vec<String>);
}

macro_rules! impl_param_value_with_display {
    ($($ty:ty),*) => {$(
        impl ParamValue for $ty {
            fn append_to(&self, values: &mut Vec<String>) {
                values.push(self.to_string());
            }
        }
    )*};
}

impl_param_value_with_display!(
    str,
    String,
    bool,
    i8,
    i16,
    i32,
    i64,
    u8,
    u16,
    u32,
    u64,
    f32,
    f64,
    uuid::Uuid
);

impl<T: ParamValue + ?Sized> ParamValue for &T {
    fn append_to(&self, values: &mut Vec<String>) {
        (**self).append_to(values);
    }
}

impl<T: ParamValue> ParamValue for Option<T> {
    fn append_to(&self, values: &mut Vec<String>) {
        if let Some(value) = self {
            value.append_to(values);
        }
    }
}

impl<T: ParamValue> ParamValue for Vec<T> {
    fn append_to(&self, values: &mut Vec<String>) {
        for value in self {
            value.append_to(values);
        }
    }
}

/// Request builder methods for the generated API bindings.
pub trait RequestBuilderExt {
    /// Adds `name=value`, or nothing for `None`. Arrays add one pair per item.
    fn with_query<T: ParamValue>(self, name: &str, value: &T) -> Self;

    /// Sets the header `name`, or nothing for `None`. Arrays are joined with commas.
    fn with_header<T: ParamValue>(self, name: &str, value: &T) -> Self;

    /// Sends the request and deserializes the JSON response. See [`process_with_json_response`].
    fn send_json<T: DeserializeOwned>(self) -> impl Future<Output = Result<T, Error>>;

    /// Sends the request and expects no response body. See [`process_with_empty_response`].
    fn send_empty(self) -> impl Future<Output = Result<(), Error>>;
}

impl RequestBuilderExt for RequestBuilder {
    fn with_query<T: ParamValue>(self, name: &str, value: &T) -> Self {
        let pairs: Vec<(&str, String)> = values_of(value)
            .into_iter()
            .map(|value| (name, value))
            .collect();
        self.query(&pairs)
    }

    fn with_header<T: ParamValue>(self, name: &str, value: &T) -> Self {
        match joined(value) {
            Some(value) => self.header(name, value),
            None => self,
        }
    }

    fn send_json<T: DeserializeOwned>(self) -> impl Future<Output = Result<T, Error>> {
        process_with_json_response(self)
    }

    fn send_empty(self) -> impl Future<Output = Result<(), Error>> {
        process_with_empty_response(self)
    }
}

/// Adds text fields to a multipart form.
pub trait FormExt {
    /// Adds the text field `name`, or nothing for `None`. Arrays are joined with commas.
    fn with_text<T: ParamValue>(self, name: &str, value: &T) -> Self;
}

impl FormExt for Form {
    fn with_text<T: ParamValue>(self, name: &str, value: &T) -> Self {
        match joined(value) {
            Some(value) => self.text(name.to_owned(), value),
            None => self,
        }
    }
}

fn values_of<T: ParamValue>(value: &T) -> Vec<String> {
    let mut values = Vec::new();
    value.append_to(&mut values);
    values
}

/// The values joined by commas, or `None` when there are none.
fn joined<T: ParamValue>(value: &T) -> Option<String> {
    let values = values_of(value);
    (!values.is_empty()).then(|| values.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> RequestBuilder {
        reqwest_middleware::ClientBuilder::new(crate::new_http_client())
            .build()
            .get("https://example.com/path")
    }

    fn query_of(build: impl FnOnce(RequestBuilder) -> RequestBuilder) -> String {
        let request = build(request()).build().unwrap();
        request.url().query().unwrap_or_default().to_owned()
    }

    #[test]
    fn with_query_skips_none() {
        assert_eq!(query_of(|r| r.with_query("a", &None::<&str>)), "");
    }

    #[test]
    fn with_query_adds_scalars() {
        let id = uuid::Uuid::nil();
        let query = query_of(|r| {
            r.with_query("s", &"a b")
                .with_query("b", &true)
                .with_query("i", &42)
                .with_query("o", &Some(7))
                .with_query("u", &id)
        });
        assert_eq!(
            query,
            "s=a+b&b=true&i=42&o=7&u=00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn with_query_repeats_the_name_for_arrays() {
        assert_eq!(
            query_of(|r| r.with_query("id", &Some(vec!["x", "y"]))),
            "id=x&id=y"
        );
    }

    #[test]
    fn with_header_joins_arrays_and_skips_none() {
        let request = request()
            .with_header("x-list", &vec![1, 2])
            .with_header("x-none", &None::<String>)
            .build()
            .unwrap();
        assert_eq!(request.headers()["x-list"], "1,2");
        assert!(request.headers().get("x-none").is_none());
    }
}
