use http::header::CONTENT_TYPE;
use serde::de::{DeserializeOwned, Error as _};

use crate::{ContentType, Error, ResponseContent};

fn content_type(response: &reqwest::Response) -> ContentType {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .into()
}

/// [process_with_json_response] is generic, which means it gets monomorphized for every type it's
/// used with. This function contains the non-generic logic for processing the response so that it
/// doesn't get duplicated.
#[inline(never)]
async fn process_with_json_response_internal(
    request: reqwest_middleware::RequestBuilder,
) -> Result<impl AsRef<[u8]>, crate::Error> {
    let response = request.send().await?;
    let status = response.status();
    let content_type = content_type(&response);
    let content = response.bytes().await?;

    if !status.is_client_error() && !status.is_server_error() {
        match content_type {
            ContentType::Json => Ok(content),
            ct => Err(Error::from(serde_json::Error::custom(format!(
                "Received `{ct:?}` content type response when JSON was expected"
            )))),
        }
    } else {
        Err(ResponseContent {
            status,
            message: String::from_utf8_lossy(content.as_ref()).into_owned(),
        }
        .into())
    }
}

/// Sends and processes a request expecting a JSON response, deserializing it into the type `T`.
pub async fn process_with_json_response<T: DeserializeOwned>(
    request: reqwest_middleware::RequestBuilder,
) -> Result<T, crate::Error> {
    process_with_json_response_internal(request)
        .await
        .and_then(|content| serde_json::from_slice(content.as_ref()).map_err(Into::into))
}

/// Sends and processes a request expecting an empty response, returning `Ok(())` when successful.
#[inline(never)]
pub async fn process_with_empty_response(
    request: reqwest_middleware::RequestBuilder,
) -> Result<(), crate::Error> {
    let response = request.send().await?;
    let status = response.status();

    if !status.is_client_error() && !status.is_server_error() {
        Ok(())
    } else {
        let content = response.text().await?;
        Err(ResponseContent {
            status,
            message: content,
        }
        .into())
    }
}
