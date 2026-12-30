//! The endpoints.

use std::io;

use bitwarden_trust_log::ActorId;
use reqwest::{
    StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use wiremock::{Match, Mock, MockServer, Request, Respond, ResponseTemplate, matchers::any};

use super::{
    Endpoint, Exchange, Fault, SharedState,
    format::{Query, Upload, parse_actor},
    view::Access,
};

/// The largest accepted body of a `POST`, in bytes.
pub const MAX_UPLOAD: usize = 32 * 1024;

const JSON: &str = "application/json";

type Answer = Result<ResponseTemplate, StatusCode>;

/// Mounts the endpoints on a server that listens on a free local port.
pub async fn listen(state: SharedState) -> MockServer {
    let server = MockServer::start().await;
    let routes = Routes(state);

    // The first mock that matches is used.
    let lost = routes.clone();
    Mock::given(LosesAnswer(routes.clone()))
        .respond_with_err(move |request: &Request| {
            lost.respond(request);
            io::Error::from(io::ErrorKind::ConnectionReset)
        })
        .mount(&server)
        .await;
    Mock::given(any()).respond_with(routes).mount(&server).await;
    server
}

/// Matches the requests with [`Fault::LostAnswer`].
struct LosesAnswer(Routes);

impl Match for LosesAnswer {
    fn matches(&self, request: &Request) -> bool {
        let Some((token, endpoint)) = bearer(request).zip(endpoint(request)) else {
            return false;
        };

        let state = self.0.0.lock().unwrap();
        let account = state.accounts.get(token);
        let fault = account.and_then(|account| account.faults.get(&endpoint));
        matches!(fault, Some(Fault::LostAnswer))
    }
}

#[derive(Clone)]
struct Routes(SharedState);

impl Respond for Routes {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let Some(endpoint) = endpoint(request) else {
            return ResponseTemplate::new(StatusCode::METHOD_NOT_ALLOWED);
        };
        let Some((token, fault)) = self.take_fault(request, endpoint) else {
            return ResponseTemplate::new(StatusCode::UNAUTHORIZED);
        };
        if let Some(Fault::NotProcessed(status)) = fault {
            self.log(token, endpoint, status, request);
            return ResponseTemplate::new(status);
        }

        let answer = match endpoint {
            Endpoint::Fetch => self.fetch(token, request, fault),
            Endpoint::Upload => self.upload(token, request),
        };
        let status = match &answer {
            Ok(_) if endpoint == Endpoint::Fetch => StatusCode::OK,
            Ok(_) => StatusCode::NO_CONTENT,
            Err(status) => *status,
        };
        self.log(token, endpoint, status, request);

        match fault {
            Some(Fault::BadGateway) => ResponseTemplate::new(StatusCode::BAD_GATEWAY),
            _ => answer.unwrap_or_else(ResponseTemplate::new),
        }
    }
}

impl Routes {
    /// Returns the token of a known device, and the fault of this request.
    fn take_fault<'a>(
        &self,
        request: &'a Request,
        endpoint: Endpoint,
    ) -> Option<(&'a str, Option<Fault>)> {
        let token = bearer(request)?;
        let mut state = self.0.lock().unwrap();
        let account = state.accounts.get_mut(token)?;

        Some((token, account.faults.remove(&endpoint)))
    }

    fn log(&self, token: &str, endpoint: Endpoint, status: StatusCode, request: &Request) {
        let mut state = self.0.lock().unwrap();
        let account = state.accounts.get_mut(token).unwrap();
        account.exchanges.push(Exchange {
            endpoint,
            status,
            body: request.body.clone(),
        });
    }

    fn fetch(&self, token: &str, request: &Request, fault: Option<Fault>) -> Answer {
        let actor = match segments(request).as_slice() {
            ["trust-logs", kind, id] => parse_actor(kind, id),
            _ => None,
        };
        let actor: ActorId = actor.ok_or(StatusCode::NOT_FOUND)?;
        let query = Query::parse(&request.url)?;

        let state = self.0.lock().unwrap();
        let account = &state.accounts[token];
        let access = if account.owner == actor {
            Access::Owner
        } else {
            Access::Public
        };
        let length = match fault {
            Some(Fault::StaleLog(length)) => Some(length),
            _ => None,
        };

        let body = state.views[account.view].serve(actor, &query, access, length);
        Ok(ResponseTemplate::new(StatusCode::OK).set_body_json(body))
    }

    fn upload(&self, token: &str, request: &Request) -> Answer {
        let actor = match segments(request).as_slice() {
            ["trust-logs", kind, id, "links"] => parse_actor(kind, id),
            _ => None,
        };
        let actor: ActorId = actor.ok_or(StatusCode::NOT_FOUND)?;

        let mut state = self.0.lock().unwrap();
        let account = &state.accounts[token];
        if account.owner != actor {
            return Err(StatusCode::FORBIDDEN);
        }
        if request.body.len() > MAX_UPLOAD {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let is_json = request.headers.get(CONTENT_TYPE).is_some_and(|t| t == JSON);
        if !is_json {
            return Err(StatusCode::BAD_REQUEST);
        }

        let view = account.view;
        let upload = Upload::parse(actor, &request.body)?;
        match state.views[view].store(actor, upload) {
            StatusCode::NO_CONTENT => Ok(ResponseTemplate::new(StatusCode::NO_CONTENT)),
            refusal => Err(refusal),
        }
    }
}

fn endpoint(request: &Request) -> Option<Endpoint> {
    match request.method.as_str() {
        "GET" => Some(Endpoint::Fetch),
        "POST" => Some(Endpoint::Upload),
        _ => None,
    }
}

fn bearer(request: &Request) -> Option<&str> {
    let header = request.headers.get(AUTHORIZATION)?;
    header.to_str().ok()?.strip_prefix("Bearer ")
}

fn segments(request: &Request) -> Vec<&str> {
    request.url.path_segments().into_iter().flatten().collect()
}
