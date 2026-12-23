//! Raw requests, to check the emulator itself.

use data_encoding::BASE64;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

use crate::{
    device::{Device, refusal},
    emulator::{Emulator, Endpoint, Fault},
    honest::user,
    keys::account_keys,
    messages::{PUBLIC, message},
};

const LOG_PATH: &str = "/trust-logs/user/00000000-0000-0000-0000-000000000001";

struct Setup {
    emulator: Emulator,
    device: Device,
    http: Client,
}

impl Setup {
    async fn new() -> Self {
        let emulator = Emulator::start().await;
        Self {
            device: Device::new(&emulator, user(1), &account_keys()),
            emulator,
            http: Client::new(),
        }
    }

    /// Returns a valid body the server has not stored.
    async fn unsent(&self, append: Append) -> Value {
        let connection = &self.device.connection;
        // The device forgets a refused link.
        let refused = Fault::NotProcessed(StatusCode::FORBIDDEN);
        connection.fail_next(Endpoint::Upload, refused);
        match append {
            Append::Genesis => refusal(self.device.create().await),
            Append::Message => refusal(self.device.append(message(PUBLIC, 1)).await),
        };
        let uploads = connection.uploads();
        serde_json::from_slice(uploads.last().unwrap()).unwrap()
    }

    async fn post(&self, body: &Value) -> u16 {
        let request = self
            .http
            .post(format!("{}{LOG_PATH}/links", self.emulator.url()))
            .bearer_auth(&self.device.connection.token)
            .json(body);
        request.send().await.unwrap().status().as_u16()
    }

    async fn get(&self, path: &str) -> u16 {
        let request = self
            .http
            .get(format!("{}{path}", self.emulator.url()))
            .bearer_auth(&self.device.connection.token);
        request.send().await.unwrap().status().as_u16()
    }
}

enum Append {
    Genesis,
    Message,
}

fn bytes(value: &Value) -> Vec<u8> {
    BASE64.decode(value.as_str().unwrap().as_bytes()).unwrap()
}

#[tokio::test]
async fn upload_statuses() {
    let setup = Setup::new().await;
    let genesis = setup.unsent(Append::Genesis).await;
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut body = genesis.clone();
        change(&mut body);
        body
    };

    let malformed = [
        json!([]),
        changed(&|body| body["signature"] = Value::Null),
        changed(&|body| body["inner"] = json!("not base64!")),
        // Padding is missing.
        changed(&|body| body["outer"] = json!("AA")),
        changed(&|body| body["unknown"] = json!(1)),
    ];
    for body in &malformed {
        assert_eq!(setup.post(body).await, 400, "{body}");
    }

    let invalid = [
        changed(&|body| body["outer"] = json!("AAAA")),
        changed(&|body| body["inner"] = body["outer"].clone()),
        changed(&|body| body["signature"] = body["inner"].clone()),
        changed(&|body| {
            body.as_object_mut().unwrap().remove("verifyingKey");
        }),
        changed(&|body| {
            let mut key = bytes(&body["verifyingKey"]);
            let last = key.len() - 1;
            key[last] ^= 1;
            body["verifyingKey"] = BASE64.encode(&key).into();
        }),
        // A longer encoding of the same outer link.
        changed(&|body| {
            let outer = bytes(&body["outer"]);
            let longer = [&[0x98, 0x06], &outer[1..]].concat();
            body["outer"] = BASE64.encode(&longer).into();
        }),
    ];
    for (position, body) in invalid.iter().enumerate() {
        assert_eq!(setup.post(body).await, 422, "change {position}");
    }
    assert_eq!(setup.emulator.count(user(1)), 0);

    // A resend of a stored link changes nothing.
    assert_eq!(setup.post(&genesis).await, 204);
    let first = setup.unsent(Append::Message).await;
    let second = setup.unsent(Append::Message).await;
    assert_eq!(first["outer"], second["outer"], "The clock stands still");
    setup.emulator.clock.advance(chrono::TimeDelta::seconds(1));
    let other = setup.unsent(Append::Message).await;
    assert_eq!(setup.post(&first).await, 204);
    assert_eq!(setup.post(&first).await, 204);
    assert_eq!(setup.post(&genesis).await, 204);
    assert_eq!(setup.post(&other).await, 409);
    assert_eq!(setup.emulator.count(user(1)), 2);
}

#[tokio::test]
async fn fetch_statuses() {
    let setup = Setup::new().await;
    for (query, status) in [
        ("", 200),
        ("?types=", 200),
        ("?types=1000,1001&proveFrom=0", 200),
        ("?types=1000,", 400),
        ("?types=-1", 400),
        ("?proveFrom=", 400),
        ("?proveFrom=0&proveFrom=1", 400),
        ("?prove_from=0", 400),
    ] {
        let path = format!("{LOG_PATH}{query}");
        assert_eq!(setup.get(&path).await, status, "{query}");
    }

    let id = user(1).id;
    for path in [
        format!("/trust-logs/device/{id}"),
        "/trust-logs/user/1".to_string(),
        format!("/trust-logs/user/{id}/links"),
    ] {
        assert_eq!(setup.get(&path).await, 404, "{path}");
    }

    let url = format!("{}{LOG_PATH}", setup.emulator.url());
    let anonymous = setup.http.get(url).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
}
