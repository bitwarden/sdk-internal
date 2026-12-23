//! A server with the endpoints in `README.md`, a central log and auditors.
//!
//! It knows devices by their access token. A device writes the log of its owner, and reads the
//! public messages of all others. A dishonest server keeps several views, and chooses which one a
//! device is shown.

mod auditors;
mod format;
mod http;
mod view;

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
};

use bitwarden_trust_log::{ActorId, sync::CentralPolicy};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::StatusCode;
use wiremock::MockServer;

pub use self::http::MAX_UPLOAD;
use self::{auditors::Auditors, view::View};
use crate::central::{CentralLog, LogId, Progress};

pub const EPOCH_INTERVAL: TimeDelta = TimeDelta::hours(1);
pub const MAX_AGE: TimeDelta = TimeDelta::hours(3);
pub const MAX_DELAY: TimeDelta = TimeDelta::hours(3);
/// The view every device is shown unless the server lies.
pub const HONEST_VIEW: usize = 0;

const LOG_ID: LogId = LogId::from_bytes([1; 16]);
const START: i64 = 1_800_000_000_000;

type SharedState = Arc<Mutex<State>>;

struct State {
    views: Vec<View>,
    /// Devices by access token.
    accounts: HashMap<String, Account>,
}

struct Account {
    owner: ActorId,
    view: usize,
    /// What goes wrong with the next request to an endpoint.
    faults: HashMap<Endpoint, Fault>,
    exchanges: Vec<Exchange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Fetch,
    Upload,
}

/// What goes wrong with a request.
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// The request has no effect, and is answered with this status.
    NotProcessed(StatusCode),
    /// The request is processed, then the connection is closed without an answer.
    LostAnswer,
    /// The request is processed, but a proxy answers `502`.
    BadGateway,
    /// A replica answers a `GET` with only this many links.
    StaleLog(usize),
}

/// A request of a device, and the status the server gave it. The answer can be lost.
#[derive(Clone)]
pub struct Exchange {
    pub endpoint: Endpoint,
    pub status: StatusCode,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct Clock(Arc<AtomicI64>);

impl Clock {
    pub fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.0.load(Ordering::Relaxed)).unwrap()
    }

    pub fn advance(&self, time: TimeDelta) {
        self.0.fetch_add(time.num_milliseconds(), Ordering::Relaxed);
    }
}

pub struct Emulator {
    server: MockServer,
    state: SharedState,
    auditors: Auditors,
    pub clock: Clock,
}

impl Emulator {
    pub async fn start() -> Self {
        let auditors = Auditors::new(LOG_ID);
        let central = CentralLog::new(LOG_ID, auditors.quorum.clone());
        let state = Arc::new(Mutex::new(State {
            views: vec![View::new(central)],
            accounts: HashMap::new(),
        }));

        Self {
            server: http::listen(state.clone()).await,
            state,
            auditors,
            clock: Clock(Arc::new(AtomicI64::new(START))),
        }
    }

    pub fn url(&self) -> String {
        self.server.uri()
    }

    pub fn policy(&self) -> CentralPolicy {
        CentralPolicy {
            log_id: LOG_ID,
            quorum: self.auditors.quorum.clone(),
            max_age: MAX_AGE,
            max_delay: MAX_DELAY,
        }
    }

    /// Signs in a new device of `owner`.
    pub fn sign_in(&self, owner: ActorId) -> Connection {
        let mut state = self.state.lock().unwrap();
        let token = format!("token-{}", state.accounts.len());
        let account = Account {
            owner,
            view: HONEST_VIEW,
            faults: HashMap::new(),
            exchanges: Vec::new(),
        };
        state.accounts.insert(token.clone(), account);

        Connection {
            token,
            state: self.state.clone(),
        }
    }

    pub fn change<T>(&self, view: usize, change: impl FnOnce(&mut View) -> T) -> T {
        change(&mut self.state.lock().unwrap().views[view])
    }

    /// Returns the number of links of a log in the honest view.
    pub fn count(&self, actor: ActorId) -> usize {
        self.change(HONEST_VIEW, |view| view.links(actor).len())
    }

    /// Copies the honest view, and returns the number of the copy.
    pub fn fork(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        let fork = state.views[HONEST_VIEW].clone();
        state.views.push(fork);
        state.views.len() - 1
    }

    /// Shows the central log of the honest view in `view`.
    pub fn copy_central_log(&self, view: usize) {
        let mut state = self.state.lock().unwrap();
        state.views[view].central = state.views[HONEST_VIEW].central.clone();
    }

    /// Waits for the next epoch of the honest view, and publishes it.
    pub async fn next_epoch(&self) {
        self.clock.advance(EPOCH_INTERVAL);
        assert_eq!(self.publish(HONEST_VIEW).await, Progress::Published);
    }

    /// Asks every auditor to sign the next epoch of a view.
    pub async fn publish(&self, view: usize) -> Progress {
        let now = self.clock.now();
        let history = self.change(view, |view| {
            view.central.propose(now);
            view.central.proposals_from(0).to_vec()
        });

        let signatures = self.auditors.sign(&history, now).await;
        self.change(view, |view| {
            let progress = signatures
                .into_iter()
                .map(|signature| view.central.add_signature(signature).unwrap());
            progress.last().unwrap()
        })
    }
}

/// What the server knows about one device.
#[derive(Clone)]
pub struct Connection {
    pub token: String,
    state: SharedState,
}

impl Connection {
    /// Shows a view to the device from now on.
    pub fn show(&self, view: usize) {
        self.change(|account| account.view = view);
    }

    pub fn fail_next(&self, endpoint: Endpoint, fault: Fault) {
        self.change(|account| account.faults.insert(endpoint, fault));
    }

    /// Returns the statuses of all requests to an endpoint since the last call, and forgets them.
    pub fn take_statuses(&self, endpoint: Endpoint) -> Vec<u16> {
        self.change(|account| {
            let taken = account
                .exchanges
                .extract_if(.., |exchange| exchange.endpoint == endpoint);
            taken.map(|exchange| exchange.status.as_u16()).collect()
        })
    }

    /// Returns the bodies of all uploads.
    pub fn uploads(&self) -> Vec<Vec<u8>> {
        self.change(|account| {
            let exchanges = account.exchanges.iter();
            exchanges
                .filter(|exchange| exchange.endpoint == Endpoint::Upload)
                .map(|exchange| exchange.body.clone())
                .collect()
        })
    }

    fn change<T>(&self, change: impl FnOnce(&mut Account) -> T) -> T {
        let mut state = self.state.lock().unwrap();
        change(state.accounts.get_mut(&self.token).unwrap())
    }
}
