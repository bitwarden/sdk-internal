//! The test timers: the real counterpart of the timers in `world/timers.rs`. A test timer runs like
//! a real retry timer, but it fires only when the replay fires it.
//!
//! A paused tokio clock cannot replace them. The timers of the world can fire in any order, but
//! two real timers fire in the order of their deadlines. To fire the timer of `b` first, the clock
//! must pass the deadline of `b`, and then the timer of `a` fires too when its deadline is earlier.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use tokio::sync::Notify;

use crate::{
    peer::Address,
    peer_driver::{Fire, RetryTimer},
};

/// The retry timers of all peers. A clone shares the timers.
#[derive(Clone, Default)]
pub struct TestTimers {
    running: Arc<Mutex<BTreeMap<Address, Fire>>>,
    /// Tells the waiters when a timer starts.
    starts: Arc<Notify>,
}

impl TestTimers {
    /// The retry timer of the peer `peer`, for its driver.
    pub fn timer(&self, peer: Address) -> Box<dyn RetryTimer> {
        Box::new(TestTimer {
            peer,
            timers: self.clone(),
        })
    }

    /// Tells the waiters of the returned value each time a timer starts.
    pub fn starts(&self) -> Arc<Notify> {
        Arc::clone(&self.starts)
    }

    /// Fires the timer of `peer`. Returns when the driver performed the outputs of the timeout.
    ///
    /// # Panics
    ///
    /// Panics when the timer of `peer` does not run.
    pub async fn fire(&self, peer: Address) {
        let fire = self
            .running
            .lock()
            .expect("no thread panics while it holds the lock")
            .remove(peer)
            .unwrap_or_else(|| panic!("the retry timer of {peer} does not run"));
        fire.fire().await;
    }
}

/// The retry timer of one peer.
struct TestTimer {
    peer: Address,
    timers: TestTimers,
}

impl RetryTimer for TestTimer {
    fn start(&mut self, fire: Fire) {
        self.timers
            .running
            .lock()
            .expect("no thread panics while it holds the lock")
            .insert(self.peer, fire);
        self.timers.starts.notify_waiters();
    }

    fn stop(&mut self) {
        self.timers
            .running
            .lock()
            .expect("no thread panics while it holds the lock")
            .remove(self.peer);
    }
}
