//! Local administrator accounts on a host, rotated by an administrative reset over SSH.
//!
//! This part holds the target settings and the SSH transport. The failure classification and the
//! integration itself follow.

#![allow(dead_code, reason = "used by the integration added next")]

mod ssh;
mod target;
