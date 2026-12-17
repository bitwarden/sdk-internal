//! Local administrator accounts on a host, rotated by an administrative reset over SSH.
//!
//! This part holds the target settings only: where to connect, how to log in and which host key
//! to pin. The SSH transport, the failure classification and the integration itself follow.

#![allow(
    dead_code,
    reason = "used by the SSH transport and the integration added next"
)]

mod target;
