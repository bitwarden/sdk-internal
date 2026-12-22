//! The honest behaviour of the sync server.

use std::collections::BTreeSet;

use bitwarden_crypto::VerifyingKey;
use bitwarden_trust_log::{EncodedLink, MessageType, Visibility};

use crate::wire::{ADD_KEY, Outer, REVOKE_KEY};

/// What a reader asks the server for.
#[derive(Clone)]
pub enum Request {
    Full,
    Sparse(BTreeSet<MessageType>),
}

/// The stored log and public keys of one actor.
#[derive(Default)]
pub struct Server {
    pub links: Vec<EncodedLink>,
    pub keys: Vec<VerifyingKey>,
}

impl Server {
    /// Serves every outer link, with signatures and inner messages as far as they are requested
    /// and the reader is entitled to them.
    pub fn serve(&self, request: &Request, entitlement: Visibility) -> Vec<EncodedLink> {
        serve(&self.links, request, entitlement)
    }
}

pub fn serve(
    links: &[EncodedLink],
    request: &Request,
    entitlement: Visibility,
) -> Vec<EncodedLink> {
    let head = links.len() - 1;

    links
        .iter()
        .enumerate()
        .map(|(index, link)| {
            let outer = Outer::parse(&link.outer);
            let is_requested = is_requested(request, outer.message_type);
            let is_entitled = outer.visibility <= u8::from(entitlement);

            EncodedLink {
                outer: link.outer.clone(),
                signature: link
                    .signature
                    .clone()
                    .filter(|_| is_requested || index == head),
                inner: link.inner.clone().filter(|_| is_requested && is_entitled),
            }
        })
        .collect()
}

fn is_requested(request: &Request, message_type: u16) -> bool {
    match request {
        Request::Full => true,
        Request::Sparse(types) => {
            matches!(message_type, ADD_KEY | REVOKE_KEY)
                || types.contains(&MessageType(message_type))
        }
    }
}
