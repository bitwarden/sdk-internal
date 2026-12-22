//! Measures the bytes transferred by full and sparse replay.

use bitwarden_crypto::{CoseSerializable, KeyStore};
use bitwarden_trust_log::{EncodedLink, Message, Visibility};

use crate::{
    server::Request,
    world::{ADD_MEMBER, World},
};

const MEMBERS: usize = 500;
const MEMBER_BODY_SIZE: usize = 70;
/// Two 32-byte hashes, small integers, and CBOR framing.
const MAX_OUTER_SIZE: usize = 80;

#[derive(Debug, Default)]
struct Transfer {
    outer: usize,
    signatures: usize,
    inner: usize,
}

impl Transfer {
    fn of(links: &[EncodedLink]) -> Self {
        let signature_size = |link: &EncodedLink| {
            link.signature
                .as_ref()
                .map_or(0, |signature| signature.to_cose().as_ref().len())
        };

        Self {
            outer: links.iter().map(|link| link.outer.len()).sum(),
            signatures: links.iter().map(signature_size).sum(),
            inner: links
                .iter()
                .map(|link| link.inner.as_ref().map_or(0, Vec::len))
                .sum(),
        }
    }

    fn total(&self) -> usize {
        self.outer + self.signatures + self.inner
    }
}

/// An organization log with one `add_member` per member.
#[test]
fn sparse_transfer_is_small() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let signer = world.keys[0].slot;
    for _ in 0..MEMBERS {
        let message = Message::Application {
            message_type: ADD_MEMBER,
            body: vec![0; MEMBER_BODY_SIZE],
        };
        world.append(0, message, signer).unwrap();
    }

    let owner = Visibility::Private;
    let full = Transfer::of(&world.server.serve(&Request::Full, owner));
    let sparse_request = Request::Sparse(Default::default());
    let sparse = Transfer::of(&world.server.serve(&sparse_request, owner));
    println!("{MEMBERS} members, full: {} B {full:?}", full.total());
    println!("{MEMBERS} members, sparse: {} B {sparse:?}", sparse.total());

    assert!(full.outer <= (MEMBERS + 1) * MAX_OUTER_SIZE);
    assert_eq!(sparse.outer, full.outer);
    // The genesis link and the head.
    assert_eq!(sparse.signatures, full.signatures / (MEMBERS + 1) * 2);
    assert!(sparse.total() * 20 < full.total());
}
