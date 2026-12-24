//! This example demonstrates how a client checks the answers of a server that it does not trust.
//!
//! ```text
//!   Server                                 Client
//!   has the tree                           trusts an epoch hash
//!     |                                      |
//!     | <------------- key ----------------- |
//!     | ---- header, proof (bytes) --------> |  checks header, then proof
//! ```

#![allow(clippy::print_stdout)]

use std::error::Error;

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    Epoch, EpochHash, EpochHeader, InvalidProofError, MemoryStorage, Proof, ValueHash,
    VersionedMerkleTree,
};

fn hash(state: &str) -> ValueHash {
    sha3_256::digest(state.as_bytes()).into()
}

struct Server {
    tree: VersionedMerkleTree<MemoryStorage>,
}

/// What the server sends to the client.
struct Answer {
    header: EpochHeader,
    proof: Vec<u8>,
}

impl Server {
    async fn answer(&self, key: &[u8], epoch: Epoch) -> Result<Answer, Box<dyn Error>> {
        Ok(Answer {
            header: self.tree.header(epoch).await?,
            proof: self.tree.prove(key, epoch).await?.to_bytes(),
        })
    }
}

/// Knows the epoch hash from a trusted source, such as a signature of an auditor.
struct Client {
    epoch_hash: EpochHash,
}

#[derive(Debug, PartialEq)]
enum Rejected {
    /// The header is not the one that the epoch hash commits to.
    WrongHeader,
    InvalidProof(InvalidProofError),
}

impl Client {
    /// Returns the value hash of `key`, or `None` if it is absent.
    fn check(&self, key: &[u8], answer: &Answer) -> Result<Option<ValueHash>, Rejected> {
        // The root hash can only be used after this check.
        if answer.header.hash() != self.epoch_hash {
            return Err(Rejected::WrongHeader);
        }

        Proof::from_bytes(&answer.proof)
            .and_then(|proof| proof.verify(&answer.header.root_hash, key))
            .map_err(Rejected::InvalidProof)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let pending = tree
        .prepare(
            EpochHeader::NO_PREVIOUS,
            &[(b"alice", hash("alice v1")), (b"bob", hash("bob v1"))],
        )
        .await?;
    let root_hash = pending.root_hash();
    let client = Client {
        epoch_hash: pending.header().hash(),
    };
    let epoch = tree.commit(pending).await?;
    let server = Server { tree };

    // A present key.
    let answer = server.answer(b"alice", epoch).await?;
    assert_eq!(client.check(b"alice", &answer), Ok(Some(hash("alice v1"))));
    println!("alice is proven with {} bytes", answer.proof.len());

    // An absent key. The server cannot claim that a present key is absent.
    let absent = server.answer(b"carol", epoch).await?;
    assert_eq!(client.check(b"carol", &absent), Ok(None));
    assert!(client.check(b"alice", &absent).is_err());
    println!("carol is proven to be absent");

    // Another value. For a present key, the proof ends with the value hash.
    let mut changed_value = server.answer(b"alice", epoch).await?;
    if let Some(byte) = changed_value.proof.last_mut() {
        *byte ^= 1;
    }
    assert_eq!(
        client.check(b"alice", &changed_value),
        Err(Rejected::InvalidProof(InvalidProofError::RootMismatch))
    );
    println!("a changed value is rejected");

    // A valid proof for a tree that the client does not trust.
    let pending = server
        .tree
        .prepare(root_hash, &[(b"alice", hash("forged"))])
        .await?;
    let forged = server.tree.commit(pending).await?;
    let changed_header = server.answer(b"alice", forged).await?;
    assert_eq!(
        client.check(b"alice", &changed_header),
        Err(Rejected::WrongHeader)
    );
    println!("another header is rejected");

    Ok(())
}
