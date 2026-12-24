//! This example demonstrates how to commit epochs, and how to look up a key at old and new ones.

#![allow(clippy::print_stdout)]

use std::error::Error;

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    EpochHeader, LookupError, MemoryStorage, ValueHash, VersionedMerkleTree,
};

/// The tree stores only hashes. The caller stores the state, and picks the hash function.
fn hash(state: &str) -> ValueHash {
    sha3_256::digest(state.as_bytes()).into()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());

    // Alice and Bob are added in the first epoch.
    let pending = tree
        .prepare(
            EpochHeader::NO_PREVIOUS,
            &[(b"alice", hash("alice v1")), (b"bob", hash("bob v1"))],
        )
        .await?;
    // Remember the root hash outside of the storage. It is needed for the next epoch.
    let root_hash = pending.root_hash();
    let first = tree.commit(pending).await?;

    // Alice changes in the second. Bob is not listed, and keeps his value.
    let pending = tree
        .prepare(root_hash, &[(b"alice", hash("alice v2"))])
        .await?;
    let root_hash = pending.root_hash();
    let second = tree.commit(pending).await?;

    for epoch in [first, second] {
        let header = tree.header(epoch).await?;
        println!("epoch {epoch}: {:?}, {:?}", header.root_hash, header.hash());
    }

    // Old epochs stay available.
    assert_eq!(tree.lookup(b"alice", first).await?, Some(hash("alice v1")));
    assert_eq!(tree.lookup(b"alice", second).await?, Some(hash("alice v2")));
    assert_eq!(tree.lookup(b"bob", second).await?, Some(hash("bob v1")));
    println!("alice has another value in each epoch, and bob the same");

    // An absent key is a normal result.
    assert_eq!(tree.lookup(b"carol", second).await?, None);
    println!("carol is absent");

    // An epoch that does not exist is an error.
    let pending = tree.prepare(root_hash, &[]).await?;
    let third = pending.epoch();
    let result = tree.lookup(b"alice", third).await;
    assert!(matches!(result, Err(LookupError::EpochNotFound { .. })));
    println!("epoch {third} is prepared, but not committed");

    Ok(())
}
