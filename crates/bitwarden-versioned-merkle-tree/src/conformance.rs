//! Checks that a storage backend follows the contract of [`Storage`].

use std::fmt::Debug;

use crate::{Epoch, Position, Storage, WriteError, tile::MAX_RECORD_LEN};

/// Checks a backend.
///
/// `storage` must be empty.
///
/// # Panics
///
/// If the backend breaks the contract.
pub async fn check_storage<S: Storage>(storage: &S) {
    let root = Position::root();
    let child = root.child(0xa1);
    let grandchild = child.child(0);
    let first = Epoch::FIRST;
    let second = Epoch::new(1);

    // An empty storage has no epochs.
    assert_eq!(ok(storage.latest_epoch().await), None, "must be empty");
    assert_eq!(ok(storage.read(first, &root).await), None);

    // All records of an epoch can be read, also empty ones and the largest.
    let large = vec![0xff; MAX_RECORD_LEN];
    let records = vec![
        (root.clone(), b"root 0".to_vec()),
        (child.clone(), large.clone()),
        (grandchild.clone(), Vec::new()),
    ];
    ok(storage.write_epoch(first, records).await);
    assert_eq!(ok(storage.latest_epoch().await), Some(first));
    assert_eq!(
        ok(storage.read(first, &root).await),
        Some(b"root 0".to_vec())
    );
    assert_eq!(ok(storage.read(first, &child).await), Some(large.clone()));
    assert_eq!(ok(storage.read(first, &grandchild).await), Some(Vec::new()));

    // A read returns only records of the exact epoch.
    let records = vec![(root.clone(), b"root 1".to_vec())];
    ok(storage.write_epoch(second, records).await);
    assert_eq!(ok(storage.latest_epoch().await), Some(second));
    assert_eq!(ok(storage.read(second, &child).await), None);
    assert_eq!(
        ok(storage.read(first, &root).await),
        Some(b"root 0".to_vec())
    );

    // Writing an existing epoch fails and changes nothing, also if it is not the newest.
    for epoch in [first, second] {
        let records = vec![
            (root.clone(), b"other".to_vec()),
            (child.clone(), b"other".to_vec()),
        ];
        let result = storage.write_epoch(epoch, records).await;
        assert!(
            matches!(result, Err(WriteError::EpochExists)),
            "must return EpochExists, got {result:?}"
        );
    }
    assert_eq!(
        ok(storage.read(first, &root).await),
        Some(b"root 0".to_vec())
    );
    assert_eq!(ok(storage.read(first, &child).await), Some(large));
    assert_eq!(
        ok(storage.read(second, &root).await),
        Some(b"root 1".to_vec())
    );
    assert_eq!(ok(storage.read(second, &child).await), None);

    // Epochs are ordered by number. Text order fails at 10, and little-endian order at 256.
    for number in 2..=256 {
        let records = vec![(root.clone(), Vec::new())];
        ok(storage.write_epoch(Epoch::new(number), records).await);
        assert_eq!(ok(storage.latest_epoch().await), Some(Epoch::new(number)));
    }
}

fn ok<T, E: Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("the storage failed: {error:?}"),
    }
}
