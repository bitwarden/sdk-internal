use serde_bytes::ByteArray;

use super::{
    cbor::{decode, encode},
    domain::{HashDomain, hash},
};
use crate::protocol::{
    HASH_SIZE, Suite,
    central::{Epoch, EpochHash, LOG_ID_SIZE, LogId, RootHash},
};

const VERSION: u64 = 1;

/// Version, log id, number, previous epoch hash, root hash and time.
type EpochWire = (
    u64,
    ByteArray<LOG_ID_SIZE>,
    u64,
    ByteArray<HASH_SIZE>,
    ByteArray<HASH_SIZE>,
    u64,
);

pub(crate) fn encode_epoch(epoch: &Epoch) -> Vec<u8> {
    let wire: EpochWire = (
        VERSION,
        ByteArray::new(*epoch.log_id.as_bytes()),
        epoch.number,
        ByteArray::new(*epoch.previous.as_bytes()),
        ByteArray::new(*epoch.root.as_bytes()),
        epoch.timestamp,
    );
    encode(&wire)
}

pub(crate) fn decode_epoch(bytes: &[u8]) -> Option<Epoch> {
    let (version, log_id, number, previous, root, timestamp): EpochWire = decode(bytes)?;
    if version != VERSION {
        return None;
    }

    Some(Epoch {
        log_id: LogId::from_bytes(log_id.into_array()),
        number,
        previous: EpochHash::from_bytes(previous.into_array()),
        root: RootHash::from_bytes(root.into_array()),
        timestamp,
    })
}

pub(crate) fn epoch_hash<S: Suite>(epoch: &Epoch) -> EpochHash {
    EpochHash::from_bytes(hash::<S>(HashDomain::Epoch, &[&encode_epoch(epoch)]))
}
