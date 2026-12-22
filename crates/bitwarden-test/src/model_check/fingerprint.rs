use std::hash::{BuildHasherDefault, DefaultHasher, Hash, Hasher};

/// Hashes a value to 64 bits with a hasher that has fixed keys. So the same value has the same
/// fingerprint in every run and on every thread.
pub(super) fn fingerprint(value: &impl Hash) -> u64 {
    // `DefaultHasher::new()` uses fixed keys, unlike the `RandomState` of a `HashMap`.
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Hashes a sequence of choices together with a seed. [`Replayer::sample`](super::Replayer::sample)
/// uses this hash to pick a deterministic sample of paths.
pub(super) fn fingerprint_with_seed(seed: u64, value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    seed.hash(&mut hasher);
    value.hash(&mut hasher);
    hasher.finish()
}

/// A map with fingerprints as keys. The keys are already good hashes, so the map uses them as
/// they are.
pub(super) type FingerprintMap<Value> =
    std::collections::HashMap<u64, Value, BuildHasherDefault<PassThroughHasher>>;

/// A hasher for `u64` keys that are already hashes.
#[derive(Default)]
pub(super) struct PassThroughHasher(u64);

impl Hasher for PassThroughHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        // Fingerprints use only `write_u64`. This method mixes other input, so that the hasher
        // also works for other key types.
        for byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}
