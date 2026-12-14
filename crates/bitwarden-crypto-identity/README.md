# Bitwarden Crypto Identity

Fingerprints of user and organization public keys, and the trust check that runs before a key is
shared to one of them.

Callers never pass a public key. `CryptoIdentityClient` fetches the key, returns its `Fingerprint`
for the user to compare, and checks a confirmed `Fingerprint` against a key it fetches again before
another client encapsulates to it.
