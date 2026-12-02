# bitwarden-connected-apps

Internal crate for the bitwarden crate. Do not use.

Owns the "connected app" (agent-access) record: generating the pre-shared key, sealing it under the
user key with a `DataEnvelope`, and decrypting it back for the client. The server only ever sees the
opaque sealed blob.
