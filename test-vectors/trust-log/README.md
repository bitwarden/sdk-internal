# Trust log vectors

Vectors for implementations of the [trust log](../../crates/bitwarden-trust-log/trust-log.md) and
the [central log](../../crates/bitwarden-trust-log/central-log.md).

| File                       | Content                                                    | Keys and signatures       |
| -------------------------- | ---------------------------------------------------------- | ------------------------- |
| [links.json](links.json)   | Writing a log, reading it, and logs that are not valid     | [Test suite](#test-suite) |
| [tree.json](tree.json)     | Entries, root hashes and proofs of the central log         | None                      |
| [epochs.json](epochs.json) | Epochs, when an auditor signs them, and quorums            | [Test suite](#test-suite) |
| [client.json](client.json) | What a client concludes from a log and a proof, and stores | [Test suite](#test-suite) |
| [ml-dsa.json](ml-dsa.json) | A log with the keys and signatures that Bitwarden uses     | ML-DSA-44 in COSE         |

For epochs and proofs with ML-DSA-44 signatures, see
[central_log_vectors.rs](../../crates/bitwarden-trust-log/tests/central_log_vectors.rs).

## Format

- Every file has a `description`, inputs that all of its cases share, and `cases`, grouped by what
  they test.
- Every case has a `name`, a `description`, its `input` and what is `expected`. No case depends on
  another one.
- Bytes are lowercase hex, and times are milliseconds since the Unix epoch.
- A name with a number, such as `{"overdue": 2}`, is a reason and the sequence number of the link or
  the number of the epoch it is about.

These structures occur in several files:

| Structure     | Fields                                                                                                    |
| ------------- | --------------------------------------------------------------------------------------------------------- |
| Actor         | `kind` (`user`, `organization` or `provider`) and `id`, a UUID                                            |
| Registry      | The application message types: `messageType` and `visibility` (`public`, `privileged` or `private`)       |
| Link          | The encoded `outer` link, the `signature` and the encoded `inner` message. `null` is a part not served    |
| Entry         | `key` and `value` of an entry in the central log                                                          |
| Encoded key   | `keys`, `signer`, `auditor` and `auditors` are public keys of the test suite                              |
| Encoded proof | `proof` in `tree.json` and in proposals, and `tree` in `client.json`: a pruned tree. No bytes: empty tree |

## Test suite

`links.json`, `epochs.json` and `client.json` use keys and signatures that need no more than
SHA-256. They are not secure: whoever knows a public key can sign with it. `‖` joins bytes, texts
are ASCII, `\0` is a zero byte, and `number` is 4 bytes, big endian.

| Value                | Bytes                                                                             | Size |
| -------------------- | --------------------------------------------------------------------------------- | ---- |
| Hash                 | `SHA-256`                                                                         | 32   |
| Key id               | The first 16 bytes of `SHA-256("test-suite-key-id\0" ‖ number)`                   | 16   |
| Public key           | `kind ‖ key id ‖ number`                                                          | 21   |
| Thumbprint           | `SHA-256("test-suite-thumbprint\0" ‖ kind ‖ number)`                              | 32   |
| Signature            | `key id ‖ SHA-256("test-suite-signature\0" ‖ public key ‖ purpose ‖ signed hash)` | 48   |
| Signature algorithm  | `10`                                                                              |      |
| Encryption algorithm | `11`                                                                              |      |

- `kind` is one byte. Keys of kind 0 can sign. Keys of kind 1 cannot: they have no thumbprint, and
  are not accepted for auditors.
- `purpose` is one byte: 0 for the hash of an outer link, and 1 for the hash of an epoch.
- The signer of a link is the key id at the start of the signature.
- To verify a signature, compute it from the public key and compare all bytes. For the key id, also
  the one in the public key, use the one at the start of the signature. So a signature is also valid
  for the same key with another id.
- There are no encryption keys. The key id and thumbprint of one are arbitrary bytes.

A signing key and its public key are the same bytes. For `number` 1:

```text
key id        b847335164fdcc2248ab5cd5159f166b
public key    00b847335164fdcc2248ab5cd5159f166b00000001
thumbprint    1f573a515ee0a020b7e53e71bbd9e00925475c858349856fdc8ffc9e8726db85

signature over 32 zero bytes, purpose 0
              b847335164fdcc2248ab5cd5159f166b
              d9c9e9a5fc70353ea686cf89512ec364fe7333d5f9d06482ff93cd9710022870
```

## Encoding

Structures are CBOR arrays with
[deterministic encoding](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1). Hashes, ids and
bodies are byte strings, and everything else is an integer.

| Structure     | Elements                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------ |
| Outer link    | version, sequence number, hash of the previous outer link, hash of the inner message, type, visibility |
| Inner message | version, sequence number, type, creation time, encoded body                                            |
| `add_key`     | key id, thumbprint, key type, algorithm, scope, actor on the first link and null on others             |
| `revoke_key`  | key id, reason                                                                                         |
| Actor         | kind, id                                                                                               |
| Epoch         | version, log id, number, hash of the previous epoch, root hash, timestamp                              |

| Integer           | Values                                           |
| ----------------- | ------------------------------------------------ |
| Version           | 1                                                |
| Type              | `add_key` 0, `revoke_key` 1, others: application |
| Visibility        | `public` 0, `privileged` 1, `private` 2          |
| Key type          | `publicKeyEncryption` 0, `signature` 1           |
| Scope             | `default` 0, `inviteLink` 1                      |
| Revocation reason | `rotation` 0, `compromise` 1                     |
| Actor kind        | `user` 0, `organization` 1, `provider` 2         |

The body of an application message is not changed. The hash of the previous link or epoch is 32 zero
bytes for the first one. Hashes start with a text and a zero byte:

| Hash          | Input                                                                     |
| ------------- | ------------------------------------------------------------------------- |
| Outer link    | `"bitwarden-trust-log-v1-outer-link\0" ‖ outer link`                      |
| Inner message | `"bitwarden-trust-log-v1-inner-message\0" ‖ inner message`                |
| Entry key     | `"bitwarden-trust-log-v1-central-log-entry\0" ‖ [actor, sequence number]` |
| Epoch         | `"bitwarden-central-log-v1-epoch\0" ‖ epoch`                              |

The value of an entry is the hash of the outer link. The
[central log](../../crates/bitwarden-trust-log/central-log.md#tree) defines the hashes of the tree
and the encoding of proofs.

## links.json

`actor` is the owner of every log, and `registry` has the message types it can use.

### `appends`

Writes a log.

| Field               | Meaning                                                                                                                |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `input.messages`    | The messages in order, each with its `signer`, creation `time` and `message`. The first one adds the key of its signer |
| `expected.links`    | The links                                                                                                              |
| `expected.headHash` | The hash of the last outer link                                                                                        |

A `message` is one of these:

| Message       | Fields                                                    |
| ------------- | --------------------------------------------------------- |
| `addKey`      | `keyId`, `thumbprint`, `keyType`, `algorithm` and `scope` |
| `revokeKey`   | `keyId` and `reason`                                      |
| `application` | `messageType` and `body`                                  |

### `reads` and `invalid`

| Field               | Meaning                                                                           |
| ------------------- | --------------------------------------------------------------------------------- |
| `input.keys`        | The public signature keys that were served                                        |
| `input.links`       | The links that were served                                                        |
| `input.replay`      | `full`, or `sparse` with the requested `types`. Key events are always replayed    |
| `input.entitlement` | The most confidential visibility the reader may read                              |
| `input.pin`         | The `actor`, `sequence` and `hash` of a link that the log must contain, or `null` |
| `input.anchor`      | Without a pin: `firstContact`, or thumbprints of which one must sign (`signedBy`) |

A log in `reads` is valid. `expected` is its state:

| Field          | Meaning                                                                                                                                                        |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `headSequence` | The sequence number of the last link                                                                                                                           |
| `headHash`     | The hash of the last outer link                                                                                                                                |
| `keys`         | Every key that was added, with the link that added it (`addedAtSequence`) and the `sequence` and `reason` of its revocation (`revoked`, `null` if still valid) |
| `messages`     | The messages that were replayed and read, with their sequence numbers                                                                                          |

A log in `invalid` is refused. `expected` has the `sequence` number of the first link that is not
valid and the `reason`:

| Reason               | Meaning                                                                 |
| -------------------- | ----------------------------------------------------------------------- |
| `empty`              | The log has no links                                                    |
| `invalidEncoding`    | The outer link or inner message is not in deterministic encoding        |
| `unsupportedVersion` | The version is not 1                                                    |
| `sequenceGap`        | The sequence number does not follow the previous link                   |
| `brokenChain`        | The link does not have the hash of the previous link                    |
| `unknownType`        | The message type is not in the registry                                 |
| `visibilityMismatch` | The visibility is not the one in the registry                           |
| `missingSignature`   | A signature that is needed was not served                               |
| `invalidSignature`   | The signature is not valid                                              |
| `signerNotValid`     | The signer is not a valid signature key of scope `default` at this link |
| `unknownKey`         | The public key of the signer was not served                             |
| `innerMismatch`      | The inner message is not the one of the outer link                      |
| `missingInner`       | An inner message that the reader requested and may read was not served  |
| `invalidBody`        | The body is malformed, or not allowed in this state of the log          |
| `selfRevocation`     | A key signed its own revocation                                         |
| `wrongActor`         | The log belongs to another actor                                        |
| `pinMismatch`        | The log does not contain the pinned link                                |
| `notAnchored`        | No verified signature is by an anchor key. `sequence`: the last link    |

If a link breaks several rules, any of their reasons is correct.

## tree.json

| Cases       | Input                                                                                                    | Expected                                                                                                                           |
| ----------- | -------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `entries`   | The `actor`, `sequence` number and `linkHash` (hash of the outer link) of a link                         | The `key` and `value` of its entry                                                                                                 |
| `roots`     | `entries`, in the order in which they are added                                                          | The `root` hash                                                                                                                    |
| `proofs`    | The `entries` of a tree, the keys that a proof has to cover (`covered`), and keys to look up (`lookups`) | The encoded `proof`, its `root` hash, and the answer for each key in `lookups`: `present` with the value, `absent` or `notCovered` |
| `malformed` | The bytes of a `proof`                                                                                   | The `error` `malformedProof`                                                                                                       |

## epochs.json

`logId` is the central log that the auditors in `audits` belong to.

| Cases        | Input                                                                                                    | Expected                                            |
| ------------ | -------------------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| `encodings`  | The fields of an epoch                                                                                   | The encoded `epoch` and its `hash`                  |
| `malformed`  | The bytes of an `epoch`                                                                                  | The `error` `malformedEpoch`                        |
| `audits`     | See below                                                                                                | See below                                           |
| `quorums`    | The keys of the `auditors`, and how many of them can be `dishonest`                                      | The `threshold`: how many must sign. Or the `error` |
| `signatures` | The `auditors`, how many of them can be `dishonest`, an encoded `epoch` and the `signatures` that it has | `isMet`: whether enough auditors signed it          |

The errors of `quorums` are `tooFewAuditors` (all can be dishonest), `tooManyAuditors` (more than
64), `duplicateAuditor` and `unsupportedKey`.

In `audits`, an auditor is asked to sign the last of several proposals:

| Field              | Meaning                                                                                                         |
| ------------------ | --------------------------------------------------------------------------------------------------------------- |
| `input.auditor`    | The key of the auditor                                                                                          |
| `input.state`      | The `number`, `hash`, `root` hash and `timestamp` of the last epoch it checked, or `null`                       |
| `input.proposals`  | The encoded `epoch`, the `entries` it adds, and the part of the previous tree in which they are added (`proof`) |
| `input.time`       | The time of the auditor                                                                                         |
| `expected.signed`  | The `signature` of the last epoch, and the `state` afterwards                                                   |
| `expected.refused` | Why it does not sign. The state does not change                                                                 |

| Reason        | Meaning                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------- |
| `wrongLog`    | The epoch belongs to another central log                                                    |
| `fork`        | The auditor checked another epoch with this number                                          |
| `notNext`     | The epoch does not follow the last one it checked                                           |
| `invalidTime` | The time is not later than that of the previous epoch, or more than 5 minutes in the future |
| `invalidTree` | The previous tree with the new entries does not have the root hash                          |
| `outdated`    | There is no proposal, or the last one is older than the last epoch it checked               |

## client.json

A client with full replay and the entitlement `private` reads the log of `actor`. The log itself is
always valid. `keys` are the public keys of its signers. `policy` has the `logId` of the central
log, the `auditors`, how many of them can be `dishonest`, `maxAge` and `maxDelay`, in milliseconds.

| Field             | Meaning                                                                                     |
| ----------------- | ------------------------------------------------------------------------------------------- |
| `input.time`      | The time of the client                                                                      |
| `input.state`     | What the client stored about this log, or `null`                                            |
| `input.links`     | The links that were served                                                                  |
| `input.proof`     | The encoded `epoch`, its `signatures` and the part of its `tree` that was served, or `null` |
| `expected.result` | One of the results below                                                                    |
| `expected.state`  | What the client stores afterwards                                                           |

The state has these fields:

| Field     | Meaning                                                                 |
| --------- | ----------------------------------------------------------------------- |
| `logId`   | The central log                                                         |
| `epoch`   | The `number` and `hash` of the last epoch seen with this log, or `null` |
| `proven`  | How many links are proven                                               |
| `waiting` | When each later link was first seen                                     |

| Result                   | Meaning                                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------------- |
| `proven`                 | The log had exactly this many `links` at the `time` of the epoch                                   |
| `unproven`: `missing`    | There is no proof                                                                                  |
| `unproven`: `invalid`    | Too few auditors signed the epoch, or the proof does not match the epoch, central log or trust log |
| `unproven`: `outdated`   | The epoch is more than `maxAge` away from the local time, or older than the one in the state       |
| `unproven`: `overdue`    | The epoch misses this link, which was first seen more than `maxDelay` before it                    |
| `refused`: `hiddenLink`  | The link has an entry, but was not served                                                          |
| `refused`: `forkedLink`  | The link differs from its entry                                                                    |
| `refused`: `forkedEpoch` | The client saw another epoch with this number                                                      |

A refused log changes nothing in the state but the epoch.

## ml-dsa.json

| Field           | Meaning                                                                                                          |
| --------------- | ---------------------------------------------------------------------------------------------------------------- |
| `actor`         | The owner of the log                                                                                             |
| `registry`      | The application message types                                                                                    |
| `signingKeys`   | Two private keys, as COSE keys. The first signs links 0 to 2, and the second signs links 3 and 4                 |
| `links`         | A valid log: adds both keys, a message of type 1000, revokes the first key, a message of type 1001               |
| `headHash`      | The hash of the last outer link                                                                                  |
| `cases.invalid` | A `link` that is not valid after `links`, its `sequence` number, and the `reason` as in [links.json](#linksjson) |

Signatures are COSE_Sign1 objects. The payload is the hash of the outer link as a CBOR byte string,
and the protected header has the key id and the signing namespace: label -80000, with the value 3
for links. Signatures are randomized.

## Writing the files

`cargo test -p bitwarden-trust-log --test json_vectors write_files -- --ignored` writes all files
except `ml-dsa.json`.
`cargo test -p bitwarden-trust-log --test vectors generate -- --ignored --nocapture` prints
`ml-dsa.json` with new signatures.
