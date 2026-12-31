# Organizations on Trust Logs

Status: draft

## Introduction

When a user joins an organization, the two share keys with each other. Throughout the lifecycle of
the membership, the organization may share new keys with the user, and vice versa. Today, the server
says who is a member of which organization, and which public keys they have. This allows a malicious
server to do three attacks.

### Made-up memberships

The server can make a client believe that its user is part of an organization that they never agreed
to be part of. The same works in the other direction: an organization can be made to believe that it
has a member that it never added.

### Replaced shared keys

Shared keys are encrypted to the public key of the recipient, but the sender is not authenticated.
Anyone who knows the public key can encrypt a key to it. The server can therefore replace a shared
key with one that it knows, and the recipient does not notice.

For example, when an admin creates an organization, they share the organization key with themselves.
The server could instantly replace it with its own key. The admin would then use this key for the
organization, and share it with every new member. This permanently compromises the organization.

### Replaced public keys

During a key rotation, the new key is shared with everyone again, using the public keys that the
server returns. The server can replace a public key with its own without anyone noticing, and then
read the new key.

### Solution

To prevent these attacks, clients must be able to verify two things:

1. **The relationship.** Given an actor, is it in this relationship? For an organization, this means
   that it has a certain member. For a user, it means that they are part of a certain organization.
2. **The keys.** Given a relationship, which keys are the correct ones for the other side?

Both are achieved with one record. Each side adds the membership to its own
[trust log](./trust-log.md), and pins the other side in it. Since only the actor can sign links in
its log, the record proves that the actor agreed to the relationship. The pin points to the log of
the other side, and this log defines the keys.

Each side has to do this in its own log, since neither can speak for the other.

Once the correct keys are known, the sender also
[signs each key that it shares](#upgrade-to-signcrypted-organization-key--signcrypted-account-recovery).
The recipient only accepts keys with a valid signature, so the server cannot replace them.

A **V2** user or organization has a trust log. A **V1** user or organization does not have one yet,
so its public keys come from the server and cannot be verified. The other side can then only pin the
public key that it got.

The log of an organization is signed by the signature key of the organization, and its admins can
add links. The log of a user is signed by the user's own signature key.

**Scope:** Key revocation and automatic policy enablement are possible extensions, but not part of
the initial rollout.

## Messages

`TrustLogLink` (log id + sequence + outer link hash) pins a counterparty that has a log.
`Thumbprint` pins a legacy counterparty that does not.

```
Thumbprint = bytes[32]         // COSE key thumbprint of the counterparty's public encryption key

Pin = enum {
  legacy      { thumbprint: Thumbprint },
  trust_log   { link: TrustLogLink },
}
```

| Message              | Written in | Meaning                                                                           | Visibility   | Readers besides the actor  |
| -------------------- | ---------- | --------------------------------------------------------------------------------- | ------------ | -------------------------- |
| `add_key`            | user, org  | The actor added a key it controls, in a given scope.                              | `public`     |                            |
| `bind_actor`         | user, org  | The actor stated whose log this is.                                               | `public`     |                            |
| `join`               | user       | The user joined an organization or provider, pinned as legacy or by log.          | `privileged` | Admins of the organization |
| `leave`              | user       | The user ended that membership.                                                   | `privileged` | Admins of the organization |
| `add_member`         | org        | The organization admitted a member, pinned as legacy or by log.                   | `privileged` | The member                 |
| `remove_member`      | org        | The organization removed a member.                                                | `privileged` | The member                 |
| `upgrade_membership` | user       | The user re-pins an organization or provider it had joined as legacy, now by log. | `privileged` | Admins of the organization |
| `upgrade_member`     | org        | The organization re-pins a member it had admitted as legacy, now by log.          | `privileged` | The member                 |
| `share_key`          | user, org  | The actor shared a key with a user or an organization.                            | `privileged` | The recipient              |
| `set_security_flag`  | user, org  | The user/organization changed a security flag.                                    | `public`     |                            |

For the log of an organization, the actor means its admins. All messages can only be signed by keys
with the scope `default`.

Memberships are `privileged`, because a log has many readers. Otherwise, an admin of one
organization could see all other organizations of a member.

`add_key` and `bind_actor` are defined in the [trust log spec](./trust-log.md#message-types). In the
messages below, the field `actor` is the organization or provider that the user joined.

```
JoinBody = {
  actor:    { type: enum { organization, provider }, id: uuid },
  log:      Pin,        // legacy => thumbprint, non-legacy => log link
}

LeaveBody = {
  actor:    { type: enum { organization, provider }, id: uuid },
}

AddMemberBody = {
  user_id:          uuid,
  member:           Pin,        // legacy => thumbprint, non-legacy => log link
}

RemoveMemberBody = {
  user_id:          uuid,
}

UpgradeMembershipBody = {        // legacy -> non-legacy only
  actor:    { type: enum { organization, provider }, id: uuid },
  current:  TrustLogLink,
}

UpgradeMemberBody = {            // legacy -> non-legacy only
  user_id:          uuid,
  current:          TrustLogLink,
}

ShareKeyBody = {
  recipient:        { kind: enum { user, organization }, id: uuid },
  purpose:          enum { organization_key, provider_key, account_recovery, emergency_access },
  envelope_hash:    bytes[32],      // HASH of the SignedSharedKeyEnvelope
}

SetSecurityFlagBody = {
  disable_no_trustlog_organization_keys: bool | null,
  ...: bool,
}
```

## Flows

Invite (the organization inviting a user) carries no trust log message in this version. The two
logged steps are **accept** (the user agrees, in the user's log) and **confirm** (the organization
admits the user, in the organization's log).

> **Note:** invite is not recorded for the first release — for either invite flow, invite email or
> invite link. Recording it in the organization's log would give autoconfirm something to check
> against. The server would still have to be trusted that the correct user is joining, but it could
> not lie about the fact that a user was invited: if no user was invited, the server cannot pretend
> one was.

### V2 user joins V2 org

```mermaid
sequenceDiagram
    participant U as User (v2)
    participant UL as User log
    participant OL as Org log
    participant A as Admin (v2 org)
    A->>U: invite (not logged)
    U->>OL: fetch and verify
    U->>UL: join { log: trust_log(org head) }
    A->>UL: fetch and verify up to join
    A->>OL: add_member { member: trust_log(user head) }
    A->>U: organization_key wrapped to the user key attested in the user log
```

1. **Accept** — the user fetches and verifies the organization's log, then appends to its own log:
   `join { actor, log: trust_log(link to the org head it verified) }`.
2. **Confirm** — a privileged member fetches and verifies the user's log up to and including that
   `join`, then appends to the organization's log:
   `add_member { user_id, member: trust_log(link to the user head it verified) }`.
3. **Share** — the admin wraps the organization key to the user's RSA/KEM key attested by `add_key`
   in the user's log at the pinned position. (This MAY be signcryption)

### V2 user joins V1 org

```mermaid
sequenceDiagram
    participant U as User (v2)
    participant UL as User log
    participant A as Admin (v1 org)
    A->>U: invite (not logged)
    U->>A: fetch organization public keys
    U->>UL: join { log: legacy(thumbprint) }
    U->>A: publish own RSA public key
    A->>U: organization_key wrapped to user RSA public key
    Note over A: no org log, no add_member, no share_key
```

1. **Accept** — the user appends
   `join { actor, log: legacy(thumbprint of the organization's public encryption key) }`.
2. **Confirm** — the admin wraps the organization key to the user's public RSA key, and writes no
   trust log message.

### V2 user joined V1 org and org upgrades to V2

```mermaid
sequenceDiagram
    participant A as Admin (org upgrading)
    participant OL as Org log
    participant U as User (v2 member)
    participant UL as User log
    A->>OL: add_key (organization signature key)
    A->>OL: add_key (organization public encryption key)
    A->>OL: bind_actor (organization id)
    A->>OL: add_member per member, trust_log or legacy
    U->>OL: fetch and verify
    U->>U: compare pinned thumbprint with org log keys
    U->>UL: upgrade_membership { current: org head }
```

1. The organization creates its log and appends `add_key` for its signature key, a second `add_key`
   for its public encryption key, then `bind_actor` with its id.
2. For every existing member, the organization appends `add_member` — `trust_log(...)` for members
   that have a log, `legacy(thumbprint)` for the rest. There is no earlier organization-side pin to
   update, so this is `add_member`, not `upgrade_member`.
3. Each member verifies the new organization log, checks it against the thumbprint that it pinned at
   `join` ([Upgrading a legacy pin](#upgrading-a-legacy-pin)), and appends
   `upgrade_membership { actor, current: link to the org head }`.

### V1 user joins V2 org

```mermaid
sequenceDiagram
    participant A as Admin (v2 org)
    participant OL as Org log
    participant U as User (v1)
    A->>U: invite (not logged)
    U->>A: accept, publish own RSA public key
    Note over U: no user log, no join
    A->>OL: add_member { user_id, member: legacy(thumbprint) }
    A->>U: organization_key wrapped to user RSA public key
```

The user has no log, so the user cannot accept in a verifiable way.

1. **Accept** — the user accepts the invite the v1 way and publishes its public keys to the server.
   It has no log, so there is no `join` and nothing about the acceptance is attested.
2. **Confirm** — the admin fetches the user's public keys from the server and appends to the
   organization's log:
   `add_member { user_id, member: legacy(thumbprint of the user's public encryption key) }`.
3. **Share** — the admin wraps the organization key to the user's public RSA key, the v1 way. The
   key comes from the server and is pinned only by the thumbprint in `add_member`, so the share is
   bound to a key the user never attested to.

If the organization has `disable_no_trustlog_organization_keys` enabled, confirm is refused instead
— refusing the legacy pin is what stops the organization key from being shared to a server-supplied
key.

### V1 user joined V2 org and user upgrades to V2

```mermaid
sequenceDiagram
    participant U as User (upgrading)
    participant UL as User log
    participant OL as Org log
    participant A as Admin (v2 org)
    U->>UL: add_key (user signature key)
    U->>UL: add_key (user public encryption key)
    U->>UL: bind_actor (user id)
    U->>OL: fetch and verify
    U->>UL: join { log: trust_log(org head) }
    A->>UL: fetch and verify
    A->>A: compare pinned thumbprint with user log keys
    A->>OL: upgrade_member { current: user head }
```

1. The user creates its log and appends `add_key` for its signature key, a second `add_key` for its
   public encryption key, then `bind_actor` with its id.
2. The user verifies the organization's log and appends
   `join { actor, log: trust_log(link to the org head) }`. There is no earlier user-side pin to
   update, so this is `join`, not `upgrade_membership`.
3. A privileged member verifies the new user log, checks it against the thumbprint pinned at
   `add_member` ([Upgrading a legacy pin](#upgrading-a-legacy-pin)), and appends
   `upgrade_member { user_id, current: link to the user head }`.

### Upgrading a legacy pin

A legacy pin can only be upgraded if the pinned key is `active` in the new log, and is the only
active key of `type = public_key_encryption` in it. Otherwise, the member or organization must be
confirmed again, by comparing the [fingerprint](./trust-log.md#fingerprints) of the log.

> [!NOTE]
>
> This does not prove that the owner of the pinned key made the log. The key is public, so the
> server could make up a log that contains it. The owner notices this as soon as their client
> supports trust logs, since the client [checks for an existing log](./trust-log.md#initialization)
> before it creates one. Until then, only comparing the fingerprint detects it.

### Organization removes member

The two sides are independent messages: the organization records the removal in its own log, the
user records it in theirs. Neither can write the other's log, so removal is one-sided until the user
observes it.

1. A privileged member appends `remove_member { user_id }` to the organization's log. From that link
   on, the organization's log state no longer counts the user as a member.
2. The user observes the removal when it next replays the organization's log and appends
   `leave { actor }` to its own log, closing the membership on its side.

Any key the organization shared with the removed member (`share_key { purpose: organization_key }`)
must be considered known to that member forever. Removal does not unshare it — rotating the
organization key and re-sharing to the remaining members does.

> **Info:** the trust log only records the removal. The server still enforces it the way it does
> today: once the user is out, access control stops serving that user the shared keys and the data
> they protect. The log makes the removal provable.

```mermaid
sequenceDiagram
    participant A as Admin (v2 org)
    participant OL as Org log
    participant U as User (member)
    participant UL as User log
    A->>OL: remove_member { user_id }
    U->>OL: replay, observe remove_member
    U->>UL: leave { actor }
    Note over OL,UL: both sides closed, shared org key compromised until rotation
```

### User leaves organization

Same two messages, initiated from the other end.

1. The user appends `leave { actor }` to its own log.
2. A privileged member observes it when replaying the user's log and appends
   `remove_member { user_id }` to the organization's log.

A `leave` is unilateral and effective on the user's side immediately: it does not need the
organization's acknowledgement, and the organization cannot make the user's log claim a membership
the user has closed.

```mermaid
sequenceDiagram
    participant U as User (member)
    participant UL as User log
    participant OL as Org log
    participant A as Admin (v2 org)
    U->>UL: leave { actor }
    A->>UL: replay, observe leave
    A->>OL: remove_member { user_id }
```

### Upgrade to signcrypted organization key / signcrypted account recovery

**Precondition:** the membership must be mutually trust-log based — the user's `join` pins the
organization by log and the organization's `add_member` (or `upgrade_member`) pins the user by log.

Both upgrades are the same message in opposite directions:

- **organization key** — an admin shares the organization key with a member:
  `share_key { recipient: user, purpose: organization_key }` in the **organization's** log.
- **account recovery** — a member shares its account recovery key with the organization:
  `share_key { recipient: organization, purpose: account_recovery }` in the **user's** log.

The sender re-verifies the recipient's log from the pinned position to its head, picks the
recipient's active KEM key, [signcrypts](../safe-primitives/signed-shared-key-envelope.md) the
shared key to it, and appends `share_key`. The content namespace of the envelope must be the one for
the `purpose`, and the envelope must be signed by the same key as the link.

The envelope itself is not part of the log. The sender uploads it separately, and the link only
contains its hash:

```
HASH(envelope) = SHA3-256("bitwarden-trust-log-v1-shared-key" ‖ 0x00 ‖ envelope)
```

The recipient gets the envelope from the server, and must check that it has the hash in the latest
`share_key` for this recipient and `purpose`. The server can then not return an older envelope.

RSA keys cannot be used for this. A recipient that only has an RSA key must first add a KEM key to
its log. The message is `privileged`: the chain counts it, so the server cannot hide that a share
happened, but only the recipient can unwrap the envelope.

```mermaid
sequenceDiagram
    participant A as Admin (v2 org)
    participant OL as Org log
    participant UL as User log
    participant U as User (v2 member)
    A->>UL: verify join pins this org by log
    A->>OL: verify add_member pins this user by log
    A->>UL: replay from pinned position to head, take active KEM key
    A->>OL: share_key { recipient: user, purpose: organization_key, envelope_hash }
    U->>OL: read share_key
    U->>U: check the hash of the envelope, unseal with the sender key from the org log
```

Replacing a shared key (organization key rotation, recovery key rotation) is a new `share_key` for
the same `purpose` — the latest one in the log wins. Revoking a share is out of scope; it follows
key revocation.

### Invite link (follow-up)

Not part of the initial rollout.

To confirm a member with trust logs, the organization has to record the member and share a key with
them. With an invite link, no admin is there to do this. Instead, the organization adds a special
signature key to its log, with the scope `invite_link`. The member gets the private key through the
link, and uses it to append `add_member` and `share_key` to the log of the organization. Both
message types must then also allow this scope.

Until then, joining via an invite link is a V1 membership.

## Rollout plan

| #   | Phase                        | Messages                                                      | Ships as                 |
| --- | ---------------------------- | ------------------------------------------------------------- | ------------------------ |
| 1   | Trust logs exist             | `add_key`, `bind_actor`                                       | own release              |
| 2   | Record membership            | `join`, `leave`, `add_member`, `remove_member`                | own release              |
| 3   | Upgrade pins                 | `upgrade_membership`, `upgrade_member`                        | own release              |
| 4   | Disable legacy compatibility | `set_security_flag { disable_no_trustlog_organization_keys }` | separate release, opt-in |
| 5   | Share signcrypted key        | `share_key`                                                   | own release              |
| 6   | UI warning                   | —                                                             | client-only              |
| 7   | Signcrypted keys enforced    | —                                                             | own release              |

1. **Trust logs exist.** Users and organizations get a trust log with their own signature key.
   Nothing depends on it yet, but later phases need the keys in it.
2. **Record membership.** New memberships are recorded on both sides. Counterparties that have not
   reached phase 1 are recorded as legacy, so this phase works with any client.
3. **Upgrade pins.** Memberships that were recorded as legacy in phase 2 are upgraded once the
   counterparty has a log. The client does this in the background, without the user.
4. **Disable legacy compatibility.** This is a separate update, because it breaks compatibility.
   With `disable_no_trustlog_organization_keys` set, an organization refuses legacy pins and
   members, so all keys must come from a signed log. The server can then no longer inject a public
   key for a counterparty (the ETH finding).
5. **Share signcrypted key.** This prevents key replacement, one group after the other:
   1. for owners, by sharing the organization key when the organization is created;
   2. for new members, by sharing it on manual confirm;
   3. for existing members, by sharing it again;
   4. for account recovery, by sharing the recovery keys with the organization again.
6. **UI warning.** Clients that cannot read the signcrypted key warn the user. Otherwise, phase 7
   locks these users out without an explanation.
7. **Signcrypted keys enforced.** Clients only accept signcrypted keys, and the old way to share
   keys is removed.
