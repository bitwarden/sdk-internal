//! A server that lies to devices without holding a key of the account.
//!
//! The first scenarios assert that the device notices. The scenarios under "Not prevented" assert
//! that the attack succeeds, so a protocol change that prevents it fails the scenario.

use bitwarden_trust_log::protocol::log::{
    Anchor, AppendError, Pin, RevocationReason, RevokeKeyBody,
};

use super::*;
use crate::common::Verifier;

fn add_second_key(account: &Account) -> Draft {
    let key = account.keys[SECOND_KEY].to_verifying_key();

    Draft::Message {
        message: Message::AddKey(
            AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
        ),
        new_key: Some(key),
    }
}

/// Creates an account whose log adds a second key at link 1.
async fn with_two_keys() -> Account {
    let account = Account::with_log().await;
    let device = account.device();
    let draft = add_second_key(&account);
    append(&device, draft, FIRST_KEY).await.unwrap();
    account
}

async fn append(device: &Device, draft: Draft, key: usize) -> Result<TrustLog, SyncError> {
    let result = device.engine.append(ACTOR, draft, &device.keys[key]).await;
    result.map(|appended| appended.log)
}

fn revoke(account: &Account, key: usize) -> Draft {
    let key = account.keys[key].to_verifying_key();
    let body = AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap();

    Draft::Message {
        message: Message::RevokeKey(RevokeKeyBody {
            key_id: body.key_id,
            reason: RevocationReason::Compromise,
        }),
        new_key: None,
    }
}

/// Reads `links` as someone else would.
fn read(account: &Account, links: &[EncodedLink], pin: Option<Pin>) -> TrustLog {
    let backend = account.backend.get();

    Verifier {
        actor: ACTOR,
        registry: &registry(),
        keys: &backend.server.keys,
        entitlement: Visibility::Private,
        pin,
        anchor: Anchor::FirstContact,
    }
    .verify(links, Replay::Full)
    .unwrap()
}

fn is_valid(log: &TrustLog, account: &Account, key: usize) -> bool {
    let key = account.keys[key].to_verifying_key();
    let body = AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap();
    log.key_at(&body.key_id, log.head().sequence).is_some()
}

fn last_submission(account: &Account) -> EncodedLink {
    account
        .backend
        .get()
        .submissions
        .last()
        .unwrap()
        .link
        .clone()
}

/// The append succeeds, and the next pull shows that the link is missing.
#[tokio::test]
async fn false_accept_is_detected() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::FalseAccept;
    device.append(flag(1)).await.unwrap();
    assert_eq!(account.count(&flag(1)).await, 0);

    account.backend.get().behavior = Behavior::Honest;
    let reason = verify_reason(device.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
    let reason = verify_reason(device.append(flag(2)).await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);

    let link = last_submission(&account);
    account.backend.get().server.links.push(link);
    let log = device.pull().await.unwrap().log.unwrap();
    assert_eq!(occurrences(&log, &flag(1)), 1);
}

/// A server that answers from an old copy causes an error, and no lasting damage.
#[tokio::test]
async fn old_copy_is_temporary() {
    let account = Account::with_log().await;
    let device = account.device();
    device.append(flag(1)).await.unwrap();

    let hidden = account.backend.get().server.links.pop().unwrap();
    let reason = verify_reason(device.append(flag(2)).await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);

    account.backend.get().server.links.push(hidden);
    device.append(flag(2)).await.unwrap();
    assert_eq!(account.count(&flag(2)).await, 1);
}

/// The two fetches of one append show different logs. The pin of the first applies to the second.
#[tokio::test]
async fn rollback_within_an_append() {
    let account = Account::with_log().await;
    account.device().append(flag(1)).await.unwrap();
    let complete = account.links();

    let device = account.device();
    account.backend.get().behavior = Behavior::HideHead;
    let reason = verify_reason(device.append(flag(2)).await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
    assert!(device.pending().is_some());

    account.backend.get().behavior = Behavior::Honest;
    account.backend.get().server.links = complete;
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(flag(2)));
}

/// The server holds back a link until its signer is revoked.
#[tokio::test]
async fn revocation_beats_held_link() {
    let account = with_two_keys().await;
    let (stale, owner) = (account.device(), account.device());
    account.backend.get().behavior = Behavior::FalseConflict;
    let result = stale.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);
    let held = last_submission(&account);

    account.backend.get().behavior = Behavior::Honest;
    owner.pull().await.unwrap();
    let draft = revoke(&account, FIRST_KEY);
    append(&owner, draft, SECOND_KEY).await.unwrap();

    account.backend.get().server.links.push(held);
    let reason = verify_reason(owner.pull().await);
    assert_eq!(reason, VerifyErrorReason::SequenceGap);

    account.backend.get().server.links.pop();
    let synced = stale.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Dropped(flag(1)));
    let result = stale.append(flag(1)).await;
    assert!(matches!(
        result,
        Err(SyncError::Append(AppendError::SignerNotValid))
    ));
}

/// Other devices append after an upload whose answer was lost.
#[tokio::test]
async fn lost_answer_below_the_head() {
    let account = Account::with_log().await;
    let device = account.device();
    // Load, fetch, save, save, submit.
    device.faults.get().fail_at = Some((4, Effect::Applied));
    device.append(flag(1)).await.unwrap_err();
    let other = account.device();
    other.append(flag(2)).await.unwrap();
    other.append(flag(3)).await.unwrap();

    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(flag(1)));
    assert_eq!(account.links().len(), 4);
}

/// Creates a log with a key of the server, which lists the account's first key.
async fn fake_server(account: &Account) -> Server {
    let attacker = Account::with_keys([3, 4]);
    attacker.device().create().await.unwrap();
    let key = account.keys[FIRST_KEY].to_verifying_key();
    let draft = Draft::Message {
        message: Message::AddKey(
            AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
        ),
        new_key: Some(key),
    };
    append(&attacker.device(), draft, FIRST_KEY).await.unwrap();

    std::mem::take(&mut attacker.backend.get().server)
}

/// The server answers the first upload of an account with a log of its own.
#[tokio::test]
async fn fake_log_of_own_account() {
    let account = Account::new();
    let device = account.device();
    // Load, fetch, save, save, submit.
    device.faults.get().fail_at = Some((4, Effect::Lost));
    let result = device.create().await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);
    let stored = device.storage.get().clone();

    account.backend.get().server = fake_server(&account).await;
    let reason = verify_reason(device.pull().await);
    assert_eq!(reason, VerifyErrorReason::NotAnchored);
    let reason = verify_reason(device.append(flag(1)).await);
    assert_eq!(reason, VerifyErrorReason::NotAnchored);
    assert_eq!(*device.storage.get(), stored, "Nothing is pinned");

    // The device recovers once the server is honest.
    account.backend.get().server = Server::default();
    let synced = device.pull().await.unwrap();
    assert!(matches!(synced.outbox, Outbox::Published(_)));
    device.append(flag(1)).await.unwrap();
}

/// A new device is asked to append to a fake log.
#[tokio::test]
async fn nothing_is_signed_on_a_fake_log() {
    let account = Account::with_log().await;
    account.backend.get().server = fake_server(&account).await;

    let device = account.device();
    let sent = account.backend.get().submissions.len();
    let reason = verify_reason(device.append(flag(1)).await);
    assert_eq!(reason, VerifyErrorReason::NotAnchored);
    assert_eq!(account.backend.get().submissions.len(), sent);
    assert!(device.storage.get().is_none());
}

// Not prevented

/// Downgrade: a reader without a pin cannot tell a hidden log from an actor that has none.
#[tokio::test]
async fn hidden_log_looks_absent() {
    let account = Account::with_log().await;
    account.backend.get().server.links.clear();

    let device = account.device();
    for _ in 0..2 {
        let synced = device.pull().await.unwrap();
        assert_eq!(synced.log, None);
        assert_eq!(synced.outbox, Outbox::Empty);
    }
}

/// Downgrade: a new device that is shown no log starts a second one. Revoked keys are valid again
/// for its readers.
#[tokio::test]
async fn hidden_log_is_restarted() {
    let account = with_two_keys().await;
    let owner = account.device();
    owner.pull().await.unwrap();
    let draft = revoke(&account, FIRST_KEY);
    append(&owner, draft, SECOND_KEY).await.unwrap();
    let complete = account.links();

    account.backend.get().server.links.clear();
    let device = account.device();
    device.create().await.unwrap();
    let restarted = account.links();

    assert!(!is_valid(
        &read(&account, &complete, None),
        &account,
        FIRST_KEY
    ));
    assert!(is_valid(
        &read(&account, &restarted, None),
        &account,
        FIRST_KEY
    ));

    let reason = verify_reason(owner.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
}

/// Rollback: a new device that is shown an old state extends it. Its signature is on a log that
/// misses the revocation.
#[tokio::test]
async fn rollback_is_extended() {
    let account = with_two_keys().await;
    let owner = account.device();
    let draft = revoke(&account, SECOND_KEY);
    append(&owner, draft, FIRST_KEY).await.unwrap();

    account.backend.get().server.links.pop();
    let device = account.device();
    device.append(flag(1)).await.unwrap();
    device.append(flag(2)).await.unwrap();

    let fork = read(&account, &account.links(), None);
    assert_eq!(
        fork.head().sequence,
        3,
        "The fork is longer than the real log"
    );
    assert!(is_valid(&fork, &account, SECOND_KEY));
    let reason = verify_reason(owner.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
}

/// Freeze: a pinned device is served the same state forever. Nothing tells it that a key was
/// revoked since, and it accepts links of that key.
#[tokio::test]
async fn frozen_log_is_not_noticed() {
    let account = with_two_keys().await;
    let (frozen, owner) = (account.device(), account.device());
    let before = frozen.pull().await.unwrap();
    let old = account.links();

    let draft = revoke(&account, SECOND_KEY);
    append(&owner, draft, FIRST_KEY).await.unwrap();
    account.backend.get().server.links = old;
    assert_eq!(frozen.pull().await.unwrap(), before);

    let draft = Draft::Message {
        message: flag(1),
        new_key: None,
    };
    let thief = account.device();
    thief.pull_from(Anchor::FirstContact).await.unwrap();
    append(&thief, draft, SECOND_KEY).await.unwrap();
    let log = frozen.pull().await.unwrap().log.unwrap();
    assert_eq!(occurrences(&log, &flag(1)), 1);
}

/// Replay: the server refuses a link and adds it to the log later. The device then logs its message
/// twice.
#[tokio::test]
async fn refused_link_is_logged_later() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::Rejecting;
    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Rejected);

    let refused = last_submission(&account);
    account.backend.get().server.links.push(refused);
    account.backend.get().behavior = Behavior::Honest;
    device.append(flag(1)).await.unwrap();
    assert_eq!(account.count(&flag(1)).await, 2);
}

/// Split view: refusing one link makes a single device sign two links for one position.
#[tokio::test]
async fn refused_link_forks_the_log() {
    let account = Account::with_log().await;
    let device = account.device();
    let pin = device.pull().await.unwrap().log.unwrap().head();
    account.backend.get().behavior = Behavior::Rejecting;
    let draft = add_second_key(&account);
    let result = append(&device, draft, FIRST_KEY).await;
    assert_eq!(session_error(result), SessionError::Rejected);

    let refused = [account.links(), vec![last_submission(&account)]].concat();
    account.backend.get().behavior = Behavior::Honest;
    device.append(flag(1)).await.unwrap();

    let shown_to_first = read(&account, &refused, Some(pin));
    let links = account.links();
    let shown_to_second = read(&account, &links, Some(pin));
    assert!(is_valid(&shown_to_first, &account, SECOND_KEY));
    assert!(!is_valid(&shown_to_second, &account, SECOND_KEY));
}

/// Without an anchor, the first log served is pinned, and the real one is refused from then on.
#[tokio::test]
async fn first_lie_is_permanent() {
    let account = Account::with_log().await;
    let reader = account.device();
    let fake = fake_server(&account).await;
    let honest = std::mem::replace(&mut account.backend.get().server, fake);
    let synced = reader.pull_from(Anchor::FirstContact).await.unwrap();
    assert!(synced.log.is_some());

    account.backend.get().server = honest;
    for anchor in [Anchor::FirstContact, own_log(&account.keys)] {
        let reason = verify_reason(reader.pull_from(anchor).await);
        assert_eq!(reason, VerifyErrorReason::PinMismatch);
    }
}
