//! Memory of a password write that got no answer, so a retry of the same attempt can't report the
//! target as unchanged.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{IntegrationError, RotateContext, TargetEffect};

/// Accounts whose last write got no answer, keyed by target and account and mapped to the start of
/// the attempt that sent it, so a later attempt doesn't inherit the entry. One target can hold
/// several accounts, and a rotation of one says nothing about a write to another.
#[derive(Default)]
pub(crate) struct UnsettledWrites(Mutex<HashMap<WriteKey, DateTime<Utc>>>);

type WriteKey = (Uuid, String);

/// Shows how many writes are remembered and nothing else, since the keys hold account identities,
/// which [`RotateContext`] keeps out of its own `Debug` output too.
impl std::fmt::Debug for UnsettledWrites {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsettledWrites")
            .field("entries", &self.lock().len())
            .finish_non_exhaustive()
    }
}

fn key(ctx: &RotateContext) -> WriteKey {
    (ctx.target_system_id, ctx.account_identity.clone())
}

impl UnsettledWrites {
    /// Whether an earlier write in this attempt may have landed without an answer.
    pub(crate) fn contains(&self, ctx: &RotateContext) -> bool {
        self.lock().get(&key(ctx)) == Some(&ctx.rotation_started_at)
    }

    pub(crate) fn record(&self, ctx: &RotateContext, outcome: &Result<(), IntegrationError>) {
        let mut writes = self.lock();
        match outcome {
            Err(err) if err.effect == TargetEffect::Unknown => {
                writes.insert(key(ctx), ctx.rotation_started_at);
            }
            _ => {
                writes.remove(&key(ctx));
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<WriteKey, DateTime<Utc>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_pam::RotationFailureCode;

    use super::*;
    use crate::{
        error::{Retry, SafeDetail},
        resolver::ResolvedCredentials,
    };

    fn attempt(target_system_id: Uuid, rotation_started_at: DateTime<Utc>) -> RotateContext {
        attempt_for(target_system_id, "svc-app", rotation_started_at)
    }

    fn attempt_for(
        target_system_id: Uuid,
        account: &str,
        rotation_started_at: DateTime<Utc>,
    ) -> RotateContext {
        RotateContext::new(
            target_system_id,
            account.to_string(),
            "pw".to_string(),
            ResolvedCredentials::new(),
            rotation_started_at,
        )
    }

    fn failure(effect: TargetEffect) -> Result<(), IntegrationError> {
        Err(IntegrationError::new(
            Retry::Transient,
            effect,
            RotationFailureCode::TargetUnreachable,
            SafeDetail::from_kind("ConnectionClosed"),
        ))
    }

    #[test]
    fn an_unanswered_write_is_remembered_for_its_own_attempt_only() {
        let writes = UnsettledWrites::default();
        let target = Uuid::new_v4();
        let first = attempt(target, Utc::now());
        let later = attempt(
            target,
            first.rotation_started_at + chrono::Duration::seconds(60),
        );

        writes.record(&first, &failure(TargetEffect::Unknown));

        assert!(writes.contains(&first));
        assert!(
            !writes.contains(&later),
            "a later attempt sends a fresh password, which the earlier write can't have set"
        );
        assert!(!writes.contains(&attempt(Uuid::new_v4(), first.rotation_started_at)));
    }

    #[test]
    fn debug_output_leaves_out_account_identities() {
        let writes = UnsettledWrites::default();
        let ctx = attempt_for(Uuid::new_v4(), "jane@example.com", Utc::now());
        writes.record(&ctx, &failure(TargetEffect::Unknown));

        let shown = format!("{writes:?}");

        assert!(!shown.contains("jane"), "{shown}");
        assert!(shown.contains("entries: 1"), "{shown}");
    }

    #[test]
    fn a_settled_outcome_clears_the_entry() {
        for settled in [
            Ok(()),
            failure(TargetEffect::NotApplied),
            failure(TargetEffect::Applied),
        ] {
            let writes = UnsettledWrites::default();
            let ctx = attempt(Uuid::new_v4(), Utc::now());

            writes.record(&ctx, &failure(TargetEffect::Unknown));
            writes.record(&ctx, &settled);

            assert!(!writes.contains(&ctx), "{settled:?}");
        }
    }

    #[test]
    fn another_account_on_the_same_target_leaves_the_entry_alone() {
        for other_outcome in [Ok(()), failure(TargetEffect::Unknown)] {
            let writes = UnsettledWrites::default();
            let target = Uuid::new_v4();
            let jane = attempt_for(target, "jane", Utc::now());
            let svc = attempt_for(
                target,
                "svc-app",
                jane.rotation_started_at + chrono::Duration::seconds(5),
            );

            writes.record(&jane, &failure(TargetEffect::Unknown));
            writes.record(&svc, &other_outcome);

            assert!(writes.contains(&jane), "{other_outcome:?}");
        }
    }
}
