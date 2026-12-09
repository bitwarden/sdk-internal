//! Memory of a password write that got no answer, so a retry of the same attempt can't report the
//! target as unchanged.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{IntegrationError, RotateContext, TargetEffect};

/// Targets whose last write got no answer, mapped to the start of the attempt that sent it, so a
/// later attempt doesn't inherit the entry.
#[derive(Debug, Default)]
pub(crate) struct UnsettledWrites(Mutex<HashMap<Uuid, DateTime<Utc>>>);

impl UnsettledWrites {
    /// Whether an earlier write in this attempt may have landed without an answer.
    pub(crate) fn contains(&self, ctx: &RotateContext) -> bool {
        self.lock().get(&ctx.target_system_id) == Some(&ctx.rotation_started_at)
    }

    pub(crate) fn record(&self, ctx: &RotateContext, outcome: &Result<(), IntegrationError>) {
        let mut writes = self.lock();
        match outcome {
            Err(err) if err.effect == TargetEffect::Unknown => {
                writes.insert(ctx.target_system_id, ctx.rotation_started_at);
            }
            _ => {
                writes.remove(&ctx.target_system_id);
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, DateTime<Utc>>> {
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
        RotateContext::new(
            target_system_id,
            "svc-app".to_string(),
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
}
