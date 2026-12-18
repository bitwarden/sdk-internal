use super::{
    AccessPoliciesClient, AccessPolicyGrantRemoveRequest, AccessPolicyGrantRemoveResponse,
};
use crate::error::SecretsManagerError;

impl AccessPoliciesClient {
    /// Removes a grant. Succeeds without writing if the grantee has none.
    pub async fn remove_grant(
        &self,
        input: &AccessPolicyGrantRemoveRequest,
    ) -> Result<AccessPolicyGrantRemoveResponse, SecretsManagerError> {
        self.modify_grant(
            input.target_type,
            input.target_id,
            input.grantee_type,
            input.grantee_id,
            |_| Ok(None),
        )
        .await?;

        Ok(AccessPolicyGrantRemoveResponse {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_policies::{
        AccessPolicyGranteeType, AccessPolicyPermission, AccessPolicyTargetType,
        grant::test_support::{COMBOS, Scenario},
    };

    fn request(s: &Scenario) -> AccessPolicyGrantRemoveRequest {
        AccessPolicyGrantRemoveRequest {
            target_type: s.target_type,
            target_id: s.target_id,
            grantee_type: s.grantee_type,
            grantee_id: s.grantee_id,
        }
    }

    #[tokio::test]
    async fn remove_grant_removes_only_that_entry() {
        for (target_type, grantee_type) in COMBOS {
            let s = Scenario::new(target_type, grantee_type)
                .await
                .with_grant(AccessPolicyPermission::ReadWrite);
            let removed = s.after(None);
            s.mount_get().await;
            s.mount_put(&removed, &removed).await;
            s.forbid_other_requests().await;

            let res = s.client.access_policies().remove_grant(&request(&s)).await;
            assert!(res.is_ok(), "{target_type:?} {grantee_type:?}");
        }
    }

    #[tokio::test]
    async fn remove_grant_succeeds_without_writing_when_there_is_none() {
        for (target_type, grantee_type) in COMBOS {
            let s = Scenario::new(target_type, grantee_type).await;
            s.mount_get().await;
            s.forbid_other_requests().await;

            let res = s.client.access_policies().remove_grant(&request(&s)).await;
            assert!(res.is_ok(), "{target_type:?} {grantee_type:?}");
        }
    }

    #[tokio::test]
    async fn remove_grant_works_when_the_caller_can_no_longer_read_the_target() {
        // Self-removal: the write succeeds and the target is unreadable afterwards, so any
        // follow-up GET would 404. Only the one GET before the write is allowed.
        let s = Scenario::new(
            AccessPolicyTargetType::Project,
            AccessPolicyGranteeType::User,
        )
        .await
        .with_grant(AccessPolicyPermission::ReadWrite);
        let removed = s.after(None);
        s.mount_get().await;
        s.mount_put(&removed, &removed).await;
        s.forbid_other_requests().await;

        s.client
            .access_policies()
            .remove_grant(&request(&s))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn remove_grant_fails_when_the_server_did_not_apply_it() {
        let s = Scenario::new(
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::MachineAccount,
        )
        .await
        .with_grant(AccessPolicyPermission::Read);
        s.mount_get().await;
        s.mount_put(&s.after(None), &s.current).await;

        let err = s
            .client
            .access_policies()
            .remove_grant(&request(&s))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::GrantNotApplied));
    }

    #[tokio::test]
    async fn remove_grant_rejects_machine_account_on_machine_account_before_any_request() {
        let s = Scenario::new(
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyGranteeType::MachineAccount,
        )
        .await;

        let err = s
            .client
            .access_policies()
            .remove_grant(&request(&s))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        assert!(s.server.received_requests().await.unwrap().is_empty());
    }
}
