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
        AccessPolicyGranteeType::{MachineAccount as GranteeMachineAccount, User},
        AccessPolicyPermission::ReadWrite,
        AccessPolicyTargetType::{Project, Secret},
        grant::test_support::Scenario,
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
        let s = Scenario::new(Secret, GranteeMachineAccount)
            .await
            .with_grant(ReadWrite);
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
    async fn remove_grant_succeeds_without_writing_when_there_is_none() {
        let s = Scenario::new(Project, User).await;
        s.mount_get().await;
        s.forbid_other_requests().await;

        s.client
            .access_policies()
            .remove_grant(&request(&s))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn remove_grant_takes_the_result_from_the_put_response() {
        // Self-removal: the target is unreadable once the write lands, so a follow-up GET would
        // fail. Exactly one GET is made, before the write.
        let s = Scenario::new(Project, User).await.with_grant(ReadWrite);
        let removed = s.after(None);
        s.mount_get().await;
        s.mount_put(&removed, &removed).await;

        s.client
            .access_policies()
            .remove_grant(&request(&s))
            .await
            .unwrap();

        let gets = s
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "GET")
            .count();
        assert_eq!(gets, 1);
    }
}
