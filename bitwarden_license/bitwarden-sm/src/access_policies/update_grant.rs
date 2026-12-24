use super::{AccessPoliciesClient, AccessPolicyGrant};
use crate::error::SecretsManagerError;

impl AccessPoliciesClient {
    /// Changes the permission on an existing grant and returns it as stored. Fails with
    /// `SecretsManagerError::GrantMissing`, without writing, if there is none. Succeeds without
    /// writing if the permission is already the requested one.
    pub async fn update_grant(
        &self,
        input: &AccessPolicyGrant,
    ) -> Result<AccessPolicyGrant, SecretsManagerError> {
        let stored = self
            .modify_grant(
                input.target_type,
                input.target_id,
                input.grantee_type,
                input.grantee_id,
                |current| match current {
                    Some(_) => Ok(Some(input.permission)),
                    None => Err(SecretsManagerError::GrantMissing(
                        input.grantee_type,
                        input.grantee_id,
                    )),
                },
            )
            .await?;

        Ok(AccessPolicyGrant {
            permission: stored.ok_or(SecretsManagerError::GrantNotApplied)?,
            ..input.clone()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_policies::{
        AccessPolicyGranteeType::{Group, MachineAccount as GranteeMachineAccount},
        AccessPolicyPermission::{Read, ReadWrite},
        AccessPolicyTargetType::{Project, Secret},
        grant::test_support::Scenario,
    };

    #[tokio::test]
    async fn update_grant_replaces_the_permission_in_place() {
        let s = Scenario::new(Secret, Group).await.with_grant(Read);
        // The grantee is the last entry of its list, so it stays in place.
        let expected = s.after(Some(ReadWrite));
        s.mount_get().await;
        s.mount_put(&expected, &expected).await;
        s.forbid_other_requests().await;

        let grant = s.grant(ReadWrite);
        let res = s.client.access_policies().update_grant(&grant).await;
        assert_eq!(res.unwrap(), grant);
    }

    #[tokio::test]
    async fn update_grant_fails_without_writing_when_there_is_none() {
        let s = Scenario::new(Project, GranteeMachineAccount).await;
        s.mount_get().await;
        s.forbid_other_requests().await;

        let err = s
            .client
            .access_policies()
            .update_grant(&s.grant(Read))
            .await
            .unwrap_err();
        assert!(matches!(&err, SecretsManagerError::GrantMissing(t, id)
            if *t == GranteeMachineAccount && *id == s.grantee_id));
    }

    #[tokio::test]
    async fn update_grant_with_the_same_permission_does_not_write() {
        let s = Scenario::new(Project, GranteeMachineAccount)
            .await
            .with_grant(Read);
        s.mount_get().await;
        s.forbid_other_requests().await;

        let grant = s.grant(Read);
        let res = s.client.access_policies().update_grant(&grant).await;
        assert_eq!(res.unwrap(), grant);
    }
}
