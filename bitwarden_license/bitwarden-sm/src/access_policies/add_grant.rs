use super::{AccessPoliciesClient, AccessPolicyGrant};
use crate::error::SecretsManagerError;

impl AccessPoliciesClient {
    /// Adds a grant and returns it as stored. Fails with `SecretsManagerError::GrantExists`,
    /// without writing, if the grantee already has one.
    pub async fn add_grant(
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
                    Some(_) => Err(SecretsManagerError::GrantExists(
                        input.grantee_type,
                        input.grantee_id,
                    )),
                    None => Ok(Some(input.permission)),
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
    use wiremock::{Mock, ResponseTemplate, matchers::any};

    use super::*;
    use crate::access_policies::{
        AccessPolicyGranteeType::{self, Group, MachineAccount as GranteeMachineAccount, User},
        AccessPolicyPermission::{Read, ReadWrite},
        AccessPolicyTargetType::{self, MachineAccount, Project, Secret},
        grant::test_support::Scenario,
    };

    /// Every target and grantee combination the server can hold.
    const COMBOS: [(AccessPolicyTargetType, AccessPolicyGranteeType); 8] = [
        (Project, User),
        (Project, Group),
        (Project, GranteeMachineAccount),
        (MachineAccount, User),
        (MachineAccount, Group),
        (Secret, User),
        (Secret, Group),
        (Secret, GranteeMachineAccount),
    ];

    /// Covers the routing shared by add, update and remove: one GET and one PUT on the endpoint
    /// that holds the grantee type, the PUT carrying the existing entries plus the new one (and,
    /// on the project people endpoint, the other list back unchanged), no other requests.
    #[tokio::test]
    async fn add_grant_reads_and_writes_only_the_grantees_endpoint() {
        for (target_type, grantee_type) in COMBOS {
            let s = Scenario::new(target_type, grantee_type).await;
            let added = s.after(Some(ReadWrite));
            s.mount_get().await;
            s.mount_put(&added, &added).await;
            s.forbid_other_requests().await;

            let grant = s.grant(ReadWrite);
            let res = s.client.access_policies().add_grant(&grant).await;
            assert_eq!(res.unwrap(), grant, "{target_type:?} {grantee_type:?}");
        }
    }

    #[tokio::test]
    async fn add_grant_fails_without_writing_when_the_grant_exists() {
        let s = Scenario::new(Secret, Group).await.with_grant(Read);
        s.mount_get().await;
        s.forbid_other_requests().await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(ReadWrite))
            .await
            .unwrap_err();
        assert!(matches!(&err, SecretsManagerError::GrantExists(t, id)
            if *t == Group && *id == s.grantee_id));
    }

    #[tokio::test]
    async fn add_grant_fails_when_the_server_did_not_apply_it() {
        let s = Scenario::new(Project, Group).await;
        s.mount_get().await;
        // The response is the unchanged list.
        s.mount_put(&s.after(Some(Read)), &s.current).await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(Read))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::GrantNotApplied));
    }

    #[tokio::test]
    async fn machine_account_grantee_on_machine_account_is_rejected_before_any_request() {
        let s = Scenario::new(Project, GranteeMachineAccount).await;
        let grant = AccessPolicyGrant {
            target_type: MachineAccount,
            ..s.grant(Read)
        };

        let err = s
            .client
            .access_policies()
            .add_grant(&grant)
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        assert!(s.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn add_grant_returns_not_found_on_get() {
        let s = Scenario::new(Secret, User).await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&s.server)
            .await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(Read))
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }
}
