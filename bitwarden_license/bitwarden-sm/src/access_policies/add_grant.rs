use super::{AccessPoliciesClient, AccessPolicyGrant};
use crate::error::SecretsManagerError;

impl AccessPoliciesClient {
    /// Adds a grant and returns it as stored. Fails with [SecretsManagerError::GrantExists],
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
    use super::*;
    use crate::access_policies::{
        AccessPolicyGranteeType, AccessPolicyPermission, AccessPolicyTargetType,
        grant::test_support::{COMBOS, Scenario},
    };

    #[tokio::test]
    async fn add_grant_appends_to_the_grantees_endpoint_only() {
        for (target_type, grantee_type) in COMBOS {
            let s = Scenario::new(target_type, grantee_type).await;
            let added = Some(AccessPolicyPermission::ReadWrite);
            s.mount_get().await;
            s.mount_put(&s.after(added), &s.after(added)).await;
            s.forbid_other_requests().await;

            let grant = s.grant(AccessPolicyPermission::ReadWrite);
            let res = s.client.access_policies().add_grant(&grant).await;
            assert_eq!(res.unwrap(), grant, "{target_type:?} {grantee_type:?}");
        }
    }

    #[tokio::test]
    async fn add_grant_returns_the_stored_permission() {
        let s = Scenario::new(
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::User,
        )
        .await;
        s.mount_get().await;
        s.mount_put(
            &s.after(Some(AccessPolicyPermission::ReadWrite)),
            &s.after(Some(AccessPolicyPermission::ReadWrite)),
        )
        .await;

        let res = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::ReadWrite))
            .await
            .unwrap();
        assert_eq!(res.permission, AccessPolicyPermission::ReadWrite);
    }

    #[tokio::test]
    async fn add_grant_fails_without_writing_when_the_grant_exists() {
        for (target_type, grantee_type) in COMBOS {
            let s = Scenario::new(target_type, grantee_type)
                .await
                .with_grant(AccessPolicyPermission::Read);
            s.mount_get().await;
            s.forbid_other_requests().await;

            let err = s
                .client
                .access_policies()
                .add_grant(&s.grant(AccessPolicyPermission::ReadWrite))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, SecretsManagerError::GrantExists(t, id)
                    if *t == grantee_type && *id == s.grantee_id),
                "{target_type:?} {grantee_type:?}: {err:?}"
            );
            assert!(!err.is_not_found());
        }
    }

    #[tokio::test]
    async fn add_grant_rejects_machine_account_on_machine_account_before_any_request() {
        let s = Scenario::new(
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyGranteeType::MachineAccount,
        )
        .await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::Read))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        assert!(s.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn add_grant_fails_when_the_server_did_not_apply_it() {
        let s = Scenario::new(
            AccessPolicyTargetType::Project,
            AccessPolicyGranteeType::Group,
        )
        .await;
        s.mount_get().await;
        // The response is the unchanged list.
        s.mount_put(&s.after(Some(AccessPolicyPermission::Read)), &s.current)
            .await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::Read))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::GrantNotApplied));
    }

    #[tokio::test]
    async fn add_grant_fails_when_the_server_stored_another_permission() {
        let s = Scenario::new(
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::Group,
        )
        .await;
        s.mount_get().await;
        s.mount_put(
            &s.after(Some(AccessPolicyPermission::ReadWrite)),
            &s.after(Some(AccessPolicyPermission::Read)),
        )
        .await;

        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::ReadWrite))
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::GrantNotApplied));
    }

    #[tokio::test]
    async fn add_grant_propagates_not_found_from_get_and_put() {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        let s = Scenario::new(
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::User,
        )
        .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&s.server)
            .await;
        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::Read))
            .await
            .unwrap_err();
        assert!(err.is_not_found());

        // A 404 on the write alone is propagated too.
        let s = Scenario::new(
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::User,
        )
        .await;
        s.mount_get().await;
        Mock::given(method("PUT"))
            .and(path(format!("/secrets/{}/access-policies", s.target_id)))
            .respond_with(ResponseTemplate::new(404))
            .mount(&s.server)
            .await;
        let err = s
            .client
            .access_policies()
            .add_grant(&s.grant(AccessPolicyPermission::Read))
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }
}
