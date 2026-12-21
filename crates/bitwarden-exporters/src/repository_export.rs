//! Repository-backed personal vault export.
//!
//! Unlike [`crate::export::export_vault`], which exports whatever ciphers and folders the caller
//! passes in, this reads the *encrypted* ciphers, folders, and policies straight from the SDK
//! state repositories and applies the personal-export filtering rules before decrypting. The
//! filtering mirrors the legacy client's `IndividualVaultExportService.getDecryptedExport`.

use bitwarden_core::Client;
use bitwarden_organizations::ProfileOrganization;
use bitwarden_policies::{
    OrganizationUserPolicyContext, PoliciesClientExt, Policy, PolicyType,
    RestrictedItemTypesPolicyData,
};
use bitwarden_state::repository::{Repository, RepositoryError, RepositoryItem};
use bitwarden_vault::{Cipher, Folder};

use crate::{ExportError, ExportFormat, export::export_vault};

/// See [`crate::ExporterClient::export_personal_vault`] for more documentation.
pub(crate) async fn export_personal_vault(
    client: &Client,
    format: ExportFormat,
) -> Result<String, ExportError> {
    let ciphers = list_repository::<Cipher>(client).await?;
    // Folders are not filtered: the legacy export keeps every folder, even one whose ciphers are
    // all excluded below.
    let folders = list_repository::<Folder>(client).await?;
    let policies = list_repository::<Policy>(client).await?;
    let organizations = list_repository::<ProfileOrganization>(client).await?;

    let restricted_types = restricted_cipher_types(client, policies, &organizations);
    let ciphers: Vec<Cipher> = ciphers
        .into_iter()
        .filter(|cipher| include_in_personal_export(cipher, &restricted_types))
        .collect();

    ensure_folders_present(&folders, &ciphers)?;

    // CSV-only filtering (Login and SecureNote only) is applied by the CSV formatter.
    export_vault(client, folders, ciphers, format).await
}

async fn list_repository<T: RepositoryItem>(client: &Client) -> Result<Vec<T>, ExportError> {
    let repository: std::sync::Arc<dyn Repository<T>> = client
        .platform()
        .state()
        .get::<T>()
        .map_err(RepositoryError::from)?;
    Ok(repository.list().await?)
}

/// Returns the union of the cipher types restricted by every Restricted Item Types policy that
/// applies to the user, as numeric `CipherType` wire values.
///
/// Whether a policy applies is decided by the shared policy enforcement logic
/// ([`bitwarden_policies::PolicyClient::filter_by_type`], the same call the TypeScript
/// `PolicyService.policiesByType$` makes): the policy must be enabled, and the organization
/// enabled, using policies, with the user Accepted or Confirmed and not a provider user. An
/// organization missing from the organization repository has no context, so its enabled policy
/// is enforced (the enforcement code errs on the side of enforcement).
///
/// The legacy client additionally tracks, per restricted type, which organizations still allow
/// viewing it, so org-owned items of that type stay visible. A personal export drops every
/// org-owned item anyway, so the flat union is sufficient here.
fn restricted_cipher_types(
    client: &Client,
    policies: Vec<Policy>,
    organizations: &[ProfileOrganization],
) -> Vec<u8> {
    let contexts = organizations
        .iter()
        .map(OrganizationUserPolicyContext::from)
        .collect();
    let applicable =
        client
            .policies()
            .filter_by_type(policies, contexts, PolicyType::RestrictedItemTypes);

    let mut restricted = Vec::new();
    for policy in applicable {
        let data = RestrictedItemTypesPolicyData::from_policy_data(policy.data.as_deref());
        for cipher_type in data.restricted_types {
            if !restricted.contains(&cipher_type) {
                restricted.push(cipher_type);
            }
        }
    }
    restricted
}

/// Whether an encrypted cipher belongs in a personal export. Only plaintext metadata is read, so
/// excluded ciphers are never decrypted.
///
/// Partial (`partial_data`) ciphers are deliberately not filtered: the legacy client only drops
/// them from its account-encrypted export, which the SDK has no format for.
fn include_in_personal_export(cipher: &Cipher, restricted_types: &[u8]) -> bool {
    cipher.deleted_date.is_none()
        && cipher.organization_id.is_none()
        && !restricted_types.contains(&(cipher.r#type as u8))
}

/// Fails when the folder repository is empty but at least one exported cipher has a folder.
///
/// Folders are read from state like the ciphers are. A client that does not run the SDK sync and
/// has not registered a client-managed folder repository leaves the SDK-managed folder store
/// empty; exporting would then silently drop every folder. An empty repository alongside
/// foldered ciphers is the signature of that misconfiguration, so it is an error.
///
/// Only ciphers that are actually exported are checked; filtered-out ciphers never count. A
/// non-empty folder repository never triggers the error, even if an exported cipher references a
/// folder id that is not in it: such a stale reference exports normally (JSON keeps the dangling
/// `folderId`, CSV leaves the `folder` column empty).
fn ensure_folders_present(folders: &[Folder], ciphers: &[Cipher]) -> Result<(), ExportError> {
    if folders.is_empty() && ciphers.iter().any(|c| c.folder_id.is_some()) {
        return Err(ExportError::MissingFolders);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_core::{
        Client, OrganizationId, client::test_accounts::test_bitwarden_com_account,
    };
    use bitwarden_organizations::{
        OrganizationDetails, OrganizationMembership, OrganizationPlan, OrganizationUserStatusType,
        OrganizationUserType,
    };
    use bitwarden_policies::PolicyId;
    use bitwarden_state::repository::{Repository, RepositoryError};
    use bitwarden_test::MemoryRepository;
    use bitwarden_vault::{
        CardView, CipherId, CipherRepromptType, CipherType, CipherView, EncryptMode, FolderId,
        FolderView, IdentityView, LoginView, SecureNoteType, SecureNoteView,
    };
    use uuid::Uuid;

    use super::*;

    /// Organization with a key in `test_bitwarden_com_account`, so ciphers owned by it decrypt.
    const TEST_ORG_ID: &str = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8";

    struct Repos {
        ciphers: Arc<MemoryRepository<Cipher>>,
        folders: Arc<MemoryRepository<Folder>>,
        policies: Arc<MemoryRepository<Policy>>,
        organizations: Arc<MemoryRepository<ProfileOrganization>>,
    }

    async fn setup() -> (Client, Repos) {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let repos = Repos {
            ciphers: Arc::new(MemoryRepository::default()),
            folders: Arc::new(MemoryRepository::default()),
            policies: Arc::new(MemoryRepository::default()),
            organizations: Arc::new(MemoryRepository::default()),
        };
        let state = client.platform().state();
        state.register_client_managed(repos.ciphers.clone());
        state.register_client_managed(repos.folders.clone());
        state.register_client_managed(repos.policies.clone());
        state.register_client_managed(repos.organizations.clone());
        (client, repos)
    }

    fn cipher_view(name: &str, r#type: CipherType) -> CipherView {
        let date = "2024-01-30T17:55:36.150Z".parse().unwrap();
        CipherView {
            partial: false,
            id: Some(CipherId::new(Uuid::new_v4())),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            key: None,
            name: name.to_string(),
            notes: None,
            r#type,
            login: (r#type == CipherType::Login).then(|| LoginView {
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                password_revision_date: None,
                uris: None,
                totp: None,
                autofill_on_page_load: None,
                http_authentication_enabled: None,
                fido2_credentials: None,
            }),
            identity: (r#type == CipherType::Identity).then(|| IdentityView {
                title: None,
                first_name: Some("Jane".to_string()),
                middle_name: None,
                last_name: None,
                address1: None,
                address2: None,
                address3: None,
                city: None,
                state: None,
                postal_code: None,
                country: None,
                company: None,
                email: None,
                phone: None,
                ssn: None,
                username: None,
                passport_number: None,
                license_number: None,
            }),
            card: (r#type == CipherType::Card).then(|| CardView {
                cardholder_name: Some("Jane".to_string()),
                exp_month: None,
                exp_year: None,
                code: None,
                brand: None,
                number: None,
            }),
            secure_note: (r#type == CipherType::SecureNote).then(|| SecureNoteView {
                r#type: SecureNoteType::Generic,
            }),
            ssh_key: None,
            bank_account: None,
            passport: None,
            drivers_license: None,
            favorite: false,
            reprompt: CipherRepromptType::None,
            organization_use_totp: true,
            edit: true,
            permissions: None,
            view_password: true,
            local_data: None,
            attachments: None,
            attachment_decryption_failures: None,
            fields: None,
            password_history: None,
            creation_date: date,
            deleted_date: None,
            revision_date: date,
            archived_date: None,
        }
    }

    async fn store_cipher(client: &Client, repos: &Repos, view: CipherView) -> Cipher {
        let cipher: Cipher = client
            .internal
            .get_key_store()
            .encrypt(EncryptMode::Legacy(view))
            .unwrap();
        repos
            .ciphers
            .set(cipher.id.unwrap(), cipher.clone())
            .await
            .unwrap();
        cipher
    }

    async fn store_folder(client: &Client, repos: &Repos, name: &str) -> FolderId {
        let id = FolderId::new(Uuid::new_v4());
        let folder: Folder = client
            .internal
            .get_key_store()
            .encrypt(FolderView {
                id: Some(id),
                name: name.to_string(),
                revision_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
            })
            .unwrap();
        repos.folders.set(id, folder).await.unwrap();
        id
    }

    /// An enabled organization using policies, where the user is a confirmed, non-provider
    /// member: a Restricted Item Types policy applies to them.
    fn confirmed_member_org() -> ProfileOrganization {
        ProfileOrganization {
            details: OrganizationDetails {
                id: OrganizationId::new_v4(),
                enabled: true,
                ..Default::default()
            },
            plan: OrganizationPlan {
                use_policies: true,
                ..Default::default()
            },
            membership: OrganizationMembership {
                status: OrganizationUserStatusType::Confirmed,
                r#type: OrganizationUserType::User,
                is_provider_user: false,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Stores a Restricted Item Types policy for a new organization in which the user is a
    /// confirmed member.
    async fn store_policy(repos: &Repos, enabled: bool, data: Option<&str>) {
        let org = confirmed_member_org();
        let org_id = org.details.id;
        repos.organizations.set(org_id, org).await.unwrap();
        store_policy_for(repos, org_id, enabled, data).await;
    }

    async fn store_policy_for(
        repos: &Repos,
        organization_id: OrganizationId,
        enabled: bool,
        data: Option<&str>,
    ) {
        let policy = Policy {
            id: PolicyId::new_v4(),
            organization_id,
            r#type: PolicyType::RestrictedItemTypes,
            data: data.map(str::to_owned),
            enabled,
            revision_date: None,
        };
        repos.policies.set(policy.id, policy).await.unwrap();
    }

    /// Exports as JSON and returns the names of the exported items.
    async fn exported_item_names(client: &Client) -> Vec<String> {
        let json = export_personal_vault(client, ExportFormat::Json)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut names: Vec<String> = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn exports_active_personal_items() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;

        assert_eq!(exported_item_names(&client).await, vec!["card", "login"]);
    }

    #[tokio::test]
    async fn excludes_deleted_items() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("active", CipherType::Login)).await;
        let mut deleted = cipher_view("deleted", CipherType::Login);
        deleted.deleted_date = Some("2024-02-01T00:00:00Z".parse().unwrap());
        store_cipher(&client, &repos, deleted).await;

        assert_eq!(exported_item_names(&client).await, vec!["active"]);
    }

    #[tokio::test]
    async fn excludes_organization_items() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("personal", CipherType::Login)).await;
        let mut org_view = cipher_view("org", CipherType::Login);
        org_view.organization_id = Some(TEST_ORG_ID.parse().unwrap());
        let org_cipher = store_cipher(&client, &repos, org_view).await;

        // Guard against a vacuous pass: the org cipher decrypts and would be exported by the
        // unfiltered path, so its absence below is due to the filter.
        let unfiltered = export_vault(&client, vec![], vec![org_cipher], ExportFormat::Json)
            .await
            .unwrap();
        assert!(unfiltered.contains("\"org\""));

        assert_eq!(exported_item_names(&client).await, vec!["personal"]);
    }

    #[tokio::test]
    async fn excludes_cards_for_policy_without_data() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        store_policy(&repos, true, None).await;

        assert_eq!(exported_item_names(&client).await, vec!["login"]);
    }

    #[tokio::test]
    async fn excludes_explicitly_restricted_types() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        store_cipher(
            &client,
            &repos,
            cipher_view("identity", CipherType::Identity),
        )
        .await;
        // Identity only: cards are allowed when an explicit list is present.
        store_policy(&repos, true, Some(r#"{"restrictedTypes":[4]}"#)).await;

        assert_eq!(exported_item_names(&client).await, vec!["card", "login"]);
    }

    #[tokio::test]
    async fn restricts_union_of_enabled_policies() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("note", CipherType::SecureNote)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        store_cipher(
            &client,
            &repos,
            cipher_view("identity", CipherType::Identity),
        )
        .await;
        store_policy(&repos, true, Some(r#"{"restrictedTypes":[4]}"#)).await;
        store_policy(&repos, true, Some(r#"{"restrictedTypes":[2]}"#)).await;

        assert_eq!(exported_item_names(&client).await, vec!["card", "login"]);
    }

    #[tokio::test]
    async fn ignores_disabled_policies() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        store_cipher(
            &client,
            &repos,
            cipher_view("identity", CipherType::Identity),
        )
        .await;
        store_policy(&repos, false, None).await;
        store_policy(&repos, false, Some(r#"{"restrictedTypes":[4]}"#)).await;

        assert_eq!(exported_item_names(&client).await, vec!["card", "identity"]);
    }

    #[tokio::test]
    async fn ignores_other_policy_types() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        let policy = Policy {
            id: PolicyId::new_v4(),
            organization_id: OrganizationId::new_v4(),
            r#type: PolicyType::SingleOrg,
            data: None,
            enabled: true,
            revision_date: None,
        };
        repos.policies.set(policy.id, policy).await.unwrap();

        assert_eq!(exported_item_names(&client).await, vec!["card"]);
    }

    #[tokio::test]
    async fn csv_contains_only_logins_and_secure_notes() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("my-login", CipherType::Login)).await;
        store_cipher(
            &client,
            &repos,
            cipher_view("my-note", CipherType::SecureNote),
        )
        .await;
        store_cipher(&client, &repos, cipher_view("my-card", CipherType::Card)).await;
        store_cipher(
            &client,
            &repos,
            cipher_view("my-identity", CipherType::Identity),
        )
        .await;

        let csv = export_personal_vault(&client, ExportFormat::Csv)
            .await
            .unwrap();

        assert!(csv.contains("my-login"));
        assert!(csv.contains("my-note"));
        assert!(!csv.contains("my-card"));
        assert!(!csv.contains("my-identity"));
    }

    #[tokio::test]
    async fn keeps_folders_whose_ciphers_are_all_filtered() {
        let (client, repos) = setup().await;
        let folder_id = store_folder(&client, &repos, "Cards").await;
        let mut card = cipher_view("card", CipherType::Card);
        card.folder_id = Some(folder_id);
        store_cipher(&client, &repos, card).await;
        store_policy(&repos, true, None).await;

        let json = export_personal_vault(&client, ExportFormat::Json)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert!(value["items"].as_array().unwrap().is_empty());
        let folders = value["folders"].as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["name"], "Cards");
        assert_eq!(folders[0]["id"], folder_id.to_string());
    }

    /// A cipher repository whose storage is unavailable.
    struct UnavailableRepository;

    #[async_trait::async_trait]
    impl Repository<Cipher> for UnavailableRepository {
        async fn get(&self, _key: CipherId) -> Result<Option<Cipher>, RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn list(&self) -> Result<Vec<Cipher>, RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn set(&self, _key: CipherId, _value: Cipher) -> Result<(), RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn set_bulk(&self, _values: Vec<(CipherId, Cipher)>) -> Result<(), RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn remove(&self, _key: CipherId) -> Result<(), RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn remove_bulk(&self, _keys: Vec<CipherId>) -> Result<(), RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
        async fn remove_all(&self) -> Result<(), RepositoryError> {
            Err(RepositoryError::Internal("unavailable".to_string()))
        }
    }

    #[tokio::test]
    async fn unavailable_repository_returns_error() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        client
            .platform()
            .state()
            .register_client_managed(Arc::new(UnavailableRepository));

        let result = export_personal_vault(&client, ExportFormat::Json).await;

        assert!(matches!(result, Err(ExportError::Repository(_))));
    }

    #[tokio::test]
    async fn restricted_cipher_types_dedupes_union() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let orgs = [
            confirmed_member_org(),
            confirmed_member_org(),
            confirmed_member_org(),
        ];
        let policy = |org: &ProfileOrganization, data: Option<&str>| Policy {
            id: PolicyId::new_v4(),
            organization_id: org.details.id,
            r#type: PolicyType::RestrictedItemTypes,
            data: data.map(str::to_owned),
            enabled: true,
            revision_date: None,
        };
        let policies = vec![
            policy(&orgs[0], None),
            policy(&orgs[1], Some(r#"{"restrictedTypes":[3,4]}"#)),
            policy(&orgs[2], Some(r#"{"restrictedTypes":[5]}"#)),
        ];

        assert_eq!(
            restricted_cipher_types(&client, policies, &orgs),
            vec![3, 4, 5]
        );
        assert!(restricted_cipher_types(&client, vec![], &orgs).is_empty());
    }

    // --- Policy applicability: who a Restricted Item Types policy applies to ---

    /// Stores a login and a card, plus a no-data Restricted Item Types policy (restricts cards)
    /// for `org`, and returns whether the card was excluded from the export.
    async fn card_restricted_for(org: ProfileOrganization) -> bool {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        let org_id = org.details.id;
        repos.organizations.set(org_id, org).await.unwrap();
        store_policy_for(&repos, org_id, true, None).await;

        match exported_item_names(&client).await.as_slice() {
            [login] if login == "login" => true,
            [card, login] if card == "card" && login == "login" => false,
            other => panic!("unexpected export: {other:?}"),
        }
    }

    fn with_status(status: OrganizationUserStatusType) -> ProfileOrganization {
        let mut org = confirmed_member_org();
        org.membership.status = status;
        org
    }

    #[tokio::test]
    async fn policy_applies_to_confirmed_and_accepted_members() {
        assert!(card_restricted_for(with_status(OrganizationUserStatusType::Confirmed)).await);
        assert!(card_restricted_for(with_status(OrganizationUserStatusType::Accepted)).await);
    }

    #[tokio::test]
    async fn policy_does_not_apply_to_invited_or_revoked_members() {
        assert!(!card_restricted_for(with_status(OrganizationUserStatusType::Invited)).await);
        assert!(!card_restricted_for(with_status(OrganizationUserStatusType::Revoked)).await);
    }

    #[tokio::test]
    async fn policy_does_not_apply_to_provider_users() {
        let mut org = confirmed_member_org();
        org.membership.is_provider_user = true;
        assert!(!card_restricted_for(org).await);
    }

    #[tokio::test]
    async fn policy_does_not_apply_for_disabled_organization() {
        let mut org = confirmed_member_org();
        org.details.enabled = false;
        assert!(!card_restricted_for(org).await);
    }

    #[tokio::test]
    async fn policy_does_not_apply_when_organization_does_not_use_policies() {
        let mut org = confirmed_member_org();
        org.plan.use_policies = false;
        assert!(!card_restricted_for(org).await);
    }

    #[tokio::test]
    async fn policy_applies_to_owners_and_admins() {
        // Restricted Item Types exempts no roles.
        for role in [OrganizationUserType::Owner, OrganizationUserType::Admin] {
            let mut org = confirmed_member_org();
            org.membership.r#type = role;
            assert!(card_restricted_for(org).await);
        }
    }

    #[tokio::test]
    async fn policy_for_organization_missing_from_repository_is_enforced() {
        // No organization record: the enforcement code errs on the side of enforcement.
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;
        store_cipher(&client, &repos, cipher_view("card", CipherType::Card)).await;
        store_policy_for(&repos, OrganizationId::new_v4(), true, None).await;

        assert_eq!(exported_item_names(&client).await, vec!["login"]);
    }

    // --- Folder consistency ---

    #[tokio::test]
    async fn errors_when_folder_repository_is_empty_but_ciphers_have_folders() {
        // Mirrors a client that never populated the folder repository.
        let (client, repos) = setup().await;
        let mut login = cipher_view("login", CipherType::Login);
        login.folder_id = Some(FolderId::new(Uuid::new_v4()));
        store_cipher(&client, &repos, login).await;

        let result = export_personal_vault(&client, ExportFormat::Json).await;

        assert!(matches!(result, Err(ExportError::MissingFolders)));
    }

    #[tokio::test]
    async fn exports_stale_folder_reference_when_folder_repository_is_populated() {
        let (client, repos) = setup().await;
        let folder_id = store_folder(&client, &repos, "Work").await;
        let dangling_id = FolderId::new(Uuid::new_v4());
        let mut in_folder = cipher_view("in-folder", CipherType::Login);
        in_folder.folder_id = Some(folder_id);
        store_cipher(&client, &repos, in_folder).await;
        let mut stale = cipher_view("stale", CipherType::Login);
        stale.folder_id = Some(dangling_id);
        store_cipher(&client, &repos, stale).await;

        let json = export_personal_vault(&client, ExportFormat::Json)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let folders = value["folders"].as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["id"], folder_id.to_string());
        let stale_item = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "stale")
            .unwrap();
        // JSON keeps the dangling id as-is.
        assert_eq!(stale_item["folderId"], dangling_id.to_string());

        let csv = export_personal_vault(&client, ExportFormat::Csv)
            .await
            .unwrap();
        // CSV resolves folder names: the stale reference yields an empty `folder` column.
        let stale_row = csv.lines().find(|l| l.contains("stale")).unwrap();
        assert!(stale_row.starts_with(','), "unexpected row: {stale_row}");
        let in_folder_row = csv.lines().find(|l| l.contains("in-folder")).unwrap();
        assert!(
            in_folder_row.starts_with("Work,"),
            "unexpected row: {in_folder_row}"
        );
    }

    #[tokio::test]
    async fn exports_ciphers_in_present_folders() {
        let (client, repos) = setup().await;
        let folder_id = store_folder(&client, &repos, "Work").await;
        let mut login = cipher_view("login", CipherType::Login);
        login.folder_id = Some(folder_id);
        store_cipher(&client, &repos, login).await;

        let json = export_personal_vault(&client, ExportFormat::Json)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(value["folders"][0]["id"], folder_id.to_string());
        assert_eq!(value["items"][0]["folderId"], folder_id.to_string());
    }

    #[tokio::test]
    async fn ignores_missing_folders_referenced_only_by_filtered_ciphers() {
        let (client, repos) = setup().await;
        store_cipher(&client, &repos, cipher_view("login", CipherType::Login)).await;

        let missing = || Some(FolderId::new(Uuid::new_v4()));
        let mut deleted = cipher_view("deleted", CipherType::Login);
        deleted.deleted_date = Some("2024-02-01T00:00:00Z".parse().unwrap());
        deleted.folder_id = missing();
        store_cipher(&client, &repos, deleted).await;
        let mut card = cipher_view("card", CipherType::Card);
        card.folder_id = missing();
        store_cipher(&client, &repos, card).await;
        store_policy(&repos, true, None).await;

        assert_eq!(exported_item_names(&client).await, vec!["login"]);
    }
}
