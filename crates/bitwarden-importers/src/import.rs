//! Routing: maps each importer's public entry to its parser + the generic submit pipeline.

use bitwarden_core::Client;

use crate::{
    Credentials, ImportError, ImportOptions, ImportSummary, OnePasswordAccount,
    OnePasswordImportSummary, OnePasswordSignInMethods, OnePasswordSsoCredentials,
    OnePasswordSsoUi, OnePasswordTwoFactorUi, SignInAddress,
    importers::{
        self,
        onepassword::{access, convert},
    },
    pipeline,
};

/// See [crate::ImporterClient::import_kdbx] for more documentation.
pub(crate) async fn import_kdbx(
    client: &Client,
    file: Vec<u8>,
    password: Option<String>,
    key_file: Option<Vec<u8>>,
    options: ImportOptions,
) -> Result<ImportSummary, ImportError> {
    let parsed = importers::kdbx::parse(file, password, key_file)?;
    pipeline::submit_import(client, parsed, options).await
}

/// See [crate::ImporterClient::import_onepassword] for more documentation.
pub(crate) async fn import_onepassword(
    client: &Client,
    credentials: Credentials,
    two_factor: &dyn OnePasswordTwoFactorUi,
    options: ImportOptions,
) -> Result<OnePasswordImportSummary, ImportError> {
    let onepassword = access_client(client);
    let account = onepassword.open_account(credentials, two_factor).await?;
    submit_onepassword(client, account, options).await
}

/// See [crate::ImporterClient::import_onepassword_sso] for more documentation.
pub(crate) async fn import_onepassword_sso(
    client: &Client,
    credentials: OnePasswordSsoCredentials,
    ui: &dyn OnePasswordSsoUi,
    options: ImportOptions,
) -> Result<OnePasswordImportSummary, ImportError> {
    let onepassword = access_client(client);
    let account = onepassword.open_account_sso(credentials, ui).await?;
    submit_onepassword(client, account, options).await
}

// The one-step imports above run the original 1Password download and conversion. The staged import
// below runs the `V2` copies of them (`access::v2`, `convert::v2`) so the two do not share code
// that differs. Both stay until the one-step import is retired.

/// See [crate::ImporterClient::open_onepassword_account] for more documentation.
pub(crate) async fn open_onepassword_account(
    client: &Client,
    credentials: Credentials,
    two_factor: &dyn OnePasswordTwoFactorUi,
) -> Result<OnePasswordAccount, ImportError> {
    let account = access_client_v2(client)
        .open_account(credentials, two_factor)
        .await?;
    Ok(converted(account))
}

/// See [crate::ImporterClient::open_onepassword_account_sso] for more documentation.
pub(crate) async fn open_onepassword_account_sso(
    client: &Client,
    credentials: OnePasswordSsoCredentials,
    ui: &dyn OnePasswordSsoUi,
) -> Result<OnePasswordAccount, ImportError> {
    let account = access_client_v2(client)
        .open_account_sso(credentials, ui)
        .await?;
    Ok(converted(account))
}

/// See [crate::ImporterClient::submit_onepassword_account] for more documentation.
pub(crate) async fn submit_onepassword_account(
    client: &Client,
    account: OnePasswordAccount,
    options: ImportOptions,
) -> Result<ImportSummary, ImportError> {
    let (parsed, _, _) = account.into_parts();
    pipeline::submit_import(client, parsed, options).await
}

/// See [crate::ImporterClient::onepassword_sign_in_methods] for more documentation.
pub(crate) async fn onepassword_sign_in_methods(
    client: &Client,
    username: String,
    sign_in_address: SignInAddress,
) -> Result<OnePasswordSignInMethods, ImportError> {
    Ok(access_client(client)
        .sign_in_methods(&username, sign_in_address)
        .await?)
}

/// 1Password is a third-party host, so this goes through the client's external transport rather
/// than the one configured for the Bitwarden API.
fn access_client(client: &Client) -> access::Client {
    access::Client::new(client.internal.get_http_client().clone())
}

/// The staged import's counterpart of [`access_client`].
fn access_client_v2(client: &Client) -> access::v2::client::ClientV2 {
    access::v2::client::ClientV2::new(client.internal.get_http_client().clone())
}

/// Converts a downloaded account, keeping what could not be imported alongside it.
pub(crate) fn converted(mut account: access::v2::model::DownloadedAccountV2) -> OnePasswordAccount {
    // The account is overwritten when dropped, so its parts are taken out rather than moved out.
    let mut vaults = std::mem::take(&mut account.vaults);
    let skipped_vaults = std::mem::take(&mut account.skipped_vaults);
    let skipped_items = vaults
        .iter_mut()
        .flat_map(|vault| std::mem::take(&mut vault.skipped_items))
        .collect();
    OnePasswordAccount::new(convert::v2::convert(vaults), skipped_vaults, skipped_items)
}

/// Converts a downloaded account and submits it, collecting what could not be imported.
async fn submit_onepassword(
    client: &Client,
    mut account: access::model::DownloadedAccount,
    options: ImportOptions,
) -> Result<OnePasswordImportSummary, ImportError> {
    let skipped_items = account
        .vaults
        .iter_mut()
        .flat_map(|vault| std::mem::take(&mut vault.skipped_items))
        .collect();
    let imported =
        pipeline::submit_import(client, convert::convert(account.vaults), options).await?;

    Ok(OnePasswordImportSummary {
        imported,
        skipped_vaults: account.skipped_vaults,
        skipped_items,
    })
}
