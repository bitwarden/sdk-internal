//! Lets e2e tests choose the migrations that the encrypted migrator runs.

use std::{sync::Arc, time::Duration};

use bitwarden_encrypted_migrator::{MigrationNeed, TestMigration};
use bitwarden_threading::ThreadBoundRunner;
use serde::{Deserialize, Serialize};
use tsify::serde_wasm_bindgen;
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};

#[wasm_bindgen(typescript_custom_section)]
const TS_TEST_MIGRATION: &'static str = r#"
/** A migration of the encrypted migrator that an e2e test implements. */
export interface TestMigration {
    /** Checks whether the account needs the migration, before each run. */
    needs_migration(): Promise<TestMigrationNeed>;
    /** Runs the migration. The run ends when the promise settles. */
    run(): Promise<void>;
}
"#;

/// Whether the account needs the test migration, and what the migration needs to run.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[bitwarden_ffi::wasm_record]
pub enum TestMigrationNeed {
    /// The account does not need the migration.
    NotNeeded,
    /// The account needs the migration.
    Needed,
    /// The account needs the migration, and the migration needs the master password. Without a
    /// master password in the local account settings, the run skips the migration.
    NeedsMasterPassword,
}

impl From<TestMigrationNeed> for MigrationNeed {
    fn from(need: TestMigrationNeed) -> Self {
        match need {
            TestMigrationNeed::NotNeeded => MigrationNeed::NotNeeded,
            TestMigrationNeed::Needed => MigrationNeed::Needed,
            TestMigrationNeed::NeedsMasterPassword => MigrationNeed::NeedsMasterPassword,
        }
    }
}

#[bitwarden_ffi::wasm_import]
extern "C" {
    #[wasm_bindgen(js_name = TestMigration, typescript_type = "TestMigration")]
    pub type RawJsTestMigration;

    #[wasm_bindgen(method, catch)]
    async fn needs_migration(this: &RawJsTestMigration) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, catch)]
    async fn run(this: &RawJsTestMigration) -> Result<JsValue, JsValue>;
}

/// Makes the encrypted migrator run `trigger_delay_ms` after the last unlock or sync of a user. It
/// runs only `migration`, or every migration when `migration` is `undefined`.
///
/// Call `reset_test_encrypted_migrator_scheduler` after the test.
#[bitwarden_ffi::wasm_export]
pub fn set_test_encrypted_migrator_scheduler(
    migration: Option<RawJsTestMigration>,
    trigger_delay_ms: u32,
) {
    let migration = migration.map(|migration| {
        let runner = ThreadBoundRunner::new(migration);
        let needs_migration_runner = runner.clone();
        TestMigration {
            needs_migration: Arc::new(move || {
                let runner = needs_migration_runner.clone();
                Box::pin(async move {
                    let need = runner
                        .run_in_thread(|migration| async move {
                            let need = migration.needs_migration().await.ok()?;
                            serde_wasm_bindgen::from_value::<TestMigrationNeed>(need).ok()
                        })
                        .await;
                    match need {
                        Ok(Some(need)) => need.into(),
                        _ => {
                            tracing::warn!("The need of the test migration could not be read");
                            MigrationNeed::NotNeeded
                        }
                    }
                })
            }),
            run: Arc::new(move |_| {
                let runner = runner.clone();
                Box::pin(async move {
                    let result = runner
                        .run_in_thread(|migration| async move { migration.run().await.is_ok() })
                        .await;
                    if !matches!(result, Ok(true)) {
                        tracing::warn!("The test migration failed");
                    }
                })
            }),
        }
    });
    bitwarden_encrypted_migrator::set_test_scheduler(
        migration,
        Duration::from_millis(trigger_delay_ms.into()),
    );
}

/// Puts the default migrations of the encrypted migrator back for the clients that are set up after
/// this call.
#[bitwarden_ffi::wasm_export]
pub fn reset_test_encrypted_migrator_scheduler() {
    bitwarden_encrypted_migrator::reset_test_scheduler();
}
