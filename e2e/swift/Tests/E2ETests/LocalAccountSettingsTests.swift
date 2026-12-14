import BitwardenSdk
import XCTest

/// Swift port of `e2e/wasm/tests/local-account-settings/local-account-settings.test.ts`. The other
/// tests there need the server and client emulators, which only `e2e/wasm` has.
final class LocalAccountSettingsTests: XCTestCase {
    var stateBridge: InMemoryStateBridge!

    let masterPasswordRecorded = LocalAccountSettingsComparison(
        masterPassword: .matches,
        keyConnectorKey: .absent
    )

    override func setUp() async throws {
        try await super.setUp()
        stateBridge = InMemoryStateBridge()
    }

    func compareMasterPassword(_ client: Client) async -> LocalAccountSettingsComparison {
        await client.localAccountSettings().compareForTest(
            expected: ExpectedLocalAccountSettings(masterPassword: TEST_PASSWORD, keyConnectorKey: nil)
        )
    }

    func testAnUnlockWithTheMasterPasswordRecordsTheMasterPasswordSealed() async throws {
        // 1. Unlock with the master password
        let client = try await makeInitializedClient(stateBridge: stateBridge)

        // 2. Verify the settings hold the master password, and the stored string does not
        let comparison = await compareMasterPassword(client)
        XCTAssertEqual(comparison, masterPasswordRecorded)
        let sealedSettings = await stateBridge.getLocalAccountSettings()
        XCTAssertFalse(try XCTUnwrap(sealedSettings).contains(TEST_PASSWORD))
    }

    func testAPinUnlockAfterARestartKeepsTheRecordedMasterPassword() async throws {
        // 1. Unlock with the master password, and set a PIN that unlocks after a restart
        let client = try await makeInitializedClient(stateBridge: stateBridge)
        try await client.userCryptoManagement().pinSettings()
            .setPin(pin: TEST_PIN, lockType: .beforeFirstUnlock)

        // 2. Restart, and unlock with the PIN
        let restarted = try await makeClientUnlockedWith(
            stateBridge: stateBridge,
            method: .pinState(pin: TEST_PIN)
        )

        // 3. Verify the settings hold the master password
        let comparison = await compareMasterPassword(restarted)
        XCTAssertEqual(comparison, masterPasswordRecorded)
    }

    func testAnUnlockWithTheUserKeyKeepsTheRecordedMasterPassword() async throws {
        // 1. Unlock with the master password
        let client = try await makeInitializedClient(stateBridge: stateBridge)
        let userKey = try await client.crypto().getUserEncryptionKey()

        // 2. Restart, and unlock with the user key
        let restarted = try await makeClientUnlockedWith(
            stateBridge: stateBridge,
            method: .decryptedKey(decryptedUserKey: userKey)
        )

        // 3. Verify the settings hold the master password
        let comparison = await compareMasterPassword(restarted)
        XCTAssertEqual(comparison, masterPasswordRecorded)
    }

    func testAFailedUnlockWithTheMasterPasswordKeepsTheRecordedMasterPassword() async throws {
        // 1. Unlock with the master password, and set a PIN that unlocks after a restart
        let client = try await makeInitializedClient(stateBridge: stateBridge)
        try await client.userCryptoManagement().pinSettings()
            .setPin(pin: TEST_PIN, lockType: .beforeFirstUnlock)

        // 2. Restart, and unlock with a wrong master password
        do {
            _ = try await makeClientUnlockedWith(
                stateBridge: stateBridge,
                method: masterPasswordUnlock(password: "wrong password")
            )
            XCTFail("expected EncryptionSettingsError.Crypto")
        } catch BitwardenError.EncryptionSettings(let inner) {
            guard case .Crypto(let message) = inner else {
                XCTFail("expected .Crypto, got \(inner)")
                return
            }
            XCTAssertEqual(message, "Cryptography error, The decryption operation failed")
        }

        // 3. Unlock with the PIN, and verify the settings hold the master password
        let restarted = try await makeClientUnlockedWith(
            stateBridge: stateBridge,
            method: .pinState(pin: TEST_PIN)
        )
        let comparison = await compareMasterPassword(restarted)
        XCTAssertEqual(comparison, masterPasswordRecorded)
    }
}
