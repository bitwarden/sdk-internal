package com.bitwarden.sdk.e2etests

import com.bitwarden.core.EncryptionSettingsException
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.PinLockType
import com.bitwarden.localaccountsettings.ExpectedLocalAccountSettings
import com.bitwarden.localaccountsettings.LocalAccountSettingComparison
import com.bitwarden.localaccountsettings.LocalAccountSettingsComparison
import com.bitwarden.sdk.BitwardenException
import com.bitwarden.sdk.Client
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Kotlin port of `e2e/wasm/tests/local-account-settings/local-account-settings.test.ts`. The other
 * tests there need the server and client emulators, which only `e2e/wasm` has.
 */
class LocalAccountSettingsTests {
    private val stateBridge = InMemoryStateBridge()

    private val masterPasswordRecorded = LocalAccountSettingsComparison(
        masterPassword = LocalAccountSettingComparison.MATCHES,
        keyConnectorKey = LocalAccountSettingComparison.ABSENT,
    )

    private suspend fun compareMasterPassword(client: Client): LocalAccountSettingsComparison =
        client.localAccountSettings().compareForTest(
            ExpectedLocalAccountSettings(masterPassword = TEST_PASSWORD, keyConnectorKey = null),
        )

    @Test
    fun anUnlockWithTheMasterPasswordRecordsTheMasterPasswordSealed() = runBlocking {
        // 1. Unlock with the master password
        val client = makeInitializedClient(stateBridge)

        // 2. Verify the settings hold the master password, and the stored string does not
        assertEquals(masterPasswordRecorded, compareMasterPassword(client))
        assertFalse(stateBridge.getLocalAccountSettings()!!.contains(TEST_PASSWORD))
    }

    @Test
    fun aPinUnlockAfterARestartKeepsTheRecordedMasterPassword() = runBlocking {
        // 1. Unlock with the master password, and set a PIN that unlocks after a restart
        val client = makeInitializedClient(stateBridge)
        client.userCryptoManagement().pinSettings().setPin(TEST_PIN, PinLockType.BEFORE_FIRST_UNLOCK)

        // 2. Restart, and unlock with the PIN
        val restarted = makeClientUnlockedWith(stateBridge, InitUserCryptoMethod.PinState(TEST_PIN))

        // 3. Verify the settings hold the master password
        assertEquals(masterPasswordRecorded, compareMasterPassword(restarted))
    }

    @Test
    fun anUnlockWithTheUserKeyKeepsTheRecordedMasterPassword() = runBlocking {
        // 1. Unlock with the master password
        val client = makeInitializedClient(stateBridge)
        val userKey = client.crypto().getUserEncryptionKey()

        // 2. Restart, and unlock with the user key
        val restarted = makeClientUnlockedWith(stateBridge, InitUserCryptoMethod.DecryptedKey(userKey))

        // 3. Verify the settings hold the master password
        assertEquals(masterPasswordRecorded, compareMasterPassword(restarted))
    }

    @Test
    fun aFailedUnlockWithTheMasterPasswordKeepsTheRecordedMasterPassword() = runBlocking {
        // 1. Unlock with the master password, and set a PIN that unlocks after a restart
        val client = makeInitializedClient(stateBridge)
        client.userCryptoManagement().pinSettings().setPin(TEST_PIN, PinLockType.BEFORE_FIRST_UNLOCK)

        // 2. Restart, and unlock with a wrong master password
        val error = assertThrows(BitwardenException.EncryptionSettings::class.java) {
            runBlocking {
                makeClientUnlockedWith(stateBridge, masterPasswordUnlock("wrong password"))
            }
        }
        assertTrue(
            "expected Crypto, got ${error.v1}",
            error.v1 is EncryptionSettingsException.Crypto,
        )
        assertEquals("Cryptography error, The decryption operation failed", error.v1.message)

        // 3. Unlock with the PIN, and verify the settings hold the master password
        val restarted = makeClientUnlockedWith(stateBridge, InitUserCryptoMethod.PinState(TEST_PIN))
        assertEquals(masterPasswordRecorded, compareMasterPassword(restarted))
    }
}
