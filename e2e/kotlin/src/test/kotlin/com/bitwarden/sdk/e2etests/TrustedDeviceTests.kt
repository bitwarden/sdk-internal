package com.bitwarden.sdk.e2etests

import com.bitwarden.core.EncryptionSettingsException
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.TrustedDeviceKeys
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.crypto.Kdf
import com.bitwarden.crypto.TrustDeviceResponse
import com.bitwarden.sdk.BitwardenException
import com.bitwarden.sdk.Client
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Kotlin port of the WASM suite's `trusted-device.test.ts` unlock cases. The lost-trust and trust-choice cases need
 * the WASM suite's server emulator, which this suite lacks.
 */
class TrustedDeviceTests {
    private val stateBridge = InMemoryStateBridge()

    private fun trustedDeviceRequest(trust: TrustDeviceResponse) = InitUserCryptoRequest(
        userId = TEST_VECTOR_USER_ID_V1,
        kdfParams = Kdf.Pbkdf2(TEST_VECTOR_KDF_ITERATIONS_V1),
        email = TEST_EMAIL,
        accountCryptographicState = WrappedAccountCryptographicState.V1(TEST_VECTOR_PRIVATE_KEY_V1),
        method = InitUserCryptoMethod.TrustedDevice(
            TrustedDeviceKeys(
                encryptedPrivateKey = trust.protectedDevicePrivateKey,
                encryptedUserKey = trust.protectedUserKey,
            ),
        ),
        upgradeToken = null,
    )

    private fun assertUnlockNotAvailable(client: Client, trust: TrustDeviceResponse) {
        val error = assertThrows(BitwardenException.EncryptionSettings::class.java) {
            runBlocking { client.crypto().initializeUserCrypto(trustedDeviceRequest(trust)) }
        }
        assertTrue(
            "expected TrustedDeviceUnlockNotAvailable, got ${error.v1}",
            error.v1 is EncryptionSettingsException.TrustedDeviceUnlockNotAvailable,
        )
    }

    @Test
    fun unlocksWithTheDeviceKeyInState() = runBlocking {
        val trusted = makeV1InitializedClient(stateBridge)
        val userKey = trusted.crypto().getUserEncryptionKey()
        val trust = trusted.auth().trustDevice()
        stateBridge.setDeviceKey(trust.deviceKey)

        val client = makeClient(stateBridge)
        client.crypto().initializeUserCrypto(trustedDeviceRequest(trust))

        assertEquals(userKey, client.crypto().getUserEncryptionKey())
    }

    @Test
    fun doesNotUnlockAnUntrustedDevice() = runBlocking {
        val trust = makeV1InitializedClient(stateBridge).auth().trustDevice()

        assertUnlockNotAvailable(makeClient(stateBridge), trust)
    }

    @Test
    fun removesADeviceKeyThatDoesNotMatch() = runBlocking {
        val trust = makeV1InitializedClient(stateBridge).auth().trustDevice()
        val otherTrust = makeV1InitializedClient(stateBridge).auth().trustDevice()
        stateBridge.setDeviceKey(otherTrust.deviceKey)

        assertUnlockNotAvailable(makeClient(stateBridge), trust)
        assertNull(stateBridge.getDeviceKey())
    }
}
