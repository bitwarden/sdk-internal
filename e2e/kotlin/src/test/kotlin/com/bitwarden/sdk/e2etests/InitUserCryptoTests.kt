package com.bitwarden.sdk.e2etests

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertNotNull
import org.junit.Test

class InitUserCryptoTests {
    private val stateBridge = InMemoryStateBridge()

    @Test
    fun initializesTheUserAccountViaMasterPassword() = runBlocking {
        val client = makeInitializedClient(stateBridge)

        assertNotNull(client.crypto().getUserEncryptionKey())
        assertNotNull(stateBridge.getLocalAccountSettings())
    }
}
