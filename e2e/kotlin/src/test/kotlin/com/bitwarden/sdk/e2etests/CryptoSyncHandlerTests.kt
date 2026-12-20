package com.bitwarden.sdk.e2etests

import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.cryptosynchandler.CryptoSyncData
import com.bitwarden.cryptosynchandler.CryptoSyncException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Kotlin port of the Swift suite's `CryptoSyncHandlerTests`. */
class CryptoSyncHandlerTests {
    private val stateBridge = InMemoryStateBridge()

    @Test
    fun rejectsV2ToV1ReplayWithRefusedReplay() = runBlocking {
        val client = makeClient(stateBridge)
        val local = makeV2AccountCryptographicState()
        stateBridge.setAccountCryptographicState(local)

        // A sync replaying the account's V1 state.
        val replayed = CryptoSyncData(
            userDecryption = null,
            accountCryptographicState = WrappedAccountCryptographicState.V1(PRIVATE_KEY),
        )

        assertThrows(CryptoSyncException.RefusedReplay::class.java) {
            runBlocking { client.cryptoSyncHandler().onSync(replayed) }
        }
        assertEquals(local, stateBridge.getAccountCryptographicState())
    }
}
