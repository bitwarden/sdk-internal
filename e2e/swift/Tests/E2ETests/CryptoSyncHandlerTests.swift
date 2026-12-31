import BitwardenSdk
import XCTest

/// Swift e2e tests for `CryptoSyncHandlerClient.onSync`.
final class CryptoSyncHandlerTests: XCTestCase {
    var stateBridge: InMemoryStateBridge!

    override func setUp() async throws {
        try await super.setUp()
        stateBridge = InMemoryStateBridge()
    }

    func testRejectsV2ToV1ReplayWithRefusedReplay() async throws {
        let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)
        let local = makeV2AccountCryptographicState()
        await stateBridge.setAccountCryptographicState(value: local)

        // A sync replaying the account's V1 state.
        let replayed = CryptoSyncData(
            userDecryption: nil,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY)
        )

        do {
            try await client.cryptoSyncHandler().onSync(data: replayed)
            XCTFail("expected CryptoSyncError.RefusedReplay")
        } catch CryptoSyncError.RefusedReplay {
        }

        let stored = await stateBridge.getAccountCryptographicState()
        XCTAssertEqual(stored, local)
    }
}
