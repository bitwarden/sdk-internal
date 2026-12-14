import BitwardenSdk
import XCTest

final class InitUserCryptoTests: XCTestCase {
    func testInitializesTheUserAccountViaMasterPassword() async throws {
        let stateBridge = InMemoryStateBridge()

        let client = try await makeInitializedClient(stateBridge: stateBridge)

        let userKey = try await client.crypto().getUserEncryptionKey()
        XCTAssertFalse(userKey.isEmpty)
        let localAccountSettings = await stateBridge.getLocalAccountSettings()
        XCTAssertNotNil(localAccountSettings)
    }
}
