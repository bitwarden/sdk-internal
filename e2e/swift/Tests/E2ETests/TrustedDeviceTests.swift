import BitwardenSdk
import XCTest

/// Swift port of the WASM suite's `trusted-device.test.ts` unlock cases. The lost-trust and trust-choice cases need
/// the WASM suite's server emulator, which this suite lacks.
final class TrustedDeviceTests: XCTestCase {
    var stateBridge: InMemoryStateBridge!

    override func setUp() async throws {
        try await super.setUp()
        stateBridge = InMemoryStateBridge()
    }

    private func makeClient() -> Client {
        let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)
        return client
    }

    private func trustedDeviceRequest(_ trust: TrustDeviceResponse) -> InitUserCryptoRequest {
        InitUserCryptoRequest(
            userId: TEST_VECTOR_USER_ID_V1,
            kdfParams: .pbkdf2(iterations: TEST_VECTOR_KDF_ITERATIONS_V1),
            email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: TEST_VECTOR_PRIVATE_KEY_V1),
            method: .trustedDevice(
                trustedDevice: TrustedDeviceKeys(
                    encryptedPrivateKey: trust.protectedDevicePrivateKey,
                    encryptedUserKey: trust.protectedUserKey
                )
            ),
            upgradeToken: nil
        )
    }

    private func assertUnlockNotAvailable(_ client: Client, _ trust: TrustDeviceResponse) async throws {
        do {
            try await client.crypto().initializeUserCrypto(req: trustedDeviceRequest(trust))
            XCTFail("expected EncryptionSettingsError.TrustedDeviceUnlockNotAvailable")
        } catch BitwardenError.EncryptionSettings(let inner) {
            guard case .TrustedDeviceUnlockNotAvailable = inner else {
                XCTFail("expected .TrustedDeviceUnlockNotAvailable, got \(inner)")
                return
            }
        }
    }

    func testUnlocksWithTheDeviceKeyInState() async throws {
        let trusted = try await makeV1InitializedClient(stateBridge: stateBridge)
        let userKey = try await trusted.crypto().getUserEncryptionKey()
        let trust = try trusted.auth().trustDevice()
        await stateBridge.setDeviceKey(value: trust.deviceKey)

        let client = makeClient()
        try await client.crypto().initializeUserCrypto(req: trustedDeviceRequest(trust))

        let unlockedKey = try await client.crypto().getUserEncryptionKey()
        XCTAssertEqual(unlockedKey, userKey)
    }

    func testDoesNotUnlockAnUntrustedDevice() async throws {
        let trust = try await makeV1InitializedClient(stateBridge: stateBridge).auth().trustDevice()

        try await assertUnlockNotAvailable(makeClient(), trust)
    }

    func testRemovesADeviceKeyThatDoesNotMatch() async throws {
        let trust = try await makeV1InitializedClient(stateBridge: stateBridge).auth().trustDevice()
        let otherTrust = try await makeV1InitializedClient(stateBridge: stateBridge).auth().trustDevice()
        await stateBridge.setDeviceKey(value: otherTrust.deviceKey)

        try await assertUnlockNotAvailable(makeClient(), trust)
        let deviceKey = await stateBridge.getDeviceKey()
        XCTAssertNil(deviceKey)
    }
}
