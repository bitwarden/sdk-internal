import { SETTINGS } from "../../client-emulator/local-state";
import { makePasswordManagerClient, makeStateBridge } from "../../tests/utils";

// Commercial-only: `commercial()` exists only in the build made with `build.sh -b`.
// No Kotlin or Swift counterpart: those harnesses have no commercial build option.
describe("commercial client", () => {
  it("is reachable from the password manager client", () => {
    // 1. Make a client from the SDK the commercial run loads.
    const client = makePasswordManagerClient(makeStateBridge(), SETTINGS);

    // 2. Verify it is the commercial build and exposes the commercial clients.
    expect(client.version()).toMatch(/^COMMERCIAL-/);
    expect(client.commercial().vault()).toBeDefined();
    expect(client.commercial().device_approvals()).toBeDefined();
  });
});
