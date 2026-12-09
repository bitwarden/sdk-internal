// Runs before every test file: fails the file if the SDK it loaded is not the build that
// `E2E_SDK_LICENSE` asked for. Importing the SDK by its usual name is the point, since that is the
// name the commercial mode redirects.
import { ManagedSettingsClient, PasswordManagerClient } from "@bitwarden/sdk-internal";

import { SDK_LICENSE, assertSdkVersionMatches } from "./sdk-license";

// No `init_sdk` here: it configures logging and the Flight Recorder for the whole wasm instance,
// which is the test's call to make. Reading the version does not need it.
const client = new PasswordManagerClient(
  { get_access_token: async () => undefined },
  undefined,
  new ManagedSettingsClient(),
);

assertSdkVersionMatches(client.version(), SDK_LICENSE);
