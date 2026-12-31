/**
 * Which build of the SDK the suite runs against, chosen with `E2E_SDK_LICENSE`.
 *
 * This module must not import the SDK: `vitest.config.ts` loads it to decide which package the
 * SDK's name resolves to.
 */
export type SdkLicense = "gpl" | "commercial";

const SDK_PACKAGES: Record<SdkLicense, string> = {
  gpl: "@bitwarden/sdk-internal",
  commercial: "@bitwarden/commercial-sdk-internal",
};

const BUILD_COMMANDS: Record<SdkLicense, string> = {
  gpl: "crates/bitwarden-wasm-internal/build.sh",
  commercial: "crates/bitwarden-wasm-internal/build.sh -b",
};

/** The prefix `PasswordManagerClient.version()` adds in a commercial build. */
const COMMERCIAL_VERSION_PREFIX = "COMMERCIAL-";

/** Reads a value of `E2E_SDK_LICENSE`. Unset means the GPL build. */
export function parseSdkLicense(value: string | undefined): SdkLicense {
  if (value === undefined) {
    return "gpl";
  }
  if (value === "gpl" || value === "commercial") {
    return value;
  }
  throw new Error(
    `E2E_SDK_LICENSE is ${JSON.stringify(value)}, but must be "gpl" or "commercial" (unset means "gpl")`,
  );
}

/** The npm package that holds the build for a licence. */
export function sdkPackageName(license: SdkLicense): string {
  return SDK_PACKAGES[license];
}

/**
 * Fails if the loaded SDK is not the build that was asked for, so a run cannot quietly test the
 * other one.
 */
export function assertSdkVersionMatches(version: string, license: SdkLicense): void {
  const loaded: SdkLicense = version.startsWith(COMMERCIAL_VERSION_PREFIX) ? "commercial" : "gpl";
  if (loaded !== license) {
    throw new Error(
      `the ${license} SDK build was requested, but the loaded SDK is the ${loaded} build ` +
        `(version ${JSON.stringify(version)}). Build it with \`${BUILD_COMMANDS[license]}\`, ` +
        `and check that ${SDK_PACKAGES.gpl} resolves to ${SDK_PACKAGES[license]}.`,
    );
  }
}

export const SDK_LICENSE: SdkLicense = parseSdkLicense(process.env.E2E_SDK_LICENSE);

export const SDK_PACKAGE: string = sdkPackageName(SDK_LICENSE);
