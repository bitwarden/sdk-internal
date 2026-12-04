import { assertSdkVersionMatches, parseSdkLicense, sdkPackageName } from "../../sdk-license";

// No Kotlin or Swift counterpart: this tests a piece of the wasm harness, which those suites lack.

describe("parseSdkLicense", () => {
  it("defaults to gpl when unset", () => expect(parseSdkLicense(undefined)).toBe("gpl"));

  it("accepts gpl and commercial", () => {
    expect(parseSdkLicense("gpl")).toBe("gpl");
    expect(parseSdkLicense("commercial")).toBe("commercial");
  });

  it.each(["Commercial", "", "bitwarden"])("rejects %j, naming the valid values", (value) => {
    expect(() => parseSdkLicense(value)).toThrow(/E2E_SDK_LICENSE.*gpl.*commercial/);
  });
});

describe("sdkPackageName", () => {
  it("maps each licence to its package", () => {
    expect(sdkPackageName("gpl")).toBe("@bitwarden/sdk-internal");
    expect(sdkPackageName("commercial")).toBe("@bitwarden/commercial-sdk-internal");
  });
});

describe("assertSdkVersionMatches", () => {
  it("accepts a matching build", () => {
    assertSdkVersionMatches("COMMERCIAL-main (abc1234)", "commercial");
    assertSdkVersionMatches("main (abc1234)", "gpl");
  });

  it("rejects a GPL build in commercial mode", () => {
    expect(() => assertSdkVersionMatches("main (abc1234)", "commercial")).toThrow(/commercial/);
  });

  it("rejects a commercial build in gpl mode", () => {
    expect(() => assertSdkVersionMatches("COMMERCIAL-main (abc1234)", "gpl")).toThrow(/gpl/);
  });
});
