import type { ClientSettings, LoginRequest } from "@bitwarden/sdk-internal";

import { ClientEmulator, LOGIN_REQUEST } from "./client-emulator/client-emulator";
import { SETTINGS } from "./client-emulator/local-state";
import { ServerEmulator } from "./server-emulator/server-emulator";

import type { HttpMock, MockRequest } from "./server-emulator/http-mock";

/**
 * The backend a test runs against: either the emulator, or a real server over the network.
 *
 * `S` is the emulator's type. It is `ServerEmulator` unless a harness is built over a subclass, as
 * the commercial one is, and then `server` has that subclass's services too.
 */
export class TestHarness<S extends ServerEmulator = ServerEmulator> {
  // Patches `fetch` to route requests to the server emulator globally. Absent in live mode.
  private readonly hook: HttpMock | undefined;

  private constructor(
    private readonly settings: ClientSettings,
    private readonly loginRequest: LoginRequest,
    private readonly emulator: S | undefined,
  ) {
    this.hook = emulator?.installFetchHook();
  }

  /** A harness over `emulator`, whose routes it installs. */
  static emulated<S extends ServerEmulator>(emulator: S): TestHarness<S> {
    return new TestHarness(SETTINGS, LOGIN_REQUEST, emulator);
  }

  /** A harness over a real server, reached over the network. */
  static live(settings: ClientSettings, loginRequest: LoginRequest): TestHarness {
    return new TestHarness<ServerEmulator>(settings, loginRequest, undefined);
  }

  /**
   * The emulated backend, for seeding and for setup a client can't do. See {@link ServerEmulator.db}
   * for when a test may assert on what it holds.
   *
   * Throws in live mode: a real server has neither, and a test that quietly fell through to an
   * empty emulator would pass while proving nothing.
   */
  get server(): S {
    if (this.emulator === undefined) {
      throw new Error("no server emulator in live mode: seed and inspect through the client");
    }

    return this.emulator;
  }

  /**
   * A client with no local state. Pass a `deviceIdentifier` for a test that needs the server to
   * tell the devices of an account apart; clients share one identifier otherwise.
   */
  newClientEmulator(deviceIdentifier = this.loginRequest.device.deviceIdentifier): ClientEmulator {
    return new ClientEmulator({ ...this.settings, deviceIdentifier }, this.emulator, {
      ...this.loginRequest,
      device: { ...this.loginRequest.device, deviceIdentifier },
    });
  }

  /**
   * Every request that reached the emulator, in order. For asserting what crossed the wire — that a
   * secret never did, say — which the stored rows cannot show.
   *
   * Throws in live mode: no emulator sees the traffic.
   */
  get requests(): readonly MockRequest[] {
    if (this.hook === undefined) {
      throw new Error("no request log in live mode: requests go to a real server");
    }

    return this.hook.requests;
  }

  /** Unpatches `fetch`. Call in `afterEach`, or the patch outlives the test. */
  restore(): void {
    this.hook?.restore();
  }
}

/** A fresh harness over the server emulator. Call in `beforeEach`. */
export function testHarness(): TestHarness {
  return TestHarness.emulated(new ServerEmulator());
}

/** A fresh harness over a real server. Call in `beforeEach`. */
export function liveHarness(settings: ClientSettings, loginRequest: LoginRequest): TestHarness {
  return TestHarness.live(settings, loginRequest);
}
