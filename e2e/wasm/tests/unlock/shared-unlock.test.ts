/**
 * Boundary tests for the shared-unlock WASM surface.
 *
 * The protocol itself is covered in Rust, in `bitwarden-shared-unlock/tests`.
 * This test suite just tests basic wasm functionality / crossing the FFI boundary.
 */
import {
  Endpoint,
  IpcClient,
  PeerLockState,
  SharedUnlockClient,
  SharedUnlockDriver,
  SharedUnlockPeer,
  SymmetricKey,
  Source,
  UserId,
  init_sdk,
} from "@bitwarden/sdk-internal";

import { makeMockTransportPair, testSymmetricKey } from "../utils";

const USER_A = "00000000-0000-0000-0000-000000000001" as unknown as UserId;
const USER_KEY = testSymmetricKey(0x11);

/** Matches `SYNC_INTERVAL` in `bitwarden-shared-unlock/src/lib.rs`. */
const SYNC_INTERVAL_MS = 5000;

/** The first peer state arrives on first contact, well before the next sync tick. */
const PEER_STATE_TIMEOUT_MS = 2000;

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface MockDriver {
  driver: SharedUnlockDriver;
  /** `undefined` means locked. */
  getUserKey(): SymmetricKey | undefined;
  suppressions: number[];
  /** Logs the user out while the peer keeps running. */
  logOut(): void;
  /** Logs the user in, locked. */
  logIn(): void;
  /** Resolves with the first peer state reported to `on_peer_state`. */
  nextPeerState(): Promise<PeerLockState>;
}

type ClientName = "browser" | "desktop" | "cli";
type FollowerName = "browser" | "cli";

/**
 * Minimal `SharedUnlockDriver` implementation. Every method here exists to be called across the
 * binding, so an adapter that stops marshalling one of them shows up as a failure below.
 */
function makeDriver(
  clientName: ClientName,
  initialKey: SymmetricKey | undefined,
  desktopEndpoint: Endpoint = "DesktopRenderer",
): MockDriver {
  let key = initialKey;
  let loggedInUsers = [USER_A];
  let lastManualLock: number | undefined;
  let lastActivity: number | undefined;
  const suppressions: number[] = [];

  // Settled by the first `on_peer_state` call; later reports are ignored.
  let reportPeerState: (state: PeerLockState) => void;
  const peerState = new Promise<PeerLockState>((resolve) => {
    reportPeerState = resolve;
  });

  return {
    driver: {
      lock_user: async () => {
        key = undefined;
      },
      unlock_user: async (_user_id, user_key) => {
        key = user_key;
      },
      list_users: async () => loggedInUsers,
      suppress_vault_timeout: async (_user_id, suppression_duration) => {
        suppressions.push(suppression_duration);
      },
      get_client_name: async () => clientName,
      // The caller decides which desktop process serves unlocks; the harness is told what to say.
      get_desktop_endpoint: async () => desktopEndpoint,
      get_vault_url: async () => undefined,
      on_peer_state: async (_user_id, lock_state) => {
        reportPeerState(lock_state);
      },
      set_last_manual_lock: async (_user_id, locked_at) => {
        lastManualLock = locked_at;
      },
      get_last_manual_lock: async () => lastManualLock,
      set_last_activity: async (_user_id, active_at) => {
        lastActivity = active_at;
      },
      get_last_activity: async () => lastActivity,
    },
    getUserKey: () => key,
    suppressions,
    logOut: () => {
      key = undefined;
      loggedInUsers = [];
    },
    logIn: () => {
      loggedInUsers = [USER_A];
    },
    nextPeerState: () => peerState,
  };
}

/** How each follower client is addressed, and named in the leader's destinations. */
const FOLLOWERS: Record<FollowerName, { source: Source; destination: SharedUnlockClient }> = {
  browser: { source: { BrowserBackground: { id: "Own" } }, destination: "Browser" },
  cli: { source: { Cli: { id: "Own" } }, destination: "Cli" },
};

/**
 * A follower peer (browser by default) that syncs up to a desktop peer. `get_client_name` is what feeds
 * `discover_leader`, so the desktop reporting `"desktop"` is what makes it the top of the hierarchy.
 */
async function setupPair(options: {
  leaderKey: SymmetricKey | undefined;
  followerKey: SymmetricKey | undefined;
  follower?: FollowerName;
}) {
  init_sdk();

  const followerName = options.follower ?? "browser";
  const followerClient = FOLLOWERS[followerName];
  const [followerBackend, leaderBackend] = makeMockTransportPair(
    followerClient.source,
    "DesktopRenderer",
  );

  const leaderIpc = IpcClient.newWithSdkInMemorySessions(leaderBackend);
  const followerIpc = IpcClient.newWithSdkInMemorySessions(followerBackend);
  await leaderIpc.start();
  await followerIpc.start();

  const leaderDriver = makeDriver("desktop", options.leaderKey);
  const followerDriver = makeDriver(followerName, options.followerKey);

  const leader = new SharedUnlockPeer(leaderIpc, leaderDriver.driver);
  const follower = new SharedUnlockPeer(followerIpc, followerDriver.driver);

  // A peer sends nothing for a user until told which clients that user may be shared with: the
  // desktop leader serves the follower below it, the follower syncs up to the desktop.
  leader.set_destinations(USER_A, [followerClient.destination]);
  follower.set_destinations(USER_A, ["Desktop"]);

  const leaderAbort = new AbortController();
  const followerAbort = new AbortController();
  await leader.start(leaderAbort);

  // The peer only learns of an unlock through a device event, not the driver's key. Reported
  // before the follower starts, as with a desktop already unlocked when the CLI connects.
  if (options.leaderKey !== undefined) {
    await leader.handle_device_event({
      ManualUnlock: { user_id: USER_A, user_key: options.leaderKey },
    });
  }

  await follower.start(followerAbort);

  return {
    leader,
    follower,
    leaderDriver,
    followerDriver,
    cleanup: () => {
      leaderAbort.abort();
      followerAbort.abort();
    },
  };
}

/** Polls, because how quickly a sync lands depends on where in the tick it is reported. */
async function waitForKey(
  read: () => SymmetricKey | undefined,
  expected: SymmetricKey | undefined,
  timeoutMs = 20000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  const describe = (key: SymmetricKey | undefined) => (key === undefined ? "locked" : "unlocked");

  for (;;) {
    if (read() === expected) {
      return;
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `Timed out after ${timeoutMs}ms waiting for ${describe(expected)}; it is ${describe(read())}`,
      );
    }
    await delay(25);
  }
}

describe("shared unlock wasm bindings", () => {
  let cleanup: (() => void) | undefined;

  afterEach(async () => {
    cleanup?.();
    cleanup = undefined;
    await delay(100);
  });

  it("constructs and starts a peer over the generated bindings", async () => {
    const pair = await setupPair({ leaderKey: undefined, followerKey: undefined });
    cleanup = pair.cleanup;

    expect(pair.leader).toBeInstanceOf(SharedUnlockPeer);
    expect(pair.follower).toBeInstanceOf(SharedUnlockPeer);
  }, 30000);

  it("shares unlock from follower to leader", async () => {
    const pair = await setupPair({ leaderKey: undefined, followerKey: undefined });
    cleanup = pair.cleanup;

    await pair.follower.handle_device_event({
      ManualUnlock: { user_id: USER_A, user_key: USER_KEY },
    });

    await waitForKey(() => pair.leaderDriver.getUserKey(), USER_KEY);
  }, 30000);

  it("calls suppress_vault_timeout with a duration in milliseconds", async () => {
    const pair = await setupPair({ leaderKey: undefined, followerKey: undefined });
    cleanup = pair.cleanup;

    await delay(SYNC_INTERVAL_MS + 1000);

    expect(pair.followerDriver.suppressions.length).toBeGreaterThan(0);
    for (const suppression of pair.followerDriver.suppressions) {
      expect(typeof suppression).toBe("number");
      expect(suppression).toBeGreaterThan(0);
    }
  }, 30000);

  // No Swift or Kotlin counterpart: shared unlock is only exported to WASM.
  it("adopts the leader's unlock after logging out and back in", async () => {
    // 1. Unlock the leader; the follower adopts the unlock.
    const pair = await setupPair({ leaderKey: USER_KEY, followerKey: undefined });
    cleanup = pair.cleanup;
    await waitForKey(() => pair.followerDriver.getUserKey(), USER_KEY);

    // 2. Log out of the follower, and let it sync without the user.
    pair.followerDriver.logOut();
    await delay(SYNC_INTERVAL_MS + 1000);
    expect(pair.followerDriver.getUserKey()).toBeUndefined();

    // 3. Log in again. The follower adopts the unlock the leader still holds.
    pair.followerDriver.logIn();
    await waitForKey(() => pair.followerDriver.getUserKey(), USER_KEY);
  }, 30000);
});

describe("CLI shared unlock", () => {
  let cleanup: (() => void) | undefined;

  afterEach(async () => {
    cleanup?.();
    cleanup = undefined;
    await delay(100);
  });

  it(
    "is told an unlocked desktop is unlocked",
    async () => {
      const pair = await setupPair({
        follower: "cli",
        leaderKey: USER_KEY,
        followerKey: undefined,
      });
      cleanup = pair.cleanup;

      expect(await pair.followerDriver.nextPeerState()).toBe("Unlocked");
    },
    PEER_STATE_TIMEOUT_MS,
  );

  it(
    "is told a locked desktop is locked",
    async () => {
      const pair = await setupPair({
        follower: "cli",
        leaderKey: undefined,
        followerKey: undefined,
      });
      cleanup = pair.cleanup;

      expect(await pair.followerDriver.nextPeerState()).toBe("Locked");
    },
    PEER_STATE_TIMEOUT_MS,
  );
});
