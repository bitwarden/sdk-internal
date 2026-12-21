import {
  IncomingMessage,
  type IpcClientSubscription,
  IpcClient,
  IpcCommunicationBackend,
  init_sdk,
  OutgoingMessage,
} from "@bitwarden/sdk-internal";
import * as released from "@bitwarden/sdk-internal-main-1355";

/**
 * IPC between the current SDK and the released 0.2.0-main.1355 package, built from main before the
 * Noise session rework. Both packages load in one process and talk over an in-memory transport.
 *
 * No Swift or Kotlin counterpart: IPC is not exported to the UniFFI bindings.
 */

/** Bounds a receive, so a dropped message fails the test instead of hanging it. */
const RECEIVE_TIMEOUT_MS = 10_000;

type Subscription = Pick<IpcClientSubscription, "receive">;

function receive(subscription: Subscription): Promise<Pick<IncomingMessage, "payload" | "topic">> {
  return subscription.receive(AbortSignal.timeout(RECEIVE_TIMEOUT_MS));
}

/** Starts a current client as DesktopMain and a released client as DesktopRenderer, connected. */
async function connect() {
  init_sdk();
  released.init_sdk();

  let toReleased!: (m: released.IncomingMessage) => void;
  let toCurrent!: (m: IncomingMessage) => void;

  const currentBackend = new IpcCommunicationBackend({
    send: async (out) => {
      toReleased(
        new released.IncomingMessage(out.payload, out.destination, "DesktopMain", out.topic),
      );
    },
  });
  const releasedBackend = new released.IpcCommunicationBackend({
    send: async (out) => {
      toCurrent(new IncomingMessage(out.payload, out.destination, "DesktopRenderer", out.topic));
    },
  });
  toReleased = (m) => releasedBackend.receive(m);
  toCurrent = (m) => currentBackend.receive(m);

  const current = IpcClient.newWithSdkInMemorySessions(currentBackend);
  const old = released.IpcClient.newWithSdkInMemorySessions(releasedBackend);
  await current.start();
  await old.start();

  return {
    current,
    old,
    currentInbox: await current.subscribe(),
    releasedInbox: await old.subscribe(),
  };
}

describe("ipc with the released 0.2.0-main.1355 package", () => {
  it("exchanges messages when the current client handshakes", async () => {
    const { current, old, currentInbox, releasedInbox } = await connect();

    await current.send(new OutgoingMessage(new Uint8Array([1]), "DesktopRenderer", "ping"));
    const ping = await receive(releasedInbox);
    expect(Array.from(ping.payload)).toEqual([1]);
    expect(ping.topic).toBe("ping");

    await old.send(new released.OutgoingMessage(new Uint8Array([2]), "DesktopMain", "pong"));
    const pong = await receive(currentInbox);
    expect(Array.from(pong.payload)).toEqual([2]);
    expect(pong.topic).toBe("pong");
  });

  it("exchanges messages when the released client handshakes", async () => {
    const { current, old, currentInbox, releasedInbox } = await connect();

    await old.send(new released.OutgoingMessage(new Uint8Array([1]), "DesktopMain", "ping"));
    const ping = await receive(currentInbox);
    expect(Array.from(ping.payload)).toEqual([1]);
    expect(ping.topic).toBe("ping");

    await current.send(new OutgoingMessage(new Uint8Array([2]), "DesktopRenderer", "pong"));
    const pong = await receive(releasedInbox);
    expect(Array.from(pong.payload)).toEqual([2]);
    expect(pong.topic).toBe("pong");
  });
});
