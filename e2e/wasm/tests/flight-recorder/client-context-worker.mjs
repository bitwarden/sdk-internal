// One client context with its own SDK instance, driven by `ClientContext` in the parent thread.
// The parent delivers IPC messages and assigns each one's `Source`.
import { parentPort, workerData } from "node:worker_threads";

// Node loads this file itself, not vitest, so importing the SDK by its usual name would always get
// the GPL build, even in a commercial run. The parent passes the name of the package to load.
const {
  FlightRecorderClient,
  IncomingMessage,
  IpcClient,
  IpcCommunicationBackend,
  LogLevel,
  ManagedSettingsClient,
  PasswordManagerClient,
  enableFlightRecorderCollection,
  enableFlightRecorderForwarding,
  init_sdk,
  ipcRegisterDiscoverHandler,
} = await import(workerData.sdkPackage);

// Fail the worker if it loaded the other build. Mirrors `assertSdkVersionMatches` in
// `sdk-license.ts`, which plain Node cannot import.
const version = new PasswordManagerClient(
  { get_access_token: async () => undefined },
  undefined,
  new ManagedSettingsClient(),
).version();
const loadedLicense = version.startsWith("COMMERCIAL-") ? "commercial" : "gpl";
if (loadedLicense !== workerData.sdkLicense) {
  throw new Error(
    `the worker was asked for the ${workerData.sdkLicense} SDK build, but ${workerData.sdkPackage} is the ${loadedLicense} build (version ${JSON.stringify(version)})`,
  );
}

init_sdk(LogLevel.Error);

const backend = new IpcCommunicationBackend({
  send: async (out) => {
    parentPort.postMessage({
      kind: "ipc",
      payload: out.payload,
      destination: out.destination,
      topic: out.topic,
    });
  },
});
const client = IpcClient.newWithSdkInMemorySessions(backend);
const recorder = new FlightRecorderClient();

const commands = {
  start: () => client.start(),
  registerDiscoverHandler: () => ipcRegisterDiscoverHandler(client, { version: "e2e" }),
  enableCollection: ({ role }) => enableFlightRecorderCollection(client, role),
  enableForwarding: ({ destination }) => enableFlightRecorderForwarding(client, destination),
  log: ({ message }) => recorder.write(Date.now(), LogLevel.Info, "e2e", message),
  read: async ({ abortAfterMs }) => {
    const signal = abortAfterMs === undefined ? undefined : AbortSignal.timeout(abortAfterMs);
    const events = await recorder.read(signal);
    return events.map(({ message, process }) => ({ message, process }));
  },
};

parentPort.on("message", async (msg) => {
  if (msg.kind === "ipc") {
    backend.receive(new IncomingMessage(msg.payload, msg.destination, msg.source, msg.topic));
    return;
  }
  try {
    const result = await commands[msg.cmd](msg);
    parentPort.postMessage({ kind: "reply", id: msg.id, result });
  } catch (error) {
    parentPort.postMessage({ kind: "reply", id: msg.id, error: String(error) });
  }
});
