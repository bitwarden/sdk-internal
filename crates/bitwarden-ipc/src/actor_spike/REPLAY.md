# How a model path becomes an `IpcClient` test

## The layers

1. **Crypto provider** (`crypto_provider/noise/`): one peer's Noise encryption as a state machine.
   The model checker (`tests/harness/session_model.rs`) runs two of them with fake keys and tries
   every order of events.
2. **Client core** (`client/core.rs`): the whole client without I/O. It holds one crypto provider
   per peer and decides routing, fragmentation, reassembly, RPC dispatch, broadcast order, and stop.
3. **Driver** (`client/driver.rs`): the public `IpcClient`. It owns the `CommunicationBackend`, the
   tasks, the channels, and the timers, and feeds the core.

## From a path to a test

A model path is a list of choices, for example:

```text
AppSends(A), WriteSucceeds(A), Receives(B), WriteSucceeds(B), Receives(A), ...
```

`tests/replay.rs` (with `tests/harness/session_replay.rs`) applies each choice to the model and does
the same thing to two real `IpcClient`s:

| Model choice       | What the test does to the clients                                    |
| ------------------ | -------------------------------------------------------------------- |
| `AppSends(A)`      | calls `IpcClient::send` on client A, in its own task                 |
| `WriteSucceeds(A)` | nothing: the network already gave A's write this outcome (see below) |
| `WriteFails(A)`    | the same, with a failed write that does not go out                   |
| `Receives(B)`      | the network hands the oldest frame on its way to B to client B       |
| `NetworkLoses(B)`  | the network drops that frame                                         |
| `TimerFires(A)`    | fires the timer that client A's session started last                 |
| `AppStops(A)`      | cancels client A's cancellation token                                |

The network (`tests/harness/replay_network.rs`) is a `CommunicationBackend`. A frame never moves by
itself: it waits in flight until the test delivers or drops it. The client writes to the backend as
soon as its session asks, so the network takes the outcome of each write from a script. The replay
builds the script from the path's write choices, in order, per client.

After each choice, the test waits until every task is idle. The tokio clock is paused, so a short
sleep returns only when nothing else can run.

At the end, the test compares the clients with the model's world:

- the result of every send (`Ok`, the error, or still waiting);
- the payloads each client's subscription got, in order;
- each client's session with the other client, field by field (state, keys, nonces, handshake
  number);
- the number of frames in flight in each direction.

The clients use the fake crypto with a byte encoding (`tests/harness/fake_crypto.rs`), so their keys
and tie-breaks are the model's. With real keys, the tie-break of a collision is random, and the
client could take a path the model did not.

Paths come from two places: four hand-picked ones (a round trip, a collision, a failed handshake
write, a lost handshake start), and every path of the model with all faults on, up to 8 choices,
that the clients can follow (35,079 paths). A path that the clients cannot follow is one in which a
peer does something while one of its writes is still pending: the client completes each write before
it handles the next event.

## What each layer proves

- **The model checker** proves that the session's rules keep their properties in every order of
  events: deliveries stay in order, keys agree, no send waits forever.
- **The replay** proves that the real client does what the model says, on the same paths. It goes
  through the public `IpcClient` trait, the core task and its channels, the receive task, the
  routing from a frame's source to the right session, the subscriptions, and a real
  `CommunicationBackend`. The model has none of these. A bug in any of them shows up as a difference
  in a send result, a delivery, or a session.
- **The crate's existing suites** (`behavior_tests.rs`, `broadcast_tests.rs`, included a second time
  in `tests/existing_client_tests.rs`) prove that the driver keeps the public behavior that
  `IpcClientImpl` has: RPC, broadcast, fragmentation, subscriptions, cancellation.

## What the replay does not cover

- Write orders that the client cannot produce (a write pending while the same client handles another
  event).
- Fragmentation and RPC: the fake crypto carries one byte per payload.
- Timing: the replay fires timers on demand, not after a duration.
