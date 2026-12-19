# How a model path becomes an `IpcClient` test

## The layers

1. **Crypto provider** (`crypto_provider/`): one peer's encryption as a state machine, behind the
   `CryptoProvider` trait. Noise and no encryption implement it.
2. **Client core** (`client/core.rs`): the whole client without I/O. It holds one crypto provider
   per peer and decides routing, fragmentation, reassembly, RPC dispatch, broadcast order, and stop.
3. **Driver** (`client/driver.rs`): the public `IpcClient`. It owns the `CommunicationBackend`, the
   tasks, the channels, and the timers, and feeds the core.

The model (`tests/harness/model.rs`) runs two real client cores, with real crypto providers. It owns
only the environment: the network, the faults, which timer fires, and each app's script of API
calls.

## From a path to a test

A model path is a list of choices, for example:

```text
ApiCall(A), WriteCompletes(A), Receives(B), WriteCompletes(B), Receives(A), ...
```

`tests/harness/replay.rs` applies each choice to the model and does the same thing to two real
clients. One function, `apply_to_clients`, holds the whole map:

| Model choice                               | What the test does to the real clients                     |
| ------------------------------------------ | ---------------------------------------------------------- |
| `ApiCall`, a `Send` or a `Request`         | `IpcClient::send`, in its own task                         |
| `ApiCall`, a `Broadcast`                   | `IpcClient::broadcast`, in its own task                    |
| `ApiCall`, a `Start`                       | `IpcClient::start`, then `IpcClient::subscribe`            |
| `ApiCall`, a `Stop`; `Halts`               | cancels the client's cancellation token                    |
| `WriteCompletes`, `WriteFails`, ...        | nothing: the network gave the write its outcome            |
| `Receives`                                 | the network hands the oldest frame to the client           |
| `NetworkLoses`                             | the network drops the oldest frame                         |
| `CryptoTimerFires`, `ReassemblyTimerFires` | `CoreIpcClient::fire_timer` with the model's timer id      |
| `HandlerResponds`                          | nothing: the client ran its registered RPC handler at once |

The network (`tests/harness/replay_network.rs`) is a `CommunicationBackend`. A frame never moves by
itself: it waits in flight until the test delivers or drops it. The client writes to the backend as
soon as its core asks, so the network takes the outcome of each write from a script. The replay
builds the script from the path's write choices, in order, per client.

After each choice, the test waits until every task is idle. The tokio clock is paused, so a short
sleep returns only when nothing else can run.

At the end, the test compares the clients with the model's world:

- the result of every API call (`Ok`, the error, or still waiting);
- the messages each client's subscriptions got, in order;
- each client's whole core, field by field;
- the number of frames in flight in each direction;
- the rules of `tests/properties.rs` that need only what the test can see: their results on the
  clients equal their results on the model.

The Noise providers use fake keys with a byte encoding (`tests/harness/fake_crypto.rs`), so their
keys and tie-breaks are the model's. With real keys, the tie-break of a collision is random, and the
client could take a path the model did not.

Paths come from two places: four hand-picked ones (a round trip, a collision, a failed handshake
write, a lost handshake start), and every path that the clients can follow, up to a small depth, of
two configurations: Noise with every fault (58,494 paths), and every kind of API call without
encryption (12,876 paths). A path that the clients cannot follow is one in which a client does
something while one of its writes is still pending: the client completes each write before it
handles the next event.

## What each layer proves

- **The model checker** proves that the client core and the crypto providers keep the rules in every
  order of events: deliveries stay in order, keys agree, no call waits forever, and so on. It runs
  the real core, so a bug in the core shows up as a broken rule.
- **The replay** proves that the driver does what the model says, on the same paths. The model and
  the clients run the same core, so the replay checks what lies around it: the public `IpcClient`
  trait, the core task and its channels, the receive task, the subscriptions, the RPC handler, the
  timers, and a real `CommunicationBackend`. A bug in any of them shows up as a difference in a call
  result, a delivery, the core's state, or a rule.
- **The crate's existing suites** (`behavior_tests.rs`, `broadcast_tests.rs`, included a second time
  in `tests/existing_client_tests.rs`) prove that the driver keeps the public behavior that
  `IpcClientImpl` has: RPC, broadcast resolution, fragmentation, subscriptions, cancellation.

## What the replay does not cover

- Write orders that the client cannot produce (a write pending while the same client handles another
  event).
- Fragmentation and RPC with Noise: the fake keys carry one byte per payload.
- Timing: the replay fires timers on demand, not after a duration.
