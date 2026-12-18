//! A `stateright` model: two peers that run [`step`] with [`AbstractCrypto`], a FIFO network per
//! direction, in-order backend writes, handshake timers, and a bounded number of sends.

use std::collections::VecDeque;

use stateright::{Model, Property};

use super::{
    crypto::AbstractCrypto,
    step::{Effect, Event, Frame, PeerState, SendError, SendId, Session, WriteTag, step},
};

type C = AbstractCrypto;

/// One peer: its session, its crypto, and what the shell around it holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Peer {
    pub(crate) state: PeerState<C>,
    pub(crate) crypto: AbstractCrypto,
    /// Writes the step function asked for that the backend has not completed, in order.
    pub(crate) outbox: VecDeque<(Frame<C>, WriteTag)>,
    /// The epoch of the armed handshake timer.
    pub(crate) timer: Option<u8>,
    /// How many sends the app issued.
    pub(crate) issued: u8,
    /// The result of each issued send, by send id. `None` while pending.
    pub(crate) results: Vec<Option<Result<(), SendError>>>,
    pub(crate) delivered: Vec<u8>,
    /// The app stopped the client: pending writes are cut and nothing runs any more.
    pub(crate) stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct World {
    pub(crate) peers: [Peer; 2],
    /// `net[i]` holds the frames on their way to peer `i`, in order.
    pub(crate) net: [VecDeque<Frame<C>>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Action {
    /// Peer `p`'s app sends its next payload.
    Send(usize),
    /// Peer `p`'s backend completes the oldest write: `true` puts the frame on the network,
    /// `false` fails it.
    Write(usize, bool),
    /// Peer `p` takes the oldest frame from the network.
    Receive(usize),
    /// Peer `p`'s handshake timer fires.
    Fire(usize),
    /// The network loses the oldest frame on its way to peer `p`.
    Lose(usize),
    /// Peer `p`'s backend puts the oldest write on the network but reports a failure.
    FailedButSent(usize),
    /// Peer `p`'s app stops the client. Writes not yet completed are cut.
    Stop(usize),
}

pub(crate) const A: usize = 0;
pub(crate) const B: usize = 1;

/// The payload of peer `p`'s send `id`: A sends 1, 2, …; B sends 11, 12, ….
pub(crate) fn payload(p: usize, id: SendId) -> u8 {
    (p as u8) * 10 + id + 1
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct IpcModel {
    pub(crate) sends: u8,
    pub(crate) timers: bool,
    pub(crate) write_faults: bool,
    /// A write can report a failure although the frame went out (breaks "all-or-nothing").
    pub(crate) ambiguous_writes: bool,
    pub(crate) lossy: bool,
    /// An app can stop its client at any time (CE15, CE16).
    pub(crate) stops: bool,
}

impl IpcModel {
    fn feed(&self, w: &mut World, p: usize, event: Event<C>) {
        let peer = &mut w.peers[p];
        for effect in step(&mut peer.crypto, &mut peer.state, event) {
            match effect {
                Effect::Write { frame, tag } => peer.outbox.push_back((frame, tag)),
                Effect::Deliver(plain) => peer.delivered.push(plain),
                Effect::Return { id, result } => {
                    let slot = &mut peer.results[id as usize];
                    assert!(slot.is_none(), "a send returned twice");
                    *slot = Some(result);
                }
                Effect::SetTimer(e) => peer.timer = Some(e),
                Effect::CancelTimer => peer.timer = None,
            }
        }
    }

    /// No frame in flight, no write pending, and no timer that can fire.
    pub(crate) fn quiescent(&self, w: &World) -> bool {
        [A, B].iter().all(|&p| {
            let peer = &w.peers[p];
            peer.stopped
                || (w.net[p].is_empty()
                    && peer.outbox.is_empty()
                    && (!self.timers || peer.timer.is_none()))
        })
    }
}

pub(crate) fn key(w: &World, p: usize) -> Option<u8> {
    match &w.peers[p].state.session {
        Session::Responding { transport, .. } | Session::Established { transport } => {
            Some(transport.hid)
        }
        _ => None,
    }
}

impl Model for IpcModel {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        let peer = |bit: u8| Peer {
            state: PeerState::default(),
            crypto: AbstractCrypto {
                peer_bit: bit,
                next: 0,
            },
            outbox: VecDeque::new(),
            timer: None,
            issued: 0,
            results: Vec::new(),
            delivered: Vec::new(),
            stopped: false,
        };
        vec![World {
            peers: [peer(0), peer(1)],
            net: [VecDeque::new(), VecDeque::new()],
        }]
    }

    fn actions(&self, w: &World, actions: &mut Vec<Action>) {
        for p in [A, B] {
            let peer = &w.peers[p];
            if peer.stopped {
                continue;
            }
            if self.stops {
                actions.push(Action::Stop(p));
            }
            if peer.issued < self.sends {
                actions.push(Action::Send(p));
            }
            if !peer.outbox.is_empty() {
                actions.push(Action::Write(p, true));
                if self.write_faults {
                    actions.push(Action::Write(p, false));
                }
                if self.ambiguous_writes {
                    actions.push(Action::FailedButSent(p));
                }
            }
            if !w.net[p].is_empty() {
                actions.push(Action::Receive(p));
                if self.lossy {
                    actions.push(Action::Lose(p));
                }
            }
            if self.timers && peer.timer.is_some() {
                actions.push(Action::Fire(p));
            }
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut w = last.clone();
        match action {
            Action::Send(p) => {
                let id = w.peers[p].issued;
                w.peers[p].issued += 1;
                w.peers[p].results.push(None);
                self.feed(
                    &mut w,
                    p,
                    Event::Send {
                        id,
                        plain: payload(p, id),
                    },
                );
            }
            Action::Write(p, ok) => {
                let (frame, tag) = w.peers[p].outbox.pop_front()?;
                if ok {
                    w.net[1 - p].push_back(frame);
                }
                self.feed(&mut w, p, Event::WriteDone { tag, ok });
            }
            Action::FailedButSent(p) => {
                let (frame, tag) = w.peers[p].outbox.pop_front()?;
                w.net[1 - p].push_back(frame);
                self.feed(&mut w, p, Event::WriteDone { tag, ok: false });
            }
            Action::Stop(p) => {
                // Cut writes never report a result; sends whose frame was cut stay pending.
                w.peers[p].outbox.clear();
                self.feed(&mut w, p, Event::Stop);
                w.peers[p].stopped = true;
                w.peers[p].timer = None;
            }
            Action::Receive(p) => {
                let frame = w.net[p].pop_front()?;
                self.feed(&mut w, p, Event::Frame(frame));
            }
            Action::Fire(p) => {
                let epoch = w.peers[p].timer.take()?;
                self.feed(&mut w, p, Event::TimerFired(epoch));
            }
            Action::Lose(p) => {
                w.net[p].pop_front()?;
            }
        }
        Some(w)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            // What a peer delivered is a subsequence, without duplicates, of what the other peer
            // sent, in send order.
            Property::always("delivered_ordered_subsequence", |_, w: &World| {
                [A, B].iter().all(|&p| {
                    let d = &w.peers[p].delivered;
                    let other = 1 - p;
                    d.iter()
                        .all(|&x| (payload(other, 0)..payload(other, 10)).contains(&x))
                        && d.windows(2).all(|pair| pair[0] < pair[1])
                })
            }),
            // At quiescence, every send that returned Ok was delivered.
            Property::always("ok_delivered_at_quiescence", |m: &IpcModel, w: &World| {
                !m.quiescent(w)
                    || [A, B].iter().all(|&p| {
                        w.peers[p].results.iter().enumerate().all(|(id, r)| {
                            *r != Some(Ok(()))
                                || w.peers[1 - p].delivered.contains(&payload(p, id as SendId))
                        })
                    })
            }),
            // At quiescence, two Established peers hold the same key.
            Property::always("keys_agree_at_quiescence", |m: &IpcModel, w: &World| {
                !m.quiescent(w)
                    || match (key(w, A), key(w, B)) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    }
            }),
            // At quiescence, both peers are Established or neither is.
            Property::always(
                "no_one_sided_session_at_quiescence",
                |m: &IpcModel, w: &World| {
                    !m.quiescent(w) || key(w, A).is_some() == key(w, B).is_some()
                },
            ),
            // At quiescence, every send has returned (no send waits for a handshake that nothing
            // can finish).
            Property::always("no_stuck_send_at_quiescence", |m: &IpcModel, w: &World| {
                !m.quiescent(w)
                    || w.peers
                        .iter()
                        .all(|p| p.results.iter().all(|r| r.is_some()))
            }),
            // Coverage: the model reaches the interesting states at all.
            Property::sometimes("both_deliver_everything", |m: &IpcModel, w: &World| {
                [A, B]
                    .iter()
                    .all(|&p| w.peers[p].delivered.len() == m.sends as usize)
            }),
            Property::sometimes("both_initiating", |_, w: &World| {
                w.peers
                    .iter()
                    .all(|p| matches!(p.state.session, Session::Initiating { .. }))
            }),
            Property::sometimes("collision_then_all_delivered", |m: &IpcModel, w: &World| {
                // Both peers used handshake ids, so both started a handshake.
                w.peers.iter().all(|p| p.crypto.next > 0)
                    && [A, B]
                        .iter()
                        .all(|&p| w.peers[p].delivered.len() == m.sends as usize)
            }),
        ]
    }
}

/// A one-line summary of a world, for counterexample traces.
pub(crate) fn summary(w: &World) -> String {
    fn frame(f: &Frame<C>) -> String {
        match f {
            Frame::HandshakeStart(h) => format!("Start{h}"),
            Frame::HandshakeFinish(h) => format!("Fin{h}"),
            Frame::Transport(c) => format!("T{}[k{}]", c.plain, c.hid),
            Frame::CryptoInvalidated => "CI".to_string(),
        }
    }
    let peer = |p: usize| {
        let pr = &w.peers[p];
        let s = match &pr.state.session {
            Session::Idle => "Idle".to_string(),
            Session::Initiating {
                initiator,
                pending,
                buffered,
                ..
            } => format!(
                "Init(h{initiator},q{:?},buf{:?})",
                pending.iter().map(|(_, x)| *x).collect::<Vec<_>>(),
                buffered.iter().map(|c| c.plain).collect::<Vec<_>>()
            ),
            Session::Responding { transport, pending } => format!(
                "Resp(k{},q{:?})",
                transport.hid,
                pending.iter().map(|(_, x)| *x).collect::<Vec<_>>()
            ),
            Session::Established { transport } => format!("Est(k{})", transport.hid),
        };
        let out: Vec<_> = pr.outbox.iter().map(|(f, _)| frame(f)).collect();
        let res: Vec<_> = pr
            .results
            .iter()
            .map(|r| match r {
                None => "..",
                Some(Ok(())) => "Ok",
                Some(Err(SendError::Timeout)) => "TO",
                Some(Err(SendError::WriteFailed)) => "WF",
                Some(Err(SendError::Reset)) => "RS",
                Some(Err(SendError::Stopped)) => "ST",
            })
            .collect();
        format!(
            "{} {s} out{out:?} res{res:?} dlv{:?}{}{}",
            ["A", "B"][p],
            pr.delivered,
            if pr.stopped { " STOPPED" } else { "" },
            if pr.timer.is_some() { " timer" } else { "" },
        )
    };
    let net = |p: usize| w.net[p].iter().map(frame).collect::<Vec<_>>();
    format!(
        "{} | {} | to A {:?} | to B {:?}",
        peer(A),
        peer(B),
        net(A),
        net(B)
    )
}

/// Breadth-first search for a shortest path to a state that violates `invariant`. `stateright`
/// keeps the last discovery it finds, not the first, so its traces are not shortest.
pub(crate) fn shortest_violation(
    model: &IpcModel,
    invariant: fn(&IpcModel, &World) -> bool,
) -> Option<Vec<(Action, World)>> {
    use std::collections::HashMap;
    let init = model.init_states().remove(0);
    let mut parent: HashMap<World, Option<(Action, World)>> = HashMap::new();
    parent.insert(init.clone(), None);
    let mut queue = VecDeque::from([init]);
    let mut actions = Vec::new();
    while let Some(w) = queue.pop_front() {
        if !invariant(model, &w) {
            let mut path = Vec::new();
            let mut cur = w;
            while let Some(Some((a, prev))) = parent.get(&cur).cloned() {
                path.push((a, cur));
                cur = prev;
            }
            path.reverse();
            return Some(path);
        }
        model.actions(&w, &mut actions);
        for a in actions.drain(..) {
            if let Some(next) = model.next_state(&w, a)
                && !parent.contains_key(&next)
            {
                parent.insert(next.clone(), Some((a, w.clone())));
                queue.push_back(next);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use stateright::{Checker, Model};

    use super::*;

    /// Runs BFS and prints, per property, whether it holds and the shortest counterexample.
    fn check(model: IpcModel) -> Vec<(&'static str, bool)> {
        let start = Instant::now();
        let checker = model.checker().spawn_bfs().join();
        let elapsed = start.elapsed();
        println!(
            "{model:?}: {} unique states, {} total, max depth {}, {:?}",
            checker.unique_state_count(),
            checker.state_count(),
            checker.max_depth(),
            elapsed
        );
        let mut out = Vec::new();
        for property in model.properties() {
            let found = checker.discovery(property.name);
            let is_always = matches!(property.expectation, stateright::Expectation::Always);
            let holds = if is_always {
                found.is_none()
            } else {
                found.is_some()
            };
            println!("  {}: {}", property.name, if holds { "ok" } else { "FAIL" });
            if is_always
                && found.is_some()
                && let Property {
                    condition: invariant,
                    ..
                } = property
                && let Some(path) = shortest_violation(&model, invariant)
            {
                println!("    shortest: {} steps", path.len());
                for (i, (a, w)) in path.iter().enumerate() {
                    println!("    {:>2}. {:<16} {}", i + 1, format!("{a:?}"), summary(w));
                }
            }
            out.push((property.name, holds));
        }
        out
    }

    fn holds(results: &[(&str, bool)], name: &str) -> bool {
        results
            .iter()
            .find(|(n, _)| *n == name)
            .expect("property")
            .1
    }

    const BASE: IpcModel = IpcModel {
        sends: 2,
        timers: false,
        write_faults: false,
        ambiguous_writes: false,
        lossy: false,
        stops: false,
    };

    #[test]
    fn base_no_faults_no_timers() {
        let r = check(BASE);
        assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
    }

    #[test]
    fn base_three_sends() {
        let r = check(IpcModel { sends: 3, ..BASE });
        assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
    }

    #[test]
    fn with_timers() {
        let r = check(IpcModel {
            timers: true,
            ..BASE
        });
        assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
    }

    #[test]
    fn with_timers_and_write_faults() {
        let r = check(IpcModel {
            timers: true,
            write_faults: true,
            ..BASE
        });
        assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
    }

    #[test]
    fn with_timers_and_write_faults_three_sends() {
        let r = check(IpcModel {
            sends: 3,
            timers: true,
            write_faults: true,
            ..BASE
        });
        assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
    }

    /// Writes that report a failure although the frame went out. Expected to break invariants:
    /// documents why the backend contract must state all-or-nothing writes.
    #[test]
    fn ambiguous_writes() {
        let r = check(IpcModel {
            timers: true,
            ambiguous_writes: true,
            ..BASE
        });
        assert!(holds(&r, "delivered_ordered_subsequence"), "{r:?}");
    }

    /// Apps stop their clients at any time, cutting pending writes (CE15, CE16). Sends pending
    /// at a stop never return, and a stopped peer keeps its session, so only the key agreement
    /// invariant is meaningful.
    #[test]
    fn with_stops() {
        let r = check(IpcModel {
            timers: true,
            stops: true,
            ..BASE
        });
        assert!(holds(&r, "keys_agree_at_quiescence"), "{r:?}");
    }

    /// A lossy network. Expected to break the delivery and one-sided invariants: there are no
    /// acknowledgements, so a write that returned Ok says nothing about delivery.
    #[test]
    fn lossy_network() {
        let r = check(IpcModel {
            timers: true,
            lossy: true,
            ..BASE
        });
        assert!(holds(&r, "delivered_ordered_subsequence"), "{r:?}");
    }
}
