//! The runtime of the relay over tokio: one task owns the node, and each
//! connection is a task that moves capsules between its socket and that
//! task. The node stays a plain state machine, thus this file holds the
//! clock, the random source, and the sockets, and no protocol rule.

use crate::clock::unix_now;
use std::{
    cell::Cell,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    future::Future,
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot},
};
use tokio_rustls::TlsAcceptor;
use umbra_core::{
    abuse::POW_CHALLENGE_PERIOD,
    directory::{
        receipt::{ReceiptQuery, RECEIPT_QUERY_LEN},
        root::DirectoryKeySet,
        stat::{StatQuery, STAT_QUERY_LEN},
    },
    group::backoff::exponential,
};
use umbra_crypto::{
    rand_core::{TryCryptoRng, TryRng},
    secret::Secret,
};
use umbra_transport::{
    https, native,
    ndr::{self, NdrRoute},
    Dial,
};
use umbra_transport::{upgrade, websocket};
use umbra_wire::ndr::NdrResponse;

use crate::{
    circuits::{CircuitKey, LinkId},
    node::{
        clock_ms, Backlog, Output, QueryAnswer, RelayNode, DEPOSITS_PER_MINUTE, LINK_OPEN_TIMEOUT,
    },
    placement::Placement,
    service::queue::NdrPush,
    store::RelayStore,
};

/// The mean of the pacing clock of a circuit, in milliseconds (Part 3
/// §3.9).
pub const PACING_MEAN_MS: u64 = 1_000;
/// The period of the housekeeping sweep, in seconds.
pub const SWEEP_PERIOD: u64 = 60;
/// The largest capsule: a `B3` cell with its frame and its header.
pub const MAX_CAPSULE: usize = 32_768 + 12 + 6;

/// The entropy of the operating system. A relay that cannot draw a random
/// value stops, because each identifier and each key of a circuit needs
/// one.
pub struct OsRng;

impl TryRng for OsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        if getrandom::fill(dst).is_err() {
            std::process::abort();
        }
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

/// The bytes above the bound of a link that wait for the capsules that the
/// node does not count before it makes them. Those capsules are the end of
/// a circuit, a receipt, and a hello. A cell takes none of the bytes, thus
/// the capsule that tells a neighbor of a circuit that a full link lost
/// finds room (`NET-349`).
const BACKLOG_SLACK: usize = 256 << 10;

/// The sending half of one link, and the bytes that wait in it. The bound
/// is in bytes, thus no link holds more of the memory of the relay than its
/// bound. The node reads the count before it frames a cell, and a link at
/// its bound loses the circuit of that cell (`NET-349`). A peer that reads
/// nothing ends its link at `LINK_WRITE_TIMEOUT`.
pub struct LinkWriter {
    sender: mpsc::UnboundedSender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    limit: usize,
}

/// The count of the backlog of each link. The node owns it, and the node
/// task alone changes and reads it, thus it takes no lock.
#[derive(Default)]
struct Gauges {
    links: BTreeMap<LinkId, Gauge>,
    /// The last sum of the client links, with its time (`NET-377`).
    total: Cell<Option<(std::time::Instant, usize)>>,
}

/// The bytes that wait on one link, and its bound.
type Gauge = (Arc<AtomicUsize>, usize);

/// The age of a sum of the backlogs that the node can still use. A sum for
/// each cell costs a scan of each link. A link of 1 Gbit/s writes about
/// 625 KB in this time, thus the sum stays near the bytes that wait.
const TOTAL_AGE: Duration = Duration::from_millis(5);

impl Backlog for Gauges {
    fn of(&self, link: LinkId) -> Option<(usize, usize)> {
        let (queued, limit) = self.links.get(&link)?;
        Some((queued.load(Ordering::Relaxed), *limit))
    }

    fn total(&self, counted: &mut dyn FnMut(LinkId) -> bool) -> Option<usize> {
        let now = std::time::Instant::now();

        if let Some((at, bytes)) = self.total.get() {
            if now.duration_since(at) < TOTAL_AGE {
                return Some(bytes);
            }
        }

        let bytes = self
            .links
            .iter()
            .filter(|(link, _)| counted(**link))
            .map(|(_, (queued, _))| queued.load(Ordering::Relaxed))
            .fold(0usize, usize::saturating_add);
        self.total.set(Some((now, bytes)));
        Some(bytes)
    }

    fn insert_link(&mut self, link: LinkId, queued: Arc<AtomicUsize>, limit: usize) {
        self.links.insert(link, (queued, limit));
    }

    fn remove_link(&mut self, link: LinkId) {
        self.links.remove(&link);
    }
}

/// Gives the count of the backlog of `link` to the node (`NET-349`).
fn count_link(node: &mut RelayNode, link: LinkId, writer: &LinkWriter) {
    if let Some(backlog) = node.backlog_mut() {
        backlog.insert_link(link, writer.queued.clone(), writer.limit);
    }
}

/// Ends the count of the backlog of `link` in the node.
fn uncount_link(node: &mut RelayNode, link: LinkId) {
    if let Some(backlog) = node.backlog_mut() {
        backlog.remove_link(link);
    }
}

impl LinkWriter {
    /// A link that holds at most `limit` bytes, with the receiving half and
    /// the count that the writing task lowers after each write.
    fn new(limit: usize) -> (Self, mpsc::UnboundedReceiver<Vec<u8>>, Arc<AtomicUsize>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        (
            LinkWriter {
                sender,
                queued: Arc::clone(&queued),
                limit,
            },
            receiver,
            queued,
        )
    }

    /// Queues one capsule. False when the link holds its bound and the
    /// slack above it, or when its connection ended.
    fn queue(&self, capsule: Vec<u8>) -> bool {
        let len = capsule.len();

        // The count rises before the send, thus the writing task never
        // lowers it below zero.
        let held = self.queued.fetch_add(len, Ordering::Relaxed);
        let bound = self.limit.saturating_add(BACKLOG_SLACK);

        if held.saturating_add(len) > bound || self.sender.send(capsule).is_err() {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return false;
        }

        true
    }
}

/// What a connection task and the dialer tell the node task.
pub enum Input {
    /// A connection opened. The node task writes its capsules to `writer`.
    Opened {
        /// The link.
        link: LinkId,
        /// The capsules to write.
        writer: LinkWriter,
        /// The address of the peer, cut as the caps of one address cut it,
        /// or none for a stream with no address. The node counts the
        /// circuits of one address together (`NET-331`).
        source: Option<[u8; 16]>,
    },
    /// The dialer reached a relay of the next layer.
    Dialed {
        /// The link.
        link: LinkId,
        /// The relay.
        relay_id: [u8; 32],
        /// The capsules to write.
        writer: LinkWriter,
    },
    /// One capsule arrived.
    Capsule {
        /// The link.
        link: LinkId,
        /// The capsule bytes.
        bytes: Vec<u8>,
    },
    /// The connection closed.
    Closed {
        /// The link.
        link: LinkId,
    },
    /// The key of the cross-relay issuer of one epoch, from the log.
    IssuerKey {
        /// The epoch.
        epoch: u32,
        /// The key.
        key: Box<umbra_crypto::rsabssa::PublicKey2048>,
    },
    /// The NDR answered `gone` for a handle of a push of this relay.
    NdrGone {
        /// The handle.
        handle: [u8; 16],
    },
    /// A receipt query of an authority that verified (Part 10 `REL-179`).
    ReceiptQuery {
        /// The query.
        query: ReceiptQuery,
        /// The encoded `ReceiptAnswer`, or why the node gave none.
        reply: oneshot::Sender<QueryAnswer<Vec<u8>>>,
    },
    /// A query of an aggregator that verified (Part 10 `REL-192`).
    StatQuery {
        /// The query.
        query: StatQuery,
        /// The encoded `StatAnswer`, or why the node gave none.
        reply: oneshot::Sender<QueryAnswer<Vec<u8>>>,
    },
    /// The dial of a relay of the next layer opened no link (`NET-319`).
    DialFailed {
        /// The relay.
        relay_id: [u8; 32],
    },
    /// A newer manifest that verified places this relay (`NET-167`).
    Placed(Box<Placed>),
}

/// What a newer relay set gives the node of a relay that runs.
pub struct Placed {
    /// The layer of this relay in that set.
    pub layer: u8,
    /// The relays of the next layer (`NET-167`).
    pub next_layer: BTreeSet<[u8; 32]>,
    /// The relays of the layer before (`REL-174`).
    pub previous_layer: BTreeSet<[u8; 32]>,
    /// The static key of each queue relay (`WIR-526`).
    pub queue_relays: BTreeMap<[u8; 32], [u8; 32]>,
    /// The identity key of each relay (`ABU-103`, `REL-174`).
    pub identities: BTreeMap<[u8; 32], Vec<u8>>,
    /// The carriers of the manifest (`ABU-102`).
    pub carriers: Vec<[u8; 32]>,
    /// The key set and the revoked list of the root (`REL-066`).
    pub measurer_trust: umbra_core::directory::measure::MeasurerTrust,
    /// The layer and the static key of each relay of a later layer, for
    /// the loop chains of this relay (`NET-363`).
    pub loop_relays: BTreeMap<[u8; 32], (u8, [u8; 32])>,
}

impl Placed {
    /// What the node takes of a place.
    pub fn of(placement: &Placement) -> Self {
        Placed {
            layer: placement.layer,
            next_layer: placement.next.keys().copied().collect(),
            previous_layer: placement.previous.clone(),
            queue_relays: placement
                .queue_relays
                .iter()
                .map(|(relay_id, (_, key))| (*relay_id, *key))
                .collect(),
            identities: placement.identities.clone(),
            carriers: placement.carriers.keys().copied().collect(),
            measurer_trust: placement.measurer_trust.clone(),
            loop_relays: placement.chain_keys.clone(),
        }
    }
}

/// What the node task asks of the process around it.
pub enum Request {
    /// Dial a relay of the next layer.
    Dial([u8; 32]),
    /// Send one capsule to another relay: a chunk copy or a deposit.
    Push {
        /// The relay that takes the copy.
        relay_id: [u8; 32],
        /// One `UMBRA_REPLICA` capsule.
        capsule: Vec<u8>,
    },
    /// Send one `NPUSH` to the NDR.
    NdrPush(NdrPush),
    /// The newest challenge of each relay moved, for the carrier to serve
    /// (`ABU-104`).
    Challenges(Vec<u8>),
}

/// The connections that serve a session under the identifier of an
/// earlier connection (`WIR-241`). The node keeps the state of a session
/// under the identifier of its first connection. A connection that resumes
/// the session takes that identifier here, and its own one names nothing
/// in the node.
#[derive(Default)]
struct Adopted {
    /// The connections that sent an `Opened` and no `Closed` yet.
    open: BTreeSet<LinkId>,
    /// The identifier in the node of each connection that resumed.
    names: BTreeMap<LinkId, LinkId>,
    /// The connection that serves each identifier that a resume took.
    serves: BTreeMap<LinkId, LinkId>,
    /// The connections that a resume replaced and that did not close yet.
    /// What they still send names no link (`WIR-242`).
    replaced: BTreeSet<LinkId>,
}

impl Adopted {
    /// The identifier in the node of what `connection` sent, or none for
    /// a connection that a resume replaced.
    fn name_of(&self, connection: LinkId) -> Option<LinkId> {
        if self.replaced.contains(&connection) {
            return None;
        }

        Some(self.names.get(&connection).copied().unwrap_or(connection))
    }

    /// `connection` closed. The result is its identifier in the node, or
    /// none for a connection that a resume replaced.
    fn closed(&mut self, connection: LinkId) -> Option<LinkId> {
        self.open.remove(&connection);

        if self.replaced.remove(&connection) {
            return None;
        }

        match self.names.remove(&connection) {
            Some(name) => {
                self.serves.remove(&name);
                Some(name)
            }
            None => Some(connection),
        }
    }

    /// `connection` serves the identifier `name` from now on. The
    /// connection that served it before sends nothing more to the node.
    fn adopt(&mut self, connection: LinkId, name: LinkId) {
        let before = self.serves.get(&name).copied().unwrap_or(name);
        if before != connection && self.open.contains(&before) {
            self.names.remove(&before);
            self.replaced.insert(before);
        }

        self.names.insert(connection, name);
        self.serves.insert(name, connection);
    }
}

/// The inputs that one commit of the store serves at most (`NET-298`). The
/// node task takes each input that waits after the first one, up to this
/// count, and commits their changes together. Before this, each input took
/// its own commit and its own sync of the disk. A party that sent a `SEND`
/// or an `ACK` in each forward cell then held the node task in the syncs,
/// and each other circuit of the relay waited.
const INPUTS_PER_COMMIT: usize = 64;

/// The links of the node task: the writer of each one, and the connections
/// that a resume moved. The node holds the count of each backlog.
#[derive(Default)]
struct Links {
    writers: BTreeMap<LinkId, LinkWriter>,
    adopted: Adopted,
}

/// Gives one input to the node and gives its outputs, or none when the
/// relay stops.
fn take_input(
    node: &mut RelayNode,
    links: &mut Links,
    input: Input,
    rng: &mut OsRng,
) -> Option<Vec<Output>> {
    let outputs = match input {
        Input::Opened {
            link,
            writer,
            source,
        } => {
            links.adopted.open.insert(link);
            count_link(node, link, &writer);
            links.writers.insert(link, writer);
            node.opened(link, unix_now());
            if let Some(source) = source {
                node.set_source(link, source);
            }
            Vec::new()
        }
        Input::DialFailed { relay_id } => {
            node.dial_failed(relay_id, unix_now());
            Vec::new()
        }
        Input::Placed(placed) => {
            // A relay takes its layer at its start. A set that moves it ends
            // this run, and the supervisor starts the next one in the new
            // layer.
            if placed.layer != node.layer() {
                eprintln!("the relay set gives this relay another layer, and the relay stops");
                return None;
            }

            let placed = *placed;
            node.set_next_layer(placed.next_layer);
            node.set_previous_layer(placed.previous_layer);
            node.set_queue_relays(placed.queue_relays);
            node.set_relay_identities(placed.identities);
            node.set_carriers(placed.carriers);
            node.set_measurer_trust(placed.measurer_trust);
            node.set_loop_relays(&placed.loop_relays);

            // REL-174: the link of a relay that left the layer before closes.
            node.close_strangers(unix_now())
        }
        Input::Dialed {
            link,
            relay_id,
            writer,
        } => {
            // A link whose random source fails gets no session. A session
            // under a secret of zero bytes would be open to each party.
            let mut session_id = [0u8; 8];
            let mut secret = Secret::<32>::zeroed();
            let is_drawn = rng.try_fill_bytes(&mut session_id).is_ok()
                && rng.try_fill_bytes(secret.expose_mut()).is_ok();

            if !is_drawn {
                eprintln!("relay: the random source gave no session secret, and the link closes");
                drop(writer);
                node.dial_failed(relay_id, unix_now());
                return Some(Vec::new());
            }

            count_link(node, link, &writer);
            links.writers.insert(link, writer);

            node.dialed(link, relay_id, session_id, secret, unix_now(), rng)
        }
        // NET-331, NET-332: a link that the node closed has no writer, and its
        // connection reads on until its last write ends. The node forgot the
        // budgets of that link, thus a capsule of it must not open it again.
        Input::Capsule { link, bytes } => {
            let name = links.adopted.name_of(link);
            match name.filter(|name| links.writers.contains_key(name)) {
                Some(link) => node.on_capsule(link, &bytes, unix_now(), rng),
                None => Vec::new(),
            }
        }
        Input::Closed { link } => match links.adopted.closed(link) {
            Some(link) => {
                links.writers.remove(&link);
                uncount_link(node, link);
                node.link_closed(link, unix_now())
            }
            None => Vec::new(),
        },
        Input::NdrGone { handle } => {
            node.ndr_gone(&handle);
            Vec::new()
        }
        Input::IssuerKey { epoch, key } => {
            node.set_issuer_key(epoch, *key);
            Vec::new()
        }
        Input::ReceiptQuery { query, reply } => {
            match node.receipt_answer(&query, unix_now()) {
                // An answer that does not encode gives no reply, and the
                // connection answers 503 (`REL-179`).
                QueryAnswer::Given(answer) => {
                    if let Ok(body) = answer.encode() {
                        let _ = reply.send(QueryAnswer::Given(body));
                    }
                }
                QueryAnswer::Above => {
                    let _ = reply.send(QueryAnswer::Above);
                }
                QueryAnswer::Elsewhere => {
                    let _ = reply.send(QueryAnswer::Elsewhere);
                }
                QueryAnswer::Fault => {
                    let _ = reply.send(QueryAnswer::Fault);
                }
            }
            Vec::new()
        }
        Input::StatQuery { query, reply } => {
            let answer = match node.stat_answer(&query, unix_now()) {
                QueryAnswer::Given(answer) => QueryAnswer::Given(answer.encode().to_vec()),
                QueryAnswer::Above => QueryAnswer::Above,
                QueryAnswer::Elsewhere => QueryAnswer::Elsewhere,
                QueryAnswer::Fault => QueryAnswer::Fault,
            };
            let _ = reply.send(answer);
            Vec::new()
        }
    };
    Some(outputs)
}

/// Whether `outputs` change what the next input of a connection means: they
/// move a session to another connection (`WIR-241`), or they close a link
/// whose connection still reads. Such outputs end a group of inputs. The
/// close of a connection that ended already has no writer here, and it ends
/// no group.
fn ends_group(outputs: &[Output], links: &Links) -> bool {
    outputs.iter().any(|output| match output {
        Output::Adopt { .. } => true,
        Output::Close { link } => links.writers.contains_key(link),
        _ => false,
    })
}

/// Hands each output of the node to its link or to the process around it,
/// in their order.
fn send_outputs(
    outputs: Vec<Output>,
    node: &mut RelayNode,
    links: &mut Links,
    requests: &mpsc::UnboundedSender<Request>,
) {
    for output in outputs {
        match output {
            Output::Send { link, capsule } => {
                // NET-349: the node framed no cell for a link at its bound.
                // A capsule that finds no room here is thus one above the
                // slack of a peer that reads nothing. It goes nowhere, and
                // the link ends at its write timeout: a full backlog never
                // closes a link that circuits share.
                if let Some(writer) = links.writers.get(&link) {
                    let _ = writer.queue(capsule);
                }
            }
            Output::Close { link } => {
                links.writers.remove(&link);
                uncount_link(node, link);
            }
            // WIR-241, WIR-242: the writer of the new connection takes the
            // place of the old one, which closes when it drops.
            Output::Adopt { link, as_link } => {
                links.adopted.adopt(link, as_link);
                uncount_link(node, link);
                if let Some(writer) = links.writers.remove(&link) {
                    count_link(node, as_link, &writer);
                    links.writers.insert(as_link, writer);
                }
            }
            Output::Dial { relay_id } => {
                let _ = requests.send(Request::Dial(relay_id));
            }
            Output::Push { relay_id, capsule } => {
                let _ = requests.send(Request::Push { relay_id, capsule });
            }
            Output::NdrPush(push) => {
                let _ = requests.send(Request::NdrPush(push));
            }
        }
    }
}

/// The time `wait` after `at`. A sum above the range of the clock gives
/// `at`, thus a wait with no sense ends at once and stops no task.
fn later(at: tokio::time::Instant, wait: Duration) -> tokio::time::Instant {
    at.checked_add(wait).unwrap_or(at)
}

/// Runs the node until each sender of `inputs` closes, or until the store
/// fails. `store` takes the changes of each call of the node before an
/// output of that call leaves (`NET-298`). A relay that cannot write stops,
/// because it can acknowledge nothing.
pub async fn run_node(
    mut node: RelayNode,
    mut inputs: mpsc::Receiver<Input>,
    requests: mpsc::UnboundedSender<Request>,
    pacing_mean_ms: u64,
    mut store: Box<dyn RelayStore>,
) {
    let mut rng = OsRng;
    let mut links = Links::default();

    // NET-349: the node reads the backlog of a link before it frames a cell.
    node.set_backlog(Box::new(Gauges::default()));

    // NET-320, NET-332: a step of the wall clock ends no circuit early and
    // holds no build back.
    node.use_monotonic_clock();

    // NET-035, NET-036: the next tick of each paced circuit, and the same
    // ticks in their order. A tick reads the circuits that are due alone.
    // An entry of the heap whose time the map no longer holds is stale.
    let mut next_tick: BTreeMap<CircuitKey, tokio::time::Instant> = BTreeMap::new();
    let mut ticks: BinaryHeap<Reverse<(tokio::time::Instant, CircuitKey)>> = BinaryHeap::new();

    let draw_wait = move |rng: &mut OsRng| {
        let mut draw = [0u8; 4];
        // A generator that fails gives the mean. A draw of zeros would
        // give one fixed wait that an observer can learn.
        if rng.try_fill_bytes(&mut draw).is_err() {
            return Duration::from_millis(pacing_mean_ms.max(1));
        }
        let wait = exponential(pacing_mean_ms, u32::from_le_bytes(draw));
        Duration::from_millis(wait.max(1))
    };

    let mut clock =
        tokio::time::interval(Duration::from_millis((pacing_mean_ms / 20).clamp(1, 50)));

    // The periods run on a clock that never steps back, thus a change of the
    // wall clock holds no sweep and no push back.
    let mut last_sweep = tokio::time::Instant::now();
    let mut last_push_tick = last_sweep;

    // ABU-057: the first challenge at the start, and a new one at each
    // period.
    let mut last_challenge: Option<tokio::time::Instant> = None;

    loop {
        let mut stops = false;
        let mut outputs = tokio::select! {
            input = inputs.recv() => match input {
                None => return,
                Some(input) => match take_input(&mut node, &mut links, input, &mut rng) {
                    Some(outputs) => outputs,
                    None => {
                        stops = true;
                        Vec::new()
                    }
                },
            },
            _ = clock.tick() => {
                let now = unix_now();
                let instant = tokio::time::Instant::now();
                let mut outputs = Vec::new();

                // NET-035, NET-036: a Poisson clock for each circuit, which
                // no arrival moves. The first tick of a new or woken clock
                // is a draw too: a tick at once would follow the cell that
                // started the clock.
                for circuit in node.take_paced_new() {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        next_tick.entry(circuit)
                    {
                        let at = later(instant, draw_wait(&mut rng));
                        slot.insert(at);
                        ticks.push(Reverse((at, circuit)));
                    }
                }

                while let Some(Reverse((at, circuit))) = ticks.peek().copied() {
                    if at > instant {
                        break;
                    }

                    ticks.pop();
                    if next_tick.get(&circuit) != Some(&at) {
                        continue;
                    }

                    // A circuit that ended or paused leaves the clock, and
                    // a wake puts it back.
                    if !node.is_paced(&circuit) {
                        next_tick.remove(&circuit);
                        continue;
                    }

                    outputs.extend(node.pacing_tick(&circuit, now, &mut rng));
                    let next = later(instant, draw_wait(&mut rng));
                    next_tick.insert(circuit, next);
                    ticks.push(Reverse((next, circuit)));
                }

                // NET-037: the next step of each drain.
                outputs.extend(node.drain_tick(now, &mut rng));

                // Part 3 §3.9: each forward cell whose per-hop delay ended.
                outputs.extend(node.release_delayed(clock_ms(), now, &mut rng));

                // NTF-049, NTF-066: the end of a coalescing window and
                // each re-push, once each second.
                if instant.duration_since(last_push_tick) >= Duration::from_secs(1) {
                    last_push_tick = instant;
                    outputs.extend(node.push_tick(now, &mut rng));
                }

                if instant.duration_since(last_sweep) >= Duration::from_secs(SWEEP_PERIOD) {
                    last_sweep = instant;
                    outputs.extend(node.sweep(now, &mut rng));
                }

                let period = Duration::from_secs(POW_CHALLENGE_PERIOD);
                if last_challenge.is_none_or(|at| instant.duration_since(at) >= period) {
                    last_challenge = Some(instant);
                    outputs.extend(node.issue_challenge(now, &mut rng));
                }

                outputs
            }
        };

        // NET-298: each input that waits joins this commit, and the outputs
        // of the group leave after it in their order. A move of a session or
        // the close of a link ends the group, because the next input reads
        // under it.
        let mut taken = 1;
        let mut is_ended = ends_group(&outputs, &links);
        while !stops && !is_ended && taken < INPUTS_PER_COMMIT {
            let Ok(input) = inputs.try_recv() else {
                break;
            };

            taken = taken.saturating_add(1);
            match take_input(&mut node, &mut links, input, &mut rng) {
                Some(more) => {
                    is_ended = ends_group(&more, &links);
                    outputs.extend(more);
                }
                None => stops = true,
            }
        }

        // NET-298: the changes of the group commit before an output of it
        // leaves. A commit writes to the disk, thus it runs on a thread for
        // blocking work, and the runtime threads serve the sockets meanwhile.
        let changes = node.take_changes();
        if !changes.is_empty() {
            let committed = tokio::task::spawn_blocking(move || {
                let result = store.commit(&changes);
                (store, result)
            })
            .await;
            match committed {
                Ok((back, Ok(()))) => store = back,
                _ => {
                    eprintln!("the store took no commit, and the relay stops");
                    return;
                }
            }
        }

        if let Some(bundle) = node.take_challenge_bundle(unix_now()) {
            let _ = requests.send(Request::Challenges(bundle));
        }

        send_outputs(outputs, &mut node, &mut links, &requests);
        node.flushed();

        if stops {
            return;
        }
    }
}

/// The pushes of chunk copies that run at once. It stays below
/// `RELAY_CONN_PER_IP`, thus an ingress relay that holds a role of
/// the pushes takes each one of one pushing relay (`NET-334`). Relays that
/// share one address can pass that cap together, and a copy it refuses is
/// one that the sample of the uploader finds (`ATT-113`).
const PUSHES_RUNNING: usize = 16;
/// The time that one push takes at most: a relay that takes the
/// connection and reads nothing holds no place of another push.
const PUSH_TIMEOUT: Duration = Duration::from_secs(20);
/// The pushes that wait or run at once. A push above it goes nowhere, as a
/// copy that did not arrive does.
const PUSHES_HELD: usize = 1_024;

/// The pushes to the NDR that run at once. Each one is a task and an
/// OHTTP request. Before this bound, a burst of arrivals for many queues
/// started one task for each, with no cap.
const NDR_PUSHES_HELD: usize = 1_024;

/// The deposits of digests and the challenges that wait for one relay.
/// They have places of their own, apart from the chunk copies. A burst of
/// digests then holds no copy back, and a row of large copies holds no
/// digest back. One more than this drops the oldest that waits for that
/// relay. A digest is a hint to wake, and a challenge has a period. The
/// next digest of the group and the next challenge carry what a dropped one
/// did, thus the loss ends at the next one.
const LANE_HELD: usize = 1_024;
/// The connections that one relay takes at once for the deposits and the
/// challenges of this one. With the chunk copies they stay below what one
/// address of the relay set opens at once (`NET-334`).
const LANE_WORKERS: usize = 2;
/// The capsules that go on one such connection: the deposits that the
/// receiver takes of one link in a minute. The receiver closes a link with
/// no session at `LINK_OPEN_TIMEOUT`, and one connection is far shorter.
const LANE_BATCH: usize = DEPOSITS_PER_MINUTE as usize;
/// The time that a connection to another relay has to open.
const CONNECT_TIME: Duration = Duration::from_secs(10);
/// The same time for a relay whose last connection did not open. A relay
/// that is down, or that takes the connection and stalls, then costs each
/// try this time and not the whole of `CONNECT_TIME`.
const CONNECT_TIME_AFTER_FAILURE: Duration = Duration::from_secs(2);
/// The wait after a connection that did not open, before the next try to
/// that relay. It doubles at each further one, up to `LANE_HOLD_OFF_MAX`.
const LANE_HOLD_OFF: Duration = Duration::from_secs(1);
const LANE_HOLD_OFF_MAX: Duration = Duration::from_secs(60);

/// What waits for one relay, and how its last connections went.
#[derive(Default)]
struct LaneState {
    /// The deposits and the challenges that wait, the oldest first.
    waiting: VecDeque<Vec<u8>>,
    /// The tasks that send them.
    workers: usize,
    /// The connections in a row that did not open.
    failures: u32,
    /// The time before which no connection to the relay starts.
    closed_until: Option<tokio::time::Instant>,
}

/// The pushes to one relay. Each relay has a lane of its own, thus a relay
/// that is down holds back the pushes for itself alone. Before this, eight
/// places served the deposits for all relays. Eight deposits for one dead
/// relay then stopped each digest and each challenge of this relay.
#[derive(Default)]
struct Lane(Mutex<LaneState>);

impl Lane {
    /// Queues one capsule, and drops the oldest above `LANE_HELD`. The
    /// result is whether the lane needs one more worker, which the caller
    /// starts.
    fn queue(&self, capsule: Vec<u8>) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return false;
        };

        state.waiting.push_back(capsule);
        while state.waiting.len() > LANE_HELD {
            state.waiting.pop_front();
        }

        if state.workers < LANE_WORKERS && state.workers < state.waiting.len() {
            state.workers = state.workers.saturating_add(1);
            return true;
        }

        false
    }

    /// The next capsule that waits.
    fn take(&self) -> Option<Vec<u8>> {
        self.0.lock().ok()?.waiting.pop_front()
    }

    /// Whether a worker ends because nothing waits. The lane then counts
    /// it no more, in the same step: a capsule that arrives after it starts
    /// a worker.
    fn rests(&self) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return true;
        };

        if state.waiting.is_empty() {
            state.workers = state.workers.saturating_sub(1);
            return true;
        }

        false
    }

    /// A worker ends with capsules left, because the relay set names the
    /// relay no more: they go nowhere.
    fn close(&self) {
        if let Ok(mut state) = self.0.lock() {
            state.waiting.clear();
            state.workers = state.workers.saturating_sub(1);
        }
    }

    /// The time before which no connection starts, and the time that the
    /// next one has to open.
    fn budget(&self) -> (Option<tokio::time::Instant>, Duration) {
        let Ok(state) = self.0.lock() else {
            return (None, CONNECT_TIME_AFTER_FAILURE);
        };

        let time = if state.failures == 0 {
            CONNECT_TIME
        } else {
            CONNECT_TIME_AFTER_FAILURE
        };

        (state.closed_until, time)
    }

    /// A connection opened, or it did not, at `now`.
    fn connected(&self, opened: bool, now: tokio::time::Instant) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };

        if opened {
            state.failures = 0;
            state.closed_until = None;
            return;
        }

        let factor = 1u32.checked_shl(state.failures.min(16)).unwrap_or(u32::MAX);
        let doubled = LANE_HOLD_OFF.saturating_mul(factor);
        state.failures = state.failures.saturating_add(1);
        state.closed_until = Some(later(now, doubled.min(LANE_HOLD_OFF_MAX)));
    }
}

/// Opens one connection to `target` inside `time`.
async fn connect_push(
    target: &Dial,
    tls: Arc<rustls::ClientConfig>,
    time: Duration,
) -> Option<native::Link> {
    // A generator that fails ends the dial: a key of zeros would be the
    // same for each link.
    native::dial_tcp(target, tls, &mut OsRng, time).await.ok()
}

/// Sends the deposits and the challenges that wait for one relay, up to
/// `LANE_BATCH` on each connection, until none waits. The connection is
/// one of Part 6 §6.2.1 with no session, as `WIR-526` gives for a deposit.
/// It serves each deposit that waits for that relay. A connection that
/// does not open sends nothing and holds each capsule. The next one waits
/// for the hold-off of the lane, and what arrives in that time pushes the
/// oldest out above `LANE_HELD`. The lane loses a capsule whose write
/// fails.
async fn run_lane(
    relay_id: [u8; 32],
    lane: Arc<Lane>,
    routes: Arc<Mutex<Routes>>,
    tls: Arc<rustls::ClientConfig>,
) {
    loop {
        if lane.rests() {
            return;
        }

        let (closed_until, time) = lane.budget();
        if let Some(until) = closed_until {
            tokio::time::sleep_until(until).await;
        }

        let target = routes
            .lock()
            .ok()
            .and_then(|held| held.replicas.get(&relay_id).cloned());

        // ATT-105: a relay that the set names no more gets nothing.
        let Some(target) = target else {
            lane.close();
            return;
        };

        let connection = connect_push(&target, tls.clone(), time).await;
        lane.connected(connection.is_some(), tokio::time::Instant::now());
        let Some(mut connection) = connection else {
            continue;
        };

        for _ in 0..LANE_BATCH {
            let Some(capsule) = lane.take() else {
                break;
            };

            let sent = tokio::time::timeout(PUSH_TIMEOUT, connection.send(&capsule)).await;
            if !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
    }
}

/// Sends one copy of a chunk on a connection of its own, and ends that
/// connection (`WIR-211`). A copy that does not arrive gets no second send:
/// the uploader finds it with its sample, and it names another relay
/// (`ATT-113`, `ATT-118`). The lane of the relay gives the time of the
/// connection and takes its result. A relay that is down thus holds a
/// place of the copies for `CONNECT_TIME_AFTER_FAILURE` at the most.
async fn push_copy(
    target: Dial,
    tls: Arc<rustls::ClientConfig>,
    capsule: Vec<u8>,
    lane: Arc<Lane>,
) {
    let (_, time) = lane.budget();
    let connection = connect_push(&target, tls, time).await;
    lane.connected(connection.is_some(), tokio::time::Instant::now());

    if let Some(mut connection) = connection {
        let _ = connection.send(&capsule).await;
    }
}

/// The bytes that wait for one accepted link. A peer that reads nothing
/// fills them, and the relay closes that link. An accepted link can be the
/// link of a relay of the layer before, which carries the circuits of many
/// clients, and a `SUB` replays up to `QUEUE_QUOTA` records of up to one
/// capsule each at once, thus the bound holds such a burst. A peer that
/// reads keeps its backlog near empty.
const LINK_BACKLOG: usize = 32 << 20;
/// The bytes that wait for one link to a relay of the next layer, which
/// carries the circuits of many clients.
const RELAY_LINK_BACKLOG: usize = 64 << 20;
/// The time that one frame of a write to a link may take before the link
/// closes.
const LINK_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// The capsules that one read of the backlog of a link takes at most. A
/// write takes the capsules that wait, and it waits for no later capsule.
/// The first capsule of a write waits only for the seal of the others.
const CAPSULES_PER_WRITE: usize = 64;

/// The count of the first capsules of `group` that one write takes: one at
/// the least, and each one after it that fits one write of the socket.
fn capsules_of_write(group: &[Vec<u8>]) -> usize {
    let mut bytes = 0usize;
    let fitting = group.iter().take_while(|capsule| {
        bytes = bytes.saturating_add(native::wire_len(capsule.len()));
        bytes <= native::WRITE_HELD
    });

    fitting.count().max(1)
}

/// Runs `write`, one write of the capsules of `part`, and gives whether it
/// ended well. A write holds its capsules for one write of the socket, thus
/// the bytes that the socket takes show which frame it reached. Each frame
/// has `LINK_WRITE_TIMEOUT` from the end of the frame before it, as a write
/// of its own has. Thus a peer that reads nothing ends its link at that
/// time, and a peer that reads slowly keeps it. The count of the backlog
/// falls at the end of each frame.
async fn write_part(
    write: impl Future<Output = std::io::Result<()>>,
    part: &[Vec<u8>],
    state: &native::WriteState,
    queued: &AtomicUsize,
) -> bool {
    tokio::pin!(write);

    let start = state.sent();
    let mut frames = part.iter();
    let mut waiting = frames.next();
    let mut frame_end = waiting.map_or(0, |capsule| native::wire_len(capsule.len()));
    let mut frame_start = tokio::time::Instant::now();

    loop {
        tokio::select! {
            biased;
            done = &mut write => {
                let left: usize = waiting.into_iter().chain(frames.by_ref()).map(Vec::len).sum();
                queued.fetch_sub(left, Ordering::Relaxed);
                return done.is_ok();
            }
            () = tokio::time::sleep(DRAIN_CHECK) => {
                let now = tokio::time::Instant::now();
                let moved = state.sent().wrapping_sub(start);

                while let Some(capsule) = waiting.filter(|_| moved >= frame_end) {
                    queued.fetch_sub(capsule.len(), Ordering::Relaxed);
                    waiting = frames.next();
                    let next = waiting.map_or(0, |capsule| native::wire_len(capsule.len()));
                    frame_end = frame_end.saturating_add(next);
                    frame_start = now;
                }

                if now.duration_since(frame_start) >= LINK_WRITE_TIMEOUT {
                    return false;
                }
            }
        }
    }
}

/// `LINK_DRAIN_MARK`: a backlog above this many bytes must drain at
/// `LINK_DRAIN_RATE` (`NET-364`).
const LINK_DRAIN_MARK: usize = 1 << 20;
/// `LINK_DRAIN_WINDOW`: the time over which the relay measures the drain of
/// a backlog above its mark.
const LINK_DRAIN_WINDOW: Duration = Duration::from_secs(60);
/// `LINK_DRAIN_RATE`: the bytes that a link above its mark writes at least
/// in each second of a window.
const LINK_DRAIN_RATE: usize = 16 << 10;

/// The drain of the backlog of one link (`NET-364`). A peer that reads
/// slower than `LINK_DRAIN_RATE` while its backlog stays above
/// `LINK_DRAIN_MARK` for a whole window ends its link. Before this, a peer
/// that read about 1 KiB/s finished each frame inside `LINK_WRITE_TIMEOUT`
/// and held the whole backlog bound of its link for as long as it liked.
#[derive(Default)]
struct DrainWatch {
    /// The start of the window and the bytes written at that start, while
    /// the backlog stays above the mark.
    above: Option<(tokio::time::Instant, usize)>,
}

impl DrainWatch {
    /// Takes the backlog `queued` and the bytes `written` so far at `now`.
    /// The result is true for a link that drains too slowly, and it ends.
    /// The bytes that a window needs follow its real time, thus a check that
    /// came late gives a slow peer no pass.
    fn too_slow(&mut self, now: tokio::time::Instant, queued: usize, written: usize) -> bool {
        if queued <= LINK_DRAIN_MARK {
            self.above = None;
            return false;
        }

        match self.above {
            None => self.above = Some((now, written)),
            Some((since, at_start)) if now.duration_since(since) >= LINK_DRAIN_WINDOW => {
                let seconds = now.duration_since(since).as_secs();
                let seconds = usize::try_from(seconds).unwrap_or(usize::MAX);
                if written.wrapping_sub(at_start) < seconds.saturating_mul(LINK_DRAIN_RATE) {
                    return true;
                }
                self.above = Some((now, written));
            }
            Some(_) => {}
        }
        false
    }
}

/// The period of the check of [`DrainWatch`].
const DRAIN_CHECK: Duration = Duration::from_secs(1);

/// Ends when the backlog `queued` of a link drains too slowly (`NET-364`).
/// The bytes that the socket took count, thus a frame that left in part
/// counts in part. This runs beside the writes of the link, and a write that
/// waits holds no check back.
async fn watch_drain(queued: &AtomicUsize, state: &native::WriteState) {
    let mut drain = DrainWatch::default();
    let mut check = tokio::time::interval(DRAIN_CHECK);

    loop {
        check.tick().await;
        let held = queued.load(Ordering::Relaxed);
        if drain.too_slow(tokio::time::Instant::now(), held, state.sent()) {
            return;
        }
    }
}

/// The time that a POST has for its answer after the deadline of its
/// request (`NET-335`).
const POST_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// The answer to a request for a file that this relay does not hold. It
/// states its length, as a fetch of Part 14 needs of each answer.
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The path of the OHTTP relay of Part 8 §8.2 (`NTF-127`).
pub const OHTTP_PATH: &str = "/ohttp";
/// The path of the OHTTP relay of the directory and the issuer of Part 9
/// §9.4 and Part 13 §13.9 (`DIS-162`).
pub const DIRECTORY_PATH: &str = "/directory";
/// The longest encapsulated request and response of the directory: the
/// padded sizes of Part 9 §9.12, the header, the encapsulation, and the tag.
const DIRECTORY_REQUEST_MAX: usize = 16_384;
const DIRECTORY_RESPONSE_MAX: usize = 131_072;
/// The longest encapsulated request: the header, the encapsulation, one
/// NDR request, and the tag.
const OHTTP_REQUEST_MAX: usize = 4_096;
/// The longest encapsulated response.
const OHTTP_RESPONSE_MAX: usize = 256;
/// The wait for the gateway, which waits for the provider in turn.
const OHTTP_WAIT: Duration = Duration::from_secs(15);

/// The gateway that the OHTTP relay role posts to.
pub struct OhttpForward {
    /// The URL of the gateway of the NDR.
    pub gateway: https::Url,
    /// The configuration that this relay trusts the gateway under.
    pub tls: Arc<rustls::ClientConfig>,
}

/// The limits of the connections of one relay (Part 3 `NET-333` to
/// `NET-335`).
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    /// `RELAY_CONN_MAX`: the connections that the relay holds at once.
    pub max_connections: usize,
    /// `RELAY_CONN_PER_IP`: the connections of one address at once, or 0
    /// for none. A loopback address is exempt, and the address of a relay
    /// of the set holds `RELAY_PEER_PART` times as many until
    /// `LINK_OPEN_TIMEOUT`.
    pub per_ip_max: usize,
    /// `RELAY_HANDSHAKES_MAX`: the TLS handshakes that run at once.
    pub handshakes_max: usize,
    /// `RELAY_HANDSHAKES_PER_IP`: the TLS handshakes of one address at once,
    /// or 0 for none. A loopback address is exempt, and the address of a
    /// relay of the set runs `RELAY_PEER_PART` times as many.
    pub handshakes_per_ip: usize,
    /// `RELAY_HANDSHAKES_PER_NET`: the TLS handshakes of one network at
    /// once, or 0 for none. A network is the first 24 bits of an IPv4
    /// address, or the first 48 bits of an IPv6 address. A loopback address
    /// and the address of a relay of the set are exempt.
    pub handshakes_per_net: usize,
    /// `RELAY_HANDSHAKE_TIMEOUT`: the time from the accept to the upgrade.
    pub handshake_timeout: Duration,
    /// `RELAY_FIRST_BYTES_TIMEOUT`: the time from the accept to the whole
    /// `ClientHello`.
    pub first_bytes_timeout: Duration,
    /// `RELAY_HANDSHAKE_END_TIMEOUT`: the time from the whole `ClientHello`
    /// to the end of the TLS handshake.
    pub handshake_end_timeout: Duration,
    /// Whether a loopback address is exempt from the caps of one address. A
    /// test of those caps runs on one machine and sets it off.
    pub loopback_exempt: bool,
}

impl ConnectionLimits {
    /// `RELAY_CONN_MAX` of Part 3 §3.13.
    pub const CONN_MAX: usize = 20_000;
    /// `RELAY_CONN_PER_IP` of Part 3 §3.13.
    pub const CONN_PER_IP: usize = 32;
    /// `RELAY_HANDSHAKES_MAX` of Part 3 §3.13.
    pub const HANDSHAKES_MAX: usize = 512;
    /// `RELAY_HANDSHAKE_TIMEOUT` of Part 3 §3.13.
    pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// `RELAY_HANDSHAKES_PER_IP` of Part 3 §3.13.
    pub const HANDSHAKES_PER_IP: usize = 4;
    /// `RELAY_HANDSHAKES_PER_NET` of Part 3 §3.13.
    pub const HANDSHAKES_PER_NET: usize = 16;
    /// `RELAY_FIRST_BYTES_TIMEOUT` of Part 3 §3.13: the time from the accept
    /// to the whole `ClientHello` of the TLS handshake.
    pub const FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(3);
    /// `RELAY_HANDSHAKE_END_TIMEOUT` of Part 3 §3.13.
    pub const HANDSHAKE_END_TIMEOUT: Duration = Duration::from_secs(3);
    /// `RELAY_PEER_PART` of Part 3 §3.13: the address of a relay of the set
    /// holds this many times the connections and the handshakes of another
    /// address.
    pub const PEER_PART: usize = 4;
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        ConnectionLimits {
            max_connections: Self::CONN_MAX,
            per_ip_max: 0,
            handshakes_max: Self::HANDSHAKES_MAX,
            handshakes_per_ip: Self::HANDSHAKES_PER_IP,
            handshakes_per_net: Self::HANDSHAKES_PER_NET,
            handshake_timeout: Self::HANDSHAKE_TIMEOUT,
            first_bytes_timeout: Self::FIRST_BYTES_TIMEOUT,
            handshake_end_timeout: Self::HANDSHAKE_END_TIMEOUT,
            loopback_exempt: true,
        }
    }
}

/// The address of a peer as the caps of one address count it. It is an
/// IPv4 address whole, or the first 64 bits of an IPv6 address. One host
/// holds each address below those bits.
fn address_key(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => {
            let mut key = v6.octets();
            key[8..].fill(0);
            key
        }
    }
}

/// The network of a peer: the first 24 bits of an IPv4 address, or the
/// first 48 bits of an IPv6 address.
fn net_key(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut key = v4.to_ipv6_mapped().octets();
            key[15] = 0;
            key
        }
        IpAddr::V6(v6) => {
            let mut key = v6.octets();
            key[6..].fill(0);
            key
        }
    }
}

/// The connections of each address that the per-address cap counts.
type PerIp = Arc<Mutex<BTreeMap<[u8; 16], usize>>>;

/// One place of an address in a count, which it gives back when it drops.
struct Place(PerIp, [u8; 16]);

impl Place {
    /// Takes one place of `ip` in `counts`, or none when the address holds
    /// `max` of them.
    fn take(counts: &PerIp, ip: [u8; 16], max: usize) -> Option<Self> {
        let mut held = counts.lock().ok()?;
        let count = held.entry(ip).or_insert(0);
        if *count >= max {
            return None;
        }

        *count = count.saturating_add(1);
        Some(Place(counts.clone(), ip))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Ok(mut held) = self.0.lock() {
            if let Some(count) = held.get_mut(&self.1) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    held.remove(&self.1);
                }
            }
        }
    }
}

/// One held connection: it counts against the limits until it drops.
struct Held {
    open: Arc<AtomicUsize>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a relay carries over HTTPS beside the upgrade: the manifest of
/// Part 3 §3.10, the OHTTP relay role of Part 8 §8.2, and the route of the
/// pushes of its own queues.
#[derive(Default)]
pub struct Carried {
    /// The manifest, for a client that asks for it. A newer one that the
    /// file gives takes its place (see [`ManifestSource`]). A request takes
    /// a share of it, thus the lock holds no copy.
    pub manifest: std::sync::Mutex<Option<Arc<[u8]>>>,
    /// The file of the manifest and what a new one must verify against.
    pub manifest_source: Option<ManifestSource>,
    /// The key chain of the signer, which this relay carries beside the
    /// manifest (Part 10 `REL-199`), or none before the first rotation.
    pub keychain: std::sync::Mutex<Option<Arc<[u8]>>>,
    /// The gateway, for a relay with the OHTTP relay role.
    pub ohttp: Option<OhttpForward>,
    /// The gateway of the directory and the issuer, for a relay with that
    /// OHTTP relay role.
    pub directory: Option<OhttpForward>,
    /// The route to the NDR that a queue relay pins (`NTF-127`), and the
    /// configuration it trusts the OHTTP relay under. A relay with none
    /// sends no push.
    pub ndr: Option<(NdrRoute, Arc<rustls::ClientConfig>)>,
    /// The newest challenge of each relay, which a carrier of the manifest
    /// serves beside it (`ABU-104`). The node moves it.
    pub challenges: std::sync::Mutex<Arc<[u8]>>,
    /// The limits of the connections (`NET-333` to `NET-335`).
    pub limits: ConnectionLimits,
    /// The address of each relay of the set, which holds more connections
    /// than another address until `LINK_OPEN_TIMEOUT` (`NET-334`). A relay
    /// opens connections for the chunk copies and the digest deposits that
    /// it pushes. A newer manifest moves it.
    pub relay_addresses: std::sync::Mutex<BTreeSet<IpAddr>>,
    /// The address of a test network that names this machine. The dialer
    /// reaches a relay that the manifest lists there at the loopback
    /// address.
    pub host_alias: Option<[u8; 4]>,
    /// The pinned route to the log, from which the relay takes the key of
    /// the cross-relay issuer of each epoch (Part 13 §13.5).
    pub issuer_reader: std::sync::Mutex<Option<crate::issuer_keys::IssuerReader>>,
    /// The time that the node task runs, for a measurement.
    #[cfg(feature = "sockets-test")]
    pub node_busy: Arc<crate::busy::BusyGauge>,
}

/// The file that the authorities write each new manifest to, with the key
/// set and the identity that a new manifest must place (Part 10 §10.5.5).
pub struct ManifestSource {
    /// The file of the manifest.
    pub path: std::path::PathBuf,
    /// The key set of the authorities.
    pub keyset: std::sync::Mutex<Vec<u8>>,
    /// The file of the key set, which a rotation of `REL-200` writes.
    pub keyset_path: std::path::PathBuf,
    /// The identifier of this relay.
    pub relay_id: [u8; 32],
    /// The static key of this relay.
    pub s: [u8; 32],
    /// The HTTPS carrier that serves each new manifest, as the signer of
    /// the directory does, or none for a file that another process writes.
    pub fetch: Option<Dial>,
}

/// How often a relay reads the file of the manifest again.
const MANIFEST_READ_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);
/// The reads of the file between two fetches from the carrier: one fetch
/// each five minutes, thus a root of three hours reaches each relay long
/// before it ends.
const MANIFEST_FETCH_EVERY: u32 = 5;

/// The epoch of the root of a manifest, and whether that root still holds
/// at `now`, `CONSENSUS_VALIDITY` and `CLOCK_SKEW` after its start.
fn manifest_epoch(bytes: &[u8], now: u64) -> Option<(u64, bool)> {
    use umbra_core::directory::{
        manifest::RelayManifest, root::DirectoryRoot, CLOCK_SKEW, CONSENSUS_VALIDITY,
    };

    let manifest = RelayManifest::parse(bytes).ok()?;
    let root = DirectoryRoot::parse(manifest.root).ok()?;

    let ends = root
        .epoch_start_unix
        .saturating_add(CONSENSUS_VALIDITY)
        .saturating_add(CLOCK_SKEW);

    Some((root.epoch, now <= ends))
}

/// Whether `fresh` may take the place of `held`: a root that holds at `now`,
/// and not older than the one held. An operator that copies an old manifest
/// or a carrier that serves one moves no relay back.
fn is_newer(fresh: &[u8], held: Option<&[u8]>, now: u64) -> bool {
    let Some((epoch, holds)) = manifest_epoch(fresh, now) else {
        return false;
    };

    let held_epoch = held
        .and_then(|held| manifest_epoch(held, now))
        .map(|(e, _)| e);

    holds && held_epoch.is_none_or(|held| epoch >= held)
}

/// The file of the key chain, beside the file of the manifest.
fn keychain_path(source: &ManifestSource) -> std::path::PathBuf {
    source.path.with_file_name("keychain.bin")
}

/// Fetches the key chain of the carrier and keeps it, in RAM and on the
/// disk, to serve it beside the manifest (`REL-199`). A chain that does
/// not parse takes no place; each client verifies each link itself.
async fn fetch_keychain_into(
    carried: &Carried,
    source: &ManifestSource,
    dial: &Dial,
    tls: Arc<rustls::ClientConfig>,
) -> Option<Vec<u8>> {
    let chain = native::fetch_keychain(dial, tls).await.ok()?;
    umbra_core::directory::keychain::links(&chain).ok()?;
    let held = carried.keychain.lock().ok()?.clone();

    if held.as_deref() != Some(chain.as_slice()) {
        if !write_atomically(&keychain_path(source), &chain) {
            eprintln!("relay: the key chain file does not write; a restart serves the old chain");
        }

        if let Ok(mut slot) = carried.keychain.lock() {
            *slot = Some(Arc::from(chain.as_slice()));
        }
    }

    Some(chain)
}

/// Fetches the manifest of the carrier, and writes it over the file when it
/// verifies and still places this relay. A manifest that does not verify
/// never takes the place of one that does.
async fn fetch_manifest_into(
    carried: &Carried,
    source: &ManifestSource,
    dial: &Dial,
    tls: Arc<rustls::ClientConfig>,
    now: u64,
) {
    let chain = fetch_keychain_into(carried, source, dial, tls.clone()).await;
    let Ok(fresh) = native::fetch_manifest(dial, tls.clone()).await else {
        return;
    };

    let held = std::fs::read(&source.path).ok();
    if held.as_deref() == Some(fresh.as_slice()) || !is_newer(&fresh, held.as_deref(), now) {
        return;
    }

    let Some(keyset) = source.keyset() else {
        return;
    };

    let placed = |keyset: &[u8]| {
        crate::placement::placement(&fresh, keyset, &source.relay_id, &source.s, now).is_ok()
    };

    let part = source.path.with_extension("part");
    if !placed(&keyset) {
        // REL-200: a manifest under another key set takes the key chain of
        // the carrier, walked from the set this relay holds.
        let Some(chain) = chain else {
            return;
        };

        let Ok(next) = umbra_core::directory::keychain::advance(&keyset, &chain) else {
            return;
        };

        if next == keyset || !placed(&next) {
            return;
        }

        // The manifest waits beside its file first, thus a stop between
        // the two renames leaves a pair that a start can mend.
        if std::fs::write(&part, &fresh).is_err() {
            eprintln!("relay: the manifest of the new key set does not write");
            return;
        }

        if !write_atomically(&source.keyset_path, &next) {
            eprintln!("relay: the key set file does not write; a rotation waits");
            return;
        }

        if let Ok(mut held) = source.keyset.lock() {
            *held = next;
        }

        let _ = std::fs::rename(&part, &source.path);
        return;
    }

    if std::fs::write(&part, &fresh).is_ok() {
        let _ = std::fs::rename(&part, &source.path);
    }
}

/// Writes `bytes` to `path` under another name, then renames it.
fn write_atomically(path: &std::path::Path, bytes: &[u8]) -> bool {
    let part = path.with_extension("part");
    std::fs::write(&part, bytes).is_ok() && std::fs::rename(&part, path).is_ok()
}

impl ManifestSource {
    /// The key set that this relay holds now.
    pub fn keyset(&self) -> Option<Vec<u8>> {
        self.keyset.lock().ok().map(|held| held.clone())
    }
}

/// Where the dialer reaches each relay that the node names.
#[derive(Default)]
struct Routes {
    /// Each relay of the next layer.
    next_hops: BTreeMap<[u8; 32], Dial>,
    /// Each relay that takes a push: a chunk copy, a deposit, a challenge.
    replicas: BTreeMap<[u8; 32], Dial>,
}

/// Puts the loopback address in the place of the alias of this machine.
pub fn dial_at_alias(dials: &mut BTreeMap<[u8; 32], Dial>, alias: Option<[u8; 4]>) {
    let Some(alias) = alias else {
        return;
    };

    for dial in dials.values_mut() {
        if dial.addr_v4 == Some(alias) {
            dial.addr_v4 = Some([127, 0, 0, 1]);
        }
    }
}

/// Gives the place of a newer manifest to the relay that runs. The place
/// holds the routes of the dialer, the addresses that the caps exempt, and
/// the relay set of the node. Before this, a relay served the newer
/// manifest and kept the next layer of its start. It thus dropped the
/// `EXTEND` of a client that selected a new relay from that manifest
/// (`NET-167`).
async fn adopt(
    carried: &Carried,
    placed: &Placement,
    routes: &Mutex<Routes>,
    node: &mpsc::Sender<Input>,
) {
    if let Ok(mut held) = carried.relay_addresses.lock() {
        *held = placed.addresses.clone();
    }

    let mut next_hops = placed.next.clone();
    let mut replicas = placed.pushes();
    dial_at_alias(&mut next_hops, carried.host_alias);
    dial_at_alias(&mut replicas, carried.host_alias);

    if let Ok(mut held) = routes.lock() {
        held.next_hops = next_hops;
        held.replicas = replicas;
    }

    let _ = node.send(Input::Placed(Box::new(Placed::of(placed)))).await;
}

/// Reads the file of the manifest again at each period, and takes a new
/// manifest that verifies and still places this relay. The relay serves
/// it, and its node and its dialer take the relay set of it. A set that
/// gives the relay another layer ends the run.
async fn reload_manifest(
    carried: Arc<Carried>,
    tls: Arc<rustls::ClientConfig>,
    routes: Arc<Mutex<Routes>>,
    node: mpsc::Sender<Input>,
) {
    let Some(source) = carried.manifest_source.as_ref() else {
        return;
    };

    // The chain of the last run serves until a fetch gives a newer one.
    if let Ok(chain) = std::fs::read(keychain_path(source)) {
        if umbra_core::directory::keychain::links(&chain).is_ok() {
            if let Ok(mut slot) = carried.keychain.lock() {
                *slot = Some(chain.into());
            }
        }
    }

    let mut reads: u32 = 0;
    loop {
        tokio::time::sleep(MANIFEST_READ_PERIOD).await;

        if let Some(dial) = &source.fetch {
            if reads.is_multiple_of(MANIFEST_FETCH_EVERY) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |at| at.as_secs());
                fetch_manifest_into(&carried, source, dial, tls.clone(), now).await;
            }
            reads = reads.wrapping_add(1);
        }

        let Ok(fresh) = std::fs::read(&source.path) else {
            continue;
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |at| at.as_secs());

        let served = carried
            .manifest
            .lock()
            .map(|held| {
                held.as_deref() == Some(fresh.as_slice()) || !is_newer(&fresh, held.as_deref(), now)
            })
            .unwrap_or(true);

        if served {
            continue;
        }

        let Some(keyset) = source.keyset() else {
            continue;
        };

        let Ok(placed) =
            crate::placement::placement(&fresh, &keyset, &source.relay_id, &source.s, now)
        else {
            continue;
        };

        adopt(&carried, &placed, &routes, &node).await;

        if let Ok(mut held) = carried.manifest.lock() {
            *held = Some(fresh.into());
        }
    }
}

/// The path of the receipt query of an authority (Part 10 `REL-179`).
pub const RECEIPT_PATH: &str = "/receipt";

/// Answers a receipt query of an authority: a query that verifies under the
/// key set of this relay gets the answer of the node, and each other gets
/// 403 with no body (`REL-179`, `REL-180`).
async fn answer_receipt_query<S>(
    stream: &mut S,
    inbound: &mut Vec<u8>,
    node: &mpsc::Sender<Input>,
    carried: &Carried,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = https::read_request(stream, inbound, RECEIPT_QUERY_LEN).await;
    let keyset = carried
        .manifest_source
        .as_ref()
        .and_then(ManifestSource::keyset);

    let query = match (request, keyset.as_deref()) {
        (Ok(request), Some(keyset)) if request.method == "POST" => DirectoryKeySet::parse(keyset)
            .ok()
            .and_then(|(set, _)| ReceiptQuery::verify(&request.body, &set).ok()),
        _ => None,
    };

    let Some(query) = query else {
        let _ = https::respond(stream, 403, "text/plain", &[]).await;
        return;
    };

    let (reply, answer) = oneshot::channel();
    let answer = match node.send(Input::ReceiptQuery { query, reply }).await {
        Ok(()) => answer.await.ok(),
        Err(_) => None,
    };

    respond_answer(stream, answer).await;
}

/// The answer of the node to a query: the body, 429 above the bound of
/// `REL-187`, 403 with no body for a query that names another relay
/// (`REL-180`, `REL-192`), or 503 at a fault of the store or when the node
/// gave none.
async fn respond_answer<S>(stream: &mut S, answer: Option<QueryAnswer<Vec<u8>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = match answer {
        Some(QueryAnswer::Given(body)) => {
            https::respond(stream, 200, "application/octet-stream", &body).await
        }
        Some(QueryAnswer::Above) => https::respond(stream, 429, "text/plain", &[]).await,
        Some(QueryAnswer::Elsewhere) => https::respond(stream, 403, "text/plain", &[]).await,
        Some(QueryAnswer::Fault) | None => https::respond(stream, 503, "text/plain", &[]).await,
    };
}

/// The path of the query of an aggregator (Part 10 `REL-192`).
pub const STAT_PATH: &str = "/stat";

/// Answers a query of an aggregator: a query that verifies under the key
/// set of this relay gets the share of that aggregator, and each other gets
/// 403 with no body (`REL-192`).
async fn answer_stat_query<S>(
    stream: &mut S,
    inbound: &mut Vec<u8>,
    node: &mpsc::Sender<Input>,
    carried: &Carried,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = https::read_request(stream, inbound, STAT_QUERY_LEN).await;
    let keyset = carried
        .manifest_source
        .as_ref()
        .and_then(ManifestSource::keyset);

    let query = match (request, keyset.as_deref()) {
        (Ok(request), Some(keyset)) if request.method == "POST" => DirectoryKeySet::parse(keyset)
            .ok()
            .and_then(|(set, _)| StatQuery::verify(&request.body, &set).ok()),
        _ => None,
    };

    let Some(query) = query else {
        let _ = https::respond(stream, 403, "text/plain", &[]).await;
        return;
    };

    let (reply, answer) = oneshot::channel();
    let answer = match node.send(Input::StatQuery { query, reply }).await {
        Ok(()) => answer.await.ok(),
        Err(_) => None,
    };

    respond_answer(stream, answer).await;
}

/// Forwards one encapsulated request to the gateway and gives its answer
/// back (`NTF-127`). The relay reads no byte of either, it keeps neither,
/// and the gateway sees this relay alone.
async fn relay_ohttp<S>(
    stream: &mut S,
    inbound: &mut Vec<u8>,
    forward: Option<&OhttpForward>,
    (request_max, response_max): (usize, usize),
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let answer = match (
        forward,
        https::read_request(stream, inbound, request_max).await,
    ) {
        (Some(forward), Ok(request)) if request.method == "POST" => https::post(
            &forward.gateway,
            "message/ohttp-req",
            &[],
            &request.body,
            forward.tls.clone(),
            response_max,
            OHTTP_WAIT,
        )
        .await
        .ok()
        .filter(|(status, _)| *status == 200)
        .map(|(_, body)| body),
        _ => None,
    };

    let _ = match answer {
        Some(body) => https::respond(stream, 200, "message/ohttp-res", &body).await,
        None => https::respond(stream, 502, "text/plain", &[]).await,
    };
}

/// Serves one accepted connection: the HTTP upgrade of Part 6 §6.2.1, and
/// then one capsule in each WebSocket frame, in both directions. The
/// function returns when either side closes.
///
/// A request for the relay manifest gets the manifest and the end of the
/// connection (Part 3 §3.10). In a deployment the co-tenant site of Part 3
/// §3.8 serves that path, and the relay sees no such request. A `POST` to
/// `OHTTP_PATH` goes to the gateway of the NDR.
pub async fn serve_connection<S>(
    stream: S,
    link: LinkId,
    node: mpsc::Sender<Input>,
    carried: Arc<Carried>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = later(
        tokio::time::Instant::now(),
        carried.limits.handshake_timeout,
    );
    let socket = native::Coalesced::new(stream);
    let state = socket.state();
    serve_connection_until(socket, link, node, carried, deadline, None, state).await;
}

/// Whether `inbound` starts with the request line of a `POST` to `path`.
/// The check runs at each read of a request, thus it makes no string.
fn is_post(inbound: &[u8], path: &str) -> bool {
    inbound
        .strip_prefix(b"POST ")
        .and_then(|rest| rest.strip_prefix(path.as_bytes()))
        .is_some_and(|rest| rest.starts_with(b" "))
}

/// [`serve_connection`] under a deadline that the accept set: the TLS
/// handshake and the request share `RELAY_HANDSHAKE_TIMEOUT` (`NET-335`).
/// `source` is the address of the peer as the caps count it. `state` is what
/// the [`native::Coalesced`] stream under `stream` shares with this task.
pub async fn serve_connection_until<S>(
    mut stream: S,
    link: LinkId,
    node: mpsc::Sender<Input>,
    carried: Arc<Carried>,
    deadline: tokio::time::Instant,
    source: Option<[u8; 16]>,
    state: Arc<native::WriteState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut inbound: Vec<u8> = Vec::with_capacity(4_096);
    let mut chunk = vec![0u8; 16_384];

    // NET-335: a POST reads its request and gets its answer by the deadline
    // and a grace for the answer, thus a peer that stalls holds no slot.
    let post_end = later(deadline, POST_GRACE);

    let request = loop {
        if is_post(&inbound, OHTTP_PATH) {
            let limits = (OHTTP_REQUEST_MAX, OHTTP_RESPONSE_MAX);
            let _ = tokio::time::timeout_at(
                post_end,
                relay_ohttp(&mut stream, &mut inbound, carried.ohttp.as_ref(), limits),
            )
            .await;
            return;
        }

        if is_post(&inbound, DIRECTORY_PATH) {
            let limits = (DIRECTORY_REQUEST_MAX, DIRECTORY_RESPONSE_MAX);
            let _ = tokio::time::timeout_at(
                post_end,
                relay_ohttp(
                    &mut stream,
                    &mut inbound,
                    carried.directory.as_ref(),
                    limits,
                ),
            )
            .await;
            return;
        }

        if is_post(&inbound, RECEIPT_PATH) {
            let _ = tokio::time::timeout_at(
                post_end,
                answer_receipt_query(&mut stream, &mut inbound, &node, &carried),
            )
            .await;
            return;
        }

        if is_post(&inbound, STAT_PATH) {
            let _ = tokio::time::timeout_at(
                post_end,
                answer_stat_query(&mut stream, &mut inbound, &node, &carried),
            )
            .await;
            return;
        }

        if native::asks_challenges(&inbound) && inbound.windows(4).any(|w| w == b"\r\n\r\n") {
            let bundle = carried
                .challenges
                .lock()
                .map(|held| Arc::clone(&held))
                .unwrap_or_default();
            let head = native::manifest_response_head(bundle.len());

            // NET-335: a peer that reads nothing holds the task no longer
            // than a POST.
            let _ = tokio::time::timeout_at(post_end, async {
                stream.write_all(head.as_bytes()).await?;
                stream.write_all(&bundle).await?;
                stream.shutdown().await
            })
            .await;
            return;
        }

        if native::asks_keychain(&inbound) && inbound.windows(4).any(|w| w == b"\r\n\r\n") {
            // REL-199: the key chain, or 404 before the first rotation.
            let chain = carried
                .keychain
                .lock()
                .map(|held| held.clone())
                .unwrap_or_default();

            let _ = tokio::time::timeout_at(post_end, async {
                match &chain {
                    Some(bytes) => {
                        let head = native::manifest_response_head(bytes.len());
                        stream.write_all(head.as_bytes()).await?;
                        stream.write_all(bytes).await?;
                    }
                    None => {
                        stream.write_all(NOT_FOUND).await?;
                    }
                }
                stream.shutdown().await
            })
            .await;
            return;
        }

        if native::asks_manifest(&inbound) && inbound.windows(4).any(|w| w == b"\r\n\r\n") {
            let manifest = carried
                .manifest
                .lock()
                .map(|held| held.clone())
                .unwrap_or_default();
            let _ = tokio::time::timeout_at(post_end, async {
                match &manifest {
                    Some(bytes) => {
                        let head = native::manifest_response_head(bytes.len());
                        stream.write_all(head.as_bytes()).await?;
                        stream.write_all(bytes).await?;
                    }
                    None => {
                        stream.write_all(NOT_FOUND).await?;
                    }
                }
                stream.shutdown().await
            })
            .await;
            return;
        }

        match upgrade::parse_request(&inbound) {
            Ok(Some((request, used))) => {
                inbound.drain(..used);
                break request;
            }
            Ok(None) if inbound.len() <= 8_192 => {}
            _ => return,
        }

        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => inbound.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            _ => return,
        }
    };

    if stream
        .write_all(upgrade::response(&request.key).as_bytes())
        .await
        .is_err()
    {
        return;
    }

    // A TLS stream can hold a written record in its session until the next
    // write. The peer sends nothing before this answer, thus the flush.
    if stream.flush().await.is_err() {
        return;
    }

    // The reads below go straight to `inbound`.
    drop(chunk);
    state.read_ahead();

    let (writer, mut outbound, queued) = LinkWriter::new(LINK_BACKLOG);
    let opened = Input::Opened {
        link,
        writer,
        source,
    };

    if node.send(opened).await.is_err() {
        return;
    }

    // The two directions run side by side. A peer writes its capsules
    // before it reads, as a client run does. A write of this relay that
    // stopped each read would then wait for that peer while the peer waits
    // for this relay, and the link would end at `LINK_WRITE_TIMEOUT`.
    let (mut reader, mut writer) = tokio::io::split(stream);
    let reads = async {
        loop {
            // Each complete frame in the buffer is one capsule.
            let mut taken = 0usize;
            loop {
                let rest = inbound.get(taken..).unwrap_or(&[]);
                match websocket::decode_owned(rest, true, MAX_CAPSULE) {
                    Ok(Some((bytes, used))) => {
                        taken = taken.saturating_add(used);
                        if node.send(Input::Capsule { link, bytes }).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }

            inbound.drain(..taken);
            inbound.reserve(native::READ_ROOM);

            match reader.read_buf(&mut inbound).await {
                Ok(n) if n > 0 => {}
                _ => return,
            }
        }
    };

    let writes = async {
        let mut group = Vec::with_capacity(CAPSULES_PER_WRITE);
        let mut frame = Vec::new();

        while outbound.recv_many(&mut group, CAPSULES_PER_WRITE).await > 0 {
            while !group.is_empty() {
                let count = capsules_of_write(&group);
                let part = group.get(..count).unwrap_or(&[]);

                // With no flush, the TLS session can hold the last capsule
                // until the next one.
                let write = async {
                    if part.len() > 1 {
                        state.hold();
                    }

                    for bytes in part {
                        frame.resize(websocket::frame_len(bytes.len(), false), 0);
                        let used = websocket::encode(bytes, None, &mut frame)
                            .map_err(std::io::Error::other)?;
                        writer.write_all(frame.get(..used).unwrap_or(&[])).await?;
                    }

                    writer.flush().await
                };

                if !write_part(write, part, &state, &queued).await {
                    return;
                }

                group.drain(..count);
            }
        }
    };

    // The end of one direction ends the connection.
    tokio::select! {
        () = reads => {}
        () = writes => {}
        // NET-364: a link whose backlog drains too slowly ends.
        () = watch_drain(&queued, &state) => {}
    }

    let _ = node.send(Input::Closed { link }).await;
}

/// The TLS 1.3 acceptor of a relay, from a certificate chain and a key in
/// PEM files.
pub fn tls_acceptor(cert_path: &str, key_path: &str) -> Option<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .ok()?
        .collect::<Result<_, _>>()
        .ok()?;
    let key = PrivateKeyDer::from_pem_file(key_path).ok()?;

    acceptor_of(certs, key)
}

/// The TLS 1.3 acceptor of a relay in pin form, from its link certificate
/// (Part 10 `REL-229`).
pub fn link_acceptor(link: &crate::linkcert::LinkCertificate) -> Option<TlsAcceptor> {
    let certificate = CertificateDer::from(link.certificate.clone());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(link.key.to_vec());

    acceptor_of(vec![certificate], PrivateKeyDer::Pkcs8(key))
}

fn acceptor_of(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Option<TlsAcceptor> {
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .ok()?;

    // A relay link resumes no TLS session and takes no early data: the
    // relay issues no ticket and keeps no session.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Some(TlsAcceptor::from(Arc::new(config)))
}

/// The wait after an accept that failed. The causes pass: the process is
/// out of descriptors, or a peer reset its connection in the queue.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// Accepts connections with no end. Accepted links take the even
/// identifiers, and dialed links take the odd ones.
pub async fn accept_loop(
    listener: TcpListener,
    tls: TlsAcceptor,
    node: mpsc::Sender<Input>,
    carried: Arc<Carried>,
) {
    let mut link: LinkId = 2;
    let limits = carried.limits;
    let open = Arc::new(AtomicUsize::new(0));
    let per_ip: PerIp = Arc::new(Mutex::new(BTreeMap::new()));
    let handshakes = Arc::new(tokio::sync::Semaphore::new(limits.handshakes_max));
    let shaking: PerIp = Arc::new(Mutex::new(BTreeMap::new()));
    let shaking_nets: PerIp = Arc::new(Mutex::new(BTreeMap::new()));
    // The connections of the address of each relay of the set, inside
    // `LINK_OPEN_TIMEOUT`.
    let per_peer: PerIp = Arc::new(Mutex::new(BTreeMap::new()));

    loop {
        // NET-333: an accept that fails ends no relay. It writes no line,
        // because the cause can come from a peer at will.
        let Ok((tcp, address)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_RETRY).await;
            continue;
        };

        // NET-333: a relay at its cap closes a new connection at once.
        if open.load(Ordering::Relaxed) >= limits.max_connections {
            continue;
        }

        // NET-334: one address holds at most its share. A relay of the set
        // opens connections for its pushes, thus its address holds more of
        // them, in a count of its own, until `LINK_OPEN_TIMEOUT`. A push
        // ends before it. Before this, the caps counted no connection of
        // such an address. Each host at the address of a listed relay then
        // held connections and handshakes with no bound.
        let ip = address.ip().to_canonical();
        let source = address_key(ip);
        let is_exempt = limits.loopback_exempt && ip.is_loopback();
        let is_peer = !is_exempt
            && carried
                .relay_addresses
                .lock()
                .is_ok_and(|relays| relays.contains(&ip));

        let counted = limits.per_ip_max > 0 && !is_exempt;
        let mut place = None;
        let mut peer_place = None;

        if counted && is_peer {
            let max = limits
                .per_ip_max
                .saturating_mul(ConnectionLimits::PEER_PART);
            let Some(taken) = Place::take(&per_peer, source, max) else {
                continue;
            };
            peer_place = Some(taken);
        } else if counted {
            let Some(taken) = Place::take(&per_ip, source, limits.per_ip_max) else {
                continue;
            };
            place = Some(taken);
        }

        open.fetch_add(1, Ordering::Relaxed);
        let held = Held { open: open.clone() };

        let handshakes = handshakes.clone();
        let shaking = shaking.clone();
        let shaking_nets = shaking_nets.clone();
        let per_ip = per_ip.clone();
        let _ = tcp.set_nodelay(true);
        let tls = tls.clone();
        let node = node.clone();
        let carried = carried.clone();
        let this_link = link;
        link = link.saturating_add(2);

        // NET-335: one deadline from the accept covers the TLS handshake and
        // the request.
        let accepted_at = tokio::time::Instant::now();
        let deadline = later(accepted_at, limits.handshake_timeout);

        tokio::spawn(async move {
            let _held = held;
            let mut place = place;

            // NET-335: a connection takes no handshake before its whole
            // `ClientHello`. The relay reads it with no key operation, and
            // one that is not whole at RELAY_FIRST_BYTES_TIMEOUT ends. A set
            // of silent sockets thus holds no handshake back. Before this,
            // one byte took a place among the handshakes for the whole of
            // RELAY_HANDSHAKE_TIMEOUT.
            let first = deadline.min(later(accepted_at, limits.first_bytes_timeout));
            let socket = native::Coalesced::new(tcp);
            let state = socket.state();
            let hello =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket);
            let Ok(Ok(start)) = tokio::time::timeout_at(first, hello).await else {
                return;
            };

            // NET-335: one address and one network run at most their share
            // of the handshakes.
            let mut mine = None;
            let mut ours = None;

            if !is_exempt && limits.handshakes_per_ip > 0 {
                let max = if is_peer {
                    limits
                        .handshakes_per_ip
                        .saturating_mul(ConnectionLimits::PEER_PART)
                } else {
                    limits.handshakes_per_ip
                };
                let Some(taken) = Place::take(&shaking, source, max) else {
                    return;
                };
                mine = Some(taken);
            }

            if !is_exempt && !is_peer && limits.handshakes_per_net > 0 {
                let Some(taken) =
                    Place::take(&shaking_nets, net_key(ip), limits.handshakes_per_net)
                else {
                    return;
                };
                ours = Some(taken);
            }

            // NET-335: a bound holds the TLS handshakes that run at once,
            // thus a flood of them costs the relay a fixed amount of work.
            // A connection above the bound waits for a place until its
            // deadline.
            let Ok(Ok(permit)) =
                tokio::time::timeout_at(deadline, handshakes.acquire_owned()).await
            else {
                return;
            };

            // The rest of the handshake is one flight of each side, and a
            // peer that holds its own back gives the place up at
            // RELAY_HANDSHAKE_END_TIMEOUT.
            let end = deadline.min(later(
                tokio::time::Instant::now(),
                limits.handshake_end_timeout,
            ));
            let accepted =
                tokio::time::timeout_at(end, start.into_stream(tls.config().clone())).await;

            drop(permit);
            drop(mine);
            drop(ours);

            let Ok(Ok(stream)) = accepted else {
                return;
            };

            let serve = serve_connection_until(
                stream,
                this_link,
                node.clone(),
                carried,
                deadline,
                Some(source),
                state,
            );
            tokio::pin!(serve);

            if let Some(until_open) = peer_place {
                // NET-334: the address of a relay of the set holds its
                // larger count until the time of the `Open` and the hello
                // ended. A push is over by then. A link that lives on is
                // the link of a relay of the layer before, or the link of
                // a client at that address. It takes a place of the address
                // as each other connection does, and it closes when the
                // address holds none.
                let window = later(deadline, Duration::from_secs(LINK_OPEN_TIMEOUT));
                tokio::select! {
                    () = &mut serve => return,
                    () = tokio::time::sleep_until(window) => {}
                }

                drop(until_open);
                let Some(taken) = Place::take(&per_ip, source, limits.per_ip_max) else {
                    // The connection drops before its last step, thus the
                    // node learns of the close here.
                    let _ = node.send(Input::Closed { link: this_link }).await;
                    return;
                };
                place = Some(taken);
            }

            serve.await;
            drop(place);
        });
    }
}

/// The time that the dial of a relay of the next layer has.
const NEXT_DIAL_WAIT: Duration = Duration::from_secs(10);

/// Dials one relay of the next layer, and moves its capsules until the
/// link closes.
pub async fn dial_next(
    relay_id: [u8; 32],
    target: Dial,
    link: LinkId,
    tls: Arc<rustls::ClientConfig>,
    node: mpsc::Sender<Input>,
) {
    let dialed = native::dial_tcp(&target, tls, &mut OsRng, NEXT_DIAL_WAIT).await;
    let Ok(native::Link::Tcp(connection)) = dialed else {
        // NET-319: the node dials again while a body waits for this relay.
        let _ = node.send(Input::DialFailed { relay_id }).await;
        return;
    };

    let (writer, mut outbound, queued) = LinkWriter::new(RELAY_LINK_BACKLOG);
    let opened = Input::Dialed {
        link,
        relay_id,
        writer,
    };

    if node.send(opened).await.is_err() {
        return;
    }

    // The two directions run side by side, as on an accepted link. A write
    // that waits for the next hop holds no read and no check of its drain
    // back, and a cell of one client does not shape the cells of another.
    let (mut reader, mut writer) = connection.split();
    let state = writer.state();

    let reads = async {
        while let Ok(bytes) = reader.recv().await {
            if node.send(Input::Capsule { link, bytes }).await.is_err() {
                return;
            }
        }
    };

    let writes = async {
        let mut group: Vec<Vec<u8>> = Vec::with_capacity(CAPSULES_PER_WRITE);

        while outbound.recv_many(&mut group, CAPSULES_PER_WRITE).await > 0 {
            while !group.is_empty() {
                let count = capsules_of_write(&group);
                let part = group.get(..count).unwrap_or(&[]);

                let write = async {
                    let sent = writer.send_all(part).await;
                    sent.map_err(|_| std::io::ErrorKind::BrokenPipe.into())
                };

                if !write_part(write, part, &state, &queued).await {
                    return;
                }

                group.drain(..count);
            }
        }
    };

    tokio::select! {
        () = reads => {}
        () = writes => {}
        // NET-364: the next hop drains the backlog of its link too.
        () = watch_drain(&queued, &state) => {}
    }

    let _ = node.send(Input::Closed { link }).await;
}

/// Runs one relay: the node task, the dialer of the next layer, and the
/// accept loop. `next_hops` names each relay of the next layer, and
/// `client_tls` is the configuration that the dialer trusts them under. A
/// deployment passes [`PACING_MEAN_MS`] (`NET-077`), and a test passes less.
/// `carried` gives what the relay serves over HTTPS beside the upgrade.
/// `replicas` names each other relay with the attachment role, for the
/// copies of Part 12 §12.4.1.
#[allow(
    clippy::too_many_arguments,
    reason = "the process gives each part of the relay once, at its start"
)]
pub async fn run_relay(
    mut node: RelayNode,
    listener: TcpListener,
    tls: TlsAcceptor,
    next_hops: BTreeMap<[u8; 32], Dial>,
    replicas: BTreeMap<[u8; 32], Dial>,
    client_tls: Arc<rustls::ClientConfig>,
    pacing_mean_ms: u64,
    store: Box<dyn RelayStore>,
    carried: Carried,
) {
    let carried_ndr = carried.ndr.clone();
    let carried = Arc::new(carried);
    let carried_challenges = carried.clone();
    let (inputs, node_inputs) = mpsc::channel::<Input>(1_024);
    let (requests, mut node_requests) = mpsc::unbounded_channel::<Request>();

    // A newer manifest moves the routes of the dialer while the relay runs.
    let routes = Arc::new(Mutex::new(Routes {
        next_hops: next_hops.clone(),
        replicas,
    }));

    tokio::spawn(reload_manifest(
        carried.clone(),
        client_tls.clone(),
        routes.clone(),
        inputs.clone(),
    ));

    // NET-167: the relays that the dialer reaches are the next layer.
    node.set_next_layer(next_hops.keys().copied().collect());
    let node_work = run_node(node, node_inputs, requests, pacing_mean_ms, store);
    #[cfg(feature = "sockets-test")]
    let node_work = crate::busy::Timed::new(carried.node_busy.clone(), node_work);
    let node_task = tokio::spawn(node_work);

    // ABU-099: the keys of the issuer come from the log, on a thread of
    // their own, since each read blocks.
    let reader = carried
        .issuer_reader
        .lock()
        .ok()
        .and_then(|mut held| held.take());

    if let Some(reader) = reader {
        let key_inputs = inputs.clone();
        tokio::task::spawn_blocking(move || crate::issuer_keys::keep_reading(reader, key_inputs));
    }

    let dial_inputs = inputs.clone();
    tokio::spawn(async move {
        let mut link: LinkId = 1;
        let pushes_held = Arc::new(tokio::sync::Semaphore::new(PUSHES_HELD));
        let pushes_running = Arc::new(tokio::sync::Semaphore::new(PUSHES_RUNNING));
        let ndr_pushes_held = Arc::new(tokio::sync::Semaphore::new(NDR_PUSHES_HELD));
        let mut lanes: BTreeMap<[u8; 32], Arc<Lane>> = BTreeMap::new();

        // Each relay of the next layer gets a link at the start, thus the
        // first circuit of a client does not wait for a dial.
        for (relay_id, target) in &next_hops {
            let tls = client_tls.clone();
            tokio::spawn(dial_next(
                *relay_id,
                target.clone(),
                link,
                tls,
                dial_inputs.clone(),
            ));
            link = link.saturating_add(2);
        }

        while let Some(request) = node_requests.recv().await {
            match request {
                Request::Dial(relay_id) => {
                    let target = routes
                        .lock()
                        .ok()
                        .and_then(|held| held.next_hops.get(&relay_id).cloned());
                    if let Some(target) = target {
                        let tls = client_tls.clone();
                        tokio::spawn(dial_next(relay_id, target, link, tls, dial_inputs.clone()));
                        link = link.saturating_add(2);
                    }
                }
                // ATT-105: a relay that the set does not name gets no copy.
                Request::Push { relay_id, capsule } => {
                    // A chunk copy goes to a relay with the attachment role,
                    // and a deposit to a queue relay (`WIR-526`).
                    let target = routes
                        .lock()
                        .ok()
                        .and_then(|held| held.replicas.get(&relay_id).cloned());

                    if let Some(target) = target {
                        // The lanes of the relays that left the set go.
                        if !lanes.contains_key(&relay_id) {
                            if let Ok(held) = routes.lock() {
                                lanes.retain(|id, _| held.replicas.contains_key(id));
                            }
                        }

                        let lane = lanes.entry(relay_id).or_default().clone();

                        // A chunk copy is large and slow, and a deposit or a
                        // challenge is small: each kind has its places.
                        let is_copy = matches!(
                            umbra_wire::capsule::parse(&capsule),
                            Ok((umbra_wire::capsule::CapsuleType::Replica, _, _))
                        );

                        if !is_copy {
                            // WIR-526: the deposits and the challenges of one
                            // relay wait in its lane.
                            if lane.queue(capsule) {
                                let routes = routes.clone();
                                let tls = client_tls.clone();
                                tokio::spawn(run_lane(relay_id, lane, routes, tls));
                            }
                            continue;
                        }

                        let Ok(held) = pushes_held.clone().try_acquire_owned() else {
                            continue;
                        };

                        let running = pushes_running.clone();
                        let tls = client_tls.clone();

                        tokio::spawn(async move {
                            let _held = held;
                            let Ok(_running) = running.acquire_owned().await else {
                                return;
                            };

                            let copy = push_copy(target, tls, capsule, lane);
                            let _ = tokio::time::timeout(PUSH_TIMEOUT, copy).await;
                        });
                    }
                }
                Request::Challenges(bundle) => {
                    if let Ok(mut held) = carried_challenges.challenges.lock() {
                        *held = bundle.into();
                    }
                }
                Request::NdrPush(push) => {
                    let Some((route, tls)) = carried_ndr.clone() else {
                        continue;
                    };

                    // A push above the bound goes nowhere, and the re-push
                    // of NTF-066 sends it again.
                    let Ok(held) = ndr_pushes_held.clone().try_acquire_owned() else {
                        continue;
                    };

                    let inputs = dial_inputs.clone();
                    tokio::spawn(async move {
                        let _held = held;
                        let answer = ndr::call(&route, &push.request, tls, &mut OsRng).await;
                        // NTF-125: a gone token stops the pushes of its
                        // handle. Any other failure waits for the re-push.
                        if matches!(answer, Ok(NdrResponse::Gone)) {
                            let _ = inputs
                                .send(Input::NdrGone {
                                    handle: push.handle,
                                })
                                .await;
                        }
                    });
                }
            }
        }
    });

    // The node task ends when the store fails or when a newer relay set
    // gives the relay another layer, and the relay ends with it.
    tokio::select! {
        () = accept_loop(listener, tls, inputs, carried) => {}
        _ = node_task => {}
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// The bytes that one answer of the node puts on the connection.
    fn sent(answer: Option<QueryAnswer<Vec<u8>>>) -> String {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        runtime.block_on(async {
            let (mut near, mut far) = tokio::io::duplex(4_096);
            respond_answer(&mut near, answer).await;
            let mut read = Vec::new();
            far.read_to_end(&mut read).await.unwrap();
            String::from_utf8(read).unwrap()
        })
    }

    #[test]
    fn a_lane_drops_its_oldest_capsule_and_a_dead_relay_waits_longer_each_time() {
        let lane = Lane::default();
        // The first capsules start the workers of the lane, and no more.
        assert!(lane.queue(vec![0]));
        assert!(lane.queue(vec![1]));
        assert!(!lane.queue(vec![2]));

        // One more than `LANE_HELD` drops the oldest that waits.
        for index in 3..=LANE_HELD {
            assert!(!lane.queue(index.to_be_bytes().to_vec()));
        }

        assert_eq!(lane.take(), Some(vec![1]));
        assert_eq!(lane.take(), Some(vec![2]));
        assert!(!lane.rests());

        // A connection that opens has the whole of `CONNECT_TIME`, and the
        // lane holds nothing back.
        let now = tokio::time::Instant::now();
        assert_eq!(lane.budget(), (None, CONNECT_TIME));

        // One that does not open gives the next try a short time, after a
        // wait that doubles up to `LANE_HOLD_OFF_MAX`.
        lane.connected(false, now);
        assert_eq!(
            lane.budget(),
            (Some(now + LANE_HOLD_OFF), CONNECT_TIME_AFTER_FAILURE)
        );

        lane.connected(false, now);
        assert_eq!(lane.budget().0, Some(now + 2 * LANE_HOLD_OFF));

        for _ in 0..40 {
            lane.connected(false, now);
        }

        assert_eq!(lane.budget().0, Some(now + LANE_HOLD_OFF_MAX));
        lane.connected(true, now);
        assert_eq!(lane.budget(), (None, CONNECT_TIME));

        // A worker that finds nothing ends, and the next capsule starts one.
        let empty = Lane::default();
        assert!(empty.queue(vec![7]));
        assert_eq!(empty.take(), Some(vec![7]));
        assert!(empty.rests());
        assert!(empty.queue(vec![8]));

        // A relay that left the set takes nothing more.
        empty.close();
        assert!(empty.queue(vec![9]));
        assert_eq!(empty.take(), Some(vec![9]));
        assert_eq!(empty.take(), None);
    }

    #[test]
    fn the_gauges_give_the_sum_of_the_counted_links() {
        let mut gauges = Gauges::default();
        let (one, _one_out, one_queued) = LinkWriter::new(LINK_BACKLOG);
        let (two, _two_out, two_queued) = LinkWriter::new(RELAY_LINK_BACKLOG);
        gauges.insert_link(1, one.queued.clone(), one.limit);
        gauges.insert_link(2, two.queued.clone(), two.limit);
        one_queued.store(3 << 20, Ordering::Relaxed);
        two_queued.store(5 << 20, Ordering::Relaxed);

        // NET-377: the sum of the links that the node counts, and no other.
        assert_eq!(gauges.total(&mut |link| link == 1), Some(3 << 20));

        // A sum younger than `TOTAL_AGE` serves again, and a later one counts
        // the links again.
        assert_eq!(gauges.total(&mut |_| true), Some(3 << 20));
        std::thread::sleep(TOTAL_AGE);
        assert_eq!(gauges.total(&mut |_| true), Some(8 << 20));
        gauges.remove_link(2);
        std::thread::sleep(TOTAL_AGE);
        assert_eq!(gauges.total(&mut |_| true), Some(3 << 20));
    }

    #[test]
    fn a_link_whose_backlog_drains_too_slowly_ends_after_one_window() {
        const WINDOW_BYTES: usize = LINK_DRAIN_RATE * 60;
        let start = tokio::time::Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let full = LINK_DRAIN_MARK + 1;

        // NET-364: a backlog below its mark ends nothing.
        let mut watch = DrainWatch::default();
        assert!(!watch.too_slow(at(0), LINK_DRAIN_MARK, 0));
        assert!(!watch.too_slow(at(600), LINK_DRAIN_MARK, 0));

        // A peer that reads about 1 KiB/s above the mark ends at the end
        // of its window, and not before.
        assert!(!watch.too_slow(at(600), full, 0));
        assert!(!watch.too_slow(at(659), full, 59 << 10));
        assert!(watch.too_slow(at(660), full, 60 << 10));

        // A peer that reads `LINK_DRAIN_RATE` keeps its link window after
        // window.
        let mut watch = DrainWatch::default();
        assert!(!watch.too_slow(at(0), full, 0));
        assert!(!watch.too_slow(at(60), full, WINDOW_BYTES));
        assert!(!watch.too_slow(at(120), full, 2 * WINDOW_BYTES));

        // A backlog that fell below the mark starts a new window.
        assert!(!watch.too_slow(at(130), LINK_DRAIN_MARK, 2 * WINDOW_BYTES));
        assert!(!watch.too_slow(at(131), full, 2 * WINDOW_BYTES));
        assert!(!watch.too_slow(at(190), full, 2 * WINDOW_BYTES));
        assert!(watch.too_slow(at(191), full, 2 * WINDOW_BYTES));

        // A check that came late needs the bytes of its real time: the
        // bytes of one window pass no window of 300 s.
        let mut watch = DrainWatch::default();
        assert!(!watch.too_slow(at(0), full, 0));
        assert!(watch.too_slow(at(300), full, WINDOW_BYTES));

        let mut watch = DrainWatch::default();
        assert!(!watch.too_slow(at(0), full, 0));
        assert!(!watch.too_slow(at(300), full, 5 * WINDOW_BYTES));
    }

    // `tokio/test-util` stays out of the graph of `deny.toml`, thus these tests
    // have a feature of their own.
    #[cfg(feature = "paused-clock")]
    mod slow_peers {
        use super::*;

        /// A next hop that this relay dialed, on a socket with a small window.
        struct NextHop {
            writer: LinkWriter,
            inputs: mpsc::Receiver<Input>,
        }

        /// Dials a next hop that reads `rate` bytes each second, and sends one
        /// capsule `answer_after` the first byte of the run. The clock then runs
        /// paused, and a real delay of the loopback fires no timeout.
        async fn next_hop(rate: usize, answer_after: Option<Duration>) -> NextHop {
            let fixture = |name: &str| {
                format!(
                    "{}/../../tests/fixtures/tls/{name}",
                    env!("CARGO_MANIFEST_DIR")
                )
            };

            let acceptor = tls_acceptor(&fixture("leaf.pem"), &fixture("leaf.key")).unwrap();
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(32 << 10).unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let port = socket.local_addr().unwrap().port();
            let listener = socket.listen(8).unwrap();

            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut inbound = Vec::new();
                let mut chunk = vec![0u8; 4_096];

                let request = loop {
                    if let Ok(Some((request, _))) = upgrade::parse_request(&inbound) {
                        break request;
                    }

                    let n = stream.read(&mut chunk).await.unwrap();
                    inbound.extend_from_slice(&chunk[..n]);
                };

                stream
                    .write_all(upgrade::response(&request.key).as_bytes())
                    .await
                    .unwrap();
                stream.flush().await.unwrap();

                if let Some(wait) = answer_after {
                    tokio::time::sleep(wait).await;
                    let mut frame = vec![0u8; 64];
                    let used = websocket::encode(&[7u8; 32], None, &mut frame).unwrap();
                    stream.write_all(&frame[..used]).await.unwrap();
                    stream.flush().await.unwrap();
                }

                if rate == 0 {
                    std::future::pending::<()>().await;
                }

                let mut slice = vec![0u8; rate / 10];
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if stream.read_exact(&mut slice).await.is_err() {
                        break;
                    }
                }
            });

            let (node, mut inputs) = mpsc::channel(64);
            let tls = native::tls_config_with_root_file(&fixture("ca.pem")).unwrap();
            let dial = Dial {
                host: "localhost".into(),
                link_pin: None,
                addr_v4: Some([127, 0, 0, 1]),
                addr_v6: None,
                port,
            };
            tokio::spawn(dial_next([1; 32], dial, 3, tls, node));

            let writer = match inputs.recv().await {
                Some(Input::Dialed { writer, .. }) => writer,
                _ => panic!("no link"),
            };

            // Each idle turn of the runtime moves the clock by one step at most.
            tokio::time::pause();
            tokio::spawn(async {
                loop {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });

            NextHop { writer, inputs }
        }

        impl NextHop {
            /// The seconds until the link closes, inside `horizon` seconds.
            async fn closes_after(&mut self, horizon: u64) -> Option<f64> {
                let start = tokio::time::Instant::now();
                let closed = tokio::time::timeout(Duration::from_secs(horizon), async {
                    while let Some(input) = self.inputs.recv().await {
                        if matches!(input, Input::Closed { .. }) {
                            return;
                        }
                    }
                });

                closed.await.ok().map(|()| start.elapsed().as_secs_f64())
            }

            /// Queues `count` capsules of `len` bytes.
            fn queue(&self, count: usize, len: usize) {
                for _ in 0..count {
                    assert!(self.writer.queue(vec![0u8; len]));
                }
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn a_next_hop_below_the_drain_rate_ends_at_the_end_of_its_window() {
            // NET-364: the times of the code before the groups are 61 s, 68 s,
            // and 124 s. A group of writes then held each peer open for ever.
            for rate in [9_000, 10_000, 1_200] {
                let mut hop = next_hop(rate, None).await;
                hop.queue(1_800, 32_786);

                // A socket stack with a large send buffer takes no byte for
                // 30 s at this rate, and the write timeout then comes first.
                // Thus this test proves `NET-364` on a dialed link on Windows
                // alone, where the link closes at 60 s. On Linux, thus in CI,
                // it proves only `closed <= 70`, because the link of `dial_next`
                // is TLS over a real socket and takes no stream with a small
                // buffer. `an_accepted_link_holds_the_same_bounds` proves the
                // rule on each system, on the link type that takes one.
                let closed = hop.closes_after(150).await.expect("the link stayed open");
                println!("next hop at {rate} B/s closes at {closed:.0} s");
                assert!(closed <= 70.0, "{rate} B/s: {closed} s");
                tokio::time::resume();
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_peer_at_the_drain_rate_keeps_its_link() {
            // NET-364: each byte counts as the socket takes it. A count at the
            // end of a write of 230 KB closed these peers at 60 s.
            for rate in [16_500, 18_500] {
                let (writer, mut node) = accepted_peer(rate).await;
                for _ in 0..300 {
                    assert!(writer.queue(vec![0u8; 32_786]));
                }

                assert_eq!(link_ends_after(&mut node, 190).await, None, "{rate} B/s");
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn a_slow_next_hop_below_the_mark_keeps_its_link() {
            let mut hop = next_hop(3_000, None).await;
            hop.queue(9, 32_786);

            // Each frame takes 11 s, inside its `LINK_WRITE_TIMEOUT`, and the
            // whole write takes 100 s.
            assert_eq!(hop.closes_after(125).await, None);
            assert_eq!(hop.writer.queued.load(Ordering::Relaxed), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn the_timeout_of_a_write_bounds_one_frame() {
            // The cause note of `NET-364`: a peer that ends a `B3` frame in each
            // 30 s keeps its link below the mark, whatever a group holds.
            let (writer, mut node) = accepted_peer(1_200).await;
            for _ in 0..20 {
                assert!(writer.queue(vec![0u8; 32_786]));
            }
            assert_eq!(link_ends_after(&mut node, 200).await, None);

            // A peer that takes 41 s for each frame does not.
            let (writer, mut node) = accepted_peer(800).await;
            for _ in 0..25 {
                assert!(writer.queue(vec![0u8; 32_786]));
            }
            assert!(link_ends_after(&mut node, 200).await.is_some());

            // One group holds many `B1` frames, and it takes far more than the
            // timeout at 300 B/s. Each frame takes about 7 s, thus the link
            // stays: the clock starts again at the end of each frame.
            let (writer, mut node) = accepted_peer(300).await;
            for _ in 0..31 {
                assert!(writer.queue(vec![0u8; 2_048]));
            }
            assert_eq!(link_ends_after(&mut node, 200).await, None);
        }

        #[tokio::test(flavor = "current_thread")]
        async fn a_next_hop_that_reads_nothing_ends_at_the_write_timeout() {
            let mut hop = next_hop(0, None).await;
            hop.queue(6_000, 530);

            // One frame of a write ends the link. A bound for the whole write
            // would take 64 times the timeout, and the drain check 60 s.
            let closed = hop.closes_after(120).await.expect("the link stayed open");
            println!("next hop that reads nothing closes at {closed:.0} s");
            assert!((29.0..=45.0).contains(&closed), "{closed} s");
        }

        #[tokio::test(flavor = "current_thread")]
        async fn a_write_that_waits_for_the_next_hop_stops_no_read() {
            let mut hop = next_hop(0, Some(Duration::from_secs(5))).await;
            hop.queue(1_800, 32_786);

            let start = tokio::time::Instant::now();
            let taken = loop {
                match hop.inputs.recv().await {
                    Some(Input::Capsule { bytes, .. }) => break bytes,
                    Some(Input::Closed { .. }) | None => panic!("no read in the write"),
                    Some(_) => {}
                }
            };

            assert_eq!(taken, vec![7u8; 32]);
            assert!(start.elapsed() < Duration::from_secs(20));
        }

        /// An accepted link over a stream of 8 KiB, whose peer reads `rate`
        /// bytes each second. The clock runs paused.
        async fn accepted_peer(rate: usize) -> (LinkWriter, mpsc::Receiver<Input>) {
            let (inputs, mut node) = mpsc::channel(8);
            let (mut peer, server) = tokio::io::duplex(8 << 10);
            tokio::spawn(serve_connection(server, 7, inputs, Arc::default()));

            let key = [5u8; 16];
            peer.write_all(upgrade::request("relay.example", &key).as_bytes())
                .await
                .unwrap();

            let mut inbound = Vec::new();
            loop {
                let mut chunk = [0u8; 1_024];
                let n = peer.read(&mut chunk).await.unwrap();
                inbound.extend_from_slice(&chunk[..n]);
                if upgrade::parse_response(&inbound, &key).unwrap().is_some() {
                    break;
                }
            }

            let Some(Input::Opened { writer, .. }) = node.recv().await else {
                panic!("the connection did not open");
            };

            tokio::spawn(async move {
                if rate == 0 {
                    std::future::pending::<()>().await;
                }

                let mut slice = vec![0u8; rate / 10];
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if peer.read_exact(&mut slice).await.is_err() {
                        break;
                    }
                }
            });

            (writer, node)
        }

        /// The seconds until `node` hears of the end of the link.
        async fn link_ends_after(node: &mut mpsc::Receiver<Input>, horizon: u64) -> Option<u64> {
            let start = tokio::time::Instant::now();
            let closed = tokio::time::timeout(Duration::from_secs(horizon), async {
                while let Some(input) = node.recv().await {
                    if matches!(input, Input::Closed { .. }) {
                        return;
                    }
                }
            });

            closed.await.ok().map(|()| start.elapsed().as_secs())
        }

        #[tokio::test(start_paused = true)]
        async fn an_accepted_link_holds_the_same_bounds() {
            // NET-364: a peer below the rate ends with its window.
            let (writer, mut node) = accepted_peer(9_000).await;
            for _ in 0..200 {
                assert!(writer.queue(vec![0u8; 32_786]));
            }
            let closed = link_ends_after(&mut node, 150).await.unwrap();
            assert!((59..=63).contains(&closed), "{closed} s");

            // A peer that reads 3 KiB/s below the mark keeps its link, and each
            // frame leaves the count of the backlog as it ends.
            let (writer, mut node) = accepted_peer(3_000).await;
            for _ in 0..9 {
                assert!(writer.queue(vec![0u8; 32_786]));
            }
            assert_eq!(link_ends_after(&mut node, 125).await, None);
            assert_eq!(writer.queued.load(Ordering::Relaxed), 0);

            // A peer that reads nothing ends at the timeout of one frame.
            let (writer, mut node) = accepted_peer(0).await;
            for _ in 0..1_000 {
                assert!(writer.queue(vec![0u8; 530]));
            }
            let closed = link_ends_after(&mut node, 120).await.unwrap();
            assert!((30..=32).contains(&closed), "{closed} s");
        }
    }

    #[test]
    fn the_caps_count_an_address_by_its_host_and_by_its_network() {
        let v4 = |d: u8| IpAddr::from([203, 0, 113, d]);
        // NET-334: an IPv4 address counts whole, and its network is its
        // first 24 bits.
        assert_ne!(address_key(v4(1)), address_key(v4(2)));
        assert_eq!(net_key(v4(1)), net_key(v4(2)));
        assert_ne!(net_key(v4(1)), net_key(IpAddr::from([203, 0, 114, 1])));

        // One host holds each IPv6 address below its first 64 bits, and
        // the network is the first 48 bits.
        let v6 = |subnet: u16, host: u16| IpAddr::from([0x2001, 0xdb8, 0x1, subnet, 0, 0, 0, host]);
        assert_eq!(address_key(v6(1, 1)), address_key(v6(1, 2)));
        assert_ne!(address_key(v6(1, 1)), address_key(v6(2, 1)));
        assert_eq!(net_key(v6(1, 1)), net_key(v6(2, 1)));
        assert_ne!(
            net_key(v6(1, 1)),
            net_key(IpAddr::from([0x2001, 0xdb8, 0x2, 1, 0, 0, 0, 1]))
        );

        // An IPv4 address and the IPv6 address that maps it are one.
        let mapped = IpAddr::from([0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7101]).to_canonical();
        assert_eq!(address_key(mapped), address_key(v4(1)));
    }

    #[test]
    fn a_write_takes_one_capsule_at_the_least_and_stays_inside_its_bytes() {
        let small = vec![0u8; 530];
        let large = vec![0u8; 32_786];

        assert_eq!(capsules_of_write(&vec![small; 64]), 64);

        // A `B1` write fills one write of the socket, and each frame stays
        // whole in it (`WIR-225`).
        assert_eq!(capsules_of_write(&vec![vec![0u8; 2_066]; 64]), 31);

        // A `B3` capsule goes alone, as on a link with no group.
        assert_eq!(capsules_of_write(&vec![large.clone(); 64]), 1);
        assert_eq!(capsules_of_write(&[large]), 1);
    }

    #[test]
    fn a_query_that_names_another_relay_gets_403_with_no_body() {
        // REL-180, REL-192: the refusal is 403 with a length of 0, and it
        // is not the 429 of a query above the bound.
        let elsewhere = sent(Some(QueryAnswer::Elsewhere));
        assert!(elsewhere.starts_with("HTTP/1.1 403 "));
        assert!(elsewhere.contains("\r\nContent-Length: 0\r\n"));
        assert!(elsewhere.ends_with("\r\n\r\n"));

        // REL-187: the bound keeps its own status.
        let above = sent(Some(QueryAnswer::Above));
        assert!(above.starts_with("HTTP/1.1 429 "));
        assert!(above.ends_with("\r\n\r\n"));

        let given = sent(Some(QueryAnswer::Given(vec![b'a', b'b'])));
        assert!(given.starts_with("HTTP/1.1 200 "));
        assert!(given.ends_with("\r\n\r\nab"));
        assert!(sent(None).starts_with("HTTP/1.1 503 "));
    }

    /// One capsule of a peer, as one masked frame.
    fn peer_frame(capsule: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; websocket::frame_len(capsule.len(), true)];
        let used = websocket::encode(capsule, Some(&[9, 8, 7, 6]), &mut frame).unwrap();
        frame.truncate(used);
        frame
    }

    #[tokio::test]
    async fn a_stream_that_holds_a_write_until_its_flush_gets_each_flush() {
        const CAPSULE_LEN: usize = 512;
        let (inputs, mut node) = mpsc::channel(8);
        let (mut peer, server) = tokio::io::duplex(8 * CAPSULE_LEN);
        // The buffer holds each write until a flush, as a TLS session does
        // for a record that its socket did not take.
        let held = tokio::io::BufWriter::with_capacity(64 * CAPSULE_LEN, server);
        tokio::spawn(serve_connection(held, 7, inputs, Arc::default()));

        let key = [5u8; 16];
        peer.write_all(upgrade::request("relay.example", &key).as_bytes())
            .await
            .unwrap();

        let wait = Duration::from_secs(5);
        let mut inbound = Vec::new();
        let upgraded = async {
            loop {
                let mut chunk = [0u8; 1_024];
                let n = peer.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the relay closed the stream");
                inbound.extend_from_slice(&chunk[..n]);
                if let Some(used) = upgrade::parse_response(&inbound, &key).unwrap() {
                    inbound.drain(..used);
                    break;
                }
            }
        };

        tokio::time::timeout(wait, upgraded)
            .await
            .expect("the answer to the upgrade stayed in the stream");

        let Some(Input::Opened { writer, .. }) = node.recv().await else {
            panic!("the connection did not open");
        };

        // One capsule with no capsule after it, as the answer to a build
        // cell is.
        assert!(writer.queue(vec![2u8; CAPSULE_LEN]));

        let mut out = vec![0u8; 2 * CAPSULE_LEN];
        let taken = async {
            loop {
                if let Some((len, _)) = websocket::decode(&inbound, false, &mut out).unwrap() {
                    break len;
                }

                let mut chunk = [0u8; 1_024];
                let n = peer.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the relay closed the stream");
                inbound.extend_from_slice(&chunk[..n]);
            }
        };

        let len = tokio::time::timeout(wait, taken)
            .await
            .expect("the last capsule stayed in the stream");

        assert_eq!(out[..len], [2u8; CAPSULE_LEN]);
    }

    #[tokio::test]
    async fn a_write_that_waits_for_the_peer_stops_no_read() {
        const CAPSULES: usize = 64;
        const CAPSULE_LEN: usize = 1_024;
        let (inputs, mut node) = mpsc::channel(8);
        // The stream holds four capsules in each direction.
        let (mut peer, server) = tokio::io::duplex(4 * CAPSULE_LEN);
        tokio::spawn(serve_connection(server, 7, inputs, Arc::default()));

        let key = [5u8; 16];
        peer.write_all(upgrade::request("relay.example", &key).as_bytes())
            .await
            .unwrap();

        let mut inbound = Vec::new();
        loop {
            let mut chunk = [0u8; 1_024];
            let n = peer.read(&mut chunk).await.unwrap();
            inbound.extend_from_slice(&chunk[..n]);
            if let Some(used) = upgrade::parse_response(&inbound, &key).unwrap() {
                inbound.drain(..used);
                break;
            }
        }

        let Some(Input::Opened { writer, .. }) = node.recv().await else {
            panic!("the connection did not open");
        };

        // The relay holds more for the peer than the stream takes, and the
        // peer reads nothing, thus the write of the relay waits.
        for _ in 0..CAPSULES {
            assert!(writer.queue(vec![2u8; CAPSULE_LEN]));
        }

        // The peer sends more than the stream takes before it reads. The
        // relay reads each capsule while its own write waits.
        let sends = async {
            for _ in 0..CAPSULES {
                peer.write_all(&peer_frame(&[1u8; CAPSULE_LEN]))
                    .await
                    .unwrap();
            }
        };

        let takes = async {
            let mut taken = 0;
            while taken < CAPSULES {
                match node.recv().await {
                    Some(Input::Capsule { link: 7, bytes }) => {
                        assert_eq!(bytes, vec![1u8; CAPSULE_LEN]);
                        taken += 1;
                    }
                    _ => panic!("the connection closed"),
                }
            }
        };

        let both = async { tokio::join!(sends, takes) };
        tokio::time::timeout(Duration::from_secs(5), both)
            .await
            .expect("the relay read nothing while its write waited");

        // The peer reads then, and it gets each capsule of the relay.
        let mut out = vec![0u8; 2 * CAPSULE_LEN];
        for _ in 0..CAPSULES {
            let len = loop {
                if let Some((len, used)) = websocket::decode(&inbound, false, &mut out).unwrap() {
                    inbound.drain(..used);
                    break len;
                }

                let mut chunk = [0u8; 4_096];
                let n = peer.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the relay closed the stream");
                inbound.extend_from_slice(&chunk[..n]);
            };
            assert_eq!(out[..len], [2u8; CAPSULE_LEN]);
        }
    }

    /// A store in RAM that counts its commits.
    #[derive(Default)]
    struct CountedStore {
        commits: Arc<AtomicUsize>,
        held: Arc<Mutex<crate::store::Loaded>>,
    }

    impl RelayStore for CountedStore {
        fn load(&mut self) -> Result<crate::store::Loaded, crate::store::StoreFault> {
            Ok(self.held.lock().unwrap().clone())
        }

        fn commit(
            &mut self,
            changes: &[crate::store::StoreChange],
        ) -> Result<(), crate::store::StoreFault> {
            self.commits.fetch_add(1, Ordering::Relaxed);
            let mut held = self.held.lock().unwrap();
            for change in changes {
                held.apply(change);
            }
            Ok(())
        }
    }

    /// A queue relay with one queue, and `count` capsules that each deposit
    /// one digest into it with no session (`WIR-526`). Each deposit stores a
    /// record.
    fn deposit_bench(count: u8) -> (RelayNode, Vec<Vec<u8>>) {
        use umbra_core::{notify::digest::NotifyDigest, session::channel::Outbound as Sealing};
        use umbra_crypto::{
            handshake::nk::RelayStatic,
            stored::Writer,
            x25519::{PublicKey as XPublic, StaticSecret},
        };
        use umbra_queue::relay::queue::{Queue, QueueKeys};
        use umbra_wire::{
            address::QueueAddress,
            capsule::{self, CapsuleType},
            queue::L6Kind,
        };

        let now = unix_now();
        let qs = StaticSecret::from([0x51; 32]);
        let keys = QueueKeys {
            recipient_id: [0x52; 32],
            sender_id: [0x53; 32],
            qr_auth_pk: [0x54; 32],
            qs_auth_pk: *XPublic::from(&qs).as_bytes(),
        };
        let mut head = Writer::new();
        Queue::new(keys, now).export_head(&mut head);

        let mut loaded = crate::store::Loaded::default();
        loaded.queues.insert(
            [0x52; 32],
            crate::store::StoredQueue {
                head: head.finish(),
                records: Vec::new(),
            },
        );

        let static_secret = StaticSecret::from([0xB5; 32]);
        let relay = RelayStatic {
            s: *XPublic::from(&static_secret).as_bytes(),
            relay_id: [0xB5; 32],
        };
        let relay_key = relay.s;
        let node = RelayNode::restored(
            crate::node::Config {
                relay,
                static_secret,
                layer: 3,
                chunk_capacity: 0,
            },
            loaded,
        );

        let address = QueueAddress {
            relay_id: [0xB5; 32],
            sender_id: [0x53; 32],
            qs_auth_sk: Secret::new([0x51; 32]),
            qe: Secret::new([0x55; 32]),
        };

        let mut capsules = Vec::new();
        for index in 0..count {
            let mut inner = [0u8; 34];
            let used = NotifyDigest {
                id: [0x56; 32],
                post_count: 1,
            }
            .encode(&mut inner)
            .unwrap();

            let sealed = Sealing::new(&address)
                .seal_record(L6Kind::NotifyDigest, &inner[..used], [index; 12])
                .unwrap();
            let encoded = sealed.sign(&relay_key, [index; 16]).unwrap();

            let mut bytes = vec![0u8; capsule::HEADER_LEN + encoded.len()];
            let used = capsule::encode(CapsuleType::Deposit, &encoded, &mut bytes).unwrap();
            bytes.truncate(used);
            capsules.push(bytes);
        }

        (node, capsules)
    }

    fn opened(link: LinkId) -> Input {
        let (writer, _, _) = LinkWriter::new(RELAY_LINK_BACKLOG);
        Input::Opened {
            link,
            writer,
            source: None,
        }
    }

    /// Gives `burst` to `node` in one channel that is full before the node
    /// task reads it. The result is the count of the records of the queue of
    /// [`deposit_bench`] and the count of the commits.
    async fn run_burst(node: RelayNode, burst: Vec<Input>) -> (usize, usize) {
        let (inputs, node_inputs) = mpsc::channel(INPUTS_PER_COMMIT);
        for input in burst {
            inputs.try_send(input).ok().unwrap();
        }
        drop(inputs);

        let store = CountedStore::default();
        let commits = store.commits.clone();
        let held = store.held.clone();
        let (requests, _requests) = mpsc::unbounded_channel();
        run_node(node, node_inputs, requests, 1_000, Box::new(store)).await;

        let records = held
            .lock()
            .unwrap()
            .queues
            .get(&[0x52; 32])
            .map_or(0, |queue| queue.records.len());
        (records, commits.load(Ordering::Relaxed))
    }

    #[tokio::test]
    async fn a_burst_of_inputs_takes_one_commit() {
        const BURST: u8 = 16;
        let (node, capsules) = deposit_bench(BURST);

        // Each deposit comes on a connection of its own, which ends at once.
        let mut burst = Vec::new();
        for (link, bytes) in (4..).zip(capsules) {
            burst.push(opened(link));
            burst.push(Input::Capsule { link, bytes });
            burst.push(Input::Closed { link });
        }

        // NET-298: the records of the burst are durable, and one sync of
        // the disk took them all. Before this, each deposit took its own.
        assert_eq!(run_burst(node, burst).await, (usize::from(BURST), 1));
    }

    #[tokio::test]
    async fn a_link_that_the_node_closed_gives_the_node_nothing_more() {
        let (node, capsules) = deposit_bench(2);
        let [first, second] = <[_; 2]>::try_from(capsules).unwrap();

        // NET-332: the second capsule does not parse, thus the node closes
        // the link and forgets its budgets. The capsule after it waited in
        // the channel. Before this, the node served it with new budgets.
        let burst = vec![
            opened(4),
            Input::Capsule {
                link: 4,
                bytes: first,
            },
            Input::Capsule {
                link: 4,
                bytes: vec![0xFF],
            },
            Input::Capsule {
                link: 4,
                bytes: second,
            },
            Input::Closed { link: 4 },
        ];
        assert_eq!(run_burst(node, burst).await.0, 1);
    }
}
