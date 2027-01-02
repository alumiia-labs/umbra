//! One client as a state machine: the session link to its guard, the
//! build of one circuit through three relays, the queues that it makes,
//! the contact setup of [`super::contact`], and the pairwise channels.
//!
//! The node reads no clock, draws no random value, and opens no socket.
//! The runtime gives it each capsule that arrives and sends each capsule
//! that [`ClientNode::take_capsules`] returns.
//!
//! One circuit serves at most `MAX_QUEUES_PER_SESSION` inbound queues
//! (`NET-022`), thus the node builds one more circuit when each one is full,
//! and it divides the stored queues again at each run (`NET-024`). Each
//! circuit takes its chain from the path selection of Part 3 §3.4.6, and
//! the circuits take chains that differ where the relay set permits it
//! (`NET-023`).

use alloc::{
    boxed::Box,
    collections::{btree_map::Entry, BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};

use umbra_crypto::{
    auth::CommandAuthKey,
    dead::DeadChannel,
    handshake::{nk::RelayStatic, xk::SessionKeys},
    hierarchy::RootIdentity,
    kem::KeyPair,
    rand_core::CryptoRng,
    ratchet::{braid::Ratchet, codeword::Width, dr::Role},
    secret::Secret,
    stored::{Reader, Writer},
    x25519::StaticSecret,
    zeroize::Zeroizing,
};
use umbra_onion::{
    build::{build_cell_body, read_cell_body, Pending, BUILD_BUCKET, HELLO_LEN},
    circuit::CircuitBuild,
    CIRCUIT_BUILD_TIMEOUT, CIRCUIT_MAX_AGE, CIRCUIT_MAX_CELLS, HOPS,
};
use umbra_queue::{params::MAX_QUEUES_PER_SESSION, Reject};
use umbra_transport::link::ClientLink;
use umbra_wire::{
    address::{QueueAddress, LEN as QUEUE_ADDRESS_LEN},
    admission::Admission,
    app::{guard::RenewalGuard, AppKind, AppMessage, Channel},
    bucket::{Bucket, COMMAND_HEADER},
    capsule,
    cell::{pad_body, Cell, CellCommand},
    command::{iblob_parse, Cmd, Command, IdsPayload, LINK_ID_LEN},
    group::{
        encode_gsub, split_gmsg, GkeyPayload, GnewPayload, GroupCmd, GseqPayload, GKEY_LEN,
        GNEW_NONE_LEN, NOTIFY_REGISTRATION_LEN,
    },
    queue::{L6Kind, RenewalRecord},
    session::SessionControl,
};

use super::{
    batch::{smallest_bucket, Range},
    channel::{
        get_blob_command, new_queue_command, Inbound, Opened, Outbound, PairwiseChannel, Received,
        Sealed,
    },
    circuit::{CircuitSession, Event as CircuitEvent},
    contact::{Invitee, Inviter, FLIGHT_1, FLIGHT_2},
    faults::{LinkFaults, REPORT_WAIT},
};
use crate::{
    abuse::pow::Made,
    attach::{
        command::{ChunkCmd, CrepPayload, RegisterPayload, ReplicaTarget, PROOF_LEN, TOKEN_LEN},
        seal::{self, relay_hint},
        CHUNK_SIZE,
    },
    directory::{
        bloc::BlocId,
        path::{select_avoiding, weighted_order, Candidate},
        removal::LinkRemoval,
    },
    identity::{
        invitation::{Bundle, Fragment, FRAGMENT_LEN},
        keychange::sweep_delay,
        verify::Ceremony,
    },
    Error,
};

/// The privacy mode of a circuit (Part 3 §3.9).
pub use umbra_onion::build::DelayClass;

/// A contact of this client, by the `RecipientId` of the queue that the
/// client reads for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContactId(pub [u8; 32]);

/// What the node tells the runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The circuit holds its three hops, and commands can go.
    CircuitReady,
    /// An invitation is ready. The user gives the bundle to the other
    /// party out of band.
    Invitation {
        /// The handle of the call that asked for it.
        handle: u64,
        /// The encoded bundle of Part 5 §5.4.1.
        bundle: Vec<u8>,
    },
    /// The relay holds the blob of an invitation. The user gives the link
    /// of this fragment to the other party (Part 4 §4.3.1).
    InvitationLink {
        /// The handle of the call that asked for it.
        handle: u64,
        /// The 68 bytes of the fragment.
        fragment: Vec<u8>,
    },
    /// The relay holds no blob for a link: a second party fetched it
    /// first, it passed `INVITE_TTL`, or it does not open under the link.
    /// The user learns it, because a fetch by a second party is an attack
    /// that the two parties detect (`IDN-023`). A bundle that gives no
    /// flight 1 ends in the same way: its invitation is of no use.
    InvitationGone {
        /// The handle of the call that gave the link.
        handle: u64,
    },
    /// The two nonces of a verification ceremony are here, and the two
    /// users compare this code (Part 4 §4.5.2). The code alone verifies
    /// nothing (`IDN-148`).
    VerificationCode {
        /// The contact.
        contact: ContactId,
        /// The six-digit code.
        code: u32,
    },
    /// A ceremony that held the commit of the peer ended at a new start
    /// of that peer (Part 4 `IDN-170`). Its code verifies nothing more,
    /// and a new ceremony needs a new action of the user.
    VerificationEnded {
        /// The contact.
        contact: ContactId,
    },
    /// The handshake with a contact finished on this side.
    ContactReady {
        /// The contact.
        contact: ContactId,
        /// The static X25519 key of the peer, for the verification of
        /// Part 4 §4.5.
        peer_static: [u8; 32],
        /// Whether the channel is the sync channel of another device of
        /// this set (Part 7 `DEV-286`), which no view shows as a contact.
        is_device: bool,
    },
    /// An application record arrived. The runtime commits it and then
    /// calls [`ClientNode::acknowledge`] (`WIR-115`).
    Message {
        /// The contact.
        contact: ContactId,
        /// The `AppMessage` bytes.
        app: Vec<u8>,
    },
    /// A relay acknowledged a record of [`ClientNode::send`].
    Accepted {
        /// The handle of the send.
        handle: u64,
    },
    /// A relay under load asked for a credential for the `NEW` of this
    /// handle (`ABU-048`). The runtime answers with
    /// [`ClientNode::admit_queue`].
    AdmissionAsked {
        /// The handle of the call that made the queue.
        handle: u64,
    },
    /// A relay rejected a command.
    Rejected {
        /// The handle of the call.
        handle: u64,
        /// The reason of the `NACK`.
        reason: Reject,
    },
    /// The `QUOTA` that accepted a `SEND` named the room that stays in the
    /// queue (Part 3 `NET-017`). An [`ClientEvent::Accepted`] with the same
    /// handle follows it.
    Room {
        /// The handle of the call.
        handle: u64,
        /// The records that the queue can still take.
        remaining: u32,
    },
    /// The answer to a chunk command of [`ClientNode::chunk`].
    Chunk {
        /// The handle of the call.
        handle: u64,
        /// What the relay did.
        outcome: ChunkOutcome,
    },
    /// The answer to a group-queue command of [`ClientNode::group`].
    Group {
        /// The handle of the call.
        handle: u64,
        /// What the relay did.
        outcome: GroupOutcome,
    },
    /// One record of a group queue that this device subscribed to. The
    /// relay gives it at the `GSUB` and at each later post (`WIR-387`,
    /// `WIR-388`).
    GroupRecord {
        /// The group queue that carried it.
        group_queue_id: [u8; 32],
        /// The sequence of that replica. It is no order across replicas
        /// and no message identifier (`WIR-382`, `WIR-383`).
        seq: u32,
        /// The `GroupQueueRecord` bytes.
        record: Vec<u8>,
    },
    /// A circuit failed its check or its build, or a relay ended it. The
    /// run lives on while [`ClientNode::has_circuit`] holds, and the
    /// runtime starts a new run with no circuit left.
    CircuitLost,
    /// A notify queue of Part 8 §8.5.2 exists at its relay. The caller
    /// registers `address` with each replica of its group by `GNREG`.
    NotifyQueue {
        /// The handle that [`ClientNode::make_notify_queue`] gave.
        handle: u64,
        /// The `RecipientId` of the queue.
        recipient_id: [u8; 32],
        /// The encoded `QueueAddress` that a relay writes to.
        address: Vec<u8>,
    },
    /// A digest arrived on a notify queue (`NTF-107`): the records of a
    /// group queue since the last digest.
    Digest {
        /// The notify queue.
        recipient_id: [u8; 32],
        /// The `GroupQueueId` (`NTF-099`).
        id: [u8; 32],
        /// The records since the last digest.
        post_count: u8,
    },
    /// The relay of an inbound queue drew the `notifier_id` of its `NKEY`
    /// (Part 8 §8.2.4). A watch names the queue by it (`NTF-142`).
    NotifierId {
        /// The queue.
        recipient_id: [u8; 32],
        /// The `notifier_id`.
        notifier_id: [u8; 32],
    },
    /// A relay sent the blob of one arrival on a watch (`NTF-144`).
    Wake {
        /// The `notifier_id` of the watch.
        notifier_id: [u8; 32],
        /// The blob of Part 8 §8.2.2.
        blob: Vec<u8>,
    },
    /// The relay of an inbound queue answered its `NKEY` with its
    /// notification key (`NTF-112`). The caller seals the binding of the
    /// queue to it and sends it with [`ClientNode::bind_queue`].
    NotifyKey {
        /// The queue.
        recipient_id: [u8; 32],
        /// The `UMBRA-KEM` public key of the relay.
        relay_ntf_pk: Vec<u8>,
    },
    /// A circuit came near `CIRCUIT_MAX_AGE` or `CIRCUIT_MAX_CELLS`, at
    /// which each relay of it ends it with no cell (`NET-320`, `NET-321`),
    /// and no spare circuit took its place. The runtime ends the run and
    /// starts a new one at once, and nothing failed.
    CircuitAged,
    /// A renewal replaced the channel of a contact (Part 3 §3.2.6). Each
    /// record with no delivery receipt goes again.
    ChannelRenewed {
        /// The contact.
        contact: ContactId,
    },
    /// A renewal bundle of the peer came with no proof of the guard that
    /// this device holds (`NET-355`). The bundle waits, no handshake runs,
    /// and the user answers with [`ClientNode::answer_renewal`].
    RenewalAsked {
        /// The contact.
        contact: ContactId,
    },
    /// The bundle of [`ClientEvent::RenewalAsked`] waits no more for the
    /// user: its offer ended, or a bundle with the proof renewed the
    /// channel.
    RenewalAskEnded {
        /// The contact.
        contact: ContactId,
    },
    /// The peer gave a new address in a record of kind `0x33` that opened
    /// under the ratchet (`NET-179`). The channel writes to it from here
    /// on. A dead channel lives again (`NET-190`). No other record and no
    /// dead-channel blob gives this event.
    PeerMoved {
        /// The contact.
        contact: ContactId,
    },
    /// The address of the inbound queue of this device left for the
    /// candidate address of a contact (`NET-191`). Or a relay answered the
    /// bundle of a renewal that went there (`NET-330`). The caller stores
    /// that, thus no later run sends to that candidate again.
    CandidateSent {
        /// The contact.
        contact: ContactId,
    },
    /// A relay answered the record that a cover slot carried for the
    /// caller: a batch of receipts or a digest. The answer is its `QUOTA`,
    /// or a refusal that sends no record again (`NET-217`). The caller
    /// erases the batch at this event and not before (`NET-054`).
    Carried {
        /// What the slot carried.
        slot: CoverSlot,
        /// The number of the record, as [`ClientNode::carried_serial`] gave
        /// it after the slot.
        serial: u64,
    },
    /// A relay refused a `SEND` to a contact with `REJECTED`: the queue of
    /// the peer is gone, and the channel is dead (Part 3 §3.2.6).
    ChannelDead {
        /// The contact.
        contact: ContactId,
    },
    /// A contact reads a new inbound queue, and its address went to the
    /// peer. The dead-channel blob of `NET-183` names it.
    QueueRotated {
        /// The contact.
        contact: ContactId,
        /// The encoded `QueueAddress` of the new queue.
        address: Vec<u8>,
    },
    /// An inbound queue of a contact ended at the end of its rotation
    /// (`NET-178`). Its push binding goes with it.
    QueueEnded {
        /// The `RecipientId` of the queue.
        queue: [u8; 32],
    },
    /// A rendezvous queue of Part 9 §9.6 exists at its relay. The caller
    /// publishes `address` in an entry of the directory.
    RendezvousQueue {
        /// The handle that [`ClientNode::make_rendezvous_queue`] gave.
        handle: u64,
        /// The `RecipientId` of the queue.
        recipient_id: [u8; 32],
        /// The encoded `QueueAddress` that a stranger writes to.
        address: Vec<u8>,
    },
    /// A hello arrived on a rendezvous queue: the sealed envelope of
    /// `DIS-143`, which the caller opens with the key of the entry.
    Hello {
        /// The rendezvous queue.
        queue: [u8; 32],
        /// The envelope.
        envelope: Vec<u8>,
    },
    /// The report queue of an authority exists at its relay (`REL-166`).
    /// The caller publishes `address` in a `ReportQueue`.
    ReportQueue {
        /// The handle that [`ClientNode::make_report_queue`] gave.
        handle: u64,
        /// The `RecipientId` of the queue.
        recipient_id: [u8; 32],
        /// The encoded `QueueAddress` that a client writes to.
        address: Vec<u8>,
    },
    /// A `SealedReport` arrived on the report queue (`WIR-536`).
    LinkFault {
        /// The report queue.
        queue: [u8; 32],
        /// The sealed report.
        sealed: Vec<u8>,
    },
    /// A relay took a hello for a rendezvous queue, and its invitation
    /// waits for flight 1 of the addressee (`DIS-087`). A hello that no
    /// relay took gives [`ClientEvent::Rejected`].
    HelloSent {
        /// The handle that [`ClientNode::hello`] gave.
        handle: u64,
    },
}

/// One chunk command of Part 12 §12.3.3 for one relay.
pub enum ChunkJob {
    /// `CNEW`, or `BNEW` for a chunk of the backup class.
    Register {
        /// `cred_sk` of the chunk (`ATT-034`).
        cred: StaticSecret,
        /// The public half of `read_sk` (`ATT-037`).
        read_pk: [u8; 32],
        /// Whether the chunk is of the backup class (`ATT-131`).
        is_backup: bool,
    },
    /// `CPUT`.
    Put {
        /// `cred_sk` of the chunk.
        cred: StaticSecret,
        /// The token that the `CID` of this relay gave (`ATT-042`).
        storage_token: [u8; TOKEN_LEN],
        /// The chunk, `CHUNK_SIZE` bytes.
        chunk: Vec<u8>,
    },
    /// `CREP`, to the relay that took the `CPUT` (`ATT-098`).
    Replicate {
        /// `cred_sk` of the chunk.
        cred: StaticSecret,
        /// Each other replica relay with its token (`ATT-100`).
        targets: Vec<ReplicaTarget>,
        /// The chunk, for the proof of the answer (`ATT-188`).
        chunk: Vec<u8>,
    },
    /// `CVFY`. The node draws the nonce (`ATT-114`).
    Verify {
        /// `cred_sk` of the chunk.
        cred: StaticSecret,
        /// The chunk, for the proof that the relay must give (`ATT-117`).
        chunk: Vec<u8>,
    },
    /// `CGET`.
    Fetch {
        /// `read_sk` of the chunk.
        read: StaticSecret,
    },
    /// `CRNW`. It has no answer (`ATT-126`), thus no event follows.
    Renew {
        /// `read_sk` of the chunk.
        read: StaticSecret,
    },
    /// `CDEL`.
    Erase {
        /// `cred_sk` of the chunk.
        cred: StaticSecret,
    },
}

/// One chunk command that left a transfer, for the timing of a test over
/// real sockets. The node reads no clock, thus the caller stamps it.
#[cfg(feature = "sockets-test")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkMark {
    /// The handle of the answer.
    pub handle: u64,
    /// The command.
    pub kind: ChunkKind,
    /// The relay.
    pub relay: [u8; 32],
    /// The chunk.
    pub chunk_id: [u8; 32],
}

/// The command of a [`ChunkMark`].
#[cfg(feature = "sockets-test")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChunkKind {
    /// `CNEW` or `BNEW`.
    Register,
    /// `CPUT`.
    Put,
    /// `CREP`.
    Replicate,
    /// `CVFY`.
    Verify,
    /// `CGET`.
    Fetch,
    /// `CRNW` or `CDEL`.
    Other,
}

/// The credential of a `GNEW` (Part 13 §13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payment {
    /// No credential, which a relay with an effort of 0 takes (`ABU-047`).
    Free,
    /// A cross-relay token of §13.3.1.
    Token(Vec<u8>),
    /// A proof of work at the challenge of the relay that this device
    /// holds (`ABU-014`).
    Work,
}

/// One group-queue command of Part 6 §6.4.5 for one relay. Each command
/// carries the credential that authorizes it (`NET-229`).
pub enum GroupJob {
    /// `GNEW`. The creator signs it under the `own_sk` of its own payload
    /// (`WIR-517`), and the relay draws the `GroupQueueId`.
    Create {
        /// The reader credential of epoch 1.
        read_pk: [u8; 32],
        /// The writer credential of epoch 1.
        write_pk: [u8; 32],
        /// The owner credential, which the creator drew (`NET-231`).
        own: StaticSecret,
        /// What the `GNEW` carries: nothing in the steady state, and a
        /// token or a proof of work after a relay under load refused it
        /// (`ABU-048`).
        payment: Payment,
    },
    /// `GPOST`.
    Post {
        /// `write_sk` of the epoch.
        write: StaticSecret,
        /// One `GroupQueueRecord`, filled to its bucket (`WIR-370`).
        record: Vec<u8>,
    },
    /// `GSUB`. The relay emits each record above `from_seq`, and then each
    /// record that it accepts while the session lives.
    Subscribe {
        /// `read_sk` of the epoch.
        read: StaticSecret,
        /// The cursor of this device for this replica (`NET-236`).
        from_seq: u32,
    },
    /// `GUNSUB`.
    Unsubscribe {
        /// `read_sk` of the epoch.
        read: StaticSecret,
    },
    /// `GKEY`, which an admin sends at a rotation.
    Rotate {
        /// `own_sk`, which authorizes the command.
        own: StaticSecret,
        /// The owner credential after the command, or none to keep the
        /// present one (`WIR-522`).
        next_own_pk: Option<[u8; 32]>,
        /// The reader credential of the new epoch.
        read_pk: [u8; 32],
        /// The writer credential of the new epoch.
        write_pk: [u8; 32],
    },
    /// `GDEL`, which an admin sends to close the group.
    Delete {
        /// `own_sk`.
        own: StaticSecret,
    },
    /// `GNREG` or `GNUNREG` of the notify queue of this device (`NTF-093`).
    Notify {
        /// `read_sk` of the epoch.
        read: StaticSecret,
        /// The encoded `QueueAddress` of the notify queue.
        queue: Vec<u8>,
        /// Whether the registration starts or ends.
        on: bool,
    },
}

impl GroupJob {
    /// Whether the lengths of the command are those of its form.
    fn check(&self) -> Result<(), Error> {
        let is_sound = match self {
            // WIR-370: the record fills the row of its bucket.
            Self::Post { record, .. } => {
                smallest_bucket(record.len().saturating_add(COMMAND_HEADER))
                    .is_some_and(|bucket| bucket.group_record() == record.len())
            }
            Self::Notify { queue, .. } => queue.len() == NOTIFY_REGISTRATION_LEN.saturating_sub(1),
            _ => true,
        };

        if is_sound {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// What a relay did with a group-queue command. A `GSUB`, a `GUNSUB`, a
/// `GKEY`, a `GDEL`, and the two notify commands have no answer of their
/// own, thus only a `NACK` of one of them gives an outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupOutcome {
    /// The relay made the group queue, and this is its `GroupQueueId`.
    Created([u8; 32]),
    /// The relay holds the record under this `seq`. The same bytes again
    /// give the `seq` that it holds (`NET-239`).
    Posted(u32),
    /// The relay refused the command. `WIR-317` gives one reason for an
    /// unknown group queue and for a wrong credential.
    Refused(Reject),
    /// No circuit reached the relay of the command within
    /// `CIRCUIT_BUILD_TIMEOUT`. The command did not leave this device.
    Unreachable,
}

/// What a relay did with a chunk command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// The relay registered the chunk, and this is its `storage_token`.
    Registered([u8; TOKEN_LEN]),
    /// The relay holds the bytes of the `CPUT`, and its proof is right.
    Stored,
    /// The relay took the `CREP`, and its proof is right.
    Replicated,
    /// The proof of a `CVFY` is right.
    Verified,
    /// The chunk of a `CGET`. The caller opens it under the file key.
    Fetched(Vec<u8>),
    /// The relay erased the chunk.
    Erased,
    /// The proof of the relay differs from the one of this device
    /// (`ATT-118`, `ATT-188`).
    WrongProof,
    /// The relay refused the command. `WIR-317` gives one reason for an
    /// unknown chunk and for a wrong credential.
    Refused(Reject),
}

/// The state of the circuit of one slot.
enum Circuit {
    None,
    Building {
        build: Box<CircuitBuild>,
        pending: Box<Pending>,
    },
    Ready(Box<CircuitSession>),
}

/// One circuit, and the inbound queues that its session serves.
struct Slot {
    circuit: Circuit,
    queues: BTreeSet<[u8; 32]>,
    /// The `NEW` commands of this circuit that wait for their `IDS`.
    reserved: usize,
    /// The relay at which the chain must end, for a circuit that serves a
    /// queue of a known relay. A circuit with none ends at each relay of
    /// layer 3.
    exit: Option<[u8; 32]>,
    /// The three relays of the chain, from the first build of this run.
    chain: Option<[[u8; 32]; HOPS]>,
    /// The first tick that saw the build of this circuit run.
    building_since: Option<u64>,
    /// The first tick that saw this circuit build or serve, from which its
    /// age counts.
    born: Option<u64>,
    /// Whether the circuit serves rendezvous queues of Part 9 §9.6 and no
    /// other queue or record (`DIS-014`).
    rendezvous: bool,
    /// The privacy mode of the circuit (Part 3 §3.9). A circuit carries the
    /// traffic of one mode (`NET-028`).
    class: DelayClass,
}

/// The time before `CIRCUIT_MAX_AGE` at which a client ends a circuit
/// (`NET-320`). The age counts from a tick, not from the first `EXTEND`,
/// and a relay sweeps on its own period.
pub const CIRCUIT_AGE_MARGIN: u64 = 60;

/// The cells before `CIRCUIT_MAX_CELLS` at which a client ends a circuit
/// (`NET-321`). A relay paces about one cell each second toward the
/// client, and the client ticks once each second.
pub const CIRCUIT_CELL_MARGIN: u32 = 64;

/// The cells before `CIRCUIT_MAX_CELLS` at which a transfer stops using a
/// circuit (`NET-321`). A relay answers a transfer with no pacing wait
/// (`NET-360`), thus each command that waits brings a cell of the relay.
pub const CIRCUIT_BULK_CELL_MARGIN: u32 = 2_048;

/// The time before the age margin of `NET-320` at which a client starts
/// the build of the circuit that takes the place of an aged one (Part 3
/// §3.4.3, the preemptive build). The time holds a build with its back-off
/// and the wait of the replaced circuit.
pub const CIRCUIT_SPARE_LEAD: u64 = 120;

/// The cells before the cell margin of `NET-321` at which that build
/// starts.
pub const CIRCUIT_SPARE_CELLS: u32 = 512;

/// The most spare circuits that a client builds at one time.
pub const SPARE_CIRCUITS_MAX: usize = 2;

/// The time for which a replaced circuit stays after the new one took its
/// queues. Each `SUB` on the new circuit reaches the queue relay in that
/// time, and each answer on the old circuit arrives. The `DESTROY` of the
/// old circuit follows.
pub const CIRCUIT_RETIRE_WAIT: u64 = 30;

/// A circuit under build that takes the place of the circuit of one slot
/// before that circuit reaches a margin. It is no circuit of the node
/// until it holds its three hops: no queue and no record goes to it.
struct Spare {
    slot: Slot,
    /// The slot whose circuit it replaces.
    of: usize,
    /// The time of its first `EXTEND`, from which its age counts.
    since: u64,
}

/// A circuit that a spare replaced. The node sends nothing new on it, and
/// it reads it until its `DESTROY` leaves.
struct Retiring {
    session: Box<CircuitSession>,
    chain: [[u8; 32]; HOPS],
    /// The slot that it served, which holds the new circuit.
    slot: usize,
    /// The time of its `DESTROY`.
    until: u64,
}

/// What one build cell did to a circuit under build.
enum BuildStep {
    /// The build failed, and the circuit holds no hop.
    Lost,
    /// One more hop answered, and the next `EXTEND` left.
    Extended,
    /// The circuit holds its three hops.
    Ready,
}

/// One circuit of a parked session, with the queues that it served.
struct ParkedCircuit {
    session: Box<CircuitSession>,
    queues: BTreeSet<[u8; 32]>,
    exit: Option<[u8; 32]>,
    chain: [[u8; 32]; HOPS],
    /// The time from which the age of the circuit counts.
    born: u64,
    rendezvous: bool,
    class: DelayClass,
}

/// A session that holds no connection, with each circuit that held its
/// three hops (Part 6 §6.2.3). A later run of the same process continues
/// it with [`ClientNode::resumed`]. The value has no stored form and no
/// copy: it lives in the memory of the process alone (`WIR-549`), and each
/// key of it overwrites itself at its drop.
pub struct ParkedSession {
    link: ClientLink,
    /// The ingress relay that holds the other end.
    ingress: [u8; 32],
    range: Range,
    circuits: Vec<ParkedCircuit>,
    /// Whether a `DEL` went in the session. A run that continues it sends
    /// none (`WIR-045`).
    del_sent: bool,
}

impl ParkedSession {
    /// The count of the circuits that the session keeps.
    pub fn circuits(&self) -> usize {
        self.circuits.len()
    }

    /// Whether the relay answered the pause of the session, thus no frame
    /// is lost and the resume holds.
    pub fn is_clean(&self) -> bool {
        self.link.is_paused()
    }
}

/// A relay that a client can put into a chain: the facts that the
/// invariants of Part 3 §3.4.6 test, and the static key of the handshake.
pub struct RelayInfo {
    /// The facts of the directory entry.
    pub candidate: Candidate,
    /// The static key and the identifier.
    pub key: RelayStatic,
}

/// The relay of a stored queue whose form names none. Such a queue comes
/// from a store of version `0x01`, and it goes to each exit.
const ANY_RELAY: [u8; 32] = [0; 32];

impl Slot {
    fn empty(exit: Option<[u8; 32]>) -> Self {
        Slot {
            circuit: Circuit::None,
            queues: BTreeSet::new(),
            reserved: 0,
            exit,
            chain: None,
            building_since: None,
            born: None,
            rendezvous: false,
            class: DelayClass::default(),
        }
    }

    /// An empty circuit for rendezvous queues.
    fn for_rendezvous(exit: Option<[u8; 32]>) -> Self {
        Slot {
            rendezvous: true,
            ..Slot::empty(exit)
        }
    }

    /// Whether this circuit carries the traffic of the contacts: each
    /// circuit but a rendezvous one.
    fn is_general(&self) -> bool {
        !self.rendezvous
    }

    /// Whether this circuit can serve a queue at `relay`.
    fn ends_at(&self, relay: &[u8; 32]) -> bool {
        match (self.chain, self.exit) {
            _ if *relay == ANY_RELAY => true,
            (Some(chain), _) => chain.last() == Some(relay),
            (None, Some(exit)) => exit == *relay,
            (None, None) => true,
        }
    }

    fn is_ready(&self) -> bool {
        matches!(self.circuit, Circuit::Ready(_))
    }

    /// Whether the circuit is at the margin of `CIRCUIT_MAX_CELLS`
    /// (`NET-321`). A transfer has its own margin.
    fn is_full(&self, is_bulk: bool) -> bool {
        let Circuit::Ready(session) = &self.circuit else {
            return false;
        };

        let (sent, received) = session.cells();
        let margin = if is_bulk {
            CIRCUIT_BULK_CELL_MARGIN
        } else {
            CIRCUIT_CELL_MARGIN
        };
        let full = CIRCUIT_MAX_CELLS.saturating_sub(margin);
        sent >= full || received >= full
    }

    fn has_room(&self) -> bool {
        self.queues.len().saturating_add(self.reserved) < MAX_QUEUES_PER_SESSION
    }

    fn circ_id(&self) -> Option<[u8; 16]> {
        match &self.circuit {
            Circuit::None => None,
            Circuit::Building { build, .. } => Some(build.circ_id()),
            Circuit::Ready(session) => Some(session.circ_id()),
        }
    }
}

/// The record of a `GMSG`, in the bucket that its payload length gives.
/// A payload of another length belongs to no bucket and drops.
fn group_record(group_queue_id: [u8; 32], payload: &[u8]) -> Option<ClientEvent> {
    let bucket = smallest_bucket(payload.len().saturating_add(COMMAND_HEADER))
        .filter(|bucket| bucket.l5_payload() == payload.len())?;
    let (seq, record) = split_gmsg(payload, bucket).ok()?;
    Some(ClientEvent::GroupRecord {
        group_queue_id,
        seq,
        record: record.to_vec(),
    })
}

/// Reads the answer to a chunk command against what the command expects.
fn chunk_outcome(expect: ChunkExpect, cmd: u8, payload: Vec<u8>) -> ChunkOutcome {
    let refused = ChunkOutcome::Refused(Reject::Rejected);
    match (expect, ChunkCmd::from_byte(cmd)) {
        (ChunkExpect::Token, Ok(ChunkCmd::Cid)) => payload
            .as_slice()
            .try_into()
            .map_or(refused, ChunkOutcome::Registered),
        (ChunkExpect::Proof(proof, outcome), Ok(ChunkCmd::Cprf)) => {
            if umbra_crypto::ct_eq(&proof, &payload) {
                outcome
            } else {
                ChunkOutcome::WrongProof
            }
        }
        (ChunkExpect::Data, Ok(ChunkCmd::Cdat)) if payload.len() == CHUNK_SIZE => {
            ChunkOutcome::Fetched(payload)
        }
        _ => refused,
    }
}

/// A link that the user accepted, before its first fetch.
struct LinkFetch {
    fragment: Fragment,
    /// The relay that holds the blob.
    relay: [u8; 32],
    /// The handle of the caller.
    handle: u64,
}

/// Why the client made a queue.
enum Purpose {
    /// The bundle goes to the caller.
    Invite,
    /// The bundle goes to the caller, for the sync channel of a device of
    /// this set (Part 7 `DEV-286`).
    DeviceInvite,
    /// The bundle goes to the relay as a blob, and a link goes to the
    /// caller.
    InviteLink,
    Accept {
        bundle: Zeroizing<Vec<u8>>,
        /// The lock key of the first fetch, which writes to the queue of
        /// the inviter in the place of the `QS_auth` of the bundle.
        lock: Option<Secret<32>>,
        /// Whether the bundle opens the sync channel of a device.
        device: bool,
    },
    /// The notify queue of a group (Part 8 §8.5.2).
    Notify,
    /// A rendezvous queue of Part 9 §9.6.
    Rendezvous,
    /// The report queue of a directory authority (Part 10 §10.4.2). It
    /// lives beside the rendezvous queues, on an ordinary circuit.
    Report,
    /// The queue of a hello of Part 9 §9.6: its bundle goes in a hello to
    /// the rendezvous queue of an entry.
    Hello {
        /// The key of the entry.
        entry_pk: Vec<u8>,
        /// The encoded rendezvous `QueueAddress` of the entry.
        rendezvous: Vec<u8>,
        /// The profile that the hello shows.
        profile: Vec<u8>,
        /// The epoch of Part 13 §13.6, for the proof of work.
        epoch: u32,
        /// A cross-relay token that admits the hello in place of the proof
        /// of work (Part 9 `DIS-132`).
        token: Option<Vec<u8>>,
    },
    /// The queue and the bundle of a channel renewal that this device
    /// offers, as the responder (Part 3 §3.2.6).
    Renew {
        /// The contact.
        contact: [u8; 32],
    },
    /// The queue of this device for a channel renewal that the peer
    /// offered in `bundle`, as the initiator.
    RenewAccept {
        /// The contact.
        contact: [u8; 32],
        /// The bundle of the peer.
        bundle: Zeroizing<Vec<u8>>,
    },
    /// The new inbound queue of a contact (Part 3 §3.2.6, `NET-176`).
    Rotate {
        /// The contact.
        contact: [u8; 32],
        /// The time of the call, which starts the grace of `NET-177`.
        now: u64,
    },
}

impl Purpose {
    /// What ends this purpose when its queue fails: the contact of a
    /// rotation or of a renewal. Each other purpose ends with a rejection
    /// at its caller, as an invitation does.
    fn ending(&self) -> Purpose {
        match self {
            Purpose::Rotate { contact, now } => Purpose::Rotate {
                contact: *contact,
                now: *now,
            },
            Purpose::Renew { contact } | Purpose::RenewAccept { contact, .. } => {
                Purpose::Renew { contact: *contact }
            }
            _ => Purpose::Invite,
        }
    }
}

/// A notify queue of Part 8 §8.5.2: a queue of this device that no contact
/// writes to, where a group-queue relay deposits its digests.
struct NotifyQueue {
    inbound: Inbound,
    relay: [u8; 32],
}

/// The fetch of a blob between its `IGET` and its `IBLOB`.
struct BlobWait {
    fragment: Fragment,
    lock: Secret<32>,
    handle: u64,
}

/// The store of a blob between the `IDS` of its queue and the second
/// `ILINK`.
struct LinkSetup {
    handle: u64,
    fragment: Option<Fragment>,
}

/// The keys of a queue between its `NEW` and its `IDS`.
struct QueueKeys {
    qr_auth: StaticSecret,
    qs_auth: Secret<32>,
    queue_secret: Secret<32>,
    salt: [u8; 16],
    purpose: Purpose,
    handle: u64,
    /// The circuit that carries the `NEW`.
    slot: usize,
    /// `RelaySession_pk` of that circuit. A spare can take the slot before
    /// the `IDS` comes back on the replaced circuit (`NET-288`).
    session_pk: [u8; 32],
    /// Whether the `NEW` carried a token, thus a second `ADMISSION` ends it.
    paid: bool,
}

/// What the answer to a chunk command must hold.
enum ChunkExpect {
    Token,
    /// A `CPRF` with this proof, and the outcome of a right one.
    Proof([u8; PROOF_LEN], ChunkOutcome),
    Data,
}

/// A chunk command that waits for its answer.
struct ChunkWait {
    /// The handle of the caller.
    handle: u64,
    expect: ChunkExpect,
}

/// The command keys that a transfer node keeps. One chunk of an upload sends
/// up to three commands to one relay. The bound is above the chunks that an
/// upload holds open at all of their relays.
const CHUNK_KEYS_MAX: usize = 4_096;

/// A chunk command that waits for a circuit to its relay.
struct HeldChunk {
    relay: [u8; 32],
    chunk_id: [u8; 32],
    handle: u64,
    job: ChunkJob,
    /// The privacy mode of the circuit that takes it (Part 12 `ATT-167`).
    class: DelayClass,
    /// The upload that the command belongs to, for the solution of a
    /// registration (Part 13 `ABU-108`).
    upload: u64,
    /// The solution of a registration of an upload whose caller solves. The
    /// command takes it before it waits for a circuit.
    solution: Option<crate::abuse::pow::PowSolution>,
}

/// A group-queue command that waits for a circuit to its relay.
struct HeldGroup {
    relay: [u8; 32],
    group_queue_id: [u8; 32],
    handle: u64,
    job: GroupJob,
}

/// A watch of a queue that waits for a circuit to its relay (`NTF-142`).
struct HeldWatch {
    relay: [u8; 32],
    notifier_id: [u8; 32],
    notifier: StaticSecret,
}

/// What a group-queue command waits for.
struct GroupWait {
    handle: u64,
    /// Whether the answer is a `GIDS` or a `GSEQ`.
    creates: bool,
    /// A `GSUB`, whose only answer is a `NACK`.
    subscribes: bool,
}

/// The longest wait before a build again to a relay whose builds ran out of
/// time, in seconds (`NET-347`).
const REBUILD_WAIT_MAX: u64 = 300;

/// The cells with a failed answer that one circuit gives before it ends
/// (`NET-379`). An honest relay gives none.
const ANSWER_FAULTS_MAX: u8 = 8;

/// The `SUB` and `GSUB` commands whose refusal the node still maps, as the
/// session watches them. A command that took no refusal waits for none,
/// thus the oldest leaves the map past this bound.
const WATCHED_WAITS: usize = 1_024;

/// What became of a record of a contact that the node sealed or kept.
enum Queued {
    /// Its `SEND` waits on a circuit for the next pump.
    Sent,
    /// It waits in the contact for a circuit to this relay, in this mode.
    Held([u8; 32], DelayClass),
    /// The channel is stale: the record waits in the contact for the end of
    /// a renewal (`NET-325`), and a guard waits for a later check.
    Kept,
}

/// What a command of this node waits for.
enum Waiting {
    Chunk(Box<ChunkWait>),
    Group(Box<GroupWait>),
    Queue(Box<QueueKeys>),
    UserSend(u64),
    /// A `SEND` to a contact, with the handle of the user when a user
    /// record rides in it.
    Contact {
        contact: [u8; 32],
        user: Option<u64>,
    },
    /// The `NKEY` of this inbound queue.
    Notify([u8; 32]),
    /// The `SUB` of this inbound queue.
    Subscribe([u8; 32]),
    /// An `IRES` or an `IPUT` of the invitation on this queue.
    Link([u8; 32]),
    Blob(Box<BlobWait>),
    /// A `SEND` of what the handshake on this queue sent last, at the step
    /// of [`Half::step`]: a flight, or the bundle of a renewal.
    Flight {
        queue: [u8; 32],
        step: u8,
    },
    /// A `SEND` of the hello whose invitation waits on this queue.
    Hello([u8; 32]),
    /// A `SEND` of flight 3 to this contact.
    LastFlight([u8; 32]),
    /// A `SEND` of the first ratchet record to this contact (`NET-292`).
    Opening {
        contact: [u8; 32],
        /// Whether it left after a relay took flight 3. One that left
        /// before can reach the queue of the peer before that flight.
        late: bool,
    },
    /// A `SEND` of the renewal guard of this counter to this contact
    /// (`NET-354`).
    Guard {
        contact: [u8; 32],
        seq: u32,
    },
    /// A `SEND` of a record that the node made for this contact, with the
    /// record: it goes again after a `LIMIT` or a `BUSY` (`NET-218`).
    Node {
        contact: [u8; 32],
        app: Zeroizing<Vec<u8>>,
        /// The item of a cover slot that the record carries for the
        /// caller, a batch of receipts or a digest, or none.
        carries: Option<Carriage>,
    },
    /// A record that a cover slot carries for the caller, before the node
    /// seals its `SEND`. [`Waiting::Node`] holds it from there on.
    Carried(Carriage),
    Other,
}

/// The item of a cover slot that a record carries for the caller, and the
/// number of that record. A record that a relay refuses for a long time can
/// take its answer after the caller gave a later batch.
type Carriage = (CoverSlot, u64);

impl Waiting {
    /// Whether the command has no answer but a `NACK`.
    fn answers_only_a_refusal(&self) -> bool {
        match self {
            Waiting::Subscribe(_) => true,
            Waiting::Group(wait) => wait.subscribes,
            _ => false,
        }
    }
}

/// The step of a half that sent the bundle of a renewal and waits for
/// flight 1.
const STEP_OFFER: u8 = 0;

/// A queue end that owes its `DEL` (`NET-020`). The `DEL` goes after a
/// delay of its own (`WIR-044`), one in a run (`WIR-045`), and the end
/// stays in the store until it left. A queue that a rotation replaced
/// names its contact: this device reads it until that `DEL`. No circuit
/// serves a queue end of another kind.
struct Ending {
    inbound: Inbound,
    /// The relay of the queue.
    relay: [u8; 32],
    /// Whether the queue lived on a rendezvous circuit (`DIS-014`).
    rendezvous: bool,
    /// The time from which the delay counts.
    from: u64,
    /// The delay, in seconds.
    delay: u64,
    /// The contact whose ratchet opens the records of the queue, for a
    /// queue that a rotation replaced (`NET-177`). A record that the peer
    /// wrote before it took the new address can still sit in that queue,
    /// or travel to it. Thus this device subscribes to the queue, reads it,
    /// and acknowledges it until its `DEL` leaves.
    reader: Option<[u8; 32]>,
    /// The time from which the subscription of this run gave no record of
    /// the queue. It is none while no circuit of this run subscribed to the
    /// queue. A run holds it, and the store holds none.
    quiet_since: Option<u64>,
}

/// The time for which a queue that a rotation replaced gives no record
/// under a subscription before its `DEL` leaves, in seconds (`NET-178`). A
/// relay paces about one cell each second toward the client, thus a queue
/// that still holds a record gives it well inside this time.
pub const DRAIN_QUIET: u64 = 120;

/// The first wait before a `SUB` goes again after a `LIMIT` or a `BUSY`,
/// in seconds. Each refusal of the same queue doubles it, up to
/// [`SUB_AGAIN_MAX`].
const SUB_AGAIN_FIRST: u64 = 2;

/// The longest wait before a `SUB` goes again, in seconds.
const SUB_AGAIN_MAX: u64 = 30;

/// The sends again of the `SUB` of one queue in a run.
const SUB_AGAIN_TRIES: u32 = 8;

/// The time over which a device counts the renewals of one contact that it
/// answers, in seconds (`NET-384`).
const RENEWAL_WINDOW: u64 = 3_600;

/// The renewals of one contact that a device answers in that time. The
/// second one serves a peer whose first bundle names a queue that is gone.
const RENEWALS_IN_WINDOW: u32 = 2;

/// A hello that no relay acknowledged yet (Part 9 §9.6). A run holds it,
/// and the store holds its invitation alone.
struct HelloSend {
    /// The handle of the caller.
    handle: u64,
    /// The encoded rendezvous `QueueAddress` of the entry.
    rendezvous: Vec<u8>,
    /// The sealed envelope of `DIS-143`.
    envelope: Vec<u8>,
    /// Why the hello goes no more, until the next tick tells the caller.
    failed: Option<Reject>,
}

/// The role of this device in a handshake that runs.
enum Setup {
    Inviting(Box<Inviter>),
    Accepting(Box<Invitee>),
}

/// The parts of a handshake half that a renewal takes into the channel.
struct Taken {
    inbound: Inbound,
    inbound_relay: [u8; 32],
    opening: Zeroizing<Vec<u8>>,
}

/// The result of a handshake, for a renewal that replaces a channel.
struct Finished {
    keys: SessionKeys,
    peer_static: [u8; 32],
    outbound: Outbound,
    role: Role,
    own_address: Option<Zeroizing<Vec<u8>>>,
    /// The flight 3 of an invitee, or nothing for an inviter.
    flight: Vec<u8>,
}

/// The side of this device of a handshake that runs: an invitation that it
/// issued, or a bundle that it accepted.
struct Half {
    /// The salt of the pairwise identity (Part 5 §5.2).
    salt: [u8; 16],
    identity: KeyPair,
    inbound: Inbound,
    setup: Setup,
    outbound: Option<Outbound>,
    /// The static key of the inviter, which the bundle gave the invitee.
    peer_static: [u8; 32],
    /// The bundle of an invitation that this device issued. It holds the
    /// keys of the queue, as `opening` does, thus each of them wipes.
    bundle: Zeroizing<Vec<u8>>,
    /// The encoded `QueueAddress` of an invitee, which goes again as its
    /// first ratchet record (`NET-292`). An inviter holds none.
    opening: Zeroizing<Vec<u8>>,
    /// The store of the blob, while it runs.
    link: Option<LinkSetup>,
    /// The relay of the inbound queue.
    inbound_relay: [u8; 32],
    /// The contact that this handshake renews (Part 3 §3.2.6), or none for
    /// a new contact.
    renews: Option<[u8; 32]>,
    /// Whether the handshake opens the sync channel of a device.
    device: bool,
    /// Whether the invitation went in a hello of Part 9 §9.6.
    hello: bool,
    /// The flight that this half sent last: flight 1 of an invitee, or
    /// flight 2 of an inviter. It goes again at each connection until a
    /// relay acknowledged it: a run can end before it leaves. An inviter
    /// that read a flight 1 already waits for flight 3 and drops the copy
    /// (`WIR-503`).
    resend: Vec<u8>,
    /// Whether a relay acknowledged what this half sent last: `resend`, or
    /// the bundle of a renewal (`NET-326`).
    acked: bool,
    /// The time of the issue, from which `INVITE_TTL` counts (`IDN-127`).
    /// It is 0 when a store of an earlier form gave none, and the next
    /// check starts it then.
    since: u64,
}

impl Half {
    /// The step of the handshake whose record this half sent last. It is
    /// the number of the flight, [`STEP_OFFER`] for the bundle of a
    /// renewal, or none for an invitation that sent nothing.
    fn step(&self) -> Option<u8> {
        match &self.setup {
            Setup::Accepting(_) => Some(FLIGHT_1),
            Setup::Inviting(inviter) if inviter.awaits() != FLIGHT_1 => Some(FLIGHT_2),
            Setup::Inviting(_) => self.renews.map(|_| STEP_OFFER),
        }
    }
}

/// A contact that holds a pairwise channel.
struct Contact {
    channel: PairwiseChannel,
    /// The relay of the inbound queue. The channel stores the relay of the
    /// outbound one.
    inbound_relay: [u8; 32],
    peer_static: [u8; 32],
    salt: [u8; 16],
    /// The records of the user that wait for the sending chain, each with
    /// its handle. An inviter holds no chain before the first record of
    /// the invitee arrives.
    waiting_sends: VecDeque<(Vec<u8>, Option<u64>)>,
    /// The verification ceremony of this run. A ceremony has no stored
    /// form, because its nonce serves one comparison (`IDN-145`).
    ceremony: Option<Ceremony>,
    /// The time the inbound queue was made, or 0 when a store of an
    /// earlier version gave none. The next check starts it then.
    since: u64,
    /// The relay of the inbound queue that a rotation replaced.
    previous_relay: [u8; 32],
    /// The time of the rotation that runs, which starts `ROTATE_GRACE`.
    rotated_at: u64,
    /// The encoded `QueueAddress` of the inbound queue, which goes to the
    /// peer again after a dead channel (`NET-191`). A store of an earlier
    /// form holds none, and a rotation gives one.
    own_address: Option<Zeroizing<Vec<u8>>>,
    /// Whether the ratchet is stale, as after a restore: the channel sends
    /// nothing on it until a renewal replaces it (`NET-325`).
    stale: bool,
    /// The time of a swept rotation or renewal: one operation that moves
    /// the queues of many contacts gives each its own delay (`NET-180`,
    /// `NET-181`). Zero is none, and a stale contact draws one at the next
    /// check.
    sweep_at: u64,
    /// The time the address of a rotation that runs last went to the peer,
    /// or 0 in a run that sent none yet. The address goes again until a
    /// record of the peer reaches the new queue (`NET-176`, `NET-348`).
    address_sent: u64,
    /// The flight 3 of an invitee, which goes again at each connection
    /// until a relay acknowledged it. An inviter holds none.
    flight: Vec<u8>,
    /// Whether the first ratchet record of an invitee (`NET-292`) holds no
    /// relay acknowledgment that came after the one of `flight`. A record
    /// that reaches the inviter before flight 3 opens no chain, thus it
    /// goes again behind each send of the flight.
    opens: bool,
    /// A candidate address of the peer, which its dead-channel blob gave
    /// (`NET-190`). The channel keeps the address that it held before, and
    /// no record of the user goes to the candidate. A run holds it, and
    /// the store of the caller gives it to the next run.
    candidate: Option<PeerCandidate>,
    /// The records that the node made for this contact and that a relay
    /// refused with `LIMIT` or `BUSY`. Each one holds the item of a cover
    /// slot that it carries. One goes again in a slot of the cover clock
    /// (`NET-071`, `NET-218`), and at no other time.
    refused: VecDeque<(Zeroizing<Vec<u8>>, Option<Carriage>)>,
    /// The renewal guard that this device set for the contact (`NET-354`).
    guard: OwnGuard,
    /// The newest guard of the peer (`NET-354`).
    peer_guard: PeerGuard,
    /// The bundle of the peer that came with no proof of its guard, until
    /// the user answers or its offer ends (`NET-355`).
    kept: Option<KeptBundle>,
    /// Whether the channel is the sync channel of a device of this set,
    /// which carries no guard. A run holds it, and the caller gives it to
    /// the next run with [`ClientNode::mark_device`].
    device: bool,
    /// Whether a relay refused the guard record with `REJECTED` in this
    /// run. It goes no more until the peer gives an address (`NET-217`).
    guard_refused: bool,
}

/// The renewal guard of this device for one contact (Part 3 §3.2.6): the
/// secret `R` that a renewal bundle of this device set reveals, under a
/// counter. The contact holds the commitment to it.
struct OwnGuard {
    /// The counter, from 1. Zero is no guard.
    seq: u32,
    secret: Zeroizing<[u8; 32]>,
    /// The time before which the record of the guard does not go
    /// (`NET-180`), or zero.
    at: u64,
    /// Whether no relay acknowledged the record of this guard yet.
    owed: bool,
}

impl OwnGuard {
    fn none() -> Self {
        OwnGuard {
            seq: 0,
            secret: Zeroizing::new([0; 32]),
            at: 0,
            owed: false,
        }
    }

    /// The guard after this one, with a new secret.
    fn next<R: CryptoRng + ?Sized>(seq: u32, at: u64, rng: &mut R) -> Self {
        OwnGuard {
            seq: seq.saturating_add(1),
            secret: Zeroizing::new(random(rng)),
            at,
            owed: true,
        }
    }
}

/// The guard that a peer set: its counter and the commitment to its
/// secret.
#[derive(Clone, Copy, Default)]
struct PeerGuard {
    /// The counter. Zero is no guard.
    seq: u32,
    commitment: [u8; 32],
    /// Whether a handshake ended after this guard came. The first guard
    /// under the new ratchet then takes its place, whatever its counter:
    /// a peer that came back from a backup counts from an older value.
    spent: bool,
}

/// A renewal bundle that waits for the answer of the user.
struct KeptBundle {
    bundle: Zeroizing<Vec<u8>>,
    /// The time of its arrival, from which `INVITE_TTL` counts.
    since: u64,
    /// Whether the user accepted it, or its proof needs no answer of the
    /// user. Its handshake then starts, in this run or in a later one.
    accepted: bool,
}

/// The commitment of a renewal guard to its secret (`NET-354`).
fn guard_commitment(secret: &[u8; 32]) -> [u8; 32] {
    umbra_crypto::hash::sha3_256(&[umbra_crypto::labels::RENEWAL_GUARD, secret])
}

/// A contact whose channel this device never held (Part 7 `DEV-319`): the
/// device took the set over, and the device that owned the channels gave
/// it the pairwise key of the peer and the writer side of the queue of the
/// peer. It holds no ratchet and no queue of its own. The renewal of
/// `NET-326` makes its channel, and the contact is then a [`Contact`].
struct Bare {
    salt: [u8; 16],
    peer_static: [u8; 32],
    outbound: Outbound,
    /// The records of the user that wait for the renewal (`NET-325`).
    waiting_sends: VecDeque<(Vec<u8>, Option<u64>)>,
    /// The time of the swept renewal (`NET-180`), or zero.
    sweep_at: u64,
    /// The counter of the newest guard that the device that owned the
    /// channel set, and its secret (`DEV-319`). Zero is no guard.
    guard_seq: u32,
    guard_secret: Zeroizing<[u8; 32]>,
}

/// A candidate address of a peer (`NET-190`). It never becomes the address
/// that the channel writes to. Only a record of kind `0x33` of the peer
/// that opens under the ratchet gives one (`NET-179`), or the end of a
/// renewal (`NET-329`).
struct PeerCandidate {
    /// The encoded `QueueAddress`.
    address: Zeroizing<Vec<u8>>,
    /// Whether the channel is dead. On a channel that is silent and not
    /// dead, a record of the peer ends the silence, and the candidate ends.
    dead: bool,
    /// Whether the record of `NET-191` left for the candidate, in this run
    /// or in an earlier one: the store of the caller holds that. It goes
    /// one time, and one more time after a rotation of the own queue.
    sent: bool,
}

/// The two pairwise identity keys of a stored contact: the key of this
/// device and the key of the peer. The safety number and the verification
/// state rest on them, and they need no network and no node.
pub fn stored_contact_keys(
    state: &[u8],
    root: &RootIdentity,
) -> Result<([u8; 32], [u8; 32]), Error> {
    let mut reader = Reader::new(state);
    contact_version(&mut reader)?;
    let salt: [u8; 16] = reader.array()?;
    let peer_static: [u8; 32] = reader.array()?;
    Ok((root.pairwise_identity(&salt).x25519_public(), peer_static))
}

/// A stored contact with a new pairwise key of the peer, which the user
/// accepted after a key-change notice (Part 4 §4.5.1). The next handshake
/// with that contact binds it (`IDN-060`).
pub fn stored_with_peer_key(state: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut reader = Reader::new(state);
    contact_version(&mut reader)?;
    // The copy holds the channel of the contact. It wipes itself on an
    // error, and the plain `Vec` of the result stays for the FFI crate.
    let mut out = Zeroizing::new(state.to_vec());
    // The version and the salt come first, and the key of the peer after.
    out.get_mut(17..49)
        .ok_or(Error::Malformed)?
        .copy_from_slice(key);
    Ok(core::mem::take(&mut *out))
}

/// The dead-channel secret of a stored contact (Part 3 §3.2.6), with the
/// pairwise key of this device and the one of the peer. The first names
/// the handle of this device as a writer, and the second the one of the
/// peer.
pub fn stored_dead_channel(
    state: &[u8],
    root: &RootIdentity,
) -> Result<(DeadChannel, [u8; 32], [u8; 32]), Error> {
    let mut reader = Reader::new(state);
    contact_version(&mut reader)?;
    let salt: [u8; 16] = reader.array()?;
    let peer_static: [u8; 32] = reader.array()?;
    let own = root.pairwise_identity(&salt);
    let secret = DeadChannel::new(&own, &peer_static)?;
    Ok((secret, own.x25519_public(), peer_static))
}

/// The salt of the pairwise identity of a stored contact, for a device
/// that names the conversation and does not run its channel (Part 7
/// `DEV-292`).
pub fn stored_contact_salt(state: &[u8]) -> Result<[u8; 16], Error> {
    let mut reader = Reader::new(state);
    if state.first() == Some(&SHADOW_VERSION) {
        reader.u8()?;
    } else {
        contact_version(&mut reader)?;
    }
    Ok(reader.array()?)
}

/// The stored form of a contact whose channel another device of the set
/// owns (Part 7 `DEV-294`): the salt alone. No node restores it.
pub fn shadow_contact_state(salt: &[u8; 16]) -> Vec<u8> {
    [&[SHADOW_VERSION][..], salt].concat()
}

/// The version of [`shadow_contact_state`].
const SHADOW_VERSION: u8 = 0x10;

/// The version byte of the stored form of a contact with no channel, of
/// the earlier form: it holds no renewal guard.
const BARE_VERSION: u8 = 0x11;

/// The version byte of the stored form of a contact with no channel
/// ([`bare_contact_state`]). It adds the renewal guard to version `0x11`.
const BARE_GUARD_VERSION: u8 = 0x12;

/// The stored form of a contact whose channel another device of the set
/// owns, with what a renewal of Part 3 §3.2.6 needs (Part 7 `DEV-319`): the
/// salt, the pairwise key of the peer, the contact, the writer side of the
/// queue of the peer, and the renewal guard, as [`stored_channel_end`]
/// gives them. It holds no ratchet. A node restores it as a contact that
/// waits for its renewal.
pub fn bare_contact_state(
    salt: &[u8; 16],
    contact: &[u8; 32],
    end: &ChannelEnd,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // The end must restore, thus no store takes a form that no node reads.
    Outbound::from_stored(&end.outbound)?;
    let bare = BareState {
        salt,
        peer_static: &end.peer_static,
        contact,
        outbound: &end.outbound,
        sweep_at: 0,
        guard_seq: end.guard_seq,
        guard_secret: &end.guard_secret,
    };
    bare.encode()
}

struct BareState<'a> {
    salt: &'a [u8; 16],
    peer_static: &'a [u8; 32],
    contact: &'a [u8; 32],
    outbound: &'a [u8],
    sweep_at: u64,
    guard_seq: u32,
    guard_secret: &'a [u8; 32],
}

impl BareState<'_> {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut writer = Writer::new();
        writer.u8(BARE_GUARD_VERSION);
        writer.bytes(self.salt);
        writer.bytes(self.peer_static);
        writer.bytes(self.contact);
        writer.var(self.outbound)?;
        writer.u64(self.sweep_at);
        writer.u32(self.guard_seq);
        writer.bytes(self.guard_secret);
        Ok(writer.finish())
    }
}

/// What a renewal needs of the channel of a contact (Part 7 `DEV-319`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelEnd {
    /// The pairwise key of the peer.
    pub peer_static: [u8; 32],
    /// The writer side of the queue of the peer, in its stored form.
    pub outbound: Zeroizing<Vec<u8>>,
    /// The counter of the newest renewal guard of the set for this
    /// contact, or zero for a contact with none.
    pub guard_seq: u32,
    /// The secret of that guard, or 32 zero bytes.
    pub guard_secret: Zeroizing<[u8; 32]>,
}

/// What a renewal needs of a stored contact, for the other devices of the
/// set (Part 7 `DEV-319`): the pairwise key of the peer, the writer side
/// of the queue of the peer in its stored form, and the renewal guard. The
/// result is none for the form of [`shadow_contact_state`].
pub fn stored_channel_end(state: &[u8]) -> Result<Option<ChannelEnd>, Error> {
    let mut reader = Reader::new(state);
    let version = match state.first() {
        Some(&SHADOW_VERSION) => return Ok(None),
        _ => contact_version(&mut reader)?,
    };
    let _salt: [u8; 16] = reader.array()?;
    let peer_static: [u8; 32] = reader.array()?;
    if matches!(version, BARE_VERSION | BARE_GUARD_VERSION) {
        let _contact: [u8; 32] = reader.array()?;
        let outbound = Zeroizing::new(reader.var()?.to_vec());
        let _sweep_at = reader.u64()?;
        let (guard_seq, guard_secret) = if version == BARE_GUARD_VERSION {
            (reader.u32()?, Zeroizing::new(reader.array()?))
        } else {
            (0, Zeroizing::new([0; 32]))
        };
        return Ok(Some(ChannelEnd {
            peer_static,
            outbound,
            guard_seq,
            guard_secret,
        }));
    }

    if version != 0x01 {
        let _inbound_relay: [u8; 32] = reader.array()?;
    }
    let outbound = PairwiseChannel::stored_outbound(reader.var()?)?;
    let tail = contact_tail(&mut reader, version)?;
    Ok(Some(ChannelEnd {
        peer_static,
        outbound,
        guard_seq: tail.guard.seq,
        guard_secret: tail.guard.secret,
    }))
}

/// The `RecipientId` of each inbound queue of a stored contact: the
/// current one, and the one that a rotation replaced (Part 3 §3.2.6). A
/// rotation keeps the contact under its first queue, thus the contact
/// names neither of them after it. A contact with no channel of its own
/// holds none.
pub fn stored_contact_queues(state: &[u8]) -> Result<Vec<[u8; 32]>, Error> {
    let mut reader = Reader::new(state);
    let version = match state.first() {
        Some(&SHADOW_VERSION) => return Ok(Vec::new()),
        _ => contact_version(&mut reader)?,
    };
    if matches!(version, BARE_VERSION | BARE_GUARD_VERSION) {
        return Ok(Vec::new());
    }

    let _salt: [u8; 16] = reader.array()?;
    let _peer_static: [u8; 32] = reader.array()?;
    if version != 0x01 {
        let _inbound_relay: [u8; 32] = reader.array()?;
    }
    PairwiseChannel::stored_inbounds(reader.var()?)
}

/// Whether a renewal bundle of the peer waits for the answer of the user
/// in a stored contact (`NET-355`), with the time of its arrival in
/// seconds.
pub fn stored_renewal_ask(state: &[u8]) -> Result<Option<u64>, Error> {
    let mut reader = Reader::new(state);
    let version = match state.first() {
        Some(&SHADOW_VERSION) => return Ok(None),
        _ => contact_version(&mut reader)?,
    };
    if version != CONTACT_GUARD_VERSION {
        return Ok(None);
    }

    let _salt: [u8; 16] = reader.array()?;
    let _peer_static: [u8; 32] = reader.array()?;
    let _inbound_relay: [u8; 32] = reader.array()?;
    reader.var()?;
    let tail = contact_tail(&mut reader, version)?;
    Ok(tail
        .kept
        .filter(|kept| !kept.accepted)
        .map(|kept| kept.since))
}

/// The answer of the user to the bundle that waits in a stored contact,
/// for a store with no node that runs (`NET-355`). An accepted bundle
/// starts its handshake at the next run, and a refused one goes.
pub fn stored_with_renewal_answer(state: &[u8], accept: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut reader = Reader::new(state);
    if contact_version(&mut reader)? != CONTACT_GUARD_VERSION {
        return Err(Error::Malformed);
    }

    let salt: [u8; 16] = reader.array()?;
    let peer_static: [u8; 32] = reader.array()?;
    let inbound_relay: [u8; 32] = reader.array()?;
    let channel = reader.var()?;
    let mut tail = contact_tail(&mut reader, CONTACT_GUARD_VERSION)?;
    match (&mut tail.kept, accept) {
        (Some(kept), true) => kept.accepted = true,
        (Some(_), false) => tail.kept = None,
        (None, _) => return Err(Error::NoPath),
    }

    let mut writer = Writer::new();
    writer.u8(CONTACT_GUARD_VERSION);
    writer.bytes(&salt);
    writer.bytes(&peer_static);
    writer.bytes(&inbound_relay);
    writer.var(channel)?;
    tail.export(&mut writer)?;
    Ok(writer.finish())
}

/// What a stored contact holds behind its channel.
struct ContactTail {
    id: Option<[u8; 32]>,
    since: u64,
    previous_relay: [u8; 32],
    rotated_at: u64,
    own_address: Option<Zeroizing<Vec<u8>>>,
    stale: bool,
    sweep_at: u64,
    guard: OwnGuard,
    peer_guard: PeerGuard,
    kept: Option<KeptBundle>,
    flight: Vec<u8>,
    opens: bool,
}

impl ContactTail {
    /// Writes the tail in the form of [`CONTACT_GUARD_VERSION`].
    fn export(&self, writer: &mut Writer) -> Result<(), Error> {
        writer.bytes(&self.id.ok_or(Error::Malformed)?);
        writer.u64(self.since);
        writer.bytes(&self.previous_relay);
        writer.u64(self.rotated_at);
        match &self.own_address {
            Some(address) => {
                writer.u8(1);
                writer.bytes(address);
            }
            None => writer.u8(0),
        }

        writer.u8(u8::from(self.stale));
        writer.u64(self.sweep_at);
        writer.u32(self.guard.seq);
        writer.bytes(self.guard.secret.as_slice());
        writer.u64(self.guard.at);
        writer.flag(self.guard.owed);
        writer.u32(self.peer_guard.seq);
        writer.bytes(&self.peer_guard.commitment);
        writer.flag(self.peer_guard.spent);
        match &self.kept {
            Some(kept) => {
                writer.u8(1);
                writer.var(&kept.bundle)?;
                writer.u64(kept.since);
                writer.flag(kept.accepted);
            }
            None => writer.u8(0),
        }

        // The form ends here for a contact whose handshake left nothing
        // to send. An invitee adds flight 3 and the state of its first
        // ratchet record until a relay acknowledged them.
        if !self.flight.is_empty() || self.opens {
            writer.var(&self.flight)?;
            writer.flag(self.opens);
        }
        Ok(())
    }
}

/// Reads what a stored contact of `version` holds behind its channel. A
/// form of an earlier version holds no guard.
fn contact_tail(reader: &mut Reader<'_>, version: u8) -> Result<ContactTail, Error> {
    // A form of version 0x03 names the contact, which stays the first
    // queue after a rotation, and the state of the rotation.
    let has_tail = version >= CONTACT_ROTATION_VERSION;
    let (id, since, previous_relay, rotated_at) = if has_tail {
        (
            Some(reader.array()?),
            reader.u64()?,
            reader.array()?,
            reader.u64()?,
        )
    } else {
        (None, 0, ANY_RELAY, 0)
    };
    let own_address = if has_tail && reader.flag()? {
        Some(Zeroizing::new(reader.take(QUEUE_ADDRESS_LEN)?.to_vec()))
    } else {
        None
    };
    let stale = version >= CONTACT_STALE_VERSION && reader.flag()?;
    let sweep_at = if version >= CONTACT_STORED_VERSION {
        reader.u64()?
    } else {
        0
    };
    let (guard, peer_guard, kept) = if version >= CONTACT_GUARD_VERSION {
        let guard = OwnGuard {
            seq: reader.u32()?,
            secret: Zeroizing::new(reader.array()?),
            at: reader.u64()?,
            owed: reader.flag()?,
        };
        let peer_guard = PeerGuard {
            seq: reader.u32()?,
            commitment: reader.array()?,
            spent: reader.flag()?,
        };
        let kept = match reader.u8()? {
            0 => None,
            1 => Some(KeptBundle {
                bundle: Zeroizing::new(reader.var()?.to_vec()),
                since: reader.u64()?,
                accepted: reader.flag()?,
            }),
            _ => return Err(Error::Malformed),
        };
        (guard, peer_guard, kept)
    } else {
        (OwnGuard::none(), PeerGuard::default(), None)
    };

    // The tail of an invitee whose flight 3 holds no relay acknowledgment
    // yet.
    let (flight, opens) = if reader.end().is_err() {
        (reader.var()?.to_vec(), reader.flag()?)
    } else {
        (Vec::new(), false)
    };
    reader.end()?;

    Ok(ContactTail {
        id,
        since,
        previous_relay,
        rotated_at,
        own_address,
        stale,
        sweep_at,
        guard,
        peer_guard,
        kept,
        flight,
        opens,
    })
}

/// Reads the version byte of a stored contact, and rejects a version that
/// no node reads.
fn contact_version(reader: &mut Reader<'_>) -> Result<u8, Error> {
    match reader.u8()? {
        version @ (0x01
        | STORED_VERSION
        | CONTACT_ROTATION_VERSION
        | CONTACT_STALE_VERSION
        | CONTACT_STORED_VERSION
        | CONTACT_GUARD_VERSION
        | BARE_VERSION
        | BARE_GUARD_VERSION) => Ok(version),
        _ => Err(Error::Malformed),
    }
}

/// A change of the state that a client keeps between two runs. The runtime
/// commits each change of one call before it writes a capsule of that call
/// to the link, and in one batch with the records that the call gave. A
/// record that left the device under a state that the store does not hold
/// would let a restart seal a second record under the same key.
pub enum StateChange {
    /// A contact is new, or its channel moved.
    Contact {
        /// The contact.
        contact: ContactId,
        /// The stored form, which holds each key of the channel.
        state: Zeroizing<Vec<u8>>,
    },
    /// An invitation waits for its flight 1.
    Invitation {
        /// The `RecipientId` of the queue of the invitation.
        queue: [u8; 32],
        /// The stored form, which holds the prekey.
        state: Zeroizing<Vec<u8>>,
    },
    /// An invitation ended: a flight 1 consumed its prekey.
    InvitationEnded {
        /// The `RecipientId` of the queue of the invitation.
        queue: [u8; 32],
    },
    /// A notify queue is new, or its cursor moved.
    NotifyQueue {
        /// The `RecipientId` of the queue.
        queue: [u8; 32],
        /// The stored form, which holds the keys of the queue.
        state: Zeroizing<Vec<u8>>,
    },
    /// A notify queue ended: its group closed, or a new one replaced it.
    NotifyQueueEnded {
        /// The `RecipientId` of the queue.
        queue: [u8; 32],
    },
    /// A rendezvous queue is new, or its cursor moved. The stored form is
    /// the one of a notify queue.
    RendezvousQueue {
        /// The `RecipientId` of the queue.
        queue: [u8; 32],
        /// The stored form, which holds the keys of the queue.
        state: Zeroizing<Vec<u8>>,
    },
    /// A rendezvous queue ended.
    RendezvousQueueEnded {
        /// The `RecipientId` of the queue.
        queue: [u8; 32],
    },
}

/// The chain of a probe of an isolation query, and the tag that each hop
/// read (Part 10 `REL-111`).
pub type Probe = ([[u8; 32]; HOPS], [[u8; 16]; HOPS]);

/// What one slot of the cover clock carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverSlot {
    /// An `ACK` that was due.
    Acknowledgment,
    /// A record of the node that a relay refused with `LIMIT` or `BUSY`,
    /// which goes again (`NET-065`, `NET-218`).
    Retransmission,
    /// The batch of receipts that the caller gave.
    Receipt,
    /// A link-fault report (Part 10 §10.4.2).
    Report,
    /// The transparency digest that the caller gave.
    Digest,
    /// A loop cell, which comes back and measures the path (`NET-060`).
    Loop,
    /// A `COVER` command.
    Cover,
    /// No cell: the client is in the background, or no circuit is ready.
    Nothing,
}

/// A loop is a cover cell with a first random byte below this value, which
/// is about 20 % of the cells (`NET-063`).
const LOOP_SHARE: u8 = 51;

/// The version byte of a stored invitation, and of a stored contact of
/// an earlier form.
const STORED_VERSION: u8 = 0x02;

/// The version byte of a stored contact that added the contact
/// identifier, the time of the inbound queue, the state of a rotation, and
/// the address of the own queue to version `0x02`.
const CONTACT_ROTATION_VERSION: u8 = 0x03;

/// The version byte of a stored contact of the earlier form: version `0x03`
/// and the stale flag of a channel renewal (Part 3 §3.2.6).
const CONTACT_STALE_VERSION: u8 = 0x04;

/// The version byte of a stored contact of the earlier form. It adds the
/// time of the swept rotation or renewal of `NET-180` to version `0x04`.
const CONTACT_STORED_VERSION: u8 = 0x05;

/// The version byte of a stored contact. It adds the renewal guard of
/// `NET-354` to version `0x05`: the guard of this device, the guard of the
/// peer, and the bundle that waits for the answer of the user.
const CONTACT_GUARD_VERSION: u8 = 0x06;

/// The version byte of a stored invitation that renews a contact: version
/// `0x02` and then the contact.
const RENEWAL_STORED_VERSION: u8 = 0x03;

/// The stored form of an invitation of a sync channel (Part 7 `DEV-286`):
/// the form of `STORED_VERSION`.
const DEVICE_STORED_VERSION: u8 = 0x04;

/// The stored form of the invitation of a hello of Part 9 §9.6: the form of
/// `STORED_VERSION`. No view shows it.
const HELLO_STORED_VERSION: u8 = 0x05;

/// The stored form of an invitee between flight 1 and flight 2: its queue,
/// the queue of the inviter, and the initiator state, thus a run that ends
/// in that window strands no handshake.
const ACCEPTING_STORED_VERSION: u8 = 0x06;

/// The stored form of an inviter between flight 2 and flight 3: its queue,
/// the queue of the invitee, and the responder state.
const RESPONDING_STORED_VERSION: u8 = 0x07;

/// The stored form of a queue end that owes its `DEL` (`NET-020`). It holds
/// the relay, the kind of its circuit, the queue end, the time from which
/// the delay of the `DEL` counts, and that delay. It takes the place of the
/// invitation of that queue in the store, and no view shows it. The form of
/// a queue that a rotation replaced ends with the identifier of its
/// contact. Thus a later run reads the queue until its `DEL` (`NET-177`). A
/// form with no such tail, and each form of an earlier store, names a queue
/// end that no circuit serves.
const ENDING_STORED_VERSION: u8 = 0x08;

/// The longest delay of a `DEL` behind the end of its queue, in seconds:
/// `ROTATE_JITTER` of `ROTATE_GRACE` (`WIR-044`).
const DEL_DELAY_MAX: u64 = ROTATE_GRACE / 1_000 * ROTATE_JITTER_PERMILLE;

/// The delay of the `DEL` of one queue, from the CSPRNG. No relay holds the
/// value. Thus the relay of a new queue cannot name the time at which the
/// relay of the replaced one sees its `DEL` (`WIR-044`, `NET-323`).
fn del_delay<R: CryptoRng + ?Sized>(rng: &mut R) -> u64 {
    (u64::from_be_bytes(random(rng)) % DEL_DELAY_MAX).saturating_add(1)
}

/// The tail of a stored half: the time of its issue, and whether a relay
/// acknowledged what it sent last. A form of an earlier store holds none.
fn half_tail(reader: &mut Reader<'_>) -> Result<(u64, bool), Error> {
    if reader.end().is_ok() {
        return Ok((0, false));
    }

    Ok((reader.u64()?, reader.flag()?))
}

/// The stored form of a queue end that owes its `DEL`.
fn ending_state(ending: &Ending) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut writer = Writer::new();
    writer.u8(ENDING_STORED_VERSION);
    writer.bytes(&ending.relay);
    writer.flag(ending.rendezvous);
    ending.inbound.export(&mut writer)?;
    writer.u64(ending.from);
    writer.u64(ending.delay);
    if let Some(reader) = &ending.reader {
        writer.bytes(reader);
    }
    Ok(writer.finish())
}

/// `ROTATE_AFTER` of Part 3 §3.2.4: the age of a queue, in seconds.
pub const ROTATE_AFTER: u64 = 90 * 86_400;

/// `ROTATE_AFTER` of Part 3 §3.2.4: the count of records of a queue.
pub const ROTATE_AFTER_RECORDS: u32 = 10_000;

/// `ROTATE_GRACE` of Part 3 §3.2.4: how long an owner reads the replaced
/// queue, in seconds.
pub const ROTATE_GRACE: u64 = 7 * 86_400;

/// The time between two sends of the address of a rotation that no record
/// of the peer answered on the new queue (`NET-348`).
pub const ADDRESS_RESEND: u64 = 6 * 3_600;

/// `ROTATE_JITTER` of Part 3 §3.2.4, in parts of a thousand.
const ROTATE_JITTER_PERMILLE: u64 = 200;

/// The age at which the queue `queue` rotates: `ROTATE_AFTER` moved by a
/// jitter of ±20 %. The draw comes from the pairwise salt of the contact
/// and the queue identifier, thus each queue takes its own value, no two
/// queues rotate together (`NET-018`, `NET-019`), and no relay can
/// predict the time (`NET-323`).
fn rotate_age(salt: &[u8; 16], queue: &[u8; 32]) -> u64 {
    const LOWEST: u64 = 1_000 - ROTATE_JITTER_PERMILLE;
    const SPAN: u64 = 2 * ROTATE_JITTER_PERMILLE + 1;

    let hash = umbra_crypto::hash::sha3_256(&[umbra_crypto::labels::ROTATE_JITTER, salt, queue]);
    let draw = u64::from(u16::from_be_bytes([hash[0], hash[1]]));
    let permille = LOWEST.saturating_add(draw % SPAN);
    (ROTATE_AFTER / 1_000).saturating_mul(permille)
}

/// The version of the stored form of a notify queue: the version, the relay,
/// and the queue end.
const NOTIFY_STORED_VERSION: u8 = 0x01;

/// The stored form of a notify queue or of a rendezvous queue.
fn notify_state(held: &NotifyQueue) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut writer = Writer::new();
    writer.u8(NOTIFY_STORED_VERSION);
    writer.bytes(&held.relay);
    held.inbound.export(&mut writer)?;
    Ok(writer.finish())
}

/// One client.
pub struct ClientNode {
    /// The pinned ingress relay, which is hop 1 of each chain.
    ingress: RelayInfo,
    /// The relays of layer 2 and of layer 3.
    relays: Vec<RelayInfo>,
    root: RootIdentity,
    link: Option<ClientLink>,
    /// The node sent a `SessionResume`, and no capsule of the relay
    /// arrived since. A relay that refuses a resume closes the connection
    /// and sends nothing (`WIR-240`), thus the first capsule confirms it.
    resuming: bool,
    slots: Vec<Slot>,
    /// The spare circuits under build (Part 3 §3.4.3).
    spares: Vec<Spare>,
    /// The circuits that a spare replaced, until their `DESTROY`.
    retiring: Vec<Retiring>,
    /// The spare builds of each slot that failed: the count, and the time
    /// before which no next one starts.
    spare_tries: BTreeMap<usize, (u32, u64)>,
    /// Whether the run is a push-wake session, which builds no spare
    /// circuit (`NET-099`).
    wake: bool,
    /// The circuit of the call that runs. Each command of that call goes
    /// to it, under its `RelaySession_pk`.
    current: usize,
    /// The queues that wait for a circuit with room.
    deferred: VecDeque<(Purpose, u64)>,
    /// The handshake records that wait for a circuit to the relay of their
    /// queue, each with what its `SEND` waits for.
    held_records: Vec<(Sealed, Waiting)>,
    /// The links that wait for a circuit to the relay of their blob.
    held_fetches: Vec<LinkFetch>,
    /// The chunk commands that wait for a circuit to their relay.
    held_chunks: Vec<HeldChunk>,
    /// The registrations that wait for a solution of their caller.
    unsolved_chunks: Vec<HeldChunk>,
    /// The command key of each chunk of an upload in each relay session.
    /// The Diffie-Hellman of a key takes more time than a hash of a chunk.
    chunk_keys: BTreeMap<([u8; 32], [u8; 32]), CommandAuthKey>,
    #[cfg(feature = "sockets-test")]
    chunk_marks: Vec<ChunkMark>,
    #[cfg(feature = "sockets-test")]
    chunk_releases: Vec<u64>,
    /// The solutions of the registrations of this node (`ABU-106`).
    chunk_admissions: crate::abuse::pow::ChunkAdmissions,
    /// The group-queue commands that wait for a circuit to their relay.
    held_groups: Vec<HeldGroup>,
    /// The watches that wait for a circuit to their relay.
    held_watches: Vec<HeldWatch>,
    /// The range of each circuit of this node (`WIR-107`). A node for
    /// attachments carries no queue command (Part 12 §12.8).
    range: Range,
    capsules: VecDeque<Vec<u8>>,
    next_handle: u64,
    waiting: BTreeMap<u64, Waiting>,
    /// The builds again to each relay after a lost build: the count, and
    /// the time before which no build to it starts (`NET-347`).
    rebuilds: BTreeMap<[u8; 32], (u32, u64)>,
    /// The cells of each ready circuit whose answer failed, by `circ_id`.
    answer_faults: BTreeMap<[u8; 16], u8>,
    /// The handles in `waiting` of the commands whose only answer is a
    /// `NACK`, oldest first.
    watched_waits: VecDeque<u64>,
    /// The contacts whose handshake runs, by `RecipientId`.
    halves: BTreeMap<[u8; 32], Half>,
    contacts: BTreeMap<[u8; 32], Contact>,
    /// The contacts that hold no channel yet, by their identifier.
    bare: BTreeMap<[u8; 32], Bare>,
    /// The notify queues of Part 8 §8.5.2, by `RecipientId`.
    notify: BTreeMap<[u8; 32], NotifyQueue>,
    /// The rendezvous queues of Part 9 §9.6, by `RecipientId`. Each has
    /// the form of a notify queue: no contact writes to it.
    rendezvous: BTreeMap<[u8; 32], NotifyQueue>,
    /// The delay of the first build of the rendezvous circuits in a run,
    /// in seconds (`DIS-015`).
    rendezvous_wait: u64,
    /// The queues of the rendezvous map that are report queues of an
    /// authority, which carry link-fault reports and no hello.
    reports: BTreeSet<[u8; 32]>,
    /// The time at which the delay of `rendezvous_wait` ends. The first
    /// check of a run that finds a rendezvous circuit that waits sets it.
    rendezvous_at: Option<u64>,
    /// The contacts whose new queue the relay makes now.
    rotating: BTreeSet<[u8; 32]>,
    /// Each `NEW` that a relay under load refused, under the handle of its
    /// call, until the runtime gives a token or none.
    admitting: BTreeMap<u64, Box<QueueKeys>>,
    /// The contacts with a renewal handshake that runs, in either role.
    renewing: BTreeSet<[u8; 32]>,
    /// The renewals that this device answered for each contact: the start
    /// of the count, and the count (`NET-384`).
    answered: BTreeMap<[u8; 32], (u64, u32)>,
    /// The hellos of this run that no relay acknowledged, by the
    /// `RecipientId` of the queue of their invitation.
    hellos: BTreeMap<[u8; 32], HelloSend>,
    /// The contacts that take a new queue at the next check, whatever the
    /// age of their queue: a dead channel (`NET-182`), or a peer that moved
    /// while this device holds no address of its own queue (`NET-191`).
    forced: BTreeSet<[u8; 32]>,
    /// The queue ends that owe a `DEL`, by `RecipientId`.
    ending: BTreeMap<[u8; 32], Ending>,
    /// The handshakes, by the `RecipientId` of their queue, and the
    /// contacts whose record a relay refused with `LIMIT` or `BUSY`. Each
    /// record goes again in a slot of the cover clock (`NET-071`,
    /// `NET-218`).
    resends: BTreeSet<[u8; 32]>,
    /// The sends again of each of them in this run (`NET-219`).
    resent: BTreeMap<[u8; 32], u32>,
    /// Each inbound queue whose `SUB` a relay refused with `LIMIT` or
    /// `BUSY`: the sends again in this run, and the time of the next one.
    /// The relay keeps no subscription after such a refusal.
    subs_again: BTreeMap<[u8; 32], (u32, u64)>,
    /// The queue whose `DEL` the last check sent. Its stored form goes at
    /// the next call, after the capsule of that `DEL` left: a run that
    /// ends before it sends the `DEL` again.
    del_left: Option<[u8; 32]>,
    /// The number of the last record that a cover slot carried for the
    /// caller.
    carried_serial: u64,
    /// The contact whose `ACK` took the last acknowledgment slot.
    acked_last: Option<[u8; 32]>,
    /// The loop count and the forced replacements (Part 10 §10.4.2).
    faults: LinkFaults,
    /// The removed links of the manifest that verified, which no chain
    /// holds (Part 10 `REL-185`).
    removed_links: Vec<LinkRemoval>,
    /// Whether the directory is provisional, which permits a chain of one
    /// operator (`NET-340`).
    bootstrap: bool,
    /// Whether the device clock moved after the last check of the rotations
    /// (`SCP-019`). The mark holds no time, because a clock can move back.
    is_clock_moved: bool,
    /// The report queues of the manifest that verified: the address, and
    /// the key that a report seals to (`REL-168`).
    report_queues: Vec<([u8; QUEUE_ADDRESS_LEN], [u8; 32])>,
    /// Whether this run sent a report while it made no cover cell
    /// (`REL-107`).
    background_report: bool,
    /// The epoch in which a report built its circuit (`REL-182`).
    report_build: Option<u64>,
    /// The newest time that the runtime gave, for a step that takes none.
    clock: u64,
    /// The contacts whose channel moved since the last
    /// [`ClientNode::take_changes`].
    moved: BTreeSet<[u8; 32]>,
    /// Each contact whose queue this device acknowledged above a hole
    /// (`WIR-116`), for the gap that its conversation shows.
    gaps: Vec<ContactId>,
    /// A `DEL` went in this run, or in the session of an earlier run that
    /// this run continues. No second one goes in the run (`WIR-045`).
    del_sent: bool,
    /// The chains of the circuits of the other nodes of this client, which
    /// the runtime gives (`NET-310`).
    other_chains: Vec<[[u8; 32]; HOPS]>,
    /// The privacy mode of each circuit that this node builds for no
    /// contact of another mode (Part 3 §3.9). Each hop of a circuit reads
    /// its mode (`NET-336`).
    delay_class: DelayClass,
    /// The privacy mode of the conversation of each contact whose mode is
    /// not the one of the node: its records go on circuits of that mode
    /// (`NET-028`).
    contact_classes: BTreeMap<[u8; 32], DelayClass>,
    /// The privacy mode of the chunk commands from now on: the mode of the
    /// conversation of the file (Part 12 `ATT-167`).
    chunk_class: DelayClass,
    /// The `send_index` of each record of the user that this node sealed,
    /// by the handle of the call, for a later key request (`WIR-339`).
    sent_indices: Vec<(u64, u16)>,
    /// The `send_index` of each record of a contact that did not open
    /// (`WIR-254`), for the key request of `WIR-455`.
    lost: Vec<(ContactId, u16)>,
    /// The skipped keys that the channels of all contacts hold together at
    /// most (`MAX_STORED_DEVICE` of Part 5 §5.5.4).
    skipped_bound: usize,
    changes: Vec<StateChange>,
}

fn random<const N: usize, R: CryptoRng + ?Sized>(rng: &mut R) -> [u8; N] {
    let mut bytes = [0u8; N];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// A random secret. The bytes go into the secret, thus no plain copy
/// stays on the stack.
fn random_secret<const N: usize, R: CryptoRng + ?Sized>(rng: &mut R) -> Secret<N> {
    let mut secret = Secret::zeroed();
    rng.fill_bytes(secret.expose_mut());
    secret
}

/// `ClientNode::new` takes an array of three, thus this path never runs. It
/// gives a node with no relay, which builds no chain, in the place of a
/// panic.
fn unreachable_ingress(root: RootIdentity) -> ClientNode {
    let nowhere = RelayInfo {
        candidate: Candidate {
            relay_id: ANY_RELAY,
            operator_id: ANY_RELAY,
            family_id: ANY_RELAY,
            bloc: BlocId::Own([0; 2]),
            asn: 0,
            v4_prefix: None,
            v6_prefix: None,
            v4: None,
            ingress: false,
            chain: false,
            queue: false,
            layer: 0,
            class: 0,
        },
        key: RelayStatic {
            s: [0; 32],
            relay_id: ANY_RELAY,
        },
    };
    ClientNode::with_relays(nowhere, Vec::new(), root)
}

/// The `DESTROY` cell of a circuit under build, sealed for the hops that
/// answered, thus the last of them ends its part (`NET-169`).
fn destroy_cell(build: &mut CircuitBuild) -> Option<Vec<u8>> {
    let mut body = alloc::vec![0u8; BUILD_BUCKET.body_len()];
    // A build cell carries `EXTEND` or `EXTENDED` alone (`NET-157`), thus a
    // `DESTROY` takes the plain body of its bucket.
    pad_body(BUILD_BUCKET, CellCommand::Destroy, &[], &mut body).ok()?;
    let tag = build.seal(&mut body).ok()?;
    Some([build.circ_id().as_slice(), &tag, &body].concat())
}

fn copy_static(relay: &RelayStatic) -> RelayStatic {
    RelayStatic {
        s: relay.s,
        relay_id: relay.relay_id,
    }
}

impl ClientNode {
    /// A client with one chain: `relays`, hop 1 first. The three count as
    /// three operators in three blocs, thus the chain obeys each invariant.
    /// Each pairwise identity comes from `root` (Part 5 §5.2).
    pub fn new(relays: [RelayStatic; HOPS], root: RootIdentity) -> Self {
        let mut infos = relays.into_iter().zip(1u8..).map(|(key, layer)| RelayInfo {
            candidate: Candidate {
                relay_id: key.relay_id,
                operator_id: key.relay_id,
                family_id: key.relay_id,
                bloc: BlocId::Own([b'A', layer]),
                asn: u32::from(layer),
                v4_prefix: None,
                v6_prefix: None,
                v4: None,
                ingress: layer == 1,
                chain: layer != 1,
                queue: layer == 3,
                layer,
                class: 2,
            },
            key,
        });
        let ingress = infos.next();
        let rest = infos.collect();
        // The array holds three relays, thus the first one is there.
        match ingress {
            Some(ingress) => Self::with_relays(ingress, rest, root),
            None => unreachable_ingress(root),
        }
    }

    /// A client that builds each chain from `ingress` and two of `relays`
    /// under the invariants of Part 3 §3.4.6. The caller gives the relays of
    /// a verified directory.
    pub fn with_relays(ingress: RelayInfo, relays: Vec<RelayInfo>, root: RootIdentity) -> Self {
        ClientNode {
            ingress,
            relays,
            root,
            link: None,
            resuming: false,
            slots: Vec::new(),
            current: 0,
            deferred: VecDeque::new(),
            held_records: Vec::new(),
            held_fetches: Vec::new(),
            held_chunks: Vec::new(),
            unsolved_chunks: Vec::new(),
            chunk_keys: BTreeMap::new(),
            #[cfg(feature = "sockets-test")]
            chunk_marks: Vec::new(),
            #[cfg(feature = "sockets-test")]
            chunk_releases: Vec::new(),
            chunk_admissions: crate::abuse::pow::ChunkAdmissions::default(),
            held_groups: Vec::new(),
            held_watches: Vec::new(),
            spares: Vec::new(),
            retiring: Vec::new(),
            spare_tries: BTreeMap::new(),
            wake: false,
            range: Range::Queue,
            capsules: VecDeque::new(),
            next_handle: 1,
            waiting: BTreeMap::new(),
            rebuilds: BTreeMap::new(),
            answer_faults: BTreeMap::new(),
            watched_waits: VecDeque::new(),
            halves: BTreeMap::new(),
            contacts: BTreeMap::new(),
            bare: BTreeMap::new(),
            rotating: BTreeSet::new(),
            answered: BTreeMap::new(),
            hellos: BTreeMap::new(),
            admitting: BTreeMap::new(),
            renewing: BTreeSet::new(),
            forced: BTreeSet::new(),
            ending: BTreeMap::new(),
            resends: BTreeSet::new(),
            resent: BTreeMap::new(),
            subs_again: BTreeMap::new(),
            del_left: None,
            carried_serial: 0,
            acked_last: None,
            faults: LinkFaults::default(),
            report_queues: Vec::new(),
            removed_links: Vec::new(),
            bootstrap: false,
            is_clock_moved: false,
            background_report: false,
            report_build: None,
            clock: 0,
            notify: BTreeMap::new(),
            rendezvous: BTreeMap::new(),
            rendezvous_wait: 0,
            reports: BTreeSet::new(),
            rendezvous_at: None,
            moved: BTreeSet::new(),
            gaps: Vec::new(),
            del_sent: false,
            other_chains: Vec::new(),
            delay_class: DelayClass::default(),
            contact_classes: BTreeMap::new(),
            chunk_class: DelayClass::default(),
            sent_indices: Vec::new(),
            lost: Vec::new(),
            skipped_bound: umbra_crypto::ratchet::dr::SKIPPED_CAP_DEVICE,
            changes: Vec::new(),
        }
    }

    /// Holds the skipped keys of all contacts together at the bound of the
    /// device (`MAX_STORED_DEVICE` of Part 5 §5.5.4). The oldest keys go
    /// first, whatever contact holds them, and the store takes each
    /// contact that lost one.
    fn bound_skipped(&mut self) {
        let mut ids = Vec::with_capacity(self.contacts.len());
        let mut ratchets = Vec::with_capacity(self.contacts.len());
        for (id, held) in &mut self.contacts {
            ids.push(*id);
            ratchets.push(held.channel.ratchet_mut());
        }
        let changed =
            umbra_crypto::ratchet::braid::bound_skipped(&mut ratchets, self.skipped_bound);
        for id in changed.into_iter().filter_map(|place| ids.get(place)) {
            self.moved.insert(*id);
        }
    }

    /// The changes of the state since the last call, for the store.
    pub fn take_changes(&mut self) -> Result<Vec<StateChange>, Error> {
        // A failed export keeps each queued change for the next call.
        let moved = self.moved_changes()?;

        let mut changes = core::mem::take(&mut self.changes);
        self.moved.clear();
        changes.extend(moved);
        Ok(changes)
    }

    /// The stored forms of the queues and contacts whose state moved.
    fn moved_changes(&self) -> Result<Vec<StateChange>, Error> {
        let mut changes = Vec::with_capacity(self.moved.len());
        for &id in &self.moved {
            if let Some(held) = self.notify.get(&id) {
                changes.push(StateChange::NotifyQueue {
                    queue: id,
                    state: notify_state(held)?,
                });
                continue;
            }
            if let Some(held) = self.rendezvous.get(&id) {
                changes.push(StateChange::RendezvousQueue {
                    queue: id,
                    state: notify_state(held)?,
                });
                continue;
            }
            if let Some(bare) = self.bare.get(&id) {
                let mut outbound = Writer::new();
                bare.outbound.export(&mut outbound);
                let state = BareState {
                    salt: &bare.salt,
                    peer_static: &bare.peer_static,
                    contact: &id,
                    outbound: &outbound.finish(),
                    sweep_at: bare.sweep_at,
                    guard_seq: bare.guard_seq,
                    guard_secret: &bare.guard_secret,
                };
                changes.push(StateChange::Contact {
                    contact: ContactId(id),
                    state: state.encode()?,
                });
                continue;
            }
            let Some(contact) = self.contacts.get(&id) else {
                continue;
            };

            let channel = contact.channel.export()?;
            let kept_len = contact.kept.as_ref().map_or(0, |kept| kept.bundle.len());
            let capacity = channel
                .len()
                .saturating_add(kept_len)
                .saturating_add(contact.flight.len())
                .saturating_add(super::channel::STATE_HEADROOM);
            let mut writer = Writer::with_capacity(capacity);
            writer.u8(CONTACT_GUARD_VERSION);
            writer.bytes(&contact.salt);
            writer.bytes(&contact.peer_static);
            writer.bytes(&contact.inbound_relay);
            writer.var(&channel)?;
            writer.bytes(&id);
            writer.u64(contact.since);
            writer.bytes(&contact.previous_relay);
            writer.u64(contact.rotated_at);
            match &contact.own_address {
                Some(address) => {
                    writer.u8(1);
                    writer.bytes(address);
                }
                None => writer.u8(0),
            }

            writer.u8(u8::from(contact.stale));
            writer.u64(contact.sweep_at);
            writer.u32(contact.guard.seq);
            writer.bytes(contact.guard.secret.as_slice());
            writer.u64(contact.guard.at);
            writer.flag(contact.guard.owed);
            writer.u32(contact.peer_guard.seq);
            writer.bytes(&contact.peer_guard.commitment);
            writer.flag(contact.peer_guard.spent);
            match &contact.kept {
                Some(kept) => {
                    writer.u8(1);
                    writer.var(&kept.bundle)?;
                    writer.u64(kept.since);
                    writer.flag(kept.accepted);
                }
                None => writer.u8(0),
            }

            // The form ends here for a contact whose handshake left
            // nothing to send. An invitee adds flight 3 and the state of
            // its first ratchet record until a relay acknowledged them.
            if !contact.flight.is_empty() || contact.opens {
                writer.var(&contact.flight)?;
                writer.flag(contact.opens);
            }
            changes.push(StateChange::Contact {
                contact: ContactId(id),
                state: writer.finish(),
            });
        }

        Ok(changes)
    }

    /// Takes a contact of an earlier run from its stored form. The node
    /// subscribes to its queue when the circuit is ready.
    pub fn restore_contact(&mut self, state: &[u8]) -> Result<ContactId, Error> {
        let mut reader = Reader::new(state);
        let version = contact_version(&mut reader)?;
        let salt = reader.array()?;
        let peer_static = reader.array()?;
        if matches!(version, BARE_VERSION | BARE_GUARD_VERSION) {
            let id: [u8; 32] = reader.array()?;
            let outbound = Outbound::from_stored(reader.var()?)?;
            let sweep_at = reader.u64()?;
            let (guard_seq, guard_secret) = if version == BARE_GUARD_VERSION {
                (reader.u32()?, Zeroizing::new(reader.array()?))
            } else {
                (0, Zeroizing::new([0; 32]))
            };
            reader.end()?;
            self.bare.insert(
                id,
                Bare {
                    salt,
                    peer_static,
                    outbound,
                    waiting_sends: VecDeque::new(),
                    sweep_at,
                    guard_seq,
                    guard_secret,
                },
            );
            return Ok(ContactId(id));
        }

        let inbound_relay = if version == 0x01 {
            ANY_RELAY
        } else {
            reader.array()?
        };
        let channel = PairwiseChannel::restore(reader.var()?)?;
        let ContactTail {
            id,
            since,
            previous_relay,
            rotated_at,
            own_address,
            stale,
            sweep_at,
            guard,
            peer_guard,
            kept,
            flight,
            opens,
        } = contact_tail(&mut reader, version)?;
        let id = id.unwrap_or(*channel.inbound().recipient_id());
        // A store of version 0x01 came from a network with one queue relay,
        // thus the two queues of its contact live at one relay, and the
        // channel names the relay of the outbound one.
        let inbound_relay = if version == 0x01 {
            *channel.outbound().relay_id()
        } else {
            inbound_relay
        };

        self.assign(*channel.inbound().recipient_id(), inbound_relay);
        if let Some(previous) = channel.previous() {
            self.assign(*previous.recipient_id(), previous_relay);
        }
        self.contacts.insert(
            id,
            Contact {
                channel,
                inbound_relay,
                peer_static,
                salt,
                waiting_sends: VecDeque::new(),
                ceremony: None,
                since,
                previous_relay,
                rotated_at,
                own_address,
                stale,
                sweep_at,
                address_sent: 0,
                flight,
                opens,
                candidate: None,
                refused: VecDeque::new(),
                guard,
                peer_guard,
                kept,
                device: false,
                guard_refused: false,
            },
        );
        Ok(ContactId(id))
    }

    /// Names a restored contact as the sync channel of a device of this
    /// set (Part 7 `DEV-286`). Such a channel carries no renewal guard
    /// (`NET-354`).
    pub fn mark_device(&mut self, contact: &ContactId) {
        if let Some(held) = self.contacts.get_mut(&contact.0) {
            held.device = true;
        }
    }

    /// Takes a notify queue of an earlier run from its stored form, and
    /// returns its `RecipientId`.
    pub fn restore_notify_queue(&mut self, state: &[u8]) -> Result<[u8; 32], Error> {
        let mut reader = Reader::new(state);
        if reader.u8()? != NOTIFY_STORED_VERSION {
            return Err(Error::Malformed);
        }

        let relay = reader.array()?;
        let inbound = Inbound::restore(&mut reader)?;
        reader.end()?;

        let id = *inbound.recipient_id();
        self.assign(id, relay);
        self.notify.insert(id, NotifyQueue { inbound, relay });
        Ok(id)
    }

    /// Ends a notify queue (`NTF-133`). The node reads it no more. Its
    /// `DEL` goes at the next check with a circuit to its relay, in this
    /// run or in a later one.
    pub fn end_notify_queue<R: CryptoRng + ?Sized>(
        &mut self,
        recipient_id: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        // The `DEL` that used `rng` goes later now. Other crates still pass it.
        let _ = rng;
        let Some(held) = self.notify.remove(recipient_id) else {
            return Ok(());
        };

        self.changes.push(StateChange::NotifyQueueEnded {
            queue: *recipient_id,
        });
        self.moved.remove(recipient_id);
        self.owe_del(held.inbound, held.relay, false, self.clock, 0)
    }

    /// Takes a queue end that this device reads no more. No circuit serves
    /// it from here on, and it owes its `DEL` at `delay` seconds after
    /// `from` (`NET-020`, `WIR-044`). The store holds it until the `DEL`
    /// left, thus a run that ends first loses none (`NET-329`).
    fn owe_del(
        &mut self,
        inbound: Inbound,
        relay: [u8; 32],
        rendezvous: bool,
        from: u64,
        delay: u64,
    ) -> Result<(), Error> {
        let queue = *inbound.recipient_id();
        for slot in &mut self.slots {
            slot.queues.remove(&queue);
        }
        self.subs_again.remove(&queue);
        self.hold_ending(Ending {
            inbound,
            relay,
            rendezvous,
            from,
            delay,
            reader: None,
            quiet_since: None,
        })
    }

    /// Takes the queue that a rotation of `contact` replaced (`NET-177`,
    /// `NET-178`). The channel reads it no more, and it owes its `DEL` at
    /// `delay` seconds after `from`. The circuit that serves it keeps it.
    /// The peer can have written to it before it took the new address. Such
    /// a record can still sit at the relay or travel to it. Thus this
    /// device reads the queue under the ratchet of the contact, and
    /// acknowledges it, until the `DEL` leaves. It does so in this run and
    /// in each later one.
    fn read_until_del(
        &mut self,
        inbound: Inbound,
        relay: [u8; 32],
        contact: [u8; 32],
        from: u64,
        delay: u64,
    ) -> Result<(), Error> {
        let queue = *inbound.recipient_id();
        if self.slot_of(&queue).is_none() {
            self.assign(queue, relay);
        }
        // The subscription of this run stands while a ready circuit serves
        // the queue.
        let is_live = self
            .slot_of(&queue)
            .and_then(|slot| self.slots.get(slot))
            .is_some_and(Slot::is_ready);
        self.hold_ending(Ending {
            inbound,
            relay,
            rendezvous: false,
            from,
            delay,
            reader: Some(contact),
            quiet_since: is_live.then_some(from),
        })
    }

    /// Holds a queue end that owes its `DEL`, and gives the store its form.
    /// A form that does not encode leaves the queue end in this run, thus
    /// its `DEL` still goes, and the fault goes to the caller.
    fn hold_ending(&mut self, ending: Ending) -> Result<(), Error> {
        let queue = *ending.inbound.recipient_id();
        let stored = ending_state(&ending);
        self.ending.insert(queue, ending);

        let state = stored?;
        self.changes.push(StateChange::Invitation { queue, state });
        Ok(())
    }

    /// Ends the reading of each replaced queue of a contact whose channel a
    /// renewal replaced: the ratchet that opened its records is gone. Each
    /// one keeps its `DEL`.
    fn stop_reading(&mut self, contact: &[u8; 32]) -> Result<(), Error> {
        let queues: Vec<[u8; 32]> = self
            .ending
            .iter()
            .filter(|(_, ending)| ending.reader.as_ref() == Some(contact))
            .map(|(queue, _)| *queue)
            .collect();
        // A fault of one queue end stops the reading of no other one.
        let mut fault = Ok(());
        for queue in queues {
            for slot in &mut self.slots {
                slot.queues.remove(&queue);
            }
            self.subs_again.remove(&queue);
            if let Some(ending) = self.ending.get_mut(&queue) {
                ending.reader = None;
                ending.quiet_since = None;
                match ending_state(ending) {
                    Ok(state) => self.changes.push(StateChange::Invitation { queue, state }),
                    Err(error) => fault = fault.and(Err(error)),
                }
            }
        }

        fault
    }

    /// Drops the stored form of the queue end whose `DEL` an earlier call
    /// sent. The capsule of that `DEL` left before this call. Thus a run
    /// that ends between the two keeps the queue end and sends its `DEL`
    /// again.
    fn settle_del(&mut self) {
        if let Some(queue) = self.del_left.take() {
            self.changes.push(StateChange::InvitationEnded { queue });
        }
    }

    /// Sends the `DEL` of one queue end whose delay ended, on a circuit to
    /// its relay, when no other `DEL` went in this run or in the session
    /// that it continues (`WIR-045`). With no such circuit one starts, and
    /// a later check sends. A queue that a rotation replaced takes its
    /// `DEL` on the circuit that reads it. That circuit first gives no
    /// record of the queue for [`DRAIN_QUIET`], because the `DEL` erases
    /// each record that the queue still holds (`NET-178`). A `DEL` has no
    /// answer, thus the store drops the queue end at the next call, when
    /// the command left.
    fn send_due_del<R: CryptoRng + ?Sized>(&mut self, now: u64, rng: &mut R) -> Result<(), Error> {
        if self.del_sent {
            return Ok(());
        }

        let due: Vec<([u8; 32], [u8; 32], bool, bool)> = self
            .ending
            .iter()
            .filter(|(_, ending)| now >= ending.from.saturating_add(ending.delay))
            .map(|(queue, ending)| {
                let is_read = ending.reader.is_some();
                (*queue, ending.relay, ending.rendezvous, is_read)
            })
            .collect();

        let current = self.current;
        let class = self.delay_class;
        for (queue, relay, rendezvous, is_read) in due {
            let ends_there = |slot: &Slot| {
                slot.rendezvous == rendezvous
                    && slot.class == class
                    && (relay == ANY_RELAY
                        || match slot.chain {
                            Some(chain) => chain.last() == Some(&relay),
                            None => slot.exit == Some(relay),
                        })
            };
            let ready = if is_read {
                // The subscription of this run, at or after the end of the
                // delay, shows that the queue is empty.
                let is_drained = self
                    .ending
                    .get(&queue)
                    .and_then(|ending| ending.quiet_since)
                    .is_some_and(|since| now.saturating_sub(since) >= DRAIN_QUIET);
                self.slot_of(&queue)
                    .filter(|slot| is_drained && self.slots.get(*slot).is_some_and(Slot::is_ready))
            } else {
                self.slots
                    .iter()
                    .position(|slot| ends_there(slot) && slot.is_ready())
            };
            let Some(ready) = ready else {
                // A relay that left the set takes no circuit, and the queue
                // ends there at `QUEUE_IDLE_TTL`.
                if !is_read
                    && relay != ANY_RELAY
                    && self.key_of(&relay).is_some()
                    && !self.slots.iter().any(ends_there)
                {
                    self.slots.push(Slot {
                        class,
                        rendezvous,
                        ..Slot::empty(Some(relay))
                    });
                    // DIS-015: a rendezvous circuit builds at its own time.
                    if !rendezvous {
                        self.current = self.slots.len().saturating_sub(1);
                        let started = self.build_current(rng);
                        self.current = current;
                        started?;
                    }
                }
                continue;
            };
            let Some(ending) = self.ending.remove(&queue) else {
                continue;
            };

            self.current = ready;
            let queued = self
                .session_pk()
                .and_then(|session_pk| ending.inbound.delete(&session_pk, random(rng)))
                .and_then(|command| self.queue_command(command, Waiting::Other));
            self.current = current;
            if queued.is_err() {
                self.ending.insert(queue, ending);
                continue;
            }

            for slot in &mut self.slots {
                slot.queues.remove(&queue);
            }
            self.subs_again.remove(&queue);
            self.del_sent = true;
            // The store drops the queue end only when the `DEL` left. A
            // pump that failed keeps the stored form, and the next run
            // sends the `DEL` again.
            self.pump()?;
            self.del_left = Some(queue);
            return Ok(());
        }

        Ok(())
    }

    /// The contact that reads `queue`. Its first queue names it, and a
    /// rotation gives it a second one (Part 3 §3.2.6).
    fn contact_of(&self, queue: &[u8; 32]) -> Option<[u8; 32]> {
        if self
            .contacts
            .get(queue)
            .is_some_and(|held| held.channel.reads(queue))
        {
            return Some(*queue);
        }

        self.contacts
            .iter()
            .find(|(_, held)| held.channel.reads(queue))
            .map(|(id, _)| *id)
    }

    /// Each inbound queue of a contact: the current one, and the one that a
    /// rotation replaced.
    fn queues_of(&self, contact: &[u8; 32]) -> Vec<[u8; 32]> {
        self.queue_ids(contact).collect()
    }

    /// [`Self::queues_of`] with no allocation, for a check at each tick.
    fn queue_ids<'a>(&'a self, contact: &[u8; 32]) -> impl Iterator<Item = [u8; 32]> + 'a {
        self.contacts.get(contact).into_iter().flat_map(|held| {
            core::iter::once(held.channel.inbound())
                .chain(held.channel.previous())
                .map(|inbound| *inbound.recipient_id())
        })
    }

    /// Starts and ends the queue rotations that are due at `now` (Part 3
    /// §3.2.6). A rotation ends at `ROTATE_GRACE` when no record arrived
    /// on the new queue before (`NET-177`). A queue rotates at its age of
    /// `ROTATE_AFTER` with its own jitter, or at `ROTATE_AFTER_RECORDS`
    /// records (§3.2.4). One call starts one rotation at most, thus the
    /// rotations of a store that comes back after a long pause spread over
    /// the checks, and a forced one starts before each other one. The check
    /// also ends each handshake that passed `INVITE_TTL` (`IDN-127`), and it
    /// sends the one `DEL` of the run that is due (`WIR-044`, `WIR-045`).
    pub fn rotate_due<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        self.clock = now;
        self.settle_del();

        // SCP-019, SCP-021: a clock movement starts each duration again
        // that ends a queue or an invitation. These are the grace of a
        // rotation, the lifetime of an invitation, and the delay of a
        // `DEL`. No jump of the device clock then deletes a queue that the
        // peer still writes to. The age of a queue that the movement made
        // due starts again as well. Thus a jump of some months does not
        // move each queue of this device in one hour (`NET-018`).
        // The mark goes after the restart, thus a restart that failed runs
        // again at the next check.
        let restarts = self.is_clock_moved;
        if restarts {
            let queues: Vec<[u8; 32]> = self.halves.keys().copied().collect();
            for queue in queues {
                if let Some(half) = self.halves.get_mut(&queue) {
                    half.since = now;
                }
                self.store_half(queue)?;
            }

            for (queue, ending) in &mut self.ending {
                ending.from = now;
                self.changes.push(StateChange::Invitation {
                    queue: *queue,
                    state: ending_state(ending)?,
                });
            }
        }
        self.is_clock_moved = false;

        let mut ended = Vec::new();
        let mut due: Vec<(bool, [u8; 32])> = Vec::new();
        let mut stale = Vec::new();
        let mut unheard = Vec::new();

        // NET-345: a directory that is provisional no more puts no queue
        // at a relay of the operator or of the family of the ingress. No
        // chain holds the two (`NET-340`). A queue that stands there comes
        // from the relaxation, and it is due for its rotation.
        let ingress = self.ingress.candidate;
        let misplaced: BTreeSet<[u8; 32]> = if self.bootstrap {
            BTreeSet::new()
        } else {
            self.relays
                .iter()
                .map(|relay| relay.candidate)
                .filter(|relay| {
                    relay.relay_id != ingress.relay_id && !relay.apart_operator(&ingress)
                })
                .map(|relay| relay.relay_id)
                .collect()
        };

        let mut owed = Vec::new();
        let mut expired = Vec::new();
        let mut accepted = Vec::new();
        for (id, held) in &mut self.contacts {
            if let Some(kept) = held.kept.as_mut() {
                if restarts {
                    kept.since = now;
                    self.moved.insert(*id);
                }
                if now.saturating_sub(kept.since) >= crate::identity::INVITE_TTL {
                    expired.push(*id);
                } else if kept.accepted {
                    accepted.push(*id);
                }
            }

            // NET-358: a channel from before the guard takes its first one,
            // after a delay of its own (`NET-180`).
            if held.guard.seq == 0 && !held.device && !held.stale {
                let at = now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1));
                held.guard = OwnGuard::next(0, at, rng);
                self.moved.insert(*id);
            }
            if held.guard.owed {
                owed.push(*id);
            }

            if restarts {
                let queue = held.channel.inbound().recipient_id();
                let is_old = now.saturating_sub(held.since) >= rotate_age(&held.salt, queue);
                if held.channel.previous().is_some() {
                    held.rotated_at = now;
                    self.moved.insert(*id);
                } else if is_old && held.since != 0 {
                    held.since = now;
                    self.moved.insert(*id);
                }
            }

            if held.since == 0 {
                held.since = now;
                self.moved.insert(*id);
            }

            // CRY-153: a contact that sends nothing makes no skip, and its
            // skipped keys still end at `SKIP_TTL`.
            if held.channel.prune(now) {
                self.moved.insert(*id);
            }

            if held.stale {
                // NET-180, NET-181: the renewals of a restore each wait
                // for their own delay.
                if held.sweep_at == 0 {
                    held.sweep_at =
                        now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1));
                    self.moved.insert(*id);
                }
                if !self.renewing.contains(id) && now >= held.sweep_at {
                    stale.push(*id);
                }
                continue;
            }

            // NET-180, NET-181: the queues that the end of the relaxation
            // made due move each after a delay of its own, and not in one
            // burst. The store keeps that time.
            if held.sweep_at == 0
                && held.channel.previous().is_none()
                && !self.rotating.contains(id)
                && misplaced.contains(&held.inbound_relay)
            {
                held.sweep_at =
                    now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1));
                self.moved.insert(*id);
            }

            let is_swept = held.sweep_at != 0 && now >= held.sweep_at;
            if held.channel.previous().is_some() {
                // NET-324: no record ends the hold when the relay lost the
                // new queue, thus the hold ends here.
                if self.forced.contains(id) {
                    ended.push(*id);
                    if held.channel.can_send() && !self.rotating.contains(id) {
                        due.push((false, *id));
                    }
                } else if now.saturating_sub(held.rotated_at) >= ROTATE_GRACE {
                    ended.push(*id);
                } else if held.channel.inbound().cursor().acked() == 0
                    && held.channel.can_send()
                    && (held.address_sent == 0
                        || now.saturating_sub(held.address_sent) >= ADDRESS_RESEND)
                {
                    // NET-348: no record of the peer reached the new queue,
                    // thus the address may not have reached the peer.
                    held.address_sent = now;
                    unheard.push(*id);
                }
                continue;
            }

            let inbound = held.channel.inbound();
            let is_old =
                now.saturating_sub(held.since) >= rotate_age(&held.salt, inbound.recipient_id());
            let is_full = inbound.cursor().acked() >= ROTATE_AFTER_RECORDS;

            // The address travels on the ratchet, thus a contact with no
            // sending chain waits.
            let is_forced = self.forced.contains(id);
            if (is_old || is_full || is_swept || is_forced)
                && held.channel.can_send()
                && !self.rotating.contains(id)
            {
                due.push((!is_forced, *id));
            }
        }

        let mut out = Vec::new();
        // NET-177: the grace of each of these rotations ended. The `DEL` of
        // each replaced queue follows after a delay of its own (`WIR-044`).
        for contact in ended {
            out.extend(self.end_rotation(contact, now, rng)?);
        }
        out.extend(self.expire_halves(now, rng)?);

        // A fault of one step below stops no other step, and it loses no
        // event of the steps above. The runtime reads the events of a check
        // that gave some.
        let mut fault = Ok(());

        // One rotation starts at a check. The new queue of a contact whose
        // queue is lost or whose channel is dead comes first (`NET-182`,
        // `NET-324`). A contact that no relay can serve at this check
        // gives its place to the next one. Thus it stops no other contact
        // while it finds no relay.
        due.sort_unstable();
        for (is_ordinary, contact) in due {
            match self.start_rotation(contact, !is_ordinary, now, rng) {
                Ok(true) => break,
                Ok(false) => {}
                Err(error) => {
                    fault = Err(error);
                    break;
                }
            }
        }

        for contact in unheard {
            let own = self
                .contacts
                .get(&contact)
                .and_then(|held| held.own_address.clone());
            if let Some(own) = own {
                fault =
                    fault.and(self.send_control(contact, AppKind::QueueAddress, &own, now, rng));
            }
        }

        // DEV-319: a contact with no channel waits for its renewal as a
        // stale one does, after a delay of its own (`NET-180`).
        for (id, held) in &mut self.bare {
            if held.sweep_at == 0 {
                held.sweep_at =
                    now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1));
                self.moved.insert(*id);
            }
            if !self.renewing.contains(id) && now >= held.sweep_at {
                stale.push(*id);
            }
        }

        // NET-325: a stale channel with no renewal that runs starts one.
        for contact in stale {
            fault = fault.and(self.start_renewal(contact, rng));
        }

        // NET-355: the offer of a bundle that waits for the user ends at
        // `INVITE_TTL`, as each other offer does.
        for contact in expired {
            if let Some(held) = self.contacts.get_mut(&contact) {
                let asked = held.kept.take().is_some_and(|kept| !kept.accepted);
                self.moved.insert(contact);
                if asked {
                    out.push(ClientEvent::RenewalAskEnded {
                        contact: ContactId(contact),
                    });
                }
            }
        }

        for contact in accepted {
            if self.may_answer(&contact, now) {
                fault = fault.and(self.answer_kept(contact, rng));
            }
        }
        for contact in owed {
            fault = fault.and(self.send_guard(contact, now, rng));
        }

        // NET-191: a candidate address whose record waited for a circuit,
        // or for the sending chain.
        let waiting: Vec<[u8; 32]> = self
            .contacts
            .iter()
            .filter(|(_, held)| held.candidate.as_ref().is_some_and(|held| !held.sent))
            .map(|(id, _)| *id)
            .collect();
        for contact in waiting {
            match self.send_to_candidate(contact, now, rng) {
                Ok(events) => out.extend(events),
                Err(error) => fault = fault.and(Err(error)),
            }
        }

        fault = fault.and(self.send_due_del(now, rng));
        match fault {
            Err(error) if out.is_empty() => Err(error),
            _ => Ok(out),
        }
    }

    /// Records the stored form of the half on `queue`, when it has one.
    fn store_half(&mut self, queue: [u8; 32]) -> Result<(), Error> {
        let Some(half) = self.halves.remove(&queue) else {
            return Ok(());
        };

        // An invitation with a link waits for the store of its blob.
        let stored = if half.link.is_none() {
            self.invitation_changed(queue, &half)
        } else {
            Ok(())
        };
        self.halves.insert(queue, half);
        stored
    }

    /// Ends each handshake that ran for `INVITE_TTL` (`IDN-127`): the
    /// prekey goes (`CRY-123`), and the queue owes its `DEL`. A half of an
    /// earlier store takes its time at the first check. A renewal that no
    /// peer answered gives [`ClientEvent::ChannelDead`], thus the user
    /// sees the fault and the dead-channel fetch of `NET-186` runs. The
    /// next check offers a new bundle (`NET-326`).
    fn expire_halves<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let mut unset = Vec::new();
        let mut old = Vec::new();
        for (queue, half) in &mut self.halves {
            if half.since == 0 {
                half.since = now;
                unset.push(*queue);
            } else if now.saturating_sub(half.since) >= crate::identity::INVITE_TTL {
                old.push(*queue);
            }
        }

        for queue in unset {
            self.store_half(queue)?;
        }

        let mut out = Vec::new();
        for queue in old {
            let offered = self.halves.get(&queue).and_then(|half| {
                (half.step() == Some(STEP_OFFER))
                    .then_some(half.renews)
                    .flatten()
            });
            self.end_invitation(&queue, rng)?;
            if let Some(contact) = offered {
                out.push(ClientEvent::ChannelDead {
                    contact: ContactId(contact),
                });
            }
        }

        Ok(out)
    }

    /// Ends the invitation, the hello, or the handshake on `queue`: the
    /// user deleted it (`CRY-123`), or it passed `INVITE_TTL` (`IDN-127`).
    /// The prekey and the handshake state go, the node reads the queue no
    /// more, and the queue owes its `DEL`. A queue that holds no handshake
    /// changes nothing.
    pub fn end_invitation<R: CryptoRng + ?Sized>(
        &mut self,
        queue: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        // The `DEL` that used `rng` goes later now. Other crates still pass it.
        let _ = rng;
        let Some(half) = self.halves.remove(queue) else {
            return Ok(());
        };

        self.end_handshake(*queue, half.renews, half.inbound, half.inbound_relay)
    }

    /// Ends the handshake of a half that left `halves`. No flight of it
    /// goes again, the renewal that it served ends, and its queue owes its
    /// `DEL`.
    fn end_handshake(
        &mut self,
        queue: [u8; 32],
        renews: Option<[u8; 32]>,
        inbound: Inbound,
        inbound_relay: [u8; 32],
    ) -> Result<(), Error> {
        self.resends.remove(&queue);
        self.hellos.remove(&queue);
        self.held_records.retain(|(_, waiting)| {
            !matches!(
                waiting,
                Waiting::Flight { queue: held, .. } | Waiting::Hello(held) if *held == queue
            )
        });
        if let Some(contact) = renews {
            self.renewal_ended(&contact);
        }

        // The stored form of the queue end takes the place of the one of
        // the invitation.
        self.owe_del(inbound, inbound_relay, false, self.clock, 0)
    }

    /// Marks the channel of a contact stale, as a restore does (`NET-325`):
    /// it sends nothing on its ratchet, and a renewal starts at the next
    /// check.
    pub fn mark_stale(&mut self, contact: &ContactId) -> Result<(), Error> {
        // A contact with no channel waits for its renewal already.
        if self.bare.contains_key(&contact.0) {
            return Ok(());
        }

        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        held.stale = true;
        self.moved.insert(contact.0);
        Ok(())
    }

    /// The time of the swept rotation or renewal of a contact, when one
    /// waits (`NET-180`).
    pub fn sweep_time(&self, contact: &ContactId) -> Option<u64> {
        self.contacts
            .get(&contact.0)
            .map(|held| held.sweep_at)
            .or_else(|| self.bare.get(&contact.0).map(|held| held.sweep_at))
            .filter(|at| *at != 0)
    }

    /// Whether the channel of a contact waits for its renewal.
    pub fn is_stale(&self, contact: &ContactId) -> bool {
        self.contacts.get(&contact.0).is_some_and(|held| held.stale)
            || self.bare.contains_key(&contact.0)
    }

    /// Starts the renewal of a stale channel, as the responder, when none
    /// runs (`NET-326`).
    fn start_renewal<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.renewing.contains(&contact) {
            return Ok(());
        }

        self.renewing.insert(contact);
        self.clear_sweep(&contact);
        // A queue that the node could not ask for runs no renewal, and the
        // next check starts one.
        if let Err(error) = self.make_queue(Purpose::Renew { contact }, rng) {
            self.renewing.remove(&contact);
            return Err(error);
        }

        Ok(())
    }

    /// One step of a renewal of `contact` ended with no channel. The
    /// contact renews no more when no other handshake of a renewal runs for
    /// it. Thus the next check or the next bundle of the peer starts one.
    fn renewal_ended(&mut self, contact: &[u8; 32]) {
        let runs = self
            .halves
            .values()
            .any(|half| half.renews == Some(*contact));
        if !runs {
            self.renewing.remove(contact);
        }
    }

    /// Sends the bundle of the renewal that this device offers for a
    /// contact to the newest queue of the peer, or starts one (`NET-330`).
    fn offer_renewal<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let offers = self
            .halves
            .values()
            .any(|half| half.renews == Some(contact) && matches!(half.setup, Setup::Inviting(_)));
        if !offers {
            self.renewing.remove(&contact);
            return self.start_renewal(contact, rng);
        }

        // The address changed, thus no relay acknowledged the bundle there.
        let queues: Vec<[u8; 32]> = self
            .halves
            .iter()
            .filter(|(_, half)| half.renews == Some(contact) && half.step() == Some(STEP_OFFER))
            .map(|(queue, _)| *queue)
            .collect();
        for queue in queues {
            if let Some(half) = self.halves.get_mut(&queue) {
                half.acked = false;
            }
            self.store_half(queue)?;
            self.send_flight(queue, rng)?;
        }

        Ok(())
    }

    /// Sends what the handshake on `queue` sent last, while no relay
    /// acknowledged it. That is flight 1 of an invitee, flight 2 of an
    /// inviter, or the bundle of a renewal (`NET-326`). The bundle goes to
    /// the newest queue of the peer. With no circuit to the relay of the
    /// peer the record waits for one.
    fn send_flight<R: CryptoRng + ?Sized>(
        &mut self,
        queue: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some((sealed, waiting)) = self.seal_flight(queue, rng)? else {
            return self.send_hello(queue, rng);
        };

        // One copy waits for a circuit at a time.
        self.held_records.retain(
            |(_, waiting)| !matches!(waiting, Waiting::Flight { queue: held, .. } if *held == queue),
        );
        self.send_sealed(sealed, waiting, rng)
    }

    /// Sends the hello whose invitation waits on `queue`, while no relay
    /// acknowledged it (`NET-218`).
    fn send_hello<R: CryptoRng + ?Sized>(
        &mut self,
        queue: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        // A half that sent a flight read the answer to its hello already.
        let waits = self
            .halves
            .get(&queue)
            .is_some_and(|half| half.step().is_none());
        let Some(hello) = self.hellos.get_mut(&queue).filter(|_| waits) else {
            return Ok(());
        };

        // DIS-181: each hello takes one size.
        let sealed = QueueAddress::parse(&hello.rendezvous)
            .map_err(Error::from)
            .and_then(|to| {
                Outbound::new(&to).seal_record_from(
                    L6Kind::Hello,
                    &hello.envelope,
                    random(rng),
                    umbra_wire::bucket::Bucket::B3,
                )
            });
        // The entry came from a directory. One that takes no hello ends
        // this hello and no run.
        let Ok(sealed) = sealed else {
            hello.failed = Some(Reject::Rejected);
            return Ok(());
        };

        self.held_records
            .retain(|(_, waiting)| !matches!(waiting, Waiting::Hello(held) if *held == queue));
        self.send_sealed(sealed, Waiting::Hello(queue), rng)
    }

    /// Seals the record of [`ClientNode::send_flight`], or none when the
    /// handshake on `queue` has nothing to send again.
    fn seal_flight<R: CryptoRng + ?Sized>(
        &mut self,
        queue: [u8; 32],
        rng: &mut R,
    ) -> Result<Option<(Sealed, Waiting)>, Error> {
        let Some(half) = self.halves.get(&queue) else {
            return Ok(None);
        };
        let Some(step) = half.step().filter(|_| !half.acked) else {
            return Ok(None);
        };

        let nonce = random(rng);
        // NET-326: the bundle carries the secret of the newest guard that
        // this device holds for the contact, or none.
        let offer = |seq: u32, secret: &[u8; 32]| -> Result<Zeroizing<Vec<u8>>, Error> {
            let record = RenewalRecord {
                proof: (seq != 0).then_some((seq, secret)),
                bundle: &half.bundle,
            };
            let mut out = Zeroizing::new(alloc::vec![0u8; record.len()]);
            record.encode(&mut out)?;
            Ok(out)
        };

        let sealed = match (&half.setup, half.renews) {
            (_, Some(contact)) if step == STEP_OFFER && self.bare.contains_key(&contact) => {
                let held = self.bare.get(&contact).ok_or(Error::NoPath)?;
                let record = offer(held.guard_seq, &held.guard_secret)?;
                held.outbound.seal_record(L6Kind::Renewal, &record, nonce)?
            }
            (_, Some(contact)) if step == STEP_OFFER => {
                let held = self.contacts.get(&contact).ok_or(Error::NoPath)?;
                // NET-330: with a candidate address of the peer the bundle
                // goes there. The channel takes no address from it: the
                // end of the handshake gives one (`NET-190`). A device that
                // left the set can have written that address, thus the
                // bundle carries no secret of the guard.
                let candidate = held
                    .candidate
                    .as_ref()
                    .and_then(|candidate| QueueAddress::parse(&candidate.address).ok());
                match candidate {
                    Some(address) => {
                        let record = offer(0, &[0; 32])?;
                        Outbound::new(&address).seal_record(L6Kind::Renewal, &record, nonce)?
                    }
                    None => {
                        let record = offer(held.guard.seq, &held.guard.secret)?;
                        held.channel
                            .outbound()
                            .seal_record(L6Kind::Renewal, &record, nonce)?
                    }
                }
            }
            _ if half.resend.is_empty() => return Ok(None),
            (Setup::Accepting(_), _) => half.outbound.as_ref().ok_or(Error::NoPath)?.seal_record(
                L6Kind::Handshake,
                &half.resend,
                nonce,
            )?,
            (Setup::Inviting(inviter), _) => {
                let Some(reply_to) = inviter.reply_to() else {
                    return Ok(None);
                };

                Outbound::new(reply_to).seal_record(L6Kind::Handshake, &half.resend, nonce)?
            }
        };

        Ok(Some((sealed, Waiting::Flight { queue, step })))
    }

    /// Sends what the handshake of an invitee left for a contact. That is
    /// flight 3 while no relay acknowledged it, and behind it the first
    /// ratchet record (`NET-292`).
    fn send_closing<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get(&contact) else {
            return Ok(());
        };

        if !held.flight.is_empty() && !held.stale {
            let sealed = held.channel.outbound().seal_record(
                L6Kind::Handshake,
                &held.flight,
                random(rng),
            )?;
            self.held_records.retain(
                |(_, waiting)| !matches!(waiting, Waiting::LastFlight(held) if *held == contact),
            );
            self.send_sealed(sealed, Waiting::LastFlight(contact), rng)?;
        }

        self.send_opening(contact, now, rng)
    }

    /// Sends the first ratchet record of an invitee (`NET-292`). It is a
    /// record of kind `0x33` with the address of its queue, and it opens
    /// the sending chain of the inviter. It goes behind flight 3, thus it
    /// waits while that flight waits for a circuit. With no ready circuit
    /// of its own it waits for one.
    fn send_opening<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get(&contact) else {
            return Ok(());
        };

        // One that waits for its `QUOTA` goes no second time. A record that
        // left before a relay took flight 3 gives way to one behind it.
        let late = held.flight.is_empty();
        let is_out = self.waiting.values().any(|waiting| {
            matches!(waiting, Waiting::Opening { contact: held, late: was_late }
                if *held == contact && (*was_late || !late))
        });
        let waits = |(_, waiting): &(Sealed, Waiting)| matches!(waiting, Waiting::LastFlight(held) if *held == contact);
        if !held.opens || held.stale || is_out || self.held_records.iter().any(waits) {
            return Ok(());
        }
        let Some(own) = held.own_address.clone() else {
            return Ok(());
        };

        let record = AppMessage {
            kind: AppKind::QueueAddress,
            msg_id: random(rng),
            sent_at: now.saturating_mul(1_000),
            body: &own,
        };
        let mut app = Zeroizing::new(alloc::vec![0u8; record.len()]);
        record.encode(&mut app)?;
        self.send_now(contact, &app, Waiting::Opening { contact, late }, now, rng)
    }

    /// A renewal record of the peer arrived (`NET-327`). The static key
    /// of its bundle must be the one that the contact holds. When both
    /// channels are stale, the party with the lower static key answers,
    /// and the other one waits for that answer (`NET-328`). A bundle that
    /// does not open the guard of the peer runs no handshake: it waits for
    /// the answer of the user (`NET-355`).
    fn on_renewal<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        record: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(held) = self.contacts.get(&contact) else {
            return Ok(Vec::new());
        };
        let Ok(record) = RenewalRecord::parse(record) else {
            return Ok(Vec::new());
        };

        let bundle = record.bundle;
        let Ok(parsed) = Bundle::parse(bundle) else {
            return Ok(Vec::new());
        };
        if parsed.responder_static_x25519 != held.peer_static || Invitee::check(bundle).is_err() {
            return Ok(Vec::new());
        }

        // The peer sends one bundle again until a relay acknowledges it.
        if self.answers_bundle(&contact, bundle, &parsed.queue_address) {
            return Ok(Vec::new());
        }

        if held.stale {
            let own = self.root.pairwise_identity(&held.salt).x25519_public();
            if own > held.peer_static {
                return Ok(Vec::new());
            }
        }

        // NET-355: a contact that holds a guard of the peer answers the
        // bundle that opens it, and no other one. NET-356: a guard that a
        // handshake spent opens no bundle, since its secret left in that
        // bundle.
        let opens = !held.peer_guard.spent
            && record.proof.is_some_and(|(_, secret)| {
                umbra_crypto::ct_eq(&guard_commitment(secret), &held.peer_guard.commitment)
            });
        let asks_user = held.peer_guard.seq != 0 && !held.device && !opens;
        // NET-327: an answer also runs while the relay makes its queue, or
        // while that queue waits for a circuit or for a credential. A
        // second bundle in that time starts no second one.
        let runs = self.answers_renewal(&contact);
        if asks_user {
            let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
            // NET-355: a bundle with no proof takes the place of no bundle
            // that runs, or that runs next.
            if runs || held.kept.as_ref().is_some_and(|kept| kept.accepted) {
                return Ok(Vec::new());
            }

            // The newest bundle takes the place of one that waits, and the
            // user sees one question.
            let asks = held.kept.is_none();
            held.kept = Some(KeptBundle {
                bundle: Zeroizing::new(bundle.to_vec()),
                since: now,
                accepted: false,
            });
            self.moved.insert(contact);
            let event = ClientEvent::RenewalAsked {
                contact: ContactId(contact),
            };
            return Ok(asks.then_some(event).into_iter().collect());
        }

        // NET-384: the contact holds the newest bundle that needs no answer
        // of the user until its handshake holds a queue. A relay took the
        // bundle, thus the peer sends it no more. An answer that runs, or a
        // full count, leaves it to a later check.
        let may_start = !runs && self.may_answer(&contact, now);
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        let earlier = held.kept.replace(KeptBundle {
            bundle: Zeroizing::new(bundle.to_vec()),
            since: now,
            accepted: true,
        });
        self.moved.insert(contact);
        if may_start {
            self.answer_kept(contact, rng)?;
        }

        let ended = ClientEvent::RenewalAskEnded {
            contact: ContactId(contact),
        };
        let was_asked = earlier.is_some_and(|kept| !kept.accepted);
        Ok(was_asked.then_some(ended).into_iter().collect())
    }

    /// Whether a handshake that answers a bundle of `contact` runs, or
    /// starts: the relay makes its queue, or that queue waits for a
    /// circuit or for a credential.
    fn answers_renewal(&self, contact: &[u8; 32]) -> bool {
        let answers = |purpose: &Purpose| matches!(purpose, Purpose::RenewAccept { contact: held, .. } if held == contact);

        self.halves
            .values()
            .any(|half| half.renews == Some(*contact) && matches!(half.setup, Setup::Accepting(_)))
            || self.deferred.iter().any(|(purpose, _)| answers(purpose))
            || self.admitting.values().any(|keys| answers(&keys.purpose))
            || self
                .waiting
                .values()
                .any(|waiting| matches!(waiting, Waiting::Queue(keys) if answers(&keys.purpose)))
    }

    /// Whether the handshake that answers a bundle of `contact` answers this
    /// one, whose queue is `address`.
    fn answers_bundle(&self, contact: &[u8; 32], bundle: &[u8], address: &QueueAddress) -> bool {
        let answers = |purpose: &Purpose| {
            matches!(
                purpose,
                Purpose::RenewAccept { contact: held, bundle: running }
                    if held == contact && running.as_slice() == bundle
            )
        };

        self.halves.values().any(|half| {
            half.renews == Some(*contact)
                && matches!(half.setup, Setup::Accepting(_))
                && half
                    .outbound
                    .as_ref()
                    .is_some_and(|outbound| outbound.writes_to(address))
        }) || self.deferred.iter().any(|(purpose, _)| answers(purpose))
            || self.admitting.values().any(|keys| answers(&keys.purpose))
            || self
                .waiting
                .values()
                .any(|waiting| matches!(waiting, Waiting::Queue(keys) if answers(&keys.purpose)))
    }

    /// Whether this device may answer one more renewal of `contact` at
    /// `now` (`NET-384`). Each answer leaves a queue that owes a `DEL`, and
    /// one `DEL` leaves in a run.
    fn may_answer(&self, contact: &[u8; 32], now: u64) -> bool {
        self.answered.get(contact).is_none_or(|(since, count)| {
            now.saturating_sub(*since) >= RENEWAL_WINDOW || *count < RENEWALS_IN_WINDOW
        })
    }

    /// Counts one renewal of `contact` whose answer holds its queue.
    fn count_answer(&mut self, contact: [u8; 32]) {
        let now = self.clock;
        let (since, count) = self.answered.entry(contact).or_insert((now, 0));
        if now.saturating_sub(*since) >= RENEWAL_WINDOW {
            *since = now;
            *count = 0;
        }
        *count = count.saturating_add(1);
    }

    /// Whether a renewal bundle of a contact waits for the answer of the
    /// user (`NET-355`).
    pub fn renewal_asked(&self, contact: &ContactId) -> bool {
        self.contacts
            .get(&contact.0)
            .and_then(|held| held.kept.as_ref())
            .is_some_and(|kept| !kept.accepted)
    }

    /// The answer of the user to the bundle that waits for a contact
    /// (`NET-355`). An accepted bundle runs its handshake, as a bundle
    /// with the proof does. A refused one goes, and the channel stays.
    pub fn answer_renewal<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        accept: bool,
        rng: &mut R,
    ) -> Result<(), Error> {
        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        let kept = held.kept.as_mut().ok_or(Error::NoPath)?;
        self.moved.insert(contact.0);
        if !accept {
            held.kept = None;
            return Ok(());
        }

        kept.accepted = true;
        self.answer_kept(contact.0, rng)
    }

    /// Starts the handshake of the bundle that the user accepted, or that
    /// needs no answer of the user, when none runs for the contact
    /// (`NET-327`). The bundle stays in the store until its handshake holds
    /// a queue, thus a run that ends first loses none.
    fn answer_kept<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(bundle) = self
            .contacts
            .get(&contact)
            .and_then(|held| held.kept.as_ref())
            .filter(|kept| kept.accepted)
            .map(|kept| kept.bundle.clone())
        else {
            return Ok(());
        };
        if self.answers_renewal(&contact) {
            return Ok(());
        }

        self.renewing.insert(contact);
        let asked = self.make_queue(Purpose::RenewAccept { contact, bundle }, rng);
        if asked.is_err() {
            self.renewal_ended(&contact);
        }
        Ok(())
    }

    /// Sets a new renewal guard for a contact (`NET-354`): a new secret
    /// under the next counter. Its record goes at `at` or after.
    fn new_guard<R: CryptoRng + ?Sized>(&mut self, contact: &[u8; 32], at: u64, rng: &mut R) {
        let Some(held) = self.contacts.get_mut(contact).filter(|held| !held.device) else {
            return;
        };

        held.guard = OwnGuard::next(held.guard.seq, at, rng);
        held.guard_refused = false;
        self.moved.insert(*contact);
        // NET-219: a new guard is a new record with a count of its own.
        self.resent.remove(contact);
    }

    /// Sends the record of the guard of a contact while no relay
    /// acknowledged it (`NET-354`). It goes under the ratchet, behind the
    /// records that open the chains of a new channel (`NET-292`).
    ///
    /// One that a relay refused with `LIMIT` or `BUSY` goes again from a
    /// slot of the cover clock alone (`NET-071`). Each send uses a position
    /// of the ratchet, and a peer opens no record past a gap of `MAX_SKIP`.
    fn send_guard<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let has_ended = self
            .resent
            .get(&contact)
            .is_some_and(|sent| *sent >= umbra_queue::params::SEND_MAX_ATTEMPTS);
        if has_ended || self.resends.contains(&contact) {
            return Ok(());
        }

        self.send_guard_in_slot(contact, now, rng)
    }

    /// As [`ClientNode::send_guard`], for a slot of the cover clock.
    fn send_guard_in_slot<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get(&contact) else {
            return Ok(());
        };

        let waits = !held.guard.owed
            || held.guard_refused
            || held.stale
            || held.opens
            || !held.flight.is_empty()
            || !held.channel.can_send()
            || now < held.guard.at;
        // One that waits for its `QUOTA` goes no second time.
        let is_out = self.waiting.values().any(
            |waiting| matches!(waiting, Waiting::Guard { contact: held, .. } if *held == contact),
        );
        if waits || is_out {
            return Ok(());
        }

        let seq = held.guard.seq;
        let body = RenewalGuard {
            guard_seq: seq,
            commitment: guard_commitment(&held.guard.secret),
        }
        .encode()?;
        let record = AppMessage {
            kind: AppKind::RenewalGuard,
            msg_id: random(rng),
            sent_at: now.saturating_mul(1_000),
            body: &body,
        };
        let mut app = alloc::vec![0u8; record.len()];
        record.encode(&mut app)?;
        self.send_now(contact, &app, Waiting::Guard { contact, seq }, now, rng)
    }

    /// A record of kind `0x38` of the peer arrived under the ratchet
    /// (`NET-354`). The guard with the higher counter stays. After a
    /// handshake, the first guard under the new ratchet takes the place of
    /// the one that the handshake spent.
    ///
    /// A bundle that waits for its turn passed under the earlier guard. A
    /// device that left the set of the peer holds the secret of that guard,
    /// thus the user answers for the bundle now (`NET-355`).
    fn on_guard(&mut self, contact: [u8; 32], body: &[u8]) -> Option<ClientEvent> {
        let guard = RenewalGuard::parse(body).ok()?;
        let held = self
            .contacts
            .get_mut(&contact)
            .filter(|held| !held.device)?;
        if !held.peer_guard.spent && guard.guard_seq <= held.peer_guard.seq {
            return None;
        }

        held.peer_guard = PeerGuard {
            seq: guard.guard_seq,
            commitment: guard.commitment,
            spent: false,
        };
        self.moved.insert(contact);

        let kept = held.kept.as_mut().filter(|kept| kept.accepted)?;
        kept.accepted = false;
        Some(ClientEvent::RenewalAsked {
            contact: ContactId(contact),
        })
    }

    /// The renewal of a contact completed: the new channel replaces the
    /// old one, each queue of the old one takes a `DEL`, and each other
    /// renewal of the contact ends (`NET-329`). A peer whose static key is
    /// not the one that the contact holds replaces nothing.
    fn on_renewed<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        half: Taken,
        finished: Finished,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        // A handshake that replaces no channel leaves its queue, which
        // owes its `DEL` (`NET-020`).
        let replaces = self
            .contacts
            .get(&contact)
            .map(|held| held.peer_static)
            .or_else(|| self.bare.get(&contact).map(|held| held.peer_static))
            .is_some_and(|peer_static| peer_static == finished.peer_static);
        if !replaces {
            self.renewal_ended(&contact);
            self.owe_del(half.inbound, half.inbound_relay, false, now, 0)?;
            return Ok(Vec::new());
        }

        // The keys come from a handshake that verified. A fault here ends
        // this renewal and no run, and the next check offers a new one.
        let Ok(ratchet) = Ratchet::new(finished.keys, finished.role, Width::W64, now, rng) else {
            self.renewing.remove(&contact);
            return self
                .owe_del(half.inbound, half.inbound_relay, false, now, 0)
                .map(|()| Vec::new());
        };

        let channel = PairwiseChannel::new(ratchet, finished.outbound, half.inbound);
        let mut asked = false;
        // DEV-319: the renewal of a contact with no channel makes its
        // first one, and no queue of an old channel owes a `DEL`.
        let old = if let Some(bare) = self.bare.remove(&contact) {
            self.contacts.insert(
                contact,
                Contact {
                    channel,
                    inbound_relay: half.inbound_relay,
                    peer_static: bare.peer_static,
                    salt: bare.salt,
                    waiting_sends: bare.waiting_sends,
                    ceremony: None,
                    since: now,
                    previous_relay: ANY_RELAY,
                    rotated_at: 0,
                    own_address: finished.own_address,
                    stale: false,
                    sweep_at: 0,
                    address_sent: 0,
                    // NET-292, as below.
                    flight: finished.flight,
                    opens: !half.opening.is_empty(),
                    candidate: None,
                    refused: VecDeque::new(),
                    // The guard of the device that owned the channel: the
                    // next one counts from it.
                    guard: OwnGuard {
                        seq: bare.guard_seq,
                        secret: bare.guard_secret,
                        at: 0,
                        owed: false,
                    },
                    peer_guard: PeerGuard::default(),
                    kept: None,
                    device: false,
                    guard_refused: false,
                },
            );
            None
        } else {
            let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
            let old = core::mem::replace(&mut held.channel, channel);
            let old_relay = core::mem::replace(&mut held.inbound_relay, half.inbound_relay);
            let previous_relay = core::mem::replace(&mut held.previous_relay, ANY_RELAY);
            held.since = now;
            held.rotated_at = 0;
            held.own_address = finished.own_address;
            held.stale = false;
            // NET-190: the handshake ended with the pairwise key of the
            // peer, and its queue is the address of the peer.
            held.candidate = None;
            // NET-292: the first ratchet record of the initiator opens the
            // sending chain of the responder, behind flight 3.
            held.opens = !half.opening.is_empty();
            held.flight = finished.flight;
            held.refused.clear();
            // An address of the old channel names a queue that this device
            // reads no more, and the peer would take it (`NET-179`).
            held.waiting_sends.retain(|(app, _)| {
                AppMessage::parse(app, Channel::Pairwise)
                    .map_or(true, |app| app.kind != AppKind::QueueAddress)
            });
            // NET-356: the handshake spent the guard of the peer.
            held.peer_guard.spent = held.peer_guard.seq != 0;
            asked = held.kept.take().is_some_and(|kept| !kept.accepted);
            Some((old, old_relay, previous_relay))
        };

        // NET-356: the bundle of a renewal showed the secret of the guard,
        // thus each party sets a new one.
        self.new_guard(&contact, 0, rng);
        self.moved.insert(contact);
        self.renewing.remove(&contact);
        self.rotating.remove(&contact);
        self.forced.remove(&contact);
        self.resends.remove(&contact);
        // The channel changed already. A queue end whose stored form did
        // not encode ends no renewal: each one keeps its `DEL`, and the
        // events below still reach the store.
        let _ = self.stop_reading(&contact);

        let mut ended: Vec<(Inbound, [u8; 32])> = Vec::new();
        let others: Vec<[u8; 32]> = self
            .halves
            .iter()
            .filter(|(_, other)| other.renews == Some(contact))
            .map(|(queue, _)| *queue)
            .collect();
        for queue in others {
            if let Some(other) = self.halves.remove(&queue) {
                self.resends.remove(&queue);
                ended.push((other.inbound, other.inbound_relay));
            }
        }

        self.held_records.retain(|(_, waiting)| match waiting {
            Waiting::Flight { queue, .. } => self.halves.contains_key(queue),
            _ => true,
        });

        let mut events = Vec::new();
        if let Some((old, old_relay, previous_relay)) = old {
            let (inbound, previous) = old.into_inbounds();
            ended.push((inbound, old_relay));
            ended.extend(previous.map(|previous| (previous, previous_relay)));
        }

        // NET-329, WIR-044: each queue of the old channel and of each other
        // renewal owes its `DEL`, each after a delay of its own. The store
        // holds each one until its `DEL` left, thus one goes in each run
        // (`WIR-045`) and the device loses none.
        //
        // The channel changed already, and the events below must reach the
        // client. A queue end whose stored form did not encode keeps no
        // `DEL`, and its relay ends the queue at its age. A send that fails
        // goes again in a slot of the cover clock.
        for (inbound, relay) in ended {
            let queue = *inbound.recipient_id();
            let _ = self.owe_del(inbound, relay, false, now, del_delay(rng));
            events.push(ClientEvent::QueueEnded { queue });
        }

        let is_sent = self.send_closing(contact, now, rng).is_ok()
            && self.send_waiting(contact, now, rng).is_ok()
            && self.send_guard(contact, now, rng).is_ok();
        if !is_sent {
            self.resends.insert(contact);
        }

        if asked {
            events.push(ClientEvent::RenewalAskEnded {
                contact: ContactId(contact),
            });
        }
        events.push(ClientEvent::ChannelRenewed {
            contact: ContactId(contact),
        });
        Ok(events)
    }

    /// Makes a new queue for a contact after its own delay, as one operation
    /// that moves the queues of many contacts does: a revocation of a
    /// device (`NET-180`, `NET-181`). The time stays across runs. Each call
    /// sets a new guard (`NET-357`), thus the caller makes one call for one
    /// revocation, and [`ClientNode::sweep_again`] for each later request.
    pub fn rotate_swept<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let at = self.arm_sweep(contact, now, rng)?;
        // NET-357: the device that left the set holds the secret of the
        // guard. A sweep of another cause that waits, or a rotation that
        // runs, changes nothing of that, thus the new guard goes in each
        // case. Its record goes at the time of the swept rotation.
        let at = at.unwrap_or_else(|| {
            now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1))
        });
        self.new_guard(&contact.0, at, rng);
        Ok(())
    }

    /// Asks again for the swept rotation of a contact, with no new guard:
    /// a rotation that a revocation still owes, after a run that made none
    /// (`NET-180`).
    pub fn sweep_again<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.arm_sweep(contact, now, rng).map(|_| ())
    }

    /// Sets the time of a swept rotation of a contact when none waits, and
    /// gives the time that waits. A rotation that runs, or one in its grace,
    /// takes no second time: its `NEW` cleared the time, and a second one
    /// would start one more rotation that no party asked for.
    fn arm_sweep<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        now: u64,
        rng: &mut R,
    ) -> Result<Option<u64>, Error> {
        let rotates = self.rotating.contains(&contact.0);
        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        if held.sweep_at != 0 {
            return Ok(Some(held.sweep_at));
        }
        if rotates || held.channel.previous().is_some() {
            return Ok(None);
        }

        let at = now.saturating_add(sweep_delay(u64::from_be_bytes(random(rng))).max(1));
        held.sweep_at = at;
        self.moved.insert(contact.0);
        Ok(Some(at))
    }

    /// Ends each delay of `NET-180` that runs, as a wait of that time in a
    /// run that is up does. For a test over real sockets alone.
    #[cfg(any(test, feature = "sockets-test"))]
    pub fn end_sweeps(&mut self, now: u64) {
        for (id, held) in &mut self.contacts {
            if held.sweep_at > now || held.guard.at > now {
                held.sweep_at = held.sweep_at.min(now);
                held.guard.at = held.guard.at.min(now);
                self.moved.insert(*id);
            }
        }

        for (id, held) in &mut self.bare {
            if held.sweep_at > now {
                held.sweep_at = now;
                self.moved.insert(*id);
            }
        }
    }

    /// Makes a new queue for a contact at the next rotation check, whatever
    /// the age of the current one (`NET-182`). A [`ClientEvent::QueueRotated`]
    /// gives its address. A rotation that runs serves already.
    pub fn rotate_now(&mut self, contact: &ContactId) -> Result<(), Error> {
        let held = self.contacts.get(&contact.0).ok_or(Error::NoPath)?;
        if held.channel.previous().is_none() && !self.rotating.contains(&contact.0) {
            self.forced.insert(contact.0);
        }
        Ok(())
    }

    /// The user accepted a new pairwise key of the peer after a key-change
    /// notice (Part 4 §4.5.1): the next handshake with that contact binds
    /// it (`IDN-060`), and the stored state takes it.
    pub fn set_peer_key(&mut self, contact: &ContactId, key: [u8; 32]) -> Result<(), Error> {
        match (
            self.contacts.get_mut(&contact.0),
            self.bare.get_mut(&contact.0),
        ) {
            (Some(held), _) => held.peer_static = key,
            (None, Some(held)) => held.peer_static = key,
            (None, None) => return Err(Error::NoPath),
        }
        self.moved.insert(contact.0);
        Ok(())
    }

    /// The dead-channel blob of the peer of a dead channel gave `address`.
    /// This call is [`ClientNode::peer_candidate`] for a channel that is
    /// dead, and for a candidate that took no record yet.
    pub fn peer_moved<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        address: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        self.peer_candidate(contact, address, true, false, now, rng)
    }

    /// The dead-channel blob of the peer gave `address` (`NET-190`). It is
    /// a candidate: a party that holds the pairwise identity and no
    /// ratchet, as a revoked device does, can write such a blob. Thus the
    /// channel keeps the address that it held before, and each record of
    /// the user goes there. No record of the peer makes the candidate the
    /// address of the channel.
    ///
    /// The candidate has one use (`NET-191`). The address of the inbound
    /// queue of this device goes to it, one time, as a record of kind
    /// `0x33` under the ratchet. A peer that reads the candidate queue
    /// opens that record, takes the address, and answers with its own
    /// record of kind `0x33`. That answer changes the address of the
    /// channel under `NET-179`. A party with no ratchet opens nothing and
    /// answers nothing.
    ///
    /// With no address of its own this device makes a new queue first. A
    /// stale channel sends nothing on its ratchet. The bundle of its
    /// renewal goes to the candidate (`NET-330`), and the end of that
    /// handshake gives the channel its address.
    ///
    /// - `dead` says whether the channel is dead, and not silent alone.
    /// - `sent` says whether an earlier run sent to this candidate already,
    ///   thus this run sends nothing more to it.
    ///
    /// A [`ClientEvent::CandidateSent`] follows the send, in the result or
    /// in a later one.
    pub fn peer_candidate<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        address: &[u8],
        dead: bool,
        sent: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        QueueAddress::parse(address)?;
        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        // A blob of a later week that names the same address sends no
        // second record.
        if let Some(candidate) = held
            .candidate
            .as_mut()
            .filter(|candidate| candidate.address.as_slice() == address)
        {
            candidate.dead = dead;
            return Ok(Vec::new());
        }

        held.candidate = Some(PeerCandidate {
            address: Zeroizing::new(address.to_vec()),
            dead,
            sent,
        });
        if sent {
            return Ok(Vec::new());
        }
        if held.stale {
            return self.offer_renewal(contact.0, rng).map(|()| Vec::new());
        }
        if held.own_address.is_none() {
            return self.rotate_now(contact).map(|()| Vec::new());
        }

        self.send_to_candidate(contact.0, now, rng)
    }

    /// Sends the address of the inbound queue of this device to the
    /// candidate address of a contact, one time (`NET-191`). It goes as a
    /// record of kind `0x33` under the ratchet. It is no record of the
    /// user, and no refusal of a relay sends it again. With no ready
    /// circuit to the relay of the candidate one starts, and a later check
    /// sends. The result names the send, for the store of the caller.
    fn send_to_candidate<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(held) = self.contacts.get(&contact) else {
            return Ok(Vec::new());
        };
        let Some(candidate) = held.candidate.as_ref().filter(|held| !held.sent) else {
            return Ok(Vec::new());
        };
        let Some(own) = held.own_address.clone() else {
            return Ok(Vec::new());
        };
        if held.stale || !held.channel.can_send() {
            return Ok(Vec::new());
        }

        let address = QueueAddress::parse(&candidate.address)?;
        let class = self.class_of(&contact);
        let inbound_slot = self.slot_of(held.channel.inbound().recipient_id());
        let Some(slot) = self.ready_slot_in(&address.relay_id, inbound_slot, class) else {
            return self
                .circuit_in(address.relay_id, class, rng)
                .map(|()| Vec::new());
        };

        let record = AppMessage {
            kind: AppKind::QueueAddress,
            msg_id: random(rng),
            sent_at: now.saturating_mul(1_000),
            body: &own,
        };
        let mut app = Zeroizing::new(alloc::vec![0u8; record.len()]);
        record.encode(&mut app)?;

        self.current = slot;
        let session_pk = self.session_pk()?;
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        // The store takes the ratchet of this record before a capsule of
        // this call leaves.
        let (_, encoded) = held.channel.send_to(
            &address,
            &app,
            &session_pk,
            random(rng),
            random(rng),
            now,
            rng,
        )?;
        if let Some(candidate) = held.candidate.as_mut() {
            candidate.sent = true;
        }
        self.moved.insert(contact);

        self.queue_command(encoded, Waiting::Other)?;
        self.pump()?;
        Ok(alloc::vec![ClientEvent::CandidateSent {
            contact: ContactId(contact),
        }])
    }

    /// A relay answered the bundle of the renewal on `queue`, which went
    /// to the candidate address of its contact (`NET-330`). No later run
    /// offers it to that candidate again.
    fn candidate_offered(&mut self, queue: &[u8; 32]) -> Option<ClientEvent> {
        let contact = self.halves.get(queue)?.renews?;
        let candidate = self.contacts.get_mut(&contact)?.candidate.as_mut()?;
        if candidate.sent {
            return None;
        }

        candidate.sent = true;
        Some(ClientEvent::CandidateSent {
            contact: ContactId(contact),
        })
    }

    /// Gives the peer the address of the inbound queue of this device as a
    /// record of kind `0x33` under the ratchet (`NET-191`). The peer wrote
    /// its own address as the first record of a queue of this device. Thus
    /// it did not learn that queue from a record of this device that it
    /// answered. It took the address from the dead-channel blob of this
    /// device, and it holds it as a candidate until this record arrives. A
    /// peer that took it from a record of a rotation gets the same record,
    /// which changes nothing there. The record goes as the first ratchet
    /// record of an invitee does (`NET-292`): again at each connection
    /// until a relay acknowledged it. Thus a run that ends first loses
    /// none. With no address of its own this device makes a new queue,
    /// whose address goes to the peer.
    fn answer_address<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get_mut(&contact) else {
            return Ok(());
        };
        if held.stale || !held.channel.can_send() {
            return Ok(());
        }
        if held.own_address.is_none() {
            return self.rotate_now(&ContactId(contact));
        }

        held.opens = true;
        self.moved.insert(contact);
        self.send_opening(contact, now, rng)
    }

    /// Ends the swept time of a contact whose rotation or renewal starts.
    fn clear_sweep(&mut self, contact: &[u8; 32]) {
        let sweep_at = match (self.contacts.get_mut(contact), self.bare.get_mut(contact)) {
            (Some(held), _) => &mut held.sweep_at,
            (None, Some(held)) => &mut held.sweep_at,
            (None, None) => return,
        };
        if *sweep_at != 0 {
            *sweep_at = 0;
            self.moved.insert(*contact);
        }
    }

    /// The facts of a relay of the set.
    fn candidate_of(&self, relay_id: &[u8; 32]) -> Option<Candidate> {
        core::iter::once(&self.ingress)
            .chain(&self.relays)
            .map(|relay| relay.candidate)
            .find(|candidate| candidate.relay_id == *relay_id)
    }

    /// Starts a circuit that ends at `relay` for one more queue
    /// (`NET-022`). It starts none when a circuit of this client that ends
    /// there, or that will end there, has room for one. The result says
    /// whether such a circuit serves or builds. With no conformant chain
    /// to the relay no build starts (`NET-033`), and the result is false.
    fn circuit_with_room_to<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        rng: &mut R,
    ) -> Result<bool, Error> {
        let class = self.delay_class;
        let serves = |slot: &Slot| {
            slot.is_general()
                && slot.class == class
                && slot.has_room()
                && !matches!(slot.circuit, Circuit::None)
                && match slot.chain {
                    Some(chain) => chain.last() == Some(&relay),
                    None => slot.exit == Some(relay),
                }
        };
        if self.slots.iter().any(serves) {
            return Ok(true);
        }

        let current = self.current;
        let started = self.add_circuit(Some(relay), rng);
        let builds = self
            .slots
            .last()
            .is_some_and(|slot| !matches!(slot.circuit, Circuit::None));
        // A circuit with no build serves no queue in this run. The check
        // of the caller comes again, thus its slot does not stay.
        if !builds {
            self.slots.pop();
        }
        self.current = current;
        started.map(|()| builds)
    }

    /// Makes the new queue of a contact at a relay of another operator
    /// than the relay of its inbound queue (Part 3 §3.2.4). With no ready
    /// circuit to such a relay a circuit starts, and a later check makes
    /// the queue.
    ///
    /// While the directory is provisional, each relay can stand under one
    /// operator (`NET-340`), and the placement relaxes as a chain does
    /// (`NET-344`). The steps go in this order:
    ///
    /// 1. A relay of another operator. An ordinary rotation under a
    ///    directory that is not provisional takes this step alone.
    /// 2. Another relay at another address.
    /// 3. Another relay.
    /// 4. The relay of the lost queue itself, for a `forced` rotation alone.
    ///
    /// `forced` is the new queue of a contact whose queue is lost
    /// (`NET-324`) or whose channel is dead (`NET-182`). It takes each step
    /// in each state of the directory. A queue at the relay of the lost
    /// queue is better than a contact that no record reaches.
    ///
    /// Each step leaves out a relay whose circuit ended in this run, thus
    /// one relay that is down stops no step. A relay that cannot end a
    /// chain is no target, and a target that no conformant chain reaches
    /// gives its place to the next one (`NET-033`). The result says
    /// whether the rotation started: its `NEW` left, or a circuit for it
    /// builds. False says that no relay can take the queue at this check.
    fn start_rotation<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        forced: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        let old_relay = self
            .contacts
            .get(&contact)
            .ok_or(Error::NoPath)?
            .inbound_relay;
        let old = self.candidate_of(&old_relay);
        let fits = |step: u8, relay: &Candidate| {
            let is_other = relay.relay_id != old_relay;
            match step {
                0 => is_other && old.is_none_or(|old| old.operator_id != relay.operator_id),
                1 => is_other && old.is_none_or(|old| old.v4.is_none() || old.v4 != relay.v4),
                2 => is_other,
                _ => true,
            }
        };
        let steps = match (forced, self.bootstrap) {
            (true, _) => 4,
            (false, true) => 3,
            (false, false) => 1,
        };
        for step in 0..steps {
            // NET-028: the new queue lives on a circuit of the mode of the
            // node, as each other queue of this node does.
            let ready = self.slots.iter().position(|slot| {
                let exit = slot.chain.and_then(|chain| chain.last().copied());
                slot.is_general()
                    && slot.class == self.delay_class
                    && slot.is_ready()
                    && slot.has_room()
                    && exit
                        .and_then(|exit| self.candidate_of(&exit))
                        .is_some_and(|exit| fits(step, &exit))
            });
            if let Some(slot) = ready {
                self.current = slot;
                let handle = self.handle();
                self.make_queue_here(Purpose::Rotate { contact, now }, handle, rng)?;

                // A rotation that waits for its circuit stays due at the
                // next check, thus its swept time ends with the `NEW` alone.
                // A `NEW` that did not go starts no rotation, and the next
                // check starts one.
                self.clear_sweep(&contact);
                self.rotating.insert(contact);
                return Ok(true);
            }

            let is_down = |relay: &[u8; 32]| {
                self.slots.iter().any(|slot| {
                    slot.is_general()
                        && slot.exit == Some(*relay)
                        && matches!(slot.circuit, Circuit::None)
                })
            };
            let targets: Vec<[u8; 32]> = self
                .relays
                .iter()
                .map(|relay| relay.candidate)
                .filter(|relay| relay.is_exit() && fits(step, relay) && !is_down(&relay.relay_id))
                .map(|relay| relay.relay_id)
                .collect();
            // A check that starts no build loses the time to the next
            // check, thus each target of the step has its turn.
            let draw = usize::from(u16::from_be_bytes(random(rng)));
            for turn in 0..targets.len() {
                let at = draw
                    .wrapping_add(turn)
                    .checked_rem(targets.len())
                    .unwrap_or(0);
                let Some(target) = targets.get(at).copied() else {
                    continue;
                };
                if self.circuit_with_room_to(target, rng)? {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// The relay made the new queue of a contact: the channel reads it,
    /// and its address goes to the peer on the ratchet as a record of kind
    /// `0x33` (`NET-176`). A contact that is gone, or that rotates
    /// already, takes no second queue, and the new one ends.
    fn on_rotated<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        inbound: Inbound,
        relay: [u8; 32],
        address: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(held) = self
            .contacts
            .get_mut(&contact)
            .filter(|held| held.channel.previous().is_none())
        else {
            // No party holds the address of this queue, thus its `DEL`
            // needs no delay.
            self.owe_del(inbound, relay, false, now, 0)?;
            return Ok(Vec::new());
        };

        held.channel.rotate(inbound)?;
        held.previous_relay = core::mem::replace(&mut held.inbound_relay, relay);
        held.since = now;
        held.rotated_at = now;
        held.own_address = Some(Zeroizing::new(address.to_vec()));
        // NET-191: a candidate address of the peer takes the new address
        // too.
        if let Some(candidate) = held.candidate.as_mut() {
            candidate.sent = false;
        }
        self.forced.remove(&contact);
        self.moved.insert(contact);

        // The channel holds the new queue already. An address that did not
        // go has no time, thus the next check sends it, and the event of
        // the rotation still reaches the store.
        let sent = self.send_control(contact, AppKind::QueueAddress, address, now, rng);
        if let Some(held) = self.contacts.get_mut(&contact) {
            held.address_sent = if sent.is_ok() { now } else { 0 };
        }

        let mut out = self
            .send_to_candidate(contact, now, rng)
            .unwrap_or_default();
        out.push(ClientEvent::QueueRotated {
            contact: ContactId(contact),
            address: address.to_vec(),
        });
        Ok(out)
    }

    /// Ends the rotation of a contact: the replaced queue leaves the
    /// channel (`NET-177`), and it owes its `DEL` (`NET-178`). The `DEL`
    /// leaves after a delay of its own, and never in the call that took
    /// the first record on the new queue. The relay of the new queue knows
    /// the time of that record. A `DEL` at the relay of the old one at that
    /// time would join the two queues for two relays that collude
    /// (`WIR-044`, `NET-323`). Until that `DEL` this device reads the
    /// replaced queue. The first record on the new queue says that the peer
    /// took the address, and not that the old queue is empty.
    fn end_rotation<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(held) = self.contacts.get_mut(&contact) else {
            return Ok(Vec::new());
        };
        let Some(previous) = held.channel.end_previous() else {
            return Ok(Vec::new());
        };

        held.rotated_at = 0;
        let relay = core::mem::replace(&mut held.previous_relay, ANY_RELAY);
        self.moved.insert(contact);
        let queue = *previous.recipient_id();
        // The channel dropped the queue already. A stored form that fails
        // keeps the queue end for this run, and the store still learns the
        // end of the queue.
        let _ = self.read_until_del(previous, relay, contact, now, del_delay(rng));
        Ok(alloc::vec![ClientEvent::QueueEnded { queue }])
    }

    /// Makes a notify queue of Part 8 §8.5.2 (`NTF-090`). A
    /// [`ClientEvent::NotifyQueue`] with the same handle follows.
    pub fn make_notify_queue<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<u64, Error> {
        self.make_queue(Purpose::Notify, rng)
    }

    /// Makes a rendezvous queue of Part 9 §9.6. A
    /// [`ClientEvent::RendezvousQueue`] with the same handle follows.
    pub fn make_rendezvous_queue<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<u64, Error> {
        self.make_queue(Purpose::Rendezvous, rng)
    }

    /// Makes the report queue of an authority (Part 10 `REL-166`). A
    /// [`ClientEvent::ReportQueue`] with the same handle follows.
    pub fn make_report_queue<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<u64, Error> {
        self.make_queue(Purpose::Report, rng)
    }

    /// Takes the report queue of an earlier run from its stored form, which
    /// a [`StateChange::RendezvousQueue`] gave.
    pub fn restore_report_queue(&mut self, state: &[u8]) -> Result<[u8; 32], Error> {
        let mut reader = Reader::new(state);
        if reader.u8()? != NOTIFY_STORED_VERSION {
            return Err(Error::Malformed);
        }

        let relay = reader.array()?;
        let inbound = Inbound::restore(&mut reader)?;
        reader.end()?;

        let id = *inbound.recipient_id();
        self.assign_to(id, relay, false);
        self.rendezvous.insert(id, NotifyQueue { inbound, relay });
        self.reports.insert(id);
        Ok(id)
    }

    /// Takes a rendezvous queue of an earlier run from its stored form.
    pub fn restore_rendezvous_queue(&mut self, state: &[u8]) -> Result<[u8; 32], Error> {
        let mut reader = Reader::new(state);
        if reader.u8()? != NOTIFY_STORED_VERSION {
            return Err(Error::Malformed);
        }

        let relay = reader.array()?;
        let inbound = Inbound::restore(&mut reader)?;
        reader.end()?;

        let id = *inbound.recipient_id();
        self.assign_to(id, relay, true);
        self.rendezvous.insert(id, NotifyQueue { inbound, relay });
        Ok(id)
    }

    /// Ends a rendezvous queue. The node reads it no more. Its `DEL` goes
    /// at the next check with a circuit of its kind to its relay, in this
    /// run or in a later one.
    pub fn end_rendezvous_queue<R: CryptoRng + ?Sized>(
        &mut self,
        recipient_id: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        // The `DEL` that used `rng` goes later now. Other crates still pass it.
        let _ = rng;
        let Some(held) = self.rendezvous.remove(recipient_id) else {
            return Ok(());
        };

        self.changes.push(StateChange::RendezvousQueueEnded {
            queue: *recipient_id,
        });
        self.moved.remove(recipient_id);
        // A report queue lives on an ordinary circuit.
        let rendezvous = !self.reports.remove(recipient_id);
        self.owe_del(held.inbound, held.relay, rendezvous, self.clock, 0)
    }

    /// Sends a hello of Part 9 §9.6 to the rendezvous queue of an entry:
    /// a fresh invitation of this device, under a proof of work of Part 13
    /// §13.4 (`DIS-086`, `DIS-131`). The addressee that accepts sends
    /// flight 1 to the queue of that invitation, and a
    /// [`ClientEvent::ContactReady`] follows. A [`ClientEvent::HelloSent`]
    /// with the same handle follows when a relay took the hello, and a
    /// [`ClientEvent::Rejected`] when its tries ended.
    pub fn hello<R: CryptoRng + ?Sized>(
        &mut self,
        entry_pk: &[u8],
        rendezvous: &[u8],
        profile: &[u8],
        epoch: u32,
        token: Option<&[u8]>,
        rng: &mut R,
    ) -> Result<u64, Error> {
        QueueAddress::parse(rendezvous)?;
        self.make_queue(
            Purpose::Hello {
                entry_pk: entry_pk.to_vec(),
                rendezvous: rendezvous.to_vec(),
                profile: profile.to_vec(),
                epoch,
                token: token.map(<[u8]>::to_vec),
            },
            rng,
        )
    }

    /// Takes an invitation of an earlier run from its stored form.
    pub fn restore_invitation(&mut self, state: &[u8]) -> Result<Vec<u8>, Error> {
        match state.first() {
            Some(&ACCEPTING_STORED_VERSION) => return self.restore_accepting(state),
            Some(&RESPONDING_STORED_VERSION) => return self.restore_responding(state),
            Some(&ENDING_STORED_VERSION) => return self.restore_ending(state),
            _ => {}
        }

        let mut reader = Reader::new(state);
        let version = reader.u8()?;
        let names_relay = match version {
            0x01 => false,
            STORED_VERSION
            | RENEWAL_STORED_VERSION
            | DEVICE_STORED_VERSION
            | HELLO_STORED_VERSION => true,
            _ => return Err(Error::Malformed),
        };
        let salt = reader.array()?;
        let inbound_relay = if names_relay {
            reader.array()?
        } else {
            ANY_RELAY
        };
        let bundle = reader.var()?.to_vec();
        let inbound = Inbound::restore(&mut reader)?;
        let inviter = Inviter::from_prekey_seed(Secret::new(reader.array()?));
        let renews = if version == RENEWAL_STORED_VERSION {
            Some(reader.array()?)
        } else {
            None
        };
        let (since, acked) = half_tail(&mut reader)?;
        reader.end()?;

        // The bundle of an invitation names the relay of its queue.
        let inbound_relay = if names_relay {
            inbound_relay
        } else {
            Bundle::parse(&bundle)?.queue_address.relay_id
        };

        self.assign(*inbound.recipient_id(), inbound_relay);
        self.halves.insert(
            *inbound.recipient_id(),
            Half {
                salt,
                identity: self.root.pairwise_identity(&salt),
                inbound,
                setup: Setup::Inviting(Box::new(inviter)),
                outbound: None,
                peer_static: [0; 32],
                bundle: Zeroizing::new(bundle.clone()),
                opening: Zeroizing::default(),
                link: None,
                inbound_relay,
                renews,
                device: version == DEVICE_STORED_VERSION,
                hello: version == HELLO_STORED_VERSION,
                resend: Vec::new(),
                acked,
                since,
            },
        );

        // The invitation of a hello went to its addressee, and no view
        // shows it.
        if version == HELLO_STORED_VERSION {
            return Ok(Vec::new());
        }

        // A renewal is no invitation of the user, and no view shows it.
        if let Some(contact) = renews {
            self.renewing.insert(contact);
            return Ok(Vec::new());
        }

        Ok(bundle)
    }

    /// Takes an invitee of an earlier run between flight 1 and flight 2. No
    /// view shows it.
    fn restore_accepting(&mut self, state: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reader = Reader::new(state);
        reader.u8()?;
        let salt = reader.array()?;
        let inbound_relay = reader.array()?;
        let inbound = Inbound::restore(&mut reader)?;
        let opening = reader.var()?.to_vec();
        let peer_static = reader.array()?;
        let outbound = Outbound::restore(&mut reader)?;
        let device = reader.flag()?;
        let renews = reader.option(|reader| reader.array())?;
        let invitee = Invitee::restore(reader.var()?)?;
        let resend = reader.var()?.to_vec();
        let (since, acked) = half_tail(&mut reader)?;
        reader.end()?;

        if let Some(contact) = renews {
            self.renewing.insert(contact);
        }
        self.assign(*inbound.recipient_id(), inbound_relay);
        self.halves.insert(
            *inbound.recipient_id(),
            Half {
                salt,
                identity: self.root.pairwise_identity(&salt),
                inbound,
                setup: Setup::Accepting(Box::new(invitee)),
                outbound: Some(outbound),
                peer_static,
                bundle: Zeroizing::default(),
                opening: Zeroizing::new(opening),
                link: None,
                inbound_relay,
                renews,
                device,
                hello: false,
                resend,
                acked,
                since,
            },
        );
        Ok(Vec::new())
    }

    /// Takes a queue end of an earlier run that owes its `DEL`. No view
    /// shows it, and the `DEL` goes at a check. A circuit serves the queue
    /// that a rotation replaced, which names its contact, and no other
    /// one.
    fn restore_ending(&mut self, state: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reader = Reader::new(state);
        reader.u8()?;
        let relay = reader.array()?;
        let rendezvous = reader.flag()?;
        let inbound = Inbound::restore(&mut reader)?;
        let from = reader.u64()?;
        let delay = reader.u64()?;
        // The tail of a queue that a rotation replaced.
        let contact = if reader.end().is_ok() {
            None
        } else {
            Some(reader.array()?)
        };
        reader.end()?;

        let queue = *inbound.recipient_id();
        if contact.is_some() {
            self.assign(queue, relay);
        }
        self.ending.insert(
            queue,
            Ending {
                inbound,
                relay,
                rendezvous,
                from,
                delay,
                reader: contact,
                quiet_since: None,
            },
        );
        Ok(Vec::new())
    }

    /// Takes an inviter of an earlier run between flight 2 and flight 3. No
    /// view shows it.
    fn restore_responding(&mut self, state: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reader = Reader::new(state);
        reader.u8()?;
        let salt = reader.array()?;
        let inbound_relay = reader.array()?;
        let bundle = reader.var()?.to_vec();
        let inbound = Inbound::restore(&mut reader)?;
        let device = reader.flag()?;
        let hello = reader.flag()?;
        let renews = reader.option(|reader| reader.array())?;
        let inviter = Inviter::restore_waiting(reader.var()?)?;
        let (since, acked) = half_tail(&mut reader)?;
        // A form of an earlier store holds no flight 2.
        let resend = if reader.end().is_ok() {
            Vec::new()
        } else {
            reader.var()?.to_vec()
        };
        reader.end()?;

        if let Some(contact) = renews {
            self.renewing.insert(contact);
        }
        self.assign(*inbound.recipient_id(), inbound_relay);
        self.halves.insert(
            *inbound.recipient_id(),
            Half {
                salt,
                identity: self.root.pairwise_identity(&salt),
                inbound,
                setup: Setup::Inviting(Box::new(inviter)),
                outbound: None,
                peer_static: [0; 32],
                bundle: Zeroizing::new(bundle),
                opening: Zeroizing::default(),
                link: None,
                inbound_relay,
                renews,
                device,
                hello,
                resend,
                acked,
                since,
            },
        );
        Ok(Vec::new())
    }

    /// Records the stored form of an invitation that waits for flight 1.
    fn invitation_changed(&mut self, queue: [u8; 32], half: &Half) -> Result<(), Error> {
        let inviter = match &half.setup {
            Setup::Inviting(inviter) => inviter,
            Setup::Accepting(invitee) => {
                let Some(outbound) = &half.outbound else {
                    return Ok(());
                };

                let mut writer = Writer::new();
                writer.u8(ACCEPTING_STORED_VERSION);
                writer.bytes(&half.salt);
                writer.bytes(&half.inbound_relay);
                half.inbound.export(&mut writer)?;
                writer.var(&half.opening)?;
                writer.bytes(&half.peer_static);
                outbound.export(&mut writer);
                writer.flag(half.device);
                writer.option(half.renews.as_ref(), |writer, contact| {
                    writer.bytes(contact)
                });
                writer.var(&invitee.export())?;
                writer.var(&half.resend)?;
                writer.u64(half.since);
                writer.flag(half.acked);

                self.changes.push(StateChange::Invitation {
                    queue,
                    state: writer.finish(),
                });
                return Ok(());
            }
        };

        let Some(seed) = inviter.prekey_seed()? else {
            // Between flight 2 and flight 3 the responder state waits.
            let Some(waiting) = inviter.export_waiting()? else {
                return Ok(());
            };

            let mut writer = Writer::new();
            writer.u8(RESPONDING_STORED_VERSION);
            writer.bytes(&half.salt);
            writer.bytes(&half.inbound_relay);
            writer.var(&half.bundle)?;
            half.inbound.export(&mut writer)?;
            writer.flag(half.device);
            writer.flag(half.hello);
            writer.option(half.renews.as_ref(), |writer, contact| {
                writer.bytes(contact)
            });
            writer.var(&waiting)?;
            writer.u64(half.since);
            writer.flag(half.acked);
            // The flight 2 goes again from here until a relay acknowledged
            // it, thus the prekey is spent only with its answer in the store.
            writer.var(&half.resend)?;

            self.changes.push(StateChange::Invitation {
                queue,
                state: writer.finish(),
            });
            return Ok(());
        };

        let mut writer = Writer::new();
        writer.u8(match half.renews {
            Some(_) => RENEWAL_STORED_VERSION,
            None if half.device => DEVICE_STORED_VERSION,
            None if half.hello => HELLO_STORED_VERSION,
            None => STORED_VERSION,
        });
        writer.bytes(&half.salt);
        writer.bytes(&half.inbound_relay);
        writer.var(&half.bundle)?;
        half.inbound.export(&mut writer)?;
        writer.bytes(seed.expose());
        if let Some(contact) = half.renews {
            writer.bytes(&contact);
        }
        writer.u64(half.since);
        writer.flag(half.acked);

        self.changes.push(StateChange::Invitation {
            queue,
            state: writer.finish(),
        });
        Ok(())
    }

    /// Gives a stored queue to a circuit with room, and adds a circuit when
    /// each one is full (`NET-022`). The division runs again at each run
    /// (`NET-024`), thus the store holds no circuit of a queue.
    fn assign(&mut self, queue: [u8; 32], relay: [u8; 32]) {
        self.assign_to(queue, relay, false);
    }

    /// As [`ClientNode::assign`], on a rendezvous circuit when
    /// `rendezvous` holds, and on a general one otherwise (`DIS-014`).
    fn assign_to(&mut self, queue: [u8; 32], relay: [u8; 32], rendezvous: bool) {
        // NET-028: a queue of this node lives on a circuit of its mode.
        let class = self.delay_class;
        let serves = |slot: &&mut Slot| {
            slot.rendezvous == rendezvous
                && slot.class == class
                && slot.has_room()
                && slot.ends_at(&relay)
        };
        let slot = match self.slots.iter_mut().find(serves) {
            Some(slot) => slot,
            None => {
                let empty = if rendezvous {
                    Slot::for_rendezvous(None)
                } else {
                    Slot::empty(None)
                };
                self.slots.push(Slot { class, ..empty });
                match self.slots.last_mut() {
                    Some(slot) => slot,
                    None => return,
                }
            }
        };

        // The chain of this circuit ends at the relay of its queues.
        if relay != ANY_RELAY {
            slot.exit = Some(relay);
        }
        slot.queues.insert(queue);
    }

    /// Subscribes to each stored queue of the current circuit. The `ACK`
    /// of the last run can be lost with its link, thus it goes again
    /// (`IMP-134`). A queue that a rotation replaced is one of them until
    /// its `DEL` (`NET-177`).
    fn subscribe_stored<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let session_pk = self.session_pk()?;
        let queues = &self.slot()?.queues;
        let mut commands = Vec::new();
        let mut replaced = Vec::new();
        let contacts = self.contacts.values().flat_map(|contact| {
            core::iter::once(contact.channel.inbound()).chain(contact.channel.previous())
        });
        let read = self
            .ending
            .values()
            .filter(|ending| ending.reader.is_some());
        let stored = contacts
            .chain(self.halves.values().map(|half| &half.inbound))
            .chain(self.notify.values().map(|held| &held.inbound))
            .chain(self.rendezvous.values().map(|held| &held.inbound))
            .chain(read.map(|ending| &ending.inbound));
        for inbound in stored.filter(|inbound| queues.contains(inbound.recipient_id())) {
            let queue = *inbound.recipient_id();
            commands.push((
                inbound.subscribe(&session_pk, random(rng))?,
                Waiting::Subscribe(queue),
            ));
            if let Some(command) = inbound.acknowledge_again(&session_pk, random(rng))? {
                commands.push((command, Waiting::Other));
            }
            replaced.push(queue);
        }

        for (command, waiting) in commands {
            self.queue_command(command, waiting)?;
        }

        // A replaced queue is quiet from its `SUB` on, until it gives a
        // record.
        for queue in replaced {
            if let Some(ending) = self.ending.get_mut(&queue) {
                ending.quiet_since = Some(now);
            }
        }

        self.pump()
    }

    /// The inbound end of a queue that this node subscribes to: a stored
    /// queue, or a queue that a rotation replaced.
    fn subscribed_end(&self, queue: &[u8; 32]) -> Option<&Inbound> {
        self.inbound_of(queue).or_else(|| {
            self.ending
                .get(queue)
                .filter(|ending| ending.reader.is_some())
                .map(|ending| &ending.inbound)
        })
    }

    /// A relay refused the `SUB` of `queue` with a reason other than
    /// `REJECTED`. It
    /// keeps no subscription after such a refusal, thus the queue gives no
    /// record in this run until a `SUB` passes. The `SUB` goes again after
    /// [`SUB_AGAIN_FIRST`], and each later refusal doubles that wait up to
    /// [`SUB_AGAIN_MAX`], [`SUB_AGAIN_TRIES`] times in a run at most.
    fn subscribe_later(&mut self, queue: [u8; 32], now: u64) {
        // A replaced queue with no subscription shows nothing of what it
        // holds, thus its `DEL` waits for a `SUB` that passes.
        if let Some(ending) = self.ending.get_mut(&queue) {
            ending.quiet_since = None;
        }

        let tries = self.subs_again.get(&queue).map_or(0, |(tries, _)| *tries);
        if tries >= SUB_AGAIN_TRIES {
            return;
        }

        let wait = SUB_AGAIN_FIRST
            .saturating_mul(1 << tries.min(6))
            .min(SUB_AGAIN_MAX);
        let at = now.saturating_add(wait).max(1);
        self.subs_again.insert(queue, (tries.saturating_add(1), at));
    }

    /// Sends again each `SUB` whose wait after a `LIMIT` or a `BUSY` ended
    /// at `now`, on the circuit that serves its queue. The `ACK` at the
    /// cursor goes with it, as at the start of a run. The runtime calls it
    /// at each tick.
    pub fn subscribe_due<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let due: Vec<[u8; 32]> = self
            .subs_again
            .iter()
            .filter(|(_, (_, at))| *at != 0 && now >= *at)
            .map(|(queue, _)| *queue)
            .collect();
        let current = self.current;
        let mut result = Ok(());
        for queue in due {
            // The count stays, and no time waits: the `SUB` is out.
            if let Some((_, at)) = self.subs_again.get_mut(&queue) {
                *at = 0;
            }
            let sent = self.subscribe_again(queue, now, rng);
            if sent.is_err() {
                result = sent;
            }
        }

        self.current = current;
        result
    }

    /// Sends the `SUB` of `queue` again, with the `ACK` at its cursor, on
    /// the ready circuit that serves the queue.
    fn subscribe_again<R: CryptoRng + ?Sized>(
        &mut self,
        queue: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let serving = self
            .slot_of(&queue)
            .filter(|slot| self.slots.get(*slot).is_some_and(Slot::is_ready));
        let Some(slot) = serving else {
            return Ok(());
        };

        self.current = slot;
        let session_pk = self.session_pk()?;
        let Some(inbound) = self.subscribed_end(&queue) else {
            return Ok(());
        };

        let subscribe = inbound.subscribe(&session_pk, random(rng))?;
        let again = inbound.acknowledge_again(&session_pk, random(rng))?;
        self.queue_command(subscribe, Waiting::Subscribe(queue))?;
        if let Some(command) = again {
            self.queue_command(command, Waiting::Other)?;
        }

        if let Some(ending) = self.ending.get_mut(&queue) {
            ending.quiet_since = Some(now);
        }
        self.pump()
    }

    /// The relay holds no queue for the `SUB` of `queue`. The current
    /// queue of a contact is gone, thus the peer cannot write to it. The
    /// contact takes a new one (Part 3 §3.2.6, `NET-324`). A queue that a
    /// rotation replaced is gone with each record in it, and it owes no
    /// `DEL` any more.
    fn queue_lost(&mut self, queue: [u8; 32]) {
        if let Some(contact) = self.contact_of(&queue) {
            let is_current = self
                .contacts
                .get(&contact)
                .is_some_and(|held| held.channel.inbound().recipient_id() == &queue);
            if is_current {
                self.forced.insert(contact);
            }
        }

        if self
            .ending
            .get(&queue)
            .is_some_and(|ending| ending.reader.is_some())
        {
            self.ending.remove(&queue);
            for slot in &mut self.slots {
                slot.queues.remove(&queue);
            }
            self.subs_again.remove(&queue);
            self.changes.push(StateChange::InvitationEnded { queue });
        }
    }

    /// Ends each circuit whose build ran past `CIRCUIT_BUILD_TIMEOUT` with
    /// a `DESTROY` cell (`NET-169`). The first tick that sees a build
    /// stamps it, thus the end comes at most one tick late. A relay that
    /// drops an `EXTEND` sends nothing back, and without this the build
    /// waits with no end.
    ///
    /// A group node fails the commands that waited for a circuit to one
    /// relay. The second replica exists for a replica on a relay that is
    /// down (`GRP-390`). The session runs on while another circuit builds
    /// or serves, thus one relay that is down stops no other contact and no
    /// other group. With none left the node gives `CircuitLost`, which the
    /// runtime reads as a build that failed.
    ///
    /// A ready circuit at a margin of `NET-320` or `NET-321` gives
    /// `CircuitAged`. A spare takes the place of a circuit before that
    /// ([`ClientNode::replace_aging`]), thus the event comes only when no
    /// spare did.
    pub fn on_tick(&mut self, now: u64) -> Vec<ClientEvent> {
        self.clock = now;
        self.settle_del();
        self.faults.tick(now);

        let mut failed_chains = Vec::new();
        let mut has_ended = false;
        let mut has_aged = false;
        let mut unreachable = Vec::new();
        let mut destroys = Vec::new();
        let is_group = self.range == Range::Group;
        let is_bulk = self.range == Range::Attachment;
        let old = CIRCUIT_MAX_AGE.saturating_sub(CIRCUIT_AGE_MARGIN);

        for slot in &mut self.slots {
            if matches!(slot.circuit, Circuit::None) {
                slot.born = None;
            } else {
                let born = *slot.born.get_or_insert(now);
                has_aged |= slot.is_ready() && now.saturating_sub(born) >= old;
                // A transfer passes the cell count of one circuit. Its
                // commands go to a new circuit to the same relay, and the
                // full one ends here when each answer came. Thus a large
                // file ends no run.
                let is_idle =
                    matches!(&slot.circuit, Circuit::Ready(session) if session.pending() == 0);
                if !is_bulk {
                    has_aged |= slot.is_full(false);
                } else if slot.is_full(true) && is_idle {
                    if let Circuit::Ready(mut session) =
                        core::mem::replace(&mut slot.circuit, Circuit::None)
                    {
                        destroys.extend(session.destroy_cell().ok());
                    }
                    slot.chain = None;
                    slot.exit = None;
                    slot.born = None;
                }
            }

            if !matches!(slot.circuit, Circuit::Building { .. }) {
                slot.building_since = None;
                continue;
            }

            let since = *slot.building_since.get_or_insert(now);
            if now.saturating_sub(since) < CIRCUIT_BUILD_TIMEOUT {
                continue;
            }

            if let Circuit::Building { mut build, .. } =
                core::mem::replace(&mut slot.circuit, Circuit::None)
            {
                destroys.extend(destroy_cell(&mut build));
            }
            slot.building_since = None;
            has_ended = true;
            // REL-171: a build that ran past its time is a forced
            // replacement.
            failed_chains.extend(slot.chain);
            // A circuit of another range to one relay stays empty, and the
            // next run builds it again (`NET-024`).
            if let Some(relay) = slot.exit.filter(|_| is_group) {
                unreachable.push(relay);
            }
        }

        // NET-169: a spare build that no relay answers ends as each other
        // build does, and a later tick starts the next one.
        for mut spare in core::mem::take(&mut self.spares) {
            if now.saturating_sub(spare.since) < CIRCUIT_BUILD_TIMEOUT {
                self.spares.push(spare);
                continue;
            }

            if let Circuit::Building { mut build, .. } =
                core::mem::replace(&mut spare.slot.circuit, Circuit::None)
            {
                destroys.extend(destroy_cell(&mut build));
            }
            failed_chains.extend(spare.slot.chain);
            self.spare_failed(spare.of, now);
        }

        // The circuit that a spare replaced ends with its `DESTROY`, after
        // each `SUB` of the new circuit reached the queue relay.
        for mut held in core::mem::take(&mut self.retiring) {
            if now < held.until {
                self.retiring.push(held);
            } else {
                destroys.extend(held.session.destroy_cell().ok());
            }
        }

        for cell in destroys {
            // A link that is gone carries no cell, and the relay ends the
            // circuit with it.
            let _ = self.send_cell(&cell);
        }
        for chain in failed_chains {
            self.faults.forced_replacement(&chain, now);
        }

        let mut events = Vec::new();
        for relay in unreachable {
            events.extend(self.release_held_groups(&relay));
        }
        events.extend(self.end_lost_waits());
        events.extend(self.settle_hellos());

        let is_left = self
            .slots
            .iter()
            .any(|slot| !matches!(slot.circuit, Circuit::None));
        if has_ended && !is_left {
            events.push(ClientEvent::CircuitLost);
        }
        if has_aged {
            events.push(ClientEvent::CircuitAged);
        }
        events
    }

    /// Ends the wait of each command whose circuit ended before its answer
    /// came (`NET-322`). The run lives on with the other circuits, and no
    /// relay answers such a command. A record that the node made goes again
    /// in a slot of the cover clock (`NET-071`), and the runtime sends each
    /// record of the user again itself. A `NEW` ends as one that a relay
    /// refused. The runtimes of the other ranges hold waits of their own.
    fn end_lost_waits(&mut self) -> Vec<ClientEvent> {
        if self.range != Range::Queue || self.waiting.is_empty() {
            return Vec::new();
        }

        let mut open: BTreeSet<u64> = BTreeSet::new();
        for slot in &self.slots {
            if let Circuit::Ready(session) = &slot.circuit {
                open.extend(session.open_handles());
            }
        }
        for held in &self.retiring {
            open.extend(held.session.open_handles());
        }
        let lost: Vec<u64> = self
            .waiting
            .keys()
            .filter(|handle| !open.contains(handle))
            .copied()
            .collect();

        let mut events = Vec::new();
        for handle in lost {
            match self.waiting.remove(&handle) {
                Some(Waiting::Queue(keys)) => {
                    if let Some(slot) = self.slots.get_mut(keys.slot) {
                        slot.reserved = slot.reserved.saturating_sub(1);
                    }
                    events.extend(self.queue_ended(keys.handle, &keys.purpose, Reject::Busy));
                }
                Some(Waiting::Flight { queue, .. } | Waiting::Hello(queue)) => {
                    self.resends.insert(queue);
                }
                Some(
                    Waiting::LastFlight(contact)
                    | Waiting::Opening { contact, .. }
                    | Waiting::Guard { contact, .. },
                ) => {
                    self.resends.insert(contact);
                }
                Some(Waiting::Node {
                    contact,
                    app,
                    carries,
                }) => {
                    if let Some(held) = self.contacts.get_mut(&contact) {
                        held.refused.push_back((app, carries));
                        self.resends.insert(contact);
                    }
                }
                Some(Waiting::Link(queue)) => {
                    let setup = self.halves.get(&queue).and_then(|half| half.link.as_ref());
                    events.extend(setup.map(|link| ClientEvent::Rejected {
                        handle: link.handle,
                        reason: Reject::Busy,
                    }));
                }
                Some(Waiting::Blob(wait)) => events.push(ClientEvent::Rejected {
                    handle: wait.handle,
                    reason: Reject::Busy,
                }),
                _ => {}
            }
        }
        events
    }

    /// Tells the caller of each hello whose tries ended, and ends its
    /// invitation. A flight 1 of the addressee shows that the hello arrived,
    /// also when its `QUOTA` did not.
    fn settle_hellos(&mut self) -> Vec<ClientEvent> {
        let mut settled = Vec::new();
        for (queue, hello) in &self.hellos {
            let is_answered = self
                .halves
                .get(queue)
                .is_none_or(|half| half.step().is_some());
            if is_answered || hello.failed.is_some() {
                settled.push(*queue);
            }
        }

        let mut events = Vec::new();
        for queue in settled {
            let Some(hello) = self.hellos.remove(&queue) else {
                continue;
            };
            let handle = hello.handle;
            let Some(reason) = hello.failed else {
                events.push(ClientEvent::HelloSent { handle });
                continue;
            };

            // An end whose stored form did not encode keeps the invitation
            // in the store, and it ends at `INVITE_TTL`.
            if let Some(half) = self.halves.remove(&queue) {
                let _ = self.end_handshake(queue, None, half.inbound, half.inbound_relay);
            }
            events.push(ClientEvent::Rejected { handle, reason });
        }
        events
    }

    /// Fails each group command that waits for a circuit to `relay`, when
    /// no circuit to it builds or runs any more.
    fn release_held_groups(&mut self, relay: &[u8; 32]) -> Vec<ClientEvent> {
        let is_live =
            |slot: &Slot| slot.exit == Some(*relay) && !matches!(slot.circuit, Circuit::None);
        if self.slots.iter().any(is_live) {
            return Vec::new();
        }

        let (gone, kept): (Vec<HeldGroup>, Vec<HeldGroup>) = core::mem::take(&mut self.held_groups)
            .into_iter()
            .partition(|held| held.relay == *relay);
        self.held_groups = kept;
        gone.into_iter()
            .map(|held| ClientEvent::Group {
                handle: held.handle,
                outcome: GroupOutcome::Unreachable,
            })
            .collect()
    }

    /// The capsules to write to the link, in order.
    pub fn take_capsules(&mut self) -> Vec<Vec<u8>> {
        self.capsules.drain(..).collect()
    }

    /// Whether a circuit holds its three hops. The circuits of a resume
    /// that the relay did not confirm yet do not count.
    pub fn is_ready(&self) -> bool {
        !self.resuming && self.slots.iter().any(Slot::is_ready)
    }

    /// Whether a circuit builds or serves. After a `CircuitLost` the run
    /// lives on with such a circuit, and it ends with none. The circuits
    /// of a resume that the relay did not confirm yet do not count.
    pub fn has_circuit(&self) -> bool {
        !self.resuming
            && self
                .slots
                .iter()
                .any(|slot| !matches!(slot.circuit, Circuit::None))
    }

    /// Whether the node sent a `SessionResume` that no capsule of the
    /// relay confirmed yet. A connection that closes in this state is a
    /// failed resume (`WIR-547`).
    pub fn is_resuming(&self) -> bool {
        self.resuming
    }

    /// Whether the node sent its `SessionPause` on this connection.
    pub fn is_pausing(&self) -> bool {
        self.link.as_ref().is_some_and(ClientLink::is_pausing)
    }

    /// Whether the relay answered the pause: each frame of the relay on
    /// this connection arrived (`WIR-541`).
    pub fn is_paused(&self) -> bool {
        self.link.as_ref().is_some_and(ClientLink::is_paused)
    }

    /// Pauses the session at the end of a run that keeps it (`WIR-539`):
    /// the `SessionPause` goes out, and no frame follows it on this
    /// connection. A circuit under build ends first, because the relay
    /// would hold its part with no client for it. The caller reads until
    /// [`ClientNode::is_paused`], and then it takes the session with
    /// [`ClientNode::park`].
    pub fn pause(&mut self) -> Result<(), Error> {
        if !self.link.as_ref().is_some_and(ClientLink::sends) {
            return Err(Error::NoPath);
        }

        let mut destroys = Vec::new();
        for slot in &mut self.slots {
            if !matches!(slot.circuit, Circuit::Building { .. }) {
                continue;
            }

            if let Circuit::Building { mut build, .. } =
                core::mem::replace(&mut slot.circuit, Circuit::None)
            {
                destroys.extend(destroy_cell(&mut build));
            }
            slot.building_since = None;
        }

        // A spare under build and a replaced circuit end for the same
        // cause: the parked session keeps neither.
        for mut spare in core::mem::take(&mut self.spares) {
            if let Circuit::Building { mut build, .. } =
                core::mem::replace(&mut spare.slot.circuit, Circuit::None)
            {
                destroys.extend(destroy_cell(&mut build));
            }
        }

        for mut held in core::mem::take(&mut self.retiring) {
            destroys.extend(held.session.destroy_cell().ok());
        }
        self.spare_tries.clear();

        for cell in destroys {
            self.send_cell(&cell)?;
        }

        let link = self.link.as_mut().ok_or(Error::NoPath)?;
        let mut capsule = alloc::vec![0u8; 32];
        let used = link.pause(&mut capsule).map_err(|_| Error::NoPath)?;
        capsule.truncate(used);
        self.capsules.push_back(capsule);
        Ok(())
    }

    /// Takes the session and each circuit that holds its three hops out
    /// of the node at the end of a run, at `now`. The result is none when
    /// the node holds no such circuit, or when the relay did not confirm
    /// the resume of this run. Each command that waited for an answer is
    /// forgotten: the next run sends what the store holds.
    pub fn park(&mut self, now: u64) -> Option<ParkedSession> {
        let keeps = |slot: &Slot| slot.is_ready() && slot.chain.is_some();
        if self.resuming || !self.slots.iter().any(keeps) {
            return None;
        }

        let mut link = self.link.take()?;
        link.connection_lost(now);
        self.drop_spares();

        let mut circuits = Vec::new();
        for slot in &mut self.slots {
            let Some(chain) = slot.chain.filter(|_| slot.is_ready()) else {
                continue;
            };
            let Circuit::Ready(mut session) = core::mem::replace(&mut slot.circuit, Circuit::None)
            else {
                continue;
            };

            session.forget_commands();
            circuits.push(ParkedCircuit {
                session,
                queues: slot.queues.clone(),
                exit: slot.exit,
                chain,
                born: slot.born.unwrap_or(now),
                rendezvous: slot.rendezvous,
                class: slot.class,
            });
        }

        Some(ParkedSession {
            link,
            ingress: self.ingress.key.relay_id,
            range: self.range,
            circuits,
            del_sent: self.del_sent,
        })
    }

    /// Ends the session by the choice of the client (`WIR-246`): the result
    /// is the `SessionClose` capsule, which the caller sends before it
    /// closes the connection. The relay then ends each circuit of the
    /// session at once, and it holds nothing for a resume.
    pub fn close(&mut self) -> Option<Vec<u8>> {
        let link = self.link.take()?;
        self.resuming = false;
        let mut capsule = alloc::vec![0u8; 32];
        let used = link.close(&mut capsule).ok()?;
        capsule.truncate(used);
        Some(capsule)
    }

    /// Whether `parked` continues at this node at `now`: the same ingress
    /// relay inside `SESSION_RESUME_WINDOW`, each relay of each chain in
    /// the relay set, and each circuit inside its age and its cells with
    /// the margins of `NET-320` and `NET-321`. One circuit or more must
    /// serve a queue of this node: its `SUB` brings the frame of the relay
    /// that confirms the resume.
    fn fits(&self, parked: &ParkedSession, now: u64) -> bool {
        let old = CIRCUIT_MAX_AGE.saturating_sub(CIRCUIT_AGE_MARGIN);
        let full = CIRCUIT_MAX_CELLS.saturating_sub(CIRCUIT_CELL_MARGIN);
        let is_young = |circuit: &ParkedCircuit| {
            let (sent, received) = circuit.session.cells();
            now.saturating_sub(circuit.born) < old
                && sent < full
                && received < full
                && circuit.chain.iter().all(|hop| self.key_of(hop).is_some())
        };
        let serves = |circuit: &ParkedCircuit| {
            self.slots.iter().any(|slot| {
                slot.rendezvous == circuit.rendezvous && !slot.queues.is_disjoint(&circuit.queues)
            })
        };

        parked.ingress == self.ingress.key.relay_id
            && parked.range == self.range
            && parked.link.may_resume(now)
            && parked.circuits.iter().all(is_young)
            && parked.circuits.iter().any(serves)
    }

    /// The connection to the guard opened, and an earlier run of this
    /// process parked a session. The node continues that session when it
    /// fits (`WIR-361`): the `SessionResume` goes first, each kept circuit
    /// takes the `SUB` of each of its queues again, and each queue that no
    /// kept circuit serves takes a new circuit. Otherwise the node opens a
    /// new session as [`ClientNode::connected`] does. The result says
    /// whether the node resumed.
    pub fn resumed<R: CryptoRng + ?Sized>(
        &mut self,
        parked: ParkedSession,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        if !self.fits(&parked, now) {
            drop(parked);
            self.connected(rng)?;
            return Ok(false);
        }

        let ParkedSession {
            mut link,
            circuits,
            del_sent,
            ..
        } = parked;
        let mut capsule = alloc::vec![0u8; 64];
        let used = link.resume(now, &mut capsule).map_err(|_| Error::NoPath)?;
        capsule.truncate(used);
        self.capsules.push_back(capsule);
        self.link = Some(link);
        self.clock = now;
        // WIR-045 counts the `DEL` commands of the transport session, and
        // the session of an earlier run goes on here.
        self.del_sent |= del_sent;

        // The division of the queues of this run gives way to the one
        // that the kept circuits hold. A queue stays on the circuit that
        // served it, thus its relay learns nothing new about it.
        let mut kept = Vec::with_capacity(circuits.len());
        for circuit in circuits {
            let mut queues = BTreeSet::new();
            for slot in &mut self.slots {
                if slot.rendezvous != circuit.rendezvous {
                    continue;
                }

                let moved: Vec<[u8; 32]> =
                    slot.queues.intersection(&circuit.queues).copied().collect();
                for queue in moved {
                    slot.queues.remove(&queue);
                    queues.insert(queue);
                }
            }

            // The queues live at the relay where the chain ends. A build
            // that takes the place of this circuit thus ends there too.
            let exit = match circuit.chain.last() {
                Some(relay) if !queues.is_empty() => Some(*relay),
                _ => circuit.exit,
            };
            kept.push(Slot {
                circuit: Circuit::Ready(circuit.session),
                queues,
                reserved: 0,
                exit,
                chain: Some(circuit.chain),
                building_since: None,
                born: Some(circuit.born),
                rendezvous: circuit.rendezvous,
                class: circuit.class,
            });
        }

        let resumed = kept.len();
        // A circuit of this run whose queues all went to a kept circuit
        // has nothing to serve, and it builds nothing.
        kept.extend(
            core::mem::take(&mut self.slots)
                .into_iter()
                .filter(|slot| !slot.queues.is_empty()),
        );
        self.slots = kept;
        self.resuming = true;

        self.start_run(rng)?;
        for slot in 0..resumed {
            self.current = slot;
            self.subscribe_stored(now, rng)?;
        }

        Ok(true)
    }

    /// The connection closed before a capsule of the relay confirmed the
    /// resume (`WIR-547`). The node drops the session and each circuit of
    /// it. The caller opens a new connection and calls
    /// [`ClientNode::connected`].
    pub fn resume_failed(&mut self) {
        self.resuming = false;
        self.link = None;
        // The `DEL` of the parked session counts no more: the new session
        // holds none, and no `DEL` leaves while a resume waits.
        self.del_sent = false;
        self.capsules.clear();
        self.waiting.clear();
        self.watched_waits.clear();
        self.held_records.clear();
        self.rebuilds.clear();
        self.answer_faults.clear();
        self.drop_spares();
        for slot in &mut self.slots {
            slot.circuit = Circuit::None;
            slot.building_since = None;
            slot.born = None;
        }
    }

    /// The first capsule of the relay after a resume arrived: each kept
    /// circuit serves, and what waited for it leaves.
    fn resume_confirmed<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        self.resuming = false;
        let mut events = Vec::new();
        for slot in 0..self.slots.len() {
            if !self.slots.get(slot).is_some_and(Slot::is_ready) {
                continue;
            }

            self.current = slot;
            self.circuit_serves(now, rng)?;
            if events.is_empty() {
                events.push(ClientEvent::CircuitReady);
            }
        }

        Ok(events)
    }

    fn slot(&self) -> Result<&Slot, Error> {
        self.slots.get(self.current).ok_or(Error::NoPath)
    }

    fn slot_mut(&mut self) -> Result<&mut Slot, Error> {
        self.slots.get_mut(self.current).ok_or(Error::NoPath)
    }

    /// Whether a handshake runs: an invitation that waits for its flight 1,
    /// or a half between two flights.
    pub fn holds_handshake(&self) -> bool {
        !self.halves.is_empty()
    }

    /// The queue ends that owe a `DEL` (`NET-020`), each with the relay
    /// that holds it.
    pub fn ending_queues(&self) -> Vec<([u8; 32], [u8; 32])> {
        self.ending
            .iter()
            .map(|(queue, ending)| (*queue, ending.relay))
            .collect()
    }

    /// The contacts whose handshake finished.
    pub fn contacts(&self) -> impl Iterator<Item = ContactId> + '_ {
        self.contacts.keys().map(|id| ContactId(*id))
    }

    /// The inbound queue of a contact, the relay that holds it, and
    /// whether the channel still reads the queue that a rotation replaced.
    pub fn inbound_queue(&self, contact: &ContactId) -> Option<([u8; 32], [u8; 32], bool)> {
        self.contacts.get(&contact.0).map(|held| {
            (
                *held.channel.inbound().recipient_id(),
                held.inbound_relay,
                held.channel.previous().is_some(),
            )
        })
    }

    fn handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle = handle.saturating_add(1);
        handle
    }

    fn send_cell(&mut self, cell: &[u8]) -> Result<(), Error> {
        let link = self.link.as_mut().ok_or(Error::NoPath)?;
        let mut capsule = alloc::vec![0u8; cell.len().saturating_add(32)];
        let used = link.send(cell, &mut capsule).map_err(|_| Error::NoPath)?;
        capsule.truncate(used);
        self.capsules.push_back(capsule);
        Ok(())
    }

    /// The connection to the guard opened. The node opens the session and
    /// starts the build of the circuit (`WIR-229`, `NET-150`).
    pub fn connected<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let mut capsule = alloc::vec![0u8; 64];
        let (link, used) = ClientLink::open(random(rng), Secret::new(random(rng)), &mut capsule)
            .map_err(|_| Error::NoPath)?;
        capsule.truncate(used);
        self.capsules.push_back(capsule);
        self.link = Some(link);
        self.resuming = false;

        // A new session holds no circuit, thus a circuit of the session
        // before serves nothing.
        self.drop_spares();
        for slot in &mut self.slots {
            slot.circuit = Circuit::None;
        }

        self.start_run(rng)
    }

    /// Starts the work of a run on a link that holds a session: each
    /// handshake record goes again, and each circuit that holds no hop
    /// builds. A circuit that a resume kept stays as it is.
    fn start_run<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        if !self.slots.iter().any(Slot::is_general) {
            self.slots.push(Slot::empty(None));
        }

        // DIS-015: the rendezvous circuits build after a delay of their own,
        // from 20 to 120 s.
        // 16 bits make the bias of the remainder small: 8 bits would give
        // the first 54 values a higher chance.
        self.rendezvous_wait =
            (u64::from(u16::from_be_bytes(random(rng))) % 101).saturating_add(20);
        self.rendezvous_at = None;

        // Each handshake sends again what it sent last and no relay
        // acknowledged: a flight, or the bundle of a renewal (`NET-326`).
        // The last run can end before the record leaves, and the store
        // holds the step as done. Each record waits for a circuit to the
        // relay of the peer, which builds below. A record that does not
        // seal stops no run.
        self.resends.clear();
        self.resent.clear();
        self.subs_again.clear();
        let queues: Vec<[u8; 32]> = self.halves.keys().copied().collect();
        for queue in queues {
            if let Ok(Some(held)) = self.seal_flight(queue, rng) {
                self.held_records.push(held);
            }
        }

        // An invitee sends flight 3 again in the same way. Its first
        // ratchet record follows when the circuit is ready.
        let contacts: Vec<[u8; 32]> = self
            .contacts
            .iter()
            .filter(|(_, held)| !held.flight.is_empty() && !held.stale)
            .map(|(id, _)| *id)
            .collect();
        for contact in contacts {
            let sealed = self.contacts.get(&contact).and_then(|held| {
                held.channel
                    .outbound()
                    .seal_record(L6Kind::Handshake, &held.flight, random(rng))
                    .ok()
            });
            if let Some(sealed) = sealed {
                self.held_records
                    .push((sealed, Waiting::LastFlight(contact)));
            }
        }

        // A contact whose first ratchet record alone waits takes a circuit
        // to the relay of the peer as well.
        let opening: Vec<[u8; 32]> = self
            .contacts
            .values()
            .filter(|held| held.opens && !held.stale)
            .map(|held| *held.channel.outbound().relay_id())
            .collect();
        let relays: Vec<[u8; 32]> = self
            .held_records
            .iter()
            .map(|(sealed, _)| *sealed.relay_id())
            .chain(opening)
            .collect();

        // A circuit to each of those relays builds with each other one
        // below.
        for relay in relays {
            let ends_there = |slot: &Slot| {
                let kept = slot.is_ready() && slot.class == self.delay_class;
                slot.is_general()
                    && (slot.exit == Some(relay)
                        || (kept && slot.chain.is_some_and(|c| c.last() == Some(&relay))))
            };
            if !self.slots.iter().any(ends_there) {
                self.slots.push(Slot::empty(Some(relay)));
            }
        }

        // A new run builds each chain again (`NET-024`), but for a circuit
        // that a resume kept. The builds run side by side, and the
        // `circ_id` of a cell names its circuit.
        for slot in &mut self.slots {
            if !slot.is_ready() {
                slot.chain = None;
            }
        }

        let mut built = self.slots.iter().filter(|slot| slot.is_ready()).count();
        for slot in 0..self.slots.len() {
            if self
                .slots
                .get(slot)
                .is_some_and(|slot| slot.rendezvous || slot.is_ready())
            {
                continue;
            }

            self.current = slot;
            // A circuit to a relay that left the relay set, or to one that
            // no conformant chain reaches, builds nothing (`NET-033`). Its
            // queues are out of reach in this run. That must not end the
            // run, because each other circuit serves its own contacts.
            if self.choose_chain(rng).is_err() {
                continue;
            }

            self.extend(CircuitBuild::new(random(rng)), rng)?;
            built = built.saturating_add(1);
        }

        if built > 0 {
            return Ok(());
        }

        // With no circuit the client cannot make a queue for a new contact,
        // thus it builds one that can end at each relay. A circuit of that
        // kind that found no chain above finds none now.
        if self
            .slots
            .iter()
            .any(|slot| slot.is_general() && slot.exit.is_none())
        {
            return Err(Error::NoPath);
        }

        self.add_circuit(None, rng)?;
        match self.slot()?.chain {
            Some(_) => Ok(()),
            None => Err(Error::NoPath),
        }
    }

    /// Adds one circuit, and starts its build. `exit` is the relay at which
    /// the chain must end, or none.
    fn add_circuit<R: CryptoRng + ?Sized>(
        &mut self,
        exit: Option<[u8; 32]>,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.add_circuit_in(exit, self.delay_class, rng)
    }

    /// As [`ClientNode::add_circuit`], for a circuit of `class`.
    fn add_circuit_in<R: CryptoRng + ?Sized>(
        &mut self,
        exit: Option<[u8; 32]>,
        class: DelayClass,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.slots.push(Slot {
            class,
            ..Slot::empty(exit)
        });
        self.current = self.slots.len().saturating_sub(1);
        self.build_current(rng)
    }

    /// Adds one rendezvous circuit, and starts its build.
    fn add_rendezvous_circuit<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        self.slots.push(Slot {
            class: self.delay_class,
            ..Slot::for_rendezvous(None)
        });
        self.current = self.slots.len().saturating_sub(1);
        self.build_current(rng)
    }

    /// Starts the rendezvous circuits of the run at the end of their own
    /// random delay, thus their builds do not follow the builds of the
    /// circuits of the contacts (`DIS-015`). The runtime calls it at each
    /// tick.
    pub fn start_rendezvous_due<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.link.is_none() {
            return Ok(());
        }

        let waiting = |slot: &Slot| {
            slot.rendezvous && matches!(slot.circuit, Circuit::None) && slot.chain.is_none()
        };
        if !self.slots.iter().any(waiting) {
            return Ok(());
        }

        let at = *self
            .rendezvous_at
            .get_or_insert(now.saturating_add(self.rendezvous_wait));
        if now < at {
            return Ok(());
        }

        let current = self.current;
        for index in 0..self.slots.len() {
            if self.slots.get(index).is_some_and(waiting) {
                self.current = index;
                self.build_current(rng)?;
            }
        }

        self.current = current;
        Ok(())
    }

    /// Tells the node whether the run is a push-wake session. Such a run
    /// builds no spare circuit (`NET-099`), and a circuit of it that
    /// reaches a margin gives `CircuitAged`.
    pub fn set_wake(&mut self, is_wake: bool) {
        self.wake = is_wake;
    }

    /// Forgets each spare circuit and each replaced circuit: the session
    /// that held them ended, or it parks with no frame left to send.
    fn drop_spares(&mut self) {
        self.spares.clear();
        self.retiring.clear();
        self.spare_tries.clear();
    }

    /// Counts one failed spare build for the slot `of` at `now`, and sets
    /// the time before which no next one starts: from
    /// `CIRCUIT_BUILD_TIMEOUT`, twice as long at each failure.
    fn spare_failed(&mut self, of: usize, now: u64) {
        let tries = self.spare_tries.get(&of).map_or(0, |(tries, _)| *tries);
        let wait = CIRCUIT_BUILD_TIMEOUT.saturating_mul(1 << tries.min(6));
        self.spare_tries
            .insert(of, (tries.saturating_add(1), now.saturating_add(wait)));
    }

    /// Starts the build of a spare circuit for each circuit that comes
    /// near a margin of `NET-320` or `NET-321` (Part 3 §3.4.3): the same
    /// exit, the same mode, and a fresh chain. The oldest circuit comes
    /// first, and `SPARE_CIRCUITS_MAX` spares build at one time. When a
    /// spare holds its three hops it takes the place of its circuit
    /// ([`ClientNode::replace_circuit`]), thus the rotation ends no run and
    /// blocks no send. A push-wake session builds none (`NET-099`). A
    /// session of the group range builds none either: its runtime sends
    /// each `GSUB`, and it starts a new session at `CircuitAged`. The
    /// runtime calls this at each tick.
    pub fn replace_aging<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.wake
            || self.range != Range::Queue
            || self.resuming
            || self.link.is_none()
            || self.is_pausing()
        {
            return Ok(());
        }

        let old = CIRCUIT_MAX_AGE
            .saturating_sub(CIRCUIT_AGE_MARGIN)
            .saturating_sub(CIRCUIT_SPARE_LEAD);
        let full = CIRCUIT_MAX_CELLS
            .saturating_sub(CIRCUIT_CELL_MARGIN)
            .saturating_sub(CIRCUIT_SPARE_CELLS);
        let mut due: Vec<(u64, usize)> = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let (Circuit::Ready(session), Some(born), Some(_)) =
                (&slot.circuit, slot.born, slot.chain)
            else {
                continue;
            };

            let (sent, received) = session.cells();
            let is_aging = now.saturating_sub(born) >= old || sent >= full || received >= full;
            let is_started = self.spares.iter().any(|spare| spare.of == index);
            let waits = self
                .spare_tries
                .get(&index)
                .is_some_and(|(_, at)| now < *at);
            if is_aging && !is_started && !waits {
                due.push((born, index));
            }
        }

        due.sort_unstable();
        let mut result = Ok(());
        for (_, index) in due {
            if self.spares.len() >= SPARE_CIRCUITS_MAX {
                break;
            }

            let started = self.start_spare(index, now, rng);
            if started.is_err() {
                result = started;
            }
        }

        result
    }

    /// Starts the build of the spare circuit of the slot `of`, to the
    /// relay where the chain of that slot ends: its queues live there.
    fn start_spare<R: CryptoRng + ?Sized>(
        &mut self,
        of: usize,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(old) = self.slots.get(of) else {
            return Ok(());
        };
        let Some(exit) = old.chain.and_then(|chain| chain.last().copied()) else {
            return Ok(());
        };

        let spare = Slot {
            class: old.class,
            ..Slot::empty(Some(exit))
        };

        // The build works on a circuit of the node, thus the spare is one
        // for the time of this call alone.
        let current = self.current;
        self.clock = now;
        self.slots.push(spare);
        self.current = self.slots.len().saturating_sub(1);
        let started = self.build_current(rng);
        let spare = self.slots.pop();
        self.current = current;

        match spare {
            Some(slot) if matches!(slot.circuit, Circuit::Building { .. }) => {
                self.spares.push(Spare {
                    slot,
                    of,
                    since: now,
                });
            }
            // NET-033: no conformant chain to that relay. The circuit ends
            // at its margin with `CircuitAged`.
            _ => self.spare_failed(of, now),
        }

        started
    }

    /// The spare `spare` holds its three hops, and it takes the place of
    /// the circuit of the slot `of`. The steps follow how a subscription
    /// moves at a queue relay. One circuit holds the subscription of a
    /// queue, and a `SUB` on a second circuit moves it there at once. The
    /// relay then sends each record that no `ACK` covers on the new
    /// circuit (`WIR-110`), and each later record there alone. Thus the
    /// node first puts the new circuit in the slot and sends the `SUB` of
    /// each queue on it. A record that both circuits carry is one `seq`,
    /// and the queue takes it once. The old circuit stays for
    /// `CIRCUIT_RETIRE_WAIT` for the answers that are on their way, and
    /// its `DESTROY` leaves then. At that time the subscription is on the
    /// new circuit, and the end of the old one ends none.
    fn replace_circuit<R: CryptoRng + ?Sized>(
        &mut self,
        of: usize,
        spare: Slot,
        since: u64,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.spare_tries.remove(&of);
        let Slot { circuit, chain, .. } = spare;
        let (Circuit::Ready(mut new), Some(new_chain)) = (circuit, chain) else {
            return Ok(());
        };

        let is_served = self.slots.get(of).is_some_and(Slot::is_ready);
        if !is_served {
            // The circuit of the slot ended first, and its own build
            // serves it. The spare ends.
            if let Ok(cell) = new.destroy_cell() {
                let _ = self.send_cell(&cell);
            }
            return Ok(());
        }

        let slot = self.slots.get_mut(of).ok_or(Error::NoPath)?;
        let old = core::mem::replace(&mut slot.circuit, Circuit::Ready(new));
        let old_chain = slot.chain.replace(new_chain);
        slot.born = Some(since);
        slot.building_since = None;
        if let (Circuit::Ready(mut session), Some(chain)) = (old, old_chain) {
            // A command that waited for a cell of the old circuit leaves
            // on it, and its answer comes back on it. A cell that does not
            // leave stops no retirement: the old circuit still owes its
            // `DESTROY`.
            while let Ok(Some(cell)) = session.next_cell() {
                if self.send_cell(&cell).is_err() {
                    break;
                }
            }
            self.retiring.push(Retiring {
                session,
                chain,
                slot: of,
                until: now.saturating_add(CIRCUIT_RETIRE_WAIT),
            });
        }

        let current = self.current;
        self.current = of;
        let subscribed = self.subscribe_stored(now, rng);
        self.current = current;

        // The slot holds the new circuit from here on, thus a fault ends no
        // run. A `SUB` that did not leave goes again under the bound of a
        // refused one, while the old circuit still holds the subscription.
        if subscribed.is_err() {
            let queues: Vec<[u8; 32]> = self
                .slots
                .get(of)
                .map(|slot| slot.queues.iter().copied().collect())
                .unwrap_or_default();
            for queue in queues {
                self.subscribe_later(queue, now);
            }
        }
        Ok(())
    }

    /// A cell of a circuit that is no circuit of a slot: a spare under
    /// build, or a circuit that a spare replaced. A cell of no circuit of
    /// this node drops.
    fn on_spare_cell<R: CryptoRng + ?Sized>(
        &mut self,
        cell: &mut [u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let circ_id = cell.get(..16);
        let names = |id: [u8; 16]| Some(id.as_slice()) == circ_id;
        let building = self
            .spares
            .iter()
            .position(|spare| spare.slot.circ_id().is_some_and(names));
        if let Some(at) = building {
            let Spare {
                mut slot,
                of,
                since,
            } = self.spares.remove(at);
            let Circuit::Building { build, pending } =
                core::mem::replace(&mut slot.circuit, Circuit::None)
            else {
                return Ok(Vec::new());
            };

            let chain = slot.chain;
            let current = self.current;
            self.slots.push(slot);
            self.current = self.slots.len().saturating_sub(1);
            let step = self.on_build_step(*build, *pending, cell, rng);
            let slot = self.slots.pop();
            self.current = current;
            let slot = slot.ok_or(Error::NoPath)?;

            match step {
                Ok(BuildStep::Extended) => self.spares.push(Spare { slot, of, since }),
                Ok(BuildStep::Ready) => self.replace_circuit(of, slot, since, now, rng)?,
                // A fault of a spare build ends no run: the circuit of
                // the slot serves on, and a later tick builds again.
                Ok(BuildStep::Lost) | Err(_) => {
                    // REL-171: a build that a hop failed is a forced
                    // replacement.
                    if let Some(chain) = chain {
                        self.faults.forced_replacement(&chain, now);
                    }
                    self.spare_failed(of, now);
                }
            }

            return Ok(Vec::new());
        }

        let Some(at) = self
            .retiring
            .iter()
            .position(|held| names(held.session.circ_id()))
        else {
            return Ok(Vec::new());
        };
        let Some(held) = self.retiring.get_mut(at) else {
            return Ok(Vec::new());
        };
        let Ok(events) = held.session.receive_cell_in_place(cell) else {
            // NET-115: a failed check ends the circuit.
            self.retiring.remove(at);
            return Ok(Vec::new());
        };

        let (chain, slot) = (held.chain, held.slot);
        // REL-163: a loop that left on the old chain counts for that chain.
        let (loops, events): (Vec<CircuitEvent>, Vec<CircuitEvent>) = events
            .into_iter()
            .partition(|event| matches!(event, CircuitEvent::LoopReturned));
        for _ in loops {
            self.faults.loop_back(&chain, now);
        }

        // Each answer and each record belongs to the slot of the queues.
        // The old circuit ends soon, thus a failed answer counts for none.
        self.current = slot;
        let (events, _) = self.take_events(events, now, rng)?;
        Ok(events)
    }

    /// Builds again a circuit to the relay of a waiting record whose build
    /// ran past `CIRCUIT_BUILD_TIMEOUT` (`NET-169`, `NET-347`). The slot of
    /// that build stays, thus no later record starts a build to that relay,
    /// and a record that waits would wait for the next run. A build takes a
    /// fresh chain, and the one that failed counted as a forced replacement
    /// (`REL-171`). The builds to one relay back off from
    /// `CIRCUIT_BUILD_TIMEOUT` up to `REBUILD_WAIT_MAX`, thus a relay that
    /// is down draws no build at each tick. A circuit with no conformant
    /// chain holds no chain, and it waits (`NET-033`). The runtime calls it
    /// at each tick.
    pub fn rebuild_lost<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.range == Range::Group || self.link.is_none() {
            return Ok(());
        }

        // A run whose circuits all ended gives `CircuitLost`, and the next
        // run builds.
        if self
            .slots
            .iter()
            .all(|slot| matches!(slot.circuit, Circuit::None))
        {
            return Ok(());
        }

        let ends_at = |slot: &Slot, relay: &[u8; 32], class: DelayClass| {
            slot.is_general()
                && slot.class == class
                && match slot.chain {
                    Some(chain) => chain.last() == Some(relay),
                    None => slot.exit == Some(*relay),
                }
        };

        // A relay that a live circuit reaches builds on from scratch at its
        // next loss.
        let slots = &self.slots;
        self.rebuilds.retain(|relay, _| {
            !slots
                .iter()
                .any(|slot| slot.is_ready() && slot.chain.is_some_and(|c| c.last() == Some(relay)))
        });

        // A circuit that serves inbound queues builds again in its own
        // slot, with the same back-off. No record of this device waits for
        // it, but each record of a peer does. Without its `SUB` commands
        // the relay delivers nothing in this run. The queues live at the
        // relay where the chain ended, thus the new chain ends there. The
        // `SUB` commands go when it holds its three hops.
        let current = self.current;
        let mut result = Ok(());
        for index in 0..self.slots.len() {
            let Some(slot) = self.slots.get_mut(index) else {
                continue;
            };
            if !matches!(slot.circuit, Circuit::None) || slot.queues.is_empty() {
                continue;
            }
            let Some(relay) = slot.chain.and_then(|chain| chain.last().copied()) else {
                continue;
            };
            if self.rebuilds.get(&relay).is_some_and(|(_, at)| now < *at) {
                continue;
            }

            slot.exit = Some(relay);
            self.current = index;
            let started = self.build_current(rng);
            self.backs_off(relay, now);
            if started.is_err() {
                result = started;
            }
        }

        // A queue that waits for room has no circuit of its own, thus the
        // build that it waited for starts again here.
        if self.deferred.is_empty() {
            self.rebuilds.remove(&ANY_RELAY);
        }
        let waits = self.rebuilds.get(&ANY_RELAY);
        if !self.deferred.is_empty() && waits.is_none_or(|(_, at)| now >= *at) {
            for rendezvous in [false, true] {
                let started = self.build_for_deferred(rendezvous, now, rng);
                if started.is_err() {
                    result = started;
                }
            }
        }

        self.current = current;

        // The records that could go now, by the relay of their queue.
        let mut waiting: Vec<([u8; 32], DelayClass)> = self
            .contacts
            .iter()
            .filter(|(_, held)| {
                !held.stale && held.channel.can_send() && !held.waiting_sends.is_empty()
            })
            .map(|(id, held)| (*held.channel.outbound().relay_id(), self.class_of(id)))
            .chain(
                self.held_records
                    .iter()
                    .map(|(sealed, _)| (*sealed.relay_id(), self.delay_class)),
            )
            .chain(
                self.held_fetches
                    .iter()
                    .map(|fetch| (fetch.relay, self.delay_class)),
            )
            .collect();
        waiting.sort_unstable();
        waiting.dedup();
        for (relay, class) in waiting {
            let live = self
                .slots
                .iter()
                .any(|slot| ends_at(slot, &relay, class) && !matches!(slot.circuit, Circuit::None));
            if live || self.rebuilds.get(&relay).is_some_and(|(_, at)| now < *at) {
                continue;
            }

            let lost = |slot: &Slot| {
                ends_at(slot, &relay, class)
                    && matches!(slot.circuit, Circuit::None)
                    && slot.chain.is_some()
            };
            let started = match self
                .slots
                .iter()
                .position(|slot| lost(slot) && slot.exit == Some(relay))
            {
                Some(index) => {
                    self.current = index;
                    self.build_current(rng)
                }
                // A circuit with no fixed exit that ended at the relay
                // stays for its own use, and the relay takes one of its own.
                None if self.slots.iter().any(lost) => self.add_circuit_in(Some(relay), class, rng),
                None => continue,
            };
            self.backs_off(relay, now);
            if started.is_err() {
                result = started;
            }
        }

        self.current = current;
        result
    }

    /// Starts a circuit for the queues of one kind that wait for room, when
    /// none builds (`NET-347`). A slot whose build failed takes the new one.
    fn build_for_deferred<R: CryptoRng + ?Sized>(
        &mut self,
        rendezvous: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let of_kind = |purpose: &Purpose| matches!(purpose, Purpose::Rendezvous) == rendezvous;
        if !self.deferred.iter().any(|(purpose, _)| of_kind(purpose)) {
            return Ok(());
        }

        // DIS-015: a rendezvous circuit that never built waits for its own
        // delay.
        let class = self.delay_class;
        let is_coming = |slot: &Slot| {
            slot.rendezvous == rendezvous
                && slot.class == class
                && (matches!(slot.circuit, Circuit::Building { .. })
                    || (rendezvous
                        && matches!(slot.circuit, Circuit::None)
                        && slot.chain.is_none()))
        };
        if self.slots.iter().any(is_coming) {
            return Ok(());
        }

        let is_free = |slot: &Slot| {
            slot.rendezvous == rendezvous
                && slot.class == class
                && matches!(slot.circuit, Circuit::None)
                && slot.exit.is_none()
                && slot.queues.is_empty()
                && slot.reserved == 0
        };
        self.backs_off(ANY_RELAY, now);
        match self.slots.iter().position(is_free) {
            Some(index) => {
                self.current = index;
                self.build_current(rng)
            }
            None if rendezvous => self.add_rendezvous_circuit(rng),
            None => self.add_circuit(None, rng),
        }
    }

    /// Counts one more build again to `relay` at `now`, and sets the time
    /// before which no next one starts: from `CIRCUIT_BUILD_TIMEOUT` up to
    /// `REBUILD_WAIT_MAX` (`NET-347`).
    fn backs_off(&mut self, relay: [u8; 32], now: u64) {
        let tries = self.rebuilds.get(&relay).map_or(0, |(tries, _)| *tries);
        let wait = CIRCUIT_BUILD_TIMEOUT
            .saturating_mul(1 << tries.min(6))
            .min(REBUILD_WAIT_MAX);
        self.rebuilds
            .insert(relay, (tries.saturating_add(1), now.saturating_add(wait)));
    }

    /// Chooses a chain for the current circuit and sends its first
    /// `EXTEND`.
    fn build_current<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        // WIR-539: no frame follows the pause of the session.
        if self.is_pausing() {
            return Ok(());
        }

        self.slot_mut()?.chain = None;
        // With no conformant chain the circuit stays with no build, and
        // what waits for it waits (`NET-033`). The slot stays, thus a later
        // call for the same relay does not select again in this run.
        if self.choose_chain(rng).is_err() {
            return Ok(());
        }

        self.extend(CircuitBuild::new(random(rng)), rng)
    }

    /// Gives the current circuit its chain (Part 3 §3.4.6): the pinned
    /// ingress, then one relay of layer 2, then one of layer 3, under each
    /// invariant. The order of the candidates is random, and a relay that
    /// no other circuit of this client uses comes first, thus the circuits
    /// take chains that differ where the relay set permits it (`NET-023`).
    /// With no conformant chain the build fails closed (`NET-033`).
    fn choose_chain<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let exit = self.slot()?.exit;
        // IDN-007: a circuit with no fixed exit makes its queue at the exit
        // it takes, thus the request queues of an address and the pairwise
        // queues keep apart. A rendezvous circuit leaves out the relays of
        // pairwise queues, and a circuit of the contacts leaves out the
        // relays of request queues.
        let apart: BTreeSet<[u8; 32]> = if exit.is_some() {
            BTreeSet::new()
        } else if self.slot()?.rendezvous {
            self.contacts
                .values()
                .map(|contact| contact.inbound_relay)
                .collect()
        } else {
            self.rendezvous.values().map(|held| held.relay).collect()
        };
        // NET-310: a spare under build, a replaced circuit that still reads,
        // and a circuit of another node are circuits of this client too.
        let uses = |relay: &[u8; 32]| {
            self.slots
                .iter()
                .chain(self.spares.iter().map(|spare| &spare.slot))
                .filter_map(|slot| slot.chain)
                .chain(self.retiring.iter().map(|held| held.chain))
                .chain(self.other_chains.iter().copied())
                .filter(|chain| chain.contains(relay))
                .count()
        };
        let pool: Vec<Candidate> = self
            .relays
            .iter()
            .map(|relay| relay.candidate)
            .filter(|candidate| {
                !candidate.is_exit() || exit.is_none_or(|exit| exit == candidate.relay_id)
            })
            .collect();

        // REL-196: a draw in proportion to the class of each relay, then the
        // relays that serve fewer circuits of this node first.
        let mut candidates = weighted_order(&pool, &mut |bound| {
            u64::from_be_bytes(random(rng))
                .checked_rem(bound)
                .unwrap_or(0)
        });
        candidates.sort_by_key(|candidate| uses(&candidate.relay_id));
        let kept: Vec<Candidate> = candidates
            .iter()
            .filter(|candidate| !candidate.is_exit() || !apart.contains(&candidate.relay_id))
            .copied()
            .collect();

        // A set with no exit outside those relays still gives a chain: a
        // queue at a shared relay is better than no request path at all.
        let chain = select_avoiding(
            &self.ingress.candidate,
            &kept,
            &self.removed_links,
            self.bootstrap,
        )
        .or_else(|_| {
            select_avoiding(
                &self.ingress.candidate,
                &candidates,
                &self.removed_links,
                self.bootstrap,
            )
        })?;

        self.slot_mut()?.chain = Some(chain.hops);
        Ok(())
    }

    /// A circuit that holds its three hops and ends at `relay`. One that
    /// does not serve `avoid` comes first, thus one session shows a relay
    /// one queue of a pair where the circuits permit it.
    fn ready_slot_to(&self, relay: &[u8; 32], avoid: Option<usize>) -> Option<usize> {
        self.ready_slot_in(relay, avoid, self.delay_class)
    }

    /// As [`ClientNode::ready_slot_to`], among the circuits of `class`
    /// (`NET-028`).
    fn ready_slot_in(
        &self,
        relay: &[u8; 32],
        avoid: Option<usize>,
        class: DelayClass,
    ) -> Option<usize> {
        // A full circuit of a transfer takes no new command.
        let is_bulk = self.range == Range::Attachment;
        let ends_here = |(index, slot): (usize, &Slot)| {
            let exit = slot.chain.and_then(|chain| chain.last().copied());
            (slot.is_general()
                && slot.is_ready()
                && slot.class == class
                && exit == Some(*relay)
                && !(is_bulk && slot.is_full(true)))
            .then_some(index)
        };
        let mut found = self.slots.iter().enumerate().filter_map(ends_here);
        let other = found.clone().find(|index| Some(*index) != avoid);
        other.or_else(|| found.next())
    }

    /// Starts a circuit that ends at `relay`, when no circuit of this client
    /// ends there or will end there.
    fn circuit_to<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        self.circuit_in(relay, self.delay_class, rng)
    }

    /// As [`ClientNode::circuit_to`], for a circuit of `class`.
    fn circuit_in<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        class: DelayClass,
        rng: &mut R,
    ) -> Result<(), Error> {
        let is_bulk = self.range == Range::Attachment;
        let ends_there = |slot: &Slot| {
            slot.is_general()
                && slot.class == class
                && !(is_bulk && slot.is_full(true))
                && match slot.chain {
                    Some(chain) => chain.last() == Some(&relay),
                    None => slot.exit == Some(relay),
                }
        };
        // A relay that the set does not hold takes no chain, and it takes
        // no slot either. An address of a peer can name any relay, and one
        // slot for each such value would grow with no bound.
        if self.slots.iter().any(ends_there) || self.key_of(&relay).is_none() {
            return Ok(());
        }

        let current = self.current;
        let started = self.add_circuit_in(Some(relay), class, rng);
        self.current = current;
        started
    }

    /// Sends a sealed handshake record on a circuit that ends at the relay
    /// of its queue. With no such circuit the record waits, and the circuit
    /// starts.
    fn send_sealed<R: CryptoRng + ?Sized>(
        &mut self,
        sealed: Sealed,
        waiting: Waiting,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(slot) = self.ready_slot_to(sealed.relay_id(), None) else {
            let relay = *sealed.relay_id();
            self.held_records.push((sealed, waiting));
            return self.circuit_to(relay, rng);
        };

        let current = self.current;
        self.current = slot;
        let sent = self
            .session_pk()
            .and_then(|session_pk| sealed.sign(&session_pk, random(rng)))
            .and_then(|encoded| self.queue_command(encoded, waiting));
        self.current = current;
        sent?;
        self.pump()
    }

    /// The static key of a relay of the set.
    fn key_of(&self, relay_id: &[u8; 32]) -> Option<&RelayStatic> {
        core::iter::once(&self.ingress)
            .chain(&self.relays)
            .map(|relay| &relay.key)
            .find(|key| key.relay_id == *relay_id)
    }

    /// The relay at the end of the chain of a circuit, which holds its queues.
    fn exit_of(&self, slot: usize) -> Result<[u8; 32], Error> {
        let chain = self.slots.get(slot).and_then(|slot| slot.chain);
        chain
            .and_then(|chain| chain.last().copied())
            .ok_or(Error::NoPath)
    }

    /// Sends the `EXTEND` cell for the next hop of `build`.
    fn extend<R: CryptoRng + ?Sized>(
        &mut self,
        mut build: CircuitBuild,
        rng: &mut R,
    ) -> Result<(), Error> {
        let chain = self.slot()?.chain.ok_or(Error::NoPath)?;
        let hop = chain.get(build.built()).ok_or(Error::NoPath)?;
        let relay = self.key_of(hop).ok_or(Error::NoPath)?;
        let mut hello = [0u8; HELLO_LEN];
        let pending = Pending::hello(relay, self.slot()?.class, rng, &mut hello)
            .map_err(|_| Error::NoPath)?;

        let mut body = alloc::vec![0u8; BUILD_BUCKET.body_len()];
        build_cell_body(CellCommand::Extend, &hello, &mut body).map_err(|_| Error::NoPath)?;
        let tag = build.seal(&mut body).map_err(|_| Error::NoPath)?;
        let cell = [build.circ_id().as_slice(), &tag, &body].concat();

        // A new circuit in an old slot has an age of its own.
        if build.built() == 0 {
            self.slot_mut()?.born = None;
            self.faults.build_started(&chain, self.clock);
        }
        self.slot_mut()?.circuit = Circuit::Building {
            build: Box::new(build),
            pending: Box::new(pending),
        };
        self.send_cell(&cell)
    }

    /// Moves each ready command of each circuit into a cell.
    fn pump(&mut self) -> Result<(), Error> {
        // WIR-539: no frame follows the pause of the session. A command
        // stays with its circuit, and the park forgets it.
        if self.is_pausing() {
            return Ok(());
        }

        for slot in 0..self.slots.len() {
            while let Some(cell) = self.next_cell_of(slot)? {
                self.send_cell(&cell)?;
            }
        }

        Ok(())
    }

    /// The next cell of the circuit of `slot`, when that circuit is ready.
    fn next_cell_of(&mut self, slot: usize) -> Result<Option<Vec<u8>>, Error> {
        match self.slots.get_mut(slot).map(|slot| &mut slot.circuit) {
            Some(Circuit::Ready(session)) => session.next_cell(),
            _ => Ok(None),
        }
    }

    /// Puts a command on the current circuit.
    fn queue_command(&mut self, encoded: Vec<u8>, waiting: Waiting) -> Result<u64, Error> {
        let handle = self.handle();
        let Circuit::Ready(session) = &mut self.slot_mut()?.circuit else {
            return Err(Error::NoPath);
        };

        if session.queue(encoded, handle)? {
            if waiting.answers_only_a_refusal() {
                self.watched_waits.push_back(handle);
                if self.watched_waits.len() > WATCHED_WAITS {
                    if let Some(old) = self.watched_waits.pop_front() {
                        self.waiting.remove(&old);
                    }
                }
            }

            self.waiting.insert(handle, waiting);
        }

        Ok(handle)
    }

    /// `RelaySession_pk` of the current circuit.
    fn session_pk(&self) -> Result<[u8; 32], Error> {
        match &self.slot()?.circuit {
            Circuit::Ready(session) => Ok(*session.relay_session_pk()),
            _ => Err(Error::NoPath),
        }
    }

    /// Makes a queue on a circuit with room. With no such circuit the
    /// queue waits, and one more circuit starts (`NET-022`).
    fn make_queue<R: CryptoRng + ?Sized>(
        &mut self,
        purpose: Purpose,
        rng: &mut R,
    ) -> Result<u64, Error> {
        // With no link the call fails, and it leaves nothing. A queue that
        // waited here would come at a later connection with a handle that
        // no caller holds.
        if self.link.is_none() {
            return Err(Error::NoPath);
        }

        let user_handle = self.handle();
        self.make_queue_as(purpose, user_handle, rng)
    }

    /// [`Self::make_queue`] under a handle that the caller holds already.
    fn make_queue_as<R: CryptoRng + ?Sized>(
        &mut self,
        purpose: Purpose,
        user_handle: u64,
        rng: &mut R,
    ) -> Result<u64, Error> {
        if self.link.is_none() {
            return Err(Error::NoPath);
        }

        // DIS-014: a rendezvous queue lives on a circuit of its own kind.
        // NET-028: a queue of this node lives on a circuit of its mode.
        let rendezvous = matches!(purpose, Purpose::Rendezvous);
        let class = self.delay_class;
        let of_kind = |slot: &Slot| slot.rendezvous == rendezvous && slot.class == class;
        let with_room = |slot: &Slot| of_kind(slot) && slot.is_ready() && slot.has_room();
        let Some(slot) = self.slots.iter().position(with_room) else {
            self.deferred.push_back((purpose, user_handle));
            let is_building =
                |slot: &Slot| of_kind(slot) && matches!(slot.circuit, Circuit::Building { .. });
            if !self.slots.iter().any(is_building) {
                let started = if rendezvous {
                    self.add_rendezvous_circuit(rng)
                } else {
                    self.add_circuit(None, rng)
                };
                // The caller gets no handle, thus the queue must not wait.
                if let Err(error) = started {
                    self.deferred.retain(|(_, handle)| *handle != user_handle);
                    return Err(error);
                }
            }

            return Ok(user_handle);
        };

        self.current = slot;
        self.make_queue_here(purpose, user_handle, rng)?;
        Ok(user_handle)
    }

    /// Sends the `NEW` of a queue on the current circuit.
    fn make_queue_here<R: CryptoRng + ?Sized>(
        &mut self,
        purpose: Purpose,
        user_handle: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let qr_auth = StaticSecret::from(random::<32, _>(rng));
        let keys = QueueKeys {
            qr_auth,
            qs_auth: random_secret(rng),
            queue_secret: random_secret(rng),
            salt: random(rng),
            purpose,
            handle: user_handle,
            slot: self.current,
            session_pk: [0; 32],
            paid: false,
        };
        self.send_new(Box::new(keys), Admission::NONE, rng)
    }

    /// Sends the `NEW` of `keys` on the current circuit.
    fn send_new<R: CryptoRng + ?Sized>(
        &mut self,
        mut keys: Box<QueueKeys>,
        admission: Admission<'_>,
        rng: &mut R,
    ) -> Result<(), Error> {
        keys.session_pk = self.session_pk()?;
        let encoded = new_queue_command(
            &keys.qr_auth,
            &StaticSecret::from(*keys.qs_auth.expose()),
            admission,
            &keys.session_pk,
            random(rng),
        )?;
        self.queue_command(encoded, Waiting::Queue(keys))?;
        let slot = self.slot_mut()?;
        slot.reserved = slot.reserved.saturating_add(1);
        self.pump()
    }

    /// Answers an [`ClientEvent::AdmissionAsked`]: the `NEW` goes once
    /// more on its circuit with `token`, a cross-relay token of Part 13
    /// §13.3.1 that answers any relay, or with no token a proof of work at
    /// the challenge of the relay that this device holds (`WIR-325`,
    /// `ABU-014`). With neither, or with its circuit gone, the call ends as
    /// a rejection.
    pub fn admit_queue<R: CryptoRng + ?Sized>(
        &mut self,
        handle: u64,
        token: Option<&[u8]>,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(mut keys) = self.admitting.remove(&handle) else {
            return Ok(Vec::new());
        };

        let relay = self
            .slots
            .get(keys.slot)
            .filter(|slot| slot.is_ready())
            .and_then(|slot| slot.chain)
            .and_then(|chain| chain.last().copied());
        let paid = match (relay, token) {
            (Some(_), Some(token)) => {
                Some((umbra_wire::admission::AdmissionKind::Token, token.to_vec()))
            }
            (Some(relay), None) => self
                .work_for(&relay, rng)
                .map(|body| (umbra_wire::admission::AdmissionKind::Pow, body)),
            (None, _) => None,
        };
        let Some((kind, body)) = paid else {
            return Ok(self.admission_failed(handle, &keys.purpose));
        };

        // A `NEW` that does not reach the session leaves no keys. Its
        // purpose then ends as one with no admission does, thus no rotation
        // and no renewal waits for an answer that no relay gives.
        let purpose = keys.purpose.ending();
        let queue_handle = keys.handle;
        keys.paid = true;
        self.current = keys.slot;
        if self
            .send_new(keys, Admission { kind, body: &body }, rng)
            .is_ok()
        {
            return Ok(Vec::new());
        }

        // A `NEW` that the session holds goes at a later pump.
        let is_held = self
            .waiting
            .values()
            .any(|waiting| matches!(waiting, Waiting::Queue(held) if held.handle == queue_handle));
        if is_held {
            return Ok(Vec::new());
        }
        Ok(self.admission_failed(handle, &purpose))
    }

    /// Ends the purpose of a queue that got no admission. A rotation and a
    /// renewal run again at a later check (`NET-326`, `NET-327`), or at the
    /// next bundle of the peer. Each other purpose has a caller that holds
    /// `handle`, and it takes the rejection.
    fn admission_failed(&mut self, handle: u64, purpose: &Purpose) -> Vec<ClientEvent> {
        self.queue_ended(handle, purpose, Reject::Admission)
    }

    /// Ends the purpose of a queue that this node does not hold, with
    /// `reason` for a caller that waits.
    fn queue_ended(&mut self, handle: u64, purpose: &Purpose, reason: Reject) -> Vec<ClientEvent> {
        match purpose {
            Purpose::Rotate { contact, .. } => {
                self.rotating.remove(contact);
                Vec::new()
            }
            Purpose::Renew { contact } | Purpose::RenewAccept { contact, .. } => {
                self.renewal_ended(contact);
                Vec::new()
            }
            _ => alloc::vec![ClientEvent::Rejected { handle, reason }],
        }
    }

    /// A proof of work at the newest challenge of `relay` that this device
    /// holds, as the body of an `Admission` of kind `0x03` (`ABU-014`). A
    /// relay takes a solution to its newest challenge and to the one
    /// before (`ABU-058`), thus a book of the last fetch serves.
    fn work_for<R: CryptoRng + ?Sized>(&self, relay: &[u8; 32], rng: &mut R) -> Option<Vec<u8>> {
        let challenge = self.chunk_admissions.challenge(relay)?;
        let effort = challenge.effort.clamp(1, crate::abuse::POW_EFFORT_MAX);
        let solution =
            crate::abuse::pow::PowSolution::solve(relay, &challenge.seed, effort, rng).ok()?;
        let mut body = alloc::vec![0u8; crate::abuse::pow::SOLUTION_LEN];
        let used = solution.encode(&mut body).ok()?;
        body.truncate(used);
        Some(body)
    }

    /// Each inbound queue that a ready circuit serves, with the relay that
    /// holds it: the queues that a push can wake (Part 8 §8.2.1). A queue
    /// that a rotation replaced is none of them: its binding went at the
    /// end of the rotation (`NET-178`).
    pub fn inbound_queues(&self) -> Vec<([u8; 32], [u8; 32])> {
        self.slots
            .iter()
            .filter(|slot| slot.is_ready())
            .filter_map(|slot| {
                let relay = slot.chain?.last().copied()?;
                Some(slot.queues.iter().map(move |queue| (*queue, relay)))
            })
            .flatten()
            .filter(|(queue, _)| !self.ending.contains_key(queue))
            .collect()
    }

    /// The inbound end of a stored queue: of a contact, or of a
    /// handshake that runs.
    fn inbound_of(&self, recipient_id: &[u8; 32]) -> Option<&Inbound> {
        self.contacts
            .values()
            .flat_map(|contact| {
                core::iter::once(contact.channel.inbound()).chain(contact.channel.previous())
            })
            .chain(self.halves.values().map(|half| &half.inbound))
            .chain(self.notify.values().map(|held| &held.inbound))
            .chain(self.rendezvous.values().map(|held| &held.inbound))
            .find(|inbound| inbound.recipient_id() == recipient_id)
    }

    /// Sends the `NKEY` of an inbound queue on the circuit that serves it
    /// (`NTF-112`), with the public half of its notifier key (§8.2.4). A
    /// [`ClientEvent::NotifyKey`] and a [`ClientEvent::NotifierId`] carry
    /// the answer.
    pub fn notify_queue<R: CryptoRng + ?Sized>(
        &mut self,
        recipient_id: &[u8; 32],
        notifier_pk: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        self.current = self.slot_of(recipient_id).ok_or(Error::NoPath)?;
        let session_pk = self.session_pk()?;
        let command = self
            .inbound_of(recipient_id)
            .ok_or(Error::NoPath)?
            .notifier_key(&session_pk, random(rng), notifier_pk)?;
        self.queue_command(command, Waiting::Notify(*recipient_id))?;
        self.pump()
    }

    /// Sends the `NBIND` of an inbound queue: the binding sealed to the
    /// notification key of its relay (`NTF-113`).
    pub fn bind_queue<R: CryptoRng + ?Sized>(
        &mut self,
        recipient_id: &[u8; 32],
        sealed: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        self.current = self.slot_of(recipient_id).ok_or(Error::NoPath)?;
        let session_pk = self.session_pk()?;
        let command = self.inbound_of(recipient_id).ok_or(Error::NoPath)?.bind(
            &session_pk,
            random(rng),
            sealed,
        )?;
        self.queue_command(command, Waiting::Other)?;
        self.pump()
    }

    /// Whether a record of a cover slot to `contact` leaves now: a ratchet
    /// that sends, a queue of the contact on a slot, and a ready circuit to
    /// the relay of its queue. The caller holds a receipt or a digest until
    /// a relay answered its record (`NET-054`). Thus one that would wait in
    /// RAM behind a build does not take the slot. The build starts, and a
    /// later slot sends.
    fn sends_now<R: CryptoRng + ?Sized>(&mut self, contact: &[u8; 32], rng: &mut R) -> bool {
        let Some(held) = self.contacts.get(contact) else {
            return false;
        };
        if held.stale || !held.channel.can_send() || !self.serves(contact) {
            return false;
        }

        let relay = *held.channel.outbound().relay_id();
        let inbound_slot = self.slot_of(held.channel.inbound().recipient_id());
        let class = self.class_of(contact);
        if self.ready_slot_in(&relay, inbound_slot, class).is_some() {
            return true;
        }

        let _ = self.circuit_in(relay, class, rng);
        false
    }

    /// Whether a slot serves a queue of the contact `contact`. After a
    /// rotation or a renewal the contact id names no queue of a slot.
    fn serves(&self, contact: &[u8; 32]) -> bool {
        self.queue_ids(contact)
            .any(|queue| self.slot_of(&queue).is_some())
    }

    /// The circuit that serves an inbound queue.
    fn slot_of(&self, queue: &[u8; 32]) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.queues.contains(queue))
    }

    /// Starts one invitation. A [`ClientEvent::Invitation`] with the same
    /// handle carries the bundle after the relay made the queue
    /// (`NET-170`).
    pub fn invite<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<u64, Error> {
        self.make_queue(Purpose::Invite, rng)
    }

    /// Starts the invitation of the sync channel of a device of this set
    /// (Part 7 `DEV-286`). A [`ClientEvent::Invitation`] with the same
    /// handle carries the bundle, and the channel ends in a
    /// [`ClientEvent::ContactReady`] that names a device.
    pub fn invite_device<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<u64, Error> {
        self.make_queue(Purpose::DeviceInvite, rng)
    }

    /// Accepts the bundle of the sync channel that a device of this set
    /// gave in its provision (`DEV-286`).
    pub fn accept_device<R: CryptoRng + ?Sized>(
        &mut self,
        bundle: Vec<u8>,
        rng: &mut R,
    ) -> Result<u64, Error> {
        Invitee::check(&bundle)?;
        self.make_queue(
            Purpose::Accept {
                bundle: Zeroizing::new(bundle),
                lock: None,
                device: true,
            },
            rng,
        )
    }

    /// Starts one invitation with a link (Part 4 §4.3.1). The relay holds
    /// the sealed bundle, and a [`ClientEvent::InvitationLink`] with the
    /// same handle carries the fragment of the link.
    pub fn invite_link<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<u64, Error> {
        self.make_queue(Purpose::InviteLink, rng)
    }

    /// Accepts the bundle of an inviter. A [`ClientEvent::ContactReady`]
    /// follows after flight 2 arrives.
    pub fn accept<R: CryptoRng + ?Sized>(
        &mut self,
        bundle: Vec<u8>,
        rng: &mut R,
    ) -> Result<u64, Error> {
        Invitee::check(&bundle)?;
        self.make_queue(
            Purpose::Accept {
                bundle: Zeroizing::new(bundle),
                lock: None,
                device: false,
            },
            rng,
        )
    }

    /// Accepts the link of an inviter, by the 68 bytes of its fragment. The
    /// node makes the first fetch of the blob, which locks the queue of the
    /// inviter to a key of this device (`IDN-023`). A
    /// [`ClientEvent::ContactReady`] follows, or a
    /// [`ClientEvent::InvitationGone`] with the same handle.
    pub fn accept_link<R: CryptoRng + ?Sized>(
        &mut self,
        fragment: &[u8],
        rng: &mut R,
    ) -> Result<u64, Error> {
        let bytes: &[u8; FRAGMENT_LEN] = fragment.try_into().map_err(|_| Error::Malformed)?;
        let fragment = Fragment::from_bytes(bytes)?;
        // The hint names the relay of the blob among the relays of layer 3.
        // A link to a relay that the set does not hold leads nowhere.
        let relay = self
            .relays
            .iter()
            .map(|relay| relay.candidate)
            .find(|candidate| {
                candidate.is_exit() && relay_hint(&candidate.relay_id) == fragment.relay_ref
            })
            .ok_or(Error::NoPath)?
            .relay_id;
        let handle = self.handle();
        let fetch = LinkFetch {
            fragment,
            relay,
            handle,
        };

        // A circuit that ends at that relay carries the fetch (`NET-308`),
        // and with none the fetch waits for one.
        if self.ready_slot_to(&relay, None).is_some() {
            self.fetch_link(fetch, rng)?;
        } else {
            self.held_fetches.push(fetch);
            // The caller gets no handle, thus the fetch must not wait.
            if let Err(error) = self.circuit_to(relay, rng) {
                self.held_fetches.retain(|held| held.handle != handle);
                return Err(error);
            }
        }

        Ok(handle)
    }

    /// A node for the transfer of attachments. Part 12 §12.8 puts them on a
    /// connection of their own, thus a client runs this node beside the one
    /// of its queues. Each circuit of it carries the attachment range alone.
    pub fn for_transfers(ingress: RelayInfo, relays: Vec<RelayInfo>, root: RootIdentity) -> Self {
        let mut node = Self::with_relays(ingress, relays, root);
        node.range = Range::Attachment;
        node
    }

    /// A node that carries group-queue commands alone (`GRP-186`). One
    /// circuit of it serves one group queue (`GRP-187`).
    pub fn for_groups(ingress: RelayInfo, relays: Vec<RelayInfo>, root: RootIdentity) -> Self {
        let mut node = Self::with_relays(ingress, relays, root);
        node.range = Range::Group;
        node
    }

    /// Sends one group-queue command to `relay` on a circuit that serves
    /// this group queue and no other. With no such circuit the command
    /// waits, and a circuit starts. A [`ClientEvent::Group`] with the
    /// handle follows an answer or a refusal.
    ///
    /// `group_queue_id` is zero for a `GroupJob::Create`, because the relay
    /// draws that value (`NET-224`).
    pub fn group<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        group_queue_id: [u8; 32],
        job: GroupJob,
        rng: &mut R,
    ) -> Result<u64, Error> {
        if self.range != Range::Group {
            return Err(Error::Malformed);
        }

        self.bound_command(relay, group_queue_id, job, rng)
    }

    /// Watches a queue under its notifier credential (`NTF-142`): an
    /// `NSUB` on a circuit to `relay` that serves at most
    /// `MAX_QUEUES_PER_SESSION` watches. With no such circuit the watch
    /// waits, and a circuit starts. A [`ClientEvent::Wake`] carries each
    /// blob of the watch.
    pub fn watch<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        notifier_id: [u8; 32],
        notifier: StaticSecret,
        rng: &mut R,
    ) -> Result<(), Error> {
        let held = HeldWatch {
            relay,
            notifier_id,
            notifier,
        };
        if self.watch_slot(&relay, &notifier_id).is_some() {
            return self.start_watch(held, rng);
        }

        self.held_watches.push(held);
        // A watch whose call failed does not start at a later circuit.
        let started = self.circuit_for_watch(relay, rng);
        if started.is_err() {
            self.held_watches
                .retain(|held| held.notifier_id != notifier_id);
        }
        started
    }

    /// Whether a watch waits for a circuit.
    pub fn watches_wait(&self) -> bool {
        !self.held_watches.is_empty()
    }

    /// Starts a circuit for each relay of a watch that waits. A build that
    /// ended leaves its watches here, and the runtime calls this again.
    pub fn retry_watches<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let relays: BTreeSet<[u8; 32]> = self.held_watches.iter().map(|held| held.relay).collect();
        for relay in relays {
            self.circuit_for_watch(relay, rng)?;
        }
        Ok(())
    }

    /// A ready circuit to `relay` that holds this watch or has room for it
    /// (`NET-022`).
    fn watch_slot(&self, relay: &[u8; 32], notifier_id: &[u8; 32]) -> Option<usize> {
        self.slots.iter().position(|slot| {
            let exit = slot.chain.and_then(|chain| chain.last().copied());
            slot.is_general()
                && slot.is_ready()
                && exit == Some(*relay)
                && (slot.queues.contains(notifier_id) || slot.has_room())
        })
    }

    /// Starts a circuit to `relay` when no circuit of this node to it
    /// builds or runs with room.
    fn circuit_for_watch<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let serves = |slot: &Slot| {
            let ends_there = match slot.chain {
                Some(chain) => chain.last() == Some(&relay),
                None => slot.exit == Some(relay),
            };
            slot.is_general()
                && ends_there
                && !matches!(slot.circuit, Circuit::None)
                && slot.has_room()
        };
        if self.slots.iter().any(serves) {
            return Ok(());
        }

        let current = self.current;
        let dead = |slot: &Slot| {
            slot.is_general() && slot.exit == Some(relay) && matches!(slot.circuit, Circuit::None)
        };
        let started = match self.slots.iter().position(dead) {
            Some(index) => {
                self.current = index;
                self.build_current(rng)
            }
            None => self.add_circuit(Some(relay), rng),
        };
        self.current = current;
        started
    }

    /// Signs the `NSUB` of a watch for the session of its circuit, and
    /// queues it. The command has no answer.
    fn start_watch<R: CryptoRng + ?Sized>(
        &mut self,
        held: HeldWatch,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.current = self
            .watch_slot(&held.relay, &held.notifier_id)
            .ok_or(Error::NoPath)?;
        let session_pk = self.session_pk()?;

        let mut command = Command {
            cmd: Cmd::Nsub,
            corr_id: random(rng),
            queue_id: held.notifier_id,
            auth: [0; 32],
            payload: &[],
        };
        let key =
            CommandAuthKey::derive(&held.notifier, &session_pk).map_err(|_| Error::Unverified)?;
        command.sign(&key, &[])?;
        let mut encoded = alloc::vec![0u8; command.len()];
        command.encode(&mut encoded)?;
        self.queue_command(encoded, Waiting::Other)?;

        // The slot counts the watch only when its command is in the queue.
        if let Some(slot) = self.slots.get_mut(self.current) {
            slot.queues.insert(held.notifier_id);
        }
        self.pump()
    }

    /// Sends a command of a range where one circuit serves one queue: a
    /// group queue.
    fn bound_command<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        group_queue_id: [u8; 32],
        job: GroupJob,
        rng: &mut R,
    ) -> Result<u64, Error> {
        // A command that waits for a circuit fails here, and not when its
        // circuit is ready, where no caller takes the error.
        job.check()?;

        let handle = self.handle();
        let held = HeldGroup {
            relay,
            group_queue_id,
            handle,
            job,
        };
        if self.group_slot(&relay, &group_queue_id).is_some() {
            self.start_group(held, rng)?;
        } else {
            self.held_groups.push(held);
            // A command that no circuit can reach does not wait for ever.
            if let Err(error) = self.circuit_for_group(relay, rng) {
                self.held_groups.retain(|held| held.handle != handle);
                return Err(error);
            }
        }

        Ok(handle)
    }

    /// A ready circuit that ends at `relay` and that serves this group
    /// queue or none at all (`GRP-187`).
    fn group_slot(&self, relay: &[u8; 32], group_queue_id: &[u8; 32]) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let exit = slot.chain.and_then(|chain| chain.last().copied());
            let free = slot.queues.is_empty() && slot.reserved == 0;
            let serves = free || slot.queues.contains(group_queue_id);
            (slot.is_general() && slot.is_ready() && exit == Some(*relay) && serves)
                .then_some(index)
        })
    }

    /// Starts a circuit for a group queue at `relay`, when no circuit of
    /// this client is free for it.
    fn circuit_for_group<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let free_for_it = |slot: &Slot| {
            let ends_there = match slot.chain {
                Some(chain) => chain.last() == Some(&relay),
                None => slot.exit == Some(relay),
            };
            let is_live = !matches!(slot.circuit, Circuit::None);
            slot.is_general()
                && ends_there
                && is_live
                && slot.queues.is_empty()
                && slot.reserved == 0
        };
        if self.slots.iter().any(free_for_it) {
            return Ok(());
        }

        let current = self.current;
        // A circuit to this relay whose build ended builds again in its own
        // slot, thus the dead slot does not hold its commands for ever.
        let dead = |slot: &Slot| {
            slot.is_general() && slot.exit == Some(relay) && matches!(slot.circuit, Circuit::None)
        };
        let started = match self.slots.iter().position(dead) {
            Some(index) => {
                self.current = index;
                self.build_current(rng)
            }
            None => self.add_circuit(Some(relay), rng),
        };
        let is_building = !matches!(self.slot().map(|slot| &slot.circuit), Ok(Circuit::None));
        self.current = current;
        started?;

        // NET-033: no conformant chain reaches the relay in this run.
        if is_building {
            Ok(())
        } else {
            Err(Error::NoPath)
        }
    }

    /// Signs a group-queue command for the session of its circuit, and
    /// queues it.
    fn start_group<R: CryptoRng + ?Sized>(
        &mut self,
        held: HeldGroup,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.current = self
            .group_slot(&held.relay, &held.group_queue_id)
            .ok_or(Error::NoPath)?;
        let session_pk = self.session_pk()?;
        held.job.check()?;

        let (cmd, signer, payload) = match held.job {
            GroupJob::Create {
                read_pk,
                write_pk,
                own,
                payment,
            } => {
                let work = match payment {
                    Payment::Work => self.work_for(&held.relay, rng),
                    Payment::Free | Payment::Token(_) => None,
                };
                // A proof of work with no challenge goes as no credential,
                // and the relay refuses it again.
                let admission = match (&payment, &work) {
                    (Payment::Token(token), _) => Admission {
                        kind: umbra_wire::admission::AdmissionKind::Token,
                        body: token,
                    },
                    (_, Some(body)) => Admission {
                        kind: umbra_wire::admission::AdmissionKind::Pow,
                        body,
                    },
                    _ => Admission::NONE,
                };
                let new = GnewPayload {
                    read_pk,
                    write_pk,
                    own_pk: *umbra_crypto::x25519::PublicKey::from(&own).as_bytes(),
                    admission,
                };
                let mut payload = alloc::vec![
                    0u8;
                    GNEW_NONE_LEN
                        .saturating_sub(umbra_wire::admission::NONE_LEN)
                        .saturating_add(admission.len())
                ];
                let used = new.encode(&mut payload)?;
                payload.truncate(used);
                (GroupCmd::Gnew, own, payload)
            }
            GroupJob::Post { write, record } => (GroupCmd::Gpost, write, record),
            GroupJob::Subscribe { read, from_seq } => {
                let mut payload = alloc::vec![0u8; 4];
                encode_gsub(from_seq, &mut payload)?;
                (GroupCmd::Gsub, read, payload)
            }
            GroupJob::Unsubscribe { read } => (GroupCmd::Gunsub, read, Vec::new()),
            GroupJob::Rotate {
                own,
                next_own_pk,
                read_pk,
                write_pk,
            } => {
                let own_pk =
                    next_own_pk.unwrap_or(*umbra_crypto::x25519::PublicKey::from(&own).as_bytes());
                let mut payload = alloc::vec![0u8; GKEY_LEN];
                GkeyPayload {
                    read_pk,
                    write_pk,
                    own_pk,
                }
                .encode(&mut payload)?;
                (GroupCmd::Gkey, own, payload)
            }
            GroupJob::Delete { own } => (GroupCmd::Gdel, own, Vec::new()),
            GroupJob::Notify { read, queue, on } => {
                let mut payload = alloc::vec![0x01u8];
                payload.extend_from_slice(&queue);
                let cmd = if on {
                    GroupCmd::Gnreg
                } else {
                    GroupCmd::Gnunreg
                };
                (cmd, read, payload)
            }
        };

        let creates = cmd == GroupCmd::Gnew;
        let mut command = Command {
            cmd: Cmd::Group(cmd),
            corr_id: random(rng),
            queue_id: held.group_queue_id,
            auth: [0; 32],
            payload: &payload,
        };
        let key = CommandAuthKey::derive(&signer, &session_pk).map_err(|_| Error::Unverified)?;
        command.sign(&key, &[])?;
        let mut encoded = alloc::vec![0u8; command.len()];
        command.encode(&mut encoded)?;

        // GRP-398: a `GSUB` has no answer, but its refusal names it, thus
        // the caller sends it again under the credentials before.
        let waiting = if creates || matches!(cmd, GroupCmd::Gpost | GroupCmd::Gsub) {
            Waiting::Group(Box::new(GroupWait {
                handle: held.handle,
                creates,
                subscribes: cmd == GroupCmd::Gsub,
            }))
        } else {
            Waiting::Other
        };
        self.queue_command(encoded, waiting)?;

        // GRP-187: the circuit serves this group queue from here on. A
        // command that did not go reserves no place.
        if let Some(slot) = self.slots.get_mut(self.current) {
            if creates {
                slot.reserved = slot.reserved.saturating_add(1);
            } else {
                slot.queues.insert(held.group_queue_id);
            }
        }

        self.pump()
    }

    /// Sends one chunk command to `relay` on a circuit that ends there. With
    /// no such circuit the command waits, and the circuit starts. A
    /// [`ClientEvent::Chunk`] with the handle follows the answer. A
    /// registration sent here shares its solution with no other command.
    pub fn chunk<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        chunk_id: [u8; 32],
        job: ChunkJob,
        rng: &mut R,
    ) -> Result<u64, Error> {
        self.hold_chunk(None, relay, chunk_id, job, rng)
    }

    /// As [`ClientNode::chunk`], for a command of the upload that the
    /// caller names `upload`. The registrations of one upload at one relay
    /// share a solution (Part 13 `ABU-107`), and no solution serves two
    /// uploads (`ABU-108`). A relay reads the solution, thus a shared one
    /// would join two files to one uploader (Part 12 `ATT-005`).
    pub fn chunk_of<R: CryptoRng + ?Sized>(
        &mut self,
        upload: u64,
        relay: [u8; 32],
        chunk_id: [u8; 32],
        job: ChunkJob,
        rng: &mut R,
    ) -> Result<u64, Error> {
        self.hold_chunk(Some(upload), relay, chunk_id, job, rng)
    }

    /// Sends one chunk command of `upload`, or of no upload, as
    /// [`ClientNode::chunk`] says.
    fn hold_chunk<R: CryptoRng + ?Sized>(
        &mut self,
        upload: Option<u64>,
        relay: [u8; 32],
        chunk_id: [u8; 32],
        job: ChunkJob,
        rng: &mut R,
    ) -> Result<u64, Error> {
        if self.range != Range::Attachment {
            return Err(Error::Malformed);
        }

        if let ChunkJob::Put { chunk, .. }
        | ChunkJob::Replicate { chunk, .. }
        | ChunkJob::Verify { chunk, .. } = &job
        {
            if chunk.len() != CHUNK_SIZE {
                return Err(Error::Malformed);
            }
        }

        let handle = self.handle();
        let class = self.chunk_class;

        #[cfg(feature = "sockets-test")]
        {
            let kind = match &job {
                ChunkJob::Register { .. } => ChunkKind::Register,
                ChunkJob::Put { .. } => ChunkKind::Put,
                ChunkJob::Replicate { .. } => ChunkKind::Replicate,
                ChunkJob::Verify { .. } => ChunkKind::Verify,
                ChunkJob::Fetch { .. } => ChunkKind::Fetch,
                ChunkJob::Renew { .. } | ChunkJob::Erase { .. } => ChunkKind::Other,
            };
            self.chunk_marks.push(ChunkMark {
                handle,
                kind,
                relay,
                chunk_id,
            });
        }

        let mut held = HeldChunk {
            relay,
            chunk_id,
            handle,
            job,
            class,
            // A command of no upload takes a name of its own.
            upload: upload.unwrap_or(handle),
            solution: None,
        };

        let is_register = matches!(held.job, ChunkJob::Register { .. });
        if is_register && self.chunk_admissions.is_apart(held.upload) {
            match self.chunk_admissions.made(held.upload, &relay) {
                Made::Solution(solution) => held.solution = Some(solution),
                Made::None => {}
                // The circuit starts while the caller solves.
                Made::Due(..) => {
                    self.unsolved_chunks.push(held);
                    if self.ready_slot_in(&relay, None, class).is_none() {
                        // The caller gets no handle, thus the command must
                        // not wait.
                        if let Err(error) = self.circuit_in(relay, class, rng) {
                            self.unsolved_chunks.retain(|held| held.handle != handle);
                            return Err(error);
                        }
                    }
                    return Ok(handle);
                }
            }
        }

        self.place_chunk(held, rng)?;
        Ok(handle)
    }

    /// Starts a chunk command on a ready circuit to its relay. With no such
    /// circuit the command waits, and the circuit starts.
    fn place_chunk<R: CryptoRng + ?Sized>(
        &mut self,
        held: HeldChunk,
        rng: &mut R,
    ) -> Result<(), Error> {
        let (relay, class) = (held.relay, held.class);
        if self.ready_slot_in(&relay, None, class).is_some() {
            return self.start_chunk(held, rng);
        }

        let handle = held.handle;
        self.held_chunks.push(held);
        // A command whose call failed does not go at a later circuit, under
        // a handle that no caller holds.
        let started = self.circuit_in(relay, class, rng);
        if started.is_err() {
            self.held_chunks.retain(|held| held.handle != handle);
        }
        started
    }

    /// Sends each registration of `upload` that no longer waits: a solution
    /// came, or no solution can come. The caller calls this after each
    /// solution that it stocks, and at each tick.
    pub fn release_unsolved<R: CryptoRng + ?Sized>(
        &mut self,
        upload: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let (mine, others): (Vec<HeldChunk>, Vec<HeldChunk>) =
            core::mem::take(&mut self.unsolved_chunks)
                .into_iter()
                .partition(|held| held.upload == upload);
        self.unsolved_chunks = others;

        let is_apart = self.chunk_admissions.is_apart(upload);
        // A registration that does not go stops no other one of the upload:
        // each of them has a caller that waits. The first fault goes to the
        // caller after the last one.
        let mut result = Ok(());
        for mut held in mine {
            match self.chunk_admissions.made(upload, &held.relay) {
                Made::Solution(solution) => held.solution = Some(solution),
                Made::Due(..) if is_apart => {
                    self.unsolved_chunks.push(held);
                    continue;
                }
                Made::Due(..) | Made::None => {}
            }
            let placed = self.place_chunk(held, rng);
            result = result.and(placed);
        }

        result
    }

    /// The registrations of `upload` that wait for a solution at each relay.
    pub fn unsolved_of(&self, upload: u64) -> BTreeMap<[u8; 32], usize> {
        let mut counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for held in self.unsolved_chunks.iter().filter(|h| h.upload == upload) {
            let count = counts.entry(held.relay).or_default();
            *count = count.saturating_add(1);
        }

        counts
    }

    /// The handles of the registrations of `upload` that wait for a solution.
    pub fn unsolved_handles(&self, upload: u64) -> Vec<u64> {
        self.unsolved_chunks
            .iter()
            .filter(|held| held.upload == upload)
            .map(|held| held.handle)
            .collect()
    }

    /// The upload of each chunk command that waits for a circuit.
    #[cfg(test)]
    pub(crate) fn held_chunk_uploads(&self) -> Vec<u64> {
        self.held_chunks.iter().map(|held| held.upload).collect()
    }

    /// Drops a registration of `chunk_id` at `relay` that waits for a
    /// solution: its chunk took a new start, or that relay lost its place.
    pub fn drop_unsolved(&mut self, chunk_id: &[u8; 32], relay: &[u8; 32]) {
        self.unsolved_chunks
            .retain(|held| held.chunk_id != *chunk_id || held.relay != *relay);
    }

    /// `upload` ended, thus no command of it leaves. A `CDEL` has a name of
    /// its own, thus it still leaves.
    pub fn end_upload(&mut self, upload: u64) {
        self.unsolved_chunks.retain(|held| held.upload != upload);
        self.held_chunks.retain(|held| held.upload != upload);
        self.chunk_admissions.end_upload(upload);
        self.chunk_keys.clear();
    }

    /// Each chunk command since the last call, for a test over real sockets.
    #[cfg(feature = "sockets-test")]
    pub fn take_chunk_marks(&mut self) -> Vec<ChunkMark> {
        core::mem::take(&mut self.chunk_marks)
    }

    /// The handle of each held command that its circuit released since the
    /// last call, for a test over real sockets.
    #[cfg(feature = "sockets-test")]
    pub fn take_chunk_releases(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.chunk_releases)
    }

    /// Takes the challenges of a fetch, for the registrations of this node
    /// (`ABU-106`). The caller gives the time, because the node reads no
    /// clock.
    pub fn set_challenges(&mut self, book: crate::abuse::pow::ChallengeBook, now: u64) {
        self.chunk_admissions.set_book(book, now);
    }

    /// The admissions of the chunk commands of this node. The caller reads
    /// the work of an upload there and gives the solutions that it made
    /// ahead.
    pub fn chunk_admissions(&mut self) -> &mut crate::abuse::pow::ChunkAdmissions {
        &mut self.chunk_admissions
    }

    /// Moves the clock that decides whether a challenge is still live.
    pub fn set_challenge_clock(&mut self, now: u64) {
        self.chunk_admissions.set_now(now);
    }

    /// Signs a chunk command for the session of a circuit to its relay, and
    /// queues it.
    fn start_chunk<R: CryptoRng + ?Sized>(
        &mut self,
        held: HeldChunk,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.current = self
            .ready_slot_in(&held.relay, None, held.class)
            .ok_or(Error::NoPath)?;
        let session_pk = self.session_pk()?;
        let corr_id: [u8; 16] = random(rng);
        let mut bind = [0u8; TOKEN_LEN];
        // An upload draws a new `chunk_id` for each `cred_sk`, thus the name
        // of a chunk in a session names one key.
        let keeps_key = self.chunk_admissions.is_apart(held.upload)
            && matches!(
                held.job,
                ChunkJob::Register { .. }
                    | ChunkJob::Put { .. }
                    | ChunkJob::Replicate { .. }
                    | ChunkJob::Verify { .. }
            );
        let (cmd, signer, payload, expect) = match held.job {
            ChunkJob::Register {
                cred,
                read_pk,
                is_backup,
            } => {
                // ABU-106: a registration with no token carries a solution,
                // and one solution serves the registrations of its upload
                // (`ABU-107`).
                let mut body = [0u8; crate::abuse::pow::SOLUTION_LEN];
                let solution = held
                    .solution
                    .or_else(|| self.chunk_admissions.next(held.upload, &held.relay, rng));
                let solved = solution.and_then(|solution| solution.encode(&mut body).ok());
                let admission = match solved {
                    Some(used) => Admission {
                        kind: umbra_wire::admission::AdmissionKind::Pow,
                        body: body.get(..used).ok_or(Error::Malformed)?,
                    },
                    None => Admission::NONE,
                };
                let register = RegisterPayload {
                    cred_pk: *umbra_crypto::x25519::PublicKey::from(&cred).as_bytes(),
                    read_pk,
                    admission,
                };
                let mut payload = alloc::vec![0u8; 64usize.saturating_add(admission.len())];
                let used = register.encode(&mut payload)?;
                payload.truncate(used);
                let cmd = if is_backup {
                    ChunkCmd::Bnew
                } else {
                    ChunkCmd::Cnew
                };
                (cmd, cred, payload, Some(ChunkExpect::Token))
            }
            ChunkJob::Put {
                cred,
                storage_token,
                chunk,
            } => {
                bind = storage_token;
                let expect =
                    ChunkExpect::Proof(seal::proof(&corr_id, &chunk), ChunkOutcome::Stored);
                (ChunkCmd::Cput, cred, chunk, Some(expect))
            }
            ChunkJob::Replicate {
                cred,
                targets,
                chunk,
            } => {
                let targets = CrepPayload { targets };
                let mut payload = alloc::vec![0u8; targets.len()];
                targets.encode(&mut payload)?;
                let expect =
                    ChunkExpect::Proof(seal::proof(&corr_id, &chunk), ChunkOutcome::Replicated);
                (ChunkCmd::Crep, cred, payload, Some(expect))
            }
            ChunkJob::Verify { cred, chunk } => {
                let nonce: [u8; 16] = random(rng);
                let expect =
                    ChunkExpect::Proof(seal::proof(&nonce, &chunk), ChunkOutcome::Verified);
                (ChunkCmd::Cvfy, cred, nonce.to_vec(), Some(expect))
            }
            ChunkJob::Fetch { read } => (ChunkCmd::Cget, read, Vec::new(), Some(ChunkExpect::Data)),
            ChunkJob::Renew { read } => (ChunkCmd::Crnw, read, Vec::new(), None),
            ChunkJob::Erase { cred } => {
                let expect = ChunkExpect::Proof([0; PROOF_LEN], ChunkOutcome::Erased);
                (ChunkCmd::Cdel, cred, Vec::new(), Some(expect))
            }
        };

        let is_put = cmd == ChunkCmd::Cput;
        let mut command = Command {
            cmd: Cmd::Attachment(cmd.to_byte()),
            corr_id,
            queue_id: held.chunk_id,
            auth: [0; 32],
            payload: &payload,
        };
        let derive = || CommandAuthKey::derive(&signer, &session_pk).map_err(|_| Error::Unverified);
        let derived;
        let key = if keeps_key {
            if self.chunk_keys.len() >= CHUNK_KEYS_MAX {
                self.chunk_keys.clear();
            }
            match self.chunk_keys.entry((held.chunk_id, session_pk)) {
                Entry::Occupied(kept) => &*kept.into_mut(),
                Entry::Vacant(slot) => &*slot.insert(derive()?),
            }
        } else {
            derived = derive()?;
            &derived
        };
        // ATT-042: the authorized bytes of a `CPUT` hold the token.
        command.sign(key, if is_put { bind.as_slice() } else { &[] })?;
        let mut encoded = alloc::vec![0u8; command.len()];
        command.encode(&mut encoded)?;

        let waiting = match expect {
            Some(expect) => Waiting::Chunk(Box::new(ChunkWait {
                handle: held.handle,
                expect,
            })),
            None => Waiting::Other,
        };
        self.queue_command(encoded, waiting)?;
        self.pump()
    }

    /// Sends the first fetch of a link on a circuit to the relay of its blob.
    fn fetch_link<R: CryptoRng + ?Sized>(
        &mut self,
        fetch: LinkFetch,
        rng: &mut R,
    ) -> Result<(), Error> {
        // A fetch with no ready circuit of the mode of the node waits for
        // one, and it ends no run.
        let Some(slot) = self.ready_slot_to(&fetch.relay, None) else {
            let relay = fetch.relay;
            self.held_fetches.push(fetch);
            return self.circuit_to(relay, rng);
        };

        self.current = slot;
        let lock: Secret<32> = random_secret(rng);
        let command = get_blob_command(
            &fetch.fragment.link_id,
            &StaticSecret::from(*lock.expose()),
            &self.session_pk()?,
            random(rng),
        )?;
        let wait = BlobWait {
            fragment: fetch.fragment,
            lock,
            handle: fetch.handle,
        };
        self.queue_command(command, Waiting::Blob(Box::new(wait)))?;
        self.pump()
    }

    /// The relay answered the `IRES` or the `IPUT` of an invitation.
    fn on_link<R: CryptoRng + ?Sized>(
        &mut self,
        queue: [u8; 32],
        payload: &[u8],
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let link_id: [u8; LINK_ID_LEN] = payload.try_into().map_err(|_| Error::Malformed)?;
        let session_pk = self.session_pk()?;
        let queue_relay = self.exit_of(self.current)?;
        let Some(half) = self.halves.get_mut(&queue) else {
            return Ok(Vec::new());
        };
        let Some(link) = &mut half.link else {
            return Ok(Vec::new());
        };
        let Some(fragment) = &link.fragment else {
            // The relay drew the identifier, thus the seal can bind it
            // (`IDN-160`).
            // The key goes into the fragment, thus no plain copy stays on
            // the stack.
            let mut fragment = Fragment {
                key: [0; 32],
                link_id,
                relay_ref: relay_hint(&queue_relay),
            };
            rng.fill_bytes(&mut fragment.key);
            let blob = Bundle::parse(&half.bundle)?.seal(&fragment, random(rng))?;
            let command = half
                .inbound
                .put_blob(&link_id, &blob, &session_pk, random(rng))?;
            link.fragment = Some(fragment);
            self.queue_command(command, Waiting::Link(queue))?;
            return Ok(Vec::new());
        };

        if fragment.link_id != link_id {
            return Err(Error::Unverified);
        }

        // The relay holds the blob. The store keeps the fragment in the
        // place of the bundle, because the user gives out the fragment.
        let shared = fragment.to_bytes_secret().to_vec();
        let handle = link.handle;
        half.bundle = Zeroizing::new(shared.clone());
        half.link = None;
        if let Some(half) = self.halves.remove(&queue) {
            let changed = self.invitation_changed(queue, &half);
            self.halves.insert(queue, half);
            changed?;
        }

        Ok(alloc::vec![ClientEvent::InvitationLink {
            handle,
            fragment: shared,
        }])
    }

    /// The relay gave the blob of a link.
    fn on_blob<R: CryptoRng + ?Sized>(
        &mut self,
        wait: BlobWait,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let gone = alloc::vec![ClientEvent::InvitationGone {
            handle: wait.handle
        }];
        let mut bundle = Vec::new();
        let opens = iblob_parse(payload)
            .map_err(Error::from)
            .and_then(|blob| Bundle::open(&wait.fragment, blob, &mut bundle).map(|_| ()));
        // IDN-161: a blob that does not open under the fragment is refused.
        if opens.is_err() || Invitee::check(&bundle).is_err() {
            return Ok(gone);
        }

        // The queue keeps the handle of the call that asked for the link,
        // thus each later event of it names that call.
        let lock = Some(wait.lock);
        let purpose = Purpose::Accept {
            bundle: Zeroizing::new(bundle),
            lock,
            device: false,
        };
        self.make_queue_as(purpose, wait.handle, rng)?;
        Ok(Vec::new())
    }

    /// Sends one application record to a contact. A
    /// [`ClientEvent::Accepted`] with the same handle follows the `QUOTA`
    /// of the relay.
    pub fn send<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        app: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<u64, Error> {
        let user_handle = self.handle();
        // DEV-319: a contact with no channel holds each record until its
        // renewal, as a stale one does.
        if let Some(held) = self.bare.get_mut(&contact.0) {
            held.waiting_sends
                .push_back((app.to_vec(), Some(user_handle)));
            if let Err(error) = self.start_renewal(contact.0, rng) {
                self.unwait(&contact.0, user_handle);
                return Err(error);
            }
            return Ok(user_handle);
        }

        let held = self.contacts.get(&contact.0).ok_or(Error::NoPath)?;
        // NET-325: a stale channel holds each record until its renewal.
        if held.stale {
            let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
            held.waiting_sends
                .push_back((app.to_vec(), Some(user_handle)));
            if let Err(error) = self.start_renewal(contact.0, rng) {
                self.unwait(&contact.0, user_handle);
                return Err(error);
            }
            return Ok(user_handle);
        }

        // NET-221: a record that no bucket holds fails at this call. One
        // that waited for a circuit first would leave the node later with
        // no event, and the store would give it again at each run.
        if held.channel.bucket_for(app.len()).is_none() {
            return Err(Error::NoPath);
        }

        let relay = *held.channel.outbound().relay_id();
        let class = self.class_of(&contact.0);
        let has_circuit = self.ready_slot_in(&relay, None, class).is_some();
        if !held.channel.can_send() || !has_circuit {
            // The first record of the invitee opens the chain (`NET-292`),
            // and a record goes on a circuit to the relay of its queue, in
            // the mode of its conversation (`NET-028`).
            let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
            held.waiting_sends
                .push_back((app.to_vec(), Some(user_handle)));
            if !has_circuit {
                if let Err(error) = self.circuit_in(relay, class, rng) {
                    self.unwait(&contact.0, user_handle);
                    return Err(error);
                }
            }
            return Ok(user_handle);
        }

        self.send_now(contact.0, app, Waiting::UserSend(user_handle), now, rng)?;
        Ok(user_handle)
    }

    /// Takes back the record of a `send` that failed. The caller got no
    /// handle, thus a record that stayed would leave later with no owner,
    /// and a second call would send it two times.
    fn unwait(&mut self, contact: &[u8; 32], user_handle: u64) {
        let is_other = |(_, handle): &(Vec<u8>, Option<u64>)| *handle != Some(user_handle);
        if let Some(held) = self.contacts.get_mut(contact) {
            held.waiting_sends.retain(is_other);
        }
        if let Some(held) = self.bare.get_mut(contact) {
            held.waiting_sends.retain(is_other);
        }
    }

    /// Sends one record of a kind that the node makes itself.
    fn send_control<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        kind: AppKind,
        body: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let record = AppMessage {
            kind,
            msg_id: random(rng),
            sent_at: now.saturating_mul(1_000),
            body,
        };
        let mut app = alloc::vec![0u8; record.len()];
        record.encode(&mut app)?;
        self.send_now(contact, &app, Waiting::Other, now, rng)
    }

    /// Starts a verification ceremony with a contact (Part 4 §4.5.2): a
    /// fresh nonce, and its commit to the peer. A ceremony that ran before
    /// ends, and its code shows no more (`IDN-145`, `IDN-146`). When a
    /// start of the peer waits for the user, this call accepts it. The
    /// commit answers that start, and the reveal goes with it (`IDN-170`).
    /// A [`ClientEvent::VerificationCode`] follows the two reveals.
    pub fn start_verification<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        if !held.channel.can_send() {
            return Err(Error::NoPath);
        }

        let asked = held
            .ceremony
            .as_ref()
            .and_then(|held| held.asked_start_at(now));
        let mut ceremony = Ceremony::new(random(rng));
        let commit = ceremony.commit_to_send()?;
        // IDN-170: a start of the peer that waited for the user gets its
        // answer and the reveal now, one time.
        if let Some(start) = asked {
            ceremony.peer_committed(start);
            let reveal = ceremony.reveal_to_send()?;
            held.ceremony = Some(ceremony);
            let body = [commit, start].concat();
            self.send_control(contact.0, AppKind::VerifyCommit, &body, now, rng)?;
            return self.send_control(contact.0, AppKind::VerifyReveal, &reveal, now, rng);
        }

        held.ceremony = Some(ceremony);
        // A commit that answers nothing is a start.
        let body = [commit, [0; 32]].concat();
        self.send_control(contact.0, AppKind::VerifyCommit, &body, now, rng)
    }

    /// The user says that the two codes match (`IDN-147`). The result is
    /// the pairwise identity key of the peer, which the verification state
    /// names. With no complete ceremony it is an error, because the
    /// exchange alone sets no state and no exchange sets none (`IDN-148`).
    pub fn confirm_verification(&mut self, contact: &ContactId) -> Result<[u8; 32], Error> {
        let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
        let ceremony = held.ceremony.as_mut().ok_or(Error::Unverified)?;
        ceremony.user_confirmed()?;
        held.ceremony = None;
        Ok(held.peer_static)
    }

    /// A `VerifyCommit` or a `VerifyReveal` of the peer arrived. `answers`
    /// is the second field of a commit, and it is zero for a reveal.
    fn on_verification<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        kind: AppKind,
        value: [u8; 32],
        answers: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let own_pk = {
            let held = self.contacts.get(&contact).ok_or(Error::NoPath)?;
            self.root.pairwise_identity(&held.salt).x25519_public()
        };
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        if kind == AppKind::VerifyCommit {
            let waiting = held
                .ceremony
                .as_ref()
                .filter(|ceremony| ceremony.awaits_commit())
                .and_then(Ceremony::own_commit);
            let mut own_commit = None;
            if answers == [0; 32] {
                // IDN-170: a start gets an answer and a reveal only while
                // a start of the user of this client waits. Each other
                // start waits for the user, thus the peer gets one reveal
                // for one action of the user and no more. A ceremony that
                // took its commit ends here, and the user learns it.
                let Some(own) = waiting else {
                    let ended = held.ceremony.as_ref().is_some_and(Ceremony::spent);
                    held.ceremony = Some(Ceremony::asked_at(value, now));
                    let event = ClientEvent::VerificationEnded {
                        contact: ContactId(contact),
                    };
                    return Ok(ended.then_some(event).into_iter().collect());
                };

                // The two clients started at one time. The lower commit
                // stays a start, and the client of the other one answers.
                if own < value {
                    return Ok(Vec::new());
                }

                let mut ceremony = Ceremony::new(random(rng));
                own_commit = Some(ceremony.commit_to_send()?);
                held.ceremony = Some(ceremony);
            } else if waiting != Some(answers) {
                // An answer to a start that this client replaced.
                return Ok(Vec::new());
            }

            let ceremony = held.ceremony.as_mut().ok_or(Error::Unverified)?;
            ceremony.peer_committed(value);
            // IDN-143: the reveal goes after the commit of the peer is here.
            let reveal = ceremony.reveal_to_send()?;
            let committed = match own_commit {
                Some(commit) => {
                    let body = [commit, value].concat();
                    self.send_control(contact, AppKind::VerifyCommit, &body, now, rng)
                }
                None => Ok(()),
            };
            let sent = committed.and_then(|()| {
                self.send_control(contact, AppKind::VerifyReveal, &reveal, now, rng)
            });

            // The ceremony moved already. One whose record did not go gives
            // no code at the peer, thus it ends here, and the user learns it
            // and starts again.
            if sent.is_err() {
                if let Some(held) = self.contacts.get_mut(&contact) {
                    held.ceremony = None;
                }
                return Ok(alloc::vec![ClientEvent::VerificationEnded {
                    contact: ContactId(contact),
                }]);
            }
            return Ok(Vec::new());
        }

        let Some(ceremony) = held.ceremony.as_mut() else {
            return Ok(Vec::new());
        };

        // IDN-144: a reveal that does not match the commit gives no code. The
        // ceremony stays, because a reveal of an earlier ceremony can be late.
        if ceremony.code(&own_pk, &held.peer_static).is_some()
            || ceremony.peer_revealed(value).is_err()
        {
            return Ok(Vec::new());
        }

        let code = ceremony.code(&own_pk, &held.peer_static);
        Ok(code
            .map(|code| ClientEvent::VerificationCode {
                contact: ContactId(contact),
                code,
            })
            .into_iter()
            .collect())
    }

    /// Seals one application record for a contact and puts its `SEND` on a
    /// circuit.
    fn send_now<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        app: &[u8],
        waiting: Waiting,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        match self.queue_send(contact, app, waiting, now, rng)? {
            Queued::Sent => self.pump(),
            Queued::Held(relay, class) => self.circuit_in(relay, class, rng),
            Queued::Kept => Ok(()),
        }
    }

    /// Seals one application record for a contact and queues its `SEND` on
    /// a circuit, or keeps it in the contact. A fault leaves the record
    /// with the caller: no `SEND` of it waits, and the contact does not
    /// hold it.
    fn queue_send<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        app: &[u8],
        waiting: Waiting,
        now: u64,
        rng: &mut R,
    ) -> Result<Queued, Error> {
        // A `SEND` binds no queue to a session. It goes on a circuit to the
        // relay of the queue, and on one that does not serve the inbound
        // queue of the contact when one is ready.
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        // NET-325: nothing goes on a stale ratchet.
        if held.stale {
            let user_handle = match waiting {
                Waiting::UserSend(handle) => Some(handle),
                _ => None,
            };
            if !matches!(waiting, Waiting::Guard { .. }) {
                held.waiting_sends.push_back((app.to_vec(), user_handle));
            }
            return Ok(Queued::Kept);
        }

        let channel = &self.contacts.get(&contact).ok_or(Error::NoPath)?.channel;
        let relay = *channel.outbound().relay_id();
        let inbound_slot = self.slot_of(channel.inbound().recipient_id());
        let class = self.class_of(&contact);
        let Some(slot) = self.ready_slot_in(&relay, inbound_slot, class) else {
            // No circuit ends at the relay of the queue. The record waits
            // for one, in its order, and the call is no fault: a record
            // that arrives must never end a run for the lack of a circuit.
            // The first ratchet record of an invitee waits in the contact
            // itself, behind its flight 3.
            let user_handle = match waiting {
                Waiting::UserSend(handle) => Some(handle),
                _ => None,
            };
            // The guard waits in the contact too, and a later check sends
            // it.
            if !matches!(waiting, Waiting::Opening { .. } | Waiting::Guard { .. }) {
                let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
                held.waiting_sends.push_back((app.to_vec(), user_handle));
            }
            return Ok(Queued::Held(relay, class));
        };

        self.current = slot;
        let session_pk = self.session_pk()?;
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        let send_index = held.channel.next_send_index();
        let (_, encoded) =
            held.channel
                .send(app, &session_pk, random(rng), random(rng), now, rng)?;
        // The ratchet moved, and the store takes it with each outcome.
        self.moved.insert(contact);

        // NET-218: a record of the user answers to its handle, and the
        // runtime sends it again. A record that the node made has no such
        // caller, thus its wait keeps it for a `LIMIT` or a `BUSY`.
        let waiting = match waiting {
            Waiting::UserSend(handle) => {
                self.sent_indices.push((handle, send_index));
                Waiting::Contact {
                    contact,
                    user: Some(handle),
                }
            }
            Waiting::Opening { contact, late } => Waiting::Opening { contact, late },
            Waiting::Guard { contact, seq } => Waiting::Guard { contact, seq },
            Waiting::Carried(carriage) => Waiting::Node {
                contact,
                app: Zeroizing::new(app.to_vec()),
                carries: Some(carriage),
            },
            _ => Waiting::Node {
                contact,
                app: Zeroizing::new(app.to_vec()),
                carries: None,
            },
        };
        self.queue_command(encoded, waiting)?;
        Ok(Queued::Sent)
    }

    /// The number of the last record that a cover slot carried for the
    /// caller. [`ClientEvent::Carried`] names it at the answer of the relay.
    pub fn carried_serial(&self) -> u64 {
        self.carried_serial
    }

    fn next_carried(&mut self, slot: CoverSlot) -> Waiting {
        self.carried_serial = self.carried_serial.wrapping_add(1);
        Waiting::Carried((slot, self.carried_serial))
    }

    /// One slot of the cover clock (Part 3 §3.6.2). An acknowledgment that
    /// is due takes the slot (`NET-064`). With none, a client in the
    /// foreground makes a cover cell, and about one in five is a loop
    /// (`NET-063`). A client in the background makes no cover cell.
    /// `receipt` is a batch that is due for one contact, as an application
    /// record. It takes the slot when no `ACK` is due (`NET-065`), and the
    /// result says so. The caller keeps the batch until a
    /// [`ClientEvent::Carried`] names the answer of the relay to the record
    /// of [`ClientNode::carried_serial`], and it gives no second batch
    /// before.
    pub fn on_cover_slot<R: CryptoRng + ?Sized>(
        &mut self,
        makes_cover: bool,
        receipt: Option<(&ContactId, &[u8])>,
        digest: Option<(&ContactId, &[u8])>,
        now: u64,
        rng: &mut R,
    ) -> Result<CoverSlot, Error> {
        if self.on_ack_slot(now, rng)? {
            return Ok(CoverSlot::Acknowledgment);
        }

        // NET-065, NET-071: a record of this node that a relay refused with
        // `LIMIT` or `BUSY` goes again in a slot, and at no timeout.
        if self.resend_one(now, rng)? {
            return Ok(CoverSlot::Retransmission);
        }

        if let Some((contact, app)) = receipt {
            if self.sends_now(&contact.0, rng) {
                let carried = self.next_carried(CoverSlot::Receipt);
                self.send_now(contact.0, app, carried, now, rng)?;
                return Ok(CoverSlot::Receipt);
            }
        }

        // NET-065: a link-fault report after a receipt, and at most one in a
        // run that makes no cover cell (REL-078, REL-107).
        if (makes_cover || !self.background_report) && self.send_report(makes_cover, now, rng)? {
            self.background_report |= !makes_cover;
            return Ok(CoverSlot::Report);
        }

        // NET-065: a transparency digest after a report (DIS-029).
        if let Some((contact, app)) = digest {
            if self.sends_now(&contact.0, rng) {
                let carried = self.next_carried(CoverSlot::Digest);
                self.send_now(contact.0, app, carried, now, rng)?;
                return Ok(CoverSlot::Digest);
            }
        }

        if !makes_cover {
            return Ok(CoverSlot::Nothing);
        }

        let is_ready = |slot: &&Slot| matches!(slot.circuit, Circuit::Ready(_));
        let ready_count = self.slots.iter().filter(is_ready).count();

        // REL-163, NET-060: each slot takes one of the ready circuits at
        // random. Thus the loops measure each chain of this client and not
        // the first one alone.
        let pick = if ready_count > 1 {
            usize::from(u16::from_be_bytes(random(rng)))
                .checked_rem(ready_count)
                .unwrap_or(0)
        } else {
            0
        };
        let Some(ready) = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| is_ready(slot))
            .map(|(index, _)| index)
            .nth(pick)
        else {
            return Ok(CoverSlot::Nothing);
        };

        let is_loop = random::<1, R>(rng) < [LOOP_SHARE];
        let corr_id = random(rng);
        let Some(Circuit::Ready(session)) = self.slots.get_mut(ready).map(|slot| &mut slot.circuit)
        else {
            return Ok(CoverSlot::Nothing);
        };
        if is_loop {
            let cell = session.cover_cell(Bucket::B0)?;
            self.send_cell(&cell)?;
            // REL-163: each loop counts for its chain.
            if let Some(chain) = self.slots.get(ready).and_then(|slot| slot.chain) {
                self.faults.loop_sent(&chain, now);
            }
            return Ok(CoverSlot::Loop);
        }

        session.queue_cover(corr_id)?;
        self.pump()?;
        Ok(CoverSlot::Cover)
    }

    /// One slot of the cover clock that carries an acknowledgment or
    /// nothing. The result says whether an `ACK` that was due took the
    /// slot. The caller holds a later retransmission of a record of the
    /// user, which comes after an acknowledgment and before each other
    /// item (`NET-065`, item 3).
    pub fn on_ack_slot<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        self.clock = now;
        // The scan starts behind the contact of the last `ACK`. A peer that
        // sends all the time thus takes no slot from a later contact.
        let last = self.acked_last;
        let after = |id: &&[u8; 32]| last.is_some_and(|last| **id > last);
        let contacts: Vec<[u8; 32]> = self
            .contacts
            .keys()
            .filter(after)
            .chain(self.contacts.keys().filter(|id| !after(id)))
            .copied()
            .collect();
        for contact in contacts {
            if self.serves(&contact) && self.acknowledge(&ContactId(contact), now, rng)? {
                self.acked_last = Some(contact);
                return Ok(true);
            }
        }

        let notify: Vec<[u8; 32]> = self
            .notify
            .keys()
            .chain(self.rendezvous.keys())
            .copied()
            .collect();
        for queue in notify {
            if self.slot_of(&queue).is_some() && self.acknowledge_notify(&queue, now, rng)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Sends again one record that a relay refused with `LIMIT` or `BUSY`.
    /// It is the flight of a handshake, or one record that the node made
    /// for a contact. The result says whether the call took the slot: a
    /// command left for a circuit. A record that a relay acknowledged
    /// meanwhile, and one that waits for a circuit, take no slot, and the
    /// next one that waits has it. A record goes `SEND_MAX_ATTEMPTS` times
    /// at most in a run, the first send included (`NET-219`), and the next
    /// run sends what the store still holds.
    fn resend_one<R: CryptoRng + ?Sized>(&mut self, now: u64, rng: &mut R) -> Result<bool, Error> {
        while let Some(id) = self.resends.pop_first() {
            let sent = self.resent.entry(id).or_insert(1);
            if *sent >= umbra_queue::params::SEND_MAX_ATTEMPTS {
                // NET-221: no run holds a hello for a later try.
                if let Some(hello) = self.hellos.get_mut(&id) {
                    hello.failed = Some(Reject::Limit);
                }
                continue;
            }

            *sent = sent.saturating_add(1);
            // Each command takes a handle, thus a handle that moved names
            // a command that left.
            let before = self.next_handle;
            if self.halves.contains_key(&id) {
                self.send_flight(id, rng)?;
            } else if self.contacts.contains_key(&id) {
                self.send_closing(id, now, rng)?;
                if self.next_handle == before {
                    self.send_guard_in_slot(id, now, rng)?;
                }
                if self.next_handle == before {
                    self.send_refused(id, now, rng)?;
                }
                // A second record that a relay refused takes a later slot.
                let waits = |held: &Contact| !held.refused.is_empty();
                if self.next_handle != before && self.contacts.get(&id).is_some_and(waits) {
                    self.resends.insert(id);
                }
            }

            if self.next_handle != before {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Sends again the oldest record that the node made for a contact and
    /// that a relay refused with `LIMIT` or `BUSY`. It goes from a slot of
    /// the cover clock alone (`NET-071`): a record that arrives sends none
    /// of them.
    fn send_refused<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get_mut(&contact) else {
            return Ok(());
        };
        if held.stale || !held.channel.can_send() {
            return Ok(());
        }
        let Some((app, carries)) = held.refused.pop_front() else {
            return Ok(());
        };

        let waiting = carries.map_or(Waiting::Other, Waiting::Carried);
        self.send_now(contact, &app, waiting, now, rng)
    }

    /// A relay acknowledged what the handshake on `queue` sent at `step`.
    /// It goes no more, and the store holds that. An acknowledgment of an
    /// earlier step changes nothing, and the result says so.
    fn flight_accepted(&mut self, queue: [u8; 32], step: u8) -> Result<bool, Error> {
        let Some(half) = self
            .halves
            .get_mut(&queue)
            .filter(|half| half.step() == Some(step) && !half.acked)
        else {
            return Ok(false);
        };

        half.acked = true;
        self.resends.remove(&queue);
        self.store_half(queue)?;
        Ok(true)
    }

    /// Takes the loop count and the forced replacements of this run. A
    /// new run continues them, because a circuit that a relay ended ends
    /// the run too, and a forced replacement counts across runs (`REL-172`).
    pub fn take_faults(&mut self) -> LinkFaults {
        let mut faults = core::mem::take(&mut self.faults);
        faults.run_ended();
        faults
    }

    /// The exit `relay` of a circuit of this run failed a task (Part 12
    /// `ATT-119`, Part 11 `GRP-197`): the chain of that circuit takes a
    /// link-fault report.
    pub fn report_relay(&mut self, relay: &[u8; 32]) {
        let chain = self
            .slots
            .iter()
            .filter_map(|slot| slot.chain)
            .find(|chain| chain.last() == Some(relay));
        if let Some(chain) = chain {
            let now = self.clock;
            self.faults.relay_failed(&chain, now);
        }
    }

    /// Sets the privacy mode of each circuit that this node builds from now
    /// on (Part 3 §3.9, `NET-028`).
    pub fn set_delay_class(&mut self, class: DelayClass) {
        self.delay_class = class;
    }

    /// Sets the privacy mode of the conversation of `contact`: each record
    /// to it goes on a circuit of that mode (Part 3 §3.9, `NET-028`).
    pub fn set_contact_class(&mut self, contact: &ContactId, class: DelayClass) {
        if class == self.delay_class {
            self.contact_classes.remove(&contact.0);
        } else {
            self.contact_classes.insert(contact.0, class);
        }
    }

    /// Sets the privacy mode of the chunk commands from now on (Part 12
    /// `ATT-167`).
    pub fn set_chunk_class(&mut self, class: DelayClass) {
        self.chunk_class = class;
    }

    /// The privacy mode of the conversation of `contact`.
    fn class_of(&self, contact: &[u8; 32]) -> DelayClass {
        self.contact_classes
            .get(contact)
            .copied()
            .unwrap_or(self.delay_class)
    }

    /// Continues the counts of an earlier run.
    pub fn set_faults(&mut self, faults: LinkFaults) {
        self.faults = faults;
    }

    /// The counts of this run.
    pub fn faults(&self) -> &LinkFaults {
        &self.faults
    }

    /// Builds a circuit to `relay` with no queue on it, for the probe of an
    /// isolation query (Part 10 `REL-109`).
    pub fn open_circuit<R: CryptoRng + ?Sized>(
        &mut self,
        relay: [u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        self.circuit_to(relay, rng)
    }

    /// Sends the loop cell of a probe of an isolation query on a ready
    /// circuit, and gives its chain and the tag that each hop reads (Part 10
    /// `REL-109` to `REL-111`). An authority runs it on a node whose one
    /// chain is the chain under query.
    pub fn probe(&mut self) -> Result<Probe, Error> {
        let ready = self
            .slots
            .iter()
            .position(|slot| slot.is_general() && slot.is_ready())
            .ok_or(Error::NoPath)?;
        let chain = self
            .slots
            .get(ready)
            .and_then(|slot| slot.chain)
            .ok_or(Error::NoPath)?;
        let Some(Circuit::Ready(session)) = self.slots.get_mut(ready).map(|slot| &mut slot.circuit)
        else {
            return Err(Error::NoPath);
        };

        let (cell, tags) = session.probe_cell(Bucket::B0)?;
        self.send_cell(&cell)?;
        Ok((chain, tags))
    }

    /// The loop count and the forced replacements, for a test that makes a
    /// report due.
    #[doc(hidden)]
    pub fn faults_mut(&mut self) -> &mut LinkFaults {
        &mut self.faults
    }

    /// Takes the removed links of the manifest that verified (`REL-185`).
    pub fn set_removed_links(&mut self, removed: Vec<LinkRemoval>) {
        self.removed_links = removed;
    }

    /// Takes a clock movement of the device at `now`: the device clock moved
    /// by more than `CLOCK_SKEW` against the monotonic source. Each timer of
    /// an `ACK` then runs from `now`, thus no `ACK` crosses a hole and no relay
    /// deletes a record on an interrupted duration (Part 1 `SCP-018` to
    /// `SCP-021`). The age of each skipped key of each contact starts again
    /// as well, thus no key goes before its record arrives (`CRY-098`).
    ///
    /// The times of the circuits do not start again: the runtime moves them
    /// with [`ClientNode::circuit_clock_moved`] (`NET-370`).
    pub fn clock_moved(&mut self, now: u64) {
        self.is_clock_moved = true;
        // A count that started at a later time would end at no check.
        for (since, _) in self.answered.values_mut() {
            *since = now;
        }

        // The store takes the new times with the next changes.
        for (id, contact) in &mut self.contacts {
            if contact.channel.clock_moved(now) {
                self.moved.insert(*id);
            }
        }
        for (queue, held) in self.notify.iter_mut().chain(&mut self.rendezvous) {
            if held.inbound.clock_moved(now) {
                self.moved.insert(*queue);
            }
        }

        // `rotate_due` stores each of these two at its restart.
        for half in self.halves.values_mut() {
            half.inbound.clock_moved(now);
        }
        for ending in self.ending.values_mut() {
            ending.inbound.clock_moved(now);
        }
    }

    /// Takes a difference of `step` seconds between the movement of the
    /// device clock and the movement of the monotonic source. Each time of
    /// a circuit moves by it, thus each circuit keeps the age that its
    /// relays count (`NET-370`). These are its age, the wait of its build,
    /// the wait of a replaced circuit, the delay of the rendezvous builds,
    /// and each back-off of a build or of a `SUB`. The runtime gives each
    /// difference before the tick, and not only a clock movement of Part 1
    /// §1.9.
    pub fn circuit_clock_moved(&mut self, step: i64) {
        let moved = |at: &mut u64| *at = at.saturating_add_signed(step);
        let slots = self
            .slots
            .iter_mut()
            .chain(self.spares.iter_mut().map(|spare| &mut spare.slot));
        for slot in slots {
            for at in slot.born.iter_mut().chain(slot.building_since.iter_mut()) {
                moved(at);
            }
        }
        for spare in &mut self.spares {
            moved(&mut spare.since);
        }
        for held in &mut self.retiring {
            moved(&mut held.until);
        }
        if let Some(at) = &mut self.rendezvous_at {
            moved(at);
        }

        let builds = self
            .rebuilds
            .values_mut()
            .chain(self.spare_tries.values_mut());
        for (_, at) in builds {
            moved(at);
        }
        // A time of zero names a `SUB` that is out, and no wait.
        for (_, at) in self.subs_again.values_mut().filter(|(_, at)| *at != 0) {
            moved(at);
            *at = (*at).max(1);
        }
    }

    /// Takes the chains of the circuits of the other nodes of this client:
    /// of the pairwise, group, and transfer nodes, each but this one. A new
    /// chain of this node puts their relays last where the relay set
    /// permits it (`NET-310`).
    pub fn set_other_chains(&mut self, chains: Vec<[[u8; 32]; HOPS]>) {
        self.other_chains = chains;
    }

    /// Takes whether the key set of the directory is provisional, which
    /// permits the bootstrap relaxation (`NET-340`, `NET-341`).
    pub fn set_bootstrap(&mut self, bootstrap: bool) {
        self.bootstrap = bootstrap;
    }

    /// Takes the report queues of the manifest that verified (`REL-168`).
    pub fn set_report_queues(&mut self, queues: Vec<([u8; QUEUE_ADDRESS_LEN], [u8; 32])>) {
        self.report_queues = queues;
    }

    /// Sends the oldest link-fault report that waits to the report queue
    /// of one authority at random, of those whose relay a ready circuit
    /// reaches (`REL-169`, `REL-181`). A report that waited `REPORT_WAIT`
    /// with no such circuit builds one in the foreground, once in each
    /// epoch, and goes when it is ready (`REL-182`). The slot then carries
    /// no cell of it. A client with no report queue drops each report.
    fn send_report<R: CryptoRng + ?Sized>(
        &mut self,
        makes_cover: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        let Some(report) = self.faults.due().copied() else {
            return Ok(false);
        };
        if self.report_queues.is_empty() {
            self.faults.sent();
            return Ok(false);
        }

        let all: Vec<QueueAddress> = self
            .report_queues
            .iter()
            .filter_map(|(address, _)| QueueAddress::parse(address).ok())
            .collect();
        let (ready, mut waiting): (Vec<QueueAddress>, Vec<QueueAddress>) = all
            .into_iter()
            .partition(|address| self.ready_slot_to(&address.relay_id, None).is_some());
        // A circuit builds to a relay of the set alone.
        waiting.retain(|address| self.key_of(&address.relay_id).is_some());
        let builds = ready.is_empty();
        let open = if builds {
            let epoch = now / crate::directory::EPOCH_SECONDS;
            let waited = self
                .faults
                .due_since()
                .is_some_and(|since| now.saturating_sub(since) >= REPORT_WAIT);
            if !makes_cover || !waited || self.report_build == Some(epoch) || waiting.is_empty() {
                return Ok(false);
            }

            self.report_build = Some(epoch);
            waiting
        } else {
            ready
        };

        let draw = u64::from_be_bytes(random(rng));
        let pick = draw.checked_rem(open.len() as u64).ok_or(Error::NoPath)?;
        let pick = usize::try_from(pick).map_err(|_| Error::Malformed)?;
        let to = open.get(pick).ok_or(Error::NoPath)?;
        let report_pk = self
            .report_queues
            .iter()
            .find(|(address, _)| {
                QueueAddress::parse(address).is_ok_and(|held| held.sender_id == to.sender_id)
            })
            .map(|(_, key)| *key)
            .ok_or(Error::NoPath)?;
        let sealed_report = report.seal(&report_pk, rng)?;
        let sealed = Outbound::new(to).seal_record_from(
            L6Kind::LinkFault,
            &sealed_report,
            random(rng),
            Bucket::B0,
        )?;

        // A report with no ready circuit waits in the held records, and
        // the circuit to its relay builds now (REL-182).
        self.send_sealed(sealed, Waiting::Other, rng)?;
        self.faults.sent();
        Ok(!builds)
    }

    /// Acknowledges the records of a contact that the runtime committed and
    /// that are older than `RECEIPT_MIN_DELAY` (`NET-050`). The result says
    /// whether an `ACK` left.
    pub fn acknowledge<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &ContactId,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        // The `ACK` goes to the session that serves the queue. During a
        // rotation the contact has two queues, and each one takes its own.
        let queues = self.queues_of(&contact.0);
        let mut served = false;
        for queue in queues {
            let Some(slot) = self.slot_of(&queue) else {
                continue;
            };

            served = true;
            self.current = slot;
            // A circuit that is not ready yet takes the ACK at a later slot.
            // It stops no other queue (NET-064).
            let Ok(session_pk) = self.session_pk() else {
                continue;
            };

            let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
            let channel = &mut held.channel;
            let Some((point, encoded)) =
                channel.acknowledge_on(&queue, &session_pk, random(rng), now)?
            else {
                continue;
            };

            // The cursor moves only when the `ACK` is in the queue. A cursor
            // that moved with no `ACK` would leave the records at the relay.
            self.queue_command(encoded, Waiting::Other)?;
            let held = self.contacts.get_mut(&contact.0).ok_or(Error::NoPath)?;
            held.channel.acknowledged_on(&queue, point);
            // WIR-117: the conversation shows a gap from this point on.
            if point.crosses_hole {
                self.gaps.push(*contact);
            }
            self.moved.insert(contact.0);
            self.pump()?;
            return Ok(true);
        }

        // NET-177: each queue that a rotation of this contact replaced
        // takes its `ACK` until its `DEL`.
        let replaced: Vec<[u8; 32]> = self
            .ending
            .iter()
            .filter(|(_, ending)| ending.reader == Some(contact.0))
            .map(|(queue, _)| *queue)
            .collect();
        for queue in replaced {
            let Some(slot) = self.slot_of(&queue) else {
                continue;
            };

            served = true;
            self.current = slot;
            let Ok(session_pk) = self.session_pk() else {
                continue;
            };
            let Some(ending) = self.ending.get_mut(&queue) else {
                continue;
            };

            let Some((point, encoded)) =
                ending.inbound.acknowledge(&session_pk, random(rng), now)?
            else {
                continue;
            };

            self.queue_command(encoded, Waiting::Other)?;
            let Some(ending) = self.ending.get_mut(&queue) else {
                continue;
            };
            ending.inbound.acknowledged(point);
            let state = ending_state(ending)?;
            if point.crosses_hole {
                self.gaps.push(*contact);
            }
            self.changes.push(StateChange::Invitation { queue, state });
            self.pump()?;
            return Ok(true);
        }

        if served {
            Ok(false)
        } else {
            Err(Error::NoPath)
        }
    }

    /// The `send_index` of each record of the user sealed since the last
    /// call, by the handle of its send.
    pub fn take_send_indices(&mut self) -> Vec<(u64, u16)> {
        core::mem::take(&mut self.sent_indices)
    }

    /// Each record of a contact that did not open since the last call, by
    /// its `send_index` (`WIR-254`).
    pub fn take_lost(&mut self) -> Vec<(ContactId, u16)> {
        core::mem::take(&mut self.lost)
    }

    /// Each contact whose queue this device acknowledged above a hole
    /// since the last call (`NET-103`, `WIR-117`).
    pub fn take_gaps(&mut self) -> Vec<ContactId> {
        core::mem::take(&mut self.gaps)
    }

    /// Acknowledges the digests of a notify queue under the floor of
    /// `NET-050`, as for a contact.
    fn acknowledge_notify<R: CryptoRng + ?Sized>(
        &mut self,
        queue: &[u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        self.current = self.slot_of(queue).ok_or(Error::NoPath)?;
        let Ok(session_pk) = self.session_pk() else {
            return Ok(false);
        };

        let held = match self.notify.get_mut(queue) {
            Some(held) => held,
            None => self.rendezvous.get_mut(queue).ok_or(Error::NoPath)?,
        };
        let Some((point, encoded)) = held.inbound.acknowledge(&session_pk, random(rng), now)?
        else {
            return Ok(false);
        };

        held.inbound.acknowledged(point);
        self.moved.insert(*queue);
        self.queue_command(encoded, Waiting::Other)?;
        self.pump()?;
        Ok(true)
    }

    /// Takes one capsule from the link.
    pub fn on_capsule<R: CryptoRng + ?Sized>(
        &mut self,
        bytes: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        self.clock = now;
        self.settle_del();
        let (kind, value, used) = capsule::parse(bytes)?;
        // WIR-002, WIR-223: a frame holds one capsule and no other byte.
        if used != bytes.len() {
            return Err(umbra_wire::Error::Malformed.into());
        }
        if !self.resuming {
            return self.on_relay_capsule(kind, value, now, rng);
        }

        // WIR-543: the relay names each circuit that ended while the
        // session was parked, before each cell. Such a circuit builds again
        // in its place, and the run goes on with each other one.
        if kind == capsule::CapsuleType::Session {
            if let Ok(SessionControl::Destroy { circ_id }) = SessionControl::parse(value) {
                self.build_again(circ_id, rng)?;
                return Ok(Vec::new());
            }
        }

        // WIR-547: the first other capsule of the relay confirms the resume.
        let mut events = self.resume_confirmed(now, rng)?;
        events.extend(self.on_relay_capsule(kind, value, now, rng)?);
        Ok(events)
    }

    /// A circuit that a resume kept ended at its relays while the session
    /// was parked. One that serves a queue builds again, to the relay of
    /// its queues. One that serves none ends, and a later record builds it.
    fn build_again<R: CryptoRng + ?Sized>(
        &mut self,
        circ_id: [u8; 16],
        rng: &mut R,
    ) -> Result<(), Error> {
        let of_circuit = |slot: &Slot| slot.circ_id() == Some(circ_id);
        let Some(index) = self.slots.iter().position(of_circuit) else {
            return Ok(());
        };
        let Some(slot) = self.slots.get_mut(index) else {
            return Ok(());
        };

        slot.circuit = Circuit::None;
        slot.born = None;
        if slot.queues.is_empty() {
            return Ok(());
        }

        if let Some(relay) = slot.chain.and_then(|chain| chain.last().copied()) {
            slot.exit = Some(relay);
        }
        self.current = index;
        self.build_current(rng)
    }

    /// Takes one parsed capsule of the relay: a session control, or a cell
    /// of a circuit.
    fn on_relay_capsule<R: CryptoRng + ?Sized>(
        &mut self,
        kind: capsule::CapsuleType,
        value: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        if kind == capsule::CapsuleType::Session {
            return Ok(self.on_control(value, now, rng));
        }

        let link = self.link.as_mut().ok_or(Error::NoPath)?;
        let Some(cell) = link.receive(value).map_err(|_| Error::Unverified)? else {
            return Ok(Vec::new());
        };

        // The cell borrows the link, thus a copy frees it. The onion layers
        // come off in that copy.
        let mut cell = cell.to_vec();

        // The `circ_id` of the cell names its circuit. A cell of no circuit
        // of this node drops.
        let circ_id = cell.get(..16);
        let of_cell = |slot: &Slot| slot.circ_id().as_ref().map(<[u8; 16]>::as_slice) == circ_id;
        let Some(index) = self.slots.iter().position(of_cell) else {
            return self.on_spare_cell(&mut cell, now, rng);
        };

        self.current = index;
        let circuit = core::mem::replace(&mut self.slot_mut()?.circuit, Circuit::None);
        match circuit {
            Circuit::None => Ok(Vec::new()),
            Circuit::Building { build, pending } => {
                let chain = self.slot()?.chain;
                let mut built = self.on_build_cell(*build, *pending, &cell, now, rng);
                if let Ok(events) = &mut built {
                    if events.contains(&ClientEvent::CircuitLost) {
                        // REL-171: a build that a hop failed is a forced
                        // replacement.
                        if let Some(chain) = chain {
                            self.faults.forced_replacement(&chain, now);
                        }
                        *events = self.build_lost(index);
                    }
                }
                built
            }
            Circuit::Ready(mut session) => {
                let received = session.receive_cell_in_place(&mut cell);
                self.slot_mut()?.circuit = Circuit::Ready(session);
                match received {
                    Ok(events) => self.on_events(events, now, rng),
                    // NET-115: a failed check ends the circuit.
                    Err(_) => {
                        if let Some(chain) = self.slot()?.chain {
                            self.faults.forced_replacement(&chain, now);
                        }
                        self.slot_mut()?.circuit = Circuit::None;
                        self.rebuild_last(index, now, rng);
                        Ok(alloc::vec![ClientEvent::CircuitLost])
                    }
                }
            }
        }
    }

    /// A ready circuit of slot `index` ended: a relay sent its `DESTROY`,
    /// or a cell failed its check. With no other circuit left the build
    /// starts again here, and [`ClientNode::has_circuit`] tells the runtime
    /// that the run lives on. Thus one relay that ends one circuit ends no
    /// run. A build that ends again inside its back-off starts no build
    /// (`NET-347`), and the run ends as before. Another circuit that still
    /// builds or serves leaves the build to [`ClientNode::rebuild_lost`].
    fn rebuild_last<R: CryptoRng + ?Sized>(&mut self, index: usize, now: u64, rng: &mut R) {
        let is_left = self
            .slots
            .iter()
            .any(|slot| !matches!(slot.circuit, Circuit::None));
        if is_left || self.range != Range::Queue || self.link.is_none() || self.resuming {
            return;
        }

        let Some(slot) = self.slots.get_mut(index) else {
            return;
        };
        let Some(relay) = slot.chain.and_then(|chain| chain.last().copied()) else {
            return;
        };
        if self.rebuilds.get(&relay).is_some_and(|(_, at)| now < *at) {
            return;
        }

        // The queues of the slot live at the relay where the chain ended,
        // thus the new chain ends there.
        if !slot.queues.is_empty() {
            slot.exit = Some(relay);
        }
        slot.born = None;
        slot.building_since = None;

        let current = self.current;
        self.current = index;
        let _ = self.build_current(rng);
        self.backs_off(relay, now);
        self.current = current;
    }

    /// A hop failed the build of the circuit of slot `index`. The build
    /// ends as one that ran past its time does ([`ClientNode::on_tick`]):
    /// the run ends only when no other circuit builds or serves. A queue
    /// address of a peer can name any relay of the set, thus one relay that
    /// fails each build must end no run. [`ClientNode::rebuild_lost`]
    /// builds the circuit again with its back-off (`NET-347`).
    fn build_lost(&mut self, index: usize) -> Vec<ClientEvent> {
        let is_left = self
            .slots
            .iter()
            .any(|slot| !matches!(slot.circuit, Circuit::None));
        if !is_left {
            return alloc::vec![ClientEvent::CircuitLost];
        }

        // A group node builds no circuit again, and the second replica
        // serves its commands (`GRP-390`).
        let exit = self.slots.get(index).and_then(|slot| slot.exit);
        match exit.filter(|_| self.range == Range::Group) {
            Some(relay) => self.release_held_groups(&relay),
            None => Vec::new(),
        }
    }

    /// Sends what waited for a circuit to the relay at the end of the
    /// current one: the handshake records, and the records of the user.
    /// The result holds the end of each group command that no circuit can
    /// reach.
    fn flush_to_exit<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let mut events = Vec::new();
        let exit = self.exit_of(self.current)?;
        let ready = self.current;
        let ready_class = self
            .slots
            .get(ready)
            .map_or(self.delay_class, |slot| slot.class);
        // NET-028: a handshake record and a link fetch go on a circuit of
        // the mode of the node. A circuit of another mode to the same relay
        // takes none of them, and they wait on for their own.
        if ready_class == self.delay_class {
            type Held = Vec<(Sealed, Waiting)>;
            let (due, held): (Held, Held) = core::mem::take(&mut self.held_records)
                .into_iter()
                .partition(|(sealed, _)| *sealed.relay_id() == exit);
            self.held_records = held;
            // An item that fails ends this call. Each item behind it waits
            // on, thus one fault drops no other command.
            let mut sent = Ok(());
            for (sealed, waiting) in due {
                if sent.is_ok() {
                    sent = self.send_sealed(sealed, waiting, rng);
                } else {
                    self.held_records.push((sealed, waiting));
                }
            }
            sent?;

            let (due, held): (Vec<LinkFetch>, Vec<LinkFetch>) =
                core::mem::take(&mut self.held_fetches)
                    .into_iter()
                    .partition(|fetch| fetch.relay == exit);
            self.held_fetches = held;
            let mut sent = Ok(());
            for fetch in due {
                if sent.is_ok() {
                    sent = self.fetch_link(fetch, rng);
                } else {
                    self.held_fetches.push(fetch);
                }
            }
            sent?;
        }

        // NET-292: the first ratchet record of an invitee goes behind its
        // flight 3, on a circuit of the mode of its conversation.
        let opening: Vec<[u8; 32]> = self
            .contacts
            .iter()
            .filter(|(_, held)| held.opens && *held.channel.outbound().relay_id() == exit)
            .map(|(id, _)| *id)
            .collect();
        // A record of one contact that does not go stops no other contact
        // and ends no run. It stays owed, and a later slot sends it.
        for contact in opening {
            let _ = self.send_opening(contact, now, rng);
        }

        let guards: Vec<[u8; 32]> = self
            .contacts
            .iter()
            .filter(|(_, held)| held.guard.owed && *held.channel.outbound().relay_id() == exit)
            .map(|(id, _)| *id)
            .collect();
        for contact in guards {
            let _ = self.send_guard(contact, now, rng);
        }

        let (due, held): (Vec<HeldChunk>, Vec<HeldChunk>) = core::mem::take(&mut self.held_chunks)
            .into_iter()
            .partition(|held| held.relay == exit && held.class == ready_class);
        self.held_chunks = held;
        let mut sent = Ok(());
        for held in due {
            if sent.is_err() {
                self.held_chunks.push(held);
                continue;
            }

            #[cfg(feature = "sockets-test")]
            self.chunk_releases.push(held.handle);

            sent = self.start_chunk(held, rng);
        }
        sent?;

        // GRP-187: one circuit takes one group queue, thus a second group
        // at this relay waits for a circuit of its own.
        let mut waits = Vec::new();
        let mut sent = Ok(());
        for held in core::mem::take(&mut self.held_groups) {
            let goes = sent.is_ok()
                && held.relay == exit
                && self.group_slot(&exit, &held.group_queue_id).is_some();
            if goes {
                sent = self.start_group(held, rng);
            } else {
                waits.push(held);
            }
        }

        self.held_groups = waits;
        sent?;
        let relays: BTreeSet<[u8; 32]> = self.held_groups.iter().map(|held| held.relay).collect();
        for relay in relays {
            if self.circuit_for_group(relay, rng).is_ok() {
                continue;
            }

            // A member names the relay of a group queue. One that no
            // circuit reaches fails its commands, and it ends no run.
            let (gone, kept): (Vec<HeldGroup>, Vec<HeldGroup>) =
                core::mem::take(&mut self.held_groups)
                    .into_iter()
                    .partition(|held| held.relay == relay);
            self.held_groups = kept;
            events.extend(gone.into_iter().map(|held| ClientEvent::Group {
                handle: held.handle,
                outcome: GroupOutcome::Unreachable,
            }));
        }

        // NET-022: one circuit takes at most `MAX_QUEUES_PER_SESSION`
        // watches, and the rest wait for a circuit of their own.
        let mut waits = Vec::new();
        let mut sent = Ok(());
        for held in core::mem::take(&mut self.held_watches) {
            let goes = sent.is_ok()
                && held.relay == exit
                && self.watch_slot(&exit, &held.notifier_id).is_some();
            if goes {
                sent = self.start_watch(held, rng);
            } else {
                waits.push(held);
            }
        }

        self.held_watches = waits;
        sent?;
        // A watch that waits has no caller. `retry_watches` builds again.
        if self.held_watches.iter().any(|held| held.relay == exit) {
            let _ = self.circuit_for_watch(exit, rng);
        }

        self.current = ready;
        let waiting: Vec<[u8; 32]> = self
            .contacts
            .iter()
            .filter(|(_, held)| {
                held.channel.can_send()
                    && !held.waiting_sends.is_empty()
                    && *held.channel.outbound().relay_id() == exit
            })
            .map(|(id, _)| *id)
            .collect();
        for contact in waiting {
            self.send_waiting(contact, now, rng)?;
        }

        Ok(events)
    }

    /// Sends each record that waits for a contact, in its order, when the
    /// chain of the ratchet is open. A record with no circuit to the relay
    /// of its queue goes back into the wait.
    fn send_waiting<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(held) = self.contacts.get_mut(&contact) else {
            return Ok(());
        };
        if !held.channel.can_send() {
            return Ok(());
        }

        // A record that cannot go stops no later one, and it ends no run:
        // each other record of the contact goes in its order. A record whose
        // seal or `SEND` failed waits again, in front of each record that
        // came since, and no record leaves the node with no event.
        let mut failed = VecDeque::new();
        let mut sent = false;
        let mut builds = Vec::new();
        for (app, user_handle) in core::mem::take(&mut held.waiting_sends) {
            let waiting = user_handle.map_or(Waiting::Other, Waiting::UserSend);
            match self.queue_send(contact, &app, waiting, now, rng) {
                Ok(Queued::Sent) => sent = true,
                Ok(Queued::Held(relay, class)) => builds.push((relay, class)),
                Ok(Queued::Kept) => {}
                Err(_) => failed.push_back((app, user_handle)),
            }
        }

        if let Some(held) = self.contacts.get_mut(&contact) {
            if !failed.is_empty() {
                failed.append(&mut held.waiting_sends);
                held.waiting_sends = failed;
                self.moved.insert(contact);
            }
        }

        // The `SEND` of each record waits on its circuit, and a later pump
        // sends what this one could not.
        builds.dedup();
        for (relay, class) in builds {
            let _ = self.circuit_in(relay, class, rng);
        }
        if sent {
            let _ = self.pump();
        }
        Ok(())
    }

    /// The guard ended a circuit of this client (`NET-322`): a relay of
    /// its chain lost a link, or aged it out. The node holds it no more,
    /// and the runtime builds again. Any other session control from a
    /// relay names nothing that a client does.
    fn on_control<R: CryptoRng + ?Sized>(
        &mut self,
        value: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Vec<ClientEvent> {
        let circ_id = match SessionControl::parse(value) {
            Ok(SessionControl::Destroy { circ_id }) => circ_id,
            // WIR-541: the relay parked the session.
            Ok(paused @ SessionControl::Paused { .. }) => {
                if let Some(link) = self.link.as_mut() {
                    let _ = link.on_paused(&paused);
                }
                return Vec::new();
            }
            _ => return Vec::new(),
        };

        // A spare that a relay ended builds again at a later tick, and a
        // replaced circuit that a relay ended first owes no `DESTROY`. Each
        // circuit of a slot serves on.
        if let Some(at) = self
            .spares
            .iter()
            .position(|spare| spare.slot.circ_id() == Some(circ_id))
        {
            let spare = self.spares.remove(at);
            if let Some(chain) = spare.slot.chain {
                self.faults.forced_replacement(&chain, self.clock);
            }
            self.spare_failed(spare.of, self.clock);
            return Vec::new();
        }

        if let Some(at) = self
            .retiring
            .iter()
            .position(|held| held.session.circ_id() == circ_id)
        {
            self.retiring.remove(at);
            return Vec::new();
        }

        let of_circuit = |slot: &Slot| slot.circ_id() == Some(circ_id);
        let Some(index) = self.slots.iter().position(of_circuit) else {
            return Vec::new();
        };
        let Some(slot) = self.slots.get_mut(index) else {
            return Vec::new();
        };

        let was_ready = slot.is_ready();
        slot.circuit = Circuit::None;
        // REL-171: a circuit that a relay ended is a forced replacement.
        if let Some(chain) = slot.chain {
            self.faults.forced_replacement(&chain, self.clock);
        }

        if was_ready {
            self.rebuild_last(index, now, rng);
        }
        alloc::vec![ClientEvent::CircuitLost]
    }

    /// Takes one cell of the build of the current circuit, and gives the
    /// events of its step.
    fn on_build_cell<R: CryptoRng + ?Sized>(
        &mut self,
        build: CircuitBuild,
        pending: Pending,
        cell: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        match self.on_build_step(build, pending, cell, rng)? {
            BuildStep::Lost => Ok(alloc::vec![ClientEvent::CircuitLost]),
            BuildStep::Extended => Ok(Vec::new()),
            BuildStep::Ready => self.circuit_ready(now, rng),
        }
    }

    /// Takes one cell of the build of the current circuit: the next
    /// `EXTEND` leaves, or the circuit holds its three hops.
    fn on_build_step<R: CryptoRng + ?Sized>(
        &mut self,
        mut build: CircuitBuild,
        pending: Pending,
        cell: &[u8],
        rng: &mut R,
    ) -> Result<BuildStep, Error> {
        let lost = Ok(BuildStep::Lost);
        let Ok((parsed, _)) = Cell::parse(cell) else {
            return lost;
        };

        let mut body = parsed.body.to_vec();
        if build.open(parsed.tag, &mut body).is_err() {
            return lost;
        }
        let Ok((CellCommand::Extended, reply)) = read_cell_body(&body) else {
            return lost;
        };

        let last = build.built().saturating_add(1) == HOPS;
        if !last {
            let Ok(ss_hop) = pending.finish(reply) else {
                return lost;
            };

            build.push(&ss_hop).map_err(|_| Error::NoPath)?;
            self.extend(build, rng)?;
            return Ok(BuildStep::Extended);
        }

        // NET-284: the session key of the circuit is the `er` of hop 3.
        let Ok((ss_hop, relay_session_pk)) = pending.finish_at_queue_relay(reply) else {
            return lost;
        };

        build.push(&ss_hop).map_err(|_| Error::NoPath)?;
        let circuit = build.finish().map_err(|_| Error::NoPath)?;
        let range = self.range;
        self.slot_mut()?.circuit = Circuit::Ready(Box::new(CircuitSession::new(
            circuit,
            relay_session_pk,
            range,
        )));
        Ok(BuildStep::Ready)
    }

    /// The current circuit holds its three hops. Its stored queues take
    /// their `SUB`, each queue that waited for room goes to it, and what
    /// waited for a circuit to its exit leaves.
    fn circuit_ready<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        self.subscribe_stored(now, rng)?;
        self.circuit_serves(now, rng)
    }

    /// The part of [`ClientNode::circuit_ready`] after the `SUB` commands
    /// of the stored queues.
    fn circuit_serves<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let ready = self.current;
        // Each queue that waited for room goes to a circuit of its kind. A
        // circuit of another mode takes none of them (`NET-028`), and the
        // build of `make_queue` serves them.
        let rendezvous = self.slot()?.rendezvous;
        let is_own_mode = self.slot()?.class == self.delay_class;
        let of_kind =
            |purpose: &Purpose| is_own_mode && matches!(purpose, Purpose::Rendezvous) == rendezvous;
        while self.slot()?.has_room() {
            let Some(at) = self
                .deferred
                .iter()
                .position(|(purpose, _)| of_kind(purpose))
            else {
                break;
            };
            let Some((purpose, user_handle)) = self.deferred.remove(at) else {
                break;
            };

            self.make_queue_here(purpose, user_handle, rng)?;
        }

        if self.deferred.iter().any(|(purpose, _)| of_kind(purpose)) {
            if rendezvous {
                self.add_rendezvous_circuit(rng)?;
            } else {
                self.add_circuit(None, rng)?;
            }
        }

        self.current = ready;
        let mut events = self.flush_to_exit(now, rng)?;

        // The runtime learns of the first circuit, which takes its commands.
        let is_first = !self
            .slots
            .iter()
            .enumerate()
            .any(|(index, slot)| index != ready && slot.is_ready());
        if is_first {
            events.push(ClientEvent::CircuitReady);
        }
        Ok(events)
    }

    /// Takes the events of one cell of the ready circuit of the current
    /// slot. A relay that gives `ANSWER_FAULTS_MAX` cells with a failed
    /// answer loses the circuit, as after a failed check (`NET-379`).
    fn on_events<R: CryptoRng + ?Sized>(
        &mut self,
        events: Vec<CircuitEvent>,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let arrival = self.current;
        let (mut out, answer_failed) = self.take_events(events, now, rng)?;

        if answer_failed && self.answer_fault_ends(arrival, now, rng) {
            out.push(ClientEvent::CircuitLost);
        }
        Ok(out)
    }

    /// Counts one cell with a failed answer for the circuit of slot
    /// `index`. The result is whether the circuit ended.
    fn answer_fault_ends<R: CryptoRng + ?Sized>(
        &mut self,
        index: usize,
        now: u64,
        rng: &mut R,
    ) -> bool {
        let Some(slot) = self.slots.get(index) else {
            return false;
        };
        let Some(circ_id) = slot.circ_id().filter(|_| slot.is_ready()) else {
            return false;
        };

        // A count of a circuit that ended leaves here.
        let slots = &self.slots;
        self.answer_faults
            .retain(|held, _| slots.iter().any(|slot| slot.circ_id() == Some(*held)));
        let count = self.answer_faults.entry(circ_id).or_insert(0);
        *count = count.saturating_add(1);
        if *count < ANSWER_FAULTS_MAX {
            return false;
        }

        self.answer_faults.remove(&circ_id);
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        slot.circuit = Circuit::None;
        if let Some(chain) = slot.chain {
            self.faults.forced_replacement(&chain, now);
        }
        self.rebuild_last(index, now, rng);
        true
    }

    /// Takes the events of one cell for the current slot. The second
    /// result is whether an answer of the relay failed.
    ///
    /// The relay at the end of the circuit controls each answer, and a
    /// peer or that relay controls each record. A fault of one of them
    /// drops that event and ends no run (`NET-378`): a run that ended here
    /// would let one relay end each run of the client. A fault of the store
    /// is a fault of this device, and it ends the call.
    fn take_events<R: CryptoRng + ?Sized>(
        &mut self,
        events: Vec<CircuitEvent>,
        now: u64,
        rng: &mut R,
    ) -> Result<(Vec<ClientEvent>, bool), Error> {
        let mut out = Vec::new();
        let mut local = Ok(());
        let mut answer_failed = false;
        let arrival = self.current;
        for event in events {
            // A reply to one event can go to a second circuit. The next
            // event belongs to the circuit of the cell again.
            self.current = arrival;
            // A fault of one record loses no event of an earlier record of
            // the cell, and the records after it still open. The relay at
            // the end of the circuit controls each answer.
            match event {
                CircuitEvent::Answered {
                    handle,
                    cmd,
                    payload,
                } => match self.on_answered(handle, cmd, payload, now, rng) {
                    Ok(events) => out.extend(events),
                    Err(Error::Storage) => local = Err(Error::Storage),
                    Err(_) => answer_failed = true,
                },
                CircuitEvent::Rejected { handle, reason } => {
                    match self.on_rejected(handle, reason, now) {
                        Ok(events) => out.extend(events),
                        Err(Error::Storage) => local = Err(Error::Storage),
                        Err(_) => answer_failed = true,
                    }
                }
                CircuitEvent::Message {
                    queue_id,
                    bucket,
                    payload,
                } => match self.on_message(queue_id, bucket, &payload, now, rng) {
                    Ok(events) => out.extend(events),
                    Err(Error::Storage) => local = Err(Error::Storage),
                    // A record that does not open drops, as a record of no
                    // queue of this node does.
                    Err(_) => {}
                },
                // A `GMSG` carries a `corr_id` of the relay, thus it names
                // no command of this session.
                CircuitEvent::Relay {
                    cmd,
                    queue_id,
                    payload,
                } => {
                    if cmd == Cmd::Group(GroupCmd::Gmsg) {
                        out.extend(group_record(queue_id, &payload));
                    }
                    // NTF-112: the `NID` follows the `NPK` that took the
                    // wait, under the identifier of the queue.
                    if cmd == Cmd::Nid {
                        if let Ok(notifier_id) = <[u8; 32]>::try_from(payload.as_slice()) {
                            out.push(ClientEvent::NotifierId {
                                recipient_id: queue_id,
                                notifier_id,
                            });
                        }
                    }

                    if cmd == Cmd::Nwake {
                        out.push(ClientEvent::Wake {
                            notifier_id: queue_id,
                            blob: payload,
                        });
                    }
                }
                CircuitEvent::LoopReturned => {
                    if let Some(chain) = self.slots.get(arrival).and_then(|slot| slot.chain) {
                        self.faults.loop_back(&chain, now);
                    }
                }
            }
        }

        self.pump()?;
        local?;
        Ok((out, answer_failed))
    }

    /// The relay answered the command of `handle` with `cmd`.
    fn on_answered<R: CryptoRng + ?Sized>(
        &mut self,
        handle: u64,
        cmd: Cmd,
        payload: Vec<u8>,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let mut out = Vec::new();
        match (self.waiting.remove(&handle), cmd) {
            // The relay controls each byte of the `IDS`. One that does not
            // parse, that names another session, or that names a queue this
            // node holds already makes no queue, as an answer of another
            // kind does (`WIR-497`).
            (Some(Waiting::Queue(keys)), Cmd::Ids) => match self.checked_ids(&keys, &payload) {
                Some(ids) => out.extend(self.take_ids(*keys, &ids, rng)?),
                None => out.extend(self.queue_not_made(*keys)),
            },
            // WIR-496: the QUOTA is the relay acknowledgment.
            (Some(Waiting::UserSend(user)), Cmd::Quota)
            | (
                Some(Waiting::Contact {
                    user: Some(user), ..
                }),
                Cmd::Quota,
            ) => {
                if let Ok(room) = <[u8; 4]>::try_from(payload.as_slice()) {
                    out.push(ClientEvent::Room {
                        handle: user,
                        remaining: u32::from_be_bytes(room),
                    });
                }

                out.push(ClientEvent::Accepted { handle: user });
            }
            // The relay holds a record of a handshake, thus it
            // goes no more (`WIR-496`).
            (Some(Waiting::Flight { queue, step }), Cmd::Quota) => {
                if self.flight_accepted(queue, step)? && step == STEP_OFFER {
                    out.extend(self.candidate_offered(&queue));
                }
            }
            (Some(Waiting::Hello(queue)), Cmd::Quota) => {
                self.resends.remove(&queue);
                let sent = self.hellos.remove(&queue);
                out.extend(sent.map(|hello| ClientEvent::HelloSent {
                    handle: hello.handle,
                }));
            }
            (Some(Waiting::LastFlight(contact)), Cmd::Quota) => {
                if let Some(held) = self.contacts.get_mut(&contact) {
                    held.flight = Vec::new();
                    self.moved.insert(contact);
                }
                // The first ratchet record goes behind the flight
                // that the relay took.
                self.send_opening(contact, now, rng)?;
            }
            (Some(Waiting::Opening { contact, late }), Cmd::Quota) => {
                // NET-292: a record that left before a relay took flight 3
                // can open no chain, and one more goes behind that flight.
                let taken = self
                    .contacts
                    .get(&contact)
                    .is_some_and(|held| held.flight.is_empty());
                if late {
                    if let Some(held) = self.contacts.get_mut(&contact) {
                        held.opens = false;
                        self.moved.insert(contact);
                    }
                } else if taken {
                    self.send_opening(contact, now, rng)?;
                }

                self.send_guard(contact, now, rng)?;
            }
            // The relay holds the guard of this counter. A newer
            // guard still owes its record.
            (Some(Waiting::Guard { contact, seq }), Cmd::Quota) => {
                if let Some(held) = self.contacts.get_mut(&contact) {
                    if held.guard.seq == seq {
                        held.guard.owed = false;
                        self.moved.insert(contact);
                    }
                }
            }
            // NET-054: the relay holds the batch of receipts or
            // the digest, and the caller erases it now.
            (Some(Waiting::Node { carries, .. }), Cmd::Quota) => {
                out.extend(carries.map(|(slot, serial)| ClientEvent::Carried { slot, serial }));
            }
            // WIR-497: an answer of another kind to a `NEW` makes
            // no queue. The place on the circuit is free again, and
            // the caller learns the end of its call.
            (Some(Waiting::Queue(keys)), _) => out.extend(self.queue_not_made(*keys)),
            // NTF-112: the `NPK` comes first. The `NID` after it
            // names no command that waits, and it drops.
            (Some(Waiting::Notify(recipient_id)), Cmd::Npk) => {
                out.push(ClientEvent::NotifyKey {
                    recipient_id,
                    relay_ntf_pk: payload,
                });
            }
            // The caller of a link waits for one event. An answer that
            // gives no link ends that call, as a refusal of the relay does.
            (Some(Waiting::Link(queue)), Cmd::Ilink) => {
                let half = self.halves.get(&queue);
                let caller = half.and_then(|half| half.link.as_ref().map(|link| link.handle));
                match (self.on_link(queue, &payload, rng), caller) {
                    (Ok(events), _) => out.extend(events),
                    (Err(fault), Some(handle)) if fault != Error::Storage => {
                        out.push(ClientEvent::Rejected {
                            handle,
                            reason: Reject::Rejected,
                        });
                    }
                    (Err(fault), _) => return Err(fault),
                }
            }
            (Some(Waiting::Blob(wait)), Cmd::Iblob) => {
                let handle = wait.handle;
                match self.on_blob(*wait, &payload, rng) {
                    Ok(events) => out.extend(events),
                    Err(Error::Storage) => return Err(Error::Storage),
                    Err(_) => out.push(ClientEvent::InvitationGone { handle }),
                }
            }
            (Some(Waiting::Chunk(wait)), Cmd::Attachment(byte)) => {
                out.push(ClientEvent::Chunk {
                    handle: wait.handle,
                    outcome: chunk_outcome(wait.expect, byte, payload),
                });
            }
            (Some(Waiting::Group(wait)), Cmd::Group(byte)) => {
                out.extend(self.on_group_answer(*wait, byte, &payload)?);
            }
            _ => {}
        }

        Ok(out)
    }

    /// The relay refused the command of `handle` with `reason`.
    fn on_rejected(
        &mut self,
        handle: u64,
        reason: Reject,
        now: u64,
    ) -> Result<Vec<ClientEvent>, Error> {
        let mut out = Vec::new();
        let user = match self.waiting.remove(&handle) {
            Some(Waiting::Queue(keys)) => {
                if let Some(slot) = self.slots.get_mut(keys.slot) {
                    slot.reserved = slot.reserved.saturating_sub(1);
                }
                // ABU-048: a relay under load asks for a
                // credential, and a paid `NEW` asks no more.
                if reason == Reject::Admission && !keys.paid {
                    out.push(ClientEvent::AdmissionAsked {
                        handle: keys.handle,
                    });
                    self.admitting.insert(keys.handle, keys);
                    return Ok(out);
                }

                // A rotation that the relay refused runs again
                // at a later check.
                if let Purpose::Rotate { contact, .. } = keys.purpose {
                    self.rotating.remove(&contact);
                    return Ok(out);
                }

                // A renewal whose queue the relay refused runs
                // again at a later check, or at the next bundle
                // of the peer (`NET-326`, `NET-327`).
                if let Purpose::Renew { contact } | Purpose::RenewAccept { contact, .. } =
                    keys.purpose
                {
                    self.renewal_ended(&contact);
                    return Ok(out);
                }

                keys.handle
            }
            // NET-217, NET-218: a flight goes again after a
            // `LIMIT` or a `BUSY`, in a slot of the cover clock
            // (`NET-071`). A queue that the relay does not hold
            // takes no flight. The handshake waits for its end
            // at `INVITE_TTL`, and the channel that a renewal
            // offers on is dead (`NET-182`).
            Some(Waiting::Flight { queue, step }) => {
                let half = self.halves.get(&queue);
                if half.and_then(Half::step) != Some(step) {
                    return Ok(out);
                }

                if matches!(reason, Reject::Rejected | Reject::Version) {
                    let offers = half.and_then(|half| half.renews);
                    if let Some(contact) = offers.filter(|_| step == STEP_OFFER) {
                        out.push(ClientEvent::ChannelDead {
                            contact: ContactId(contact),
                        });
                    }

                    // NET-384: no flight 2 comes to an answer whose bundle
                    // names a queue that is gone. The answer ends, and the
                    // newer bundle that waits takes its turn.
                    if offers.is_some() && step == FLIGHT_1 {
                        if let Some(half) = self.halves.remove(&queue) {
                            let Half {
                                renews,
                                inbound,
                                inbound_relay,
                                ..
                            } = half;
                            self.end_handshake(queue, renews, inbound, inbound_relay)?;
                        }
                        return Ok(out);
                    }

                    // The same bytes go no more (`WIR-324`). A
                    // new address of the peer sends the bundle
                    // of a renewal again (`NET-330`).
                    if let Some(half) = self.halves.get_mut(&queue) {
                        half.acked = true;
                    }
                    self.store_half(queue)?;
                    if step == STEP_OFFER {
                        out.extend(self.candidate_offered(&queue));
                    }
                } else {
                    self.resends.insert(queue);
                }
                return Ok(out);
            }
            // NET-217, NET-218: a hello goes again as a flight does. The
            // next tick tells the caller of one that goes no more.
            Some(Waiting::Hello(queue)) => {
                if matches!(reason, Reject::Rejected | Reject::Version) {
                    if let Some(hello) = self.hellos.get_mut(&queue) {
                        hello.failed = Some(reason);
                    }
                } else {
                    self.resends.insert(queue);
                }
                return Ok(out);
            }
            Some(Waiting::LastFlight(contact) | Waiting::Opening { contact, .. }) => {
                if matches!(reason, Reject::Rejected | Reject::Version) {
                    // The queue of the peer is gone. The address
                    // of this device goes to its next queue
                    // under `NET-191`, and that record opens the
                    // chain of the peer.
                    if let Some(held) = self.contacts.get_mut(&contact) {
                        held.flight = Vec::new();
                        held.opens = false;
                        self.moved.insert(contact);
                    }
                    if reason == Reject::Rejected {
                        out.push(ClientEvent::ChannelDead {
                            contact: ContactId(contact),
                        });
                    }
                } else {
                    self.resends.insert(contact);
                }
                return Ok(out);
            }
            Some(Waiting::Guard { contact, .. }) => {
                if matches!(reason, Reject::Rejected | Reject::Version) {
                    // NET-217: the record goes no more to this
                    // queue. The next address of the peer
                    // takes it.
                    if let Some(held) = self.contacts.get_mut(&contact) {
                        held.guard_refused = true;
                    }
                    if reason == Reject::Rejected {
                        out.push(ClientEvent::ChannelDead {
                            contact: ContactId(contact),
                        });
                    }
                } else {
                    self.resends.insert(contact);
                }
                return Ok(out);
            }
            Some(Waiting::Node {
                contact,
                app,
                carries,
            }) => {
                if matches!(reason, Reject::Rejected | Reject::Version) {
                    // NET-217: the record goes no more.
                    if reason == Reject::Rejected {
                        out.push(ClientEvent::ChannelDead {
                            contact: ContactId(contact),
                        });
                    }
                    out.extend(carries.map(|(slot, serial)| ClientEvent::Carried { slot, serial }));
                } else if let Some(held) = self.contacts.get_mut(&contact) {
                    // NET-071: it goes again in a slot of the
                    // cover clock, and at no record that arrives.
                    held.refused.push_back((app, carries));
                    self.resends.insert(contact);
                }
                return Ok(out);
            }
            Some(Waiting::UserSend(user)) => user,
            Some(Waiting::Subscribe(queue)) => {
                match reason {
                    Reject::Rejected => self.queue_lost(queue),
                    // A `SUB` takes no admission and one version. A relay
                    // that answers so holds no subscription either, thus
                    // the `SUB` goes again under the same bound.
                    Reject::Limit | Reject::Busy | Reject::Admission | Reject::Version => {
                        self.subscribe_later(queue, now);
                    }
                }
                return Ok(out);
            }
            // NET-182: a `REJECTED` for a `SEND` under the
            // newest address of a contact makes the channel dead.
            Some(Waiting::Contact { contact, user }) => {
                if reason == Reject::Rejected {
                    out.push(ClientEvent::ChannelDead {
                        contact: ContactId(contact),
                    });
                }
                match user {
                    Some(user) => user,
                    None => return Ok(out),
                }
            }
            Some(Waiting::Link(queue)) => {
                let setup = self.halves.get(&queue).and_then(|half| half.link.as_ref());
                setup.map_or(handle, |link| link.handle)
            }
            // WIR-317 gives one reason for each cause, and each
            // cause means that this party gets no blob.
            Some(Waiting::Blob(wait)) => {
                out.push(ClientEvent::InvitationGone {
                    handle: wait.handle,
                });
                return Ok(out);
            }
            Some(Waiting::Chunk(wait)) => {
                out.push(ClientEvent::Chunk {
                    handle: wait.handle,
                    outcome: ChunkOutcome::Refused(reason),
                });
                return Ok(out);
            }
            Some(Waiting::Group(wait)) => {
                if wait.creates {
                    self.free_reserved();
                }
                out.push(ClientEvent::Group {
                    handle: wait.handle,
                    outcome: GroupOutcome::Refused(reason),
                });
                return Ok(out);
            }
            _ => handle,
        };

        out.push(ClientEvent::Rejected {
            handle: user,
            reason,
        });
        Ok(out)
    }

    /// Frees one reserved place of the circuit whose cell this call reads.
    fn free_reserved(&mut self) {
        if let Some(slot) = self.slots.get_mut(self.current) {
            slot.reserved = slot.reserved.saturating_sub(1);
        }
    }

    /// The relay answered a `GNEW` or a `GPOST`.
    fn on_group_answer(
        &mut self,
        wait: GroupWait,
        byte: GroupCmd,
        payload: &[u8],
    ) -> Result<Vec<ClientEvent>, Error> {
        // Each answer to a `GNEW` frees the place that it reserved on its
        // circuit, also one that makes no queue.
        if wait.creates {
            self.free_reserved();
        }

        let outcome = match (wait.creates, byte) {
            (true, GroupCmd::Gids) => {
                let group_queue_id: [u8; 32] = payload.try_into().map_err(|_| Error::Malformed)?;
                // The circuit that carried the `GNEW` serves this queue.
                if let Some(slot) = self.slots.get_mut(self.current) {
                    slot.queues.insert(group_queue_id);
                }
                GroupOutcome::Created(group_queue_id)
            }
            (false, GroupCmd::Gseq) => GroupOutcome::Posted(GseqPayload::parse(payload)?.seq),
            // WIR-494: an answer of another kind belongs to no command.
            _ => return Ok(Vec::new()),
        };

        Ok(alloc::vec![ClientEvent::Group {
            handle: wait.handle,
            outcome,
        }])
    }

    /// The `IDS` of a `NEW`, when this node can take its queue.
    fn checked_ids(&self, keys: &QueueKeys, payload: &[u8]) -> Option<IdsPayload> {
        let ids = IdsPayload::parse(payload).ok()?;
        // NET-288: the `IDS` comes on the circuit that carried the `NEW`.
        // That can be a replaced circuit, and the slot holds its spare.
        if ids.relay_session_pk != keys.session_pk {
            return None;
        }

        // The identifier of a queue names a contact, a handshake, and each
        // other queue end. A relay that gives one a second time would put
        // the new queue in the place of the first one. Such a relay holds no
        // queue of this `NEW` that an honest `DEL` could name.
        let queue = &ids.recipient_id;
        let is_held = self.contacts.contains_key(queue)
            || self.bare.contains_key(queue)
            || self.halves.contains_key(queue)
            || self.notify.contains_key(queue)
            || self.rendezvous.contains_key(queue)
            || self.ending.contains_key(queue)
            || self.contact_of(queue).is_some();
        (!is_held).then_some(ids)
    }

    /// A `NEW` made no queue. The place on its circuit is free again, and
    /// the caller learns the end of its call.
    fn queue_not_made(&mut self, keys: QueueKeys) -> Vec<ClientEvent> {
        if let Some(slot) = self.slots.get_mut(keys.slot) {
            slot.reserved = slot.reserved.saturating_sub(1);
        }

        match keys.purpose {
            Purpose::Rotate { contact, .. } => {
                self.rotating.remove(&contact);
                Vec::new()
            }
            Purpose::Renew { contact } | Purpose::RenewAccept { contact, .. } => {
                self.renewal_ended(&contact);
                Vec::new()
            }
            _ => alloc::vec![ClientEvent::Rejected {
                handle: keys.handle,
                reason: Reject::Rejected,
            }],
        }
    }

    /// Takes the `IDS` of a `NEW`. A step of this device that fails after
    /// the relay made the queue ends the purpose of the queue, and it ends
    /// no run (`NET-378`). Thus no rotation and no renewal waits for the
    /// whole run, and a caller that waits takes a rejection.
    fn take_ids<R: CryptoRng + ?Sized>(
        &mut self,
        keys: QueueKeys,
        ids: &IdsPayload,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let handle = keys.handle;
        let slot = keys.slot;
        let purpose = keys.purpose.ending();
        let is_rendezvous = matches!(keys.purpose, Purpose::Rendezvous);
        // The receiving end of the queue, for the `DEL` of a queue that no
        // part of the node took.
        let spare = Inbound::new(
            ids.recipient_id,
            ids.sender_id,
            keys.qr_auth.clone(),
            &keys.queue_secret,
            0,
        );
        let fault = match self.on_ids(keys, ids, rng) {
            Ok(events) => return Ok(events),
            Err(fault) => fault,
        };

        // A queue end that the node holds has its own path from here: its
        // flight goes again at a later slot.
        let queue = &ids.recipient_id;
        let is_held = self.halves.contains_key(queue)
            || self.notify.contains_key(queue)
            || self.rendezvous.contains_key(queue)
            || self.contact_of(queue).is_some();
        if fault == Error::Storage || is_held {
            return Err(fault);
        }

        // The relay holds the queue, and no part of the node does. Without
        // a `DEL` it stays there until `QUEUE_IDLE_TTL`.
        if !self.ending.contains_key(queue) {
            if let Ok(relay) = self.exit_of(slot) {
                let _ = self.owe_del(spare, relay, is_rendezvous, self.clock, 0);
            }
        }
        Ok(self.queue_ended(handle, &purpose, Reject::Rejected))
    }

    /// The relay made a queue. The client subscribes to it, and then it
    /// issues the invitation or sends flight 1.
    fn on_ids<R: CryptoRng + ?Sized>(
        &mut self,
        keys: QueueKeys,
        ids: &IdsPayload,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        // The `SUB` and each later command go on the circuit of the slot.
        let session_pk = self.session_pk()?;

        // The session of the circuit serves the queue from its `NEW`.
        if let Some(slot) = self.slots.get_mut(keys.slot) {
            slot.reserved = slot.reserved.saturating_sub(1);
            slot.queues.insert(ids.recipient_id);
        }

        // The queue lives at the end of the chain that carried its `NEW`.
        let queue_relay = self.exit_of(keys.slot)?;
        let own_address = || QueueAddress {
            relay_id: queue_relay,
            sender_id: ids.sender_id,
            qs_auth_sk: keys.qs_auth.duplicate(),
            qe: keys.queue_secret.duplicate(),
        };
        let inbound = Inbound::new(
            ids.recipient_id,
            ids.sender_id,
            keys.qr_auth,
            &keys.queue_secret,
            0,
        );
        let subscribe = inbound.subscribe(&session_pk, random(rng))?;
        self.queue_command(subscribe, Waiting::Subscribe(ids.recipient_id))?;

        if matches!(keys.purpose, Purpose::Notify) {
            let mut address = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
            own_address().encode(&mut address)?;
            let held = NotifyQueue {
                inbound,
                relay: queue_relay,
            };
            self.changes.push(StateChange::NotifyQueue {
                queue: ids.recipient_id,
                state: notify_state(&held)?,
            });
            self.notify.insert(ids.recipient_id, held);
            return Ok(alloc::vec![ClientEvent::NotifyQueue {
                handle: keys.handle,
                recipient_id: ids.recipient_id,
                address,
            }]);
        }

        if matches!(keys.purpose, Purpose::Rendezvous | Purpose::Report) {
            let mut address = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
            own_address().encode(&mut address)?;
            let held = NotifyQueue {
                inbound,
                relay: queue_relay,
            };
            self.changes.push(StateChange::RendezvousQueue {
                queue: ids.recipient_id,
                state: notify_state(&held)?,
            });
            self.rendezvous.insert(ids.recipient_id, held);
            if matches!(keys.purpose, Purpose::Report) {
                self.reports.insert(ids.recipient_id);
                return Ok(alloc::vec![ClientEvent::ReportQueue {
                    handle: keys.handle,
                    recipient_id: ids.recipient_id,
                    address,
                }]);
            }

            return Ok(alloc::vec![ClientEvent::RendezvousQueue {
                handle: keys.handle,
                recipient_id: ids.recipient_id,
                address,
            }]);
        }

        if let Purpose::Rotate { contact, now } = keys.purpose {
            self.rotating.remove(&contact);
            let mut address = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
            own_address().encode(&mut address)?;
            return self.on_rotated(contact, inbound, queue_relay, &address, now, rng);
        }

        // A renewal keeps the pairwise identity of the contact, thus the
        // static key that the peer holds (Part 3 §3.2.6).
        let (salt, renews) = match &keys.purpose {
            Purpose::Renew { contact } | Purpose::RenewAccept { contact, .. } => {
                let salt = self
                    .contacts
                    .get(contact)
                    .map(|held| held.salt)
                    .or_else(|| self.bare.get(contact).map(|held| held.salt));
                let Some(salt) = salt else {
                    // The contact left while the relay made the queue.
                    self.renewing.remove(contact);
                    self.owe_del(inbound, queue_relay, false, self.clock, 0)?;
                    return Ok(Vec::new());
                };

                (salt, Some(*contact))
            }
            _ => (keys.salt, None),
        };
        let identity = self.root.pairwise_identity(&salt);

        let mut out = Vec::new();
        let mut opening = Vec::new();
        let mut link = None;
        let mut resend = Vec::new();
        let device = matches!(
            keys.purpose,
            Purpose::DeviceInvite | Purpose::Accept { device: true, .. }
        );
        let hello = matches!(keys.purpose, Purpose::Hello { .. });
        let (setup, outbound, peer_static, issued) = match keys.purpose {
            Purpose::InviteLink => {
                let (inviter, bundle) = Inviter::issue(&identity, own_address(), rng)?;
                let reserve = inbound.reserve_link(&session_pk, random(rng))?;
                self.queue_command(reserve, Waiting::Link(ids.recipient_id))?;
                link = Some(LinkSetup {
                    handle: keys.handle,
                    fragment: None,
                });
                (Setup::Inviting(Box::new(inviter)), None, [0u8; 32], bundle)
            }
            Purpose::Invite | Purpose::DeviceInvite => {
                let (inviter, bundle) = Inviter::issue(&identity, own_address(), rng)?;
                out.push(ClientEvent::Invitation {
                    handle: keys.handle,
                    bundle: bundle.clone(),
                });
                (Setup::Inviting(Box::new(inviter)), None, [0u8; 32], bundle)
            }
            // DIS-086: a fresh invitation in a hello, whose flight 1 comes
            // from the addressee.
            Purpose::Hello {
                entry_pk,
                rendezvous,
                profile,
                epoch,
                token,
            } => {
                let (inviter, bundle) = Inviter::issue(&identity, own_address(), rng)?;
                let mut seal = || -> Result<Vec<u8>, Error> {
                    // DIS-132: a cross-relay token, or a proof of work.
                    let mut encoded = [0u8; crate::abuse::pow::SOLUTION_LEN];
                    let admission = match &token {
                        Some(token) => Admission {
                            kind: umbra_wire::admission::AdmissionKind::Token,
                            body: token,
                        },
                        None => {
                            let solution = crate::abuse::pow::solve_hello(&entry_pk, epoch, rng)?;
                            solution.encode(&mut encoded)?;
                            Admission {
                                kind: umbra_wire::admission::AdmissionKind::Pow,
                                body: &encoded,
                            }
                        }
                    };
                    let body = crate::discovery::hello::HelloBody {
                        bundle: Bundle::parse(&bundle)?,
                        profile: &profile,
                        admission,
                    };
                    crate::discovery::hello::seal(&entry_pk, &body, rng)
                };

                // The key of the entry came from a directory. One that
                // seals no hello ends this call and no run: the queue made
                // for it owes its `DEL`.
                let Ok(envelope) = seal() else {
                    self.owe_del(inbound, queue_relay, false, self.clock, 0)?;
                    out.push(ClientEvent::Rejected {
                        handle: keys.handle,
                        reason: Reject::Rejected,
                    });
                    return Ok(out);
                };

                // The hello leaves with the half below.
                self.hellos.insert(
                    ids.recipient_id,
                    HelloSend {
                        handle: keys.handle,
                        rendezvous,
                        envelope,
                        failed: None,
                    },
                );
                (Setup::Inviting(Box::new(inviter)), None, [0u8; 32], bundle)
            }
            // The notify queue, the rendezvous queue, and the rotation took
            // their paths above.
            Purpose::Notify | Purpose::Rendezvous | Purpose::Report | Purpose::Rotate { .. } => {
                return Err(Error::Malformed)
            }
            // NET-326: the bundle goes to the queue of the peer.
            Purpose::Renew { .. } => {
                let (inviter, bundle) = Inviter::issue(&identity, own_address(), rng)?;
                (Setup::Inviting(Box::new(inviter)), None, [0u8; 32], bundle)
            }
            Purpose::RenewAccept { bundle, contact } => {
                self.count_answer(contact);
                opening = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
                own_address().encode(&mut opening)?;
                // The bundle came from the peer. One that gives no flight 1
                // ends this answer and no run. The queue made for it owes
                // its `DEL`, and a later bundle takes a new one.
                let accepted = Bundle::parse(&bundle)
                    .map(|parsed| parsed.responder_static_x25519)
                    .and_then(|peer_static| {
                        Invitee::accept(&bundle, &own_address(), rng)
                            .map(|accepted| (peer_static, accepted))
                    });
                // NET-355: the bundle that the user accepted leaves the
                // contact here. Its handshake holds it from now on, or it
                // gives no flight 1.
                if let Some(held) = renews.and_then(|contact| self.contacts.get_mut(&contact)) {
                    if held
                        .kept
                        .as_ref()
                        .is_some_and(|kept| kept.accepted && kept.bundle == bundle)
                    {
                        held.kept = None;
                        self.moved.extend(renews);
                    }
                }

                let Ok((peer_static, (invitee, flight1, to))) = accepted else {
                    if let Some(contact) = renews {
                        self.renewal_ended(&contact);
                    }
                    self.owe_del(inbound, queue_relay, false, self.clock, 0)?;
                    return Ok(Vec::new());
                };

                resend = flight1;
                let outbound = Outbound::new(&to);
                (
                    Setup::Accepting(Box::new(invitee)),
                    Some(outbound),
                    peer_static,
                    Vec::new(),
                )
            }
            Purpose::Accept { bundle, lock, .. } => {
                opening = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
                own_address().encode(&mut opening)?;
                // The bundle came from another party, and
                // [`Invitee::check`] tested its length alone. One that
                // gives no flight 1 ends this invitation and no run. Such a
                // bundle holds a key of low order, a key that does not
                // parse, or a version that this build does not serve. The
                // queue made for it owes its `DEL`, and the user learns
                // that the invitation is of no use.
                let accepted = Bundle::parse(&bundle)
                    .map(|parsed| parsed.responder_static_x25519)
                    .and_then(|peer_static| {
                        Invitee::accept(&bundle, &own_address(), rng)
                            .map(|accepted| (peer_static, accepted))
                    });
                let Ok((peer_static, (invitee, flight1, to))) = accepted else {
                    self.owe_del(inbound, queue_relay, false, self.clock, 0)?;
                    out.push(ClientEvent::InvitationGone {
                        handle: keys.handle,
                    });
                    return Ok(out);
                };

                resend = flight1;
                let outbound = match lock {
                    Some(lock) => Outbound::locked(&to, StaticSecret::from(*lock.expose())),
                    None => Outbound::new(&to),
                };
                (
                    Setup::Accepting(Box::new(invitee)),
                    Some(outbound),
                    peer_static,
                    Vec::new(),
                )
            }
        };

        let half = Half {
            salt,
            identity,
            inbound,
            setup,
            outbound,
            peer_static,
            bundle: Zeroizing::new(issued),
            opening: Zeroizing::new(opening),
            link,
            inbound_relay: queue_relay,
            renews,
            device,
            hello,
            resend,
            acked: false,
            since: self.clock,
        };

        // An invitation with a link waits for the store of its blob.
        if half.link.is_none() {
            self.invitation_changed(ids.recipient_id, &half)?;
        }
        self.halves.insert(ids.recipient_id, half);

        // Flight 1 of an invitee goes to the queue of the inviter. NET-326:
        // the bundle of a renewal goes to the queue of the peer, under the
        // queue end-to-end layer alone. The store holds each of them with
        // the half, and it goes again until a relay acknowledged it. The
        // half is made, thus a send that fails here loses no event of it.
        if self.send_flight(ids.recipient_id, rng).is_err() {
            self.resends.insert(ids.recipient_id);
        }
        Ok(out)
    }

    /// Takes one `MSG` of the queue `queue_id`: a report, a hello, a
    /// digest, a record of a contact, or a record of a handshake.
    fn on_message<R: CryptoRng + ?Sized>(
        &mut self,
        queue_id: [u8; 32],
        bucket: Bucket,
        payload: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        if self.reports.contains(&queue_id) {
            let held = self.rendezvous.get_mut(&queue_id).ok_or(Error::NoPath)?;
            self.moved.insert(queue_id);
            // WIR-536: a report queue carries link-fault reports alone.
            if let Opened::Record {
                kind: L6Kind::LinkFault,
                inner,
                ..
            } = held.inbound.open(payload, bucket, now)?
            {
                return Ok(alloc::vec![ClientEvent::LinkFault {
                    queue: queue_id,
                    sealed: inner,
                }]);
            }

            return Ok(Vec::new());
        }

        if let Some(held) = self.rendezvous.get_mut(&queue_id) {
            self.moved.insert(queue_id);
            // WIR-534: a rendezvous queue carries hellos alone.
            if let Opened::Record {
                kind: L6Kind::Hello,
                inner,
                ..
            } = held.inbound.open(payload, bucket, now)?
            {
                return Ok(alloc::vec![ClientEvent::Hello {
                    queue: queue_id,
                    envelope: inner,
                }]);
            }

            return Ok(Vec::new());
        }

        if let Some(held) = self.notify.get_mut(&queue_id) {
            self.moved.insert(queue_id);
            // NTF-107: a digest names the group queue that holds records.
            if let Opened::Record {
                kind: L6Kind::NotifyDigest,
                inner,
                ..
            } = held.inbound.open(payload, bucket, now)?
            {
                if let Ok(digest) = crate::notify::digest::NotifyDigest::parse(&inner) {
                    return Ok(alloc::vec![ClientEvent::Digest {
                        recipient_id: queue_id,
                        id: digest.id,
                        post_count: digest.post_count,
                    }]);
                }
            }

            return Ok(Vec::new());
        }

        // NET-177: a queue that a rotation replaced gives its records to
        // the ratchet of its contact until its `DEL`.
        let replaced = self
            .ending
            .get(&queue_id)
            .and_then(|ending| ending.reader)
            .filter(|contact| self.contacts.contains_key(contact));
        if let Some(contact) = self.contact_of(&queue_id).or(replaced) {
            return self.on_contact_message(
                contact,
                queue_id,
                replaced.is_some(),
                bucket,
                payload,
                now,
                rng,
            );
        }

        self.on_handshake_message(queue_id, bucket, payload, now, rng)
    }

    /// Takes one `MSG` of an inbound queue of `contact`. `is_replaced` says
    /// whether the queue is one that a rotation replaced, which the contact
    /// reads until its `DEL` (`NET-177`).
    #[allow(clippy::too_many_arguments)]
    fn on_contact_message<R: CryptoRng + ?Sized>(
        &mut self,
        contact: [u8; 32],
        queue_id: [u8; 32],
        is_replaced: bool,
        bucket: Bucket,
        payload: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let held = self.contacts.get_mut(&contact).ok_or(Error::NoPath)?;
        // Each outcome moves the cursor of the queue.
        self.moved.insert(contact);
        let is_current = held.channel.inbound().recipient_id() == &queue_id;
        // NET-177: a record on the new queue shows that the peer took
        // its address, thus the replaced queue leaves the channel.
        let rotated = held.channel.previous().is_some() && is_current;
        let mut owes_address = false;
        let mut out = Vec::new();
        let mut ceremony_record = None;
        let skipped_before = held.channel.skipped_len();

        let left = self.ending.get_mut(&queue_id).filter(|_| !is_current);
        let received = match left {
            Some(ending) if is_replaced => {
                let opened = ending.inbound.open(payload, bucket, now)?;
                // The queue gave a record, and the store takes its
                // cursor in the batch of that record (`WIR-115`).
                ending.quiet_since = Some(now);
                self.changes.push(StateChange::Invitation {
                    queue: queue_id,
                    state: ending_state(ending)?,
                });
                held.channel.receive_opened(opened, bucket, now, rng)?
            }
            _ => held
                .channel
                .receive_on(&queue_id, payload, bucket, now, rng)?,
        };

        // A record past a hole left skipped keys, and the bound of the
        // device counts them after the node handles this record.
        let skipped_more = held.channel.skipped_len() > skipped_before;
        // WIR-254: a record that did not open names its hole.
        if let Received::Undecryptable {
            send_index: Some(index),
            ..
        } = &received
        {
            self.lost.push((ContactId(contact), *index));
        }

        // NET-191: whether the record is the first one that the relay
        // took for the current queue. The peer then wrote to a queue
        // that no record of it reached before. A handshake puts its
        // flights in the first queue of a contact. Thus only a queue of
        // a rotation starts with a record of the ratchet.
        let is_first = is_current && matches!(received, Received::App { seq: 1, .. });
        // NET-177, NET-348: a record of the contact alone ends a
        // rotation. A record that does not open under the ratchet can
        // come from the relay of the new queue, which holds no key of
        // the channel.
        let rotated = rotated && matches!(received, Received::App { .. });
        // From here on the record is in the channel, and its events go
        // to the store with the cursor of its queue (`WIR-115`). A fault
        // of a step that follows loses none of them and ends no run. A
        // run that ended would read the record again, and the same
        // fault would end each later run. Each such step leaves what it
        // owes in the state, and a later check takes it again.
        if let Received::Renewal { bundle, .. } = &received {
            if let Ok(events) = self.on_renewal(contact, bundle, now, rng) {
                out.extend(events);
            }
            return Ok(out);
        }

        let mut guard_record = None;
        if let Received::App { bytes, .. } = received {
            let parsed = AppMessage::parse(&bytes, Channel::Pairwise).ok();
            // NET-190: a record that opened under the ratchet arrived.
            // It confirms no candidate. A party that holds the pairwise
            // identity and no ratchet can have written the blob that
            // gave the candidate. The record says nothing of the queue
            // that the peer reads. On a channel that is not dead it
            // shows that the channel is silent no more, and the
            // candidate ends. The address of the peer changes below, by
            // its own record of kind `0x33`, and in no other way.
            if held.candidate.as_ref().is_some_and(|held| !held.dead) {
                held.candidate = None;
            }
            match parsed.as_ref().map(|parsed| parsed.kind) {
                // NET-179, WIR-330: the receiving chain gave the address.
                // An address of the queue that the channel writes to
                // already changes nothing.
                Some(AppKind::QueueAddress) => {
                    let moved = parsed
                        .and_then(|parsed| QueueAddress::parse(parsed.body).ok())
                        .filter(|address| !held.channel.outbound().writes_to(address));
                    if let Some(address) = moved {
                        held.channel.accept_address(&address);
                        held.candidate = None;
                        held.guard_refused = false;
                        // NET-191: the peer holds the address of this
                        // queue as a candidate, and the address of
                        // this device confirms it there.
                        owes_address = is_first;
                        out.push(ClientEvent::PeerMoved {
                            contact: ContactId(contact),
                        });
                    }
                }
                // The records of a ceremony are for the node, and the
                // conversation shows none of them.
                Some(kind @ (AppKind::VerifyCommit | AppKind::VerifyReveal)) => {
                    let field = |at: usize| -> Option<[u8; 32]> {
                        let body = parsed.as_ref()?.body;
                        body.get(at..at.checked_add(32)?)?.try_into().ok()
                    };
                    let answers = field(32).unwrap_or([0; 32]);
                    ceremony_record = field(0).map(|value| (kind, value, answers));
                }
                // The guard is for the node, and the conversation shows
                // no record of it.
                Some(AppKind::RenewalGuard) => {
                    guard_record = parsed.map(|parsed| parsed.body.to_vec());
                }
                _ => out.push(ClientEvent::Message {
                    contact: ContactId(contact),
                    app: bytes,
                }),
            }
        }

        if let Some((kind, value, answers)) = ceremony_record {
            if let Ok(events) = self.on_verification(contact, kind, value, answers, now, rng) {
                out.extend(events);
            }
        }
        if let Some(body) = guard_record {
            out.extend(self.on_guard(contact, &body));
        }
        if skipped_more {
            self.bound_skipped();
        }
        if owes_address {
            let _ = self.answer_address(contact, now, rng);
        }

        // The record opened the sending chain of an inviter.
        let _ = self.send_waiting(contact, now, rng);
        let _ = self.send_guard(contact, now, rng);
        if rotated {
            if let Ok(events) = self.end_rotation(contact, now, rng) {
                out.extend(events);
            }
        }

        Ok(out)
    }

    /// Opens one `MSG` of the queue of a handshake and acknowledges it.
    /// Gives the inner record of the flight that the half waits for, or
    /// `None` when the record only moved the cursor.
    fn awaited_flight<R: CryptoRng + ?Sized>(
        &mut self,
        queue_id: [u8; 32],
        half: &mut Half,
        payload: &[u8],
        bucket: Bucket,
        now: u64,
        rng: &mut R,
    ) -> Result<Option<Vec<u8>>, Error> {
        let opened = half.inbound.open(payload, bucket, now)?;
        let Opened::Record {
            kind: L6Kind::Handshake,
            inner,
            ..
        } = opened
        else {
            // The cursor of the queue moved.
            self.invitation_changed(queue_id, half)?;
            return Ok(None);
        };

        // WIR-503: a flight with a number that the queue does not wait for
        // ends no handshake. A second holder of the bundle makes such a
        // flight 1.
        let awaited = match &half.setup {
            Setup::Inviting(inviter) => inviter.awaits(),
            Setup::Accepting(_) => FLIGHT_2,
        };

        let session_pk = self.session_pk()?;
        // A flight that the device read needs no second delivery.
        if let Some((point, encoded)) = half.inbound.acknowledge(&session_pk, random(rng), now)? {
            half.inbound.acknowledged(point);
            self.queue_command(encoded, Waiting::Other)?;
        }

        if inner.first() != Some(&awaited) {
            self.invitation_changed(queue_id, half)?;
            return Ok(None);
        }

        Ok(Some(inner))
    }

    /// Takes one `MSG` of the queue of a handshake that runs: the flight
    /// that the half waits for, or a record that moves the cursor alone.
    fn on_handshake_message<R: CryptoRng + ?Sized>(
        &mut self,
        queue_id: [u8; 32],
        bucket: Bucket,
        payload: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<ClientEvent>, Error> {
        let Some(mut half) = self.halves.remove(&queue_id) else {
            return Ok(Vec::new());
        };

        // A fault before the flight keeps the half, thus a later flight
        // still completes the handshake.
        let inner = match self.awaited_flight(queue_id, &mut half, payload, bucket, now, rng) {
            Ok(Some(inner)) => inner,
            Ok(None) => {
                self.halves.insert(queue_id, half);
                return Ok(Vec::new());
            }
            Err(error) => {
                self.halves.insert(queue_id, half);
                return Err(error);
            }
        };
        let awaited = match &half.setup {
            Setup::Inviting(inviter) => inviter.awaits(),
            Setup::Accepting(_) => FLIGHT_2,
        };

        // The flight 3 of an invitee, which the contact keeps until a relay
        // acknowledged it.
        let mut last_flight = Vec::new();
        let finished = match half.setup {
            Setup::Inviting(mut inviter) => match awaited {
                FLIGHT_1 => {
                    let Ok((flight2, _)) = inviter.on_flight1(&half.identity, &inner, rng) else {
                        // CRY-089: a flight 1 that does not verify spends
                        // nothing, and the invitation waits on. One that
                        // verified and gave no flight 2 spent the prekey,
                        // and the invitation ends.
                        if inviter.awaits() == FLIGHT_1 {
                            half.setup = Setup::Inviting(inviter);
                            let changed = self.invitation_changed(queue_id, &half);
                            self.halves.insert(queue_id, half);
                            changed?;
                        } else {
                            self.end_handshake(
                                queue_id,
                                half.renews,
                                half.inbound,
                                half.inbound_relay,
                            )?;
                        }

                        return Ok(Vec::new());
                    };

                    // The prekey served, and the responder state takes the
                    // place of the stored invitation until flight 3. The
                    // stored form holds flight 2 (`NET-174`), and the batch
                    // of this call commits it before a capsule leaves. A
                    // run that ends before flight 2 left sends it at the
                    // next connection. The invitation is spent with its
                    // answer in the store alone. The lifetime of the half
                    // counts again from here.
                    half.setup = Setup::Inviting(inviter);
                    half.resend = flight2;
                    half.acked = false;
                    half.since = now;
                    let changed = self.invitation_changed(queue_id, &half);
                    self.halves.insert(queue_id, half);
                    changed?;
                    self.send_flight(queue_id, rng)?;
                    return Ok(Vec::new());
                }
                _ => {
                    // A flight 3 that does not verify ends no handshake: a
                    // second holder of the bundle can write one to this
                    // queue. The responder state stays, thus the flight 3
                    // of the invitee still completes. The queue took the
                    // record above, thus the relay delivers it once.
                    let waiting = inviter.export_waiting().ok().flatten();
                    let Ok((keys, peer_static, reply_to)) = inviter.on_flight3(&inner) else {
                        // A responder state that gives no copy cannot wait
                        // on, and the handshake ends with its queue.
                        let kept =
                            waiting.and_then(|waiting| Inviter::restore_waiting(&waiting).ok());
                        let Some(kept) = kept else {
                            self.end_handshake(
                                queue_id,
                                half.renews,
                                half.inbound,
                                half.inbound_relay,
                            )?;
                            return Ok(Vec::new());
                        };

                        half.setup = Setup::Inviting(Box::new(kept));
                        let changed = self.invitation_changed(queue_id, &half);
                        self.halves.insert(queue_id, half);
                        changed?;
                        return Ok(Vec::new());
                    };

                    // NET-329: the flight 3 of a renewal comes from the
                    // peer of the contact, and the check runs before any
                    // state of the contact changes. Flight 3 answers the
                    // flight 1 of the same party, thus a flight 3 under
                    // another key shows that a holder of the bundle wrote
                    // the flight 1 that spent the prekey. No flight of the
                    // peer completes this responder state any more. The
                    // handshake ends, its queue owes its `DEL`, and a later
                    // check offers a new bundle (`NET-326`).
                    if let Some(contact) = half.renews {
                        let expected = self
                            .contacts
                            .get(&contact)
                            .map(|held| held.peer_static)
                            .or_else(|| self.bare.get(&contact).map(|held| held.peer_static));
                        if expected != Some(peer_static) {
                            self.end_handshake(
                                queue_id,
                                half.renews,
                                half.inbound,
                                half.inbound_relay,
                            )?;
                            return Ok(Vec::new());
                        }
                    }

                    // NET-175: the queue of the invitee is the outbound
                    // queue from this point.
                    (keys, peer_static, Outbound::new(&reply_to), Role::Responder)
                }
            },
            Setup::Accepting(invitee) => {
                // The invitee state left with the call. A flight 2 that does
                // not verify thus ends the handshake: its queue owes its
                // `DEL`, and a renewal that it served can start again.
                let flown = invitee
                    .on_flight2(&half.identity, &inner)
                    .ok()
                    .zip(half.outbound.take());
                let Some(((keys, flight3), outbound)) = flown else {
                    self.end_handshake(queue_id, half.renews, half.inbound, half.inbound_relay)?;
                    return Ok(Vec::new());
                };

                last_flight = flight3;
                (keys, half.peer_static, outbound, Role::Initiator)
            }
        };

        let (keys, peer_static, outbound, role): (SessionKeys, [u8; 32], Outbound, Role) = finished;
        // The handshake ended, and its stored form goes.
        self.changes
            .push(StateChange::InvitationEnded { queue: queue_id });

        // The address of the first queue of this device: the invitee gave it
        // in flight 1, and the bundle of the inviter holds it.
        let own_address = if half.opening.is_empty() {
            Bundle::parse(&half.bundle).ok().and_then(|bundle| {
                let mut out = Zeroizing::new(alloc::vec![0u8; QUEUE_ADDRESS_LEN]);
                bundle.queue_address.encode(&mut out).ok().map(|_| out)
            })
        } else {
            Some(half.opening.clone())
        };

        if let Some(contact) = half.renews {
            let finished = Finished {
                keys,
                peer_static,
                outbound,
                role,
                own_address,
                flight: last_flight,
            };
            let taken = Taken {
                inbound: half.inbound,
                inbound_relay: half.inbound_relay,
                opening: half.opening,
            };
            return self.on_renewed(contact, taken, finished, now, rng);
        }

        // The keys come from a handshake that verified. A fault here makes
        // no contact and ends no run.
        let Ok(ratchet) = Ratchet::new(keys, role, Width::W64, now, rng) else {
            self.end_handshake(queue_id, half.renews, half.inbound, half.inbound_relay)?;
            return Ok(Vec::new());
        };

        // NET-292: the first ratchet record of the invitee opens the
        // sending chain of the inviter. It gives the address of flight 1
        // again under the complete session. It goes behind flight 3, and
        // the contact keeps the two until a relay acknowledged each one.
        // The batch of this call stores the contact with them. Thus a run
        // that ends before they left sends them at the next connection.
        let opens = !half.opening.is_empty();
        self.contacts.insert(
            queue_id,
            Contact {
                channel: PairwiseChannel::new(ratchet, outbound, half.inbound),
                inbound_relay: half.inbound_relay,
                peer_static,
                salt: half.salt,
                waiting_sends: VecDeque::new(),
                ceremony: None,
                since: now,
                previous_relay: ANY_RELAY,
                rotated_at: 0,
                own_address,
                stale: false,
                sweep_at: 0,
                address_sent: 0,
                flight: last_flight,
                opens,
                candidate: None,
                refused: VecDeque::new(),
                guard: OwnGuard::none(),
                peer_guard: PeerGuard::default(),
                kept: None,
                device: half.device,
                guard_refused: false,
            },
        );

        // NET-356: each party sets its first guard when the handshake ends.
        self.new_guard(&queue_id, 0, rng);
        self.moved.insert(queue_id);

        // The contact is made, and its event must reach the client. A send
        // that fails here goes again in a slot of the cover clock.
        let is_sent = self.send_closing(queue_id, now, rng).is_ok()
            && self.send_guard(queue_id, now, rng).is_ok();
        if !is_sent {
            self.resends.insert(queue_id);
        }
        Ok(alloc::vec![ClientEvent::ContactReady {
            contact: ContactId(queue_id),
            peer_static,
            is_device: half.device,
        }])
    }

    /// The chain of each circuit that holds its three hops.
    pub fn chains(&self) -> Vec<[[u8; 32]; HOPS]> {
        self.slots
            .iter()
            .filter(|slot| slot.is_ready())
            .filter_map(|slot| slot.chain)
            .collect()
    }

    /// The relays of the circuit, for a runtime that dials the guard.
    pub fn guard(&self) -> RelayStatic {
        copy_static(&self.ingress.key)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use umbra_onion::circuit::{Circuit as Onion, Position, RelayHop};
    use umbra_transport::link::RelayLink;
    use umbra_wire::{
        cell::unpad_body,
        nack::{NackPayload, Reason},
        queue::msg_from_send,
    };

    use super::{super::batch::unpack, *};
    use crate::abuse::test_rng::Rng;

    #[test]
    fn a_build_that_no_relay_answers_ends_after_the_build_timeout() {
        let relay = |number: u8| RelayStatic {
            s: [number; 32],
            relay_id: [number; 32],
        };
        let mut node = ClientNode::new(
            [relay(1), relay(2), relay(3)],
            RootIdentity::new(Secret::new([7; 32])),
        );
        node.connected(&mut Rng(3)).unwrap();
        // The session opens, and the `EXTEND` of hop 1 leaves.
        assert_eq!(node.take_capsules().len(), 2);
        let start = 1_000;
        assert!(node.on_tick(start).is_empty());
        assert!(node.on_tick(start + CIRCUIT_BUILD_TIMEOUT - 1).is_empty());
        assert_eq!(
            node.on_tick(start + CIRCUIT_BUILD_TIMEOUT),
            alloc::vec![ClientEvent::CircuitLost]
        );
        // NET-169: the circuit ends with a `DESTROY` cell.
        assert_eq!(node.take_capsules().len(), 1);
        // The circuit is gone, thus a later tick ends nothing more.
        assert!(node.on_tick(start + 60).is_empty());
        assert!(!node.is_ready());
    }

    fn candidate(number: u8, layer: u8) -> RelayInfo {
        RelayInfo {
            candidate: Candidate {
                relay_id: [number; 32],
                operator_id: [number; 32],
                family_id: [number; 32],
                bloc: BlocId::Own([b'Z', number]),
                asn: 64_500 + u32::from(number),
                v4_prefix: Some([127, number]),
                v6_prefix: None,
                v4: None,
                ingress: layer == 1,
                chain: true,
                queue: layer == 3,
                layer,
                class: 2,
            },
            key: RelayStatic {
                s: [number; 32],
                relay_id: [number; 32],
            },
        }
    }

    #[test]
    fn an_ids_that_names_a_held_queue_or_another_session_makes_no_queue() {
        let mut node = ClientNode::for_groups(
            candidate(1, 1),
            alloc::vec![candidate(2, 2), candidate(3, 3)],
            RootIdentity::new(Secret::new([7; 32])),
        );
        node.connected(&mut Rng(5)).unwrap();
        let keys = |session_pk: [u8; 32]| QueueKeys {
            qr_auth: StaticSecret::from([1; 32]),
            qs_auth: Secret::new([2; 32]),
            queue_secret: Secret::new([3; 32]),
            salt: [0; 16],
            purpose: Purpose::Invite,
            handle: 7,
            slot: 0,
            session_pk,
            paid: false,
        };
        let ids = IdsPayload {
            recipient_id: [8; 32],
            sender_id: [9; 32],
            relay_session_pk: [5; 32],
        };
        let mut payload = alloc::vec![0u8; 128];
        let used = ids.encode(&mut payload).unwrap();
        payload.truncate(used);

        assert!(node.checked_ids(&keys([5; 32]), &payload).is_some());
        // NET-288: the answer of another session, and one that does not
        // parse.
        assert!(node.checked_ids(&keys([6; 32]), &payload).is_none());
        assert!(node.checked_ids(&keys([5; 32]), &payload[..10]).is_none());

        // The relay gives the identifier of a queue that this node reads.
        let inbound = Inbound::new(
            [8; 32],
            [9; 32],
            StaticSecret::from([1; 32]),
            &Secret::new([3; 32]),
            0,
        );
        let held = NotifyQueue {
            inbound,
            relay: [3; 32],
        };
        node.notify.insert([8; 32], held);
        assert!(node.checked_ids(&keys([5; 32]), &payload).is_none());

        // The place on the circuit is free again, and the caller learns it.
        node.slots[0].reserved = 1;
        let events = node.queue_not_made(keys([5; 32]));
        assert_eq!(node.slots[0].reserved, 0);
        assert_eq!(
            events,
            alloc::vec![ClientEvent::Rejected {
                handle: 7,
                reason: Reject::Rejected,
            }]
        );
    }

    #[test]
    fn a_group_command_of_a_wrong_length_fails_at_its_call_and_waits_for_no_circuit() {
        let mut node = ClientNode::for_groups(
            candidate(1, 1),
            alloc::vec![candidate(2, 2), candidate(3, 3), candidate(4, 3)],
            RootIdentity::new(Secret::new([7; 32])),
        );
        let mut rng = Rng(5);
        node.connected(&mut rng).unwrap();
        let post = GroupJob::Post {
            write: StaticSecret::from([4; 32]),
            record: alloc::vec![0u8; 5],
        };
        assert_eq!(
            node.group([3; 32], [9; 32], post, &mut rng),
            Err(Error::Malformed)
        );
        assert!(node.held_groups.is_empty());
    }

    #[test]
    fn a_replica_that_no_build_reaches_fails_its_commands_and_builds_again() {
        let mut node = ClientNode::for_groups(
            candidate(1, 1),
            alloc::vec![candidate(2, 2), candidate(3, 3), candidate(4, 3)],
            RootIdentity::new(Secret::new([7; 32])),
        );
        let mut rng = Rng(5);
        node.connected(&mut rng).unwrap();
        // The first circuit ends at one of the two exits, and the replica
        // sits at the other one, thus it takes a circuit of its own.
        let first_exit = node.slots[0].chain.unwrap()[2];
        let replica = if first_exit == [3; 32] {
            [4; 32]
        } else {
            [3; 32]
        };
        let subscribe = || GroupJob::Subscribe {
            read: StaticSecret::from([4; 32]),
            from_seq: 0,
        };
        let handle = node.group(replica, [9; 32], subscribe(), &mut rng).unwrap();
        assert_eq!(node.slots.len(), 2);
        let start = 1_000;
        assert!(node.on_tick(start).is_empty());
        // The circuit to the replica fails its command alone. The first
        // circuit of the session carries no replica, and its end is the end
        // of the session.
        let events = node.on_tick(start + CIRCUIT_BUILD_TIMEOUT);
        assert!(events.contains(&ClientEvent::Group {
            handle,
            outcome: GroupOutcome::Unreachable,
        }));
        assert!(events.contains(&ClientEvent::CircuitLost));
        // The next command to that relay builds again in the same slot,
        // and does not wait behind the dead one.
        node.group(replica, [9; 32], subscribe(), &mut rng).unwrap();
        assert_eq!(node.slots.len(), 2);
        assert!(node
            .slots
            .iter()
            .any(|slot| matches!(slot.circuit, Circuit::Building { .. })));
        // A relay that no conformant chain reaches refuses the command at
        // once, and holds nothing.
        assert_eq!(
            node.group([8; 32], [9; 32], subscribe(), &mut rng),
            Err(Error::NoPath)
        );
        assert_eq!(node.held_groups.len(), 1);
    }

    /// One queue at the fake relays.
    struct HeldQueue {
        recipient: [u8; 32],
        seq: u32,
        records: Vec<(u32, Bucket, Vec<u8>)>,
        /// The party and the circuit that read the queue.
        reader: Option<(usize, [u8; 16])>,
    }

    /// The far end of one ready circuit: its three hops, the relay at its
    /// end, and the session key of that relay.
    struct Far {
        hops: Vec<RelayHop>,
        relay: [u8; 32],
        session_pk: [u8; 32],
    }

    /// One client of the tests, with what its store holds between two runs.
    struct Party {
        node: ClientNode,
        seed: u8,
        operator: Option<u8>,
        exits: Vec<u8>,
        link: Option<RelayLink>,
        circuits: BTreeMap<[u8; 16], Far>,
        events: Vec<ClientEvent>,
        contacts: BTreeMap<[u8; 32], Vec<u8>>,
        invitations: BTreeMap<[u8; 32], Vec<u8>>,
        /// The exits that no build of this party reaches.
        down: BTreeSet<[u8; 32]>,
        /// Whether the link carries no capsule of this party any more: the
        /// run ends before they leave.
        cut: bool,
    }

    /// Some clients and one fake relay set. The set runs no handshake of a
    /// build: a circuit that a node builds is ready at the next turn. It
    /// checks no authenticator, and it holds each queue of each relay.
    struct Net {
        parties: Vec<Party>,
        /// The queues, by `SenderId`.
        queues: BTreeMap<[u8; 32], HeldQueue>,
        made: u8,
        now: u64,
        rng: Rng,
        /// Each command that a relay took: the party, the relay, the
        /// command, and the identifier that it names.
        log: Vec<(usize, [u8; 32], Cmd, [u8; 32])>,
        /// The `SEND` commands that the relays refuse with `BUSY` from
        /// here on.
        busy: u32,
        /// Whether a relay answers a `NEW` with a `QUOTA`.
        wrong_ids: bool,
        /// The `NEW` commands that the relays refuse with `ADMISSION` from
        /// here on.
        admissions: u32,
        /// The `SUB` commands that the relays refuse with `LIMIT` from
        /// here on. A relay keeps no subscription after such a refusal.
        sub_limits: u32,
        /// The reason of those refusals.
        sub_reason: Reason,
        /// The circuit of each loop cell that a relay took.
        loops: Vec<[u8; 16]>,
        /// The circuits whose forward cells wait at their hops, as for a
        /// long delay of a hop, and those cells with their party.
        slow: BTreeSet<[u8; 16]>,
        held_cells: Vec<(usize, Vec<u8>)>,
        /// The circuits whose answers wait at the relay, and those answers.
        slow_back: BTreeSet<[u8; 16]>,
        held_answers: Vec<HeldAnswer>,
    }

    /// An answer of a relay that waits on a slow circuit.
    struct HeldAnswer {
        party: usize,
        circ_id: [u8; 16],
        bucket: Bucket,
        cmd: Cmd,
        corr_id: [u8; 16],
        queue_id: [u8; 32],
        payload: Vec<u8>,
    }

    fn node_of(seed: u8, operator: Option<u8>, exits: &[u8]) -> ClientNode {
        let place = |mut relay: RelayInfo| {
            if let Some(operator) = operator {
                relay.candidate.operator_id = [operator; 32];
            }
            relay
        };
        let mut relays = alloc::vec![place(candidate(2, 2))];
        relays.extend(exits.iter().map(|exit| place(candidate(*exit, 3))));
        let root = RootIdentity::new(Secret::new([seed; 32]));
        let mut node = ClientNode::with_relays(place(candidate(1, 1)), relays, root);
        // NET-340: a set of one operator is the set of a provisional
        // directory.
        node.set_bootstrap(operator.is_some());
        node
    }

    fn text(tag: u8) -> Vec<u8> {
        let message = AppMessage {
            kind: AppKind::Text,
            msg_id: [tag; 16],
            sent_at: 0,
            body: b"some words",
        };
        let mut out = alloc::vec![0u8; message.len()];
        message.encode(&mut out).unwrap();
        out
    }

    fn ready_contact(events: &[ClientEvent]) -> Option<ContactId> {
        events.iter().find_map(|event| match event {
            ClientEvent::ContactReady { contact, .. } => Some(*contact),
            _ => None,
        })
    }

    impl Net {
        fn new() -> Self {
            Net {
                parties: Vec::new(),
                queues: BTreeMap::new(),
                made: 0,
                now: 1_000,
                rng: Rng(9),
                log: Vec::new(),
                busy: 0,
                wrong_ids: false,
                admissions: 0,
                sub_limits: 0,
                sub_reason: Reason::Limit,
                loops: Vec::new(),
                slow: BTreeSet::new(),
                held_cells: Vec::new(),
                slow_back: BTreeSet::new(),
                held_answers: Vec::new(),
            }
        }

        /// Adds a client whose first circuit ends at `first`, and runs the
        /// net until that circuit is ready.
        fn join(&mut self, seed: u8, first: u8, operator: Option<u8>, exits: &[u8]) -> usize {
            self.parties.push(Party {
                node: node_of(seed, operator, exits),
                seed,
                operator,
                exits: exits.to_vec(),
                link: None,
                circuits: BTreeMap::new(),
                events: Vec::new(),
                contacts: BTreeMap::new(),
                invitations: BTreeMap::new(),
                down: BTreeSet::new(),
                cut: false,
            });
            let party = self.parties.len() - 1;
            self.parties[party]
                .node
                .slots
                .push(Slot::empty(Some([first; 32])));
            self.parties[party].node.connected(&mut self.rng).unwrap();
            self.run();
            assert_eq!(self.take(party), [ClientEvent::CircuitReady]);
            party
        }

        /// Ends the run of a client and starts a new one from its store.
        /// The caller runs the net.
        fn restart(&mut self, party: usize) {
            self.commit(party);
            let held = &mut self.parties[party];
            held.node = node_of(held.seed, held.operator, &held.exits);
            held.link = None;
            held.circuits.clear();
            held.cut = false;
            for state in held.contacts.values() {
                held.node.restore_contact(state).unwrap();
            }
            for state in held.invitations.values() {
                held.node.restore_invitation(state).unwrap();
            }
            for queue in self.queues.values_mut() {
                if queue.reader.is_some_and(|(reader, _)| reader == party) {
                    queue.reader = None;
                }
            }
            self.parties[party].node.connected(&mut self.rng).unwrap();
        }

        fn node(&mut self, party: usize) -> &mut ClientNode {
            &mut self.parties[party].node
        }

        fn take(&mut self, party: usize) -> Vec<ClientEvent> {
            core::mem::take(&mut self.parties[party].events)
        }

        /// The store of a client takes each change of its node.
        fn commit(&mut self, party: usize) {
            let held = &mut self.parties[party];
            for change in held.node.take_changes().unwrap() {
                match change {
                    StateChange::Contact { contact, state } => {
                        held.contacts.insert(contact.0, state.to_vec());
                    }
                    StateChange::Invitation { queue, state } => {
                        held.invitations.insert(queue, state.to_vec());
                    }
                    StateChange::InvitationEnded { queue } => {
                        held.invitations.remove(&queue);
                    }
                    _ => {}
                }
            }
        }

        /// A ready circuit `circ_id` of a party that ends at `relay`, with a
        /// session key of its own. The relays know its far end.
        fn ready_session(
            &mut self,
            party: usize,
            circ_id: [u8; 16],
            relay: [u8; 32],
        ) -> Box<CircuitSession> {
            self.made = self.made.wrapping_add(1);
            let tag = self.made;
            let secrets = [
                Secret::new([tag; 32]),
                Secret::new([tag ^ 0x55; 32]),
                Secret::new([tag ^ 0xAA; 32]),
            ];
            let hops = alloc::vec![
                RelayHop::new(&secrets[0], 1, Position::Middle),
                RelayHop::new(&secrets[1], 2, Position::Middle),
                RelayHop::new(&secrets[2], 3, Position::Endpoint),
            ];
            let session_sk = StaticSecret::from([tag | 1; 32]);
            let session_pk = *umbra_crypto::x25519::PublicKey::from(&session_sk).as_bytes();
            self.parties[party].circuits.insert(
                circ_id,
                Far {
                    hops,
                    relay,
                    session_pk,
                },
            );
            Box::new(CircuitSession::new(
                Onion::new(&secrets, circ_id),
                session_pk,
                Range::Queue,
            ))
        }

        /// Makes the circuit of one slot ready, as the three `EXTENDED`
        /// cells of its build do.
        fn make_ready(&mut self, party: usize, index: usize) {
            let slot = &self.parties[party].node.slots[index];
            let circ_id = slot.circ_id().unwrap();
            let relay = slot.chain.unwrap()[2];
            let session = self.ready_session(party, circ_id, relay);
            let held = &mut self.parties[party];
            held.node.slots[index].circuit = Circuit::Ready(session);
            held.node.current = index;
            let events = held.node.circuit_ready(self.now, &mut self.rng).unwrap();
            held.events.extend(events);
        }

        /// A spare circuit to the relay of the slot `of` holds its three
        /// hops, and it takes the place of the circuit of that slot. The
        /// result is the replaced circuit.
        fn replace(&mut self, party: usize, of: usize) -> [u8; 16] {
            let node = &self.parties[party].node;
            let old = node.slots[of].circ_id().unwrap();
            let chain = node.slots[of].chain.unwrap();
            let mut circ_id = old;
            circ_id[0] ^= 0xFF;
            let spare = Slot {
                circuit: Circuit::Ready(self.ready_session(party, circ_id, chain[2])),
                chain: Some(chain),
                ..Slot::empty(Some(chain[2]))
            };
            let now = self.now;
            self.parties[party]
                .node
                .replace_circuit(of, spare, now, now, &mut self.rng)
                .unwrap();
            old
        }

        /// Parks the session of a client at the end of its run, and starts
        /// a new run from its store that continues that session (`WIR-361`).
        /// The result says whether the node resumed. The caller runs the net.
        fn resume(&mut self, party: usize) -> bool {
            self.commit(party);
            let now = self.now;
            let held = &mut self.parties[party];
            let parked = held.node.park(now).unwrap();
            held.node = node_of(held.seed, held.operator, &held.exits);
            for state in held.contacts.values() {
                held.node.restore_contact(state).unwrap();
            }
            for state in held.invitations.values() {
                held.node.restore_invitation(state).unwrap();
            }
            held.node.resumed(parked, now, &mut self.rng).unwrap()
        }

        /// The forward cells of a slow circuit reach its relay, in their
        /// order.
        fn release(&mut self, circ_id: [u8; 16]) {
            self.slow.remove(&circ_id);
            let (due, held): (Vec<_>, Vec<_>) = core::mem::take(&mut self.held_cells)
                .into_iter()
                .partition(|(_, cell)| cell[..16] == circ_id);
            self.held_cells = held;
            for (party, cell) in due {
                self.on_cell(party, &cell);
            }
        }

        /// The answers of a slow circuit reach its client, in their order.
        fn release_back(&mut self, circ_id: [u8; 16]) {
            self.slow_back.remove(&circ_id);
            let (due, held): (Vec<_>, Vec<_>) = core::mem::take(&mut self.held_answers)
                .into_iter()
                .partition(|held| held.circ_id == circ_id);
            self.held_answers = held;
            for held in due {
                self.answer(
                    held.party,
                    held.circ_id,
                    held.bucket,
                    held.cmd,
                    held.corr_id,
                    held.queue_id,
                    &held.payload,
                );
            }
        }

        /// One turn of one client: its store, its capsules, and its builds.
        /// Each capsule of the client leaves first, thus the cells of a
        /// build never reach the hops of the circuit that the build gives.
        fn turn(&mut self, party: usize) -> bool {
            let mut moved = false;
            for _ in 0..1_000 {
                // The store takes each change before a capsule leaves.
                self.commit(party);
                let capsules = self.parties[party].node.take_capsules();
                if capsules.is_empty() {
                    break;
                }

                moved = true;
                if self.parties[party].cut {
                    continue;
                }

                for bytes in capsules {
                    self.on_capsule(party, &bytes);
                }
            }

            let building: Vec<usize> = self.parties[party]
                .node
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| {
                    matches!(slot.circuit, Circuit::Building { .. })
                        && slot
                            .chain
                            .is_some_and(|chain| !self.parties[party].down.contains(&chain[2]))
                })
                .map(|(index, _)| index)
                .collect();
            moved |= !building.is_empty();
            for index in building {
                self.make_ready(party, index);
            }
            moved
        }

        /// Runs each client until no capsule moves.
        fn run(&mut self) {
            for _ in 0..200 {
                let mut moved = false;
                for party in 0..self.parties.len() {
                    moved |= self.turn(party);
                }
                if !moved {
                    for party in 0..self.parties.len() {
                        self.commit(party);
                    }
                    return;
                }
            }

            panic!("the net does not settle");
        }

        fn on_capsule(&mut self, party: usize, bytes: &[u8]) {
            let (kind, value, _) = capsule::parse(bytes).unwrap();
            let held = &mut self.parties[party];
            if kind == capsule::CapsuleType::Session {
                if let Ok(control @ SessionControl::Open { .. }) = SessionControl::parse(value) {
                    held.link = Some(RelayLink::open(control).unwrap());
                }
                return;
            }

            let Some(cell) = held.link.as_mut().unwrap().receive(value).unwrap() else {
                return;
            };

            let cell = cell.to_vec();
            if self.slow.contains(&cell[..16]) {
                self.held_cells.push((party, cell));
                return;
            }

            self.on_cell(party, &cell);
        }

        /// One forward cell reaches the relay at the end of its circuit.
        fn on_cell(&mut self, party: usize, cell: &[u8]) {
            let circ_id: [u8; 16] = cell[..16].try_into().unwrap();
            // A cell of a build, or of a circuit of an earlier run.
            let Some(far) = self.parties[party].circuits.get_mut(&circ_id) else {
                return;
            };

            let (parsed, bucket) = Cell::parse(cell).unwrap();
            let mut body = parsed.body.to_vec();
            let mut tag = *parsed.tag;
            for hop in &mut far.hops {
                tag = hop.forward(&tag, &mut body).unwrap();
            }
            let (command, content) = unpad_body(&body).unwrap();
            if command == CellCommand::Loop {
                self.loops.push(circ_id);
                return;
            }
            if command != CellCommand::Data {
                return;
            }

            type Taken = (Cmd, [u8; 16], [u8; 32], Vec<u8>);
            let commands: Vec<Taken> = unpack(content, bucket)
                .unwrap()
                .iter()
                .map(|command| {
                    (
                        command.cmd,
                        command.corr_id,
                        command.queue_id,
                        command.payload.to_vec(),
                    )
                })
                .collect();
            for (cmd, corr_id, queue_id, payload) in commands {
                self.on_command(party, circ_id, bucket, cmd, corr_id, queue_id, &payload);
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn on_command(
            &mut self,
            party: usize,
            circ_id: [u8; 16],
            bucket: Bucket,
            cmd: Cmd,
            corr_id: [u8; 16],
            queue_id: [u8; 32],
            payload: &[u8],
        ) {
            let far = &self.parties[party].circuits[&circ_id];
            let (relay, session_pk) = (far.relay, far.session_pk);
            self.log.push((party, relay, cmd, queue_id));
            match cmd {
                Cmd::New if self.wrong_ids => {
                    self.answer(
                        party,
                        circ_id,
                        Bucket::B0,
                        Cmd::Quota,
                        corr_id,
                        queue_id,
                        &[0; 4],
                    );
                }
                Cmd::New if self.admissions > 0 => {
                    self.admissions -= 1;
                    self.nack(party, circ_id, corr_id, queue_id, Reason::Admission);
                }
                Cmd::New => {
                    self.made = self.made.wrapping_add(1);
                    let mut recipient = [self.made; 32];
                    recipient[0] = 0xAA;
                    let mut sender = [self.made; 32];
                    sender[0] = 0xBB;
                    self.queues.insert(
                        sender,
                        HeldQueue {
                            recipient,
                            seq: 0,
                            records: Vec::new(),
                            reader: Some((party, circ_id)),
                        },
                    );
                    let ids = IdsPayload {
                        recipient_id: recipient,
                        sender_id: sender,
                        relay_session_pk: session_pk,
                    };
                    let mut answer = [0u8; 96];
                    ids.encode(&mut answer).unwrap();
                    self.answer(
                        party,
                        circ_id,
                        Bucket::B0,
                        Cmd::Ids,
                        corr_id,
                        queue_id,
                        &answer,
                    );
                }
                Cmd::Sub if self.sub_limits > 0 => {
                    self.sub_limits -= 1;
                    self.nack(party, circ_id, corr_id, queue_id, self.sub_reason);
                }
                Cmd::Sub => {
                    let held = self
                        .queues
                        .values_mut()
                        .find(|held| held.recipient == queue_id);
                    let Some(held) = held else {
                        self.nack(party, circ_id, corr_id, queue_id, Reason::Rejected);
                        return;
                    };

                    held.reader = Some((party, circ_id));
                    for (seq, bucket, record) in held.records.clone() {
                        self.deliver(party, circ_id, queue_id, seq, bucket, &record);
                    }
                }
                Cmd::Send => {
                    if self.busy > 0 {
                        self.busy -= 1;
                        self.nack(party, circ_id, corr_id, queue_id, Reason::Busy);
                        return;
                    }
                    let Some(held) = self.queues.get_mut(&queue_id) else {
                        self.nack(party, circ_id, corr_id, queue_id, Reason::Rejected);
                        return;
                    };

                    held.seq += 1;
                    let seq = held.seq;
                    held.records.push((seq, bucket, payload.to_vec()));
                    let (recipient, reader) = (held.recipient, held.reader);
                    let room = 200u32.to_be_bytes();
                    self.answer(
                        party,
                        circ_id,
                        Bucket::B0,
                        Cmd::Quota,
                        corr_id,
                        queue_id,
                        &room,
                    );
                    if let Some((to, circuit)) = reader {
                        self.deliver(to, circuit, recipient, seq, bucket, payload);
                    }
                }
                Cmd::Ack => {
                    let acked = u32::from_be_bytes(payload[..4].try_into().unwrap());
                    for held in self.queues.values_mut() {
                        if held.recipient == queue_id {
                            held.records.retain(|(seq, _, _)| *seq > acked);
                        }
                    }
                }
                Cmd::Del => self.queues.retain(|_, held| held.recipient != queue_id),
                _ => {}
            }
        }

        /// Writes a record to the queue of `sender` as a party that holds
        /// no key of it does. Gives the record to the reader of the queue.
        fn inject(&mut self, sender: [u8; 32], bucket: Bucket, record: &[u8]) {
            let held = self.queues.get_mut(&sender).unwrap();
            held.seq += 1;
            let seq = held.seq;
            held.records.push((seq, bucket, record.to_vec()));
            let (recipient, reader) = (held.recipient, held.reader);
            let (to, circuit) = reader.unwrap();
            self.deliver(to, circuit, recipient, seq, bucket, record);
        }

        fn deliver(
            &mut self,
            to: usize,
            circuit: [u8; 16],
            recipient: [u8; 32],
            seq: u32,
            bucket: Bucket,
            record: &[u8],
        ) {
            let mut msg = alloc::vec![0u8; 4 + record.len()];
            msg_from_send(seq, record, bucket, &mut msg).unwrap();
            self.answer(to, circuit, bucket, Cmd::Msg, [7; 16], recipient, &msg);
        }

        fn nack(
            &mut self,
            party: usize,
            circ_id: [u8; 16],
            corr_id: [u8; 16],
            queue_id: [u8; 32],
            reason: Reason,
        ) {
            let mut payload = [0u8; 17];
            NackPayload { corr_id, reason }
                .encode(&mut payload)
                .unwrap();
            self.answer(
                party,
                circ_id,
                Bucket::B0,
                Cmd::Nack,
                corr_id,
                queue_id,
                &payload,
            );
        }

        /// Sends one command of a relay to a client, under the three
        /// backward layers of its circuit.
        #[allow(clippy::too_many_arguments)]
        fn answer(
            &mut self,
            party: usize,
            circ_id: [u8; 16],
            bucket: Bucket,
            cmd: Cmd,
            corr_id: [u8; 16],
            queue_id: [u8; 32],
            payload: &[u8],
        ) {
            if self.slow_back.contains(&circ_id) {
                self.held_answers.push(HeldAnswer {
                    party,
                    circ_id,
                    bucket,
                    cmd,
                    corr_id,
                    queue_id,
                    payload: payload.to_vec(),
                });
                return;
            }

            let held = &mut self.parties[party];
            // A circuit of an earlier run carries nothing.
            let Some(far) = held.circuits.get_mut(&circ_id) else {
                return;
            };

            let command = Command {
                cmd,
                corr_id,
                queue_id,
                auth: [0; 32],
                payload,
            };
            let mut encoded = alloc::vec![0u8; command.len()];
            command.encode(&mut encoded).unwrap();
            let mut body = alloc::vec![0u8; bucket.body_len()];
            pad_body(bucket, CellCommand::Data, &encoded, &mut body).unwrap();
            let mut tag = [0u8; 16];
            for hop in far.hops.iter_mut().rev() {
                tag = hop.backward(&tag, &mut body).unwrap();
            }
            let cell = [circ_id.as_slice(), &tag, &body].concat();
            let mut bytes = alloc::vec![0u8; cell.len() + 64];
            let used = held.link.as_mut().unwrap().send(&cell, &mut bytes).unwrap();
            bytes.truncate(used);
            let events = held
                .node
                .on_capsule(&bytes, self.now, &mut self.rng)
                .unwrap();
            held.events.extend(events);
        }

        /// The commands of one kind that the relays took from a party.
        fn count(&self, party: usize, cmd: Cmd) -> usize {
            self.log
                .iter()
                .filter(|(from, _, taken, _)| *from == party && *taken == cmd)
                .count()
        }
    }

    const ALICE: usize = 0;
    const BOB: usize = 1;
    const EXITS: [u8; 3] = [3, 4, 5];

    /// Two clients, the queue of Alice at relay 3 and the queue of Bob at
    /// relay 4, and the bundle of an invitation of Alice.
    fn invited(net: &mut Net) -> Vec<u8> {
        net.join(0x41, 3, None, &EXITS);
        net.join(0x61, 4, None, &EXITS);
        let mut rng = Rng(1);
        net.node(ALICE).invite(&mut rng).unwrap();
        net.run();
        let events = net.take(ALICE);
        let [ClientEvent::Invitation { bundle, .. }] = &events[..] else {
            panic!("{events:?}");
        };

        bundle.clone()
    }

    /// Two contacts: Alice made the invitation, and Bob accepted it.
    fn contacts(net: &mut Net) -> [ContactId; 2] {
        let bundle = invited(net);
        net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        let alice = ready_contact(&net.take(ALICE)).unwrap();
        let bob = ready_contact(&net.take(BOB)).unwrap();
        [alice, bob]
    }

    fn messages(events: &[ClientEvent]) -> usize {
        events
            .iter()
            .filter(|event| matches!(event, ClientEvent::Message { .. }))
            .count()
    }

    /// The `SenderId` of the queue that a client reads as `recipient`.
    fn sender_of(net: &Net, recipient: [u8; 32]) -> [u8; 32] {
        let held = net
            .queues
            .iter()
            .find(|(_, held)| held.recipient == recipient);
        *held.unwrap().0
    }

    /// The `SEND` commands that the relays took from Alice for one queue.
    fn sends_to(net: &Net, sender: [u8; 32]) -> usize {
        net.log
            .iter()
            .filter(|(from, _, cmd, queue)| *from == ALICE && *cmd == Cmd::Send && *queue == sender)
            .count()
    }

    #[test]
    fn a_flight_2_that_did_not_leave_goes_again_at_the_next_run() {
        let mut net = Net::new();
        let bundle = invited(&mut net);
        // No build of Alice reaches the relay of the queue of Bob, thus her
        // flight 2 waits for a circuit when the run ends.
        net.parties[ALICE].down.insert([4; 32]);
        net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        assert!(ready_contact(&net.take(ALICE)).is_none());
        assert!(ready_contact(&net.take(BOB)).is_none());
        assert_eq!(net.node(ALICE).held_records.len(), 1);
        // The prekey is spent, and the store holds the responder state with
        // flight 2.
        let stored: Vec<u8> = net.parties[ALICE]
            .invitations
            .values()
            .map(|state| state[0])
            .collect();
        assert_eq!(stored, [RESPONDING_STORED_VERSION]);

        net.parties[ALICE].down.clear();
        net.restart(ALICE);
        net.run();
        assert!(ready_contact(&net.take(ALICE)).is_some());
        assert!(ready_contact(&net.take(BOB)).is_some());
        assert!(net.parties[ALICE].invitations.is_empty());
        assert!(net.parties[BOB].invitations.is_empty());
    }

    #[test]
    fn a_flight_3_that_did_not_leave_goes_again_with_the_first_ratchet_record() {
        let mut net = Net::new();
        let bundle = invited(&mut net);
        net.parties[ALICE].down.insert([4; 32]);
        net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        // Flight 2 reaches Bob, and his run ends before a capsule of his
        // answer leaves: the store holds a ready contact.
        net.parties[BOB].cut = true;
        net.parties[ALICE].down.clear();
        net.run();
        let bob = ready_contact(&net.take(BOB)).unwrap();
        assert!(ready_contact(&net.take(ALICE)).is_none());
        assert!(net.parties[BOB].invitations.is_empty());
        let held = &net.node(BOB).contacts[&bob.0];
        assert!(!held.flight.is_empty() && held.opens);

        // The next run sends flight 3 and then the record of NET-292.
        net.restart(BOB);
        net.run();
        let alice = ready_contact(&net.take(ALICE)).unwrap();
        assert!(net.node(ALICE).contacts[&alice.0].channel.can_send());
        // A relay acknowledged each of the two, thus neither goes again.
        let held = &net.node(BOB).contacts[&bob.0];
        assert!(held.flight.is_empty() && !held.opens);
        let sends = net.count(BOB, Cmd::Send);
        net.restart(BOB);
        net.run();
        assert_eq!(net.count(BOB, Cmd::Send), sends);
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(3))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
    }

    #[test]
    fn a_flight_that_a_relay_refuses_with_busy_goes_again_in_a_cover_slot() {
        let mut net = Net::new();
        let bundle = invited(&mut net);
        net.busy = 1;
        net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        // NET-218: the `BUSY` ends no flight, and NET-071: no timer sends it.
        assert!(ready_contact(&net.take(ALICE)).is_none());
        assert_eq!(net.count(BOB, Cmd::Send), 1);
        let now = net.now;
        let slot = net
            .node(BOB)
            .on_cover_slot(false, None, None, now, &mut Rng(4))
            .unwrap();
        assert_eq!(slot, CoverSlot::Retransmission);
        net.run();
        assert!(ready_contact(&net.take(ALICE)).is_some());
        assert!(ready_contact(&net.take(BOB)).is_some());
        // A slot with nothing to send again carries none.
        let slot = net
            .node(BOB)
            .on_cover_slot(false, None, None, now, &mut Rng(5))
            .unwrap();
        assert_eq!(slot, CoverSlot::Nothing);
    }

    #[test]
    fn a_record_of_the_node_that_a_relay_refuses_with_busy_goes_again() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        net.busy = 1;
        net.node(BOB)
            .start_verification(&bob, now, &mut Rng(3))
            .unwrap();
        net.run();
        assert!(net.node(ALICE).contacts[&alice.0].ceremony.is_none());
        // NET-071: a record of Alice that arrives sends nothing again.
        let sends = net.count(BOB, Cmd::Send);
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(5))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        assert_eq!(net.count(BOB, Cmd::Send), sends);
        assert!(net.node(ALICE).contacts[&alice.0].ceremony.is_none());
        let slot = net
            .node(BOB)
            .on_cover_slot(false, None, None, now, &mut Rng(4))
            .unwrap();
        assert_eq!(slot, CoverSlot::Retransmission);
        net.run();
        assert!(net.node(ALICE).contacts[&alice.0].ceremony.is_some());
        // A slot with nothing to send again is free for another item.
        let slot = net
            .node(BOB)
            .on_cover_slot(false, None, None, now, &mut Rng(6))
            .unwrap();
        assert_eq!(slot, CoverSlot::Nothing);
    }

    #[test]
    fn a_batch_of_receipts_is_named_at_the_answer_of_its_relay_and_not_at_its_send() {
        let mut net = Net::new();
        let [_, bob] = contacts(&mut net);
        let now = net.now;
        let carried = ClientEvent::Carried {
            slot: CoverSlot::Receipt,
            serial: 1,
        };
        // The relay refuses the record of the slot for the moment.
        net.busy = 1;
        let receipt = text(9);
        let slot = net
            .node(BOB)
            .on_cover_slot(false, Some((&bob, &receipt)), None, now, &mut Rng(3))
            .unwrap();
        assert_eq!(slot, CoverSlot::Receipt);
        net.run();
        // NET-054: the caller keeps the batch, because no relay holds it.
        assert!(!net.take(BOB).contains(&carried));
        let slot = net
            .node(BOB)
            .on_cover_slot(false, None, None, now, &mut Rng(4))
            .unwrap();
        assert_eq!(slot, CoverSlot::Retransmission);
        net.run();
        // The `QUOTA` of the record names it, and the caller erases it.
        assert!(net.take(BOB).contains(&carried));
        assert_eq!(messages(&net.take(ALICE)), 1);
    }

    #[test]
    fn a_late_answer_names_the_batch_of_its_own_record() {
        let mut net = Net::new();
        let [_, bob] = contacts(&mut net);
        let now = net.now;
        let give = |net: &mut Net, batch: &[u8], seed: u64| {
            let slot = net
                .node(BOB)
                .on_cover_slot(false, Some((&bob, batch)), None, now, &mut Rng(seed))
                .unwrap();
            (slot, net.node(BOB).carried_serial())
        };

        // The record of the first batch has no answer yet when the caller
        // gives the second batch.
        let first = give(&mut net, &text(9), 3);
        let second = give(&mut net, &text(10), 4);
        assert_eq!(first.0, CoverSlot::Receipt);
        assert_eq!(second.0, CoverSlot::Receipt);
        assert_ne!(first.1, second.1);

        // IMP-146: each answer names its own record, thus the caller erases
        // no batch that no relay answered.
        net.run();
        let named: Vec<u64> = net
            .take(BOB)
            .iter()
            .filter_map(|event| match event {
                ClientEvent::Carried { serial, .. } => Some(*serial),
                _ => None,
            })
            .collect();
        assert_eq!(named, [first.1, second.1]);
    }

    #[test]
    fn a_bundle_that_gives_no_flight_1_ends_its_invitation_and_no_run() {
        let mut net = Net::new();
        let mut bundle = invited(&mut net);
        // The length is right, and the version range is the one of a later
        // build. The bundle passes the check of the call, and no flight 1
        // comes from it.
        bundle[32 + 1_184] = 0xFE;
        bundle[32 + 1_184 + 1] = 0xFF;
        let handle = net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        assert_eq!(net.take(BOB), [ClientEvent::InvitationGone { handle }]);
        assert!(!net.node(BOB).holds_handshake());
        assert!(net.node(BOB).contacts.is_empty());
        // The queue made for the answer owes its `DEL`.
        assert_eq!(net.node(BOB).ending_queues().len(), 1);
        assert_eq!(net.count(BOB, Cmd::Send), 0);
    }

    #[test]
    fn a_sub_that_a_relay_refuses_with_limit_goes_again_after_its_wait() {
        let mut net = Net::new();
        let [_, bob] = contacts(&mut net);
        // The relay refuses the first two `SUB` commands of the next run
        // of Alice, and it keeps no subscription for them.
        net.sub_limits = 2;
        net.restart(ALICE);
        net.run();
        let subs = net.count(ALICE, Cmd::Sub);
        let start = net.now;
        net.node(BOB)
            .send(&bob, &text(1), start, &mut Rng(3))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 0);
        // The `SUB` goes again after its wait, and not before.
        net.now = start + SUB_AGAIN_FIRST;
        let now = net.now;
        net.node(ALICE).subscribe_due(now - 1, &mut Rng(4)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs);
        net.node(ALICE).subscribe_due(now, &mut Rng(5)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 1);
        assert_eq!(messages(&net.take(ALICE)), 0);
        // The second refusal doubles the wait, and the third `SUB` passes:
        // the queue gives its record.
        let next = now + 2 * SUB_AGAIN_FIRST;
        net.node(ALICE)
            .subscribe_due(next - 1, &mut Rng(6))
            .unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 1);
        net.node(ALICE).subscribe_due(next, &mut Rng(7)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 2);
        assert_eq!(messages(&net.take(ALICE)), 1);
        // No `SUB` waits any more.
        net.node(ALICE)
            .subscribe_due(next + SUB_AGAIN_MAX, &mut Rng(8))
            .unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 2);
    }

    #[test]
    fn a_sub_that_a_relay_refuses_with_another_reason_goes_again_too() {
        for reason in [Reason::Version, Reason::Admission] {
            let mut net = Net::new();
            let [_, bob] = contacts(&mut net);
            net.sub_limits = 1;
            net.sub_reason = reason;
            net.restart(ALICE);
            net.run();
            let subs = net.count(ALICE, Cmd::Sub);
            let start = net.now;
            net.node(BOB)
                .send(&bob, &text(1), start, &mut Rng(3))
                .unwrap();
            net.run();
            assert_eq!(messages(&net.take(ALICE)), 0);

            // The relay holds no subscription, thus the `SUB` goes again
            // after its wait, and the queue gives its record.
            net.now = start + SUB_AGAIN_FIRST;
            let now = net.now;
            net.node(ALICE).subscribe_due(now, &mut Rng(5)).unwrap();
            net.run();
            assert_eq!(net.count(ALICE, Cmd::Sub), subs + 1);
            assert_eq!(messages(&net.take(ALICE)), 1);
        }
    }

    /// The renewal record of `bundle` as `party` seals it for `contact`:
    /// with the secret of the guard that the party holds, or with none.
    fn record_of(
        net: &mut Net,
        party: usize,
        contact: &ContactId,
        bundle: &[u8],
        proves: bool,
    ) -> Vec<u8> {
        let held = &net.node(party).contacts[&contact.0];
        let (seq, secret) = (held.guard.seq, *held.guard.secret);
        let record = RenewalRecord {
            proof: proves.then_some((seq, &secret)),
            bundle,
        };
        let mut out = alloc::vec![0u8; record.len()];
        record.encode(&mut out).unwrap();
        out
    }

    /// Marks the channel of Alice stale and runs her checks until her
    /// renewal makes its queue.
    fn offer(net: &mut Net, alice: &ContactId) {
        net.node(ALICE).mark_stale(alice).unwrap();
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(5)).unwrap();
        net.now = net.node(ALICE).sweep_time(alice).unwrap();
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(6)).unwrap();
        net.run();
    }

    #[test]
    fn the_bundle_of_a_renewal_that_did_not_leave_goes_again_at_the_next_run() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // A new run of Alice holds no circuit to the relay of Bob, and no
        // build reaches it: the bundle waits when the run ends.
        net.parties[ALICE].down.insert([4; 32]);
        net.restart(ALICE);
        net.run();
        offer(&mut net, &alice);
        assert_eq!(net.node(ALICE).held_records.len(), 1);
        let stored: Vec<u8> = net.parties[ALICE]
            .invitations
            .values()
            .map(|state| state[0])
            .collect();
        assert_eq!(stored, [RENEWAL_STORED_VERSION]);

        // NET-326: the next run sends the bundle, and the two renew.
        net.parties[ALICE].down.clear();
        net.restart(ALICE);
        net.run();
        let renewed = |events: &[ClientEvent], contact: ContactId| {
            events.contains(&ClientEvent::ChannelRenewed { contact })
        };
        assert!(renewed(&net.take(ALICE), alice));
        assert!(renewed(&net.take(BOB), bob));
        assert!(!net.node(ALICE).is_stale(&alice));
        // NET-329, WIR-044: each queue of the old channels owes its `DEL`,
        // and none went with the handshake.
        assert_eq!(net.count(ALICE, Cmd::Del) + net.count(BOB, Cmd::Del), 0);
        assert_eq!(net.node(ALICE).ending_queues().len(), 1);
        assert_eq!(net.node(BOB).ending_queues().len(), 1);
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(7))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
    }

    #[test]
    fn an_offer_of_a_renewal_that_no_peer_answers_ends_and_a_new_one_follows() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        // Bob is away: the relay holds the bundle, and no flight 1 comes.
        net.parties[BOB].cut = true;
        offer(&mut net, &alice);
        let offered: Vec<[u8; 32]> = net.node(ALICE).halves.keys().copied().collect();
        assert_eq!(offered.len(), 1);
        assert!(net.node(ALICE).halves[&offered[0]].acked);

        net.now += crate::identity::INVITE_TTL - 1;
        let now = net.now;
        assert!(net
            .node(ALICE)
            .rotate_due(now, &mut Rng(7))
            .unwrap()
            .is_empty());
        // At `INVITE_TTL` the offer ends, the user sees the dead channel,
        // and the queue of the offer owes its `DEL`.
        let events = net.node(ALICE).rotate_due(now + 1, &mut Rng(8)).unwrap();
        assert_eq!(events, [ClientEvent::ChannelDead { contact: alice }]);
        assert!(net.node(ALICE).halves.is_empty());
        // No party holds the address of that queue, thus its `DEL` waits
        // for no delay. The check sends it, and the store drops the queue
        // end at the next call.
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        // The next checks offer a new bundle.
        net.node(ALICE).rotate_due(now + 2, &mut Rng(9)).unwrap();
        net.run();
        assert!(net.parties[ALICE].invitations.is_empty());
        net.now = net.node(ALICE).sweep_time(&alice).unwrap();
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(10)).unwrap();
        net.run();
        let again: Vec<[u8; 32]> = net.node(ALICE).halves.keys().copied().collect();
        assert_eq!(again.len(), 1);
        assert_ne!(again, offered);
    }

    #[test]
    fn a_handshake_of_another_holder_of_the_bundle_changes_no_channel() {
        const CAROL: usize = 2;
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let queue = net.node(ALICE).inbound_queue(&alice).unwrap().0;
        // Bob is away, and Carol holds the bundle of the renewal of Alice.
        net.parties[BOB].cut = true;
        offer(&mut net, &alice);
        let offered: Vec<[u8; 32]> = net.node(ALICE).halves.keys().copied().collect();
        assert_eq!(offered.len(), 1);
        let bundle = net.node(ALICE).halves[&offered[0]].bundle.clone();
        net.join(0x71, 3, None, &EXITS);
        net.node(CAROL)
            .accept(bundle.to_vec(), &mut Rng(4))
            .unwrap();
        net.run();
        // NET-329: the flight 3 of Carol names another key. The channel of
        // Alice stays, and the handshake and the renewal end.
        let events = net.take(ALICE);
        assert!(!events.contains(&ClientEvent::ChannelRenewed { contact: alice }));
        assert_eq!(net.node(ALICE).inbound_queue(&alice).unwrap().0, queue);
        assert!(net.node(ALICE).halves.is_empty());
        assert!(!net.node(ALICE).renewing.contains(&alice.0));
        assert!(net.node(ALICE).is_stale(&alice));
        // The queue of the offer owes its `DEL`, and the next checks offer
        // a new bundle.
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(8)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        net.now = net.node(ALICE).sweep_time(&alice).unwrap();
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(9)).unwrap();
        net.run();
        let again: Vec<[u8; 32]> = net.node(ALICE).halves.keys().copied().collect();
        assert_eq!(again.len(), 1);
        assert_ne!(again, offered);
        assert!(net.node(BOB).contacts.contains_key(&bob.0));
    }

    #[test]
    fn a_contact_with_no_channel_renews_from_the_key_and_the_queue_of_the_peer() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.join(0x61, 3, None, &EXITS);
        let [alice, bob] = contacts(&mut net);
        net.commit(ALICE);
        // DEV-319: what a device of the set that never held the channel
        // has of it. That form holds no ratchet and no queue of the user.
        let full = net.parties[ALICE].contacts[&alice.0].clone();
        let salt = stored_contact_salt(&full).unwrap();
        let end = stored_channel_end(&full).unwrap().unwrap();
        // The guard of the first handshake goes with the end.
        assert_eq!(end.guard_seq, 1);
        let bare = bare_contact_state(&salt, &alice.0, &end).unwrap();
        assert!(bare.len() < full.len() / 4);
        assert!(stored_channel_end(&shadow_contact_state(&salt))
            .unwrap()
            .is_none());
        // The form gives the same end again, and the two pairwise keys.
        assert!(stored_channel_end(&bare).unwrap().unwrap() == end);
        let root = RootIdentity::new(Secret::new([0x41; 32]));
        assert_eq!(
            stored_contact_keys(&bare, &root).ok(),
            stored_contact_keys(&full, &root).ok()
        );
        // A form whose end does not restore is no stored contact.
        let short = ChannelEnd {
            outbound: Zeroizing::new(end.outbound[1..].to_vec()),
            ..end.clone()
        };
        assert!(bare_contact_state(&salt, &alice.0, &short).is_err());
        // A form of the earlier version holds no guard, and it restores.
        let mut earlier = bare[..bare.len() - 36].to_vec();
        earlier[0] = BARE_VERSION;
        let read = stored_channel_end(&earlier).unwrap().unwrap();
        assert_eq!(read.guard_seq, 0);
        assert!(read.outbound == end.outbound);
        assert!(node_of(0x41, None, &EXITS)
            .restore_contact(&earlier)
            .is_ok());

        // The device that takes the set over starts from that form alone.
        let old_queue = net.node(ALICE).inbound_queue(&alice).unwrap().0;
        net.parties[ALICE].contacts.clear();
        net.parties[ALICE].contacts.insert(alice.0, bare.to_vec());
        net.restart(ALICE);
        net.run();
        net.take(ALICE);
        assert!(net.node(ALICE).is_stale(&alice));
        assert!(net.node(ALICE).inbound_queue(&alice).is_none());
        let subs = net.count(ALICE, Cmd::Sub);

        // A record of the user waits, and it starts the renewal at once.
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(21))
            .unwrap();
        net.run();
        let events = net.take(ALICE);
        assert!(events.contains(&ClientEvent::ChannelRenewed { contact: alice }));
        assert!(!net.node(ALICE).is_stale(&alice));
        assert_eq!(messages(&net.take(BOB)), 1);
        // The channel is new: its queue is not the one of the device that
        // owned the channel before, and that queue took no `SUB`.
        let new_queue = net.node(ALICE).inbound_queue(&alice).unwrap().0;
        assert_ne!(new_queue, old_queue);
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 1);
        // The peer writes on the new channel, and the store holds the full
        // form from here on.
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(2), now, &mut Rng(22))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 1);
        net.commit(ALICE);
        let stored = net.parties[ALICE].contacts[&alice.0].clone();
        assert_eq!(stored.first(), Some(&CONTACT_GUARD_VERSION));
        // NET-356: the bundle showed the secret of the guard of the device
        // that owned the channel, the peer asked no question, and the new
        // guard counts from that one.
        assert!(!events.contains(&ClientEvent::RenewalAsked { contact: alice }));
        assert!(!net.node(BOB).renewal_asked(&bob));
        assert_eq!(stored_channel_end(&stored).unwrap().unwrap().guard_seq, 2);
    }

    /// Runs the checks of a client until its inbound queue for a contact
    /// moves.
    fn rotate(net: &mut Net, party: usize, contact: &ContactId) {
        let before = net.node(party).inbound_queue(contact).unwrap().0;
        for turn in 0..6 {
            let now = net.now;
            let events = net
                .node(party)
                .rotate_due(now, &mut Rng(70 + turn))
                .unwrap();
            net.parties[party].events.extend(events);
            net.run();
            if net.node(party).inbound_queue(contact).unwrap().0 != before {
                return;
            }
        }

        panic!("the queue did not rotate");
    }

    #[test]
    fn a_lost_queue_is_made_again_in_a_relay_set_of_one_operator() {
        // NET-340: each relay of a provisional directory can stand under
        // one operator. First a set with three queue relays, and then a
        // set with one.
        for exits in [&EXITS[..], &EXITS[..1]] {
            let mut net = Net::new();
            net.join(0x41, 3, Some(9), exits);
            net.join(0x61, 3, Some(9), exits);
            net.node(ALICE).invite(&mut Rng(1)).unwrap();
            net.run();
            let events = net.take(ALICE);
            let [ClientEvent::Invitation { bundle, .. }] = &events[..] else {
                panic!("{events:?}");
            };

            net.node(BOB).accept(bundle.clone(), &mut Rng(2)).unwrap();
            net.run();
            let alice = ready_contact(&net.take(ALICE)).unwrap();
            let (lost, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();

            // A queue of an ordinary age stays: no other operator holds a
            // place for it, and the set of one relay holds no other relay.
            net.now += 200 * 86_400;
            let now = net.now;
            net.node(ALICE).rotate_due(now, &mut Rng(3)).unwrap();
            net.run();
            if exits.len() == 1 {
                assert_eq!(net.node(ALICE).inbound_queue(&alice).unwrap().0, lost);
            }

            // NET-324: the relay lost the queue, and the `SUB` of the next
            // run finds none.
            net.queues.retain(|_, held| held.recipient != lost);
            net.restart(ALICE);
            net.run();
            rotate(&mut net, ALICE, &alice);
            let (made, relay, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
            assert_ne!(made, lost);
            // Another relay takes the queue where the set holds one.
            assert_eq!(relay == [3; 32], exits.len() == 1);
            assert!(net
                .take(ALICE)
                .iter()
                .any(|event| matches!(event, ClientEvent::QueueRotated { .. })));
        }
    }

    #[test]
    fn a_circuit_with_inbound_queues_builds_again_after_its_build_ran_out_of_time() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // The next run of Alice builds to relay 3, which holds her queue,
        // and to relay 5. The first build gets no answer.
        net.parties[ALICE].down.insert([3; 32]);
        net.restart(ALICE);
        net.node(ALICE).open_circuit([5; 32], &mut Rng(3)).unwrap();
        net.run();
        let start = net.now;
        assert!(net.node(ALICE).on_tick(start).is_empty());
        // The run lives on with its second circuit.
        assert!(net
            .node(ALICE)
            .on_tick(start + CIRCUIT_BUILD_TIMEOUT)
            .is_empty());
        let subs = net.count(ALICE, Cmd::Sub);
        net.now = start + CIRCUIT_BUILD_TIMEOUT;
        net.node(BOB)
            .send(&bob, &text(1), start, &mut Rng(4))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 0);

        // NET-347: no record of Alice waits for that relay, and the build
        // still starts again. Its `SUB` goes when it is ready.
        net.parties[ALICE].down.clear();
        let now = net.now;
        net.node(ALICE).rebuild_lost(now, &mut Rng(5)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Sub), subs + 1);
        assert_eq!(messages(&net.take(ALICE)), 1);
        assert!(net.node(ALICE).contacts.contains_key(&alice.0));
        // The builds to one relay back off.
        assert!(net.node(ALICE).rebuilds.contains_key(&[3; 32]));
    }

    /// The `DESTROY` of the session control for each ready circuit of a
    /// node, as the guard sends it (`NET-322`).
    fn destroys_of(node: &ClientNode) -> Vec<Vec<u8>> {
        node.slots
            .iter()
            .filter(|slot| slot.is_ready())
            .filter_map(Slot::circ_id)
            .map(|circ_id| {
                let value = [&[0x04][..], &circ_id].concat();
                let mut out = alloc::vec![0u8; value.len() + 8];
                let used =
                    capsule::encode(capsule::CapsuleType::Session, &value, &mut out).unwrap();
                out.truncate(used);
                out
            })
            .collect()
    }

    #[test]
    fn a_relay_that_ends_the_last_circuit_ends_no_run() {
        let mut net = Net::new();
        let [_, bob] = contacts(&mut net);
        net.take(ALICE);
        let now = net.now;
        let subs = net.count(ALICE, Cmd::Sub);

        // Each circuit of Alice ends at its relays. The last one builds
        // again in its slot, thus the run holds a circuit.
        for capsule in destroys_of(net.node(ALICE)) {
            let events = net
                .node(ALICE)
                .on_capsule(&capsule, now, &mut Rng(6))
                .unwrap();
            assert_eq!(events, [ClientEvent::CircuitLost]);
        }
        assert!(net.node(ALICE).has_circuit());
        assert!(!net.node(ALICE).is_ready());

        // The run serves again. The next tick builds the circuit of the
        // queues, its `SUB` goes, and a record of Bob arrives.
        net.run();
        assert!(net.node(ALICE).is_ready());
        net.node(ALICE).rebuild_lost(now, &mut Rng(5)).unwrap();
        net.run();
        assert!(net.count(ALICE, Cmd::Sub) > subs);
        net.node(BOB)
            .send(&bob, &text(1), now, &mut Rng(4))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 1);
    }

    #[test]
    fn a_last_circuit_that_ends_again_inside_its_back_off_ends_the_run() {
        let mut net = Net::new();
        contacts(&mut net);
        let now = net.now;
        for capsule in destroys_of(net.node(ALICE)) {
            net.node(ALICE)
                .on_capsule(&capsule, now, &mut Rng(6))
                .unwrap();
        }
        net.run();
        assert!(net.node(ALICE).is_ready());

        // NET-347: the relay ends the new circuit at once. No build starts
        // inside the back-off, thus a relay draws no build for each
        // `DESTROY` that it sends.
        for capsule in destroys_of(net.node(ALICE)) {
            let events = net
                .node(ALICE)
                .on_capsule(&capsule, now, &mut Rng(7))
                .unwrap();
            assert_eq!(events, [ClientEvent::CircuitLost]);
        }
        assert!(!net.node(ALICE).has_circuit());
    }

    #[test]
    fn the_del_of_a_rotated_queue_leaves_after_its_own_delay_and_lives_through_a_restart() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let (first, first_relay, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        // The chain of Alice opens with the first record of Bob, which the
        // handshake sent. A forced rotation needs no age.
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        assert!(net.node(ALICE).inbound_queue(&alice).unwrap().2);
        net.take(ALICE);

        // NET-177: a record of Bob on the new queue ends the rotation.
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(1), now, &mut Rng(3))
            .unwrap();
        net.run();
        let events = net.take(ALICE);
        assert!(events.contains(&ClientEvent::QueueEnded { queue: first }));
        assert!(!net.node(ALICE).inbound_queue(&alice).unwrap().2);
        // WIR-044: the `DEL` does not leave with that record.
        assert_eq!(net.count(ALICE, Cmd::Del), 0);
        assert_eq!(net.node(ALICE).ending_queues(), [(first, first_relay)]);
        assert_eq!(
            net.parties[ALICE].invitations[&first][0],
            ENDING_STORED_VERSION
        );
        let ending = &net.node(ALICE).ending[&first];
        let at = ending.from + ending.delay;
        assert!(ending.delay >= 1 && ending.delay <= DEL_DELAY_MAX);
        assert_eq!(ending.from, now);
        net.node(ALICE).rotate_due(at - 1, &mut Rng(4)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 0);

        // The store holds the queue end, and a later run reads the queue
        // again. NET-178: its `DEL` waits for the end of the delay, and
        // then for a subscription that gave no record for `DRAIN_QUIET`.
        net.now = at;
        net.restart(ALICE);
        net.run();
        assert!(net.node(ALICE).ending[&first].reader.is_some());
        for wait in [0, DRAIN_QUIET - 1] {
            net.node(ALICE)
                .rotate_due(at + wait, &mut Rng(5 + wait))
                .unwrap();
            net.run();
            assert_eq!(net.count(ALICE, Cmd::Del), 0);
        }

        net.node(ALICE)
            .rotate_due(at + DRAIN_QUIET, &mut Rng(9))
            .unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        assert!(net.node(ALICE).ending_queues().is_empty());
        assert!(!net.queues.values().any(|held| held.recipient == first));
        // The store drops the queue end at the next call, after the
        // capsule of the `DEL` left.
        assert_eq!(net.parties[ALICE].invitations.len(), 1);
        net.node(ALICE).on_tick(at + DRAIN_QUIET + 1);
        net.run();
        assert!(net.parties[ALICE].invitations.is_empty());
    }

    #[test]
    fn a_record_in_the_replaced_queue_arrives_after_the_rotation_ended_across_a_restart() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let (first, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let old = sender_of(&net, first);
        // The relay of the old queue gives Alice nothing, as for
        // records that still travel to it. Two records of Bob go there.
        net.queues.get_mut(&old).unwrap().reader = None;
        let now = net.now;
        for tag in 1..=2 {
            net.node(BOB)
                .send(&bob, &text(tag), now, &mut Rng(u64::from(tag)))
                .unwrap();
            net.run();
        }

        assert_eq!(messages(&net.take(ALICE)), 0);
        // Alice rotates, Bob takes the address, and his next record goes
        // to the new queue: the rotation ends (NET-177).
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        net.take(ALICE);
        net.node(BOB)
            .send(&bob, &text(3), now, &mut Rng(3))
            .unwrap();
        net.run();
        let events = net.take(ALICE);
        assert!(events.contains(&ClientEvent::QueueEnded { queue: first }));
        assert_eq!(messages(&events), 1);
        // The old queue left the channel with the two records in it, and
        // its stored form names the contact that reads it.
        assert!(!net.node(ALICE).inbound_queue(&alice).unwrap().2);
        let stored = &net.parties[ALICE].invitations[&first];
        assert_eq!(stored[0], ENDING_STORED_VERSION);
        assert!(stored.ends_with(&alice.0));
        let ending = &net.node(ALICE).ending[&first];
        let at = ending.from + ending.delay;

        // A new run subscribes to the replaced queue again, and the two
        // records arrive under the ratchet of the contact.
        net.restart(ALICE);
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 2);
        // The replaced queue takes its `ACK`, thus its relay gives no
        // record of it a second time.
        let later = now + umbra_queue::params::RECEIPT_MIN_DELAY;
        for seed in 0..4 {
            net.node(ALICE)
                .on_cover_slot(false, None, None, later, &mut Rng(20 + seed))
                .unwrap();
            net.run();
        }

        assert!(net.queues[&old].records.is_empty());
        // NET-178: the `DEL` leaves when its delay ended and the queue
        // gave no record for `DRAIN_QUIET`, and not before.
        let due = at.max(now + DRAIN_QUIET);
        net.node(ALICE).rotate_due(due - 1, &mut Rng(30)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 0);
        net.node(ALICE).rotate_due(due, &mut Rng(31)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        assert!(!net.queues.contains_key(&old));
        // The channel lost no record, and it serves on.
        net.node(BOB)
            .send(&bob, &text(4), now, &mut Rng(4))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 1);
    }

    /// NTF-135: the store of a contact names each of its queues, thus the
    /// wake table maps a queue after a rotation to its conversation.
    #[test]
    fn a_stored_contact_names_each_of_its_queues_across_a_rotation() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let (first, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let stored =
            |net: &Net| stored_contact_queues(&net.parties[ALICE].contacts[&alice.0]).unwrap();
        assert_eq!(stored(&net), [first]);

        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        let (second, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        assert_ne!(second, first);
        assert_eq!(stored(&net), [second, first]);

        // Bob writes to the new queue, and the rotation ends (NET-177).
        net.take(ALICE);
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(1), now, &mut Rng(3))
            .unwrap();
        net.run();
        assert!(!net.node(ALICE).inbound_queue(&alice).unwrap().2);
        assert_eq!(stored(&net), [second]);
        assert!(stored_contact_queues(&shadow_contact_state(&[1; 16]))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_forced_rotation_starts_before_a_contact_that_no_relay_can_serve() {
        const CAROL: usize = 2;
        // NET-340: a provisional directory with one queue relay. An
        // ordinary rotation finds no other relay there, and a forced one
        // takes the relay of the lost queue.
        let mut net = Net::new();
        for seed in [0x41, 0x61, 0x71] {
            net.join(seed, 3, Some(9), &EXITS[..1]);
        }
        let mut made = Vec::new();
        for (seed, peer) in [(1, BOB), (3, CAROL)] {
            net.node(ALICE).invite(&mut Rng(seed)).unwrap();
            net.run();
            let events = net.take(ALICE);
            let [ClientEvent::Invitation { bundle, .. }] = &events[..] else {
                panic!("{events:?}");
            };

            net.node(peer)
                .accept(bundle.clone(), &mut Rng(seed + 1))
                .unwrap();
            net.run();
            made.push(ready_contact(&net.take(ALICE)).unwrap());
        }

        let [to_bob, to_carol] = made[..] else {
            panic!("two contacts");
        };

        assert!(to_bob < to_carol);
        // Each queue is past its age, thus the contact of Bob is due at
        // each check. It comes first in the order of the contacts. The
        // contact of Carol lost its queue.
        net.now += 200 * 86_400;
        net.node(ALICE).rotate_now(&to_carol).unwrap();
        let lost = net.node(ALICE).inbound_queue(&to_carol).unwrap().0;
        let kept = net.node(ALICE).inbound_queue(&to_bob).unwrap().0;
        rotate(&mut net, ALICE, &to_carol);
        assert_ne!(net.node(ALICE).inbound_queue(&to_carol).unwrap().0, lost);
        assert_eq!(net.node(ALICE).inbound_queue(&to_bob).unwrap().0, kept);
    }

    #[test]
    fn a_rotation_builds_its_circuit_to_a_relay_that_a_chain_reaches() {
        // The one circuit of Alice ends at the relay of her queue, thus
        // each rotation needs a new circuit.
        for seed in 0..16 {
            let mut net = Net::new();
            net.join(0x41, 3, None, &EXITS);
            net.join(0x61, 3, None, &EXITS);
            net.node(ALICE).invite(&mut Rng(1)).unwrap();
            net.run();
            let events = net.take(ALICE);
            let [ClientEvent::Invitation { bundle, .. }] = &events[..] else {
                panic!("{events:?}");
            };

            net.node(BOB).accept(bundle.clone(), &mut Rng(2)).unwrap();
            net.run();
            let alice = ready_contact(&net.take(ALICE)).unwrap();
            assert_eq!(net.node(ALICE).slots.len(), 1);
            // NET-033: no chain ends at a relay of layer 2 with the queue
            // role, or at a queue relay of the operator of the ingress.
            for number in 6..14 {
                let mut relay = candidate(number, 2);
                relay.candidate.queue = true;
                net.node(ALICE).relays.push(relay);
            }
            for number in 14..16 {
                let mut relay = candidate(number, 3);
                relay.candidate.operator_id = [1; 32];
                net.node(ALICE).relays.push(relay);
            }
            let (old, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();

            // The first check starts the build, and the second one makes
            // the queue.
            net.now += 200 * 86_400;
            let now = net.now;
            net.node(ALICE).rotate_due(now, &mut Rng(seed)).unwrap();
            let node = net.node(ALICE);
            assert_eq!(node.slots.len(), 2, "seed {seed}");
            let exit = node.slots[1].chain.unwrap()[2];
            assert!(exit == [4; 32] || exit == [5; 32], "seed {seed}");
            net.run();
            net.node(ALICE)
                .rotate_due(now + 1, &mut Rng(seed + 100))
                .unwrap();
            net.run();
            let (made, relay, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
            assert_ne!(made, old, "seed {seed}");
            assert_eq!(relay, exit, "seed {seed}");
        }
    }

    #[test]
    fn one_del_leaves_in_a_run_and_the_next_one_waits_for_the_next_run() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        for seed in 0..2 {
            net.node(ALICE).make_notify_queue(&mut Rng(seed)).unwrap();
        }
        net.run();
        let queues: Vec<[u8; 32]> = net
            .take(ALICE)
            .iter()
            .filter_map(|event| match event {
                ClientEvent::NotifyQueue { recipient_id, .. } => Some(*recipient_id),
                _ => None,
            })
            .collect();
        assert_eq!(queues.len(), 2);
        // NTF-133: each queue ends, and each owes its `DEL`.
        for queue in &queues {
            net.node(ALICE)
                .end_notify_queue(queue, &mut Rng(3))
                .unwrap();
        }
        let now = net.now;
        // WIR-045: one `DEL` goes in a run.
        for turn in 0..3 {
            net.node(ALICE).rotate_due(now + turn, &mut Rng(4)).unwrap();
            net.run();
        }
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        assert_eq!(net.node(ALICE).ending_queues().len(), 1);
        assert_eq!(net.parties[ALICE].invitations.len(), 1);
        // The next run sends the other one, and the row of a queue end
        // restores no handshake.
        net.restart(ALICE);
        assert!(!net.node(ALICE).holds_handshake());
        // No circuit reads a queue end that names no contact.
        let node = net.node(ALICE);
        assert!(node.ending.values().all(|ending| ending.reader.is_none()));
        assert!(node.slots.iter().all(|slot| slot.queues.is_empty()));
        net.run();
        for turn in 0..3 {
            net.node(ALICE)
                .rotate_due(now + 10 + turn, &mut Rng(5))
                .unwrap();
            net.run();
        }

        assert_eq!(net.count(ALICE, Cmd::Del), 2);
        assert!(net.parties[ALICE].invitations.is_empty());
        assert!(net.queues.is_empty());
    }

    #[test]
    fn an_invitation_ends_at_its_lifetime_and_at_the_word_of_the_user() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.join(0x61, 4, None, &EXITS);
        for seed in 0..2 {
            net.node(ALICE).invite(&mut Rng(seed)).unwrap();
        }
        net.run();
        let bundles: Vec<Vec<u8>> = net
            .take(ALICE)
            .into_iter()
            .filter_map(|event| match event {
                ClientEvent::Invitation { bundle, .. } => Some(bundle),
                _ => None,
            })
            .collect();
        let queues: Vec<[u8; 32]> = net.node(ALICE).halves.keys().copied().collect();
        assert_eq!((bundles.len(), queues.len()), (2, 2));
        let start = net.now;
        net.node(ALICE).rotate_due(start, &mut Rng(3)).unwrap();

        // CRY-123: the user deletes one. Its prekey goes, and its queue
        // owes a `DEL`.
        net.node(ALICE)
            .end_invitation(&queues[0], &mut Rng(4))
            .unwrap();
        assert_eq!(net.node(ALICE).halves.len(), 1);
        net.run();
        assert_eq!(
            net.parties[ALICE].invitations[&queues[0]][0],
            ENDING_STORED_VERSION
        );

        // IDN-127: the other one ends at `INVITE_TTL` after its issue, in
        // a later run also.
        net.restart(ALICE);
        net.run();
        let last = start + crate::identity::INVITE_TTL - 1;
        net.node(ALICE).rotate_due(last, &mut Rng(5)).unwrap();
        assert_eq!(net.node(ALICE).halves.len(), 1);
        net.node(ALICE).rotate_due(last + 1, &mut Rng(6)).unwrap();
        assert!(net.node(ALICE).halves.is_empty());
        net.run();
        // A flight 1 for an invitation that ended makes no contact.
        for (seed, bundle) in (10u64..).zip(bundles) {
            net.node(BOB).accept(bundle, &mut Rng(seed)).unwrap();
        }
        net.run();
        assert!(ready_contact(&net.take(ALICE)).is_none());
        assert!(net.node(ALICE).contacts.is_empty());
    }

    #[test]
    fn a_clock_movement_starts_the_grace_of_a_rotation_and_each_lifetime_again() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        net.node(ALICE).invite(&mut Rng(3)).unwrap();
        net.run();
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        let start = net.now;
        let (_, _, reads_both) = net.node(ALICE).inbound_queue(&alice).unwrap();
        assert!(reads_both);

        // SCP-019: the clock of the device jumps by more than the grace
        // and more than the lifetime of an invitation. Each duration
        // starts again there, thus nothing ends.
        let jumped = start + crate::identity::INVITE_TTL + 86_400;
        net.node(ALICE).clock_moved(jumped);
        let events = net.node(ALICE).rotate_due(jumped, &mut Rng(4)).unwrap();
        assert!(events.is_empty());
        assert!(net.node(ALICE).inbound_queue(&alice).unwrap().2);
        assert_eq!(net.node(ALICE).halves.len(), 1);
        // The store holds the new start.
        net.run();
        net.restart(ALICE);
        net.run();
        let events = net
            .node(ALICE)
            .rotate_due(jumped + ROTATE_GRACE - 1, &mut Rng(5))
            .unwrap();
        assert!(events.is_empty());
        // SCP-021: the grace ends after its whole length from the movement.
        let events = net
            .node(ALICE)
            .rotate_due(jumped + ROTATE_GRACE, &mut Rng(6))
            .unwrap();
        assert!(matches!(events[..], [ClientEvent::QueueEnded { .. }]));
        assert_eq!(net.node(ALICE).halves.len(), 1);
    }

    #[test]
    fn a_clock_that_moves_back_after_a_jump_starts_each_lifetime_again() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.node(ALICE).invite(&mut Rng(3)).unwrap();
        net.run();
        let start = net.now;

        // SCP-019: the clock jumps forward by years, and one check runs
        // there. The movement back starts the lifetime again at the
        // corrected time, and the invitation ends at its usual time.
        let ahead = start + 10 * crate::identity::INVITE_TTL;
        net.node(ALICE).clock_moved(ahead);
        net.node(ALICE).rotate_due(ahead, &mut Rng(4)).unwrap();
        net.node(ALICE).clock_moved(start);
        net.node(ALICE).rotate_due(start, &mut Rng(5)).unwrap();

        let last = start + crate::identity::INVITE_TTL - 1;
        net.node(ALICE).rotate_due(last, &mut Rng(6)).unwrap();
        assert_eq!(net.node(ALICE).halves.len(), 1);
        net.node(ALICE).rotate_due(last + 1, &mut Rng(7)).unwrap();
        assert!(net.node(ALICE).halves.is_empty());
    }

    #[test]
    fn a_link_fetch_waits_when_a_circuit_of_another_mode_reaches_its_relay() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        // No build of the mode of the node reaches relay 4 yet.
        net.parties[ALICE].down.insert([4; 32]);
        let fragment = Fragment {
            key: [1; 32],
            link_id: [2; 24],
            relay_ref: relay_hint(&[4; 32]),
        };
        net.node(ALICE)
            .accept_link(&fragment.to_bytes(), &mut Rng(3))
            .unwrap();
        net.run();
        assert_eq!(net.node(ALICE).held_fetches.len(), 1);
        // NET-028: a circuit of the Private mode to that relay is ready
        // first. It takes no fetch, and the run goes on.
        net.node(ALICE)
            .add_circuit_in(Some([4; 32]), DelayClass::Private, &mut Rng(4))
            .unwrap();
        let private = net.node(ALICE).slots.len() - 1;
        net.run();
        net.make_ready(ALICE, private);
        net.run();
        assert_eq!(net.node(ALICE).held_fetches.len(), 1);
        assert_eq!(net.count(ALICE, Cmd::Iget), 0);
        // The circuit of the mode of the node takes it.
        net.parties[ALICE].down.clear();
        net.run();
        assert!(net.node(ALICE).held_fetches.is_empty());
        assert_eq!(net.count(ALICE, Cmd::Iget), 1);
    }

    #[test]
    fn a_second_bundle_of_a_renewal_starts_no_second_answer_before_the_first_queue_exists() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // A bundle under the pairwise identity of Alice for this contact.
        let salt = net.node(ALICE).contacts[&alice.0].salt;
        let identity = net.node(ALICE).root.pairwise_identity(&salt);
        let queue = QueueAddress {
            relay_id: [3; 32],
            sender_id: [0x31; 32],
            qs_auth_sk: Secret::new([0x32; 32]),
            qe: Secret::new([0x33; 32]),
        };
        let (_, bundle) = Inviter::issue(&identity, queue, &mut Rng(3)).unwrap();
        let bundle = record_of(&mut net, ALICE, &alice, &bundle, true);
        // The relay holds the queue of the bundle, thus it takes flight 1.
        hold_queue(&mut net, [0x31; 32]);
        let news = |net: &mut Net| {
            net.node(BOB)
                .waiting
                .values()
                .filter(|waiting| matches!(waiting, Waiting::Queue(_)))
                .count()
        };
        // NET-327: the answer runs from the `NEW` of its queue on.
        net.node(BOB)
            .on_renewal(bob.0, &bundle, 1_000, &mut Rng(4))
            .unwrap();
        assert_eq!(news(&mut net), 1);
        net.node(BOB)
            .on_renewal(bob.0, &bundle, 1_000, &mut Rng(5))
            .unwrap();
        assert_eq!(news(&mut net), 1);
        net.run();
        assert_eq!(net.node(BOB).halves.len(), 1);
        net.node(BOB)
            .on_renewal(bob.0, &bundle, 1_000, &mut Rng(6))
            .unwrap();
        assert_eq!(news(&mut net), 0);
    }

    fn renewed(events: &[ClientEvent], contact: ContactId) -> bool {
        events.contains(&ClientEvent::ChannelRenewed { contact })
    }

    fn asked(events: &[ClientEvent], contact: ContactId) -> bool {
        events.contains(&ClientEvent::RenewalAsked { contact })
    }

    /// The counter and the secret of the guard that `party` set.
    fn own_guard(net: &mut Net, party: usize, contact: &ContactId) -> (u32, [u8; 32], bool) {
        let guard = &net.node(party).contacts[&contact.0].guard;
        (guard.seq, *guard.secret, guard.owed)
    }

    /// The guard of its peer that `party` holds.
    fn held_guard(net: &mut Net, party: usize, contact: &ContactId) -> (u32, [u8; 32], bool) {
        let guard = net.node(party).contacts[&contact.0].peer_guard;
        (guard.seq, guard.commitment, guard.spent)
    }

    /// A renewal record with no secret, under the pairwise identity of
    /// Alice: what a party that holds that identity and no guard seals.
    fn bare_offer(net: &mut Net, alice: &ContactId, tag: u8) -> Vec<u8> {
        let salt = net.node(ALICE).contacts[&alice.0].salt;
        let identity = net.node(ALICE).root.pairwise_identity(&salt);
        let queue = QueueAddress {
            relay_id: [3; 32],
            sender_id: [tag; 32],
            qs_auth_sk: Secret::new([0x32; 32]),
            qe: Secret::new([0x33; 32]),
        };
        let (_, bundle) = Inviter::issue(&identity, queue, &mut Rng(u64::from(tag))).unwrap();
        record_of(net, ALICE, alice, &bundle, false)
    }

    #[test]
    fn each_handshake_sets_a_guard_and_a_bundle_with_its_secret_renews_with_no_question() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // NET-356: each party set its first guard, a relay took its
        // record, and the peer holds the commitment.
        let mut first = Vec::new();
        for (party, own, other, peer) in [(ALICE, alice, BOB, bob), (BOB, bob, ALICE, alice)] {
            let (seq, secret, owed) = own_guard(&mut net, party, &own);
            assert_eq!((seq, owed), (1, false));
            assert_eq!(
                held_guard(&mut net, other, &peer),
                (1, guard_commitment(&secret), false)
            );
            first.push(secret);
        }

        // NET-355: the bundle of Alice opens her guard, and Bob answers it.
        offer(&mut net, &alice);
        let (at_alice, at_bob) = (net.take(ALICE), net.take(BOB));
        assert!(renewed(&at_alice, alice) && renewed(&at_bob, bob));
        assert!(!asked(&at_bob, bob) && !asked(&at_alice, alice));
        assert!(!net.node(BOB).renewal_asked(&bob));
        // The conversation shows no record of a guard.
        assert_eq!(messages(&at_alice) + messages(&at_bob), 0);

        // NET-356: the renewal showed the secret, and each party set the
        // next guard under the new ratchet.
        for (party, own, other, peer) in [(ALICE, alice, BOB, bob), (BOB, bob, ALICE, alice)] {
            let (seq, secret, owed) = own_guard(&mut net, party, &own);
            assert_eq!((seq, owed), (2, false));
            assert!(!first.contains(&secret));
            assert_eq!(
                held_guard(&mut net, other, &peer),
                (2, guard_commitment(&secret), false)
            );
        }

        // The store holds the guard, and a second renewal opens it.
        net.restart(ALICE);
        net.restart(BOB);
        net.run();
        net.take(ALICE);
        net.take(BOB);
        offer(&mut net, &alice);
        let at_bob = net.take(BOB);
        assert!(renewed(&at_bob, bob) && !asked(&at_bob, bob));
        assert_eq!(own_guard(&mut net, ALICE, &alice).0, 3);
    }

    #[test]
    fn a_bundle_with_no_secret_waits_for_the_user_and_an_accept_runs_its_handshake() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // A device that holds the pairwise identity and no guard.
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().guard = OwnGuard::none();
        let queue = net.node(BOB).inbound_queue(&bob).unwrap().0;
        offer(&mut net, &alice);
        // NET-355: Bob runs no handshake, and the user sees one question.
        assert_eq!(net.take(BOB), [ClientEvent::RenewalAsked { contact: bob }]);
        assert!(net.node(BOB).renewal_asked(&bob));
        assert!(net.node(BOB).halves.is_empty());
        assert!(!net.node(BOB).renewing.contains(&bob.0));
        assert!(!renewed(&net.take(ALICE), alice));
        // The channel of Bob is the one from before, and it carries a
        // record.
        assert_eq!(net.node(BOB).inbound_queue(&bob).unwrap().0, queue);
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(1), now, &mut Rng(11))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 1);

        // The store holds the question across a run.
        net.restart(BOB);
        net.run();
        net.take(BOB);
        assert!(net.node(BOB).renewal_asked(&bob));
        let stored = net.parties[BOB].contacts[&bob.0].clone();
        assert_eq!(stored_renewal_ask(&stored).unwrap(), Some(now));
        let refused = stored_with_renewal_answer(&stored, false).unwrap();
        assert_eq!(stored_renewal_ask(&refused).unwrap(), None);
        assert!(stored_with_renewal_answer(&refused, true).is_err());

        // The user accepts, and the handshake runs.
        net.node(BOB)
            .answer_renewal(&bob, true, &mut Rng(12))
            .unwrap();
        assert!(!net.node(BOB).renewal_asked(&bob));
        net.run();
        assert!(renewed(&net.take(ALICE), alice));
        let events = net.take(BOB);
        assert!(renewed(&events, bob) && !asked(&events, bob));
        assert!(net.node(BOB).contacts[&bob.0].kept.is_none());
        assert_ne!(net.node(BOB).inbound_queue(&bob).unwrap().0, queue);
        // NET-356: the guard of Alice counts from zero, and Bob takes it in
        // the place of the one that the handshake spent.
        let (seq, secret, _) = own_guard(&mut net, ALICE, &alice);
        assert_eq!(seq, 1);
        assert_eq!(
            held_guard(&mut net, BOB, &bob),
            (1, guard_commitment(&secret), false)
        );
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(2), now, &mut Rng(13))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
    }

    #[test]
    fn an_accept_in_the_store_runs_its_handshake_at_the_next_run() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().guard = OwnGuard::none();
        offer(&mut net, &alice);
        assert!(asked(&net.take(BOB), bob));
        net.commit(BOB);
        // The user answers while no node runs.
        let stored = net.parties[BOB].contacts[&bob.0].clone();
        let accepted = stored_with_renewal_answer(&stored, true).unwrap();
        assert_eq!(stored_renewal_ask(&accepted).unwrap(), None);
        net.parties[BOB].contacts.insert(bob.0, accepted.to_vec());
        net.restart(BOB);
        net.run();
        net.take(BOB);
        assert!(!net.node(BOB).renewal_asked(&bob));
        let now = net.now;
        net.node(BOB).rotate_due(now, &mut Rng(14)).unwrap();
        net.run();
        assert!(renewed(&net.take(BOB), bob));
        assert!(renewed(&net.take(ALICE), alice));
    }

    #[test]
    fn a_bundle_with_the_secret_of_an_earlier_guard_waits_for_the_user() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // What a device that leaves the set holds: the guard of that time.
        let (old_seq, old_secret, _) = own_guard(&mut net, ALICE, &alice);
        // NET-357: the revocation sets a new guard. Its record goes with
        // the rotation, after the delay of that contact (`NET-180`).
        let now = net.now;
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(5))
            .unwrap();
        let at = net.node(ALICE).sweep_time(&alice).unwrap();
        let (seq, secret, owed) = own_guard(&mut net, ALICE, &alice);
        assert_eq!((seq, owed), (2, true));
        assert_ne!(secret, old_secret);
        assert_eq!(net.node(ALICE).contacts[&alice.0].guard.at, at);
        net.node(ALICE).rotate_due(at - 1, &mut Rng(6)).unwrap();
        net.run();
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 1);
        // The same request again sets no second guard.
        net.node(ALICE)
            .sweep_again(&alice, now, &mut Rng(7))
            .unwrap();
        assert_eq!(own_guard(&mut net, ALICE, &alice).0, 2);
        net.now = at;
        net.node(ALICE).rotate_due(at, &mut Rng(8)).unwrap();
        net.run();
        assert_eq!(
            held_guard(&mut net, BOB, &bob),
            (2, guard_commitment(&secret), false)
        );
        assert!(!own_guard(&mut net, ALICE, &alice).2);
        net.take(ALICE);
        net.take(BOB);

        // The device that left the set offers a renewal with its secret.
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().guard = OwnGuard {
            seq: old_seq,
            secret: Zeroizing::new(old_secret),
            at: 0,
            owed: false,
        };
        let queue = net.node(BOB).inbound_queue(&bob).unwrap().0;
        offer(&mut net, &alice);
        assert_eq!(net.take(BOB), [ClientEvent::RenewalAsked { contact: bob }]);
        assert!(net.node(BOB).halves.is_empty());
        assert!(!renewed(&net.take(ALICE), alice));

        // NET-355: a second bundle takes the place of the first, and the
        // user sees no second question.
        let first = net.node(BOB).contacts[&bob.0]
            .kept
            .as_ref()
            .unwrap()
            .bundle
            .clone();
        let second = bare_offer(&mut net, &alice, 0x71);
        let now = net.now;
        let events = net
            .node(BOB)
            .on_renewal(bob.0, &second, now, &mut Rng(9))
            .unwrap();
        assert!(events.is_empty());
        let kept = net.node(BOB).contacts[&bob.0]
            .kept
            .as_ref()
            .unwrap()
            .bundle
            .clone();
        assert_ne!(kept, first);
        assert!(net.node(BOB).renewal_asked(&bob));

        // The user refuses: the bundle goes, and the channel stays.
        net.node(BOB)
            .answer_renewal(&bob, false, &mut Rng(10))
            .unwrap();
        net.run();
        assert!(!net.node(BOB).renewal_asked(&bob));
        assert!(net.node(BOB).halves.is_empty());
        assert_eq!(net.node(BOB).inbound_queue(&bob).unwrap().0, queue);
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 2);
        assert!(net
            .node(BOB)
            .answer_renewal(&bob, true, &mut Rng(11))
            .is_err());
    }

    #[test]
    fn a_waiting_record_that_does_not_seal_waits_again_and_stops_no_other() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        net.take(BOB);
        // A record that no bucket holds, ahead of a record that one holds.
        let held = net.node(ALICE).contacts.get_mut(&alice.0).unwrap();
        held.waiting_sends
            .push_back((alloc::vec![0; 100_000], Some(77)));
        held.waiting_sends.push_back((text(1), Some(78)));
        let now = net.now;
        net.node(ALICE)
            .send_waiting(alice.0, now, &mut Rng(4))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        // The record that did not go stays, and no event lost it.
        let waiting = &net.node(ALICE).contacts[&alice.0].waiting_sends;
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].1, Some(77));
    }

    #[test]
    fn a_guard_that_a_handshake_spent_opens_no_bundle() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let (seq, secret, _) = own_guard(&mut net, ALICE, &alice);
        assert_eq!(
            held_guard(&mut net, BOB, &bob),
            (seq, guard_commitment(&secret), false)
        );
        // NET-356: a renewal spent the guard, and the guard that takes its
        // place did not arrive yet. A party that read the bundle of that
        // renewal holds the secret, and it offers a bundle with it.
        net.node(BOB)
            .contacts
            .get_mut(&bob.0)
            .unwrap()
            .peer_guard
            .spent = true;
        let queue = net.node(BOB).inbound_queue(&bob).unwrap().0;
        offer(&mut net, &alice);
        assert_eq!(net.take(BOB), [ClientEvent::RenewalAsked { contact: bob }]);
        assert!(net.node(BOB).halves.is_empty());
        assert!(net.node(BOB).renewal_asked(&bob));
        assert_eq!(net.node(BOB).inbound_queue(&bob).unwrap().0, queue);
    }

    #[test]
    fn a_revocation_sets_its_guard_beside_another_sweep_and_asks_no_second_rotation() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        let now = net.now;
        // NET-345: a sweep of another cause waits.
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().sweep_at = now + 50;
        let (seq, secret, _) = own_guard(&mut net, ALICE, &alice);
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(5))
            .unwrap();
        // NET-357: the guard of the revocation goes with the rotation that
        // waits.
        let (next, new_secret, owed) = own_guard(&mut net, ALICE, &alice);
        assert_eq!((next, owed), (seq + 1, true));
        assert_ne!(new_secret, secret);
        assert_eq!(net.node(ALICE).sweep_time(&alice), Some(now + 50));
        assert_eq!(net.node(ALICE).contacts[&alice.0].guard.at, now + 50);

        // The `NEW` of the rotation cleared the time, and its `IDS` did not
        // come yet. A request again sets no time of a second rotation.
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().sweep_at = 0;
        net.node(ALICE).rotating.insert(alice.0);
        net.node(ALICE)
            .sweep_again(&alice, now, &mut Rng(6))
            .unwrap();
        assert_eq!(net.node(ALICE).sweep_time(&alice), None);
        net.node(ALICE).rotating.remove(&alice.0);

        // A request again in the grace of the rotation sets none either.
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        assert!(net.node(ALICE).inbound_queue(&alice).unwrap().2);
        let now = net.now;
        net.node(ALICE)
            .sweep_again(&alice, now, &mut Rng(7))
            .unwrap();
        assert_eq!(net.node(ALICE).sweep_time(&alice), None);
        assert_eq!(own_guard(&mut net, ALICE, &alice).0, seq + 1);
        // A second revocation in that time sets its own guard.
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(8))
            .unwrap();
        assert_eq!(own_guard(&mut net, ALICE, &alice).0, seq + 2);
        assert_eq!(net.node(ALICE).sweep_time(&alice), None);
    }

    #[test]
    fn a_contact_that_holds_no_guard_of_the_peer_answers_a_bundle_with_no_secret() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // Two parties from before the guard.
        net.node(BOB).contacts.get_mut(&bob.0).unwrap().peer_guard = PeerGuard::default();
        net.node(ALICE).contacts.get_mut(&alice.0).unwrap().guard = OwnGuard::none();
        offer(&mut net, &alice);
        let events = net.take(BOB);
        assert!(renewed(&events, bob) && !asked(&events, bob));
        assert!(renewed(&net.take(ALICE), alice));
        // The handshake that ended gives each party a guard.
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 1);
    }

    #[test]
    fn the_guard_with_the_higher_counter_stays_and_a_late_lower_one_changes_nothing() {
        let mut net = Net::new();
        let [_, bob] = contacts(&mut net);
        let body = |seq: u32, tag: u8| {
            let guard = RenewalGuard {
                guard_seq: seq,
                commitment: [tag; 32],
            };
            guard.encode().unwrap()
        };
        net.node(BOB).on_guard(bob.0, &body(5, 0x55));
        assert_eq!(held_guard(&mut net, BOB, &bob), (5, [0x55; 32], false));
        // A record that the queue gave late, and one with the same counter.
        net.node(BOB).on_guard(bob.0, &body(3, 0x33));
        net.node(BOB).on_guard(bob.0, &body(5, 0x66));
        net.node(BOB).on_guard(bob.0, &[0; 37]);
        assert_eq!(held_guard(&mut net, BOB, &bob), (5, [0x55; 32], false));
        net.node(BOB).on_guard(bob.0, &body(6, 0x66));
        assert_eq!(held_guard(&mut net, BOB, &bob), (6, [0x66; 32], false));
        // NET-356: after a handshake the first guard stays, whatever its
        // counter, and the order holds again from it.
        net.node(BOB)
            .contacts
            .get_mut(&bob.0)
            .unwrap()
            .peer_guard
            .spent = true;
        net.node(BOB).on_guard(bob.0, &body(2, 0x22));
        assert_eq!(held_guard(&mut net, BOB, &bob), (2, [0x22; 32], false));
        net.node(BOB).on_guard(bob.0, &body(1, 0x11));
        assert_eq!(held_guard(&mut net, BOB, &bob), (2, [0x22; 32], false));
        // The sync channel of a device carries no guard.
        net.node(BOB).mark_device(&bob);
        net.node(BOB).on_guard(bob.0, &body(9, 0x99));
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 2);
    }

    #[test]
    fn a_bundle_that_waits_for_the_user_ends_at_the_lifetime_of_an_invitation() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let record = bare_offer(&mut net, &alice, 0x72);
        let now = net.now;
        let events = net
            .node(BOB)
            .on_renewal(bob.0, &record, now, &mut Rng(4))
            .unwrap();
        assert_eq!(events, [ClientEvent::RenewalAsked { contact: bob }]);
        let end = now + crate::identity::INVITE_TTL;
        let events = net.node(BOB).rotate_due(end - 1, &mut Rng(5)).unwrap();
        assert!(!events.contains(&ClientEvent::RenewalAskEnded { contact: bob }));
        assert!(net.node(BOB).renewal_asked(&bob));
        let events = net.node(BOB).rotate_due(end, &mut Rng(6)).unwrap();
        assert!(events.contains(&ClientEvent::RenewalAskEnded { contact: bob }));
        assert!(!net.node(BOB).renewal_asked(&bob));
        assert!(net.node(BOB).halves.is_empty());
    }

    #[test]
    fn a_stored_contact_from_before_the_guard_restores_and_sets_its_first_guard_after_a_delay() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        net.commit(ALICE);
        // The form of version 0x05 ends before the guard. Alice made the
        // invitation, thus her form holds no flight behind it.
        const GUARD: usize = (4 + 32 + 8 + 1) + (4 + 32 + 1) + 1;
        let full = net.parties[ALICE].contacts[&alice.0].clone();
        let mut earlier = full[..full.len() - GUARD].to_vec();
        earlier[0] = CONTACT_STORED_VERSION;
        assert_eq!(stored_renewal_ask(&earlier).unwrap(), None);
        assert_eq!(stored_channel_end(&earlier).unwrap().unwrap().guard_seq, 0);
        net.parties[ALICE].contacts.insert(alice.0, earlier);
        net.node(BOB).contacts.get_mut(&bob.0).unwrap().peer_guard = PeerGuard::default();
        net.restart(ALICE);
        net.run();
        assert_eq!(own_guard(&mut net, ALICE, &alice).0, 0);

        // NET-358: the first check sets the guard, and its record goes
        // after a delay of its own.
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(5)).unwrap();
        net.run();
        let (seq, secret, owed) = own_guard(&mut net, ALICE, &alice);
        let at = net.node(ALICE).contacts[&alice.0].guard.at;
        assert_eq!((seq, owed), (1, true));
        assert!(at > now);
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 0);
        // The store holds the time, and a later run sends the record.
        net.restart(ALICE);
        net.run();
        net.now = at;
        net.node(ALICE).rotate_due(at, &mut Rng(6)).unwrap();
        net.run();
        assert_eq!(
            held_guard(&mut net, BOB, &bob),
            (1, guard_commitment(&secret), false)
        );
        assert!(!own_guard(&mut net, ALICE, &alice).2);
    }

    #[test]
    fn the_record_of_a_guard_goes_again_until_a_relay_takes_it() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(5))
            .unwrap();
        let at = net.node(ALICE).sweep_time(&alice).unwrap();
        // NET-218: the relay is busy, and the record waits for a slot of
        // the cover clock.
        net.busy = 1;
        net.now = at;
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(6))
            .unwrap();
        net.run();
        assert!(own_guard(&mut net, ALICE, &alice).2);
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 1);
        // An acknowledgment that is due takes the first slot (`NET-064`).
        let mut slots = Vec::new();
        while slots.last() != Some(&CoverSlot::Retransmission) && slots.len() < 3 {
            let slot = net
                .node(ALICE)
                .on_cover_slot(false, None, None, at, &mut Rng(7))
                .unwrap();
            slots.push(slot);
            net.run();
        }

        assert_eq!(slots.last(), Some(&CoverSlot::Retransmission));
        assert!(!own_guard(&mut net, ALICE, &alice).2);
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 2);
        // A guard that a relay took goes no second time.
        let sends = net.count(ALICE, Cmd::Send);
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(8))
            .unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Send), sends);
    }

    #[test]
    fn a_guard_that_a_relay_refuses_goes_no_more_in_that_run_and_again_in_the_next() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(5))
            .unwrap();
        let at = net.node(ALICE).sweep_time(&alice).unwrap();
        net.now = at;
        // The relay holds the queue of Bob no more.
        let queue = net.node(BOB).inbound_queue(&bob).unwrap().0;
        let sender = sender_of(&net, queue);
        let held = net.queues.remove(&sender).unwrap();
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(6))
            .unwrap();
        net.run();
        // NET-217: the refusal ends the sends of that record, and the
        // channel is dead.
        assert!(net
            .take(ALICE)
            .contains(&ClientEvent::ChannelDead { contact: alice }));
        assert!(own_guard(&mut net, ALICE, &alice).2);
        let sends = net.count(ALICE, Cmd::Send);
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(7))
            .unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Send), sends);
        // The store holds the guard as owed, and the next run sends it.
        net.queues.insert(sender, held);
        net.restart(ALICE);
        net.run();
        assert!(!own_guard(&mut net, ALICE, &alice).2);
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 2);
    }

    #[test]
    fn a_record_that_does_not_open_ends_no_rotation() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        net.take(ALICE);
        let (made, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let sender = *net
            .queues
            .iter()
            .find(|(_, held)| held.recipient == made)
            .unwrap()
            .0;
        // The relay of the new queue writes a record of its own.
        let record = alloc::vec![0x5Au8; Bucket::B0.l6_record()];
        net.inject(sender, Bucket::B0, &record);
        net.run();
        assert!(net.take(ALICE).is_empty());
        assert!(net.node(ALICE).inbound_queue(&alice).unwrap().2);
        assert!(net.node(ALICE).ending_queues().is_empty());
    }

    #[test]
    fn an_answer_that_fails_loses_no_message_of_its_cell() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        // The record of Bob waits at the relay of the queue of Alice.
        let (queue, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let slot = net.node(ALICE).slot_of(&queue).unwrap();
        let circuit = net.node(ALICE).slots[slot].circ_id().unwrap();
        net.slow_back.insert(circuit);
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(1), now, &mut Rng(4))
            .unwrap();
        net.run();
        let held = net.held_answers.pop().unwrap();
        assert_eq!(held.cmd, Cmd::Msg);

        // The relay puts an `IDS` that does not parse behind the `MSG`.
        let keys = QueueKeys {
            qr_auth: StaticSecret::from([1; 32]),
            qs_auth: Secret::zeroed(),
            queue_secret: Secret::zeroed(),
            salt: [0; 16],
            purpose: Purpose::Notify,
            handle: 0,
            slot,
            session_pk: [0; 32],
            paid: false,
        };
        let node = net.node(ALICE);
        node.current = slot;
        node.waiting
            .insert(u64::MAX, Waiting::Queue(Box::new(keys)));
        let events = alloc::vec![
            CircuitEvent::Message {
                queue_id: held.queue_id,
                bucket: held.bucket,
                payload: held.payload,
            },
            CircuitEvent::Answered {
                handle: u64::MAX,
                cmd: Cmd::Ids,
                payload: alloc::vec![0; 3],
            },
        ];

        let out = node.on_events(events, now, &mut Rng(5)).unwrap();
        assert_eq!(messages(&out), 1);
    }

    /// One cell of the relay of a queue with an `ILINK` that does not
    /// parse, for a command that waits.
    fn failed_answer(node: &mut ClientNode, slot: usize, now: u64) -> Vec<ClientEvent> {
        node.current = slot;
        node.waiting.insert(u64::MAX, Waiting::Link([7; 32]));
        let events = alloc::vec![CircuitEvent::Answered {
            handle: u64::MAX,
            cmd: Cmd::Ilink,
            payload: alloc::vec![0; 3],
        }];
        node.on_events(events, now, &mut Rng(5)).unwrap()
    }

    #[test]
    fn an_answer_that_fails_ends_no_run_and_the_bound_ends_its_circuit() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        let (queue, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let slot = net.node(ALICE).slot_of(&queue).unwrap();
        let now = net.now;
        let node = net.node(ALICE);

        // NET-378: the answer drops, and the circuit serves on.
        for _ in 1..ANSWER_FAULTS_MAX {
            assert!(failed_answer(node, slot, now).is_empty());
            assert!(node.slots[slot].is_ready());
        }

        // NET-379: the relay that gives no correct answer loses the circuit.
        assert_eq!(failed_answer(node, slot, now), [ClientEvent::CircuitLost]);
        assert!(!node.slots[slot].is_ready());
        assert!(node.answer_faults.is_empty());
    }

    #[test]
    fn a_record_that_does_not_open_alone_in_its_cell_ends_no_run() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        let (queue, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let slot = net.node(ALICE).slot_of(&queue).unwrap();
        let now = net.now;
        let node = net.node(ALICE);
        node.current = slot;

        // The relay or a peer controls the bytes. No count runs for them,
        // because a peer must not end the circuit of a relay.
        for _ in 0..ANSWER_FAULTS_MAX.saturating_mul(2) {
            let events = alloc::vec![CircuitEvent::Message {
                queue_id: queue,
                bucket: Bucket::B0,
                payload: alloc::vec![0x5A; Bucket::B0.l6_record()],
            }];
            assert!(node.on_events(events, now, &mut Rng(5)).unwrap().is_empty());
        }
        assert!(node.slots[slot].is_ready());
    }

    #[test]
    fn a_record_that_no_bucket_holds_fails_at_the_call() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        // A new run of Alice holds no circuit to the relay of Bob, thus a
        // record waits for one.
        net.restart(ALICE);
        net.run();
        let now = net.now;
        let large = alloc::vec![0u8; 1 << 20];
        assert_eq!(
            net.node(ALICE).send(&alice, &large, now, &mut Rng(3)),
            Err(Error::NoPath)
        );
        assert!(net.node(ALICE).contacts[&alice.0].waiting_sends.is_empty());
        assert!(net
            .node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(4))
            .is_ok());
    }

    #[test]
    fn the_device_bound_of_the_skipped_keys_drops_the_oldest_one() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        // The queue of Alice has no reader for four records of Bob, and
        // the last one alone then arrives: the ratchet skips three keys.
        let (recipient, _, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        let sender = *net
            .queues
            .iter()
            .find(|(_, held)| held.recipient == recipient)
            .unwrap()
            .0;
        let (_, circuit) = net.queues.get_mut(&sender).unwrap().reader.take().unwrap();
        let before = net.queues[&sender].records.len();
        for tag in 1..=4 {
            net.node(BOB)
                .send(&bob, &text(tag), now, &mut Rng(u64::from(tag)))
                .unwrap();
            net.run();
        }

        let records = net.queues[&sender].records[before..].to_vec();
        assert_eq!(records.len(), 4);
        net.take(ALICE);
        // MAX_STORED_DEVICE: the device holds two skipped keys at most.
        net.node(ALICE).skipped_bound = 2;
        let deliver = |net: &mut Net, index: usize| {
            let (seq, bucket, record) = &records[index];
            net.deliver(ALICE, circuit, recipient, *seq, *bucket, record);
            net.run();
            messages(&net.take(ALICE))
        };
        assert_eq!(deliver(&mut net, 3), 1);
        assert_eq!(net.node(ALICE).contacts[&alice.0].channel.skipped_len(), 2);
        // The oldest key went, and the two newer ones open their records.
        assert_eq!(deliver(&mut net, 0), 0);
        assert_eq!(deliver(&mut net, 1), 1);
        assert_eq!(deliver(&mut net, 2), 1);
        assert_eq!(net.node(ALICE).contacts[&alice.0].channel.skipped_len(), 0);
    }

    #[test]
    fn an_answer_of_another_kind_to_a_new_frees_its_place_and_ends_the_call() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.wrong_ids = true;
        let handle = net.node(ALICE).invite(&mut Rng(3)).unwrap();
        assert_eq!(net.node(ALICE).slots[0].reserved, 1);
        net.run();
        assert_eq!(
            net.take(ALICE),
            [ClientEvent::Rejected {
                handle,
                reason: Reject::Rejected,
            }]
        );
        assert_eq!(net.node(ALICE).slots[0].reserved, 0);
    }

    #[test]
    fn a_queue_with_no_link_fails_and_leaves_nothing() {
        let mut node = node_of(0x41, None, &EXITS);
        assert_eq!(node.invite(&mut Rng(3)), Err(Error::NoPath));
        assert!(node.deferred.is_empty());
        assert!(node.slots.is_empty());
    }

    #[test]
    fn a_relay_outside_the_set_takes_no_circuit_and_no_slot() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        let slots = net.node(ALICE).slots.len();
        for relay in 0x80..0x90u8 {
            net.node(ALICE)
                .circuit_to([relay; 32], &mut Rng(3))
                .unwrap();
        }
        assert_eq!(net.node(ALICE).slots.len(), slots);
    }

    #[test]
    fn the_cover_cells_of_a_client_go_on_each_of_its_circuits() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.node(ALICE).open_circuit([4; 32], &mut Rng(3)).unwrap();
        net.run();
        let now = net.now;
        for seed in 0..80 {
            net.node(ALICE)
                .on_cover_slot(true, None, None, now, &mut Rng(100 + seed))
                .unwrap();
        }
        net.run();
        // REL-163: the loops measure each chain.
        let measured: BTreeSet<[u8; 16]> = net.loops.iter().copied().collect();
        assert_eq!(measured.len(), 2);
    }

    #[test]
    fn a_stored_half_of_an_earlier_form_restores_and_takes_its_time_at_a_check() {
        let mut net = Net::new();
        let bundle = invited(&mut net);
        // An earlier form of an invitation holds no tail: no time of the
        // issue, and no flag of a relay acknowledgment.
        let (queue, state) = net.parties[ALICE]
            .invitations
            .iter()
            .next()
            .map(|(queue, state)| (*queue, state.clone()))
            .unwrap();
        assert_eq!(state[0], STORED_VERSION);
        let old = &state[..state.len() - 9];
        let mut node = node_of(0x41, None, &EXITS);
        assert_eq!(node.restore_invitation(old).unwrap(), bundle);
        assert_eq!(node.halves[&queue].since, 0);
        net.parties[ALICE].invitations.insert(queue, old.to_vec());
        net.restart(ALICE);
        net.run();
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(3)).unwrap();
        assert_eq!(net.node(ALICE).halves[&queue].since, now);
        // The handshake of that invitation runs as before.
        net.node(BOB).accept(bundle, &mut Rng(2)).unwrap();
        net.run();
        assert!(ready_contact(&net.take(ALICE)).is_some());
    }

    /// The encoded address of a queue at relay 5 that no relay holds, as
    /// the blob of a party with no ratchet names one.
    fn foreign_address() -> ([u8; 32], Vec<u8>) {
        let sender = [0xC7; 32];
        let address = QueueAddress {
            relay_id: [5; 32],
            sender_id: sender,
            qs_auth_sk: Secret::new([0xC8; 32]),
            qe: Secret::new([0xC9; 32]),
        };
        let mut encoded = alloc::vec![0u8; QUEUE_ADDRESS_LEN];
        address.encode(&mut encoded).unwrap();
        (sender, encoded)
    }

    /// Gives a client the candidate address of [`foreign_address`], and
    /// runs the net until the record of `NET-191` left for it.
    fn give_candidate(net: &mut Net, contact: &ContactId, dead: bool) -> [u8; 32] {
        let (sender, address) = foreign_address();
        let now = net.now;
        let sent = ClientEvent::CandidateSent { contact: *contact };
        let mut events = net
            .node(ALICE)
            .peer_candidate(contact, &address, dead, false, now, &mut Rng(40))
            .unwrap();
        net.run();
        events.extend(net.node(ALICE).rotate_due(now, &mut Rng(41)).unwrap());
        net.run();
        // NET-191: one record went to the candidate, at its relay, and
        // the node named the send for the store.
        assert_eq!(sends_to(net, sender), 1);
        assert_eq!(events, [sent]);
        // A blob of a later week that names the same address sends none.
        let events = net
            .node(ALICE)
            .peer_candidate(contact, &address, dead, false, now, &mut Rng(42))
            .unwrap();
        net.run();
        assert_eq!(sends_to(net, sender), 1);
        assert!(events.is_empty());
        net.take(ALICE);
        net.take(BOB);
        sender
    }

    #[test]
    fn a_candidate_address_takes_one_record_and_is_never_the_address_of_the_peer() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let sender = give_candidate(&mut net, &alice, true);
        let moved = ClientEvent::PeerMoved { contact: alice };
        // NET-190: a record of the user goes to the address that the
        // channel held before, and the peer reads it.
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(43))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        assert_eq!(sends_to(&net, sender), 1);
        // A record that opens under the ratchet arrives after the record
        // of `NET-191`. It says nothing of the queue that the peer reads,
        // thus the candidate stays a candidate. A party with the pairwise
        // identity and no ratchet wrote this one.
        net.node(BOB)
            .send(&bob, &text(2), now, &mut Rng(44))
            .unwrap();
        net.run();
        let events = net.take(ALICE);
        assert!(!events.contains(&moved));
        assert_eq!(messages(&events), 1);
        net.node(ALICE)
            .send(&alice, &text(3), now, &mut Rng(45))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        assert_eq!(sends_to(&net, sender), 1);

        // NET-191: the store says that the candidate took its record,
        // thus a later run sends no second one.
        let (_, address) = foreign_address();
        net.restart(ALICE);
        net.run();
        let events = net
            .node(ALICE)
            .peer_candidate(&alice, &address, true, true, now, &mut Rng(46))
            .unwrap();
        assert!(events.is_empty());
        for seed in 0..2 {
            net.node(ALICE)
                .rotate_due(now, &mut Rng(47 + seed))
                .unwrap();
            net.run();
        }

        assert_eq!(sends_to(&net, sender), 1);
        // One more goes after a rotation of the own queue: the address
        // that the candidate holds is the old one.
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        let mut events = net.take(ALICE);
        for seed in 0..2 {
            events.extend(
                net.node(ALICE)
                    .rotate_due(now, &mut Rng(50 + seed))
                    .unwrap(),
            );
            net.run();
        }

        assert_eq!(sends_to(&net, sender), 2);
        assert!(events.contains(&ClientEvent::CandidateSent { contact: alice }));
        assert!(!net.take(ALICE).contains(&moved));
    }

    #[test]
    fn two_dead_channels_meet_again_by_a_candidate_and_the_address_of_the_peer() {
        let mut net = Net::new();
        let contacts = contacts(&mut net);
        let [alice, bob] = contacts;
        // The relays lost the queue of each party. The `SUB` of each next
        // run finds none (NET-324). Each party makes a new queue, and its
        // address goes to the queue of the peer, which is gone too. The two
        // channels are dead (NET-182).
        let lost = [ALICE, BOB].map(|party| net.node(party).inbound_queue(&contacts[party]));
        let lost = lost.map(|held| held.unwrap().0);
        net.queues.retain(|_, held| !lost.contains(&held.recipient));
        for party in [ALICE, BOB] {
            net.restart(party);
        }
        net.run();
        let mut addresses = Vec::new();
        for party in [ALICE, BOB] {
            rotate(&mut net, party, &contacts[party]);
            let events = net.take(party);
            let dead = ClientEvent::ChannelDead {
                contact: contacts[party],
            };
            assert!(events.contains(&dead), "{events:?}");
            addresses.extend(events.into_iter().find_map(|event| match event {
                ClientEvent::QueueRotated { address, .. } => Some(address),
                _ => None,
            }));
        }

        assert_eq!(addresses.len(), 2);

        // Alice alone reads the blob of Bob. Her address goes to the
        // candidate under the ratchet (NET-191).
        let now = net.now;
        let mut events = net
            .node(ALICE)
            .peer_candidate(&alice, &addresses[BOB], true, false, now, &mut Rng(60))
            .unwrap();
        net.run();
        events.extend(net.node(ALICE).rotate_due(now, &mut Rng(61)).unwrap());
        net.run();
        assert_eq!(events, [ClientEvent::CandidateSent { contact: alice }]);
        // Bob reads the candidate queue: he opens the record and takes
        // the address (NET-179). His own address goes back under the
        // ratchet, which gives Alice the address of Bob.
        assert!(net
            .take(BOB)
            .contains(&ClientEvent::PeerMoved { contact: bob }));
        assert!(net
            .take(ALICE)
            .contains(&ClientEvent::PeerMoved { contact: alice }));
        assert!(net.node(ALICE).contacts[&alice.0].candidate.is_none());
        // A relay acknowledged the answer of Bob, thus it goes no more.
        assert!(!net.node(BOB).contacts[&bob.0].opens);

        // The two talk again.
        net.node(ALICE)
            .send(&alice, &text(1), now, &mut Rng(62))
            .unwrap();
        net.node(BOB)
            .send(&bob, &text(2), now, &mut Rng(63))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        assert_eq!(messages(&net.take(ALICE)), 1);
    }

    #[test]
    fn a_candidate_of_a_channel_that_is_silent_alone_ends_at_a_record_of_the_peer() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let sender = give_candidate(&mut net, &alice, false);
        let now = net.now;
        net.node(BOB)
            .send(&bob, &text(2), now, &mut Rng(44))
            .unwrap();
        net.run();
        // The channel is silent no more: its address stays, and its
        // candidate ends.
        let events = net.take(ALICE);
        assert!(!events.contains(&ClientEvent::PeerMoved { contact: alice }));
        assert_eq!(messages(&events), 1);
        assert!(net.node(ALICE).contacts[&alice.0].candidate.is_none());
        net.node(ALICE)
            .send(&alice, &text(3), now, &mut Rng(45))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(BOB)), 1);
        assert_eq!(sends_to(&net, sender), 1);
    }

    #[test]
    fn a_queue_at_a_relay_of_the_ingress_operator_is_due_when_the_relaxation_ends() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        let (made, relay, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        assert_eq!(relay, [3; 32]);
        // NET-340: under the relaxation the queue relay stands under the
        // operator of the ingress, and the queue stays.
        let ingress = net.node(ALICE).ingress.candidate.operator_id;
        for held in &mut net.node(ALICE).relays {
            if held.candidate.relay_id == relay {
                held.candidate.operator_id = ingress;
            }
        }
        net.node(ALICE).set_bootstrap(true);
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(50)).unwrap();
        net.run();
        assert_eq!(net.node(ALICE).sweep_time(&alice), None);
        // NET-345: the directory is provisional no more. The queue is due
        // after a delay of its own (`NET-180`), and it moves to a relay of
        // another operator.
        net.node(ALICE).set_bootstrap(false);
        net.node(ALICE).rotate_due(now, &mut Rng(51)).unwrap();
        net.run();
        let due = net.node(ALICE).sweep_time(&alice).unwrap();
        assert!(due > now);
        assert_eq!(net.node(ALICE).inbound_queue(&alice).unwrap().0, made);
        net.now = due;
        rotate(&mut net, ALICE, &alice);
        let (moved, relay, _) = net.node(ALICE).inbound_queue(&alice).unwrap();
        assert_ne!(moved, made);
        assert_ne!(relay, [3; 32]);
        // The new queue stands where the invariants put it, and it is due
        // no more.
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(52)).unwrap();
        assert_eq!(net.node(ALICE).sweep_time(&alice), None);
    }

    #[test]
    fn an_ids_on_a_circuit_that_a_spare_replaced_makes_its_queue() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        // The `NEW` of an invitation waits at the hops of the one circuit,
        // and a spare takes the place of that circuit meanwhile.
        let old = net.node(ALICE).slots[0].circ_id().unwrap();
        net.slow.insert(old);
        net.node(ALICE).invite(&mut Rng(1)).unwrap();
        net.run();
        assert_eq!(net.replace(ALICE, 0), old);
        assert_eq!(net.node(ALICE).retiring.len(), 1);

        // NET-288: the `IDS` comes back on the replaced circuit, under the
        // key of that circuit. The queue serves on the new circuit.
        net.release(old);
        net.run();
        let events = net.take(ALICE);
        assert!(
            matches!(events[..], [ClientEvent::Invitation { .. }]),
            "{events:?}"
        );
        let slot = &net.node(ALICE).slots[0];
        assert_eq!((slot.queues.len(), slot.reserved), (1, 0));
        let new = slot.circ_id().unwrap();
        let readers: Vec<_> = net.queues.values().map(|held| held.reader).collect();
        assert_eq!(readers, [Some((ALICE, new))]);
    }

    /// Alice ends two notify queues, and the first `DEL` leaves. The
    /// result is the time of that `DEL`.
    fn one_of_two_dels_sent(net: &mut Net) -> u64 {
        contacts(net);
        for seed in 0..2 {
            net.node(ALICE).make_notify_queue(&mut Rng(seed)).unwrap();
        }
        net.run();
        let queues: Vec<[u8; 32]> = net
            .take(ALICE)
            .iter()
            .filter_map(|event| match event {
                ClientEvent::NotifyQueue { recipient_id, .. } => Some(*recipient_id),
                _ => None,
            })
            .collect();
        assert_eq!(queues.len(), 2);
        for queue in &queues {
            net.node(ALICE)
                .end_notify_queue(queue, &mut Rng(3))
                .unwrap();
        }
        let now = net.now;
        net.node(ALICE).rotate_due(now, &mut Rng(4)).unwrap();
        net.run();
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        // The store drops the queue end at the next call.
        net.node(ALICE).on_tick(now);
        net.run();
        assert_eq!(net.parties[ALICE].invitations.len(), 1);
        now
    }

    #[test]
    fn a_run_that_continues_a_session_sends_no_second_del_in_it() {
        let mut net = Net::new();
        let now = one_of_two_dels_sent(&mut net);

        // WIR-045, WIR-361: the next run continues the transport session of
        // the first `DEL`, thus the other one waits.
        assert!(net.resume(ALICE));
        net.run();
        for turn in 0..3 {
            net.node(ALICE)
                .rotate_due(now + 1 + turn, &mut Rng(5))
                .unwrap();
            net.run();
        }
        assert_eq!(net.count(ALICE, Cmd::Del), 1);
        assert_eq!(net.node(ALICE).ending_queues().len(), 1);

        // A run of a new session sends it.
        net.restart(ALICE);
        net.run();
        for turn in 0..3 {
            net.node(ALICE)
                .rotate_due(now + 10 + turn, &mut Rng(6))
                .unwrap();
            net.run();
        }
        assert_eq!(net.count(ALICE, Cmd::Del), 2);
        assert!(net.node(ALICE).ending_queues().is_empty());
    }

    #[test]
    fn a_resume_that_fails_gives_its_del_to_the_new_session() {
        let mut net = Net::new();
        let now = one_of_two_dels_sent(&mut net);
        assert!(net.resume(ALICE));

        // WIR-547: no relay confirms the resume, and the run opens a new
        // session on a new connection. That session sends the `DEL`.
        net.node(ALICE).resume_failed();
        let held = &mut net.parties[ALICE];
        held.link = None;
        held.circuits.clear();
        for queue in net.queues.values_mut() {
            if queue.reader.is_some_and(|(reader, _)| reader == ALICE) {
                queue.reader = None;
            }
        }
        net.node(ALICE).connected(&mut Rng(5)).unwrap();
        net.run();
        for turn in 0..3 {
            net.node(ALICE)
                .rotate_due(now + 1 + turn, &mut Rng(6))
                .unwrap();
            net.run();
        }
        assert_eq!(net.count(ALICE, Cmd::Del), 2);
        assert!(net.node(ALICE).ending_queues().is_empty());
    }

    #[test]
    fn a_renewal_that_no_admission_pays_for_runs_again_at_a_later_check() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        // ABU-048: a relay under load refuses the `NEW` of the renewal, and
        // this device holds no token and no challenge of that relay.
        net.admissions = 1;
        offer(&mut net, &alice);
        let asked = net.take(ALICE).iter().find_map(|event| match event {
            ClientEvent::AdmissionAsked { handle } => Some(*handle),
            _ => None,
        });
        let events = net
            .node(ALICE)
            .admit_queue(asked.unwrap(), None, &mut Rng(7))
            .unwrap();
        // NET-326: no caller holds the handle of a renewal. The renewal
        // ends, and a later check starts the next one.
        assert!(events.is_empty());
        assert!(!net.node(ALICE).renewing.contains(&alice.0));
        offer(&mut net, &alice);
        assert!(net
            .take(ALICE)
            .contains(&ClientEvent::ChannelRenewed { contact: alice }));
        assert!(!net.node(ALICE).is_stale(&alice));
    }

    #[test]
    fn a_guard_that_a_relay_refused_with_busy_goes_again_from_a_slot_alone() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        net.node(ALICE)
            .rotate_swept(&alice, now, &mut Rng(5))
            .unwrap();
        let at = net.node(ALICE).sweep_time(&alice).unwrap();
        net.busy = 1;
        net.now = at;
        let sends = net.count(ALICE, Cmd::Send);
        for seed in 6..12 {
            net.node(ALICE)
                .send_guard(alice.0, at, &mut Rng(seed))
                .unwrap();
            net.run();
        }

        // NET-071: each send uses a position of the ratchet, thus no check
        // sends the record while it waits for its slot.
        assert_eq!(net.count(ALICE, Cmd::Send), sends + 1);
        assert!(own_guard(&mut net, ALICE, &alice).2);
        assert!(net.node(ALICE).resend_one(at, &mut Rng(13)).unwrap());
        net.run();
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 2);

        // NET-219: a guard whose tries ended waits for the next run, and a
        // new guard has a count of its own.
        let tries = umbra_queue::params::SEND_MAX_ATTEMPTS;
        net.node(ALICE).new_guard(&alice.0, at, &mut Rng(14));
        net.node(ALICE).resent.insert(alice.0, tries);
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(15))
            .unwrap();
        net.run();
        assert!(own_guard(&mut net, ALICE, &alice).2);
        net.node(ALICE).new_guard(&alice.0, at, &mut Rng(16));
        net.node(ALICE)
            .send_guard(alice.0, at, &mut Rng(17))
            .unwrap();
        net.run();
        assert_eq!(held_guard(&mut net, BOB, &bob).0, 4);
    }

    #[test]
    fn a_new_queue_that_its_relay_lost_gives_its_place_in_the_grace() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        net.node(ALICE).rotate_now(&alice).unwrap();
        rotate(&mut net, ALICE, &alice);
        let (made, _, in_grace) = net.node(ALICE).inbound_queue(&alice).unwrap();
        assert!(in_grace);

        // The relay loses the new queue before Bob writes to it.
        let sender = sender_of(&net, made);
        net.queues.remove(&sender);
        net.restart(ALICE);
        net.run();
        assert!(net.node(ALICE).forced.contains(&alice.0));

        // NET-324: no grace of seven days holds the next queue back.
        let start = net.now;
        rotate(&mut net, ALICE, &alice);
        assert_eq!(net.now, start);
        net.take(ALICE);
        net.node(BOB)
            .send(&bob, &text(1), start, &mut Rng(11))
            .unwrap();
        net.run();
        assert_eq!(messages(&net.take(ALICE)), 1);
    }

    #[test]
    fn an_address_that_waits_on_a_dead_channel_does_not_leave_on_the_new_one() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let old = QueueAddress {
            relay_id: [3; 32],
            sender_id: [0x77; 32],
            qs_auth_sk: Secret::new([0x32; 32]),
            qe: Secret::new([0x33; 32]),
        };
        let mut body = [0u8; QUEUE_ADDRESS_LEN];
        old.encode(&mut body).unwrap();
        let message = AppMessage {
            kind: AppKind::QueueAddress,
            msg_id: [9; 16],
            sent_at: 0,
            body: &body,
        };
        let mut app = alloc::vec![0u8; message.len()];
        message.encode(&mut app).unwrap();
        net.node(ALICE).mark_stale(&alice).unwrap();
        let held = net.node(ALICE).contacts.get_mut(&alice.0).unwrap();
        held.waiting_sends.push_back((app, None));
        held.waiting_sends.push_back((text(1), None));

        offer(&mut net, &alice);
        assert!(renewed(&net.take(ALICE), alice));
        let now = net.now;
        net.node(ALICE)
            .send(&alice, &text(2), now, &mut Rng(12))
            .unwrap();
        net.run();

        // NET-179: Bob writes to the queue of the renewal. The record of
        // the user still left.
        assert_eq!(messages(&net.take(BOB)), 2);
        let held = &net.node(BOB).contacts[&bob.0];
        assert!(!held.channel.outbound().writes_to(&old));
        assert!(held.candidate.is_none());
    }

    #[test]
    fn a_command_whose_circuit_ended_holds_no_state_of_the_run() {
        let mut net = Net::new();
        let [alice, _] = contacts(&mut net);
        let now = net.now;
        let index = net
            .node(ALICE)
            .slots
            .iter()
            .position(Slot::is_ready)
            .unwrap();

        // The relay has the `NEW` of a renewal and of an invitation, and
        // the record of a guard. The circuit ends before an answer comes.
        net.node(ALICE).renewing.insert(alice.0);
        net.node(ALICE)
            .make_queue(Purpose::Renew { contact: alice.0 }, &mut Rng(4))
            .unwrap();
        let handle = net.node(ALICE).invite(&mut Rng(5)).unwrap();
        net.node(ALICE).new_guard(&alice.0, now, &mut Rng(6));
        net.node(ALICE)
            .send_guard(alice.0, now, &mut Rng(7))
            .unwrap();
        let queues = |net: &mut Net| {
            net.node(ALICE)
                .waiting
                .values()
                .filter(|waiting| matches!(waiting, Waiting::Queue(_)))
                .count()
        };
        assert_eq!(queues(&mut net), 2);
        assert!(net.node(ALICE).end_lost_waits().is_empty());
        for slot in &mut net.node(ALICE).slots {
            slot.circuit = Circuit::None;
        }

        // NET-322: no answer comes, and each wait ends.
        let events = net.node(ALICE).on_tick(now);
        assert!(events.contains(&ClientEvent::Rejected {
            handle,
            reason: Reject::Busy
        }));
        let node = net.node(ALICE);
        assert!(node.waiting.is_empty());
        assert!(!node.renewing.contains(&alice.0));
        assert_eq!(node.slots[index].reserved, 0);
        assert!(node.resends.contains(&alice.0));
    }

    #[test]
    fn a_queue_that_waits_for_room_has_a_new_circuit_after_a_build_that_failed() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.parties[ALICE].down.extend(EXITS.map(|exit| [exit; 32]));
        let room = u64::try_from(MAX_QUEUES_PER_SESSION).unwrap();
        for seed in 0..=room {
            net.node(ALICE).invite(&mut Rng(20 + seed)).unwrap();
        }
        net.run();
        assert_eq!(net.take(ALICE).len(), MAX_QUEUES_PER_SESSION);
        assert_eq!(net.node(ALICE).deferred.len(), 1);

        // No relay answers the build of the second circuit.
        let start = net.now;
        net.node(ALICE).on_tick(start);
        let now = start + CIRCUIT_BUILD_TIMEOUT;
        net.node(ALICE).on_tick(now);
        let slots = net.node(ALICE).slots.len();
        net.parties[ALICE].down.clear();
        net.run();
        assert!(net.take(ALICE).is_empty());

        // NET-347: the next tick builds again, in the same slot.
        net.node(ALICE).rebuild_lost(now, &mut Rng(8)).unwrap();
        net.run();
        assert!(net
            .take(ALICE)
            .iter()
            .any(|event| matches!(event, ClientEvent::Invitation { .. })));
        assert!(net.node(ALICE).deferred.is_empty());
        assert_eq!(net.node(ALICE).slots.len(), slots);
    }

    /// A renewal record of Alice with her guard, whose bundle names the
    /// queue `tag` of relay 3. No relay holds that queue.
    fn proved_offer(net: &mut Net, alice: &ContactId, tag: u8) -> Vec<u8> {
        let bare = bare_offer(net, alice, tag);
        let bundle = RenewalRecord::parse(&bare).unwrap().bundle.to_vec();
        record_of(net, ALICE, alice, &bundle, true)
    }

    fn flights_to(net: &Net, tag: u8) -> usize {
        net.log
            .iter()
            .filter(|(from, _, cmd, queue)| {
                *from == BOB && *cmd == Cmd::Send && *queue == [tag; 32]
            })
            .count()
    }

    #[test]
    fn a_newer_bundle_of_a_renewal_runs_after_an_answer_that_no_queue_takes() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        let give = |net: &mut Net, record: &[u8], seed: u64| {
            net.node(BOB)
                .on_renewal(bob.0, record, now, &mut Rng(seed))
                .unwrap()
        };
        let first = proved_offer(&mut net, &alice, 0x31);
        let second = proved_offer(&mut net, &alice, 0x32);
        let bare = bare_offer(&mut net, &alice, 0x33);
        assert!(give(&mut net, &first, 4).is_empty());
        assert!(give(&mut net, &second, 5).is_empty());
        // NET-355: a bundle with no proof takes the place of neither.
        assert!(give(&mut net, &bare, 6).is_empty());

        // NET-384: the relay refuses flight 1 of the first answer, and the
        // next check answers the newer bundle.
        net.run();
        assert_eq!((flights_to(&net, 0x31), flights_to(&net, 0x32)), (1, 0));
        assert!(!net.node(BOB).renewing.contains(&bob.0));
        net.node(BOB).rotate_due(now, &mut Rng(7)).unwrap();
        net.run();
        assert_eq!(flights_to(&net, 0x32), 1);
        assert!(net.node(BOB).contacts[&bob.0].kept.is_none());

        // The third one in the hour waits for the end of the hour.
        let third = proved_offer(&mut net, &alice, 0x34);
        assert!(give(&mut net, &third, 8).is_empty());
        let last = now + RENEWAL_WINDOW - 1;
        net.node(BOB).rotate_due(last, &mut Rng(9)).unwrap();
        net.run();
        assert_eq!(flights_to(&net, 0x34), 0);
        net.now = last + 1;
        net.node(BOB).rotate_due(last + 1, &mut Rng(10)).unwrap();
        net.run();
        assert_eq!(flights_to(&net, 0x34), 1);
    }

    #[test]
    fn a_new_guard_sends_a_bundle_that_waits_to_the_user() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        let now = net.now;
        net.node(BOB)
            .answered
            .insert(bob.0, (now, RENEWALS_IN_WINDOW));
        let record = proved_offer(&mut net, &alice, 0x31);
        net.node(BOB)
            .on_renewal(bob.0, &record, now, &mut Rng(4))
            .unwrap();
        assert!(!net.node(BOB).renewal_asked(&bob));

        // NET-357: Alice revoked a device, which holds the earlier secret.
        net.node(ALICE).new_guard(&alice.0, now, &mut Rng(5));
        net.node(ALICE)
            .send_guard(alice.0, now, &mut Rng(6))
            .unwrap();
        net.run();
        assert!(asked(&net.take(BOB), bob));
        assert!(net.node(BOB).renewal_asked(&bob));
    }

    #[test]
    fn a_bundle_to_a_candidate_address_carries_no_secret_of_the_guard() {
        let mut net = Net::new();
        let [alice, bob] = contacts(&mut net);
        net.node(BOB).rotate_now(&bob).unwrap();
        rotate(&mut net, BOB, &bob);
        let own = net.node(BOB).contacts[&bob.0].own_address.clone();
        let address = own.unwrap();
        net.take(BOB);

        // NET-330: a device that left the set can write a candidate
        // address, thus the contact asks its user.
        net.node(ALICE).mark_stale(&alice).unwrap();
        let now = net.now;
        net.node(ALICE)
            .peer_candidate(&alice, &address, true, false, now, &mut Rng(40))
            .unwrap();
        offer(&mut net, &alice);
        let events = net.take(BOB);
        assert!(asked(&events, bob) && !renewed(&events, bob));
        assert!(!renewed(&net.take(ALICE), alice));
    }

    /// A hello of Alice to the rendezvous queue `[0x55; 32]` of relay 3.
    fn hello_of(net: &mut Net) -> u64 {
        let entry = umbra_crypto::kem::KeyPair::generate(&mut Rng(40));
        let to = QueueAddress {
            relay_id: [3; 32],
            sender_id: [0x55; 32],
            qs_auth_sk: Secret::new([0x32; 32]),
            qe: Secret::new([0x33; 32]),
        };
        let mut address = [0u8; QUEUE_ADDRESS_LEN];
        to.encode(&mut address).unwrap();
        net.node(ALICE)
            .hello(
                &entry.public().to_bytes(),
                &address,
                b"Alice",
                1,
                Some(&[7; 354]),
                &mut Rng(41),
            )
            .unwrap()
    }

    /// A queue of another party that no client reads.
    fn hold_queue(net: &mut Net, sender: [u8; 32]) {
        net.queues.insert(
            sender,
            HeldQueue {
                recipient: [0x56; 32],
                seq: 0,
                records: Vec::new(),
                reader: None,
            },
        );
    }

    #[test]
    fn a_hello_that_a_relay_refuses_with_busy_goes_again_in_a_slot() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        hold_queue(&mut net, [0x55; 32]);
        net.busy = 1;
        let handle = hello_of(&mut net);
        net.run();
        // DIS-087: no relay took the hello, and the caller learns no more.
        assert_eq!(net.take(ALICE), []);
        let now = net.now;
        assert!(net.node(ALICE).on_tick(now).is_empty());

        // NET-218: it goes again from a slot of the cover clock.
        assert!(net.node(ALICE).resend_one(now, &mut Rng(42)).unwrap());
        net.run();
        assert_eq!(net.take(ALICE), [ClientEvent::HelloSent { handle }]);
        assert_eq!(net.queues[&[0x55; 32]].records.len(), 1);
        assert!(!net.node(ALICE).resend_one(now, &mut Rng(43)).unwrap());
        assert_eq!(net.node(ALICE).halves.len(), 1);
    }

    #[test]
    fn a_hello_that_no_relay_takes_ends_with_an_event() {
        // The rendezvous queue is gone, or its relay stays busy.
        for (is_gone, reason) in [(true, Reject::Rejected), (false, Reject::Limit)] {
            let mut net = Net::new();
            net.join(0x41, 3, None, &EXITS);
            if !is_gone {
                hold_queue(&mut net, [0x55; 32]);
                net.busy = u32::MAX;
            }

            let handle = hello_of(&mut net);
            net.run();
            let now = net.now;
            for seed in 0..20 {
                net.node(ALICE).resend_one(now, &mut Rng(seed)).unwrap();
                net.run();
            }

            let events = net.node(ALICE).on_tick(now);
            assert_eq!(events, [ClientEvent::Rejected { handle, reason }]);
            assert!(net.node(ALICE).halves.is_empty());
            assert!(net.node(ALICE).hellos.is_empty());
            let tries = usize::try_from(umbra_queue::params::SEND_MAX_ATTEMPTS).unwrap();
            let sends = if is_gone { 1 } else { tries };
            assert_eq!(net.count(ALICE, Cmd::Send), sends);
        }
    }

    #[test]
    fn a_first_ratchet_record_that_passed_flight_3_goes_again_behind_it() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        net.join(0x61, 3, None, &EXITS);
        // A second circuit of Bob to relay 3 serves no queue of his.
        net.node(BOB)
            .add_circuit(Some([3; 32]), &mut Rng(1))
            .unwrap();
        net.run();
        // A sync channel of two devices holds no guard record, which would
        // open the chain of the inviter as well.
        net.node(ALICE).invite_device(&mut Rng(2)).unwrap();
        net.run();
        let events = net.take(ALICE);
        let [ClientEvent::Invitation { bundle, .. }] = &events[..] else {
            panic!("{events:?}");
        };

        net.node(BOB)
            .accept_device(bundle.clone(), &mut Rng(3))
            .unwrap();
        // Flight 1 reaches Alice, and her flight 2 reaches Bob.
        net.turn(BOB);
        net.turn(ALICE);
        // Flight 3 waits at the hops of the circuit of the queue of Bob. The
        // first ratchet record goes on his other circuit, and it reaches
        // Alice first: she drops it. Its `QUOTA` comes after the one of
        // flight 3.
        let [first, second] = [0, 1].map(|index| net.node(BOB).slots[index].circ_id().unwrap());
        net.slow.insert(first);
        net.slow_back.insert(second);
        net.turn(BOB);
        net.release(first);
        net.release_back(second);
        net.run();

        // NET-292: the record goes again behind flight 3, and it opens the
        // chain of Alice.
        let alice = ready_contact(&net.take(ALICE)).unwrap();
        assert!(net.node(ALICE).contacts[&alice.0].channel.can_send());
        let bob = ready_contact(&net.take(BOB)).unwrap();
        assert!(!net.node(BOB).contacts[&bob.0].opens);
    }

    #[test]
    fn a_queue_of_the_node_waits_for_a_circuit_of_the_mode_of_the_node() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        // The circuit of the node has no room, and a circuit of the mode of
        // one conversation builds.
        net.node(ALICE).slots[0].reserved = MAX_QUEUES_PER_SESSION;
        net.node(ALICE)
            .circuit_in([4; 32], DelayClass::Private, &mut Rng(1))
            .unwrap();
        net.node(ALICE).invite(&mut Rng(2)).unwrap();
        net.run();
        let events = net.take(ALICE);
        assert!(
            matches!(events[..], [ClientEvent::Invitation { .. }]),
            "{events:?}"
        );
        // NET-028: the queue lives on a circuit of the mode of the node.
        let serving: Vec<DelayClass> = net
            .node(ALICE)
            .slots
            .iter()
            .filter(|slot| !slot.queues.is_empty())
            .map(|slot| slot.class)
            .collect();
        assert_eq!(serving, [DelayClass::Balanced]);
    }

    #[test]
    fn a_chain_leaves_out_the_relays_of_a_spare_that_builds() {
        for seed in 0..16 {
            let mut net = Net::new();
            net.join(0x41, 3, None, &EXITS);
            for number in [6, 7] {
                net.node(ALICE).relays.push(candidate(number, 2));
            }
            // The spare of the one circuit leaves out relay 2, which that
            // circuit holds.
            let now = net.now;
            net.node(ALICE).start_spare(0, now, &mut Rng(seed)).unwrap();
            let spare = net.node(ALICE).spares[0].slot.chain.unwrap()[1];
            assert_ne!(spare, [2; 32], "seed {seed}");
            // NET-310: a new circuit leaves out the relay of the spare too.
            net.node(ALICE)
                .add_circuit(Some([4; 32]), &mut Rng(seed + 100))
                .unwrap();
            let chain = net.node(ALICE).slots.last().unwrap().chain.unwrap();
            assert!(chain[1] != spare && chain[1] != [2; 32], "seed {seed}");
        }
    }

    #[test]
    fn a_chain_leaves_out_the_relays_of_the_circuits_of_another_node() {
        for seed in 0..16 {
            let mut net = Net::new();
            net.join(0x41, 3, None, &EXITS);
            for number in [6, 7] {
                net.node(ALICE).relays.push(candidate(number, 2));
            }
            // NET-310: a circuit of another node of this client holds
            // relay 6, and the one circuit of this node holds relay 2.
            net.node(ALICE)
                .set_other_chains(alloc::vec![[[1; 32], [6; 32], [3; 32]]]);
            net.node(ALICE)
                .add_circuit(Some([4; 32]), &mut Rng(seed))
                .unwrap();
            let chain = net.node(ALICE).slots.last().unwrap().chain.unwrap();
            assert_eq!(chain[1], [7; 32], "seed {seed}");
        }
    }

    #[test]
    fn a_step_of_the_device_clock_keeps_the_age_of_each_circuit() {
        let mut net = Net::new();
        net.join(0x41, 3, None, &EXITS);
        let start = net.now + 86_400;
        assert!(net.node(ALICE).on_tick(start).is_empty());
        // NET-370: at 3 h 40 min the device clock steps back by 30 min, which
        // is no clock movement of Part 1. The circuit keeps its age, and it
        // ends at the margin that its relays count. The delay of the
        // rendezvous builds moves as well.
        let at = start + 3 * 3_600 + 40 * 60;
        assert!(net.node(ALICE).on_tick(at).is_empty());
        net.node(ALICE).rendezvous_at = Some(at + 60);
        let step = 30 * 60;
        net.node(ALICE)
            .circuit_clock_moved(-i64::try_from(step).unwrap());
        assert_eq!(net.node(ALICE).rendezvous_at, Some(at + 60 - step));
        let aged = start + CIRCUIT_MAX_AGE - CIRCUIT_AGE_MARGIN - step;
        assert!(net.node(ALICE).on_tick(aged - 1).is_empty());
        assert_eq!(net.node(ALICE).on_tick(aged), [ClientEvent::CircuitAged]);
    }
}
