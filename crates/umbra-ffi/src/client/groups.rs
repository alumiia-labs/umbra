//! The private groups of Part 11 in the store of one device.
//!
//! A group is a conversation beside a contact. Its row holds the stored
//! form of [`Group`], and its `GroupRosterSeed_g` sits in the local
//! identity table of Part 4 §4.7.2 (`GRP-055`), thus the group row alone
//! opens nothing.
//!
//! A group starts with no group queue. The two `GNEW` commands of
//! `GRP-191` wait in a work list, and each answer of a relay fills one
//! replica. The group is ready when both answered.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use umbra_core::{
    group::{
        join::{accept_admit, Admitted, KeyRequestRate},
        presence::{presence_due, Eviction, PresenceTracker},
        receive::Outcome,
        roster::Applied,
        state::{ChunkedEpoch, EpochCarrier, Group, WantedChunk},
        GROUP_REPLICAS, GROUP_ROSTER_WAIT, GROUP_SILENT_EVICT, GROUP_SLOT, GROUP_SLOT_SKEW,
        GROUP_SLOT_WINDOW, ROSTER_RATE_LIMIT,
    },
    store::{
        engine::Backend,
        record::{RowId, TableId},
        wrap::SecureElement,
    },
};
use umbra_crypto::{group::MemberKeys, hash::sha3_256, rand_core::CryptoRng, secret::Secret};
use umbra_wire::{
    app::{
        keys::{KeyRequest, KeyScope, KeySupply, SupplyStatus},
        AppKind, AppMessage,
    },
    group::control::{
        ControlType, GrantingEpoch, GroupControl, GroupInvitation, InvitationStage, JoinRecord,
        PlainEpoch, PlainOp, ReplicaRef, Role,
    },
};
use zeroize::Zeroizing;

use super::{
    secret_of, snapshot_recovery::SnapshotAsker, stored_message, Client, MESSAGE_PREFIX, OUTBOX,
};
use crate::{ConversationId, Delivery, Error, Event, MsgRef};

/// The state byte of a group row: open.
const OPEN: u8 = 0;
/// The fetches of chunked epoch-key records of one epoch of one group
/// that wait at once.
pub(crate) const EPOCH_CHUNKS_MAX: usize = 4;
/// The state byte of a group whose two replicas refused it (`GRP-210`).
const CLOSED: u8 = 1;
/// The state byte of a group that this device can no longer reach: it
/// lacks the current epoch, and the relay refused its request (`GRP-297`).
const LAPSED: u8 = 2;

/// The byte of an offer that waits for the user.
const OFFERED: u8 = 1;
/// The byte of an offer that this device answered with a `JoinRecord`.
const WAITING: u8 = 2;
/// The byte of a `JoinRecord` that waits for an admin of this device.
const ASKED: u8 = 3;
/// The byte of an admit that waits for the snapshot it names.
const ADMITTED: u8 = 4;
/// The byte of a joiner that an admin added and did not admit yet. The
/// snapshot is on its way to the chunk path, and a second press adds no
/// second member.
const ADDED: u8 = 5;
/// The byte of an admit that this admin sent. The row stays while the add
/// is the head of the roster, thus an epoch that displaces the add finds
/// its joiner (`GRP-420`).
const SENT: u8 = 6;
/// The byte of a group that this device joined. The row stays while its
/// add is the head of the roster, thus a second admit of that admin takes
/// the place of the group (`GRP-421`).
const JOINED: u8 = 7;
/// The byte of such a second admit, which waits for its snapshot.
const READMITTED: u8 = 8;
/// An admit whose snapshot this device rejected (`GRP-327`). The row holds
/// the name of the group for the view (`GRP-328`).
const REFUSED: u8 = 9;

/// The length of `GroupRosterKey_g.pk`, an ML-DSA-65 verifying key.
const ROSTER_PK_LEN: usize = 1_952;

/// The member that a `KeySupply` notice of the current epoch names as
/// supplied (`GRP-375`).
fn supplied_index(group: &Group, body: &[u8]) -> Option<u16> {
    let supply = KeySupply::parse(body).ok()?;
    let request = supply.request;
    let is_current = request.scope == KeyScope::GroupEpoch
        && request.id == *group.group_id()
        && request.epoch == group.epoch()
        && supply.status == SupplyStatus::Posted;
    if !is_current {
        return None;
    }

    u16::try_from(request.index.checked_sub(1)?).ok()
}

/// One row of the join table.
enum JoinEntry {
    Offer {
        from: ConversationId,
        group_id: [u8; 32],
        creator_roster_pk: Vec<u8>,
        name: String,
    },
    /// The row key names the group, thus these two hold none.
    Waiting {
        creator_roster_pk: Vec<u8>,
        name: String,
    },
    Admitted {
        from: ConversationId,
        creator_roster_pk: Vec<u8>,
        admit: Vec<u8>,
        name: String,
        /// A second admit of `GRP-421`, which replaces the held group.
        again: bool,
    },
    /// An admit that this admin sent, while its add is the head.
    Sent {
        from: ConversationId,
        group_id: [u8; 32],
        index: u16,
        add_epoch: u32,
    },
    /// An admit whose snapshot failed a check (`GRP-327`, `GRP-328`).
    Refused {
        from: ConversationId,
        group_id: [u8; 32],
        name: String,
    },
    /// A group that this device joined, while its add is the head.
    Joined {
        group_id: [u8; 32],
        add_epoch: u32,
        creator_roster_pk: Vec<u8>,
        name: String,
    },
    Asked {
        from: ConversationId,
        group_id: [u8; 32],
        record: Vec<u8>,
    },
    Added {
        from: ConversationId,
        group_id: [u8; 32],
        index: u16,
        /// The snapshot at the roster epoch of the add (`GRP-323`). A row
        /// of an earlier build holds none.
        snapshot: Vec<u8>,
    },
}

/// The offer of §11.9.1 step 1, as a device that got one holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOffer {
    /// The pairwise conversation that carried it.
    pub from: ConversationId,
    /// The group.
    pub group_id: [u8; 32],
    /// The name of the group, as the inviting admin gave it.
    pub name: String,
}

/// What an admin must do after it added a joiner (§11.9.1 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAdmission {
    /// The `RosterSnapshot` to put on the chunk path (`GRP-323`).
    pub snapshot: Vec<u8>,
    /// The member index that the admin gave the joiner.
    pub index: u16,
}

/// An admit that waits for the snapshot it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAdmitWaiting {
    /// The pairwise conversation that carried it.
    pub from: ConversationId,
    /// The group.
    pub group_id: [u8; 32],
    /// The `FileDescriptor` of the `RosterSnapshot` (`GRP-323`).
    pub descriptor: Vec<u8>,
}

/// A joiner that asked to come in, as the inviting admin holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupJoiner {
    /// The pairwise conversation that carried the record.
    pub from: ConversationId,
    /// The group.
    pub group_id: [u8; 32],
    /// Whether the admin added it already and the admit is on its way.
    pub is_added: bool,
}

/// The stored form of a group: its roster, its epochs, and its replicas.
pub(super) const GROUP: TableId = TableId(0x12);
/// The group queues that a creator asked for and that no relay named yet.
/// A row holds the `group_id`, the replica index, and the relay.
pub(super) const GROUP_QUEUE: TableId = TableId(0x13);
/// The offers that this device got and that the user did not answer, and
/// the join records that an admin of this device did not act on. A row
/// holds the `group_id` and then the `JoinRecord`, or nothing for an
/// offer. The owner column names the pairwise conversation.
pub(super) const GROUP_JOIN: TableId = TableId(0x14);
/// The last roster object that this device posted to a group, under the
/// group conversation. An epoch of another member can take its place under
/// the order of `GRP-117`, and this device then posts it again against the
/// new head (`GRP-119`). A closed group takes no record, thus a mark row
/// beside it holds the hash of such an object until the group opens
/// (`GRP-434`).
const OWN_EPOCH: TableId = TableId(0x2F);
/// The contact behind a member index, for each member that an admin of
/// this device brought in. The roster names no contact, thus a member that
/// another admin added has no row here and the view shows its index alone.
/// A row holds the pairwise conversation, and its owner column names the
/// group.
pub(super) const GROUP_MEMBER: TableId = TableId(0x15);
/// The activity clocks of §11.9.7: for each member that an admin of this
/// device watches, the time of its last record or presence record, and for
/// each group, the time of the last record of this device. A row holds a
/// `BE64` of seconds, and its owner column names the group. The table also
/// holds the count of the pending entries of each member index
/// (`DEV-360`), in a row of another length.
pub(super) const GROUP_PRESENCE: TableId = TableId(0x16);
/// For each group, the member indices that held the owner credentials of
/// this device when it last took or drew them (`GRP-401`). A member that
/// leaves that set leaves with credentials that the relay still takes,
/// thus its departure calls for new ones. The owner column names the
/// group.
pub(super) const GROUP_OWNERS: TableId = TableId(0x17);
/// The granting epochs on the authority path to a current role
/// (`GRP-068`). A row holds one `GroupControl`, under the group and the
/// `epoch_index` of the grant, and its owner column names the group. A
/// grant on no path leaves when the next snapshot is built (`GRP-069`).
pub(super) const GROUP_GRANTS: TableId = TableId(0x18);
/// The notify queue of each group of Part 8 §8.5.2: its `RecipientId`, its
/// encoded `QueueAddress`, the time of the last `GNREG` at each of the two
/// replicas, the time the queue was made, and the queue that it replaces
/// until that one leaves (`NTF-105`).
pub(super) const GROUP_NOTIFY: TableId = TableId(0x1C);
/// The mark of each message of a group that names this member
/// (Part 11 §11.11), under the row of the message. The mention list itself
/// stays in the record, and no view shows it (`GRP-141`).
pub(super) const MENTIONED: TableId = TableId(0x38);
/// The mark of each message of a group that this device stored, under the
/// row of the message and the index of its sender: the conversation and the
/// time in seconds. The mark stays after the message leaves, thus the copy
/// of the other replica does not bring it back (`GRP-445`).
pub(super) const GROUP_TAKEN: TableId = TableId(0x5C);
/// The most marks of one group. A full group loses the oldest quarter.
const GROUP_TAKEN_MAX: usize = 16_384;
/// The life of a mark, in seconds. No copy of a record opens after the slot
/// window, the skew, one partial slot, and the wait for a roster.
const GROUP_TAKEN_TTL: u64 =
    (GROUP_SLOT_WINDOW as u64 + GROUP_SLOT_SKEW as u64 + 1) * GROUP_SLOT + GROUP_ROSTER_WAIT;
/// Each record of this device that no replica accepted yet, as it was
/// sealed, with its credentials, its message, and its place in the order
/// of the posts. The next session sends the same bytes (`GRP-392`). A
/// roster object moves the group of this device at its seal, thus a lost
/// one splits the group. A presence is no such record.
const GROUP_UNSENT: TableId = TableId(0x41);
/// The add of each joiner whose admit waits for the `GSEQ` of the add at
/// each replica (`GRP-311`), under the row of the kept record of the add:
/// the row of the join, the joiner, the group, the index, the relay of each
/// replica that the add went to, the replicas that answered, the `seq` at
/// each, then the descriptor of the snapshot once it uploaded.
const ADD_SEQ: TableId = TableId(0x53);
/// The version of an `ADD_SEQ` row (`IMP-130`).
const ADD_SEQ_VERSION: u8 = 0x01;
/// An `ADD_SEQ` row up to its descriptor.
const ADD_SEQ_HEAD: usize = 1 + 16 + 16 + 32 + 2 + 64 + 1 + 4 + 4;

/// One `ADD_SEQ` row.
struct AddSeq {
    join_row: RowId,
    from: ConversationId,
    group_id: [u8; 32],
    index: u16,
    /// The relay of each replica that the add went to.
    relays: [[u8; 32]; GROUP_REPLICAS],
    /// Bit `i` is set when replica `i` returned its `GSEQ`.
    answered: u8,
    seqs: [u32; 2],
    descriptor: Option<Vec<u8>>,
}

impl AddSeq {
    fn encode(&self) -> Vec<u8> {
        let descriptor = self.descriptor.as_deref().unwrap_or_default();
        let mut out = Vec::with_capacity(ADD_SEQ_HEAD.saturating_add(descriptor.len()));
        out.push(ADD_SEQ_VERSION);
        out.extend_from_slice(&self.join_row);
        out.extend_from_slice(&self.from.0);
        out.extend_from_slice(&self.group_id);
        out.extend_from_slice(&self.index.to_be_bytes());
        for relay in &self.relays {
            out.extend_from_slice(relay);
        }

        out.push(self.answered);
        out.extend_from_slice(&self.seqs[0].to_be_bytes());
        out.extend_from_slice(&self.seqs[1].to_be_bytes());
        out.extend_from_slice(descriptor);
        out
    }

    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (head, descriptor) = bytes
            .split_at_checked(ADD_SEQ_HEAD)
            .ok_or(Error::Integrity)?;
        let mut r = umbra_wire::codec::Reader::new(head);
        if r.u8()? != ADD_SEQ_VERSION {
            return Err(Error::Integrity);
        }

        let join_row: RowId = r.take(16)?.try_into().map_err(|_| Error::Integrity)?;
        let from = ConversationId(r.take(16)?.try_into().map_err(|_| Error::Integrity)?);
        let group_id: [u8; 32] = r.take(32)?.try_into().map_err(|_| Error::Integrity)?;
        let index = r.u16()?;
        let relays = [
            r.take(32)?.try_into().map_err(|_| Error::Integrity)?,
            r.take(32)?.try_into().map_err(|_| Error::Integrity)?,
        ];
        let answered = r.u8()?;
        let seqs = [r.u32()?, r.u32()?];

        Ok(Self {
            join_row,
            from,
            group_id,
            index,
            relays,
            answered,
            seqs,
            descriptor: (!descriptor.is_empty()).then(|| descriptor.to_vec()),
        })
    }
}
/// The version of a `GkeyRow` (`IMP-130`). Version 2 adds the owner
/// deliveries that this device owes.
const GKEY_ROW_VERSION: u8 = 0x02;
/// The version of a `GkeyRow` with no owed deliveries.
const GKEY_ROW_VERSION_V1: u8 = 0x01;

/// What this device knows of the `GKEY` commands of one group, in a row of
/// `GROUP_OWNERS` beside the admins of that group. A `GKEY` has no answer,
/// thus the row holds what the device still sends.
#[derive(Default)]
struct GkeyRow {
    /// For each replica, `write_pk` of the epoch whose `GKEY` arrived
    /// there, or none (`GRP-361`, `GRP-363`).
    taken: [Option<[u8; 32]>; GROUP_REPLICAS],
    /// For each replica, each owner credential that the current one
    /// replaced and whose `GKEY` did not arrive yet, the oldest first. The
    /// replica holds the `own_pk` of one of them, or of the current one
    /// (`GRP-401`, `WIR-522`).
    replaced: [Vec<Secret<32>>; GROUP_REPLICAS],
    /// Each member that this device owes the owner credentials: it gave
    /// the member an admin role, or it drew new credentials, and the
    /// delivery is not in the store yet (`GRP-298`, `GRP-401`). A stop
    /// between the two steps then leaves no admin without credentials.
    owed: Vec<u16>,
}

impl GkeyRow {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![GKEY_ROW_VERSION]);
        for (taken, replaced) in self.taken.iter().zip(&self.replaced) {
            out.push(u8::from(taken.is_some()));
            out.extend_from_slice(&taken.unwrap_or_default());
            out.push(u8::try_from(replaced.len()).unwrap_or(u8::MAX));
            for before in replaced.iter().take(usize::from(u8::MAX)) {
                out.extend_from_slice(before.expose());
            }
        }

        out.push(u8::try_from(self.owed.len()).unwrap_or(u8::MAX));
        for index in self.owed.iter().take(usize::from(u8::MAX)) {
            out.extend_from_slice(&index.to_be_bytes());
        }

        out
    }

    /// Adds a member to the owed deliveries, one time.
    fn owe(&mut self, index: u16) {
        if !self.owed.contains(&index) {
            self.owed.push(index);
        }
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut r = umbra_wire::codec::Reader::new(bytes);
        let version = r.u8().ok()?;
        if version != GKEY_ROW_VERSION && version != GKEY_ROW_VERSION_V1 {
            return None;
        }

        let mut held = GkeyRow::default();
        for (taken, replaced) in held.taken.iter_mut().zip(&mut held.replaced) {
            let is_taken = r.u8().ok()? == 1;
            let write_pk: [u8; 32] = r.take(32).ok()?.try_into().ok()?;
            *taken = is_taken.then_some(write_pk);
            for _ in 0..r.u8().ok()? {
                replaced.push(secret_of(r.take(32).ok()?).ok()?);
            }
        }

        if version == GKEY_ROW_VERSION {
            for _ in 0..r.u8().ok()? {
                let index: [u8; 2] = r.take(2).ok()?.try_into().ok()?;
                held.owe(u16::from_be_bytes(index));
            }
        }

        Some(held)
    }
}

const GROUP_NOTIFY_LEN_V1: usize = 32 + umbra_wire::address::LEN + 16;
const GROUP_NOTIFY_LEN: usize = GROUP_NOTIFY_LEN_V1 + 8 + 1 + 32 + umbra_wire::address::LEN;
/// A registration lives 7 days plus `CLOCK_SKEW` at a group-queue relay
/// (`NTF-102`), thus a device registers again after 6 days.
pub const NOTIFY_REREGISTER: u64 = 6 * 86_400;

/// A `RecipientId` of a queue, with the conversation of that queue.
pub type QueueOf = ([u8; 32], [u8; 16]);

/// The notify queue of one group, as its row holds it.
struct NotifyRow {
    queue: [u8; 32],
    address: Vec<u8>,
    /// The time of the last `GNREG` at each replica, or 0.
    times: [u64; 2],
    /// The time the queue was made, or 0 for a row of the first form.
    created_at: u64,
    /// The queue that this one replaces, until its `GNUNREG` leaves.
    previous: Option<([u8; 32], Vec<u8>)>,
}

impl NotifyRow {
    fn encode(&self) -> Vec<u8> {
        let (flag, prev_queue, prev_address) = match &self.previous {
            Some((queue, address)) => (1u8, *queue, address.clone()),
            None => (0u8, [0u8; 32], vec![0u8; umbra_wire::address::LEN]),
        };
        [
            self.queue.as_slice(),
            &self.address,
            &self.times[0].to_be_bytes(),
            &self.times[1].to_be_bytes(),
            &self.created_at.to_be_bytes(),
            &[flag],
            &prev_queue,
            &prev_address,
        ]
        .concat()
    }
}

/// The end of one notify queue: the `GNUNREG` at each replica that the
/// device can still sign, and the queue that the run ends.
pub struct NotifyEnding {
    /// The group.
    pub conversation: ConversationId,
    /// The `GNUNREG` commands.
    pub unregistrations: Vec<NotifyRegistration>,
    /// The notify queues that end.
    pub queues: Vec<[u8; 32]>,
}

/// One `GNREG` that is due at one replica (`NTF-093`).
pub struct NotifyRegistration {
    /// The group.
    pub conversation: ConversationId,
    /// Which replica, 0 or 1.
    pub which: usize,
    /// A `GNREG`, or a `GNUNREG`.
    pub on: bool,
    /// The relay.
    pub relay: [u8; 32],
    /// The group queue at that relay.
    pub group_queue_id: [u8; 32],
    /// `read_sk` of the epoch.
    pub read: Secret<32>,
    /// The encoded `QueueAddress` of the notify queue.
    pub queue: Vec<u8>,
}

const QUEUE_ROW_LEN: usize = 32 + 1 + 32;

/// The longest name of a group on this device.
pub const GROUP_NAME_MAX: usize = 64;

/// What a client shows of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    /// The conversation.
    pub conversation: ConversationId,
    /// The group identifier, which no relay reads (`GRP-151`).
    pub group_id: [u8; 32],
    /// The index of this device in the roster.
    pub own_index: u16,
    /// The active members.
    pub members: u32,
    /// The group epoch.
    pub epoch: u32,
    /// Whether both replicas hold a group queue. Until then no record goes
    /// out (`GRP-191`).
    pub is_ready: bool,
    /// Whether each replica refused the group queue, thus the group is
    /// closed and this device sends nothing more (`GRP-210`).
    pub is_closed: bool,
    /// Whether this device lacks the current epoch and the relay refused
    /// its request, thus it needs a new invitation (`GRP-297`).
    pub is_lapsed: bool,
    /// Whether the roster still holds this device. A removal and a
    /// self-removal both take it away (`GRP-067`, `GRP-382`).
    pub is_member: bool,
    /// Whether no replica of the group answered its last session, thus
    /// the view shows the line of `GRP-199`.
    pub is_unreachable: bool,
    /// Whether a record waits for a clock check (`GRP-229`).
    pub is_clock_suspect: bool,
}

/// One `GNEW` that waits for a circuit to its relay.
pub struct GroupQueueJob {
    /// The group.
    pub group_id: [u8; 32],
    /// The replica, 0 or 1.
    pub replica: u8,
    /// The relay that takes the `GNEW`.
    pub relay: [u8; 32],
    /// `read_pk` of epoch 1.
    pub read_pk: [u8; 32],
    /// `write_pk` of epoch 1.
    pub write_pk: [u8; 32],
    /// The owner credential of this replica (`GRP-190`).
    pub own: Secret<32>,
}

/// One `GSUB` that a group needs, at one replica (`GRP-203`).
pub struct GroupSubscription {
    /// The conversation of the group.
    pub conversation: ConversationId,
    /// The relay.
    pub relay: [u8; 32],
    /// The group queue at that relay.
    pub group_queue_id: [u8; 32],
    /// `read_sk` of the epoch.
    pub read: Secret<32>,
    /// `read_sk` of the previous epoch inside its grace (`GRP-398`).
    pub fallback: Option<Secret<32>>,
    /// The cursor of this device at that replica (`GRP-202`).
    pub from_seq: u32,
}

/// One member of a group, as the member list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    /// The member index.
    pub index: u16,
    /// The role.
    pub role: Role,
    /// Whether the index is this device.
    pub is_self: bool,
    /// The contact behind the member, where this device knows it.
    pub contact: Option<ConversationId>,
}

/// What an admin does about a member that stayed silent (§11.9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Silence {
    /// Remove the member with a plain epoch (`GRP-133`).
    Remove,
    /// Take the role of a moderator first (`GRP-166`). The removal follows
    /// after `ROSTER_RATE_LIMIT`.
    Demote,
}

/// One replica of a group queue, as a post names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupReplica {
    /// The relay.
    pub relay: [u8; 32],
    /// The group queue at that relay.
    pub group_queue_id: [u8; 32],
}

/// One record that waits for the run of the group queues. The same bytes
/// go to each replica (`GRP-194`).
pub struct GroupPost {
    /// The message of this device that the record carries, or none for a
    /// roster object, which no view shows.
    pub message: Option<MsgRef>,
    /// The conversation.
    pub conversation: ConversationId,
    /// The two replicas.
    pub replicas: [GroupReplica; GROUP_REPLICAS],
    /// `write_sk` of the epoch.
    pub write: Secret<32>,
    /// `write_sk` of the previous epoch inside its grace. The relay takes
    /// the pair of an epoch only at a `GKEY` (`GRP-398`).
    pub fallback: Option<Secret<32>>,
    /// The sealed `GroupQueueRecord`.
    pub record: Vec<u8>,
    /// Whether the record starts an epoch. A `GKEY` follows it at the
    /// replica that accepted it, and never before (`GRP-362`).
    pub is_rotation: bool,
    /// The row that keeps the record until each replica accepted it or
    /// gave up.
    pub unsent: Option<[u8; 16]>,
    /// The replicas that still take the record: a replica that accepted it
    /// or gave up takes it no more (`NET-258`, `NET-271`).
    pub pending: [bool; GROUP_REPLICAS],
}

/// One change of a row that waits for the store batch of a step that must
/// not split.
enum RowWrite {
    Put(TableId, RowId, Option<RowId>, Zeroizing<Vec<u8>>),
    Delete(TableId, RowId),
}

/// The change that a roster object of this device makes to its own group.
#[derive(Clone, Copy)]
enum OwnChange<'a> {
    /// The object applies to the roster, as it applies at each other member.
    Roster,
    /// The object moves this member to the keys of the seed (`GRP-345`).
    Rekey(&'a Secret<32>),
}

/// A roster object of this device that went to the store with the record
/// that carries it.
struct SealedOwn {
    group: Group,
    /// What the roster applied. A re-key gives none.
    applied: Option<Applied>,
    /// The count of the forks of the roster before the object.
    forks: usize,
    /// The row that keeps the record, and the relay of each replica.
    kept: (RowId, [[u8; 32]; GROUP_REPLICAS]),
}

/// A roster object of this device that applied.
pub(super) struct OwnPosted {
    /// What the roster applied.
    pub applied: Applied,
    /// The row that keeps the record, and the relay of each replica. None
    /// when no record carries the object.
    pub kept: Option<(RowId, [[u8; 32]; GROUP_REPLICAS])>,
}

/// `name` cut to at most `GROUP_NAME_MAX` bytes at a character boundary.
fn fit_group_name(name: &str) -> &str {
    let mut end = name.len().min(GROUP_NAME_MAX);
    while !name.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }

    name.get(..end).unwrap_or_default()
}

/// The ARQ of one replica of a kept record (`NET-271`): whether it
/// accepted or gave up, the count of its sends, and the time of its first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReplicaArq {
    state: u8,
    attempts: u32,
    first: u64,
}

/// A replica that still takes the record.
const REPLICA_PENDING: u8 = 0;
/// A replica that returned a `GSEQ`.
const REPLICA_ACCEPTED: u8 = 1;
/// A replica whose ARQ ended under `NET-220`.
const REPLICA_GAVE_UP: u8 = 2;

impl ReplicaArq {
    /// Ends the ARQ at `SEND_MAX_ATTEMPTS` sends or at `SEND_GIVE_UP` after
    /// the first one.
    fn check(&mut self, now: u64) {
        let ran_out = self.attempts >= umbra_queue::params::SEND_MAX_ATTEMPTS
            || (self.first != 0
                && now.saturating_sub(self.first) >= umbra_queue::params::SEND_GIVE_UP);
        if self.state == REPLICA_PENDING && ran_out {
            self.state = REPLICA_GAVE_UP;
        }
    }
}

/// One `GKEY` at one replica, which moves that replica to the credentials
/// of the epoch this device holds (`GRP-361`, `GRP-363`).
pub struct GroupRekey {
    /// The relay.
    pub relay: [u8; 32],
    /// The group queue at that relay.
    pub group_queue_id: [u8; 32],
    /// The owner credential of that replica, which authorizes the `GKEY`.
    pub own: Secret<32>,
    /// The owner credential after the `GKEY`, or none to keep `own`
    /// (`WIR-522`).
    pub next_own_pk: Option<[u8; 32]>,
    /// `read_pk` of the epoch.
    pub read_pk: [u8; 32],
    /// `write_pk` of the epoch.
    pub write_pk: [u8; 32],
}

/// The group work that waits for the run of the group queues.
#[derive(Default)]
pub(super) struct GroupQueues {
    pub creations: VecDeque<GroupQueueJob>,
    pub posts: VecDeque<GroupPost>,
    pub rekeys: VecDeque<GroupRekey>,
    /// The instant at which each group may answer its trigger, with the
    /// roster epoch of that trigger (§11.4.1). The backoff lives with the
    /// run, thus a restart draws a new delay.
    pub backoff: BTreeMap<ConversationId, (u32, u64)>,
    /// The instant at which this admin may remove each silent member. Two
    /// admins that count one silence draw two delays, and the removal of
    /// the first reaches the second before its own (`GRP-133`).
    pub evictions: BTreeMap<(ConversationId, u16), u64>,
    /// The member that this admin removes for its silence now, thus the
    /// note of the removal says why (`GRP-050`).
    pub evicting: Option<(ConversationId, u16)>,
    /// Each group with a new note of its roster, for one event after the
    /// others.
    pub noted: BTreeSet<ConversationId>,
    /// The instant at which this admin may draw new owner credentials for
    /// each group that owes them, after the backoff of `GRP-358`.
    pub owner_backoff: BTreeMap<ConversationId, u64>,
    /// The epoch requests of this device for each group, the time of the
    /// last one (`GRP-295`), and the count of them, which picks the epoch
    /// that the next one names (`GRP-449`).
    pub key_requests: BTreeMap<ConversationId, (KeyRequestRate, Option<u64>, usize)>,
    /// The time of each pairwise request that this device carried to the
    /// group queue of each group (`GRP-437`).
    pub key_carries: BTreeMap<ConversationId, Vec<u64>>,
    /// The requests of other members that this device answers, with the
    /// instant after the backoff (`GRP-375`).
    pub key_answers: BTreeMap<(ConversationId, u16), u64>,
    /// The requests that this device took in, which drop above the rate
    /// (`GRP-378`). The table holds the epoch requests of the group queue
    /// for each member that posted them, and under no member the snapshot
    /// requests of the group. The rate of `GRP-295` is the rate of one
    /// member, thus one member that asks above it spends the answers of no
    /// other member. The poster names the member that lacks the epoch, thus
    /// a rate of that member would let one poster spend the answers of
    /// each member.
    pub key_answers_rate: BTreeMap<(ConversationId, Option<u16>), KeyRequestRate>,
    /// The snapshot requests that this admin took from each asker of a
    /// group (`GRP-451`).
    pub snapshot_askers: BTreeMap<(ConversationId, SnapshotAsker), KeyRequestRate>,
    /// The slot objects of rotations that wait for the chunk path, whose
    /// records follow the upload (`GRP-283`).
    pub epoch_uploads: VecDeque<EpochUpload>,
    /// The groups that showed the `clock` state at the last sweep
    /// (`GRP-229`), thus a change of it draws a list event.
    pub clock_suspect: BTreeSet<ConversationId>,
    /// The time of the last sweep of the held records, in seconds.
    pub swept_at: u64,
    /// The time of the last sweep of the marks of `GROUP_TAKEN`, in seconds.
    pub taken_swept: u64,
    /// The chunks of chunked epoch-key records that this device fetches
    /// (`GRP-284`).
    pub epoch_chunks: VecDeque<(ConversationId, WantedChunk)>,
    /// The groups whose state upload runs (`DEV-298`).
    pub state_out: std::collections::BTreeSet<ConversationId>,
    /// The group states that this device fetches, by the subject of each
    /// group. The store holds the items (`DEV-363`).
    pub state_in: BTreeMap<[u8; 32], super::group_sync::StateFetch>,
    /// The groups for which this admin writes a snapshot for a member
    /// behind the roster, with the roster epoch of that member (`GRP-330`).
    pub snapshot_jobs: VecDeque<(ConversationId, u32)>,
    /// The snapshot jobs of a group whose authority path does not back each
    /// role. The next sweep repairs the path first (`GRP-443`).
    pub snapshot_repairs: VecDeque<(ConversationId, u32)>,
    /// The replica that the next `GSUB` of each group takes. The choice
    /// moves to the store when the `GSUB` goes, and not before
    /// (`GRP-204`).
    pub picked: BTreeMap<ConversationId, usize>,
    /// What this device knows of the subscription of each group in this
    /// session (`GRP-396`). A lock ends each one.
    pub watch: BTreeMap<ConversationId, Watch>,
    /// The replicas whose `GNREG` goes again with the `GSUB` of this
    /// session: a relay that started again holds no registration
    /// (`NTF-093`).
    pub notify_again: BTreeSet<(ConversationId, usize)>,
    /// The time of the last send of each kept record to each replica in
    /// this run, for the wait before the next one (`GRP-196`).
    pub resent: BTreeMap<([u8; 16], usize), u64>,
    /// The time of the last look at the kept records that wait.
    pub resend_swept: u64,
    /// The replicas that got a `GKEY` in this session. Each one holds
    /// `write_pk` of the epoch that the `GKEY` carried, and the kept
    /// records that left for it after that. The `GSEQ` of such a record
    /// tells that the `GKEY` before it arrived (`GRP-361`).
    pub gkey_sent: BTreeMap<(ConversationId, usize), GkeySent>,
    /// The groups that this session sent to the other replica for a gap
    /// (`GRP-205`).
    pub repaired: BTreeSet<ConversationId>,
    /// Whether the caller took the subscriptions of a pump and asked for no
    /// other work of it yet. Each read that it names then is a `GSUB` that
    /// goes.
    pub offered: bool,
    /// Whether a run of the group queues asked for the subscriptions of
    /// this device since the unlock. Such a run holds a session for each
    /// group that it reads, and silence then counts in a session alone
    /// (`GRP-396`).
    pub driven: bool,
    /// The conversation of each group queue that the last scan of the
    /// groups found. It is a hint: each answer from it passes a check
    /// against the group in the store.
    pub queue_hints: BTreeMap<[u8; 32], ConversationId>,
}

/// The `GKEY` commands that one replica of a group got in this session.
#[derive(Default)]
pub(super) struct GkeySent {
    /// `write_pk` of the epoch that they carried.
    write_pk: [u8; 32],
    /// The kept records that left for that replica after them.
    after: BTreeSet<[u8; 16]>,
}

/// The subscription of one group in one session, as far as this device can
/// tell: a `GSUB` has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Watch {
    /// The replica of the `GSUB`.
    which: usize,
    /// The time of the `GSUB`, in seconds.
    since: u64,
    /// The time of the last record of that replica, or of the `GSUB`.
    last_record: u64,
    /// Whether that replica answered in this session, with a record or
    /// with a `GSEQ`.
    answered: bool,
    /// Whether a record of the current slot came, thus the backlog ended.
    live: bool,
    /// Whether the backlog of the subscription arrived: a record of the
    /// current slot came, or none came for `WATCH_QUIET`.
    caught_up: bool,
    /// The time of the last tick that named this group as read.
    beat: u64,
    /// The time up to which the store counts this group as watched.
    stored: u64,
    /// Whether this session asked the replica for an answer already.
    probed: bool,
    /// Whether a `GKEY` waits for an epoch that this device lacks
    /// (`GRP-450`).
    holds_gkey: bool,
}

impl Watch {
    /// The watch of a `GSUB` that goes to replica `which` at `now`.
    const fn start(which: usize, now: u64) -> Self {
        Watch {
            which,
            since: now,
            last_record: now,
            answered: false,
            live: false,
            caught_up: false,
            beat: now,
            stored: 0,
            probed: false,
            holds_gkey: false,
        }
    }

    /// Whether the device did not run between the last tick and `now`: a
    /// step of more than `CLOCK_SKEW`, or a clock that went back
    /// (`SCP-019`). The subscription may have ended in that time.
    const fn has_hole(&self, now: u64) -> bool {
        match now.checked_sub(self.beat) {
            Some(step) => step > umbra_core::directory::CLOCK_SKEW,
            None => true,
        }
    }

    /// Starts the watch again at `now` after such a hole: the backlog
    /// counts as unread, and the replica must answer again.
    const fn lapse(&mut self, now: u64) {
        self.since = now;
        self.last_record = now;
        self.answered = false;
        self.live = false;
        self.caught_up = false;
        self.probed = false;
        self.holds_gkey = false;
    }
}

/// The time with no record after which the backlog of a `GSUB` counts as
/// read. It is above `CIRCUIT_BUILD_TIMEOUT` and above each wait before a
/// second `GSUB` after a `LIMIT`.
const WATCH_QUIET: u64 = 120;
/// The least time between two writes of the watched time of a group. It is
/// also the least gap in that time that moves the clock of each member.
const WATCH_STEP: u64 = 600;
/// The first wait before a kept record goes again to a replica that gave
/// no `GSEQ`. Each send doubles it, up to `RESEND_MAX`.
const RESEND_FIRST: u64 = 30;
/// The longest wait before a kept record goes again: `SEND_MAX_ATTEMPTS`
/// sends then span about four days of the seven of `SEND_GIVE_UP`.
const RESEND_MAX: u64 = 12 * 3_600;
/// The least time between two looks at the kept records that wait.
const RESEND_SWEEP: u64 = 5;
/// The pairwise requests that a member carries to the group queue of one
/// group in each 24 h at most: half of `KEY_REQUEST_RATE` (`GRP-437`).
const CARRY_RATE: usize = umbra_core::group::KEY_REQUEST_RATE as usize / 2;
const DAY: u64 = 86_400;
/// The rows of the join table that one contact holds at most (`GRP-170`).
const JOIN_ROWS_MAX: usize = 32;
/// The owner credentials of one replica that wait for their `GKEY` at
/// most. A rotation above it drops the oldest one.
const OWNER_HELD_MAX: usize = 4;

/// The facts of a group before an arrival, which tell what it changed.
pub(super) struct Before {
    epoch: u32,
    /// The rotator of the current secret: a lower index of the same epoch
    /// takes its place (`GRP-273`).
    rotator: Option<u16>,
    /// The public key of the first owner credential. A copy of the secret
    /// on the stack would get no wipe.
    owners: Option<[u8; 32]>,
}

impl Before {
    pub(super) fn of(group: &Group) -> Self {
        Before {
            epoch: group.epoch(),
            rotator: group.epoch_rotator(),
            owners: owners_pk(group),
        }
    }
}

/// The state of one arrival while the client takes its outcomes.
struct Arrival {
    conversation: ConversationId,
    group: Group,
    /// The outcomes that wait, with each one that a key or a roster object
    /// released.
    outcomes: VecDeque<Outcome>,
    /// Whether an epoch installed in the group.
    installed: bool,
    /// The first message that the arrival stored.
    first: Option<MsgRef>,
    /// The heads of this device that a roster object displaced.
    displaced: Vec<umbra_core::group::roster::Displaced>,
    /// Whether the head that a snapshot gave is one that no member holds
    /// (`GRP-440`).
    misled: bool,
    now_ms: u64,
    /// `now_ms` in seconds.
    now: u64,
}

/// The fields of one content record that the client reads.
struct ContentRecord {
    sender: u16,
    app: Vec<u8>,
    counter: u32,
    epoch: u32,
    slot: u32,
    repeated: bool,
}

/// Tells whether a record does not parse under the layout of a group.
fn fails_group_layout(parsed: &AppMessage<'_>) -> bool {
    // A record that does not parse under the layout of a
    // group goes (WIR-163, WIR-180).
    // DEV-174: a rich record takes its class from the kind
    // that it goes around. This client goes around a text
    // alone, as on a pairwise channel. One around a kind
    // that is no message would else enter the conversation
    // as one.
    match parsed.kind {
        AppKind::Rich => {
            umbra_wire::app::rich::RichRecord::parse(parsed.body, umbra_wire::app::Channel::Group)
                .map_or(true, |rich| {
                    rich.inner_kind != AppKind::Text
                        || core::str::from_utf8(rich.inner_body).is_err()
                })
        }
        AppKind::Poll => umbra_wire::app::poll::Poll::parse(parsed.body).is_err(),
        _ => false,
    }
}

/// The public key of the owner credential of the first replica.
fn owners_pk(group: &Group) -> Option<[u8; 32]> {
    group.owner(0).map(umbra_crypto::seal::public_of)
}

/// A rotation whose slots go on the chunk path, and whose record follows
/// the upload (`GRP-281` to `GRP-283`).
pub struct EpochUpload {
    /// The group.
    pub conversation: ConversationId,
    /// The epoch that the rotation starts.
    pub epoch: u32,
    /// The slots and the facts of their record.
    pub chunked: ChunkedEpoch,
    /// `write_sk` of the epoch before, under which the record goes.
    pub write: Secret<32>,
    /// The pair before that, when no `GKEY` moved the relay yet.
    pub fallback: Option<Secret<32>>,
    /// The uploads that failed. Past `EPOCH_UPLOAD_TRIES` the members
    /// that lack the epoch ask for it (`GRP-406`).
    pub tries: u8,
}

/// The uploads of one slot object before the rotation gives it up.
const EPOCH_UPLOAD_TRIES: u8 = 3;

/// The bytes of a stored [`EpochUpload`] before its slot object.
const UPLOAD_HEAD_LEN: usize = 81;

/// The key of the row beside the `OWN_EPOCH` row of a group that keeps the
/// slot object of a chunked rotation until its record is in the store.
fn upload_key(conversation: ConversationId) -> Vec<u8> {
    [conversation.0.as_slice(), b"upload"].concat()
}

impl EpochUpload {
    /// The stored form. The count of the tries stays with the run.
    fn stored(&self) -> Zeroizing<Vec<u8>> {
        let chunked = &self.chunked;
        let len = UPLOAD_HEAD_LEN.saturating_add(chunked.object.len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&chunked.slots_per_chunk.to_be_bytes());
        out.extend_from_slice(&chunked.slot_count.to_be_bytes());
        out.extend_from_slice(&chunked.start_slot.to_be_bytes());
        out.extend_from_slice(&chunked.roster_epoch.to_be_bytes());
        out.extend_from_slice(self.write.expose());
        match &self.fallback {
            Some(fallback) => {
                out.push(1);
                out.extend_from_slice(fallback.expose());
            }
            None => out.extend_from_slice(&[0; 33]),
        }
        out.extend_from_slice(&chunked.object);

        out
    }

    /// Reads the stored form of the upload of `conversation`.
    fn restore(conversation: ConversationId, plain: &[u8]) -> Option<Self> {
        let (head, object) = plain.split_at_checked(UPLOAD_HEAD_LEN)?;
        let u16_at = |at: usize| {
            let bytes = head.get(at..at.checked_add(2)?)?;
            Some(u16::from_be_bytes(bytes.try_into().ok()?))
        };
        let u32_at = |at: usize| {
            let bytes = head.get(at..at.checked_add(4)?)?;
            Some(u32::from_be_bytes(bytes.try_into().ok()?))
        };
        let fallback = match head.get(48)? {
            0 => None,
            _ => Some(secret_of(head.get(49..81)?).ok()?),
        };

        Some(EpochUpload {
            conversation,
            epoch: u32_at(0)?,
            chunked: ChunkedEpoch {
                object: object.to_vec(),
                slots_per_chunk: u16_at(4)?,
                slot_count: u16_at(6)?,
                start_slot: u32_at(8)?,
                roster_epoch: u32_at(12)?,
            },
            write: secret_of(head.get(16..48)?).ok()?,
            fallback,
            tries: 0,
        })
    }
}

/// The key of the clock of the last record of this device in a group.
/// The mark of an epoch that a key supply gave (`WIR-462`).
fn recovered_key(conversation: ConversationId, epoch: u32) -> Vec<u8> {
    [
        conversation.0.as_slice(),
        b"recovered",
        &epoch.to_be_bytes(),
    ]
    .concat()
}

fn sent_key(conversation: ConversationId) -> Vec<u8> {
    [conversation.0.as_slice(), b"sent"].concat()
}

/// The key of the mark of a message that this device stored from a member
/// index. Another member that takes the same `msg_id` marks another row.
fn taken_key(message: &RowId, sender: u16) -> Vec<u8> {
    [message.as_slice(), &sender.to_be_bytes()].concat()
}

fn taken_value(conversation: ConversationId, now: u64) -> Vec<u8> {
    [conversation.0.as_slice(), &now.to_be_bytes()].concat()
}

/// The time of a mark in seconds, or none for a row that does not parse.
fn taken_at(value: &[u8]) -> Option<u64> {
    let at = value.get(16..24)?.try_into().ok()?;

    Some(u64::from_be_bytes(at))
}

/// The key of the clock of a re-key of this member that waits for another
/// try, with the time of the first one. Zero means that none waits.
fn rekey_key(conversation: ConversationId) -> Vec<u8> {
    [conversation.0.as_slice(), b"rekeys"].concat()
}

/// The key of the mark beside the `OWN_EPOCH` row of a group.
fn displaced_key(conversation: ConversationId) -> Vec<u8> {
    [conversation.0.as_slice(), b"displaced"].concat()
}

/// The key of the clock of the time up to which an admin of this device
/// watched a group (`GRP-396`).
fn watch_key(conversation: ConversationId) -> Vec<u8> {
    [conversation.0.as_slice(), b"watch"].concat()
}

fn queue_row(group_id: &[u8; 32], replica: u8, relay: &[u8; 32]) -> Vec<u8> {
    let mut row = Vec::with_capacity(QUEUE_ROW_LEN);
    row.extend_from_slice(group_id);
    row.push(replica);
    row.extend_from_slice(relay);
    row
}

fn read_queue_row(row: &[u8]) -> Result<([u8; 32], u8, [u8; 32]), Error> {
    let bytes: [u8; QUEUE_ROW_LEN] = row.try_into().map_err(|_| Error::Integrity)?;
    let (group_id, rest) = bytes.split_at(32);
    let (replica, relay) = rest.split_at(1);
    Ok((
        group_id.try_into().map_err(|_| Error::Integrity)?,
        *replica.first().ok_or(Error::Integrity)?,
        relay.try_into().map_err(|_| Error::Integrity)?,
    ))
}

/// The key of the row of the local identity table that holds the seed of
/// a group before a re-key (Part 11 §11.12).
pub(super) fn previous_seed_key(group_id: &[u8; 32]) -> Vec<u8> {
    [group_id.as_slice(), b"previous"].concat()
}

/// The key of the row that holds the seed of a re-key that a rival took
/// the place of (`GRP-369`). Its keys go to an admin on a pairwise channel
/// (`GRP-370`).
pub(super) fn lost_seed_key(group_id: &[u8; 32]) -> Vec<u8> {
    [group_id.as_slice(), b"lost"].concat()
}

/// Whether a replica of `group` holds the group queue `group_queue_id`.
fn holds_queue(group: &Group, group_queue_id: &[u8; 32]) -> bool {
    group.replicas().is_some_and(|replicas| {
        (0..GROUP_REPLICAS).any(|index| {
            replicas
                .reference(index)
                .is_some_and(|held| held.group_queue_id == *group_queue_id)
        })
    })
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// The conversation of a group: the surrogate of its identifier under
    /// the store key, as a contact has one.
    pub fn conversation_of_group(&self, group_id: &[u8; 32]) -> Result<ConversationId, Error> {
        let store = &self.open_ref()?.store;
        Ok(ConversationId(store.row_id(GROUP, group_id)))
    }

    /// The groups of this device, as conversations.
    pub fn group_conversations(&self) -> Result<Vec<ConversationId>, Error> {
        let store = &self.open_ref()?.store;
        Ok(store
            .list(GROUP, None)?
            .into_iter()
            .map(|(row, plain)| {
                drop(Zeroizing::new(plain));
                ConversationId(row)
            })
            .collect())
    }

    /// Whether a conversation names a group.
    pub fn is_group(&self, conversation: ConversationId) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        Ok(store.get(GROUP, &conversation.0)?.is_some())
    }

    /// Makes a group with this device as its owner, and asks two relays of
    /// different operators and blocs for a group queue (`GRP-151`,
    /// `GRP-191`). The group is not ready until both answered.
    pub fn create_group<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        name: &str,
        relays: [[u8; 32]; GROUP_REPLICAS],
        now: u64,
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let name = name.trim();
        if name.len() > GROUP_NAME_MAX {
            return Err(Error::TooLong);
        }
        if relays[0] == relays[1] {
            return Err(Error::Malformed);
        }

        // GRP-151, GRP-052: both come from the device CSPRNG, and neither
        // comes from the other.
        let mut group_id = [0u8; 32];
        rng.fill_bytes(&mut group_id);
        let mut seed = Secret::<32>::zeroed();
        rng.fill_bytes(seed.expose_mut());
        let group = Group::create(group_id, &seed, now, rng).map_err(|_| Error::Malformed)?;
        let credentials = group.credentials().ok_or(Error::Malformed)?;
        let (read_pk, write_pk) = (credentials.read_public(), credentials.write_public());
        let mut jobs = Vec::new();
        for (replica, relay) in relays.iter().enumerate() {
            let replica = u8::try_from(replica).map_err(|_| Error::Malformed)?;
            jobs.push(GroupQueueJob {
                group_id,
                replica,
                relay: *relay,
                read_pk,
                write_pk,
                own: secret_of(
                    group
                        .owner(usize::from(replica))
                        .ok_or(Error::Malformed)?
                        .expose(),
                )?,
            });
        }

        let stored = Self::group_row(&group, OPEN)?;
        let open = self.open_mut()?;
        let conversation = ConversationId(open.store.row_id(GROUP, &group_id));
        let seed_row = open.store.row_id(TableId::LOCAL_IDENTITY, &group_id);
        let queue_rows: Vec<RowId> = jobs
            .iter()
            .map(|job| {
                open.store
                    .row_id(GROUP_QUEUE, &[&group_id[..], &[job.replica]].concat())
            })
            .collect();
        let mut batch = open.store.begin();
        batch.put(GROUP, conversation.0, None, &stored, rng)?;
        batch.put(TableId::LOCAL_IDENTITY, seed_row, None, seed.expose(), rng)?;
        for (job, row) in jobs.iter().zip(queue_rows) {
            batch.put(
                GROUP_QUEUE,
                row,
                Some(conversation.0),
                &queue_row(&group_id, job.replica, &job.relay),
                rng,
            )?;
        }

        batch.commit()?;
        self.put_conversation_meta(conversation, 0, name, rng)?;
        for job in jobs {
            self.groups.creations.push_back(job);
        }

        self.start_group_alert(conversation, 1, rng)?;

        Ok(conversation)
    }

    /// The group of a conversation, with the seed of its identity row.
    pub fn group_of(&self, conversation: ConversationId) -> Result<Group, Error> {
        let store = &self.open_ref()?.store;
        let row = Zeroizing::new(store.get(GROUP, &conversation.0)?.ok_or(Error::NotFound)?);
        let (group_id, stored) = row.split_at_checked(33).ok_or(Error::Integrity)?;
        let group_id: [u8; 32] = group_id
            .get(..32)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let seed_row = store.row_id(TableId::LOCAL_IDENTITY, &group_id);
        let seed = Zeroizing::new(
            store
                .get(TableId::LOCAL_IDENTITY, &seed_row)?
                .ok_or(Error::Integrity)?,
        );
        let seed = secret_of(&seed)?;

        // GRP-372: the seed before a re-key, while the group reads with it.
        let previous_row = store.row_id(TableId::LOCAL_IDENTITY, &previous_seed_key(&group_id));
        let previous = store
            .get(TableId::LOCAL_IDENTITY, &previous_row)?
            .map(Zeroizing::new)
            .map(|bytes| secret_of(&bytes))
            .transpose()?;
        Group::restore_with_previous(stored, &seed, previous.as_ref()).map_err(|_| Error::Integrity)
    }

    /// Moves the member to new keys in each group of the user, after a
    /// device of the set was removed (Part 11 §11.12, `GRP-345`,
    /// `GRP-365`). The record goes out under the index that stands, and the
    /// member then takes its new index. A group that sends nothing takes no
    /// re-key. A group that fails stops no other group: each one holds keys
    /// that the removed device held, and the answer gives the first fault.
    pub fn rekey_groups<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut fault = None;
        for conversation in self.group_conversations()? {
            if let Err(error) = self.rekey_group(conversation, now_ms, rng) {
                fault.get_or_insert(error);
            }
        }

        fault.map_or(Ok(()), Err)
    }

    /// Moves the member to new keys in one group. A group that no longer
    /// holds the member takes no re-key, and a closed group takes it when it
    /// opens (`GRP-446`). A rate of the
    /// roster chain can hold a re-key back (`GRP-076`). A re-key can also
    /// wait for the index of the group after a snapshot (`GRP-329`). Either
    /// one gives `Busy`, and [`Client::expire_group_holds`] tries it again.
    /// Until it goes, the device that left the set holds keys of the group.
    fn rekey_group<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let group = self.group_of(conversation)?;
        if !group
            .roster()
            .member(group.own_index())
            .is_some_and(|member| member.active)
        {
            return Ok(());
        }

        // GRP-446: a closed group can open again, and the device that left
        // the set still holds keys of it.
        if self.group_closed(conversation)? {
            if !self.rekey_waits(conversation)? {
                self.put_clock(conversation, rekey_key(conversation), now_ms / 1_000, rng)?;
            }
            return Ok(());
        }

        let fresh = umbra_core::group::join::JoinKeys::make(rng).map_err(|_| Error::Malformed)?;
        let object = match group.rekey_object(&fresh, rng) {
            Ok(object) => object,
            Err(_) if group.roster().index_is_open() => {
                self.put_clock(conversation, rekey_key(conversation), now_ms / 1_000, rng)?;
                return Err(Error::Busy);
            }
            Err(_) => return Err(Error::Malformed),
        };
        drop(group);
        let change = OwnChange::Rekey(&fresh.seed);
        let sealed = match self.seal_own_object(conversation, &object, change, now_ms, rng) {
            Err(Error::Busy) => {
                self.put_clock(conversation, rekey_key(conversation), now_ms / 1_000, rng)?;
                return Err(Error::Busy);
            }
            other => other?,
        };

        if self.rekey_waits(conversation)? {
            self.put_clock(conversation, rekey_key(conversation), 0, rng)?;
        }

        // A device that sealed no record moves to the new keys alone.
        let group_id = match sealed {
            Some(sealed) => *sealed.group.group_id(),
            None => {
                let mut group = self.group_of(conversation)?;
                group
                    .adopt_rekey(&object, &fresh.seed, now_ms / 1_000)
                    .map_err(|_| Error::Malformed)?;
                self.store_rekeyed(conversation, &group, &object, &fresh.seed, rng)?;
                *group.group_id()
            }
        };

        // DEV-300: each other device of the set moves with this one.
        self.publish_group_rekey(&group_id, &fresh.seed, &object, rng)
    }

    /// Whether a re-key of this member in a group waits for another try.
    fn rekey_waits(&self, conversation: ConversationId) -> Result<bool, Error> {
        Ok(self
            .clock(&rekey_key(conversation))?
            .is_some_and(|at| at != 0))
    }

    /// Posts again a roster object of this device that an epoch of another
    /// member displaced under the order of `GRP-117` (`GRP-119`), against the
    /// new head. An object whose change the roster holds already goes no
    /// more. An add goes back to its joiner, and the admin admits it again.
    fn repost_displaced<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        displaced: [u8; 32],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? {
            return Ok(());
        }

        let row = self.open_ref()?.store.row_id(OWN_EPOCH, &conversation.0);
        let Some(object) = self.open_ref()?.store.get(OWN_EPOCH, &row)? else {
            return self.drop_displaced_mark(conversation, &displaced);
        };

        let control = GroupControl::parse(&object)?;
        if control.epoch_hash() != displaced {
            return self.drop_displaced_mark(conversation, &displaced);
        }

        // GRP-434: a closed group takes no record, thus the object waits
        // for the sweep after the group opens.
        if self.group_closed(conversation)? {
            let open = self.open_mut()?;
            let mark = open.store.row_id(OWN_EPOCH, &displaced_key(conversation));
            let mut batch = open.store.begin();
            batch.put(OWN_EPOCH, mark, Some(conversation.0), &displaced, rng)?;
            return Ok(batch.commit()?);
        }

        // The post of the new object writes this row, thus the row goes
        // first. The object moves into the mark in that batch. A run that
        // ends before the new object then loses no act (`GRP-119`): the
        // sweep puts the object back and posts it again.
        let moved = Zeroizing::new([displaced.as_slice(), object.as_slice()].concat());
        let open = self.open_mut()?;
        let mark = open.store.row_id(OWN_EPOCH, &displaced_key(conversation));
        let mut batch = open.store.begin();
        batch.delete(OWN_EPOCH, row);
        batch.put(OWN_EPOCH, mark, Some(conversation.0), &moved, rng)?;
        batch.commit()?;

        match self.repost_object(conversation, &control, now_ms, rng) {
            // GRP-076: the rate of the chain bars the object now, or the
            // group closed in the meantime. The object waits for the sweep.
            Err(Error::Busy | Error::Closed) if control.control_type != ControlType::Rekey => {
                self.keep_displaced(conversation, row, &object, &displaced, rng)
            }
            // A fault of the store leaves the mark, and the sweep tries the
            // object again.
            Err(error @ (Error::Storage | Error::Locked)) => Err(error),
            other => {
                self.drop_displaced_mark(conversation, &displaced)?;
                other
            }
        }
    }

    /// Ends the mark of a displaced roster object, when the mark names
    /// `displaced`. A mark of another object stays for its own repost.
    fn drop_displaced_mark(
        &mut self,
        conversation: ConversationId,
        displaced: &[u8; 32],
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let mark = open.store.row_id(OWN_EPOCH, &displaced_key(conversation));
        let names_it = open
            .store
            .get(OWN_EPOCH, &mark)?
            .is_some_and(|held| held.starts_with(displaced));
        if !names_it {
            return Ok(());
        }

        let mut batch = open.store.begin();
        batch.delete(OWN_EPOCH, mark);

        Ok(batch.commit()?)
    }

    /// Puts a displaced roster object back with its mark, thus the sweep
    /// posts it again (`GRP-119`). A newer object of this device in the row
    /// stays, and the displaced one goes.
    fn keep_displaced<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        row: RowId,
        object: &[u8],
        displaced: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        if open.store.get(OWN_EPOCH, &row)?.is_some() {
            return Ok(());
        }

        let mark = open.store.row_id(OWN_EPOCH, &displaced_key(conversation));
        let mut batch = open.store.begin();
        batch.put(OWN_EPOCH, row, Some(conversation.0), object, rng)?;
        batch.put(OWN_EPOCH, mark, Some(conversation.0), displaced, rng)?;

        Ok(batch.commit()?)
    }

    /// Builds the act of a displaced roster object again against the head
    /// that stands, and posts it.
    fn repost_object<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        control: &GroupControl<'_>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let group = self.group_of(conversation)?;
        match control.control_type {
            ControlType::Rekey => {
                drop(group);
                match self.rekey_group(conversation, now_ms, rng) {
                    // The sweep tries a re-key that waits again.
                    Err(Error::Busy) => Ok(()),
                    other => other,
                }
            }
            ControlType::PlainEpoch => match PlainEpoch::parse(control.payload)?.op {
                PlainOp::Remove { index } => {
                    // A re-key in the epoch that won moved the member to a
                    // new index, and the act follows the member.
                    let index = group.roster().successor_of(index).unwrap_or(index);
                    let active = group.roster().member(index).is_some_and(|m| m.active);
                    drop(group);
                    if active {
                        self.remove_from_group(conversation, index, now_ms, rng)?;
                    }

                    Ok(())
                }
                PlainOp::SelfRemoval => {
                    let active = group.own_role().is_some();
                    drop(group);
                    if active {
                        self.leave_group(conversation, now_ms, rng)?;
                    }

                    Ok(())
                }
                PlainOp::Add { index, keys } => {
                    let group_id = *group.group_id();
                    let held = group
                        .roster()
                        .active()
                        .any(|member| member.roster_pk_hash == keys.roster_pk_hash);
                    drop(group);
                    if held {
                        return Ok(());
                    }

                    let join = JoinRecord {
                        group_id,
                        keys: keys.clone(),
                    };
                    self.ask_again(conversation, &group_id, index, &join, rng)
                }
            },
            ControlType::GrantingEpoch => {
                let grant = GrantingEpoch::parse(control.payload)?;

                // The grant follows a member that a re-key moved.
                let grantee = group
                    .roster()
                    .successor_of(grant.grantee_index)
                    .unwrap_or(grant.grantee_index);
                let stands = group
                    .roster()
                    .member(grantee)
                    .is_some_and(|member| member.active && member.role != grant.role);
                drop(group);
                if stands {
                    self.set_group_role(conversation, grantee, grant.role, now_ms, rng)?;
                }

                Ok(())
            }
            // GRP-119: a moderation epoch that the order did not select goes
            // again, with each of its acts, while this member holds a role
            // that moderates.
            ControlType::ModerationEpoch => {
                let epoch = umbra_wire::group::control::ModerationEpoch::parse(control.payload)?;
                let acts: Vec<(u8, [u8; 16])> = epoch
                    .actions
                    .iter()
                    .map(|act| (act.action, act.target))
                    .collect();
                let Ok(object) = group.moderate(&acts, rng) else {
                    return Ok(());
                };

                drop(group);
                self.post_own_object(conversation, &object, now_ms, rng)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Posts again a roster object of this device that an epoch displaced
    /// while the group was closed, after the group opened (`GRP-434`). The
    /// sweep calls it, thus no caller holds a copy of the group that the
    /// post makes stale.
    fn repost_marked<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mark = self
            .open_ref()?
            .store
            .row_id(OWN_EPOCH, &displaced_key(conversation));
        let Some(held) = self.open_ref()?.store.get(OWN_EPOCH, &mark)? else {
            return Ok(());
        };
        if self.group_closed(conversation)? {
            return Ok(());
        }

        // The mark stays until the repost ends it, thus a run that ends
        // here loses no act. A mark that names no object goes.
        let Some((displaced, object)) = held.split_first_chunk::<32>() else {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            batch.delete(OWN_EPOCH, mark);
            return Ok(batch.commit()?);
        };

        // A run that ended in the middle of a repost left the object in
        // the mark, and the object goes back to its row first.
        if !object.is_empty() {
            let row = self.open_ref()?.store.row_id(OWN_EPOCH, &conversation.0);
            self.keep_displaced(conversation, row, object, displaced, rng)?;
        }

        self.repost_displaced(conversation, *displaced, now_ms, rng)
    }

    /// Puts a joiner whose add another epoch displaced back into the list
    /// of joiners, thus the admin adds it again under a new index and sends
    /// the admit of that add (§11.9.1).
    fn ask_again<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group_id: &[u8; 32],
        index: u16,
        join: &JoinRecord<'_>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut found = None;
        for row in self.join_rows()? {
            // GRP-420: an add whose admit went out finds its joiner too.
            let (from, held, added) = match self.join_entry(&row)? {
                Some(JoinEntry::Added {
                    from,
                    group_id,
                    index,
                    ..
                }) => (from, group_id, index),
                Some(JoinEntry::Sent {
                    from,
                    group_id,
                    index,
                    ..
                }) => (from, group_id, index),
                _ => continue,
            };
            if held == *group_id && added == index {
                found = Some((row, from));
            }
        }

        let Some((row, from)) = found else {
            return Ok(());
        };

        let mut payload = vec![0u8; 1_400];
        let used = join.encode(&mut payload)?;
        payload.truncate(used);
        let mut entry = vec![ASKED];
        entry.extend_from_slice(&from.0);
        entry.extend_from_slice(group_id);
        entry.extend_from_slice(&payload);
        let open = self.open_mut()?;
        let member = open
            .store
            .row_id(GROUP_MEMBER, &Self::member_key(conversation, index));
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(from.0), &entry, rng)?;
        batch.delete(GROUP_MEMBER, member);
        batch.commit()?;
        self.events.push_back(Event::GroupJoiner { from });

        Ok(())
    }

    /// Keeps a group after a re-key of the member: the new row, the new
    /// seed, and the seed before it for the grace of `GRP-372`. The record
    /// of the re-key of a role holder goes on the authority path
    /// (`GRP-427`).
    pub(super) fn store_rekeyed<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        object: &[u8],
        seed: &Secret<32>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let writes = self.rekey_writes(conversation, group, object, seed)?;
        self.commit_writes(writes, rng)
    }

    /// The rows that [`Client::store_rekeyed`] writes.
    fn rekey_writes(
        &self,
        conversation: ConversationId,
        group: &Group,
        object: &[u8],
        seed: &Secret<32>,
    ) -> Result<Vec<RowWrite>, Error> {
        let group_id = *group.group_id();
        let row = Self::group_row(group, self.group_state(conversation)?)?;
        // The record goes in the batch of the new keys, thus no crash
        // leaves the role with no path.
        let path_row = if group.own_role().is_some_and(|role| role >= Role::Moderator) {
            Some(self.path_row(conversation, object)?)
        } else {
            None
        };
        let store = &self.open_ref()?.store;
        let seed_row = store.row_id(TableId::LOCAL_IDENTITY, &group_id);
        let previous_row = store.row_id(TableId::LOCAL_IDENTITY, &previous_seed_key(&group_id));
        let old = Zeroizing::new(
            store
                .get(TableId::LOCAL_IDENTITY, &seed_row)?
                .ok_or(Error::Integrity)?,
        );

        let mut writes = vec![
            RowWrite::Put(TableId::LOCAL_IDENTITY, previous_row, None, old),
            RowWrite::Put(
                TableId::LOCAL_IDENTITY,
                seed_row,
                None,
                Zeroizing::new(seed.expose().to_vec()),
            ),
            RowWrite::Put(GROUP, conversation.0, None, row),
        ];
        if let Some(path_row) = path_row {
            writes.push(RowWrite::Put(
                GROUP_GRANTS,
                path_row,
                Some(conversation.0),
                Zeroizing::new(object.to_vec()),
            ));
        }

        Ok(writes)
    }

    /// The row of a group: its identifier, thus the row names the seed
    /// that opens it (`IMP-121`), a byte of the state that the group has
    /// at this device, and then its stored form.
    fn group_row(group: &Group, state: u8) -> Result<Zeroizing<Vec<u8>>, Error> {
        let stored = group.export().map_err(|_| Error::Malformed)?;
        let mut row = Zeroizing::new(Vec::with_capacity(stored.len().saturating_add(33)));
        row.extend_from_slice(group.group_id());
        row.push(state);
        row.extend_from_slice(&stored);

        Ok(row)
    }

    /// Whether each replica of a group refused its queue (`GRP-210`).
    /// A lapsed group sends nothing either.
    pub fn group_closed(&self, conversation: ConversationId) -> Result<bool, Error> {
        Ok(self.group_state(conversation)? != OPEN)
    }

    /// Whether this device lacks the current epoch of a group and no
    /// member can supply it, thus it needs a new invitation (`GRP-297`).
    pub fn group_lapsed(&self, conversation: ConversationId) -> Result<bool, Error> {
        Ok(self.group_state(conversation)? == LAPSED)
    }

    fn group_state(&self, conversation: ConversationId) -> Result<u8, Error> {
        let store = &self.open_ref()?.store;
        let row = Zeroizing::new(store.get(GROUP, &conversation.0)?.ok_or(Error::NotFound)?);
        Ok(row.get(32).copied().unwrap_or(OPEN))
    }

    /// Marks a group closed. Each record of it stays in the store, and
    /// this device sends nothing more to its queues.
    pub fn close_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.group_closed(conversation)? {
            return Ok(());
        }

        let group = self.group_of(conversation)?;

        // GRP-297: a replica refuses a member that lacks the epoch, as it
        // refuses a queue that is gone. Then the membership lapsed, and the
        // group did not close.
        let state = if group.lacks_epoch().is_some() {
            LAPSED
        } else {
            CLOSED
        };
        let row = Self::group_row(&group, state)?;

        // GRP-363: each replica refused the pair of the epoch that this
        // device holds, although this device knew of a `GKEY` of it there.
        // A `GKEY` of an older epoch can have moved a replica back, and a
        // replica in that state refuses as one with no queue does. The
        // mark of that `GKEY` goes, thus it goes again after the next
        // backlog, and a replica that still holds the queue takes it.
        // A row that does not parse stops no close. It stays as it is,
        // because a default over it would drop the replaced credentials
        // (GRP-401).
        if state == CLOSED && group.owner(0).is_some() {
            match self.gkey_row(conversation) {
                Ok(mut held) => {
                    if held.taken.iter().any(Option::is_some) {
                        held.taken = [None; GROUP_REPLICAS];
                        self.put_gkey_row(conversation, &held, rng)?;
                    }
                }
                Err(Error::Integrity) => self.note_integrity_fault(),
                Err(error) => return Err(error),
            }
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP, conversation.0, None, &row, rng)?;
        batch.commit()?;

        // Each record that waited for a queue that is gone leaves the
        // work list, and a record that went waits for no answer. The store
        // keeps the message, and the user sees that it did not go: a
        // message that no replica took fails. A kept record with no message
        // goes when the group opens (`GRP-436`), and not before.
        let mut rows = BTreeSet::new();
        let mut messages: Vec<MsgRef> = self
            .groups
            .posts
            .iter()
            .filter(|post| post.conversation == conversation)
            .filter_map(|post| post.message)
            .collect();
        for (row, plain) in self
            .open_ref()?
            .store
            .list(GROUP_UNSENT, Some(&conversation.0))?
        {
            let plain = Zeroizing::new(plain);
            rows.insert(row);
            if let Some((_, post, _)) = read_unsent(&plain, row) {
                messages.extend(post.message);
            }
        }

        let mut waited = BTreeSet::new();
        for message in messages {
            if self.open_ref()?.store.get(OUTBOX, &message.0)?.is_some() {
                waited.insert(message);
            }
        }

        self.groups
            .posts
            .retain(|post| post.conversation != conversation);
        self.groups.resent.retain(|(row, _), _| !rows.contains(row));
        for message in waited {
            self.fail(&message, crate::FailureCause::Refused, rng)?;
        }

        Ok(())
    }

    /// Shows a group as open again. The epoch that a lapsed member lacked
    /// arrived (`GRP-405`), or a replica of a group that this device showed
    /// as closed answered (`GRP-210`).
    fn reopen_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let row = Self::group_row(&self.group_of(conversation)?, OPEN)?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP, conversation.0, None, &row, rng)?;
        batch.commit()?;
        self.groups.key_requests.remove(&conversation);
        self.requeue_kept_posts(conversation)?;
        self.events.push_back(Event::Conversations);

        Ok(())
    }

    /// Puts each kept record of a group with no message back into the work
    /// list, after the group opened again (`GRP-436`). Each one holds a
    /// roster object or a key that this device applied already. A message
    /// failed at the close, and the user sends it again.
    fn requeue_kept_posts(&mut self, conversation: ConversationId) -> Result<(), Error> {
        let queued: BTreeSet<[u8; 16]> = self
            .groups
            .posts
            .iter()
            .filter_map(|post| post.unsent)
            .collect();

        // A replica refuses a record under a credential that the group no
        // longer holds, and refusals at each replica close the group again.
        // Such a record never goes, thus it leaves the store.
        let group = self.group_of(conversation)?;
        let held: Vec<Secret<32>> = [group.credentials(), group.previous_credentials()]
            .into_iter()
            .flatten()
            .map(|credentials| credentials.write_secret())
            .collect();

        let now = crate::clock::unix_now();
        let mut kept = Vec::new();
        let mut stale = Vec::new();
        let store = &self.open_ref()?.store;
        for (row, plain) in store.list(GROUP_UNSENT, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);
            let Some((order, mut post, mut arq)) = read_unsent(&plain, row) else {
                continue;
            };
            if post.message.is_some() || queued.contains(&row) {
                continue;
            }
            if !held
                .iter()
                .any(|secret| secret.expose() == post.write.expose())
            {
                if !held.is_empty() {
                    stale.push(row);
                }
                continue;
            }

            // NET-271: the ARQ of each replica binds this record too.
            for replica in &mut arq {
                replica.check(now);
            }
            post.pending = [
                arq[0].state == REPLICA_PENDING,
                arq[1].state == REPLICA_PENDING,
            ];
            if post.pending.contains(&true) {
                kept.push((order, post));
            }
        }

        if !stale.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in stale {
                batch.delete(GROUP_UNSENT, row);
            }
            batch.commit()?;
        }

        kept.sort_by_key(|(order, _)| *order);
        for (_, post) in kept {
            // The next send sets the time of each replica again.
            if let Some(row) = post.unsent {
                for which in 0..GROUP_REPLICAS {
                    self.groups.resent.remove(&(row, which));
                }
            }

            self.groups.posts.push_back(post);
        }

        Ok(())
    }

    /// Writes a group back after a change of it.
    pub fn save_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        rng: &mut R,
    ) -> Result<(), Error> {
        let writes = self.group_writes(conversation, group)?;
        self.commit_writes(writes, rng)
    }

    /// The rows that [`Client::save_group`] writes.
    fn group_writes(
        &self,
        conversation: ConversationId,
        group: &Group,
    ) -> Result<Vec<RowWrite>, Error> {
        // A fault or a missing row ends the write. The default would open a
        // closed group again.
        let state = self.group_state(conversation)?;
        let row = Self::group_row(group, state)?;
        let store = &self.open_ref()?.store;
        let group_id = group.group_id();
        let previous_row = store.row_id(TableId::LOCAL_IDENTITY, &previous_seed_key(group_id));
        let previous = if group.has_previous() {
            None
        } else {
            store
                .get(TableId::LOCAL_IDENTITY, &previous_row)?
                .map(Zeroizing::new)
        };

        // The member reads with the keys before its re-key again: a rival
        // took its place (GRP-369), or an epoch of another member came first
        // (GRP-117). The seed before is the seed of the group again, and
        // after a rival the seed of the re-key waits for the pairwise channel
        // (GRP-370). Otherwise a slot for the new index ended the seed
        // before (GRP-372).
        let seed_row = store.row_id(TableId::LOCAL_IDENTITY, group_id);
        let lost_row = store.row_id(TableId::LOCAL_IDENTITY, &lost_seed_key(group_id));
        let went_back = previous
            .as_ref()
            .is_some_and(|seed| secret_of(seed).is_ok_and(|seed| group.reads_with(&seed)));
        let fresh = if went_back && group.lost_rekey() {
            Some(Zeroizing::new(
                store
                    .get(TableId::LOCAL_IDENTITY, &seed_row)?
                    .ok_or(Error::Integrity)?,
            ))
        } else {
            None
        };
        let mut writes = vec![RowWrite::Put(GROUP, conversation.0, None, row)];
        if let Some(previous) = previous {
            writes.push(RowWrite::Delete(TableId::LOCAL_IDENTITY, previous_row));
            if went_back {
                writes.push(RowWrite::Put(
                    TableId::LOCAL_IDENTITY,
                    seed_row,
                    None,
                    previous,
                ));
            }
            if let Some(fresh) = fresh {
                writes.push(RowWrite::Put(
                    TableId::LOCAL_IDENTITY,
                    lost_row,
                    None,
                    fresh,
                ));
            }
        }

        Ok(writes)
    }

    /// Puts each change of a row in one store batch.
    fn commit_writes<R: CryptoRng + ?Sized>(
        &mut self,
        writes: Vec<RowWrite>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for write in writes {
            match write {
                RowWrite::Put(table, row, owner, value) => {
                    batch.put(table, row, owner, &value, rng)?;
                }
                RowWrite::Delete(table, row) => batch.delete(table, row),
            }
        }

        Ok(batch.commit()?)
    }

    /// What a view shows of a group.
    pub fn group_info(&self, conversation: ConversationId) -> Result<GroupInfo, Error> {
        let group = self.group_of(conversation)?;
        let store = &self.open_ref()?.store;
        let is_ready = store.list(GROUP_QUEUE, Some(&conversation.0))?.is_empty();
        Ok(GroupInfo {
            conversation,
            group_id: *group.group_id(),
            own_index: group.own_index(),
            members: u32::try_from(group.roster().active_count()).unwrap_or(u32::MAX),
            epoch: group.epoch(),
            is_ready,
            is_closed: self.group_closed(conversation)?,
            is_lapsed: self.group_lapsed(conversation)?,
            is_member: group
                .roster()
                .member(group.own_index())
                .is_some_and(|member| member.active),
            is_unreachable: group.replicas().is_some_and(|held| held.unreachable()),
            is_clock_suspect: group.holds_clock_suspect(crate::clock::unix_now()),
        })
    }

    /// A record of the group queue `group_queue_id` arrived, thus its
    /// replica answers (`GRP-200`).
    pub fn group_queue_reached<R: CryptoRng + ?Sized>(
        &mut self,
        group_queue_id: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some((conversation, group)) = self.group_of_queue(group_queue_id)? else {
            return Ok(());
        };

        let relay = group.replicas().and_then(|replicas| {
            (0..GROUP_REPLICAS)
                .filter_map(|index| replicas.reference(index))
                .find(|held| held.group_queue_id == *group_queue_id)
                .map(|held| held.relay_id)
        });
        match relay {
            Some(relay) => self.group_replica_reached(conversation, &relay, true, rng),
            None => Ok(()),
        }
    }

    /// A session to the replica of `relay` answered, or none could reach
    /// it. The line of `GRP-199` shows while no replica answers, and it
    /// ends at the first answer (`GRP-200`).
    pub fn group_replica_reached<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        relay: &[u8; 32],
        reached: bool,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut group = self.group_of(conversation)?;
        let Some(replicas) = group.replicas_mut() else {
            return Ok(());
        };

        let Some(which) = (0..GROUP_REPLICAS).find(|index| {
            replicas
                .reference(*index)
                .is_some_and(|held| held.relay_id == *relay)
        }) else {
            return Ok(());
        };
        if reached {
            // GRP-396: the replica of this session answered.
            if let Some(watch) = self.groups.watch.get_mut(&conversation) {
                watch.answered |= watch.which == which;
            }

            // GRP-210: a replica that answers under the credentials of this
            // device holds the group queue. Thus the group is not gone, and
            // a group that this device showed as closed opens again.
            if self.group_state(conversation)? == CLOSED {
                self.reopen_group(conversation, rng)?;
            }
        }

        let Some(replicas) = group.replicas_mut() else {
            return Ok(());
        };
        if replicas.is_reachable(which) == reached {
            return Ok(());
        }

        let before = replicas.unreachable();
        replicas.set_reachable(which, reached);
        let moved = replicas.unreachable() != before;
        self.save_group(conversation, &group, rng)?;
        if moved {
            self.events.push_back(super::Event::Conversations);
        }

        Ok(())
    }

    /// The next `GNEW` that waits for the run of the group queues.
    pub fn take_group_creation(&mut self) -> Option<GroupQueueJob> {
        self.groups.creations.pop_front()
    }

    /// A relay named the group queue of one replica. The group is ready
    /// when the second one answered.
    pub fn group_queue_made<R: CryptoRng + ?Sized>(
        &mut self,
        group_id: &[u8; 32],
        replica: u8,
        relay: [u8; 32],
        group_queue_id: [u8; 32],
        rng: &mut R,
    ) -> Result<bool, Error> {
        let conversation = self.conversation_of_group(group_id)?;
        let row = {
            let store = &self.open_ref()?.store;
            store.row_id(GROUP_QUEUE, &[&group_id[..], &[replica]].concat())
        };
        self.put_made_queue(conversation, row, replica, relay, group_queue_id, rng)
    }

    fn put_made_queue<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        row: RowId,
        replica: u8,
        relay: [u8; 32],
        group_queue_id: [u8; 32],
        rng: &mut R,
    ) -> Result<bool, Error> {
        // A relay that names the queue of another group of this device
        // would take the records of that group to this one.
        if self.queue_held_elsewhere(conversation, &[group_queue_id])? {
            return Err(Error::Malformed);
        }

        // The made queue holds its relay and its identifier until the
        // second one arrives, and then the group row holds both.
        let open = self.open_mut()?;
        let mut plain = queue_row(&[0; 32], replica, &relay);
        plain.extend_from_slice(&group_queue_id);
        let mut batch = open.store.begin();
        batch.put(GROUP_QUEUE, row, Some(conversation.0), &plain, rng)?;
        batch.commit()?;

        if !self.complete_made_group(conversation, rng)? {
            return Ok(false);
        }

        // Each record that waited for the second queue goes now.
        self.requeue_group_posts(rng)?;

        // DEV-298: the group is whole, and it goes to the other devices.
        self.group_state_due(conversation, rng)?;

        Ok(true)
    }

    /// Gives a group its two replicas when each of its queues is made. The
    /// group row and the end of the made rows are one batch, thus no stop
    /// leaves a group with made queues and no replicas. The result is
    /// whether the group took its replicas.
    fn complete_made_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let mut made = Vec::new();
        for (row, plain) in store.list(GROUP_QUEUE, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);
            if plain.len() != QUEUE_ROW_LEN.saturating_add(32) {
                return Ok(false);
            }

            let (head, id) = plain.split_at(QUEUE_ROW_LEN);
            let (_, replica, relay) = read_queue_row(head)?;
            let id: [u8; 32] = id.try_into().map_err(|_| Error::Integrity)?;
            made.push((row, replica, relay, id));
        }

        if made.len() != GROUP_REPLICAS {
            return Ok(false);
        }

        made.sort_by_key(|(_, replica, _, _)| *replica);
        let refs = [
            ReplicaRef {
                relay_id: made.first().ok_or(Error::Integrity)?.2,
                group_queue_id: made.first().ok_or(Error::Integrity)?.3,
                seq_of_add: 0,
            },
            ReplicaRef {
                relay_id: made.get(1).ok_or(Error::Integrity)?.2,
                group_queue_id: made.get(1).ok_or(Error::Integrity)?.3,
                seq_of_add: 0,
            },
        ];
        let mut group = self.group_of(conversation)?;
        group.set_replicas(refs);
        let mut writes = self.group_writes(conversation, &group)?;
        for (row, _, _, _) in made {
            writes.push(RowWrite::Delete(GROUP_QUEUE, row));
        }
        self.commit_writes(writes, rng)?;

        Ok(true)
    }

    /// Completes each group whose two queues an earlier run made and that
    /// took no replicas, because that run ended between the two.
    fn complete_made_groups<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        // A made row names no group, and its owner is the conversation.
        let mut made = BTreeSet::new();
        for (_, owner, plain) in self.open_ref()?.store.list_owned(GROUP_QUEUE)? {
            let plain = Zeroizing::new(plain);
            if plain.len() != QUEUE_ROW_LEN.saturating_add(32) {
                continue;
            }
            if let Some(owner) = owner {
                made.insert(ConversationId(owner));
            }
        }

        for conversation in made {
            let completed = self
                .complete_made_group(conversation, rng)
                .and_then(|is_whole| match is_whole {
                    true => self.group_state_due(conversation, rng),
                    false => Ok(()),
                });
            match completed {
                Ok(()) => {}
                // One group whose rows do not read stops no other group.
                Err(Error::Integrity | Error::Malformed | Error::NotFound) => {
                    self.note_integrity_fault();
                }
                Err(fault) => return Err(fault),
            }
        }

        Ok(())
    }

    /// Sends one `GroupControl` on the pairwise channel of a contact. The
    /// record is no message of that conversation.
    fn send_pairwise_control<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        body: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.send_pairwise_app(conversation, AppKind::GroupControl, body, now_ms, rng)
    }

    /// Sends one `AppMessage` of `kind` that no view shows on a pairwise
    /// channel.
    pub(super) fn send_pairwise_app<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        kind: AppKind,
        body: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.is_group(conversation)? {
            return Err(Error::Malformed);
        }

        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let record = AppMessage {
            kind,
            msg_id,
            sent_at: now_ms,
            body,
        };
        let mut app = Zeroizing::new(vec![0u8; record.len()]);
        record.encode(&mut app)?;
        let open = self.open_mut()?;
        let reference = super::msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open.store.row_id(TableId::MESSAGE, &natural);
        let stored = stored_message(
            super::OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &app,
        );
        let mut batch = open.store.begin();
        batch.put(TableId::MESSAGE, row, Some(conversation.0), &stored, rng)?;
        batch.put(OUTBOX, row, None, &super::outbox_row(), rng)?;
        batch.commit()?;
        self.push_outgoing(MsgRef(row), conversation, app.to_vec());

        Ok(())
    }

    /// Step 1 of §11.9.1: an admin of `group` offers it to a contact. The
    /// offer carries the name, the roster key of this admin, and the
    /// roster key of the creator.
    pub fn offer_group<R: CryptoRng + ?Sized>(
        &mut self,
        group: ConversationId,
        to: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let mut held = self.group_of(group)?;
        let own = held
            .roster()
            .member(held.own_index())
            .ok_or(Error::Integrity)?;
        if own.role < Role::Admin {
            return Err(Error::Malformed);
        }

        // A member that joined and became an admin holds the hash of its key
        // in the roster alone.
        let admin_roster_pk = held.own_roster_pk();
        let creator_roster_pk = self.creator_roster_pk(group, &mut held)?;
        let (_, name) = self.conversation_meta(group)?;
        let invitation = GroupInvitation {
            group_id: *held.group_id(),
            stage: InvitationStage::Offer {
                name: &name,
                admin_roster_pk: &admin_roster_pk,
                creator_roster_pk: &creator_roster_pk,
            },
        };
        let mut payload = vec![0u8; 4_096];
        let used = invitation.encode(&mut payload)?;
        payload.truncate(used);
        let control = GroupControl {
            control_type: ControlType::Invitation,
            payload: &payload,
        };
        let mut body = vec![0u8; payload.len().saturating_add(8)];
        let used = control.encode(&mut body)?;
        body.truncate(used);
        self.send_pairwise_control(to, &body, now_ms, rng)
    }

    /// Step 2 of §11.9.1: the user accepted an offer, thus this device
    /// makes `GroupRosterSeed_g` and sends its `JoinRecord` (`GRP-309`).
    pub fn accept_group_offer<R: CryptoRng + ?Sized>(
        &mut self,
        offer: &GroupOffer,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        // GRP-153: this device refuses an offer to a group that it is a
        // member of. A membership that ended takes a new invitation (Part
        // 11 §11.12, `GRP-297`, `GRP-374`).
        let conversation = self.conversation_of_group(&offer.group_id)?;
        if self.holds_membership(conversation)? {
            return Err(Error::Malformed);
        }

        let row = self.join_row(offer.from, &offer.group_id)?;
        let held = self.join_entry(&row)?.ok_or(Error::NotFound)?;
        let JoinEntry::Offer {
            creator_roster_pk,
            name,
            ..
        } = held
        else {
            return Err(Error::Malformed);
        };

        // The row of a membership that ended still opens under its own
        // seed. Thus the seed of the new join waits beside it, under the
        // key of `GRP-370`, until the admit takes the place of the row.
        let seed_key = if self.is_group(conversation)? {
            lost_seed_key(&offer.group_id)
        } else {
            offer.group_id.to_vec()
        };

        // GRP-052: the seed comes from the device CSPRNG, and it stays in
        // the local identity table until the admit arrives. A join of this
        // group that waits already keeps its seed, thus the admit of each
        // contact that this device asked finds the same keys.
        let waiting = {
            let store = &self.open_ref()?.store;
            let seed_row = store.row_id(TableId::LOCAL_IDENTITY, &seed_key);
            store
                .get(TableId::LOCAL_IDENTITY, &seed_row)?
                .map(Zeroizing::new)
        };
        let seed = match waiting {
            Some(bytes) => secret_of(&bytes)?,
            None => {
                let mut seed = Secret::<32>::zeroed();
                rng.fill_bytes(seed.expose_mut());
                seed
            }
        };
        let keys = MemberKeys::from_seed(&seed);
        let kem_pk = keys.kem().public().to_bytes();
        let record = JoinRecord {
            group_id: offer.group_id,
            keys: umbra_wire::group::control::MemberKeys {
                pair_pk: keys.pair_public(),
                roster_pk_hash: sha3_256(&[&keys.roster().verifying_key().to_bytes()]),
                kem_pk: &kem_pk,
            },
        };
        let mut payload = vec![0u8; 1_400];
        let used = record.encode(&mut payload)?;
        payload.truncate(used);
        let control = GroupControl {
            control_type: ControlType::Join,
            payload: &payload,
        };
        let mut body = vec![0u8; payload.len().saturating_add(8)];
        let used = control.encode(&mut body)?;
        body.truncate(used);

        // The seed goes to the store before the join that names its keys.
        // A stop between the two leaves the offer, and a second accept
        // sends the same keys, thus the admit of the first join opens.
        let seed_row = self
            .open_ref()?
            .store
            .row_id(TableId::LOCAL_IDENTITY, &seed_key);
        self.commit_writes(
            vec![RowWrite::Put(
                TableId::LOCAL_IDENTITY,
                seed_row,
                None,
                Zeroizing::new(seed.expose().to_vec()),
            )],
            rng,
        )?;
        self.send_pairwise_control(offer.from, &body, now_ms, rng)?;

        let mut entry = vec![WAITING];
        entry.extend_from_slice(&offer.from.0);
        entry.extend_from_slice(&offer.group_id);
        entry.extend_from_slice(&creator_roster_pk);
        entry.extend_from_slice(name.as_bytes());
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(offer.from.0), &entry, rng)?;
        batch.commit()?;

        Ok(())
    }

    /// Whether this device is a member of a group that it holds, thus an
    /// invitation to that group is none (`GRP-153`). A membership that
    /// ended holds nothing. The member left or an admin removed it, a rival
    /// took its index (`GRP-374`), it lapsed (`GRP-297`), or each replica
    /// refused the group here (`GRP-210`). A new invitation then takes the
    /// place of the row, in the conversation that it held (Part 11 §11.12).
    pub(super) fn holds_membership(&self, conversation: ConversationId) -> Result<bool, Error> {
        if !self.is_group(conversation)? || self.group_state(conversation)? != OPEN {
            return Ok(false);
        }

        Ok(self.group_of(conversation)?.own_role().is_some())
    }

    /// Each row that belongs to one membership of a group and to no later
    /// one. The rows are the owner credentials and their admins, the
    /// grants, and the roster object with each record that waited. The
    /// clocks of the members and the epoch keys that waited are such rows
    /// too. The messages, the notes, the contacts behind the members, and
    /// the read time of `GRP-208` stay with the conversation.
    pub(super) fn membership_rows(
        &self,
        conversation: ConversationId,
    ) -> Result<Vec<(TableId, RowId)>, Error> {
        let store = &self.open_ref()?.store;
        let read = store.row_id(
            GROUP_PRESENCE,
            &[conversation.0.as_slice(), b"read"].concat(),
        );
        let mut rows = vec![
            (OWN_EPOCH, store.row_id(OWN_EPOCH, &conversation.0)),
            (
                OWN_EPOCH,
                store.row_id(OWN_EPOCH, &displaced_key(conversation)),
            ),
            (
                OWN_EPOCH,
                store.row_id(OWN_EPOCH, &upload_key(conversation)),
            ),
            (
                GROUP_OWNERS,
                store.row_id(GROUP_OWNERS, &Self::gkey_key(conversation)),
            ),
        ];
        for table in [
            GROUP_OWNERS,
            GROUP_GRANTS,
            GROUP_UNSENT,
            GROUP_PRESENCE,
            super::group_sync::EPOCH_HELD,
        ] {
            for (row, plain) in store.list(table, Some(&conversation.0))? {
                drop(Zeroizing::new(plain));
                if (table, row) != (GROUP_PRESENCE, read) {
                    rows.push((table, row));
                }
            }
        }

        Ok(rows)
    }

    /// Drops the work of one membership of a group that waits in the
    /// memory of this run.
    pub(super) fn forget_group_work(&mut self, conversation: ConversationId) {
        let groups = &mut self.groups;
        groups
            .posts
            .retain(|post| post.conversation != conversation);
        groups.backoff.remove(&conversation);
        groups
            .evictions
            .retain(|(held, _), _| *held != conversation);
        groups.owner_backoff.remove(&conversation);
        groups.key_requests.remove(&conversation);
        groups.key_carries.remove(&conversation);
        groups
            .key_answers
            .retain(|(held, _), _| *held != conversation);
        groups
            .key_answers_rate
            .retain(|(held, _), _| *held != conversation);
        groups
            .snapshot_askers
            .retain(|(held, _), _| *held != conversation);
        groups
            .snapshot_repairs
            .retain(|(held, _)| *held != conversation);
        groups
            .epoch_uploads
            .retain(|upload| upload.conversation != conversation);
        groups
            .epoch_chunks
            .retain(|(held, _)| *held != conversation);
        groups.clock_suspect.remove(&conversation);
        groups.picked.remove(&conversation);
        groups.watch.remove(&conversation);
        groups
            .gkey_sent
            .retain(|(held, _), _| *held != conversation);
        groups.repaired.remove(&conversation);
    }

    /// An admit of stage `0x02`. The joiner keeps it until it fetched the
    /// snapshot that it names (`GRP-313`).
    fn on_admit<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        invitation: &GroupInvitation<'_>,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let InvitationStage::Admit(_) = &invitation.stage else {
            return Ok(());
        };

        let row = self.join_row(from, &invitation.group_id)?;

        // An admit to a group that this device did not ask for is no admit.
        // GRP-421: a second admit of the admin of a join whose add is the
        // head takes the place of the group.
        let (creator_roster_pk, name, again) = match self.join_entry(&row)? {
            Some(JoinEntry::Waiting {
                creator_roster_pk,
                name,
            }) => (creator_roster_pk, name, false),
            Some(JoinEntry::Joined {
                creator_roster_pk,
                name,
                ..
            }) => (creator_roster_pk, name, true),
            _ => return Ok(()),
        };
        let mut entry = vec![if again { READMITTED } else { ADMITTED }];
        entry.extend_from_slice(&from.0);
        entry.extend_from_slice(&invitation.group_id);
        entry.extend_from_slice(&creator_roster_pk);
        let control = GroupControl {
            control_type: ControlType::Invitation,
            payload,
        };
        let mut admit = vec![0u8; payload.len().saturating_add(8)];
        let used = control.encode(&mut admit)?;
        entry.extend_from_slice(
            &u32::try_from(used)
                .map_err(|_| Error::Malformed)?
                .to_be_bytes(),
        );
        entry.extend_from_slice(admit.get(..used).ok_or(Error::Malformed)?);
        entry.extend_from_slice(name.as_bytes());
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(from.0), &entry, rng)?;
        batch.commit()?;
        self.events.push_back(Event::GroupAdmit { from });

        Ok(())
    }

    /// One `GroupControl` that a pairwise channel carried (`GRP-170`,
    /// `GRP-310`). An object that does not parse changes nothing.
    pub(super) fn on_pairwise_control<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        body: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Ok(control) = GroupControl::parse(body) else {
            return Ok(());
        };

        match control.control_type {
            ControlType::Invitation => {
                let Ok(invitation) = GroupInvitation::parse(control.payload) else {
                    return Ok(());
                };

                let InvitationStage::Offer {
                    name,
                    admin_roster_pk,
                    creator_roster_pk,
                } = invitation.stage
                else {
                    return self.on_admit(from, &invitation, control.payload, rng);
                };

                // GRP-153: an offer to a group that this device is a member
                // of is no offer. A membership that ended takes one (Part 11
                // §11.12).
                let conversation = self.conversation_of_group(&invitation.group_id)?;
                if self.holds_membership(conversation)? {
                    return Ok(());
                }

                // GRP-444: an offer for a group that this device held names
                // the creator of that group. Another key would put a group
                // of the sender in the place of the held one.
                if !self.is_same_creator(conversation, creator_roster_pk)? {
                    return Ok(());
                }

                let row = self.join_row(from, &invitation.group_id)?;

                // GRP-170: a join that runs keeps its row, thus a second
                // offer ends no wait for an admit. One contact holds no
                // more than `JOIN_ROWS_MAX` rows here.
                match self.join_entry(&row)? {
                    Some(JoinEntry::Waiting { .. } | JoinEntry::Admitted { .. }) => return Ok(()),
                    Some(_) => {}
                    None => {
                        let store = &self.open_ref()?.store;
                        if store.list(GROUP_JOIN, Some(&from.0))?.len() >= JOIN_ROWS_MAX {
                            return Ok(());
                        }
                    }
                }

                // The wire takes a longer name than `adopt_group`, which
                // counts bytes, thus the cut counts bytes too.
                let name = fit_group_name(name);
                let mut entry = vec![OFFERED];
                entry.extend_from_slice(&from.0);
                entry.extend_from_slice(&invitation.group_id);
                entry.extend_from_slice(creator_roster_pk);
                entry.extend_from_slice(name.as_bytes());
                let open = self.open_mut()?;

                // The admin that offers is the contact that sent the offer,
                // thus the group can name it once this device holds the
                // roster. The key of that admin stays with its own offer:
                // an offer of another contact names another admin.
                let admin_row = open
                    .store
                    .row_id(GROUP_MEMBER, &Self::offer_key(conversation, from));
                let mut batch = open.store.begin();
                batch.put(GROUP_JOIN, row, Some(from.0), &entry, rng)?;
                batch.put(
                    GROUP_MEMBER,
                    admin_row,
                    Some(conversation.0),
                    &sha3_256(&[admin_roster_pk]),
                    rng,
                )?;
                batch.commit()?;
                self.events.push_back(Event::GroupOffer { from });
                Ok(())
            }
            ControlType::Join => {
                let Ok(record) = JoinRecord::parse(control.payload) else {
                    return Ok(());
                };

                // A join record for a group that this device does not hold,
                // or holds below `admin`, names no group of any admin here
                // (`GRP-382`).
                let conversation = self.conversation_of_group(&record.group_id)?;
                if !self.holds_membership(conversation)? {
                    return Ok(());
                }

                let group = self.group_of(conversation)?;
                if group.own_role().is_none_or(|role| role < Role::Admin) {
                    return Ok(());
                }

                let row = self.join_row(from, &record.group_id)?;

                // GRP-306: an add that runs keeps its row, and the same
                // keys again add no second member. A contact that comes
                // back under new keys asks again.
                match self.join_entry(&row)? {
                    Some(JoinEntry::Added { .. }) => return Ok(()),
                    Some(JoinEntry::Sent { index, .. })
                        if group.roster().member(index).is_some_and(|member| {
                            member.active && member.pair_pk == record.keys.pair_pk
                        }) =>
                    {
                        return Ok(());
                    }
                    Some(_) => {}
                    None => {
                        let store = &self.open_ref()?.store;
                        if store.list(GROUP_JOIN, Some(&from.0))?.len() >= JOIN_ROWS_MAX {
                            return Ok(());
                        }
                    }
                }

                drop(group);
                let mut entry = vec![ASKED];
                entry.extend_from_slice(&from.0);
                entry.extend_from_slice(&record.group_id);
                entry.extend_from_slice(control.payload);
                let open = self.open_mut()?;
                let mut batch = open.store.begin();
                batch.put(GROUP_JOIN, row, Some(from.0), &entry, rng)?;
                batch.commit()?;
                self.events.push_back(Event::GroupJoiner { from });
                Ok(())
            }
            ControlType::Rekey => self.on_pairwise_rekey(from, control.payload, now_ms, rng),
            _ => Ok(()),
        }
    }

    /// A `RekeyRecord` on a pairwise channel from a member whose re-key a
    /// rival replaced (`GRP-370`). An admin verifies it under the roster
    /// key of the index that it names (`GRP-348`). The admin discards one
    /// whose index no rival re-key moved (`GRP-349`). The roster shows two
    /// re-keys of one index as a fork under that index (`GRP-072`). With no
    /// such fork the index that follows it holds the keys of the member
    /// itself. The admin first takes a role at `moderator` or above from
    /// the index that the rival holds now, which no plain epoch removes
    /// (`GRP-166`). The admin then removes that index with a rotation
    /// (`GRP-371`). The member waits as a joiner with its new keys, and the
    /// admin admits it as each joiner (§11.9.1).
    fn on_pairwise_rekey<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        payload: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? {
            return Ok(());
        }
        let Ok(record) = umbra_wire::group::control::RekeyRecord::parse(payload) else {
            return Ok(());
        };
        if !record.chain_is_zero() {
            return Ok(());
        }

        let group_id = record.chain.group_id;
        let conversation = self.conversation_of_group(&group_id)?;
        if !self.is_group(conversation)? || self.group_closed(conversation)? {
            return Ok(());
        }

        let group = self.group_of(conversation)?;
        if group.own_role().is_none_or(|role| role < Role::Admin) {
            return Ok(());
        }
        let Some(old) = group.roster().member(record.old_index) else {
            return Ok(());
        };
        // WIR-478, GRP-348: the key of the index before the re-key signs the
        // record, because the roster holds no key of the device that lost.
        // The rival holds that key too. The fork check below and the
        // admission of `GRP-413` thus decide, and the signature alone
        // admits nobody.
        if old.active || record.verify(&old.roster_pk_hash).is_err() {
            return Ok(());
        }

        // GRP-349: a record whose index no rival re-key moved is no record.
        let has_rival = group
            .roster()
            .forks()
            .iter()
            .any(|fork| fork.named == Some(record.old_index));
        let Some(rival) = group
            .roster()
            .successor_of(record.old_index)
            .filter(|_| has_rival)
        else {
            return Ok(());
        };
        let Some(held) = group.roster().member(rival) else {
            return Ok(());
        };

        // The keys of the record are the keys that lost. The member that
        // holds the index asks for nothing.
        if held.pair_pk == record.new_keys.pair_pk {
            return Ok(());
        }

        let (is_active, role) = (held.active, held.role);

        // GRP-306: an add that runs keeps its row, as for a join record. A
        // record that came again would end the kept snapshot of that add.
        let row = self.join_row(from, &group_id)?;
        match self.join_entry(&row)? {
            Some(JoinEntry::Added { .. }) => return Ok(()),
            Some(JoinEntry::Sent { index, .. })
                if group.roster().member(index).is_some_and(|member| {
                    member.active && member.pair_pk == record.new_keys.pair_pk
                }) =>
            {
                return Ok(());
            }
            Some(_) => {}
            None => {
                let store = &self.open_ref()?.store;
                if store.list(GROUP_JOIN, Some(&from.0))?.len() >= JOIN_ROWS_MAX {
                    return Ok(());
                }
            }
        }

        drop(group);
        let join = JoinRecord {
            group_id,
            keys: record.new_keys.clone(),
        };
        let mut join_payload = vec![0u8; 1_400];
        let used = join.encode(&mut join_payload)?;
        join_payload.truncate(used);
        let mut entry = vec![ASKED];
        entry.extend_from_slice(&from.0);
        entry.extend_from_slice(&group_id);
        entry.extend_from_slice(&join_payload);
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(from.0), &entry, rng)?;
        batch.commit()?;
        self.events.push_back(Event::GroupJoiner { from });
        if !is_active {
            return Ok(());
        }

        // GRP-351: no party uses the removed index again, and GRP-264
        // rotates with the removal. The joiner waits already, thus a
        // removal that the roster refuses loses no request. The floor of
        // `GRP-051` holds an owner, and the group then needs another owner
        // first (`GRP-184`). A closed group takes no removal (`GRP-434`).
        let removed = if role >= Role::Moderator {
            self.set_group_role(conversation, rival, Role::Member, now_ms, rng)
                .and_then(|()| self.remove_from_group(conversation, rival, now_ms, rng))
        } else {
            self.remove_from_group(conversation, rival, now_ms, rng)
        };
        match removed {
            Ok(()) | Err(Error::Malformed | Error::NotFound | Error::Busy | Error::Closed) => {
                Ok(())
            }
            Err(fault) => Err(fault),
        }
    }

    /// Whether the roster of a group takes a roster object of this member
    /// now. The object goes out before it applies here (`GRP-389`), thus
    /// one that the roster refuses must not go. Each member would discard
    /// it, and the act would end with a record that changes nothing.
    fn roster_takes(
        &self,
        conversation: ConversationId,
        object: &[u8],
        now_ms: u64,
    ) -> Result<bool, Error> {
        let mut scratch = self.group_of(conversation)?;
        let control = GroupControl::parse(object)?;
        let own = scratch.own_index();
        Ok(scratch.apply_control(&control, own, now_ms / 1_000).is_ok())
    }

    /// Asks an admin to add this member again, after a rival re-key took
    /// its index (`GRP-370`). The device that owns the channels sends the
    /// `RekeyRecord` with zero chain fields to the contact that brought the
    /// member in, else to another contact in the group, and it waits for
    /// the admit as a joiner. A member with no such contact needs a new
    /// invitation (`GRP-374`).
    pub(super) fn ask_to_return<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? {
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        if !group.lost_rekey() {
            return Ok(());
        }

        let group_id = *group.group_id();
        let Some(admin) = self.return_contact(conversation)? else {
            return Ok(());
        };

        let row = self.join_row(admin, &group_id)?;
        if self.join_pending(&row)? {
            return Ok(());
        }

        let creator_roster_pk = self.creator_roster_pk(conversation, &mut group)?;
        // GRP-411: the seed of the re-key that lost, or a fresh one when the
        // rival came first.
        let lost_row = self
            .open_ref()?
            .store
            .row_id(TableId::LOCAL_IDENTITY, &lost_seed_key(&group_id));
        let held = self
            .open_ref()?
            .store
            .get(TableId::LOCAL_IDENTITY, &lost_row)?
            .map(Zeroizing::new);
        let seed = match held {
            Some(bytes) => secret_of(&bytes)?,
            None => {
                let mut seed = Secret::<32>::zeroed();
                rng.fill_bytes(seed.expose_mut());
                seed
            }
        };
        let fresh = umbra_core::group::join::JoinKeys {
            seed: secret_of(seed.expose())?,
            keys: MemberKeys::from_seed(&seed),
        };
        let object = group
            .pairwise_rekey_object(&fresh, rng)
            .map_err(|_| Error::Malformed)?;
        drop(group);

        // The seed goes to the store before the request that names its
        // keys, thus a second request after a stop sends the same keys.
        self.commit_writes(
            vec![RowWrite::Put(
                TableId::LOCAL_IDENTITY,
                lost_row,
                None,
                Zeroizing::new(seed.expose().to_vec()),
            )],
            rng,
        )?;
        self.send_pairwise_control(admin, &object, now_ms, rng)?;
        let (_, name) = self.conversation_meta(conversation)?;
        let mut entry = vec![WAITING];
        entry.extend_from_slice(&admin.0);
        entry.extend_from_slice(&group_id);
        entry.extend_from_slice(&creator_roster_pk);
        entry.extend_from_slice(name.as_bytes());
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(admin.0), &entry, rng)?;

        Ok(batch.commit()?)
    }

    /// The contact that a member asks to come back: the one that brought it
    /// in, else another contact in the group.
    fn return_contact(
        &self,
        conversation: ConversationId,
    ) -> Result<Option<ConversationId>, Error> {
        let store = &self.open_ref()?.store;
        let via = store.row_id(GROUP_MEMBER, &[conversation.0.as_slice(), b"via"].concat());
        if let Some(bytes) = store.get(GROUP_MEMBER, &via)? {
            if let Ok(id) = <[u8; 16]>::try_from(bytes.as_slice()) {
                return Ok(Some(ConversationId(id)));
            }
        }

        Ok(self.contacts_in(conversation)?.into_iter().next())
    }

    /// Whether a member whose index a rival took waits for an admit
    /// (`GRP-373`), or needs a new invitation because it holds no contact
    /// in the group (`GRP-374`). The first value is the wait, the second the
    /// need.
    pub fn return_state(&self, conversation: ConversationId) -> Result<(bool, bool), Error> {
        let group = self.group_of(conversation)?;
        if !group.lost_rekey() {
            return Ok((false, false));
        }
        let Some(admin) = self.return_contact(conversation)? else {
            return Ok((false, true));
        };

        let row = self.join_row(admin, group.group_id())?;

        Ok((self.join_pending(&row)?, false))
    }

    /// Whether a join row waits for an act: the rows of `GRP-420` and
    /// `GRP-421` wait for none.
    fn join_pending(&self, row: &RowId) -> Result<bool, Error> {
        Ok(!matches!(
            self.join_entry(row)?,
            None | Some(JoinEntry::Sent { .. } | JoinEntry::Joined { .. })
        ))
    }

    /// Step 3 of §11.9.1: the admin adds the joiner and posts the plain
    /// epoch that carries the add to each replica. The result holds the
    /// snapshot that the admin puts on the chunk path (`GRP-323`), which
    /// the admit of step 4 then names.
    pub fn add_joiner<R: CryptoRng + ?Sized>(
        &mut self,
        joiner: &GroupJoiner,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<GroupAdmission, Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let conversation = self.conversation_of_group(&joiner.group_id)?;
        let row = self.join_row(joiner.from, &joiner.group_id)?;
        let group = self.group_of(conversation)?;
        let own = group
            .roster()
            .member(group.own_index())
            .ok_or(Error::Integrity)?;
        if own.role < Role::Admin {
            return Err(Error::Malformed);
        }

        let record = match self.join_entry(&row)? {
            Some(JoinEntry::Asked { record, .. }) => record,
            // GRP-306: the roster holds the member once. A second call
            // gives the snapshot again for a second try of the admit.
            // GRP-323: the joiner verifies the snapshot against the add it
            // read, thus a second try sends the snapshot of that add and not
            // one of a roster that moved since.
            Some(JoinEntry::Added {
                index, snapshot, ..
            }) if !snapshot.is_empty() => {
                return Ok(GroupAdmission { snapshot, index });
            }
            Some(JoinEntry::Added { index, .. }) => {
                let path = self.authority_path(conversation, &group)?;
                let snapshot = group.snapshot(&path).map_err(|_| Error::Malformed)?;
                return Ok(GroupAdmission { snapshot, index });
            }
            _ => return Err(Error::NotFound),
        };
        let parsed = JoinRecord::parse(&record)?;

        // GRP-306: a run that ended after the add went out left the row at
        // `Asked`. The roster holds the member, thus this call takes that
        // index and builds no second add.
        let held = group
            .roster()
            .active()
            .find(|member| member.roster_pk_hash == parsed.keys.roster_pk_hash)
            .map(|member| member.index);
        drop(group);

        // The keys of a member are public in the roster, thus a contact can
        // ask with the keys of another member. An admit at that index would
        // give the group keys to the contact with no add.
        if let Some(index) = held {
            if !self.made_add_for(conversation, joiner, index, &parsed.keys)? {
                return Err(Error::Malformed);
            }
        }

        let (index, add_row) = match held {
            Some(index) => (index, None),
            None => {
                // GRP-443: the joiner rejects a snapshot whose path does
                // not back each role, thus the repair goes before the add.
                self.repair_paths(conversation, now_ms, rng)?;
                let group = self.group_of(conversation)?;

                // GRP-329: a roster from a snapshot builds no add before an
                // object of another member gave it the index of the group.
                let add = group.add_object(&parsed).map_err(|_| {
                    if group.roster().index_is_open() {
                        Error::Busy
                    } else {
                        Error::Malformed
                    }
                })?;

                // GRP-310, GRP-389: the add goes to each replica first,
                // thus its record names the roster epoch that every member
                // holds. GRP-311: the kept record of the add takes the
                // `GSEQ` of each replica, and the admit names them.
                let posted = self.post_own_object(conversation, &add, now_ms, rng)?;
                let Applied::Added(index) = posted.applied else {
                    return Err(Error::Malformed);
                };

                (index, posted.kept)
            }
        };

        // GRP-324: the snapshot carries the authority path of each role.
        let group = self.group_of(conversation)?;
        let path = self.authority_path(conversation, &group)?;
        let snapshot = group.snapshot(&path).map_err(|_| Error::Malformed)?;
        self.note_member_contact(conversation, index, joiner.from, rng)?;

        // A row of an earlier add of this join is stale now.
        let stale: Vec<RowId> = self
            .add_seqs()?
            .into_iter()
            .filter(|(_, earlier)| earlier.join_row == row)
            .map(|(stale, _)| stale)
            .collect();
        let mut entry = vec![ADDED];
        entry.extend_from_slice(&joiner.from.0);
        entry.extend_from_slice(&joiner.group_id);
        entry.extend_from_slice(&index.to_be_bytes());
        entry.extend_from_slice(&snapshot);
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(joiner.from.0), &entry, rng)?;
        for stale in stale {
            batch.delete(ADD_SEQ, stale);
        }

        if let Some((add_row, relays)) = add_row {
            let held = AddSeq {
                join_row: row,
                from: joiner.from,
                group_id: joiner.group_id,
                index,
                relays,
                answered: 0,
                seqs: [0; 2],
                descriptor: None,
            };
            batch.put(ADD_SEQ, add_row, None, &held.encode(), rng)?;
        }

        batch.commit()?;

        Ok(GroupAdmission { snapshot, index })
    }

    /// Whether this admin made the add at `index` for this join. The
    /// member row of the index names the contact, or the last roster object
    /// of this device is the add of these keys at this index and no other
    /// join holds the index.
    fn made_add_for(
        &self,
        conversation: ConversationId,
        joiner: &GroupJoiner,
        index: u16,
        keys: &umbra_wire::group::control::MemberKeys<'_>,
    ) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let member = store.row_id(GROUP_MEMBER, &Self::member_key(conversation, index));
        if let Some(contact) = store.get(GROUP_MEMBER, &member)? {
            return Ok(contact.as_slice() == joiner.from.0.as_slice());
        }

        for row in self.join_rows()? {
            let (from, group_id, added) = match self.join_entry(&row)? {
                Some(JoinEntry::Added {
                    from,
                    group_id,
                    index,
                    ..
                }) => (from, group_id, index),
                Some(JoinEntry::Sent {
                    from,
                    group_id,
                    index,
                    ..
                }) => (from, group_id, index),
                _ => continue,
            };
            if group_id == joiner.group_id && added == index && from != joiner.from {
                return Ok(false);
            }
        }

        let Some(object) = self.own_epoch(conversation)? else {
            return Ok(false);
        };
        let Ok(control) = GroupControl::parse(&object) else {
            return Ok(false);
        };
        if control.control_type != ControlType::PlainEpoch {
            return Ok(false);
        }

        Ok(matches!(
            PlainEpoch::parse(control.payload).map(|epoch| epoch.op),
            Ok(PlainOp::Add { index: added, keys: held }) if added == index && held == *keys
        ))
    }

    /// Step 4 of §11.9.1: after each replica took the add, the admin sends
    /// the admit with the descriptor of the snapshot (`GRP-311`,
    /// `GRP-312`).
    pub fn admit_joiner<R: CryptoRng + ?Sized>(
        &mut self,
        joiner: &GroupJoiner,
        index: u16,
        descriptor: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let row = self.join_row(joiner.from, &joiner.group_id)?;

        // GRP-311: the admit waits for the `GSEQ` of the add at each
        // replica, and the descriptor waits with it.
        let waiting = self
            .add_seqs()?
            .into_iter()
            .find(|(_, held)| held.join_row == row);
        if let Some((add_row, mut held)) = waiting {
            held.descriptor = Some(descriptor.to_vec());
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            batch.put(ADD_SEQ, add_row, None, &held.encode(), rng)?;
            batch.commit()?;
            return self.pump_admits(now_ms, rng);
        }

        // A join row of an earlier build kept no add, thus the joiner
        // subscribes from the start of each replica.
        self.send_admit(
            joiner.from,
            &joiner.group_id,
            index,
            descriptor,
            [0; 2],
            now_ms,
            rng,
        )
    }

    /// Each held `ADD_SEQ` row under the row of its add.
    fn add_seqs(&self) -> Result<Vec<(RowId, AddSeq)>, Error> {
        let store = &self.open_ref()?.store;
        let mut out = Vec::new();
        for (row, plain) in store.list(ADD_SEQ, None)? {
            if let Ok(held) = AddSeq::parse(&plain) {
                out.push((row, held));
            }
        }

        Ok(out)
    }

    /// A replica returned the `GSEQ` of a kept record. When the record is
    /// the add of a joiner, the `seq` goes into its admit (`GRP-311`).
    pub fn add_answered<R: CryptoRng + ?Sized>(
        &mut self,
        row: &RowId,
        relay: &[u8; 32],
        seq: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(plain) = self.open_ref()?.store.get(ADD_SEQ, row)? else {
            return Ok(());
        };

        let mut held = AddSeq::parse(&plain)?;

        // The replicas that the add went to, which the group may have
        // replaced since.
        if let Some(which) = held.relays.iter().position(|held| held == relay) {
            if let Some(slot) = held.seqs.get_mut(which) {
                *slot = seq;
                held.answered |= 1 << which;
            }

            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            batch.put(ADD_SEQ, *row, None, &held.encode(), rng)?;
            batch.commit()?;
        }

        self.pump_admits(now_ms, rng)
    }

    /// Sends each admit whose snapshot uploaded and whose add each replica
    /// answered, or whose add no replica takes any more: a replica that
    /// gave up gives no `seq`, and the joiner reads it from its start
    /// (`GRP-424`). A
    /// row of a join that left goes.
    pub fn pump_admits<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut done = Vec::new();
        for (add_row, held) in self.add_seqs()? {
            // A join that was asked again or that left, and a group that
            // closed or is gone, take no admit of this add.
            let current = matches!(
                self.join_entry(&held.join_row)?,
                Some(JoinEntry::Added { index, .. }) if index == held.index
            );
            let open_group = match self.conversation_of_group(&held.group_id) {
                Ok(conversation) => match self.group_closed(conversation) {
                    Ok(closed) => !closed,
                    Err(Error::NotFound) => false,
                    Err(fault) => return Err(fault),
                },
                Err(_) => false,
            };
            if !current || !open_group {
                done.push(add_row);
                continue;
            }
            let Some(descriptor) = held.descriptor.as_deref() else {
                continue;
            };

            let ended = self
                .open_ref()?
                .store
                .get(GROUP_UNSENT, &add_row)?
                .is_none();
            if held.answered != 0b11 && !ended {
                continue;
            }

            // Each `seq` goes to the replica of the admit with the same
            // relay, and a replica that came since takes 0.
            let seqs = self.seqs_of_admit(&held)?;

            // A fault that a later pump can pass keeps the row, else the
            // joiner never gets its admit. Another fault ends its row, and
            // no other row.
            match self.send_admit(
                held.from,
                &held.group_id,
                held.index,
                descriptor,
                seqs,
                now_ms,
                rng,
            ) {
                Err(Error::Storage | Error::Busy | Error::Locked) => {}
                _ => done.push(add_row),
            }
        }

        if done.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in done {
            batch.delete(ADD_SEQ, row);
        }

        Ok(batch.commit()?)
    }

    /// The `seq` of the add at each replica of the group as it stands, in
    /// the order of its references.
    fn seqs_of_admit(&self, held: &AddSeq) -> Result<[u32; 2], Error> {
        let conversation = self.conversation_of_group(&held.group_id)?;
        let group = self.group_of(conversation)?;
        let mut seqs = [0u32; 2];
        for (index, seq) in seqs.iter_mut().enumerate() {
            let Some(relay) = group
                .replicas()
                .and_then(|replicas| replicas.reference(index))
                .map(|reference| reference.relay_id)
            else {
                continue;
            };
            if let Some(at) = held.relays.iter().position(|held| *held == relay) {
                if held.answered & (1 << at) != 0 {
                    *seq = held.seqs.get(at).copied().unwrap_or(0);
                }
            }
        }

        Ok(seqs)
    }

    /// Step 4 of §11.9.1: the admit on the pairwise channel (`GRP-312`).
    #[allow(clippy::too_many_arguments)]
    fn send_admit<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        group_id: &[u8; 32],
        index: u16,
        descriptor: &[u8],
        seqs: [u32; 2],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let joiner = GroupJoiner {
            from,
            group_id: *group_id,
            is_added: true,
        };
        let conversation = self.conversation_of_group(&joiner.group_id)?;
        let group = self.group_of(conversation)?;
        let row = self.join_row(joiner.from, &joiner.group_id)?;

        // GRP-323: the admit names the roster epoch of the add, which the
        // kept snapshot holds; the roster may have moved since.
        let roster_epoch = match self.join_entry(&row)? {
            Some(JoinEntry::Added { snapshot, .. }) if !snapshot.is_empty() => {
                umbra_wire::group::control::RosterSnapshot::parse(&snapshot)?.roster_epoch
            }
            _ => group.roster().epoch_index(),
        };
        let body = group
            .admit_at(index, roster_epoch, descriptor, seqs, now_ms / 1_000)
            .map_err(|_| Error::Malformed)?;
        self.send_pairwise_control(joiner.from, &body, now_ms, rng)?;

        // GRP-420: the row stays while the add is the head, thus an epoch
        // that displaces the add finds the joiner.
        let mut entry = vec![SENT];
        entry.extend_from_slice(&joiner.from.0);
        entry.extend_from_slice(&joiner.group_id);
        entry.extend_from_slice(&roster_epoch.to_be_bytes());
        entry.extend_from_slice(&index.to_be_bytes());
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, row, Some(joiner.from.0), &entry, rng)?;

        Ok(batch.commit()?)
    }

    /// Drops the rows of `GRP-420` and `GRP-421` of a group whose roster moved past the
    /// add that they name: no epoch displaces that add any more.
    fn drop_passed_adds(&mut self, conversation: ConversationId) -> Result<(), Error> {
        let group = self.group_of(conversation)?;
        let (group_id, head) = (*group.group_id(), group.roster().epoch_index());
        drop(group);
        let mut gone = Vec::new();
        for row in self.join_rows()? {
            let passed = match self.join_entry(&row)? {
                Some(JoinEntry::Sent {
                    group_id: held,
                    add_epoch,
                    ..
                }) => held == group_id && add_epoch < head,
                Some(JoinEntry::Joined {
                    group_id: held,
                    add_epoch,
                    ..
                }) => held == group_id && add_epoch < head,
                _ => false,
            };
            if passed {
                gone.push(row);
            }
        }

        if gone.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in gone {
            batch.delete(GROUP_JOIN, row);
        }

        Ok(batch.commit()?)
    }

    /// Ends an admit whose snapshot no fetch can name: its descriptor does
    /// not parse. It is a failed admission (`GRP-327`), thus no later
    /// commit reads the descriptor again.
    pub fn fail_group_admit<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        group_id: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let row = self.join_row(from, group_id)?;
        let Some(JoinEntry::Admitted { name, .. }) = self.join_entry(&row)? else {
            return Err(Error::NotFound);
        };

        self.refuse_admit(&row, from, group_id, &name, rng)
    }

    /// Step 5 of §11.9.1: the joiner fetched the snapshot that its admit
    /// named, and this call verifies the two and stores the group
    /// (`GRP-313`, `GRP-326`).
    pub fn accept_group_admit<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        group_id: &[u8; 32],
        snapshot: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        let row = self.join_row(from, group_id)?;
        let Some(JoinEntry::Admitted {
            creator_roster_pk,
            admit,
            name,
            again,
            ..
        }) = self.join_entry(&row)?
        else {
            return Err(Error::NotFound);
        };

        // GRP-421: a second admit takes the place of the group only while
        // the add of this member is the head of its roster. Else an admit
        // to a group that this device is a member of is no admit
        // (`GRP-153`). Its row leaves, thus no fetch asks for its snapshot
        // again.
        let conversation = self.conversation_of_group(group_id)?;
        if self.holds_membership(conversation)? {
            let held = self.group_of(conversation)?;
            let is_head = held.roster().epoch_index() == held.roster().admission_epoch();
            if !again || !is_head {
                let open = self.open_mut()?;
                let mut batch = open.store.begin();
                batch.delete(GROUP_JOIN, row);
                batch.commit()?;
                return Err(Error::Malformed);
            }
        }

        // GRP-444: the admit takes the place of a held group under the
        // creator of that group alone.
        if !self.is_same_creator(conversation, &creator_roster_pk)? {
            self.refuse_admit(&row, from, group_id, &name, rng)?;
            return Err(Error::Malformed);
        }

        let seed = {
            let store = &self.open_ref()?.store;
            // GRP-370: a member that comes back after a rival re-key joins
            // under the seed that it sent to the admin. So does a member
            // that takes a new invitation after its membership ended.
            let lost_row = store.row_id(TableId::LOCAL_IDENTITY, &lost_seed_key(group_id));
            let seed_row = store.row_id(TableId::LOCAL_IDENTITY, group_id);
            let seed = Zeroizing::new(match store.get(TableId::LOCAL_IDENTITY, &lost_row)? {
                Some(lost) => lost,
                None => store
                    .get(TableId::LOCAL_IDENTITY, &seed_row)?
                    .ok_or(Error::Integrity)?,
            });
            secret_of(&seed)?
        };
        let control = GroupControl::parse(&admit)?;
        let invitation = GroupInvitation::parse(control.payload)?;

        // GRP-326: the snapshot verifies against the roster key of the
        // creator, which the offer carried, at the roster epoch of the add.
        // Its `chain_hash` is the head of the roster, and the first roster
        // object after the add checks it (`GRP-440`).
        let checked = umbra_wire::group::control::RosterSnapshot::parse(snapshot)
            .map_err(Error::from)
            .and_then(|snapshot| {
                // The entry at the index of the admit holds the keys of
                // this device, or the admission fails here.
                accept_admit(&invitation, &snapshot, &creator_roster_pk, now)
                    .and_then(|admitted| admitted.for_seed(&seed))
                    .map(|admitted| (admitted, snapshot))
                    .map_err(|_| Error::Integrity)
            });
        let (admitted, snapshot) = match checked {
            Ok(checked) => checked,
            // GRP-327, GRP-328: the snapshot does not verify, thus this
            // device is in no group, and the view shows a failed admission.
            Err(error) => {
                self.refuse_admit(&row, from, group_id, &name, rng)?;
                return Err(error);
            }
        };
        // A row of an earlier build can hold a name above the bound. An
        // admit that fails after its check is a failed admission, thus no
        // later commit fetches its snapshot again. A fault of the store
        // leaves the admit for the next try.
        let add_epoch = snapshot.roster_epoch;

        // Each row of the join goes into the batch of the group row. A run
        // that ends after the group row alone would leave a member with no
        // authority path and an admit that the next call refuses.
        let mut beside = Vec::new();

        // GRP-290: the contact that brought this device in is a member it
        // can ask on a pairwise channel when the group queue refuses it.
        let store = &self.open_ref()?.store;
        let via = store.row_id(GROUP_MEMBER, &[conversation.0.as_slice(), b"via"].concat());
        let contact = || Zeroizing::new(from.0.to_vec());
        beside.push(RowWrite::Put(
            GROUP_MEMBER,
            via,
            Some(conversation.0),
            contact(),
        ));

        // That admin shows under the name of the contact. It is the member
        // whose roster key the offer of this same contact named, when the
        // snapshot gives it `admin` or above. An offer of another contact
        // names nobody here (`GRP-244`).
        let offered = store.row_id(GROUP_MEMBER, &Self::offer_key(conversation, from));
        if let Some(hash) = store.get(GROUP_MEMBER, &offered)? {
            let admin = admitted
                .roster
                .active()
                .find(|member| {
                    member.role >= Role::Admin
                        && member.index != admitted.index
                        && member.roster_pk_hash.as_slice() == hash.as_slice()
                })
                .map(|member| member.index);
            if let Some(admin) = admin {
                let member = store.row_id(GROUP_MEMBER, &Self::member_key(conversation, admin));
                beside.push(RowWrite::Put(
                    GROUP_MEMBER,
                    member,
                    Some(conversation.0),
                    contact(),
                ));
            }
        }

        for (table, gone) in self.other_joins(conversation, group_id, row)? {
            beside.push(RowWrite::Delete(table, gone));
        }

        // GRP-068: this member may build a snapshot later, thus it keeps
        // the path that admitted it. A path that does not split is a failed
        // admission, as a snapshot that does not verify.
        let Ok(grants) = umbra_core::group::roster::split_path(snapshot.path) else {
            self.refuse_admit(&row, from, group_id, &name, rng)?;
            return Err(Error::Malformed);
        };
        for grant in grants {
            let Ok(kept) = self.path_row(conversation, grant) else {
                self.refuse_admit(&row, from, group_id, &name, rng)?;
                return Err(Error::Malformed);
            };
            beside.push(RowWrite::Put(
                GROUP_GRANTS,
                kept,
                Some(conversation.0),
                Zeroizing::new(grant.to_vec()),
            ));
        }

        // GRP-421: the row stays while the add is the head, thus a second
        // admit of this admin takes the place of the group.
        let mut entry = vec![JOINED];
        entry.extend_from_slice(&from.0);
        entry.extend_from_slice(group_id);
        entry.extend_from_slice(&add_epoch.to_be_bytes());
        entry.extend_from_slice(&creator_roster_pk);
        entry.extend_from_slice(name.as_bytes());
        beside.push(RowWrite::Put(
            GROUP_JOIN,
            row,
            Some(from.0),
            Zeroizing::new(entry),
        ));

        let adopted =
            self.adopt_group_with(admitted, &seed, fit_group_name(&name), again, beside, rng);
        let conversation = match adopted {
            Ok(conversation) => conversation,
            Err(error @ (Error::Malformed | Error::TooLong)) => {
                self.refuse_admit(&row, from, group_id, &name, rng)?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };

        // DEV-298: the group goes to the other devices of the set.
        self.group_state_due(conversation, rng)?;
        let members = self.group_of(conversation)?.roster().active_count();
        self.start_group_alert(conversation, members, rng)?;

        // The snapshot came on the chunk path, where no record raises an
        // event. Without this one, the list shows the group after a restart.
        self.events.push_back(Event::Conversations);

        Ok(conversation)
    }

    /// Whether `creator_roster_pk` is the roster key of the creator of the
    /// group that the conversation holds (`GRP-444`). A conversation that
    /// holds no group takes each key. A held group whose creator key does
    /// not read takes none.
    fn is_same_creator(
        &self,
        conversation: ConversationId,
        creator_roster_pk: &[u8],
    ) -> Result<bool, Error> {
        if !self.is_group(conversation)? {
            return Ok(true);
        }

        let Ok(mut held) = self.group_of(conversation) else {
            return Ok(false);
        };

        Ok(self
            .creator_roster_pk(conversation, &mut held)
            .is_ok_and(|key| key.as_slice() == creator_roster_pk))
    }

    /// The offers that wait for the user (`GRP-170`).
    pub fn group_offers(&self) -> Result<Vec<GroupOffer>, Error> {
        let mut out = Vec::new();
        for row in self.join_rows()? {
            if let Some(JoinEntry::Offer {
                from,
                group_id,
                name,
                ..
            }) = self.join_entry(&row)?
            {
                out.push(GroupOffer {
                    from,
                    group_id,
                    name,
                });
            }
        }

        Ok(out)
    }

    /// Keeps an admit whose snapshot failed a check, in place of the admit
    /// that waited. No fetch asks for its snapshot again.
    fn refuse_admit<R: CryptoRng + ?Sized>(
        &mut self,
        row: &RowId,
        from: ConversationId,
        group_id: &[u8; 32],
        name: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut entry = vec![REFUSED];
        entry.extend_from_slice(&from.0);
        entry.extend_from_slice(group_id);
        entry.extend_from_slice(name.as_bytes());
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_JOIN, *row, Some(from.0), &entry, rng)?;
        batch.commit()?;
        self.events.push_back(Event::GroupOffer { from });

        Ok(())
    }

    /// Each admission that failed because its snapshot did not verify
    /// (`GRP-328`).
    pub fn failed_admissions(&self) -> Result<Vec<GroupOffer>, Error> {
        let mut out = Vec::new();
        for row in self.join_rows()? {
            if let Some(JoinEntry::Refused {
                from,
                group_id,
                name,
            }) = self.join_entry(&row)?
            {
                out.push(GroupOffer {
                    from,
                    group_id,
                    name,
                });
            }
        }

        Ok(out)
    }

    /// The user saw a failed admission, and it leaves the store.
    pub fn dismiss_failed_admission(
        &mut self,
        from: ConversationId,
        group_id: &[u8; 32],
    ) -> Result<(), Error> {
        let row = self.join_row(from, group_id)?;
        if !matches!(self.join_entry(&row)?, Some(JoinEntry::Refused { .. })) {
            return Err(Error::NotFound);
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.delete(GROUP_JOIN, row);

        Ok(batch.commit()?)
    }

    /// The joiners that wait for an admin of this device (`GRP-310`).
    pub fn group_joiners(&self) -> Result<Vec<GroupJoiner>, Error> {
        let mut out = Vec::new();
        for row in self.join_rows()? {
            match self.join_entry(&row)? {
                Some(JoinEntry::Asked { from, group_id, .. }) => out.push(GroupJoiner {
                    from,
                    group_id,
                    is_added: false,
                }),
                Some(JoinEntry::Added { from, group_id, .. }) => out.push(GroupJoiner {
                    from,
                    group_id,
                    is_added: true,
                }),
                _ => {}
            }
        }

        Ok(out)
    }

    /// The admits that wait for the snapshot they name (`GRP-313`). The
    /// caller fetches each descriptor on the chunk path and then calls
    /// [`Client::accept_group_admit`].
    pub fn group_admits(&self) -> Result<Vec<GroupAdmitWaiting>, Error> {
        let mut out = Vec::new();
        for row in self.join_rows()? {
            let Some(JoinEntry::Admitted { from, admit, .. }) = self.join_entry(&row)? else {
                continue;
            };
            let Ok(control) = GroupControl::parse(&admit) else {
                continue;
            };
            let Ok(invitation) = GroupInvitation::parse(control.payload) else {
                continue;
            };
            let InvitationStage::Admit(stage) = &invitation.stage else {
                continue;
            };

            out.push(GroupAdmitWaiting {
                from,
                group_id: invitation.group_id,
                descriptor: stage.descriptor.to_vec(),
            });
        }

        Ok(out)
    }

    fn join_row(&self, from: ConversationId, group_id: &[u8; 32]) -> Result<RowId, Error> {
        let store = &self.open_ref()?.store;
        Ok(store.row_id(GROUP_JOIN, &[from.0.as_slice(), group_id].concat()))
    }

    /// Each row of the join table. Each entry names its own conversation.
    fn join_rows(&self) -> Result<Vec<RowId>, Error> {
        let store = &self.open_ref()?.store;
        Ok(store
            .list(GROUP_JOIN, None)?
            .into_iter()
            .map(|(row, plain)| {
                drop(Zeroizing::new(plain));
                row
            })
            .collect())
    }

    fn join_entry(&self, row: &RowId) -> Result<Option<JoinEntry>, Error> {
        let store = &self.open_ref()?.store;
        let Some(plain) = store.get(GROUP_JOIN, row)? else {
            return Ok(None);
        };

        let plain = Zeroizing::new(plain);
        let kind = *plain.first().ok_or(Error::Integrity)?;
        let from: [u8; 16] = plain
            .get(1..17)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let from = ConversationId(from);
        let group_id: [u8; 32] = plain
            .get(17..49)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let rest = plain.get(49..).ok_or(Error::Integrity)?;

        Ok(Some(match kind {
            REFUSED => JoinEntry::Refused {
                from,
                group_id,
                name: core::str::from_utf8(rest)
                    .map_err(|_| Error::Integrity)?
                    .to_owned(),
            },
            OFFERED => {
                let (key, name) = rest
                    .split_at_checked(ROSTER_PK_LEN)
                    .ok_or(Error::Integrity)?;
                JoinEntry::Offer {
                    from,
                    group_id,
                    creator_roster_pk: key.to_vec(),
                    name: core::str::from_utf8(name)
                        .map_err(|_| Error::Integrity)?
                        .to_owned(),
                }
            }
            WAITING => {
                let (key, name) = rest
                    .split_at_checked(ROSTER_PK_LEN)
                    .ok_or(Error::Integrity)?;
                JoinEntry::Waiting {
                    creator_roster_pk: key.to_vec(),
                    name: core::str::from_utf8(name)
                        .map_err(|_| Error::Integrity)?
                        .to_owned(),
                }
            }
            ADMITTED | READMITTED => {
                let (key, rest) = rest
                    .split_at_checked(ROSTER_PK_LEN)
                    .ok_or(Error::Integrity)?;
                let (len, rest) = rest.split_at_checked(4).ok_or(Error::Integrity)?;
                let len = usize::try_from(u32::from_be_bytes(
                    len.try_into().map_err(|_| Error::Integrity)?,
                ))
                .map_err(|_| Error::Integrity)?;
                let (admit, name) = rest.split_at_checked(len).ok_or(Error::Integrity)?;
                JoinEntry::Admitted {
                    from,
                    creator_roster_pk: key.to_vec(),
                    admit: admit.to_vec(),
                    name: core::str::from_utf8(name)
                        .map_err(|_| Error::Integrity)?
                        .to_owned(),
                    again: kind == READMITTED,
                }
            }
            SENT => {
                let (epoch, index) = rest.split_at_checked(4).ok_or(Error::Integrity)?;
                JoinEntry::Sent {
                    from,
                    group_id,
                    index: u16::from_be_bytes(index.try_into().map_err(|_| Error::Integrity)?),
                    add_epoch: u32::from_be_bytes(epoch.try_into().map_err(|_| Error::Integrity)?),
                }
            }
            JOINED => {
                let (epoch, rest) = rest.split_at_checked(4).ok_or(Error::Integrity)?;
                let (key, name) = rest
                    .split_at_checked(ROSTER_PK_LEN)
                    .ok_or(Error::Integrity)?;
                JoinEntry::Joined {
                    group_id,
                    add_epoch: u32::from_be_bytes(epoch.try_into().map_err(|_| Error::Integrity)?),
                    creator_roster_pk: key.to_vec(),
                    name: core::str::from_utf8(name)
                        .map_err(|_| Error::Integrity)?
                        .to_owned(),
                }
            }
            ASKED => JoinEntry::Asked {
                from,
                group_id,
                record: rest.to_vec(),
            },
            ADDED => {
                let (index, snapshot) = rest.split_at_checked(2).ok_or(Error::Integrity)?;
                JoinEntry::Added {
                    from,
                    group_id,
                    index: u16::from_be_bytes(index.try_into().map_err(|_| Error::Integrity)?),
                    snapshot: snapshot.to_vec(),
                }
            }
            _ => return Err(Error::Integrity),
        }))
    }

    /// Stores the group of an admit that a pairwise channel carried
    /// (`GRP-313`). The joiner holds the two queues from the admit, thus
    /// the group is ready at once.
    pub fn adopt_group<R: CryptoRng + ?Sized>(
        &mut self,
        admitted: Admitted,
        seed: &Secret<32>,
        name: &str,
        replaces: bool,
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        self.adopt_group_with(admitted, seed, name, replaces, Vec::new(), rng)
    }

    /// As [`Client::adopt_group`], with each change of `beside` in the batch
    /// of the group row, after the rows of the membership before left.
    fn adopt_group_with<R: CryptoRng + ?Sized>(
        &mut self,
        admitted: Admitted,
        seed: &Secret<32>,
        name: &str,
        replaces: bool,
        beside: Vec<RowWrite>,
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        let name = name.trim();
        if name.len() > GROUP_NAME_MAX {
            return Err(Error::TooLong);
        }

        let group = Group::joined(admitted, seed).map_err(|_| Error::Malformed)?;
        let group_id = *group.group_id();

        // GRP-153: a second admit to a group that this device is a member
        // of is no group. A member whose membership ended comes back under
        // the admit (`GRP-414`, Part 11 §11.12). The new group takes the
        // place of the one it held, in the conversation that it held. So
        // does the second admit of `GRP-421`.
        let conversation = self.conversation_of_group(&group_id)?;
        if !replaces && self.holds_membership(conversation)? {
            return Err(Error::Malformed);
        }

        // An inviter that names the queue of another group of this device
        // would take the records of that group to this one.
        let queues: Vec<[u8; 32]> = group
            .replicas()
            .into_iter()
            .flat_map(|replicas| {
                (0..GROUP_REPLICAS).filter_map(move |index| replicas.reference(index))
            })
            .map(|held| held.group_queue_id)
            .collect();
        if self.queue_held_elsewhere(conversation, &queues)? {
            return Err(Error::Malformed);
        }

        // The rows of the membership before leave with it. A record that it
        // sealed, and the owner credentials and the clocks that it held,
        // belong to an index that the roster holds no more.
        let stale = if self.is_group(conversation)? {
            self.forget_group_work(conversation);
            self.membership_rows(conversation)?
        } else {
            Vec::new()
        };
        let row = Self::group_row(&group, OPEN)?;

        // The conversation keeps its read mark over a new membership. The
        // name goes in the batch of the group, thus no stop leaves a group
        // with no name.
        let (read_up_to, _) = self.conversation_meta(conversation)?;
        let (meta_row, meta) = self.conversation_meta_row(conversation, read_up_to, name)?;
        let open = self.open_mut()?;
        let seed_row = open.store.row_id(TableId::LOCAL_IDENTITY, &group_id);
        let lost_row = open
            .store
            .row_id(TableId::LOCAL_IDENTITY, &lost_seed_key(&group_id));
        let previous_row = open
            .store
            .row_id(TableId::LOCAL_IDENTITY, &previous_seed_key(&group_id));
        let mut batch = open.store.begin();
        for (table, stale) in stale {
            batch.delete(table, stale);
        }

        batch.put(GROUP, conversation.0, None, &row, rng)?;
        batch.put(super::CONVERSATION, meta_row, None, &meta, rng)?;
        batch.put(TableId::LOCAL_IDENTITY, seed_row, None, seed.expose(), rng)?;
        batch.delete(TableId::LOCAL_IDENTITY, lost_row);
        batch.delete(TableId::LOCAL_IDENTITY, previous_row);
        for write in beside {
            match write {
                RowWrite::Put(table, row, owner, value) => {
                    batch.put(table, row, owner, &value, rng)?;
                }
                RowWrite::Delete(table, row) => batch.delete(table, row),
            }
        }
        batch.commit()?;

        Ok(conversation)
    }

    /// Seals one `AppMessage` for a group and queues it for each replica.
    /// A group whose two queues are not there yet stores the message and
    /// posts nothing, and the next unlock or the second `GIDS` sends it.
    pub(super) fn post_to_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        msg_id: [u8; 16],
        app: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        self.post_to_group_with(conversation, msg_id, app, None, now_ms, rng)
    }

    /// As [`Client::post_to_group`], with one row of `beside` under the row
    /// of the message, in the commit of the message.
    pub(super) fn post_to_group_with<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        msg_id: [u8; 16],
        app: &[u8],
        beside: Option<(TableId, Zeroizing<Vec<u8>>)>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        let kind = AppMessage::parse(app, umbra_wire::app::Channel::Group)?.kind;
        self.refuse_observer(conversation, kind)?;

        // DEV-215, DEV-245: the period of a record of this device runs from
        // its send, and the sync copy carries it. The deadline is in the
        // commit of the message, thus no stop leaves a message of a timed
        // conversation that never expires.
        let seconds = if super::timers::is_timed_kind(kind) {
            self.timer_seconds(conversation)?
        } else {
            0
        };

        let open = self.open_mut()?;
        let reference = super::msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open
            .store
            .row_id(umbra_core::store::record::TableId::MESSAGE, &natural);
        let plain = stored_message(
            super::OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            app,
        );
        let mut batch = open.store.begin();
        batch.put(
            umbra_core::store::record::TableId::MESSAGE,
            row,
            Some(conversation.0),
            &plain,
            rng,
        )?;
        batch.put(OUTBOX, row, None, &super::outbox_row(), rng)?;
        if seconds > 0 {
            let deadline = umbra_core::devset::edits::Deadline::received(now_ms / 1_000, seconds);
            batch.put(
                super::timers::DEADLINES,
                row,
                Some(conversation.0),
                &super::timers::deadline_row(conversation, deadline.at),
                rng,
            )?;
        }
        if let Some((table, value)) = beside {
            batch.put(table, row, Some(conversation.0), &value, rng)?;
        }

        batch.commit()?;
        let message = MsgRef(row);

        // The message is in the store, thus a fault from here on is one of
        // the message and not of the call. An error would let the user send
        // the text again, and a new run would send both. A record that the
        // work list holds already goes.
        let queued = self.queue_group_post(conversation, Some(message), app, now_ms, rng);
        let is_sealed = self
            .groups
            .posts
            .iter()
            .any(|post| post.message == Some(message));
        if queued.is_err() && !is_sealed {
            let failed = self.fail(&message, crate::FailureCause::NoPath, rng);
            self.defer_fault(failed.err());
        }

        Ok(message)
    }

    /// Refuses an act that posts a record of `kind` to a group in which
    /// this member holds `observer`. Each member rejects that record
    /// (`GRP-425`), thus the act changes nothing here either (`GRP-442`).
    pub(super) fn refuse_observer(
        &self,
        conversation: ConversationId,
        kind: AppKind,
    ) -> Result<(), Error> {
        if self.observer_bars(conversation, kind)? {
            return Err(Error::Closed);
        }

        Ok(())
    }

    /// Whether this member holds `observer` in a group and each member
    /// rejects a record of `kind` from it (`GRP-425`). The group loads only
    /// for such a kind.
    fn observer_bars(&self, conversation: ConversationId, kind: AppKind) -> Result<bool, Error> {
        if umbra_core::group::receive::observer_may_send(kind) || !self.is_group(conversation)? {
            return Ok(false);
        }

        Ok(!self.group_of(conversation)?.may_send(kind))
    }

    /// Ends the post of a record that each member rejects from this
    /// observer (`GRP-442`). A message that waited while the role of this
    /// member fell to `observer` shows that it did not go.
    fn refuse_post<R: CryptoRng + ?Sized>(
        &mut self,
        message: Option<MsgRef>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(message) = message else {
            return Err(Error::Closed);
        };

        self.fail(&message, crate::FailureCause::Refused, rng)
    }

    /// Builds the record of one stored message and queues it, when the
    /// group holds both of its queues.
    pub(super) fn queue_group_post<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        message: Option<MsgRef>,
        app: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.queue_group_post_at(conversation, message, app, None, now_ms, rng)
    }

    /// As [`Client::queue_group_post`], under `roster_epoch` when one is
    /// given (`GRP-330`).
    pub(super) fn queue_group_post_at<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        message: Option<MsgRef>,
        app: &[u8],
        roster_epoch: Option<u32>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let kind = AppMessage::parse(app, umbra_wire::app::Channel::Group)?.kind;

        // GRP-338, GRP-340: the device that owns the channels posts each
        // record of the member. Another device hands a record of the user to
        // it, and makes no record of the group itself.
        if !self.owns_channels()? {
            if self.observer_bars(conversation, kind)? {
                return self.refuse_post(message, rng);
            }
            if kind != AppKind::GroupControl {
                self.publish_sync(conversation, app, true, message, now_ms / 1_000, rng)?;
            }
            return Ok(());
        }

        // GRP-210: a group whose two queues are gone takes no record, and
        // the view shows that the message did not go (`IMP-076`). The user
        // sends it again when the group opens.
        if self.group_closed(conversation)? {
            if let Some(message) = message {
                self.fail(&message, crate::FailureCause::Refused, rng)?;
            }
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        if !group.may_send(kind) {
            return self.refuse_post(message, rng);
        }

        // GRP-422: a key that reaches a removed party carries no record but
        // a roster object, thus this device rotates first. A rotation that
        // this device may not make leaves the post under the current key.
        // A rotation that fails sends nothing under that key: the message
        // shows that it did not go, as in a closed group.
        if group.withholds() && kind != AppKind::GroupControl {
            if let Err(fault) = self.rotate_group(conversation, now_ms, rng) {
                let Some(message) = message else {
                    return Err(fault);
                };

                self.fail(&message, crate::FailureCause::Refused, rng)?;
                return Ok(());
            }

            group = self.group_of(conversation)?;
        }
        let Some(replicas) = group.replicas() else {
            return Ok(());
        };

        let replicas = [
            GroupReplica {
                relay: replicas.reference(0).ok_or(Error::Integrity)?.relay_id,
                group_queue_id: replicas
                    .reference(0)
                    .ok_or(Error::Integrity)?
                    .group_queue_id,
            },
            GroupReplica {
                relay: replicas.reference(1).ok_or(Error::Integrity)?.relay_id,
                group_queue_id: replicas
                    .reference(1)
                    .ok_or(Error::Integrity)?
                    .group_queue_id,
            },
        ];

        // GRP-076: each member discards a roster object above a rate of
        // the roster chain, thus this device posts none and the act fails.
        if group.rate_bars(app, now_ms / 1_000) {
            return Err(Error::Busy);
        }

        // GRP-246: the counter of this device moves with the record, thus
        // the group goes back to the store before the record leaves.
        let record = match roster_epoch {
            Some(held) => group.post_at_roster(app, held, now_ms / 1_000, rng),
            None => group.post(app, now_ms / 1_000, rng),
        }
        .map_err(|_| Error::Malformed)?;
        let write = group.credentials().ok_or(Error::Integrity)?.write_secret();
        let fallback = group.previous_credentials().map(|held| held.write_secret());
        self.save_group(conversation, &group, rng)?;
        self.keep_post(
            GroupPost {
                message,
                conversation,
                replicas,
                write,
                fallback,
                record,
                is_rotation: false,
                unsent: None,
                pending: [true; GROUP_REPLICAS],
            },
            rng,
        )?;
        self.put_clock(conversation, sent_key(conversation), now_ms / 1_000, rng)?;

        // A record of the member carries no tag for its own index, thus
        // another device of the set cannot read it on the group queue. It
        // takes the record on the sync channel (DEV-296).
        self.publish_sync(conversation, app, true, None, now_ms / 1_000, rng)
    }

    /// Takes a record of a group that another device of the set synced
    /// (DEV-296). The device that owns the channels posts a record that a
    /// peer handed to it (GRP-340). Another device applies a roster object
    /// of the member, and keeps each other record as one of the user.
    pub(super) fn apply_synced_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        app: &[u8],
        expires_in: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let parsed = AppMessage::parse(app, umbra_wire::app::Channel::Group)?;

        // DEV-248: a device of an admin sets the timer, and no other.
        let timer = if parsed.kind == AppKind::ConversationTimer {
            let group = self.group_of(conversation)?;
            if group.own_role().is_none_or(|role| role < Role::Admin) {
                return Ok(());
            }
            let Some(seconds) = super::timers::timer_body(parsed.body) else {
                return Ok(());
            };
            Some(seconds)
        } else {
            None
        };

        // DEV-325: a device of an admin sets the forward policy, and no
        // other.
        let policy = if parsed.kind == AppKind::ForwardPolicy {
            let group = self.group_of(conversation)?;
            if group.own_role().is_none_or(|role| role < Role::Admin) {
                return Ok(());
            }
            let Ok(policy) = umbra_wire::app::signal::ForwardPolicy::parse(parsed.body) else {
                return Ok(());
            };
            Some(policy)
        } else {
            None
        };
        let open = self.open_ref()?;
        let reference = super::msg_ref(&open.device_set_key, &parsed.msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let message = MsgRef(
            open.store
                .row_id(umbra_core::store::record::TableId::MESSAGE, &natural),
        );

        // A second copy moves no timer and no deadline.
        if open
            .store
            .get(umbra_core::store::record::TableId::MESSAGE, &message.0)?
            .is_some()
        {
            return Ok(());
        }

        // An edit and a deletion of the user from another device change the
        // message here, and the owner of the channels posts them.
        if matches!(parsed.kind, AppKind::Edit | AppKind::Delete) {
            if self.owns_channels()? {
                self.post_to_group(conversation, parsed.msg_id, app, now_ms, rng)?;
            }

            self.take_group_change(conversation, None, &parsed, now_ms, rng)?;
            return Ok(());
        }

        // A vote of the user from another device moves the count here.
        if parsed.kind == AppKind::PollVote {
            if self.owns_channels()? {
                self.post_to_group(conversation, parsed.msg_id, app, now_ms, rng)?;
            }

            self.take_vote(
                conversation,
                parsed.body,
                super::polls::VOTER_SELF,
                now_ms,
                now_ms / 1_000,
                rng,
            )?;
            return Ok(());
        }

        // DEV-323: an older policy changes nothing and is no row.
        if let Some(policy) = policy {
            if !self.take_group_forward_policy(conversation, &policy, rng)? {
                return Ok(());
            }
        }

        self.store_synced_group(conversation, app, now_ms, rng)?;
        if parsed.kind == AppKind::Poll {
            let open_seconds =
                umbra_wire::app::poll::Poll::parse(parsed.body).map_or(0, |poll| poll.open_seconds);
            self.open_poll(conversation, message, open_seconds, now_ms / 1_000, rng)?;
        }
        if let Some(seconds) = timer {
            self.put_timer(conversation, seconds, now_ms, true, rng)?;
        } else if expires_in > 0 && super::timers::is_timed_kind(parsed.kind) {
            // DEV-244: the sync copy carries the deadline, and the owner of
            // the channels takes it from there (DEV-245).
            let deadline =
                umbra_core::devset::edits::Deadline::from_sync(now_ms / 1_000, expires_in);
            self.put_deadline(conversation, message, deadline, rng)?;
        }

        Ok(())
    }

    /// The store and the post of [`Client::apply_synced_group`].
    fn store_synced_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        app: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let parsed = AppMessage::parse(app, umbra_wire::app::Channel::Group)?;
        let open = self.open_ref()?;
        let reference = super::msg_ref(&open.device_set_key, &parsed.msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open
            .store
            .row_id(umbra_core::store::record::TableId::MESSAGE, &natural);
        if open
            .store
            .get(umbra_core::store::record::TableId::MESSAGE, &row)?
            .is_some()
        {
            return Ok(());
        }
        if self.owns_channels()? {
            if parsed.kind != AppKind::GroupControl {
                self.post_to_group(conversation, parsed.msg_id, app, now_ms, rng)?;
            }
            return Ok(());
        }

        if parsed.kind == AppKind::GroupControl {
            // A re-key of the member moves the device that made it alone,
            // since only it holds the new seed.
            let is_rekey = GroupControl::parse(parsed.body).is_ok_and(|control| {
                control.control_type == umbra_wire::group::control::ControlType::Rekey
            });

            // GRP-076: the rates count on the slot of the record that the
            // owner of the channels built. They count at the time that its
            // `AppMessage` names, and not at the time of this arrival.
            if !is_rekey {
                self.apply_roster_object_of(
                    conversation,
                    parsed.body,
                    parsed.sent_at,
                    now_ms,
                    rng,
                )?;
            }
            return Ok(());
        }

        let limit = self.download_limit_now()?;
        let open = self.open_mut()?;
        let mut kept = Zeroizing::new(app.to_vec());
        if super::keep_reply_as_reference(&mut kept, &open.device_set_key).is_err() {
            return Ok(());
        }

        let plain = stored_message(
            super::OUTGOING,
            Delivery::Accepted,
            conversation,
            open.stamp.next(now_ms),
            &kept,
        );
        let mut batch = open.store.begin();
        batch.put(
            umbra_core::store::record::TableId::MESSAGE,
            row,
            Some(conversation.0),
            &plain,
            rng,
        )?;
        let mut wanted = None;
        if parsed.kind == AppKind::Attachment {
            let (state, descriptor) = super::files::incoming_state_row(parsed.body, limit);
            batch.put(
                super::files::FILE_STATE,
                row,
                Some(conversation.0),
                &state,
                rng,
            )?;
            wanted = descriptor;
        }

        batch.commit()?;
        let message = MsgRef(row);
        if let Some(descriptor) = wanted {
            self.files.downloads.push_back(super::files::DownloadJob {
                message,
                descriptor: Box::new(descriptor),
            });
        }

        self.events.push_back(crate::Event::Delivery {
            message,
            delivery: Delivery::Accepted,
        });

        Ok(())
    }

    /// The two replicas of a group, or none before both `GNEW` answers.
    fn group_replicas_of(group: &Group) -> Result<Option<[GroupReplica; GROUP_REPLICAS]>, Error> {
        let Some(replicas) = group.replicas() else {
            return Ok(None);
        };

        let mut out = [GroupReplica {
            relay: [0; 32],
            group_queue_id: [0; 32],
        }; GROUP_REPLICAS];
        for (which, slot) in out.iter_mut().enumerate() {
            let reference = replicas.reference(which).ok_or(Error::Integrity)?;
            *slot = GroupReplica {
                relay: reference.relay_id,
                group_queue_id: reference.group_queue_id,
            };
        }

        Ok(Some(out))
    }

    /// Removes a member and rotates in the same action (`GRP-264`). The
    /// roster object goes out under the epoch that stands, and the
    /// epoch-key record after it.
    pub fn remove_from_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        index: u16,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let object = self
            .group_of(conversation)?
            .remove_object(index)
            .map_err(|_| Error::Malformed)?;
        if !self.roster_takes(conversation, &object, now_ms)? {
            return Err(Error::Malformed);
        }

        self.post_own_object(conversation, &object, now_ms, rng)?;
        self.rotate_group(conversation, now_ms, rng)
    }

    /// Gives a role to a member (§11.9.2). The granting epoch goes out
    /// before it applies here (`GRP-389`). A member that rises to `admin`
    /// takes the owner credentials in the record after it (`GRP-298`), and
    /// a member that falls below `admin` leaves with credentials that the
    /// relay still takes, thus this admin draws new ones (`GRP-401`).
    pub fn set_group_role<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        index: u16,
        role: Role,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        let group = self.group_of(conversation)?;
        let held = group
            .roster()
            .member(index)
            .filter(|member| member.active)
            .ok_or(Error::NotFound)?
            .role;
        if index == group.own_index() {
            return Err(Error::Malformed);
        }

        // GRP-441: a grant of the role that a member holds goes only where
        // it repairs the path to that role.
        if held == role {
            drop(group);
            self.repair_path(conversation, index, now_ms, rng)?;
            return Ok(());
        }

        // The owner credentials travel with the admin roles, thus a device
        // that holds none gives no such role.
        if (held >= Role::Admin || role >= Role::Admin) && group.owner(0).is_none() {
            return Err(Error::Malformed);
        }

        let object = group
            .grant(index, role, rng)
            .map_err(|_| Error::Malformed)?;
        drop(group);

        // GRP-304, GRP-051: a grant above `ROLE_HOLDER_MAX` or below the
        // owner floor applies at no member.
        if !self.roster_takes(conversation, &object, now_ms)? {
            return Err(Error::Malformed);
        }

        // The grant and the delivery of the owner credentials are two
        // writes. The store names the delivery first, thus a stop or a
        // fault between them leaves it owed, and `groups_owing_owners`
        // sends it (`GRP-298`).
        let is_rise = held < Role::Admin && role >= Role::Admin;
        if is_rise {
            let mut owed = self.gkey_row(conversation)?;
            owed.owe(index);
            self.put_gkey_row(conversation, &owed, rng)?;
        }

        self.post_own_object(conversation, &object, now_ms, rng)?;
        if is_rise {
            self.deliver_owed_owners(conversation, now_ms, rng)?;
            let group = self.group_of(conversation)?;
            self.note_owners(conversation, &group, rng)?;
        } else if held >= Role::Admin && role < Role::Admin {
            self.rotate_owners(conversation, now_ms, rng)?;
        }

        Ok(())
    }

    /// Queues one record that this group built for each replica.
    fn queue_group_record<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        record: Vec<u8>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(replicas) = Self::group_replicas_of(group)? else {
            return Ok(());
        };

        let write = group.credentials().ok_or(Error::Integrity)?.write_secret();
        let fallback = group.previous_credentials().map(|held| held.write_secret());
        self.keep_post(
            GroupPost {
                message: None,
                conversation,
                replicas,
                write,
                fallback,
                record,
                is_rotation: false,
                unsent: None,
                pending: [true; GROUP_REPLICAS],
            },
            rng,
        )?;
        self.put_clock(conversation, sent_key(conversation), now_ms / 1_000, rng)
    }

    /// Draws new owner credentials, moves each replica to them with a
    /// `GKEY` under the ones they replace, and hands them to each other
    /// admin (`GRP-401`, `WIR-522`, `GRP-400`).
    pub fn rotate_owners<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(());
        }

        self.groups.owner_backoff.remove(&conversation);
        if self.group_closed(conversation)? {
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        if Self::group_replicas_of(&group)?.is_none() {
            return Ok(());
        }

        let old = group.replace_owners(rng).map_err(|_| Error::Malformed)?;

        // GRP-401: the credentials that the new ones replace authorize the
        // `GKEY` that carries the new `own_pk`, and no other party holds
        // them for this device. They go to the store before the group row
        // loses them. They stay until that `GKEY` arrived at each replica,
        // thus a run that ends first sends it again.
        let mut held = self.gkey_row(conversation)?;
        for (replaced, before) in held.replaced.iter_mut().zip(&old) {
            replaced.push(secret_of(before.expose())?);
            let excess = replaced.len().saturating_sub(OWNER_HELD_MAX);
            replaced.drain(..excess);
        }

        // The row names each admin before the group row takes the new
        // credentials. A fault after that leaves each delivery owed, and
        // no admin stays with credentials that the replicas take no more.
        for member in group.roster().active() {
            if member.role >= Role::Admin && member.index != group.own_index() {
                held.owe(member.index);
            }
        }

        self.put_gkey_row(conversation, &held, rng)?;
        self.save_group(conversation, &group, rng)?;
        self.queue_gkeys(conversation, &group, true)?;
        self.deliver_owed_owners(conversation, now_ms, rng)?;

        self.note_owners(conversation, &group, rng)
    }

    /// Queues the owner credentials for each member that the store names
    /// as owed, and removes each name after its record is in the store
    /// (`GRP-298`, `GRP-401`). A named member that is no active admin gets
    /// nothing: its grant did not apply, or a later object took the role.
    fn deliver_owed_owners<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let owed = self.gkey_row(conversation)?.owed;
        if owed.is_empty() {
            return Ok(());
        }

        let group = self.group_of(conversation)?;
        if group.owner(0).is_none() {
            return Ok(());
        }

        for index in owed {
            let is_admin = group
                .roster()
                .member(index)
                .is_some_and(|member| member.active && member.role >= Role::Admin);
            if is_admin && index != group.own_index() {
                let record = group
                    .owner_delivery(index, rng)
                    .map_err(|_| Error::Malformed)?;
                self.queue_group_record(conversation, &group, record, now_ms, rng)?;
            }

            // The row is read again: the queue step can write it.
            let mut held = self.gkey_row(conversation)?;
            held.owed.retain(|other| *other != index);
            self.put_gkey_row(conversation, &held, rng)?;
        }

        Ok(())
    }

    /// Whether this device is an owner and an owner stayed silent for
    /// `GROUP_SILENT_EVICT` while the group holds no more than `OWNER_MIN`
    /// owners, thus the group needs another owner before that one can go
    /// (`GRP-168`, `GRP-184`).
    pub fn owner_needed(&self, conversation: ConversationId, now_ms: u64) -> Result<bool, Error> {
        let group = self.group_of(conversation)?;
        let now = now_ms / 1_000;
        if group.own_role() != Some(Role::Owner) {
            return Ok(false);
        }

        let roster = group.roster();
        let owners = roster.owner_count();
        for member in roster.active() {
            if member.role != Role::Owner || member.index == group.own_index() {
                continue;
            }

            let seen = self.clock(&Self::member_key(conversation, member.index))?;
            let is_silent = seen.is_some_and(|at| now.saturating_sub(at) >= GROUP_SILENT_EVICT);
            if is_silent
                && PresenceTracker::eviction(member.role, roster.active_count(), owners)
                    == Eviction::HoldForOwners
            {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Keeps one entry of the authority path of a group: a granting epoch,
    /// or the re-key of a role holder (`GRP-068`, `GRP-427`).
    pub(super) fn note_grant<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        control: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let row = self.path_row(conversation, control)?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(GROUP_GRANTS, row, Some(conversation.0), control, rng)?;

        Ok(batch.commit()?)
    }

    /// The row of one entry of the authority path of a group, under the
    /// group and the roster epoch of the entry.
    fn path_row(&self, conversation: ConversationId, entry: &[u8]) -> Result<RowId, Error> {
        let epoch = umbra_core::group::roster::Roster::path_epoch(entry)?;
        let key = [conversation.0.as_slice(), &epoch.to_be_bytes()].concat();

        Ok(self.open_ref()?.store.row_id(GROUP_GRANTS, &key))
    }

    /// Each entry of the authority path of a group that this device keeps.
    fn path_rows(&self, conversation: ConversationId) -> Result<Vec<(RowId, Vec<u8>)>, Error> {
        let store = &self.open_ref()?.store;

        Ok(store.list(GROUP_GRANTS, Some(&conversation.0))?)
    }

    /// The last roster object of this device in a group (`GRP-119`).
    fn own_epoch(&self, conversation: ConversationId) -> Result<Option<Vec<u8>>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(OWN_EPOCH, &conversation.0);

        Ok(store.get(OWN_EPOCH, &row)?)
    }

    /// The last roster object of this device and its row in the grant
    /// table, when it is the re-key that moved the role of this member and
    /// no kept entry names the index of that role (`GRP-427`). A device
    /// before that rule kept no such re-key, and that object is its one
    /// copy. The group loads only when that object is a re-key.
    fn unkept_own_rekey(
        &self,
        conversation: ConversationId,
    ) -> Result<Option<(RowId, Vec<u8>)>, Error> {
        let Some(object) = self.own_epoch(conversation)? else {
            return Ok(None);
        };
        if !GroupControl::parse(&object)
            .is_ok_and(|control| control.control_type == ControlType::Rekey)
        {
            return Ok(None);
        }

        let group = self.group_of(conversation)?;
        let rows = self.path_rows(conversation)?;
        let kept: Vec<&[u8]> = rows.iter().map(|(_, bytes)| bytes.as_slice()).collect();
        if !group
            .roster()
            .lacks_rekey(&kept, group.own_index(), &object)
        {
            return Ok(None);
        }

        Ok(Some((self.path_row(conversation, &object)?, object)))
    }

    /// The roster key of the creator of a group (`GRP-062`, `GRP-428`). A
    /// roster stored before it kept that key takes it from the authority
    /// path that this device keeps.
    pub(super) fn creator_roster_pk(
        &self,
        conversation: ConversationId,
        group: &mut Group,
    ) -> Result<Vec<u8>, Error> {
        if let Some(key) = group.roster().creator_roster_pk() {
            return Ok(key.to_vec());
        }

        let rows = self.path_rows(conversation)?;
        let path: Vec<&[u8]> = rows.iter().map(|(_, bytes)| bytes.as_slice()).collect();
        group.creator_roster_pk(&path).ok_or(Error::Integrity)
    }

    /// The authority path of the current roles of a group, from the grants
    /// that this device keeps. Each grant on no path leaves (`GRP-069`).
    pub(crate) fn authority_path(
        &mut self,
        conversation: ConversationId,
        group: &Group,
    ) -> Result<Vec<u8>, Error> {
        let (path, gone) = self.path_of(conversation, group, None)?;
        if !gone.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in gone {
                batch.delete(GROUP_GRANTS, row);
            }

            batch.commit()?;
        }

        Ok(path)
    }

    /// The authority path of the current roles of a group with `extra` on
    /// it, and each kept row that is on no path. `extra` is an entry that
    /// this device does not keep yet.
    fn path_of(
        &self,
        conversation: ConversationId,
        group: &Group,
        extra: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<RowId>), Error> {
        let rows = self.path_rows(conversation)?;
        let mut grants: Vec<&[u8]> = rows.iter().map(|(_, bytes)| bytes.as_slice()).collect();

        // GRP-427: a re-key that this device made before it kept them is
        // in its last roster object alone. The next roster object of this
        // device keeps it in the table (`Client::seal_own_object`).
        let own_rekey = self.own_epoch(conversation)?.filter(|object| {
            group
                .roster()
                .lacks_rekey(&grants, group.own_index(), object)
        });
        if let Some(own_rekey) = &own_rekey {
            grants.push(own_rekey);
        }
        grants.extend(extra);

        let (path, kept) = group
            .roster()
            .authority_path(&grants)
            .map_err(|_| Error::Integrity)?;
        let gone = rows
            .iter()
            .enumerate()
            .filter(|(position, _)| !kept.contains(position))
            .map(|(_, (row, _))| *row)
            .collect();

        Ok((path, gone))
    }

    /// Gives each role holder that the authority path of this device does
    /// not back its role again, where the grant repairs that path
    /// (`GRP-443`).
    pub(super) fn repair_paths<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut group = self.group_of(conversation)?;
        if group.own_role().is_none_or(|role| role < Role::Admin) {
            return Ok(());
        }
        let Ok(creator_pk) = self.creator_roster_pk(conversation, &mut group) else {
            return Ok(());
        };
        let Ok((path, _)) = self.path_of(conversation, &group, None) else {
            return Ok(());
        };

        for index in group.roster().unbacked(&path, &creator_pk) {
            self.repair_path(conversation, index, now_ms, rng)?;
        }

        Ok(())
    }

    /// Gives the member at `index` the role that it holds again, when the
    /// authority path of this device does not back that role and the path
    /// with that grant backs it (`GRP-441`). A check that fails leaves the
    /// path as it is.
    fn repair_path<R: CryptoRng + umbra_crypto::rand_core::TryCryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        index: u16,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.group_closed(conversation)? {
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        let held = group
            .roster()
            .member(index)
            .filter(|member| member.active && member.role >= Role::Moderator)
            .map(|member| member.role);
        let Some(role) = held.filter(|_| index != group.own_index()) else {
            return Ok(());
        };
        let Ok(creator_pk) = self.creator_roster_pk(conversation, &mut group) else {
            return Ok(());
        };
        let Ok((path, _)) = self.path_of(conversation, &group, None) else {
            return Ok(());
        };
        if group.roster().path_backs(&path, &creator_pk, index) {
            return Ok(());
        }

        // The grant needs a path for this granter, and an entry of another
        // holder can break the path. Thus the path with the grant decides.
        let Ok(object) = group.grant(index, role, rng) else {
            return Ok(());
        };
        let control = GroupControl::parse(&object)?;
        let own = group.own_index();
        if group.apply_control(&control, own, now_ms / 1_000).is_err() {
            return Ok(());
        }
        let Ok((after, _)) = self.path_of(conversation, &group, Some(&object)) else {
            return Ok(());
        };
        if !group.roster().path_backs(&after, &creator_pk, index) {
            return Ok(());
        }

        self.post_own_object(conversation, &object, now_ms, rng)?;
        Ok(())
    }

    /// The admins of a group now, which hold its owner credentials.
    fn admins_of(group: &Group) -> Vec<u16> {
        group
            .roster()
            .active()
            .filter(|member| member.role >= Role::Admin)
            .map(|member| member.index)
            .collect()
    }

    /// Records the admins that hold the owner credentials of this device.
    fn note_owners<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        rng: &mut R,
    ) -> Result<(), Error> {
        let set: Vec<u8> = Self::admins_of(group)
            .iter()
            .flat_map(|index| index.to_be_bytes())
            .collect();
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_OWNERS, &conversation.0);
        let mut batch = open.store.begin();
        batch.put(GROUP_OWNERS, row, Some(conversation.0), &set, rng)?;

        Ok(batch.commit()?)
    }

    /// Each group whose owner credentials a member holds that is no admin
    /// now, when this device is the admin of the lowest index, after its
    /// backoff (`GRP-402`). A group seen for the first time records its
    /// admins and owes nothing.
    pub fn groups_owing_owners<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Vec<ConversationId>, Error> {
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            // The group loads first, thus a row that does not restore ends
            // no scan at the state check.
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            if self.group_closed(conversation)? {
                continue;
            }

            if group.owner(0).is_none() || group.own_role().is_none_or(|role| role < Role::Admin) {
                continue;
            }

            // A delivery that an earlier call left owed goes now. A fault of
            // one group stops no scan of the other groups, and its delivery
            // stays owed.
            if self.owns_channels()? {
                match self.deliver_owed_owners(conversation, now_ms, rng) {
                    Err(error @ (Error::Storage | Error::Locked | Error::Closed)) => {
                        return Err(error)
                    }
                    Err(Error::Integrity) => self.note_integrity_fault(),
                    _ => {}
                }
            }

            let row = {
                let store = &self.open_ref()?.store;
                let key = store.row_id(GROUP_OWNERS, &conversation.0);
                store.get(GROUP_OWNERS, &key)?
            };
            let Some(held) = row else {
                self.note_owners(conversation, &group, rng)?;
                continue;
            };

            let admins = Self::admins_of(&group);
            let gone: Vec<u16> = held
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .filter(|index| !admins.contains(index))
                .collect();
            // GRP-402: one admin acts, the one of the lowest index, thus two
            // admins draw no two sets for one departure.
            if gone.is_empty() || admins.first() != Some(&group.own_index()) {
                self.groups.owner_backoff.remove(&conversation);
                continue;
            }

            // A member that fell below `admin` has an admin that took the
            // role and draws new credentials at once (`GRP-401`). This admin
            // waits for its record, and acts only when none came.
            let roster = group.roster();
            let was_demoted = gone
                .iter()
                .all(|index| roster.member(*index).is_some_and(|member| member.active));
            match self.groups.owner_backoff.get(&conversation) {
                Some(at) if now >= *at => due.push(conversation),
                Some(_) => {}
                None => {
                    let wait = if was_demoted { ROSTER_RATE_LIMIT } else { 0 };
                    let at = now
                        .saturating_add(wait)
                        .saturating_add(group.rotation_delay(rng));
                    self.groups.owner_backoff.insert(conversation, at);
                }
            }
        }

        Ok(due)
    }

    /// Leaves a group (`GRP-067`). The member that leaves rotates nothing,
    /// because `GRP-356` bars the index each trigger excludes.
    pub fn leave_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels acts for the member in
        // each group.
        if !self.owns_channels()? {
            return Err(Error::NotFound);
        }

        // GRP-067: the last owner of a group that holds another member
        // gives `owner` to one of them first. This call refuses its
        // self-removal as it refuses each act that the roles forbid.
        let object = self
            .group_of(conversation)?
            .leave_object()
            .map_err(|_| Error::Malformed)?;
        if !self.roster_takes(conversation, &object, now_ms)? {
            return Err(Error::Malformed);
        }

        self.post_own_object(conversation, &object, now_ms, rng)?;

        Ok(())
    }

    /// Applies a roster object of this device that no record of it
    /// carries: the device does not own the channels, or the group holds
    /// no queues yet.
    fn apply_own_roster_object<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        object: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Applied, Error> {
        self.apply_roster_object_of(conversation, object, now_ms, now_ms, rng)
    }

    /// Applies a roster object of this member whose record a device of the
    /// set built at `built_ms`. The rates of `GRP-076` count on the slot of
    /// that record, which each other member reads from its header.
    fn apply_roster_object_of<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        object: &[u8],
        built_ms: u64,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Applied, Error> {
        let mut group = self.group_of(conversation)?;
        let control = GroupControl::parse(object)?;
        let forks = group.roster().forks().len();
        let slot = group.slot_of_record(built_ms / 1_000);
        let applied = group.apply_control_at(&control, group.own_index(), slot, now_ms / 1_000);
        self.note_forks(conversation, &group, forks, now_ms, rng)?;
        let applied = applied.map_err(|_| Error::Malformed)?;
        self.save_group(conversation, &group, rng)?;
        self.after_roster_object(conversation, &group, object, &applied, now_ms, rng)?;

        Ok(applied)
    }

    /// The steps after a roster object of this member applied and its group
    /// went to the store.
    fn after_roster_object<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        object: &[u8],
        applied: &Applied,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if group.roster().keeps_for_path(applied) {
            self.note_grant(conversation, object, rng)?;
        }

        self.roster_moved(conversation, applied, now_ms / 1_000, rng)?;
        self.drop_passed_adds(conversation)?;

        // DEV-301: a re-key item that waited for this roster object
        // applies now, and DEV-303: a key that waited installs now.
        self.retry_rekey_items(now_ms, rng)?;
        self.retry_epoch_keys(conversation, now_ms, rng)
    }

    /// Starts the next epoch of a group and queues its epoch-key record
    /// for each replica (§11.4.1). A group with no queue yet, a closed
    /// group, and a group this device may no longer rotate give no record.
    /// A rotation that fails for another cause leaves a trigger with no
    /// answer, and the caller hears of it.
    pub fn rotate_group<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(());
        }

        self.groups.backoff.remove(&conversation);
        if self.group_closed(conversation)? {
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(());
        };

        // The relay may not hold the pair of the epoch that ends either,
        // when no admin sent its `GKEY` yet.
        let fallback = group.previous_credentials().map(|held| held.write_secret());
        let rotation = match group.rotate(now_ms / 1_000, rng) {
            Ok(rotation) => rotation,
            // GRP-356: an index that left the active set rotates nothing.
            // GRP-422: a rotation waits for the KEM key of each member.
            Err(_) if group.own_role().is_none() || group.lacks_member_key() => return Ok(()),
            Err(_) => return Err(Error::Malformed),
        };

        // The new epoch and its record go to the store in one batch. A
        // device that held the epoch with no record would move each
        // replica to a pair that no other member holds.
        let mut writes = self.group_writes(conversation, &group)?;
        match rotation.carrier {
            EpochCarrier::Inline(record) => {
                let mut post = GroupPost {
                    message: None,
                    conversation,
                    replicas,
                    write: rotation.write,
                    fallback,
                    record,
                    is_rotation: true,
                    unsent: None,
                    pending: [true; GROUP_REPLICAS],
                };
                writes.extend(self.unsent_writes(&mut post, rng)?);
                self.commit_writes(writes, rng)?;
                self.groups.posts.push_back(post);
            }
            // GRP-283: the slots go on the chunk path, and the record that
            // names them follows the upload. The store keeps the slots
            // until then, thus a new run starts the upload again.
            EpochCarrier::Chunked(chunked) => {
                let upload = EpochUpload {
                    conversation,
                    epoch: rotation.epoch,
                    chunked,
                    write: rotation.write,
                    fallback,
                    tries: 0,
                };
                let row = self.upload_row(conversation)?;
                writes.push(RowWrite::Put(
                    OWN_EPOCH,
                    row,
                    Some(conversation.0),
                    upload.stored(),
                ));
                self.commit_writes(writes, rng)?;
                self.groups.epoch_uploads.push_back(upload);
            }
        }

        self.put_clock(conversation, sent_key(conversation), now_ms / 1_000, rng)
    }

    /// The next slot object that waits for the chunk path.
    pub fn take_epoch_upload(&mut self) -> Option<EpochUpload> {
        self.groups.offered = false;
        self.groups.epoch_uploads.pop_front()
    }

    /// Posts the epoch-key record of a chunked rotation, after its slot
    /// object reached the chunk path under `descriptor` (`GRP-283`). A
    /// `GKEY` follows it, as after an inline record (`GRP-406`).
    pub fn post_chunked_epoch<R: CryptoRng + ?Sized>(
        &mut self,
        upload: &EpochUpload,
        descriptor: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let group = self.group_of(upload.conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(());
        };

        let row = self.upload_row(upload.conversation)?;
        let Ok(record) = group.chunked_record(upload.epoch, &upload.chunked, descriptor) else {
            // The group left the epoch of the upload, thus its slots go.
            self.commit_writes(vec![RowWrite::Delete(OWN_EPOCH, row)], rng)?;
            return Err(Error::Malformed);
        };

        // The record takes the place of the kept slots in one batch.
        let mut post = GroupPost {
            message: None,
            conversation: upload.conversation,
            replicas,
            write: secret_of(upload.write.expose())?,
            fallback: upload
                .fallback
                .as_ref()
                .map(|held| secret_of(held.expose()))
                .transpose()?,
            record,
            is_rotation: true,
            unsent: None,
            pending: [true; GROUP_REPLICAS],
        };
        let mut writes = self.unsent_writes(&mut post, rng)?;
        writes.push(RowWrite::Delete(OWN_EPOCH, row));
        self.commit_writes(writes, rng)?;
        self.groups.posts.push_back(post);
        self.put_clock(
            upload.conversation,
            sent_key(upload.conversation),
            now_ms / 1_000,
            rng,
        )
    }

    /// Takes back a slot object whose upload failed, below the limit. At the
    /// limit this run gives the upload up, and the kept slots stay in the
    /// store: they hold the `GKEY` back (`GRP-362`), and the next run starts
    /// the upload again (`GRP-406`).
    pub fn epoch_upload_failed(&mut self, mut upload: EpochUpload) {
        upload.tries = upload.tries.saturating_add(1);
        if upload.tries < EPOCH_UPLOAD_TRIES {
            self.groups.epoch_uploads.push_back(upload);
        }
    }

    /// The row that keeps the slot object of a chunked rotation.
    fn upload_row(&self, conversation: ConversationId) -> Result<RowId, Error> {
        let store = &self.open_ref()?.store;

        Ok(store.row_id(OWN_EPOCH, &upload_key(conversation)))
    }

    fn drop_epoch_upload(&mut self, conversation: ConversationId) -> Result<(), Error> {
        let row = self.upload_row(conversation)?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.delete(OWN_EPOCH, row);

        Ok(batch.commit()?)
    }

    /// Puts the slot object of each chunked rotation that an earlier run
    /// left back into the work list. One of an epoch that the group left
    /// goes.
    fn requeue_epoch_uploads(&mut self) -> Result<(), Error> {
        for conversation in self.group_conversations()? {
            let waits = &self.groups.epoch_uploads;
            if waits.iter().any(|held| held.conversation == conversation) {
                continue;
            }

            let row = self.upload_row(conversation)?;
            let Some(plain) = self.open_ref()?.store.get(OWN_EPOCH, &row)? else {
                continue;
            };

            let plain = Zeroizing::new(plain);
            let upload = EpochUpload::restore(conversation, &plain);
            let epoch = self.scanned_group(conversation)?.map(|group| group.epoch());
            match upload {
                Some(upload) if epoch == Some(upload.epoch) => {
                    self.groups.epoch_uploads.push_back(upload);
                }
                Some(_) => self.drop_epoch_upload(conversation)?,
                None => {
                    self.note_integrity_fault();
                    self.drop_epoch_upload(conversation)?;
                }
            }
        }

        Ok(())
    }

    /// The next chunk of a chunked epoch-key record to fetch.
    pub fn take_epoch_chunk(&mut self) -> Option<(ConversationId, WantedChunk)> {
        self.groups.offered = false;
        self.groups.epoch_chunks.pop_front()
    }

    /// Installs an epoch from the one chunk that holds the slot of this
    /// member (`GRP-284`), and takes each record that waited for it.
    pub fn install_epoch_chunk<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        wanted: &WantedChunk,
        block: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<MsgRef>, Error> {
        let mut group = self.group_of(conversation)?;
        let before = Before::of(&group);
        group
            .install_chunk(wanted, block, now_ms / 1_000)
            .map_err(|_| Error::Integrity)?;
        let released: VecDeque<Outcome> = group.retry_held(now_ms / 1_000).into();
        self.take_outcomes(conversation, group, released, before, true, now_ms, rng)
    }

    /// The `GKEY` that follows an accepted epoch-key record at one replica
    /// (`GRP-361`). A rotator that holds no owner credential sends none,
    /// and an admin sends it under `GRP-363` instead.
    pub fn group_rekey_for(
        &self,
        conversation: ConversationId,
        relay: &[u8; 32],
    ) -> Result<Option<GroupRekey>, Error> {
        let group = self.group_of(conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(None);
        };
        let Some(which) = replicas.iter().position(|held| held.relay == *relay) else {
            return Ok(None);
        };

        let (Some(own), Some(credentials), Some(reference)) =
            (group.owner(which), group.credentials(), replicas.get(which))
        else {
            return Ok(None);
        };

        Ok(Some(GroupRekey {
            relay: *relay,
            group_queue_id: reference.group_queue_id,
            own: secret_of(own.expose())?,
            next_own_pk: None,
            read_pk: credentials.read_public(),
            write_pk: credentials.write_public(),
        }))
    }

    /// Whether this device holds the owner credential of the replica at
    /// `relay` and knows of no `GKEY` of the current epoch that arrived
    /// there (`GRP-361`, `GRP-363`). Until that `GKEY` arrives the replica
    /// refuses the pair of the epoch, and that refusal closes no group
    /// (`GRP-210`).
    pub fn group_owes_rekey(
        &self,
        conversation: ConversationId,
        relay: &[u8; 32],
    ) -> Result<bool, Error> {
        // The same checks as `group_rekey_for`, with no copy of the owner
        // credential.
        let group = self.group_of(conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(false);
        };
        let Some(which) = replicas.iter().position(|held| held.relay == *relay) else {
            return Ok(false);
        };
        let (Some(_), Some(credentials)) = (group.owner(which), group.credentials()) else {
            return Ok(false);
        };

        let taken = self
            .gkey_row(conversation)?
            .taken
            .get(which)
            .copied()
            .flatten();
        Ok(taken != Some(credentials.write_public()))
    }

    /// The upload of the snapshot of a join failed. The view reads the
    /// joiner list again and offers the press that sends it again.
    pub fn snapshot_failed(&mut self, from: ConversationId) {
        self.events.push_back(Event::GroupJoiner { from });
    }

    /// The active members of a group in index order (§11.9).
    pub fn group_members(&self, conversation: ConversationId) -> Result<Vec<GroupMember>, Error> {
        let group = self.group_of(conversation)?;
        let store = &self.open_ref()?.store;
        let mut members = Vec::new();
        for member in group.roster().active() {
            let row = store.row_id(GROUP_MEMBER, &Self::member_key(conversation, member.index));
            let contact = store
                .get(GROUP_MEMBER, &row)?
                .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
                .map(ConversationId);
            members.push(GroupMember {
                index: member.index,
                role: member.role,
                is_self: member.index == group.own_index(),
                contact,
            });
        }

        Ok(members)
    }

    /// The contact behind each index that left the group, where this device
    /// knows it. A group reuses no index (`GRP-306`), thus the name of a
    /// contact stays right for its earlier messages.
    pub fn former_member_contacts(
        &self,
        conversation: ConversationId,
    ) -> Result<Vec<(u16, ConversationId)>, Error> {
        let group = self.group_of(conversation)?;
        let store = &self.open_ref()?.store;
        let active: Vec<u16> = group.roster().active().map(|member| member.index).collect();
        let mut former = Vec::new();
        for index in 0..group.roster().next_index().unwrap_or(0) {
            if active.contains(&index) {
                continue;
            }

            let row = store.row_id(GROUP_MEMBER, &Self::member_key(conversation, index));
            let contact = store
                .get(GROUP_MEMBER, &row)?
                .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok());
            if let Some(contact) = contact {
                former.push((index, ConversationId(contact)));
            }
        }

        Ok(former)
    }

    fn member_key(conversation: ConversationId, index: u16) -> Vec<u8> {
        let mut key = Vec::with_capacity(18);
        key.extend_from_slice(&conversation.0);
        key.extend_from_slice(&index.to_be_bytes());
        key
    }

    /// The key of the row that holds the hash of the roster key that the
    /// offer of one contact named as its admin.
    pub(super) fn offer_key(conversation: ConversationId, from: ConversationId) -> Vec<u8> {
        [conversation.0.as_slice(), b"offer-admin", from.0.as_slice()].concat()
    }

    /// Ends what the join of a group leaves behind once this device is a
    /// member. That is the key of the admin of each offer, and each offer
    /// and each wait of another contact for that group. `GRP-153` would
    /// refuse such an offer and such a wait.
    fn other_joins(
        &self,
        conversation: ConversationId,
        group_id: &[u8; 32],
        joined: RowId,
    ) -> Result<Vec<(TableId, RowId)>, Error> {
        let mut gone = Vec::new();
        for row in self.join_rows()? {
            if row == joined {
                continue;
            }

            let ended = match self.join_entry(&row) {
                Ok(Some(JoinEntry::Offer { group_id: held, .. })) => held == *group_id,
                Ok(Some(JoinEntry::Waiting { .. } | JoinEntry::Admitted { .. })) => {
                    self.join_group_id(&row)? == Some(*group_id)
                }
                _ => false,
            };
            if ended {
                gone.push((GROUP_JOIN, row));
            }
        }

        let store = &self.open_ref()?.store;
        for (row, value) in store.list(GROUP_MEMBER, Some(&conversation.0))? {
            // A contact behind a member is 16 bytes, and a key hash is 32.
            if value.len() == 32 {
                gone.push((GROUP_MEMBER, row));
            }
        }

        Ok(gone)
    }

    /// The group that a row of the join table names.
    fn join_group_id(&self, row: &RowId) -> Result<Option<[u8; 32]>, Error> {
        let store = &self.open_ref()?.store;
        Ok(store
            .get(GROUP_JOIN, row)?
            .map(Zeroizing::new)
            .and_then(|plain| plain.get(17..49)?.try_into().ok()))
    }

    /// Keeps a contact that is a member of a group under a key of its own.
    #[cfg(test)]
    pub(crate) fn note_contact_in<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        tag: &[u8],
        contact: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let key = [conversation.0.as_slice(), tag].concat();
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_MEMBER, &key);
        let mut batch = open.store.begin();
        batch.put(GROUP_MEMBER, row, Some(conversation.0), &contact.0, rng)?;

        Ok(batch.commit()?)
    }

    /// The contacts of this device that are members of a group, as far as
    /// this device knows them: the one that brought it in, and the ones
    /// that an admin of this device added.
    pub(super) fn contacts_in(
        &self,
        conversation: ConversationId,
    ) -> Result<Vec<ConversationId>, Error> {
        let store = &self.open_ref()?.store;
        let mut out = Vec::new();
        for (_, value) in store.list(GROUP_MEMBER, Some(&conversation.0))? {
            if let Ok(id) = <[u8; 16]>::try_from(value.as_slice()) {
                let contact = ConversationId(id);
                if !out.contains(&contact) {
                    out.push(contact);
                }
            }
        }

        Ok(out)
    }

    /// Names the contact behind a member index that an admin of this
    /// device added.
    fn note_member_contact<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        index: u16,
        contact: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open
            .store
            .row_id(GROUP_MEMBER, &Self::member_key(conversation, index));
        let mut batch = open.store.begin();
        batch.put(GROUP_MEMBER, row, Some(conversation.0), &contact.0, rng)?;

        Ok(batch.commit()?)
    }

    /// The next `GKEY` that waits for the run of the group queues.
    pub fn take_group_rekey(&mut self) -> Option<GroupRekey> {
        self.groups.offered = false;
        self.groups.rekeys.pop_front()
    }

    /// Drops each held record of each group that waited past its bound,
    /// and shows the gap, though no record of that group arrived since
    /// (`GRP-253`, `GRP-254`).
    pub fn expire_group_holds<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.groups.offered = false;
        let now = now_ms / 1_000;

        // GRP-196: each kept record that a replica did not take goes again
        // after its wait.
        self.resend_group_posts(now, rng)?;

        // One sweep a minute: a hold ends at its hour, and the window moves
        // by the slot. A clock check forces one (`clock_check`).
        let swept_at = self.groups.swept_at;
        if (swept_at..swept_at.saturating_add(60)).contains(&now) {
            return Ok(());
        }

        self.groups.swept_at = now;
        let swept = self.sweep_taken(now);
        self.defer_fault(swept.err());
        let mut released_any = false;
        for conversation in self.group_conversations()? {
            // A group that fails here stops no other group.
            let Ok(mut group) = self.group_of(conversation) else {
                continue;
            };

            if group.expire_held(now) > 0 {
                let _ = self.save_group(conversation, &group, rng);
                let _ = self.delivery_gap(conversation, now_ms, rng);
            }

            // GRP-229: a held record whose slot came inside the window
            // opens now, after a clock movement or as the window moved.
            if group.holds_openable(now) {
                let before = Before::of(&group);
                let released: VecDeque<Outcome> = group.retry_held(now).into();
                if !released.is_empty() {
                    released_any = true;
                    let _ = self.take_outcomes(
                        conversation,
                        group,
                        released,
                        before,
                        false,
                        now_ms,
                        rng,
                    );
                    let Ok(stored) = self.group_of(conversation) else {
                        continue;
                    };

                    group = stored;
                }
            }

            // GRP-345: a re-key that a rate or an open index held back goes
            // again. A fault of it stops no other group.
            if self.rekey_waits(conversation).unwrap_or(false)
                && self.owns_channels().unwrap_or(false)
            {
                let _ = self.rekey_group(conversation, now_ms, rng);
                let Ok(stored) = self.group_of(conversation) else {
                    continue;
                };

                group = stored;
            }

            // IMP-080: the `clock` line leaves with its condition.
            let suspect = group.holds_clock_suspect(now);
            let changed = if suspect {
                self.groups.clock_suspect.insert(conversation)
            } else {
                self.groups.clock_suspect.remove(&conversation)
            };
            if changed {
                self.events.push_back(Event::Conversations);
            }

            // GRP-443: a snapshot whose path backs each role again goes.
            let _ = self.repair_snapshot_path(conversation, now_ms, rng);

            // GRP-433: a recovery of the roster that took no snapshot asks
            // again. A fault of it stops no other group.
            let _ = self.ask_roster_again(conversation, now_ms, rng);

            // GRP-434: a roster object of this device that an epoch displaced
            // while the group was closed goes now that the group is open.
            let _ = self.repost_marked(conversation, now_ms, rng);
        }

        // DEV-309: a roster object that a retry released can be the one that
        // a held re-key item waits for.
        if released_any {
            let _ = self.retry_rekey_items(now_ms, rng);
        }

        Ok(())
    }

    /// The clock check of `GRP-229` after a clock movement: a sweep of the
    /// held records at once.
    pub fn clock_check<R: CryptoRng + ?Sized>(&mut self, now_ms: u64, rng: &mut R) {
        self.groups.swept_at = 0;
        let _ = self.expire_group_holds(now_ms, rng);

        // GRP-396: no silence counts across the movement.
        let _ = self.restart_silence(now_ms / 1_000, rng);
    }

    /// Each group whose backoff passed and whose trigger no record
    /// answered (`GRP-358`, `GRP-359`). A group seen for the first time
    /// draws its delay here and answers at a later call.
    pub fn groups_to_rotate<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Vec<ConversationId>, Error> {
        self.groups.offered = false;
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            let Some(trigger) = group.owes_rotation(now) else {
                self.groups.backoff.remove(&conversation);
                continue;
            };

            match self.groups.backoff.get(&conversation) {
                Some((roster_epoch, at)) if *roster_epoch == trigger.roster_epoch => {
                    if now >= *at {
                        due.push(conversation);
                    }
                }
                _ => {
                    let delay = group.rotation_delay(rng);
                    self.groups.backoff.insert(
                        conversation,
                        (trigger.roster_epoch, now.saturating_add(delay)),
                    );
                }
            }
        }

        Ok(due)
    }

    /// Posts a roster object of this device and applies it to its own
    /// roster after the record that carries it (`GRP-389`). The record
    /// carries no message row, thus no view shows it.
    pub(super) fn post_own_object<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        object: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<OwnPosted, Error> {
        let sealed = self.seal_own_object(conversation, object, OwnChange::Roster, now_ms, rng)?;
        let Some(SealedOwn {
            group,
            applied,
            forks,
            kept,
        }) = sealed
        else {
            let applied = self.apply_own_roster_object(conversation, object, now_ms, rng)?;
            return Ok(OwnPosted {
                applied,
                kept: None,
            });
        };

        let applied = applied.ok_or(Error::Integrity)?;
        self.note_forks(conversation, &group, forks, now_ms, rng)?;
        self.after_roster_object(conversation, &group, object, &applied, now_ms, rng)?;

        Ok(OwnPosted {
            applied,
            kept: Some(kept),
        })
    }

    /// Seals a roster object of this device for each replica, and changes
    /// the own group with it. The kept record and the changed group go to
    /// the store in one batch. A stop between the two would send an object
    /// that the own roster never holds, or a re-key whose seed is gone
    /// (`GRP-435`). A device that does not own the channels and a group
    /// with no queues seal nothing, and the answer is none.
    fn seal_own_object<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        object: &[u8],
        change: OwnChange<'_>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<SealedOwn>, Error> {
        // GRP-434: a closed group takes no record, thus no roster object of
        // this device applies here alone.
        if self.group_closed(conversation)? {
            return Err(Error::Closed);
        }

        // GRP-338, GRP-340: another device of the set makes no record of
        // the group.
        if !self.owns_channels()? {
            return Ok(None);
        }

        let mut group = self.group_of(conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(None);
        };

        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let message = AppMessage {
            kind: AppKind::GroupControl,
            msg_id,
            sent_at: now_ms,
            body: object,
        };
        let mut app = Zeroizing::new(vec![0u8; message.len()]);
        message.encode(&mut app)?;

        // GRP-076: each member discards a roster object above a rate of
        // the roster chain, thus this device posts none and the act fails.
        let now = now_ms / 1_000;
        if group.rate_bars(&app, now) {
            return Err(Error::Busy);
        }

        let record = group.post(&app, now, rng).map_err(|_| Error::Malformed)?;
        let write = group.credentials().ok_or(Error::Integrity)?.write_secret();
        let fallback = group.previous_credentials().map(|held| held.write_secret());
        let forks = group.roster().forks().len();
        let (applied, mut writes) = match change {
            OwnChange::Roster => {
                let control = GroupControl::parse(object)?;
                let slot = group.slot_of_record(now);
                let own = group.own_index();
                let applied = group
                    .apply_control_at(&control, own, slot, now)
                    .map_err(|_| Error::Malformed)?;
                (Some(applied), self.group_writes(conversation, &group)?)
            }
            OwnChange::Rekey(seed) => {
                group
                    .adopt_rekey(object, seed, now)
                    .map_err(|_| Error::Malformed)?;
                (None, self.rekey_writes(conversation, &group, object, seed)?)
            }
        };
        let mut post = GroupPost {
            message: None,
            conversation,
            replicas,
            write,
            fallback,
            record,
            is_rotation: false,
            unsent: None,
            pending: [true; GROUP_REPLICAS],
        };
        writes.extend(self.unsent_writes(&mut post, rng)?);

        // GRP-119: a roster object of this device can lose its place.
        if GroupControl::parse(object).is_ok_and(|control| {
            matches!(
                control.control_type,
                ControlType::PlainEpoch
                    | ControlType::GrantingEpoch
                    | ControlType::ModerationEpoch
                    | ControlType::Rekey
            )
        }) {
            // GRP-427: the object before can be the one copy of a re-key
            // of this member, which the path of its role needs.
            if let Some((path_row, own_rekey)) = self.unkept_own_rekey(conversation)? {
                writes.push(RowWrite::Put(
                    GROUP_GRANTS,
                    path_row,
                    Some(conversation.0),
                    Zeroizing::new(own_rekey),
                ));
            }
            let row = self.open_ref()?.store.row_id(OWN_EPOCH, &conversation.0);
            writes.push(RowWrite::Put(
                OWN_EPOCH,
                row,
                Some(conversation.0),
                Zeroizing::new(object.to_vec()),
            ));
        }

        self.commit_writes(writes, rng)?;
        let kept = (
            post.unsent.ok_or(Error::Integrity)?,
            post.replicas.map(|replica| replica.relay),
        );
        self.groups.posts.push_back(post);

        // IMP-132: the object is in the store, thus a fault of a step after
        // it fails no act, and the caller does its next steps.
        let stamped = self.put_clock(conversation, sent_key(conversation), now, rng);
        self.defer_fault(stamped.err());

        // DEV-296: the other devices of the set take the object on the
        // sync channel.
        let published = self.publish_sync(conversation, &app, true, None, now, rng);
        self.defer_fault(published.err());

        Ok(Some(SealedOwn {
            group,
            applied,
            forks,
            kept,
        }))
    }

    /// Seals one `AppMessage` of `kind` that no view shows, and queues it.
    pub(super) fn post_group_app<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        kind: AppKind,
        body: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let record = AppMessage {
            kind,
            msg_id,
            sent_at: now_ms,
            body,
        };
        let mut app = Zeroizing::new(vec![0u8; record.len()]);
        record.encode(&mut app)?;
        self.queue_group_post(conversation, None, &app, now_ms, rng)
    }

    /// Each group that lacks its current epoch and may ask for it now: at
    /// most once in each `GROUP_SLOT`, and inside `KEY_REQUEST_RATE`
    /// (`GRP-289`, `GRP-295`).
    pub fn groups_lacking_epoch(
        &mut self,
        now_ms: u64,
    ) -> Result<Vec<(ConversationId, u32)>, Error> {
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            // The group loads first, thus a row that does not restore ends
            // no scan at the state check.
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            if self.group_closed(conversation)? {
                continue;
            }

            if group.lacks_epoch().is_none() {
                continue;
            }
            if group.own_role().is_none() || group.replicas().is_none() {
                continue;
            }

            let entry = self.groups.key_requests.entry(conversation).or_default();
            if entry
                .1
                .is_some_and(|at| now.saturating_sub(at) < umbra_core::group::GROUP_SLOT)
            {
                continue;
            }
            let Some(epoch) = group.epoch_to_ask(entry.2) else {
                continue;
            };
            if entry.0.allow(now) {
                entry.1 = Some(now);
                entry.2 = entry.2.wrapping_add(1);
                due.push((conversation, epoch));
            }
        }

        Ok(due)
    }

    /// Posts a `KeyRequest` of scope `0x02` for `epoch` as a group record
    /// under the epoch this device holds (`GRP-289`).
    pub fn request_epoch<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        epoch: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(());
        }

        let group = self.group_of(conversation)?;
        let request = KeyRequest {
            scope: KeyScope::GroupEpoch,
            id: *group.group_id(),
            epoch,
            index: 0,
        };
        let mut body = [0u8; 64];
        let n = request.encode(&mut body)?;
        let body = body.get(..n).ok_or(Error::Malformed)?;
        self.post_group_app(conversation, AppKind::KeyRequest, body, now_ms, rng)
    }

    /// A `KeyRequest` that a group record carried from `sender`. A member
    /// that may supply the epoch answers after its backoff, and a request
    /// above the rate of the group drops (`GRP-375`, `GRP-378`).
    fn on_key_request<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        sender: u16,
        body: &[u8],
        now: u64,
        rng: &mut R,
    ) {
        let Ok(request) = KeyRequest::parse(body) else {
            return;
        };

        // GRP-330: a member behind the roster asks for a snapshot.
        if request.scope == KeyScope::RosterSnapshot {
            let asker = SnapshotAsker::Member(sender);
            self.on_snapshot_request(conversation, group, asker, &request, now);
            return;
        }

        // WIR-523: 0 names the sender, and any other value names the
        // member that another member carries the request for.
        let target = match request.index {
            0 => Some(sender),
            carried => carried
                .checked_sub(1)
                .and_then(|index| u16::try_from(index).ok()),
        };
        let Some(target) = target else {
            return;
        };
        if request.scope != KeyScope::GroupEpoch
            || request.id != *group.group_id()
            || !group.may_supply(target, request.epoch)
        {
            return;
        }
        let rate = self
            .groups
            .key_answers_rate
            .entry((conversation, Some(sender)))
            .or_default();
        if !rate.allow(now) {
            return;
        }

        let at = now.saturating_add(group.rotation_delay(rng));
        self.groups
            .key_answers
            .entry((conversation, target))
            .or_insert(at);
    }

    /// Each lapsed group that lacks its epoch and may ask on a pairwise
    /// channel now, inside the rate of `GRP-295` (`GRP-290`).
    pub fn groups_to_ask_pairwise(
        &mut self,
        now_ms: u64,
    ) -> Result<Vec<(ConversationId, u32)>, Error> {
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            // A state that does not read leaves the row to `scanned_group`,
            // which tells the user and stops no other group.
            if !self.group_lapsed(conversation).unwrap_or(true) {
                continue;
            }

            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            if group.lacks_epoch().is_none() {
                continue;
            }

            let entry = self.groups.key_requests.entry(conversation).or_default();
            if entry
                .1
                .is_some_and(|at| now.saturating_sub(at) < umbra_core::group::GROUP_SLOT)
            {
                continue;
            }
            let Some(epoch) = group.epoch_to_ask(entry.2) else {
                continue;
            };
            if entry.0.allow(now) {
                entry.1 = Some(now);
                entry.2 = entry.2.wrapping_add(1);
                due.push((conversation, epoch));
            }
        }

        Ok(due)
    }

    /// Asks each contact of this device in a group for `epoch` on the
    /// pairwise channel, and names this member by `index` (`GRP-290`,
    /// `WIR-523`).
    pub fn request_epoch_pairwise<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        epoch: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<usize, Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(0);
        }

        let group = self.group_of(conversation)?;
        let request = KeyRequest {
            scope: KeyScope::GroupEpoch,
            id: *group.group_id(),
            epoch,
            index: u32::from(group.own_index()).saturating_add(1),
        };
        let mut body = [0u8; 64];
        let n = request.encode(&mut body)?;
        let body = body.get(..n).ok_or(Error::Malformed)?.to_vec();
        // WIR-337: the requests to one peer share one rate over each scope.
        let mut asked = 0usize;
        for contact in self.contacts_in(conversation)? {
            if self.asks_peer(contact, now_ms / 1_000, rng)? {
                self.send_pairwise_app(contact, AppKind::KeyRequest, &body, now_ms, rng)?;
                asked = asked.saturating_add(1);
            }
        }

        Ok(asked)
    }

    /// A `KeyRequest` of scope `0x02` that the pairwise channel `from`
    /// carried. A member that holds the epoch supplies it at once, because
    /// no other member read the request; one that cannot posts it on the
    /// group queue with the index of the member that lacks it, thus another
    /// member can (`GRP-376`, `WIR-523`). The supply is sealed to the key of
    /// the member that the index names, thus a false index gains nothing.
    pub(super) fn on_pairwise_key_request<R: CryptoRng + ?Sized>(
        &mut self,
        from: ConversationId,
        body: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Ok(request) = KeyRequest::parse(body) else {
            return Ok(());
        };

        // GRP-329: a contact behind the roster of a group asks for a
        // snapshot on the pairwise channel.
        let now = now_ms / 1_000;
        if request.scope == KeyScope::RosterSnapshot {
            let conversation = self.conversation_of_group(&request.id)?;
            if self.is_group(conversation)?
                && !self.group_closed(conversation)?
                && self.serves_key_request(from, now, rng)?
            {
                let group = self.group_of(conversation)?;
                let asker = SnapshotAsker::Contact(from);
                self.on_snapshot_request(conversation, &group, asker, &request, now);
            }
            return Ok(());
        }
        if request.scope != KeyScope::GroupEpoch || request.index == 0 {
            return Ok(());
        }

        let conversation = self.conversation_of_group(&request.id)?;
        if !self.is_group(conversation)? || self.group_closed(conversation)? {
            return Ok(());
        }
        let Some(target) = request
            .index
            .checked_sub(1)
            .and_then(|index| u16::try_from(index).ok())
        else {
            return Ok(());
        };

        let group = self.group_of(conversation)?;

        // GRP-377: a request for an index that the roster does not hold
        // takes no answer, and it counts against no rate.
        if !group
            .roster()
            .member(target)
            .is_some_and(|member| member.active)
        {
            return Ok(());
        }

        // WIR-338: the rate binds the contact that asks, and not the index
        // that it names. The count stays in the store, thus a restart of
        // this device serves no contact above it.
        if !self.serves_key_request(from, now, rng)? {
            return Ok(());
        }
        if group.may_supply(target, request.epoch) {
            return self.answer_key_request(conversation, target, now_ms, rng);
        }

        // WIR-464: a request that this member carries counts against its
        // own posts of key requests to the group queue. GRP-437: carries
        // take half of that rate at most, thus a peer that names an epoch
        // that no member supplies leaves this member its own requests.
        let carries = self.groups.key_carries.entry(conversation).or_default();
        carries.retain(|at| now.saturating_sub(*at) < DAY);
        let carries_now = group.own_role().is_some()
            && carries.len() < CARRY_RATE
            && self
                .groups
                .key_requests
                .entry(conversation)
                .or_default()
                .0
                .allow(now);
        if carries_now {
            carries.push(now);
            let mut carried = [0u8; 64];
            let n = request.encode(&mut carried)?;
            let carried = carried.get(..n).ok_or(Error::Malformed)?.to_vec();
            self.post_group_app(conversation, AppKind::KeyRequest, &carried, now_ms, rng)?;
        }

        Ok(())
    }

    /// Each request whose backoff passed with no supply for its member
    /// (`GRP-375`).
    pub fn key_answers_due(&mut self, now_ms: u64) -> Vec<(ConversationId, u16)> {
        let now = now_ms / 1_000;
        let due: Vec<(ConversationId, u16)> = self
            .groups
            .key_answers
            .iter()
            .filter(|(_, at)| now >= **at)
            .map(|(key, _)| *key)
            .collect();
        for key in &due {
            self.groups.key_answers.remove(key);
        }

        due
    }

    /// Posts the one-slot record that supplies the current epoch to the
    /// member at `index`, and then a `KeySupply` of status `0x01`
    /// (`GRP-375`).
    pub fn answer_key_request<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        index: u16,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(());
        }

        let group = self.group_of(conversation)?;
        let Ok(record) = group.key_supply(index, rng) else {
            return Ok(());
        };

        let epoch = group.epoch();
        self.queue_group_record(conversation, &group, record, now_ms, rng)?;
        let supply = KeySupply {
            request: KeyRequest {
                scope: KeyScope::GroupEpoch,
                id: *group.group_id(),
                epoch,
                // The notice names the member that the record supplies.
                index: u32::from(index).saturating_add(1),
            },
            status: SupplyStatus::Posted,
            body: &[],
        };
        let mut body = [0u8; 64];
        let n = supply.encode(&mut body)?;
        let body = body.get(..n).ok_or(Error::Malformed)?;
        self.post_group_app(conversation, AppKind::KeySupply, body, now_ms, rng)
    }

    /// One `GSUB` for each group that holds its queues. A reader takes one
    /// replica in each session and alternates across sessions (`GRP-203`,
    /// `GRP-204`). The call changes no group. The caller sends the `GSUB`
    /// of a group that it does not read yet and tells
    /// [`Client::group_reads`], which moves the choice to the store. The
    /// next `GSUB` of that group then takes the other replica. That is in
    /// the same session after a `GSUB` that found no circuit (`GRP-391`),
    /// and in the next session else.
    pub fn group_subscriptions<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<Vec<GroupSubscription>, Error> {
        self.groups.driven = true;
        self.groups.offered = true;
        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            // A group that does not open stops no other group.
            let Ok(mut group) = self.group_of(conversation) else {
                continue;
            };
            let Some(credentials) = group.credentials().map(|held| held.read_secret()) else {
                continue;
            };

            let fallback = group.previous_credentials().map(|held| held.read_secret());
            let Some(replicas) = group.replicas_mut() else {
                continue;
            };

            // The first `GSUB` of a group takes a random replica, and the
            // draw stands until that `GSUB` goes.
            let coin = match self.groups.picked.get(&conversation) {
                Some(which) => *which == 1,
                None => rng.next_u32() & 1 == 1,
            };
            let which = replicas.pick(coin);
            self.groups.picked.insert(conversation, which);
            let Some(reference) = replicas.reference(which) else {
                continue;
            };

            out.push(GroupSubscription {
                conversation,
                relay: reference.relay_id,
                group_queue_id: reference.group_queue_id,
                read: credentials,
                fallback,
                from_seq: replicas.cursor(which),
            });
        }

        Ok(out)
    }

    /// The `GSUB` of a group goes now, at the replica that
    /// [`Client::group_subscriptions`] gave. The choice moves to the store
    /// (`GRP-204`), and the watch of this session starts (`GRP-396`). The
    /// `GNREG` of that replica goes with it (`NTF-093`).
    pub(super) fn group_read_started<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut group = self.group_of(conversation)?;
        let coin = self.groups.picked.remove(&conversation) == Some(1);
        let Some(replicas) = group.replicas_mut() else {
            return Ok(());
        };

        let which = replicas.pick(coin);
        self.save_group(conversation, &group, rng)?;
        self.groups
            .watch
            .insert(conversation, Watch::start(which, now));
        self.groups.repaired.remove(&conversation);

        // A relay that started again holds no registration, and a `GNREG`
        // that it holds already changes nothing and counts for no circuit.
        if self.group_notify_row(conversation)?.is_some() {
            self.groups.notify_again.insert((conversation, which));
        }

        Ok(())
    }

    /// One `GSUB` at the other replica for each group that needs a repair
    /// (`GRP-205`, `GRP-255`). The reader of such a group saw a gap in the
    /// counter of one sender for `GROUP_GAP_TIMEOUT`. Or it holds a record
    /// for a roster object that the replica of this session did not give. A
    /// group takes one in each session, after the backlog of its own
    /// replica. A record that came ahead of its roster object in one drain
    /// is no gap. The caller sends each one as a `GroupCommand::Repair`,
    /// whose loss ends no subscription.
    pub fn group_gap_repairs(&mut self, now_ms: u64) -> Result<Vec<GroupSubscription>, Error> {
        let now = now_ms / 1_000;
        let watched: Vec<(ConversationId, Watch)> = self
            .groups
            .watch
            .iter()
            .map(|(conversation, watch)| (*conversation, *watch))
            .collect();
        let mut out = Vec::new();
        for (conversation, watch) in watched {
            let quiet =
                now.saturating_sub(watch.last_record) >= umbra_core::group::GROUP_GAP_TIMEOUT;
            if self.groups.repaired.contains(&conversation) || !(watch.live || quiet) {
                continue;
            }
            let Ok(group) = self.group_of(conversation) else {
                continue;
            };
            if !group.needs_other_replica(now) {
                continue;
            }
            let Some(read) = group.credentials().map(|held| held.read_secret()) else {
                continue;
            };
            let Some(replicas) = group.replicas() else {
                continue;
            };

            let other = watch.which.saturating_add(1) % GROUP_REPLICAS;
            let Some(reference) = replicas.reference(other) else {
                continue;
            };

            out.push(GroupSubscription {
                conversation,
                relay: reference.relay_id,
                group_queue_id: reference.group_queue_id,
                read,
                fallback: group.previous_credentials().map(|held| held.read_secret()),
                from_seq: replicas.cursor(other),
            });
            self.groups.repaired.insert(conversation);
        }

        Ok(out)
    }

    /// The subscription of a group ended with no other one in its place.
    /// Its `GSUB` found no circuit at either replica (`GRP-391`), or its
    /// session ended. The watch of the group ends with it (`GRP-396`).
    pub fn group_read_ended(&mut self, conversation: ConversationId) {
        self.groups.watch.remove(&conversation);
    }

    /// The groups that a subscription reads at this tick. A watch whose
    /// group is not among them ended, and each other one takes the tick as
    /// its sign of life. A watch that saw no tick for more than
    /// `CLOCK_SKEW` did not run in that time, and it starts again
    /// (`GRP-396`, `SCP-019`).
    pub(super) fn group_reads_live(&mut self, conversations: &[ConversationId], now: u64) {
        self.groups
            .watch
            .retain(|conversation, _| conversations.contains(conversation));
        for watch in self.groups.watch.values_mut() {
            if watch.has_hole(now) {
                watch.lapse(now);
            }

            watch.beat = now;
        }
    }

    /// A record of replica `which` of a group arrived at `now`, in the
    /// slot `slot` when it opened as a content record. The backlog of a
    /// `GSUB` ends with a record of the current slot, or with a time of
    /// `WATCH_QUIET` in which none came.
    fn watch_record(
        &mut self,
        conversation: ConversationId,
        which: usize,
        slot: Option<u32>,
        now: u64,
    ) {
        let Some(watch) = self.groups.watch.get_mut(&conversation) else {
            return;
        };
        if watch.which != which {
            return;
        }

        watch.answered = true;
        watch.last_record = now;
        let current = umbra_core::group::slot_of(now);
        if slot.is_some_and(|slot| slot.saturating_add(1) >= current) {
            watch.live = true;
        }
    }

    /// Whether this admin watches a group at `now`, thus the silence of its
    /// members counts (`GRP-396`). It watches while a subscription of this
    /// session read its backlog and no tick is missing. This admin did not
    /// watch the time between two watches. Thus the clock of each member
    /// moves forward by that time when a watch starts. A member is silent
    /// only for the time in which this admin read the group. An admin that
    /// was away for `GROUP_SILENT_EVICT` thus starts each silence again.
    fn watches<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        // A caller that asked for no subscription holds no session, and
        // each of its looks counts as watched. The run of the group queues
        // asks for the subscriptions before each look.
        if !self.groups.driven {
            return Ok(true);
        }
        let Some(mut watch) = self.groups.watch.get(&conversation).copied() else {
            return Ok(false);
        };
        if watch.has_hole(now) {
            watch.lapse(now);
            self.groups.watch.insert(conversation, watch);
            return Ok(false);
        }

        if !watch.caught_up {
            let quiet = now.saturating_sub(watch.last_record) >= WATCH_QUIET;
            if !watch.live && !quiet {
                return Ok(false);
            }

            self.resume_watch(conversation, group, now, rng)?;
            watch.caught_up = true;
            watch.stored = now;

            // GRP-361, GRP-401: each `GKEY` that a replica still owes goes
            // again now, and not before. A device that did not read its
            // backlog can hold an epoch that the group left. Its `GKEY`
            // would move a replica back to that epoch.
            watch.holds_gkey = true;
        } else if now.saturating_sub(watch.stored) >= WATCH_STEP {
            self.put_clock(conversation, watch_key(conversation), now, rng)?;
            watch.stored = now;
        }

        if watch.holds_gkey && !group.awaits_epoch(now) {
            self.queue_gkeys(conversation, group, false)?;
            watch.holds_gkey = false;
        }

        self.groups.watch.insert(conversation, watch);

        Ok(true)
    }

    /// Whether the replica of the subscription of a group answered in this
    /// session, with a record or with a `GSEQ`. Before the first answer
    /// this admin posts one presence record, once in the session.
    fn watch_answered<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        if !self.groups.driven {
            return Ok(true);
        }
        let Some(watch) = self.groups.watch.get_mut(&conversation) else {
            return Ok(false);
        };
        if watch.answered {
            return Ok(true);
        }

        if !watch.probed {
            watch.probed = true;
            self.post_presence(conversation, now_ms, rng)?;
        }

        Ok(false)
    }

    /// Starts a watch at `now`: the clock of each member moves forward by
    /// the time since the last watch, and never above `now`. A group that
    /// this admin never watched starts each clock here.
    fn resume_watch<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let gap = match self.clock(&watch_key(conversation))? {
            Some(watched) => now.saturating_sub(watched),
            None => u64::MAX,
        };
        if gap >= WATCH_STEP {
            self.shift_silence(conversation, group, gap, now, rng)?;
        }

        self.put_clock(conversation, watch_key(conversation), now, rng)
    }

    /// Moves the clock of each member of a group forward by `gap`, up to
    /// `now` (`GRP-396`). Each backoff of an eviction ends with it.
    fn shift_silence<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        gap: u64,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.groups
            .evictions
            .retain(|(held, _), _| *held != conversation);
        let mut moved = Vec::new();
        for member in group.roster().active() {
            let key = Self::member_key(conversation, member.index);
            if let Some(seen) = self.clock(&key)? {
                let at = seen.saturating_add(gap).min(now);
                if at != seen {
                    moved.push((key, at));
                }
            }
        }

        if moved.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let moved: Vec<(RowId, u64)> = moved
            .into_iter()
            .map(|(key, at)| (open.store.row_id(GROUP_PRESENCE, &key), at))
            .collect();
        let mut batch = open.store.begin();
        for (row, at) in moved {
            batch.put(
                GROUP_PRESENCE,
                row,
                Some(conversation.0),
                &at.to_be_bytes(),
                rng,
            )?;
        }

        Ok(batch.commit()?)
    }

    /// Starts the silence of each member of each group again at `now`,
    /// after a movement of the clock (`SCP-019`). A time that this device
    /// measured across the movement is no time that it watched (`GRP-396`).
    fn restart_silence<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.groups.evictions.clear();
        for conversation in self.group_conversations()? {
            let Ok(group) = self.group_of(conversation) else {
                continue;
            };
            if group.own_role().is_none_or(|role| role < Role::Admin) {
                continue;
            }

            self.shift_silence(conversation, &group, u64::MAX, now, rng)?;
            self.put_clock(conversation, watch_key(conversation), now, rng)?;
            if let Some(watch) = self.groups.watch.get_mut(&conversation) {
                watch.beat = now;
                watch.stored = now;
            }
        }

        Ok(())
    }

    /// Each open group that holds no notify queue yet, while the device
    /// holds a push token or watches its queues, thus it is in Instant
    /// mode or in Direct mode (`NTF-090`, `NTF-106`).
    /// A group whose notify queue is older than `ROTATE_INTERVAL` gets a new
    /// one too, which replaces it after its registration (`NTF-104`).
    pub fn groups_without_notify(&self, now: u64) -> Result<Vec<ConversationId>, Error> {
        if !self.binds()? {
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            if !self.notify_wanted(conversation)? {
                continue;
            }

            let due = match self.group_notify_row(conversation)? {
                None => true,
                Some(row) => {
                    row.previous.is_none()
                        && now.saturating_sub(row.created_at) >= umbra_core::notify::ROTATE_INTERVAL
                }
            };
            if due {
                out.push(conversation);
            }
        }

        Ok(out)
    }

    /// Each notify queue that a group row names, as its own queue or as
    /// the one that it replaces. Any other one that the store holds is
    /// left from a run that ended before its row was written.
    pub fn group_notify_queues(&self) -> Result<Vec<[u8; 32]>, Error> {
        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            if let Some(row) = self.group_notify_row(conversation)? {
                out.push(row.queue);
                out.extend(row.previous.map(|(queue, _)| queue));
            }
        }

        Ok(out)
    }

    /// Each notify queue of a group with the group (Part 8 `NTF-135`): the
    /// queue of its row and the one that it replaces.
    pub fn group_notify_conversations(&self) -> Result<Vec<QueueOf>, Error> {
        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            if let Some(row) = self.group_notify_row(conversation)? {
                out.push((row.queue, conversation.0));
                out.extend(row.previous.map(|(queue, _)| (queue, conversation.0)));
            }
        }

        Ok(out)
    }

    /// Whether a group wants a notify queue: it is open, and this device
    /// is a member of it. A device that left or was removed holds none
    /// (`NTF-132`).
    fn notify_wanted(&self, conversation: ConversationId) -> Result<bool, Error> {
        if self.group_closed(conversation)? {
            return Ok(false);
        }

        Ok(self
            .group_of(conversation)
            .is_ok_and(|group| group.own_role().is_some()))
    }

    /// Each notify queue that ends: each one of a group that this device
    /// no longer serves, and each one that a new queue replaced once both replicas took the new
    /// `GNREG` (`NTF-105`, `NTF-132`).
    pub fn notify_endings_due(&self) -> Result<Vec<NotifyEnding>, Error> {
        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            let Some(row) = self.group_notify_row(conversation)? else {
                continue;
            };

            let gone = !self.notify_wanted(conversation)?;
            let mut ended: Vec<([u8; 32], Vec<u8>)> = Vec::new();
            if gone {
                ended.push((row.queue, row.address.clone()));
                ended.extend(row.previous.clone());
            } else if let Some(previous) = row.previous.clone() {
                if row.times.iter().all(|at| *at != 0) {
                    ended.push(previous);
                }
            }
            if ended.is_empty() {
                continue;
            }

            // A group that holds no read key can send no `GNUNREG`; its
            // registrations leave with the relay life of `NTF-102`. A group
            // that is gone, or whose row does not restore, holds none. A
            // fault of the storage ends the call, thus the `GNUNREG` goes
            // at a later call.
            let group = match self.group_of(conversation) {
                Ok(group) => Some(group),
                Err(error @ (Error::Storage | Error::Locked | Error::Closed)) => return Err(error),
                Err(_) => None,
            };
            let read = group
                .as_ref()
                .and_then(|group| group.credentials().map(|held| held.read_secret()));
            let mut unregistrations = Vec::new();
            if let (Some(read), Some(replicas)) =
                (read, group.as_ref().and_then(|group| group.replicas()))
            {
                for (_, address) in &ended {
                    for which in 0..2 {
                        let Some(reference) = replicas.reference(which) else {
                            continue;
                        };

                        unregistrations.push(NotifyRegistration {
                            conversation,
                            which,
                            on: false,
                            relay: reference.relay_id,
                            group_queue_id: reference.group_queue_id,
                            read: secret_of(read.expose())?,
                            queue: address.clone(),
                        });
                    }
                }
            }
            out.push(NotifyEnding {
                conversation,
                unregistrations,
                queues: ended.into_iter().map(|(queue, _)| queue).collect(),
            });
        }

        Ok(out)
    }

    /// The endings of a group went out: a group that wants no notify queue
    /// holds none, and any other one holds its new queue alone.
    pub fn notify_ended<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut row) = self.group_notify_row(conversation)? else {
            return Ok(());
        };

        let gone = !self.notify_wanted(conversation)?;
        let open = self.open_mut()?;
        let key = open.store.row_id(GROUP_NOTIFY, &conversation.0);
        let mut batch = open.store.begin();
        if gone {
            batch.delete(GROUP_NOTIFY, key);
        } else {
            row.previous = None;
            batch.put(GROUP_NOTIFY, key, None, &row.encode(), rng)?;
        }

        batch.commit()?;
        self.wake_changed();

        Ok(())
    }

    /// Keeps the notify queue that the run made for a group. Its `GNREG`
    /// at each replica is due at once.
    pub fn set_group_notify<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        recipient_id: [u8; 32],
        address: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if address.len() != umbra_wire::address::LEN {
            return Err(Error::Malformed);
        }

        // NTF-105: the queue that this one replaces leaves after the new
        // one registered.
        let previous = self
            .group_notify_row(conversation)?
            .map(|row| (row.queue, row.address));
        let value = NotifyRow {
            queue: recipient_id,
            address: address.to_vec(),
            times: [0, 0],
            created_at: now,
            previous,
        }
        .encode();
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_NOTIFY, &conversation.0);
        let mut batch = open.store.begin();
        batch.put(GROUP_NOTIFY, row, None, &value, rng)?;
        batch.commit()?;
        self.wake_changed();

        Ok(())
    }

    fn group_notify_row(&self, conversation: ConversationId) -> Result<Option<NotifyRow>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(GROUP_NOTIFY, &conversation.0);
        let Some(value) = store.get(GROUP_NOTIFY, &row)? else {
            return Ok(None);
        };
        if value.len() != GROUP_NOTIFY_LEN && value.len() != GROUP_NOTIFY_LEN_V1 {
            return Err(Error::Integrity);
        }

        let (queue, rest) = value.split_at(32);
        let (address, rest) = rest.split_at(umbra_wire::address::LEN);
        let at = |range: core::ops::Range<usize>| -> Result<u64, Error> {
            Ok(u64::from_be_bytes(
                rest.get(range)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Integrity)?,
            ))
        };
        let (created_at, previous) = if value.len() == GROUP_NOTIFY_LEN {
            let flag = rest.get(24).copied().ok_or(Error::Integrity)?;
            let prev_queue: [u8; 32] = rest
                .get(25..57)
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Integrity)?;
            let prev_address = rest.get(57..).ok_or(Error::Integrity)?.to_vec();
            (
                at(16..24)?,
                (flag == 1).then_some((prev_queue, prev_address)),
            )
        } else {
            (0, None)
        };

        Ok(Some(NotifyRow {
            queue: queue.try_into().map_err(|_| Error::Integrity)?,
            address: address.to_vec(),
            times: [at(0..8)?, at(8..16)?],
            created_at,
            previous,
        }))
    }

    /// Each `GNREG` that is due (`NTF-093`, `NTF-102`). One is due for a
    /// notify queue that a replica does not hold, or holds for longer than
    /// `NOTIFY_REREGISTER`. One is due for the replica that the `GSUB` of
    /// this session went to. A relay that started again holds no
    /// registration and tells no reader, thus the registration goes with
    /// each `GSUB`. A `GNREG` that the relay holds already changes nothing
    /// there. One circuit carries one for each `GSUB` of a group, which is
    /// inside the count of new registrations that a relay takes from one
    /// circuit.
    pub fn notify_registrations_due(&self, now: u64) -> Result<Vec<NotifyRegistration>, Error> {
        let mut out = Vec::new();
        for conversation in self.group_conversations()? {
            if !self.notify_wanted(conversation)? {
                continue;
            }

            let Some(NotifyRow { address, times, .. }) = self.group_notify_row(conversation)?
            else {
                continue;
            };
            let Some(group) = self.readable_group(conversation)? else {
                continue;
            };
            let Some(read) = group.credentials().map(|held| held.read_secret()) else {
                continue;
            };
            let Some(replicas) = group.replicas() else {
                continue;
            };

            for (which, at) in times.iter().enumerate() {
                let again = self.groups.notify_again.contains(&(conversation, which));
                if *at != 0 && now.saturating_sub(*at) < NOTIFY_REREGISTER && !again {
                    continue;
                }
                let Some(reference) = replicas.reference(which) else {
                    continue;
                };

                out.push(NotifyRegistration {
                    conversation,
                    which,
                    on: true,
                    relay: reference.relay_id,
                    group_queue_id: reference.group_queue_id,
                    read: secret_of(read.expose())?,
                    queue: address.clone(),
                });
            }
        }

        Ok(out)
    }

    /// The `GNREG` of one replica for the notify queue `queue` settled at
    /// `now`. It has no answer, thus the caller waits until the session of
    /// its send lived long enough. A group whose notify queue changed in
    /// that time keeps its registration due.
    pub fn notify_registered<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        which: usize,
        queue: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut row) = self.group_notify_row(conversation)? else {
            return Ok(());
        };
        if row.address != queue {
            return Ok(());
        }
        self.groups.notify_again.remove(&(conversation, which));

        if let Some(at) = row.times.get_mut(which) {
            *at = now;
        }

        let value = row.encode();
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_NOTIFY, &conversation.0);
        let mut batch = open.store.begin();
        batch.put(GROUP_NOTIFY, row, None, &value, rng)?;
        batch.commit()?;

        Ok(())
    }

    /// The next record that waits for the run of the group queues.
    pub fn take_group_post(&mut self) -> Option<GroupPost> {
        self.groups.offered = false;
        self.groups.posts.pop_front()
    }

    /// Queues a record for the run of the group queues. A record with no
    /// message stays in the store until a replica accepts it, thus a new
    /// run or a new start sends it again in its order.
    fn keep_post<R: CryptoRng + ?Sized>(
        &mut self,
        mut post: GroupPost,
        rng: &mut R,
    ) -> Result<(), Error> {
        let writes = self.unsent_writes(&mut post, rng)?;
        self.commit_writes(writes, rng)?;
        self.groups.posts.push_back(post);

        Ok(())
    }

    /// The rows that keep a record of [`Client::keep_post`]. The row of the
    /// record goes into `post`.
    fn unsent_writes<R: CryptoRng + ?Sized>(
        &self,
        post: &mut GroupPost,
        rng: &mut R,
    ) -> Result<Vec<RowWrite>, Error> {
        let mut order = 0u64;
        let mut writes = Vec::new();
        for (row, plain) in self.open_ref()?.store.list(GROUP_UNSENT, None)? {
            // The row holds `write_sk` of its record.
            let plain = Zeroizing::new(plain);
            let Some((held, earlier)) = read_unsent_row(&plain, row) else {
                continue;
            };

            order = order.max(held.saturating_add(1));

            // A message that goes again under a new seal (`IMP-075`) takes
            // the place of its earlier seal.
            if post.message.is_some() && earlier.message == post.message {
                writes.push(RowWrite::Delete(GROUP_UNSENT, row));
            }
        }

        let mut row = [0u8; 16];
        rng.fill_bytes(&mut row);
        let value = unsent_row(order, post, &[ReplicaArq::default(); GROUP_REPLICAS]);
        writes.push(RowWrite::Put(
            GROUP_UNSENT,
            row,
            Some(post.conversation.0),
            value,
        ));
        post.unsent = Some(row);

        Ok(writes)
    }

    /// A replica accepted a record that the store kept (`GRP-195`). The
    /// record stays for the other replica until it accepts or gives up,
    /// thus a new run sends it there again (`NET-258`).
    pub fn group_post_accepted<R: CryptoRng + ?Sized>(
        &mut self,
        row: &[u8; 16],
        relay: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let place = self.update_unsent(row, relay, rng, |replica| {
            replica.state = REPLICA_ACCEPTED;
        })?;
        if let Some((post, which)) = place {
            self.groups.resent.remove(&(*row, which));

            // GRP-361, GRP-401: the `GSEQ` of a record that left after a
            // `GKEY` tells that the `GKEY` arrived.
            self.gkey_arrived(post.conversation, which, row, rng)?;
        }

        Ok(())
    }

    /// One send of a kept record to the replica at `relay`, which counts
    /// against its ARQ (`NET-271`).
    pub fn group_post_sent<R: CryptoRng + ?Sized>(
        &mut self,
        row: &[u8; 16],
        relay: &[u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.groups.offered = false;
        let place = self.update_unsent(row, relay, rng, |replica| {
            replica.attempts = replica.attempts.saturating_add(1);
            if replica.first == 0 {
                replica.first = now.max(1);
            }
        })?;
        if let Some((post, which)) = place {
            self.groups.resent.insert((*row, which), now);

            // The record tells of the `GKEY` before it when the replica can
            // take it under the credentials of that `GKEY` alone. The
            // replica then holds no pair of the epoch before (`GRP-398`),
            // and its pair is the one that the `GKEY` carried.
            let write_pk = umbra_crypto::seal::public_of(&post.write);
            if let Some(sent) = self.groups.gkey_sent.get_mut(&(post.conversation, which)) {
                if post.fallback.is_none() && sent.write_pk == write_pk {
                    sent.after.insert(*row);
                }
            }
        }

        Ok(())
    }

    /// Changes the ARQ of one replica of a kept record, and ends the row
    /// when no replica takes it more. The answer holds the record and the
    /// place of the replica in it.
    fn update_unsent<R: CryptoRng + ?Sized>(
        &mut self,
        row: &[u8; 16],
        relay: &[u8; 32],
        rng: &mut R,
        change: impl FnOnce(&mut ReplicaArq),
    ) -> Result<Option<(GroupPost, usize)>, Error> {
        let open = self.open_mut()?;
        let Some(plain) = open.store.get(GROUP_UNSENT, row)? else {
            return Ok(None);
        };

        let plain = Zeroizing::new(plain);
        let Some((order, post, mut arq)) = read_unsent(&plain, *row) else {
            return Ok(None);
        };
        let Some(index) = post.replicas.iter().position(|held| held.relay == *relay) else {
            return Ok(None);
        };
        let Some(replica) = arq.get_mut(index) else {
            return Ok(None);
        };

        change(replica);
        let mut batch = open.store.begin();
        if arq.iter().all(|replica| replica.state != REPLICA_PENDING) {
            batch.delete(GROUP_UNSENT, *row);
        } else {
            let value = unsent_row(order, &post, &arq);
            batch.put(GROUP_UNSENT, *row, Some(post.conversation.0), &value, rng)?;
        }

        batch.commit()?;

        Ok(Some((post, index)))
    }

    /// One record that a `GMSG` carried. A record of this device, a
    /// duplicate, and a record that waits for a roster give no message.
    pub fn on_group_record<R: CryptoRng + ?Sized>(
        &mut self,
        group_queue_id: &[u8; 32],
        seq: u32,
        record: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<MsgRef>, Error> {
        let Some((conversation, mut group)) = self.group_of_queue(group_queue_id)? else {
            return Ok(None);
        };

        // GRP-253, GRP-254: a record that waited past GROUP_ROSTER_WAIT
        // for its roster leaves, and the conversation shows a gap.
        let expired = group.expire_held(now_ms / 1_000);

        // GRP-364: the record itself can move the group to the secret of
        // another rotator, thus the comparison starts before it.
        let before = Before::of(&group);
        let outcome = group.receive(record, now_ms / 1_000);

        // GRP-202: the cursor of that replica moves to the record.
        let which = (0..GROUP_REPLICAS).find(|index| {
            group
                .replicas()
                .and_then(|held| held.reference(*index))
                .is_some_and(|held| held.group_queue_id == *group_queue_id)
        });
        if let Some((which, replicas)) = which.zip(group.replicas_mut()) {
            let is_epoch_key = matches!(outcome, Ok(Outcome::EpochKey { .. }));
            replicas.arrived(which, seq, is_epoch_key);

            // GRP-396: a record of the replica of this session is its
            // answer, and one of the current slot ends its backlog.
            let slot = match &outcome {
                Ok(Outcome::Content { slot, .. }) => Some(*slot),
                _ => None,
            };
            self.watch_record(conversation, which, slot, now_ms / 1_000);
        }

        let outcomes: VecDeque<Outcome> = outcome.into_iter().collect();
        let taken =
            self.take_outcomes(conversation, group, outcomes, before, false, now_ms, rng)?;
        if expired > 0 {
            self.delivery_gap(conversation, now_ms, rng)?;
        }

        // DEV-309: a roster object of another member can be the one that a
        // held re-key item waits for.
        self.retry_rekey_items(now_ms, rng)?;

        Ok(taken)
    }

    /// Takes the outcomes of one arrival in their order, with each record
    /// that an epoch key or a roster object releases, and stores the group.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn take_outcomes<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: Group,
        outcomes: VecDeque<Outcome>,
        before: Before,
        installed: bool,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<MsgRef>, Error> {
        let mut arrival = Arrival {
            conversation,
            group,
            outcomes,
            installed,
            first: None,
            displaced: Vec::new(),
            misled: false,
            now_ms,
            now: now_ms / 1_000,
        };
        while let Some(outcome) = arrival.outcomes.pop_front() {
            match outcome {
                Outcome::EpochKey {
                    epoch,
                    start_slot,
                    body,
                } => self.take_epoch_key(&mut arrival, epoch, start_slot, &body, rng)?,
                Outcome::Presence { sender } => {
                    // The time of a member is beside its record. A fault of it
                    // ends no outcome, and the next record of the member
                    // writes the time again.
                    let seen =
                        self.note_seen(conversation, &arrival.group, sender, arrival.now, rng);
                    self.defer_fault(seen.err());
                }
                Outcome::Content {
                    sender,
                    app,
                    counter,
                    epoch,
                    slot,
                    repeated,
                    ..
                } => {
                    let record = ContentRecord {
                        sender,
                        app,
                        counter,
                        epoch,
                        slot,
                        repeated,
                    };
                    self.take_content(&mut arrival, &record, rng)?;
                }
                // GRP-229: the list shows the `clock` state. A record of an
                // epoch that this member lacks waits too, and it names no
                // clock (`GRP-289`).
                Outcome::ClockSuspect => {
                    if arrival.group.holds_clock_suspect(arrival.now)
                        && self.groups.clock_suspect.insert(conversation)
                    {
                        self.events.push_back(Event::Conversations);
                    }
                }
                // GRP-357: an epoch whose slot waited for its roster object
                // installed in the group. The records that waited for its
                // key follow in the same list.
                Outcome::EpochInstalled { .. } => arrival.installed = true,
                Outcome::Held | Outcome::Duplicate => {}
            }
        }

        let Arrival {
            group,
            installed,
            first,
            displaced,
            misled,
            ..
        } = arrival;

        // The counters, the held records and the roster moved.
        self.save_group(conversation, &group, rng)?;

        // GRP-400: another admin drew the owner credentials that this
        // device holds now, and that admin moves each replica to them.
        // What this device knew of its own `GKEY` commands names
        // credentials that it holds no more.
        let owners_moved = owners_pk(&group) != before.owners;
        if owners_moved && before.owners.is_some() {
            self.forget_own_gkeys(conversation, rng)?;
        }

        // GRP-370: a rival re-key took the index of this member.
        if group.lost_rekey() {
            self.ask_to_return(conversation, now_ms, rng)?;
        }

        self.repost_displaced_heads(conversation, displaced, now_ms, rng);

        self.drop_passed_adds(conversation)?;

        self.follow_epoch_move(
            conversation,
            &group,
            &before,
            installed,
            now_ms / 1_000,
            rng,
        )?;

        // GRP-402: owner credentials from another admin answer the call for
        // them, thus this admin stands down.
        if owners_moved {
            self.groups.owner_backoff.remove(&conversation);
            self.note_owners(conversation, &group, rng)?;
        }

        // GRP-440: a snapshot of the roster after that object puts this
        // member back on the chain. The request comes last, because it
        // moves the counter in the stored group.
        if misled {
            self.request_roster_snapshot(conversation, now_ms, rng)?;
        }

        Ok(first)
    }

    /// Takes one epoch-key record: it starts the fetch of a chunk, installs
    /// the epoch, or holds the key for its roster object.
    fn take_epoch_key<R: CryptoRng + ?Sized>(
        &mut self,
        arrival: &mut Arrival,
        epoch: u32,
        start_slot: u32,
        body: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let conversation = arrival.conversation;
        let now = arrival.now;

        // An epoch-key record names no sender that this
        // device can check, thus it cancels no answer. The
        // `KeySupply` notice of an active member does that
        // (`GRP-375`).

        // GRP-284: the slot of a chunked record waits on the
        // chunk path, and this device fetches its one chunk.
        if let Ok(Some(wanted)) = arrival.group.wanted_chunk(epoch, start_slot, body, now) {
            // Each replica carries the record, and one fetch
            // serves both. A record of the same epoch that
            // names another chunk takes a fetch of its own,
            // thus a false one that came first hides no true
            // one; `EPOCH_CHUNKS_MAX` bounds them.
            let mut same_epoch = self
                .groups
                .epoch_chunks
                .iter()
                .filter(|(held, other)| *held == conversation && other.epoch == wanted.epoch);
            let fetching = same_epoch.clone().any(|(_, other)| *other == wanted);
            if !fetching && same_epoch.nth(EPOCH_CHUNKS_MAX.saturating_sub(1)).is_none() {
                self.groups.epoch_chunks.push_back((conversation, wanted));
            }
            return Ok(());
        }

        let before = arrival.group.epoch();
        let is_one_slot = arrival.group.slot_indices(body).len() == 1;
        if arrival
            .group
            .install_epoch_key(epoch, start_slot, body, now)
            .is_ok()
        {
            arrival.installed = true;

            // WIR-462: a one-slot record that brings the next
            // epoch is a key supply for a rotation that this
            // device missed. A delivery of owner credentials
            // names the epoch that the device holds.
            if is_one_slot && epoch == before.saturating_add(1) {
                let key = recovered_key(conversation, epoch);
                self.put_clock(conversation, key, now, rng)?;
            }

            // GRP-252: a record of the new epoch that arrived
            // before its key waited, and it opens now.
            arrival.outcomes.extend(arrival.group.retry_held(now));
        } else if epoch == arrival.group.epoch().saturating_add(1) && !self.owns_channels()? {
            // DEV-303: the roster object that calls for this
            // epoch comes on the sync channel, and it can come
            // after the key.
            self.hold_epoch_key(conversation, epoch, start_slot, body, rng)?;
        }

        Ok(())
    }

    /// Takes one content record: a key request, a key supply, a roster
    /// object, a change of a message, a vote, or a message.
    fn take_content<R: CryptoRng + ?Sized>(
        &mut self,
        arrival: &mut Arrival,
        record: &ContentRecord,
        rng: &mut R,
    ) -> Result<(), Error> {
        let conversation = arrival.conversation;
        let sender = record.sender;
        let now = arrival.now;
        let now_ms = arrival.now_ms;

        let seen = self.note_seen(conversation, &arrival.group, sender, now, rng);
        self.defer_fault(seen.err());

        // GRP-251: a record whose app does not parse is one
        // silent drop; it ends no other outcome of the arrival.
        let Ok(parsed) =
            umbra_wire::app::AppMessage::parse(&record.app, umbra_wire::app::Channel::Group)
        else {
            return Ok(());
        };

        // A request of a member that lacks the epoch, and the
        // notice that one was answered, are no messages.
        if parsed.kind == AppKind::KeyRequest {
            self.on_key_request(conversation, &arrival.group, sender, parsed.body, now, rng);
            return Ok(());
        }
        if parsed.kind == AppKind::KeySupply {
            // GRP-375: a supply for a member that this device
            // meant to answer came first, thus it stands down.
            let is_active = arrival
                .group
                .roster()
                .member(sender)
                .is_some_and(|member| member.active);
            if let Some(index) = supplied_index(&arrival.group, parsed.body).filter(|_| is_active) {
                self.groups.key_answers.remove(&(conversation, index));
            }
            return Ok(());
        }

        // A roster object moves the roster and is no message
        // (`GRP-318`), and a record that waited for it opens.
        if parsed.kind == AppKind::GroupControl {
            return self.take_group_control(arrival, sender, record.slot, parsed.body, rng);
        }

        // ABU-036, ABU-038: a record of a blocked member goes,
        // and the view counts it.
        if self.is_member_blocked(conversation, sender)? {
            // GRP-206: each replica gives the record, and the
            // view counts it once.
            if !record.repeated {
                self.count_discarded(conversation, rng)?;
            }
            return Ok(());
        }

        // GRP-206, GRP-259: a record under a counter that this
        // device took already is a copy. The other replica gave
        // it, or a replica kept it. A message drops at its
        // `msg_id` in the store. An edit, a deletion and a vote
        // enter no row of their own, thus the mark of the
        // receiver drops their copy here. An edit that applied
        // again would count one more revision, and it would put
        // its text over the text of an edit after it. The one
        // record that goes with a copy is the second record of
        // two devices under one counter (`GRP-342`). The
        // counter cannot tell it from a copy.
        if record.repeated
            && matches!(
                parsed.kind,
                AppKind::Edit | AppKind::Delete | AppKind::PollVote
            )
        {
            return Ok(());
        }

        // An edit and a deletion of an author name a message of
        // that member alone (Part 11 §11.9.6).
        if matches!(parsed.kind, AppKind::Edit | AppKind::Delete) {
            self.take_group_change(conversation, Some(sender), &parsed, now_ms, rng)?;
            return Ok(());
        }

        // GRP-336: a vote is one group record, and each member
        // counts it in the order of its sender (WIR-190). The
        // order is the index, then the epoch, then the counter,
        // which starts again in each epoch (GRP-246). A re-key
        // moves a member to a higher index in the epoch that
        // stands and starts its counter again. Thus the index
        // comes first: the vote after the re-key is the later
        // one.
        if parsed.kind == AppKind::PollVote {
            return self.take_group_vote(conversation, record, parsed.body, now, rng);
        }

        let stored = self.take_group_message(arrival, record, &parsed, rng)?;
        arrival.first = arrival.first.or(stored);

        Ok(())
    }

    /// Takes one roster object of a member, or the notice of a snapshot,
    /// and releases each record that waited for the object.
    fn take_group_control<R: CryptoRng + ?Sized>(
        &mut self,
        arrival: &mut Arrival,
        sender: u16,
        slot: u32,
        body: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let conversation = arrival.conversation;
        let now = arrival.now;

        let Ok(control) = GroupControl::parse(body) else {
            return Ok(());
        };

        // GRP-330: a notice names a snapshot, and it
        // moves no roster.
        if control.control_type == ControlType::SnapshotNotice {
            self.on_snapshot_notice(conversation, &arrival.group, sender, control.payload, rng)?;
            return Ok(());
        }

        let forks = arrival.group.roster().forks().len();

        // GRP-076: the rates of the chain count on the
        // slot of the record that carried the object.
        let applied = arrival.group.apply_control_at(&control, sender, slot, now);

        // GRP-070, GRP-071: a fork shows, and the member
        // picks no successor in silence.
        self.note_forks(conversation, &arrival.group, forks, arrival.now_ms, rng)?;
        match applied {
            Ok(applied) => {
                if let Some(head) = arrival.group.take_displaced() {
                    arrival.displaced.push(head);
                }
                if arrival.group.roster().keeps_for_path(&applied) {
                    self.note_grant(conversation, body, rng)?;
                }

                self.roster_moved(conversation, &applied, now, rng)?;
                arrival.outcomes.extend(arrival.group.retry_held(now));
            }
            // GRP-440: the head that the snapshot gave is
            // one that no member holds.
            Err(umbra_core::Error::NoPath) => {
                arrival.misled |= arrival
                    .group
                    .roster()
                    .breaks_snapshot(&control, sender, slot, now);
            }
            Err(_) => {}
        }

        Ok(())
    }

    /// Counts one vote of a member at its position in the order of the
    /// sender.
    fn take_group_vote<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        record: &ContentRecord,
        body: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let sender = record.sender;

        // The two highest values name the user and the peer
        // of a pairwise poll. A member at such an index
        // would write the vote of the user.
        if sender >= super::polls::VOTER_PEER {
            return Ok(());
        }

        // The position holds 16 bits of the epoch. An epoch
        // above them takes the highest value, thus the
        // order never runs back.
        let position = (u64::from(sender) << 48)
            | (u64::from(record.epoch).min(0xFFFF) << 32)
            | u64::from(record.counter);
        self.take_vote(conversation, body, sender, position, now, rng)?;

        Ok(())
    }

    /// Stores one record of a message kind, and runs the steps after the
    /// store. The result is `None` for a record that makes no message.
    fn take_group_message<R: CryptoRng + ?Sized>(
        &mut self,
        arrival: &Arrival,
        record: &ContentRecord,
        parsed: &AppMessage<'_>,
        rng: &mut R,
    ) -> Result<Option<MsgRef>, Error> {
        let conversation = arrival.conversation;
        let group = &arrival.group;
        let sender = record.sender;
        let now = arrival.now;
        let now_ms = arrival.now_ms;

        // WIR-075, GRP-299, GRP-300: a group stores the kinds of
        // a message alone. A receipt, a typing indicator, and
        // each kind of the pairwise channel make no row and no
        // alert. Part 11 gives a reaction no rule in a group,
        // and the view offers none, thus it goes as well.
        if !matches!(
            parsed.kind,
            AppKind::Text
                | AppKind::Attachment
                | AppKind::Rich
                | AppKind::Poll
                | AppKind::ConversationTimer
                | AppKind::ForwardPolicy
        ) {
            return Ok(None);
        }

        if fails_group_layout(parsed) {
            return Ok(None);
        }

        // DEV-093, DEV-102: a deletion of its author came first.
        // The view shows nothing at that position, and no alert
        // goes. The entry stays, thus the copy of the other
        // replica stays out too.
        if self.held_group_deletion(conversation, &parsed.msg_id, sender, now_ms)? {
            return Ok(None);
        }

        // DEV-249: a timer record of a member below admin goes.
        let timer = if parsed.kind == AppKind::ConversationTimer {
            let is_admin = group
                .roster()
                .member(sender)
                .is_some_and(|member| member.role >= Role::Admin);
            match super::timers::timer_body(parsed.body) {
                Some(seconds) if is_admin => Some(seconds),
                _ => return Ok(None),
            }
        } else {
            None
        };

        // DEV-325: a policy record of a member below admin
        // goes, and so does one that is older than the policy
        // of the group (`DEV-323`).
        if parsed.kind == AppKind::ForwardPolicy {
            let is_admin = group
                .roster()
                .member(sender)
                .is_some_and(|member| member.role >= Role::Admin);
            let Ok(policy) = umbra_wire::app::signal::ForwardPolicy::parse(parsed.body) else {
                return Ok(None);
            };
            if !is_admin || !self.take_group_forward_policy(conversation, &policy, rng)? {
                return Ok(None);
            }
        }

        let is_recovered = self
            .clock(&recovered_key(conversation, record.epoch))?
            .is_some();
        let stored = self.store_group_message(
            conversation,
            group,
            &record.app,
            sender,
            is_recovered,
            now_ms,
            rng,
        )?;
        if let Some(message) = stored {
            self.after_group_store(conversation, group, message, &record.app, now, rng)?;
            match timer {
                Some(seconds) => self.put_timer(conversation, seconds, now_ms, false, rng)?,
                None => self.stamp_deadline(conversation, message, parsed.kind, now, rng)?,
            }

            // DEV-093: an edit of its author that a replica gave
            // first applies now.
            self.take_held_group_change(
                conversation,
                message,
                &parsed.msg_id,
                sender,
                now_ms,
                rng,
            )?;

            // The sender row loses its wait mark last, thus a
            // run that ends before this point runs each step
            // again at the next copy of the record.
            self.put_group_sender(conversation, message, sender, is_recovered, rng)?;
        }

        Ok(stored)
    }

    /// Clears what this device knew of its own `GKEY` commands (`GRP-400`).
    fn forget_own_gkeys<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        // An owed delivery stays owed: it then carries the credentials
        // that this device holds now.
        let owed = self
            .gkey_row(conversation)
            .map(|held| held.owed)
            .unwrap_or_default();
        let fresh = GkeyRow {
            owed,
            ..GkeyRow::default()
        };
        self.put_gkey_row(conversation, &fresh, rng)?;
        self.groups
            .gkey_sent
            .retain(|(held, _), _| *held != conversation);

        Ok(())
    }

    /// Posts again each act of this device that a roster object displaced.
    fn repost_displaced_heads<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        displaced: Vec<umbra_core::group::roster::Displaced>,
        now_ms: u64,
        rng: &mut R,
    ) {
        // The group is in the store. An act that the roster refuses now
        // is void, and no fault of a repost ends the steps after it.
        for head in displaced {
            let reposted = self.repost_displaced(conversation, head.hash, now_ms, rng);
            self.defer_fault(
                reposted
                    .err()
                    .filter(|fault| !matches!(fault, Error::Malformed | Error::NotFound)),
            );
        }
    }

    /// Moves each replica to an epoch or a rotator that changed in the
    /// arrival, and opens a closed group again.
    fn follow_epoch_move<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        before: &Before,
        installed: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-363: an admin that installs an epoch it did not credential
        // moves each replica to it. A delivery of owner credentials alone
        // installs no epoch. GRP-364: a switch to the secret of a lower
        // rotator of the same epoch moves each replica too. A device that
        // reads the backlog of its `GSUB` installs each epoch that the
        // group left on its way. A `GKEY` of one would move a replica back
        // to it (§11.4.1). Thus the `GKEY` waits for the end of the
        // backlog, where `Client::watches` sends the one of the epoch that
        // stands. GRP-364: a content record under the alternate secret can
        // change the rotator with no install, and the replicas follow that
        // change too.
        let epoch_moved = installed && group.epoch() != before.epoch;
        if !epoch_moved && group.epoch_rotator() == before.rotator {
            return Ok(());
        }

        let read_backlog = !self.groups.driven
            || self
                .groups
                .watch
                .get(&conversation)
                .is_some_and(|watch| watch.caught_up);
        let sends_gkey = read_backlog && !group.awaits_epoch(now);
        if sends_gkey {
            self.queue_gkeys(conversation, group, false)?;
        }
        if let Some(watch) = self.groups.watch.get_mut(&conversation) {
            watch.holds_gkey = !sends_gkey;
        }

        // GRP-405: the epoch that a lapsed member lacked arrived, and
        // the credentials of it take its records again. GRP-210: a
        // group that each replica refused takes a new epoch, thus its
        // queue is not gone, and the next command tells again.
        if self.group_closed(conversation)? {
            self.reopen_group(conversation, rng)?;
        }

        Ok(())
    }

    /// Whether this device stored the message at `row` of the member at
    /// `sender` before (`GRP-445`). A member that sealed the record again
    /// after a re-key sends it from its new index. An index whose keys a
    /// rival changed is no such index (`GRP-369`).
    fn was_taken(&self, group: &Group, row: &RowId, sender: u16) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let roster = group.roster();
        let contested = roster
            .rekey_replaced()
            .is_some_and(|rival| rival.new_index == sender);
        let earlier =
            (0..sender).filter(|index| !contested && roster.successor_of(*index) == Some(sender));
        for index in core::iter::once(sender).chain(earlier) {
            let taken = store.row_id(GROUP_TAKEN, &taken_key(row, index));
            if store.get(GROUP_TAKEN, &taken)?.is_some() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Drops the oldest quarter of the marks of a group that holds
    /// `GROUP_TAKEN_MAX` of them. A quarter at a time keeps the cost of the
    /// list off each message.
    fn bound_taken(&mut self, conversation: ConversationId) -> Result<(), Error> {
        let store = &self.open_ref()?.store;
        if store.count(GROUP_TAKEN, Some(&conversation.0))? < GROUP_TAKEN_MAX {
            return Ok(());
        }

        let mut held: Vec<(u64, RowId)> = store
            .list(GROUP_TAKEN, Some(&conversation.0))?
            .into_iter()
            .map(|(row, value)| (taken_at(&value).unwrap_or(0), row))
            .collect();
        held.sort_unstable();
        let oldest = held
            .into_iter()
            .take(GROUP_TAKEN_MAX / 4)
            .map(|(_, row)| row);

        self.drop_taken(oldest)
    }

    /// Drops each mark past `GROUP_TAKEN_TTL`, once in each slot.
    fn sweep_taken(&mut self, now: u64) -> Result<(), Error> {
        let swept_at = self.groups.taken_swept;
        if (swept_at..swept_at.saturating_add(GROUP_SLOT)).contains(&now) {
            return Ok(());
        }

        let store = &self.open_ref()?.store;
        let old: Vec<RowId> = store
            .list(GROUP_TAKEN, None)?
            .into_iter()
            .filter(|(_, value)| {
                taken_at(value).is_none_or(|at| now.saturating_sub(at) >= GROUP_TAKEN_TTL)
            })
            .map(|(row, _)| row)
            .collect();
        self.groups.taken_swept = now;

        self.drop_taken(old.into_iter())
    }

    fn drop_taken(&mut self, rows: impl Iterator<Item = RowId>) -> Result<(), Error> {
        let mut rows = rows.peekable();
        if rows.peek().is_none() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in rows {
            batch.delete(GROUP_TAKEN, row);
        }

        Ok(batch.commit()?)
    }

    /// Stores one message of a group that arrived, with its sender row, and
    /// raises its event. The second copy of one record drops at its
    /// `msg_id` (`WIR-065`). The sender row holds a wait mark until the
    /// steps after the store end. A copy that finds the mark gives the
    /// message again, thus those steps run again.
    #[allow(clippy::too_many_arguments)]
    fn store_group_message<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        app: &[u8],
        sender: u16,
        is_recovered: bool,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<MsgRef>, Error> {
        let parsed = umbra_wire::app::AppMessage::parse(app, umbra_wire::app::Channel::Group)?;

        // IMP-167, IMP-168: a file above this size waits for a tap.
        let limit = self.download_limit_now()?;
        let open = self.open_mut()?;
        let reference = super::msg_ref(&open.device_set_key, &parsed.msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open
            .store
            .row_id(umbra_core::store::record::TableId::MESSAGE, &natural);
        if open
            .store
            .get(umbra_core::store::record::TableId::MESSAGE, &row)?
            .is_some()
        {
            let message = MsgRef(row);
            if !self.group_steps_wait(&message, sender)? {
                return Ok(None);
            }

            // The run that stored the message ended before its event left.
            self.events.push_back(Event::Message {
                conversation,
                message,
            });
            return Ok(Some(message));
        }

        // GRP-445: this copy is one of a message that left the store.
        if self.was_taken(group, &row, sender)? {
            return Ok(None);
        }

        self.bound_taken(conversation)?;
        let open = self.open_mut()?;
        let taken = open.store.row_id(GROUP_TAKEN, &taken_key(&row, sender));

        // GRP-142: the answer resolves inside this group, as a reference.
        let mut kept = Zeroizing::new(app.to_vec());
        if super::keep_reply_as_reference(&mut kept, &open.device_set_key).is_err() {
            return Ok(None);
        }

        let plain = stored_message(
            super::INCOMING,
            Delivery::Delivered,
            conversation,
            open.stamp.next(now_ms),
            &kept,
        );
        let mut batch = open.store.begin();
        batch.put(
            umbra_core::store::record::TableId::MESSAGE,
            row,
            Some(conversation.0),
            &plain,
            rng,
        )?;
        let waits =
            super::group_changes::group_sender_value(conversation, sender, is_recovered, true);
        batch.put(
            super::group_changes::GROUP_SENDER,
            row,
            Some(conversation.0),
            &waits,
            rng,
        )?;
        batch.put(
            GROUP_TAKEN,
            taken,
            Some(conversation.0),
            &taken_value(conversation, now_ms / 1_000),
            rng,
        )?;

        // IMP-163: a file of a group takes the same download as a file of a
        // pairwise channel.
        let mut wanted = None;
        if parsed.kind == umbra_wire::app::AppKind::Attachment {
            let (state, descriptor) = super::files::incoming_state_row(parsed.body, limit);
            batch.put(
                super::files::FILE_STATE,
                row,
                Some(conversation.0),
                &state,
                rng,
            )?;
            wanted = descriptor;
        }

        batch.commit()?;
        let message = MsgRef(row);
        if let Some(descriptor) = wanted {
            self.files.downloads.push_back(super::files::DownloadJob {
                message,
                descriptor: Box::new(descriptor),
            });
        }

        self.events.push_back(Event::Message {
            conversation,
            message,
        });

        Ok(Some(message))
    }

    /// What a stored message of a group gives beside its row: the mark of a
    /// mention of this member, and the close time of a poll.
    fn after_group_store<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        message: MsgRef,
        app: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // A message that arrived after its removal leaves at once.
        self.enforce_moderation(conversation, message, rng)?;
        let parsed = AppMessage::parse(app, umbra_wire::app::Channel::Group)?;
        match parsed.kind {
            AppKind::Rich => {
                let rich = umbra_wire::app::rich::RichRecord::parse(
                    parsed.body,
                    umbra_wire::app::Channel::Group,
                )?;

                // GRP-335: the pair key of the roster entry. This device
                // tests its own identifier alone, thus a mention of no
                // member names nobody here (GRP-140).
                let own = group.roster().member(group.own_index()).map(|member| {
                    umbra_wire::app::rich::mention_id(group.group_id(), &member.pair_pk)
                });
                if own.is_some_and(|own| rich.mentions.contains(&own)) {
                    let open = self.open_mut()?;
                    let mut batch = open.store.begin();
                    batch.put(MENTIONED, message.0, Some(conversation.0), &[1], rng)?;
                    batch.commit()?;
                }
            }
            AppKind::Poll => {
                let open_seconds = umbra_wire::app::poll::Poll::parse(parsed.body)
                    .map_or(0, |poll| poll.open_seconds);
                self.open_poll(conversation, message, open_seconds, now, rng)?;
            }
            _ => {}
        }

        Ok(())
    }

    /// The mention identifiers of members of a group, from their roster
    /// indices, in the order of `WIR-166` (`GRP-334`).
    pub(super) fn mention_ids(
        &self,
        conversation: ConversationId,
        members: &[u16],
    ) -> Result<Vec<[u8; 16]>, Error> {
        let group = self.group_of(conversation)?;
        let mut ids = Vec::with_capacity(members.len());
        for index in members {
            let member = group
                .roster()
                .member(*index)
                .filter(|member| member.active)
                .ok_or(Error::NotFound)?;
            ids.push(umbra_wire::app::rich::mention_id(
                group.group_id(),
                &member.pair_pk,
            ));
        }

        ids.sort_unstable();
        ids.dedup();
        if ids.len() > umbra_core::group::MENTION_MAX {
            return Err(Error::TooLong);
        }

        Ok(ids)
    }

    /// Writes one activity clock of §11.9.7.
    pub(super) fn put_clock<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        key: Vec<u8>,
        at: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_PRESENCE, &key);
        let mut batch = open.store.begin();
        batch.put(
            GROUP_PRESENCE,
            row,
            Some(conversation.0),
            &at.to_be_bytes(),
            rng,
        )?;

        Ok(batch.commit()?)
    }

    /// Reads one activity clock of §11.9.7.
    pub(super) fn clock(&self, key: &[u8]) -> Result<Option<u64>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(GROUP_PRESENCE, key);
        Ok(store
            .get(GROUP_PRESENCE, &row)?
            .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
            .map(u64::from_be_bytes))
    }

    /// A record or a presence record of `sender` at `now` (`GRP-132`). An
    /// admin alone counts silence, thus no other device writes the clock.
    fn note_seen<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        sender: u16,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if group.own_role().is_none_or(|role| role < Role::Admin) {
            return Ok(());
        }

        self.groups.evictions.remove(&(conversation, sender));
        self.put_clock(
            conversation,
            Self::member_key(conversation, sender),
            now,
            rng,
        )
    }

    /// A member that joined starts its silence at the join, and a member
    /// that left takes its clock with it.
    fn roster_moved<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        applied: &Applied,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let at_ms = now.saturating_mul(1_000);
        let note = match applied {
            Applied::Added(index) => Some((super::NOTE_JOINED, *index, 0)),
            Applied::Removed(umbra_core::group::roster::Trigger {
                excluded: Some(index),
                ..
            }) => {
                let kind = if self.groups.evicting == Some((conversation, *index)) {
                    super::NOTE_EVICTED
                } else {
                    super::NOTE_LEFT
                };
                Some((kind, *index, 0))
            }
            // GRP-441: a grant of the role that a member holds changes no
            // role.
            Applied::Granted {
                index,
                role,
                before,
            } if role != before => Some((super::NOTE_ROLE, *index, *role as u8)),
            _ => None,
        };
        if let Some((kind, index, role)) = note {
            self.put_roster_note(
                conversation,
                super::RosterNote {
                    at_ms,
                    kind,
                    index,
                    role,
                },
                rng,
            )?;
        }

        match applied {
            Applied::Added(index) => self.put_clock(
                conversation,
                Self::member_key(conversation, *index),
                now,
                rng,
            ),
            // A member that moved to new keys keeps its block.
            Applied::Rekeyed { old, new, .. } => {
                self.move_member_block(conversation, *old, *new, rng)
            }
            Applied::Moderated {
                actor_role,
                actions,
            } => self.apply_moderation(
                conversation,
                *actor_role,
                actions,
                now.saturating_mul(1_000),
                rng,
            ),
            Applied::Removed(trigger) => {
                if let Some(index) = trigger.excluded {
                    self.groups.evictions.remove(&(conversation, index));
                    let open = self.open_mut()?;
                    let row = open
                        .store
                        .row_id(GROUP_PRESENCE, &Self::member_key(conversation, index));
                    let mut batch = open.store.begin();
                    batch.delete(GROUP_PRESENCE, row);
                    batch.commit()?;
                }

                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Each group that owes a `GroupPresence`: this device sent no record
    /// to it in a `PRESENCE_INTERVAL` (`GRP-128`). A group seen for the
    /// first time starts its clock here and owes nothing yet.
    pub fn groups_owing_presence<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Vec<ConversationId>, Error> {
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            // The group loads first, thus a row that does not restore ends
            // no scan at the state check.
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            if self.group_closed(conversation)? {
                continue;
            }

            if group.own_role().is_none() || group.replicas().is_none() {
                continue;
            }

            match self.clock(&sent_key(conversation))? {
                None => self.put_clock(conversation, sent_key(conversation), now, rng)?,
                Some(at) if presence_due(Some(at), now) => due.push(conversation),
                Some(_) => {}
            }
        }

        Ok(due)
    }

    /// Posts one `GroupPresence` to each replica of a group (§11.9.7).
    pub fn post_presence<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels does the work of the
        // member in each group.
        if !self.owns_channels()? {
            return Ok(());
        }

        let mut group = self.group_of(conversation)?;
        let Some(replicas) = Self::group_replicas_of(&group)? else {
            return Ok(());
        };

        let record = group
            .presence(now_ms / 1_000, rng)
            .map_err(|_| Error::Malformed)?;
        let write = group.credentials().ok_or(Error::Integrity)?.write_secret();
        let fallback = group.previous_credentials().map(|held| held.write_secret());
        self.save_group(conversation, &group, rng)?;

        // A presence is a signal of activity alone, and a later one takes
        // its place, thus no row keeps it.
        self.groups.posts.push_back(GroupPost {
            message: None,
            conversation,
            replicas,
            write,
            fallback,
            record,
            is_rotation: false,
            unsent: None,
            pending: [true; GROUP_REPLICAS],
        });
        self.put_clock(conversation, sent_key(conversation), now_ms / 1_000, rng)
    }

    /// Each member that this admin must remove for its silence, after the
    /// backoff of this device (`GRP-132`, `GRP-133`, `GRP-397`). A member
    /// with no clock starts one here, thus a device that became an admin
    /// never removes a member on a silence it did not watch (`GRP-396`).
    ///
    /// A silent moderator, admin, or owner loses its role first
    /// (`GRP-166`), and the owner credentials rotate after it. A removal
    /// that would leave fewer than two owners waits for a grant of `owner`
    /// (`GRP-168`), and [`Client::owner_needed`] shows it.
    pub fn members_to_evict<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Vec<(ConversationId, u16, Silence)>, Error> {
        self.groups.offered = false;
        let now = now_ms / 1_000;
        let mut due = Vec::new();
        for conversation in self.group_conversations()? {
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            if group.own_role().is_none_or(|role| role < Role::Admin) {
                continue;
            }

            // GRP-396, GRP-134: silence counts while this admin reads the
            // group with no backlog, and no removal comes before that. A
            // closed group removes nobody; the `GKEY` that its replicas
            // owe still goes at the end of its backlog (`GRP-363`).
            let watches = self.watches(conversation, &group, now, rng)?;
            if !watches || self.group_closed(conversation)? {
                continue;
            }

            let roster = group.roster();
            let (active, owners) = (roster.active_count(), roster.owner_count());
            let watched: Vec<(u16, Role)> = roster
                .active()
                .filter(|member| member.index != group.own_index())
                .map(|member| (member.index, member.role))
                .collect();
            for (index, role) in watched {
                let key = Self::member_key(conversation, index);
                let Some(seen) = self.clock(&key)? else {
                    self.put_clock(conversation, key, now, rng)?;
                    continue;
                };

                // GRP-063, GRP-166: only an owner takes the role of an
                // owner, thus an admin leaves a silent owner to the owners.
                let own_role = group.own_role();
                let action = match PresenceTracker::eviction(role, active, owners) {
                    Eviction::Remove => Some(Silence::Remove),
                    Eviction::DemoteFirst
                        if role < Role::Owner || own_role == Some(Role::Owner) =>
                    {
                        Some(Silence::Demote)
                    }
                    _ => None,
                };
                let Some(action) =
                    action.filter(|_| now.saturating_sub(seen) >= GROUP_SILENT_EVICT)
                else {
                    self.groups.evictions.remove(&(conversation, index));
                    continue;
                };
                match self.groups.evictions.get(&(conversation, index)) {
                    Some(at) if now >= *at => {
                        // A `GSUB` has no answer, thus a replica that this
                        // session heard nothing of may read nothing. One
                        // presence record asks it for a `GSEQ`, and the
                        // removal waits for it.
                        if !self.watch_answered(conversation, now_ms, rng)? {
                            continue;
                        }

                        due.push((conversation, index, action));

                        // GRP-076: the removal after a demotion waits for
                        // the rate of one epoch of this admin.
                        let next = now
                            .saturating_add(ROSTER_RATE_LIMIT)
                            .saturating_add(group.rotation_delay(rng));
                        self.groups.evictions.insert((conversation, index), next);
                    }
                    Some(_) => {}
                    None => {
                        let at = now.saturating_add(group.rotation_delay(rng));
                        self.groups.evictions.insert((conversation, index), at);
                    }
                }
            }
        }

        Ok(due)
    }

    /// Queues each `GKEY` that a replica of a group still owes, when this
    /// device holds the owner credentials. One carries a new `own_pk` under
    /// each credential that it replaced (`GRP-401`). One moves the replica
    /// to the credentials of the epoch that this device holds (`GRP-361`,
    /// `GRP-363`). A `GKEY` has no answer, thus each one goes again in each
    /// session of the group, once its backlog arrived. It goes until a
    /// `GSEQ` of that replica follows it in one session. A second `GKEY`
    /// with the same keys changes nothing there (§11.4.1). With `drew` this
    /// device drew the owner credentials just now: no replica holds them
    /// yet, thus no `GKEY` under them goes.
    fn queue_gkeys(
        &mut self,
        conversation: ConversationId,
        group: &Group,
        drew: bool,
    ) -> Result<(), Error> {
        // GRP-338: the device that owns the channels sends each command of
        // the member.
        if !self.owns_channels()? {
            return Ok(());
        }
        let Some(replicas) = Self::group_replicas_of(group)? else {
            return Ok(());
        };
        let Some(credentials) = group.credentials() else {
            return Ok(());
        };

        let (read_pk, write_pk) = (credentials.read_public(), credentials.write_public());
        let held = self.gkey_row(conversation)?;

        // GRP-362: a replica takes no `GKEY` before it accepted the
        // epoch-key record of this device.
        let waits = self.rotation_waits(conversation, group)?;
        let each = replicas
            .iter()
            .zip(held.taken)
            .zip(held.replaced)
            .zip(waits);
        for (which, (((replica, taken), replaced), waits)) in each.enumerate() {
            let Some(own) = group.owner(which) else {
                continue;
            };
            if waits {
                continue;
            }

            let job = |own: &Secret<32>, next_own_pk| -> Result<GroupRekey, Error> {
                Ok(GroupRekey {
                    relay: replica.relay,
                    group_queue_id: replica.group_queue_id,
                    own: secret_of(own.expose())?,
                    next_own_pk,
                    read_pk,
                    write_pk,
                })
            };
            let next = umbra_crypto::seal::public_of(own);

            // A rotation that never reached the group row replaced nothing.
            let replaced: Vec<&Secret<32>> = replaced
                .iter()
                .filter(|before| before.expose() != own.expose())
                .collect();
            if replaced.is_empty() && taken == Some(write_pk) {
                continue;
            }

            for before in replaced {
                self.groups.rekeys.push_back(job(before, Some(next))?);
            }

            if !drew {
                self.groups.rekeys.push_back(job(own, None)?);
            }

            let sent = GkeySent {
                write_pk,
                after: BTreeSet::new(),
            };
            self.groups.gkey_sent.insert((conversation, which), sent);
        }

        Ok(())
    }

    /// For each replica of a group, whether an epoch-key record of this
    /// device still waits for its `GSEQ` there (`GRP-362`).
    fn rotation_waits(
        &self,
        conversation: ConversationId,
        group: &Group,
    ) -> Result<[bool; GROUP_REPLICAS], Error> {
        // A kept upload holds the `GKEY` of its own secret alone. The epoch
        // of another rotator, and a later one, do not wait for it.
        let is_own = group.epoch_rotator().is_some_and(|rotator| {
            rotator == group.own_index()
                || group.roster().successor_of(rotator) == Some(group.own_index())
        });
        let mut waits = [false; GROUP_REPLICAS];
        let store = &self.open_ref()?.store;
        let upload = store.row_id(OWN_EPOCH, &upload_key(conversation));
        if let Some(plain) = store.get(OWN_EPOCH, &upload)?.map(Zeroizing::new) {
            let epoch = plain.get(..4) == Some(group.epoch().to_be_bytes().as_slice());
            if epoch && is_own {
                return Ok([true; GROUP_REPLICAS]);
            }
        }

        for (row, plain) in store.list(GROUP_UNSENT, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);
            let Some((_, post, arq)) = read_unsent(&plain, row) else {
                continue;
            };
            if !post.is_rotation {
                continue;
            }

            for (waits, replica) in waits.iter_mut().zip(arq) {
                *waits |= replica.state == REPLICA_PENDING;
            }
        }

        Ok(waits)
    }

    fn gkey_key(conversation: ConversationId) -> Vec<u8> {
        [conversation.0.as_slice(), b"gkey"].concat()
    }

    /// What the store holds of the `GKEY` commands of a group. A row that
    /// does not parse is a fault: an empty row in its place would let the
    /// next write lose the replaced owner credentials (`GRP-401`).
    fn gkey_row(&self, conversation: ConversationId) -> Result<GkeyRow, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(GROUP_OWNERS, &Self::gkey_key(conversation));
        match store.get(GROUP_OWNERS, &row)?.map(Zeroizing::new) {
            Some(plain) => GkeyRow::parse(&plain).ok_or(Error::Integrity),
            None => Ok(GkeyRow::default()),
        }
    }

    fn put_gkey_row<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        held: &GkeyRow,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open
            .store
            .row_id(GROUP_OWNERS, &Self::gkey_key(conversation));
        let mut batch = open.store.begin();

        // The row names no owner, thus it stays on this device: a linked
        // device sends no `GKEY` (`GRP-340`).
        batch.put(GROUP_OWNERS, row, None, &held.encode(), rng)?;

        Ok(batch.commit()?)
    }

    /// A replica returned the `GSEQ` of a kept record that left after the
    /// `GKEY` commands of this session, on the circuit that carried them.
    /// Thus those commands arrived. The replica holds the credentials of
    /// the epoch, and the owner credentials before the current ones leave
    /// the store (`GRP-401`).
    fn gkey_arrived<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        which: usize,
        row: &[u8; 16],
        rng: &mut R,
    ) -> Result<(), Error> {
        let key = (conversation, which);
        let Some(sent) = self.groups.gkey_sent.get(&key) else {
            return Ok(());
        };
        if !sent.after.contains(row) {
            return Ok(());
        }

        let write_pk = sent.write_pk;
        self.groups.gkey_sent.remove(&key);
        let mut held = self.gkey_row(conversation)?;
        if let Some(taken) = held.taken.get_mut(which) {
            *taken = Some(write_pk);
        }
        if let Some(replaced) = held.replaced.get_mut(which) {
            replaced.clear();
        }

        self.put_gkey_row(conversation, &held, rng)
    }

    /// The conversation of a group queue, or none when this device holds
    /// no group with that queue.
    pub fn conversation_of_queue(
        &mut self,
        group_queue_id: &[u8; 32],
    ) -> Result<Option<ConversationId>, Error> {
        Ok(self
            .group_of_queue(group_queue_id)?
            .map(|(conversation, _)| conversation))
    }

    /// The conversation and the group of a group queue, or none when this
    /// device holds no group with that queue. Each record of a group queue
    /// asks for it, thus a hint of an earlier scan saves the restore of
    /// each group. The group of a hint must hold the queue now, thus a
    /// change of the replicas gives no stale answer. A miss scans again.
    pub(super) fn group_of_queue(
        &mut self,
        group_queue_id: &[u8; 32],
    ) -> Result<Option<(ConversationId, Group)>, Error> {
        if let Some(conversation) = self.groups.queue_hints.get(group_queue_id).copied() {
            if let Ok(group) = self.group_of(conversation) {
                if holds_queue(&group, group_queue_id) {
                    return Ok(Some((conversation, group)));
                }
            }
        }

        self.groups.queue_hints.clear();
        for conversation in self.group_conversations()? {
            let Some(group) = self.scanned_group(conversation)? else {
                continue;
            };
            for held in group.replicas().into_iter().flat_map(|replicas| {
                (0..GROUP_REPLICAS).filter_map(move |index| replicas.reference(index))
            }) {
                self.groups
                    .queue_hints
                    .entry(held.group_queue_id)
                    .or_insert(conversation);
            }

            if holds_queue(&group, group_queue_id) {
                return Ok(Some((conversation, group)));
            }
        }

        Ok(None)
    }

    /// The group of a scan over each group, or none for a group whose row
    /// does not restore. That group stops no scan, and a fault of the file
    /// tells the user (`IDN-039`). A fault of the storage ends the scan.
    fn scanned_group(&mut self, conversation: ConversationId) -> Result<Option<Group>, Error> {
        match self.group_of(conversation) {
            Ok(group) => Ok(Some(group)),
            Err(error @ (Error::Storage | Error::Locked | Error::Closed)) => Err(error),
            Err(error) => {
                if error == Error::Integrity {
                    self.note_integrity_fault();
                }
                Ok(None)
            }
        }
    }

    /// The group of a scan that cannot change the client, or none for a
    /// group whose row does not restore. The scans that can change the
    /// client tell the user of such a row (`scanned_group`).
    pub(super) fn readable_group(
        &self,
        conversation: ConversationId,
    ) -> Result<Option<Group>, Error> {
        match self.group_of(conversation) {
            Ok(group) => Ok(Some(group)),
            Err(error @ (Error::Storage | Error::Locked | Error::Closed)) => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Whether a group other than `conversation` holds one of the group
    /// queues `ids`. A queue names one group, thus an admit or a relay
    /// that names the queue of another group takes none of its records.
    fn queue_held_elsewhere(
        &mut self,
        conversation: ConversationId,
        ids: &[[u8; 32]],
    ) -> Result<bool, Error> {
        for other in self.group_conversations()? {
            if other == conversation {
                continue;
            }

            let Some(group) = self.scanned_group(other)? else {
                continue;
            };
            if ids.iter().any(|id| holds_queue(&group, id)) {
                return Ok(true);
            }
        }

        // A queue that waits for the second one of its group is no group
        // row yet.
        let store = &self.open_ref()?.store;
        let own = store.row_ids(GROUP_QUEUE, Some(&conversation.0))?;
        for (row, plain) in store.list(GROUP_QUEUE, None)? {
            let plain = Zeroizing::new(plain);
            let held = plain.get(QUEUE_ROW_LEN..).unwrap_or(&[]);
            if !own.contains(&row) && ids.iter().any(|id| held == id.as_slice()) {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Puts each `GNEW` and each record that waits into the work list.
    /// The run of the group queues calls it at its start, because a
    /// record takes a fresh nonce and a counter of this device.
    pub fn resume_group_work<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        self.complete_made_groups(rng)?;
        self.requeue_group_creations()?;
        self.requeue_epoch_uploads()?;
        self.requeue_group_posts(rng)
    }

    /// Asks an admin of each group whose index a rival re-key took and that
    /// waits for no admit yet (`GRP-370`).
    pub fn ask_lost_groups<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        for conversation in self.group_conversations()? {
            // A fault of one group stops no other group. A fault of the
            // storage ends the scan.
            match self.ask_to_return(conversation, now_ms, rng) {
                Err(error @ (Error::Storage | Error::Locked | Error::Closed)) => return Err(error),
                Err(Error::Integrity) => self.note_integrity_fault(),
                _ => {}
            }
        }

        Ok(())
    }

    /// Puts each kept record back into the work list for each replica that
    /// gave no `GSEQ` and whose wait ran out (`GRP-196`, `NET-218`). This
    /// run sent it there, and a `LIMIT`, a refusal of another kind, or a
    /// circuit that no build reached left it with no answer. The wait
    /// doubles with each send, from `RESEND_FIRST` up to `RESEND_MAX`. No
    /// timer fires for it: the next pump after the wait carries the record
    /// (`NET-071`). A record that the task still holds goes twice, and the
    /// relay answers the second one with the `seq` that it holds
    /// (`NET-239`). The ARQ of a replica ends here as it ends at a new run
    /// (`NET-271`), and a message that no replica took then fails
    /// (`NET-272`).
    fn resend_group_posts<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let swept = self.groups.resend_swept;
        if self.groups.resent.is_empty()
            || (swept..swept.saturating_add(RESEND_SWEEP)).contains(&now)
        {
            return Ok(());
        }
        self.groups.resend_swept = now;
        let mut held = BTreeSet::new();
        let mut again = Vec::new();
        let mut changed = Vec::new();
        let mut ended = Vec::new();
        let mut failed = Vec::new();
        for (row, plain) in self.open_ref()?.store.list(GROUP_UNSENT, None)? {
            let plain = Zeroizing::new(plain);
            let Some((order, mut post, mut arq)) = read_unsent(&plain, row) else {
                continue;
            };

            held.insert(row);

            // A record in the work list goes from there, and a group that
            // closed takes none.
            let waits = self
                .groups
                .posts
                .iter()
                .any(|post| post.unsent == Some(row));
            if waits || self.group_closed(post.conversation).unwrap_or(true) {
                continue;
            }

            // A message that failed waits no more, as at a new run. A send
            // that ends after a close can time a record of it again.
            let accepted = arq.iter().any(|replica| replica.state == REPLICA_ACCEPTED);
            if let Some(message) = post.message.filter(|_| !accepted) {
                if self.open_ref()?.store.get(OUTBOX, &message.0)?.is_none() {
                    ended.push(row);
                    continue;
                }
            }

            let before = arq;
            let mut due = [false; GROUP_REPLICAS];
            for (which, (replica, due)) in arq.iter_mut().zip(&mut due).enumerate() {
                let Some(sent) = self.groups.resent.get(&(row, which)) else {
                    continue;
                };

                // A shift that pushes a set bit out gives a small value, and
                // `checked_shl` does not catch it.
                let doublings = replica.attempts.saturating_sub(1);
                let wait = if doublings >= RESEND_FIRST.leading_zeros() {
                    RESEND_MAX
                } else {
                    (RESEND_FIRST << doublings).min(RESEND_MAX)
                };
                if replica.state != REPLICA_PENDING || now.saturating_sub(*sent) < wait {
                    continue;
                }

                replica.check(now);
                *due = replica.state == REPLICA_PENDING;
            }

            if arq.iter().all(|replica| replica.state != REPLICA_PENDING) {
                if let Some(message) = post.message.filter(|_| !accepted) {
                    failed.push(message);
                }

                ended.push(row);
                continue;
            }

            if arq != before {
                changed.push((row, post.conversation, unsent_row(order, &post, &arq)));
            }
            if due.contains(&true) {
                post.pending = due;
                again.push((order, post));
            }
        }

        self.groups.resent.retain(|(row, _), _| held.contains(row));
        if !changed.is_empty() || !ended.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for (row, conversation, value) in changed {
                batch.put(GROUP_UNSENT, row, Some(conversation.0), &value, rng)?;
            }
            for row in ended {
                batch.delete(GROUP_UNSENT, row);
            }

            batch.commit()?;
        }

        for message in failed {
            self.fail(&message, crate::FailureCause::NoReplica, rng)?;
        }

        again.sort_by_key(|(order, _)| *order);
        for (_, post) in again {
            // The next send sets the time of this replica again.
            for (which, pending) in post.pending.iter().enumerate() {
                if *pending {
                    if let Some(row) = post.unsent {
                        self.groups.resent.remove(&(row, which));
                    }
                }
            }

            self.groups.posts.push_back(post);
        }

        Ok(())
    }

    /// Puts each record of a group that no replica accepted back into the
    /// work list.
    fn requeue_group_posts<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        self.groups.posts.clear();
        self.groups.resent.clear();

        // GRP-392: each sealed record goes again as it was, in the order of
        // its seal. A group that is gone takes none, and a message that no
        // longer waits in the outbox takes none. A closed group can open
        // again (`GRP-210`), thus a record of it with no message stays in
        // the store and waits for that (`GRP-436`).
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        let mut ended = Vec::new();
        let mut failed = Vec::new();
        let mut sealed = BTreeSet::new();
        let now = crate::clock::unix_now();
        for (row, plain) in self.open_ref()?.store.list(GROUP_UNSENT, None)? {
            let plain = Zeroizing::new(plain);
            let Some((order, mut post, mut arq)) = read_unsent(&plain, row) else {
                dropped.push(row);
                continue;
            };

            let store = &self.open_ref()?.store;
            let is_held = store.get(GROUP, &post.conversation.0)?.is_some();

            // NET-258: a record that one replica accepted left the outbox,
            // and it still goes to the other one.
            let accepted = arq.iter().any(|replica| replica.state == REPLICA_ACCEPTED);
            let waits = match post.message {
                Some(message) => accepted || store.get(OUTBOX, &message.0)?.is_some(),
                None => true,
            };
            if !is_held || !waits {
                dropped.push(row);
                continue;
            }
            if self.group_closed(post.conversation)? {
                if post.message.is_some() {
                    dropped.push(row);
                }
                continue;
            }

            // NET-271: each replica ends its own ARQ, and NET-272 fails the
            // message only when no replica accepted it.
            for replica in &mut arq {
                replica.check(now);
            }

            post.pending = [
                arq[0].state == REPLICA_PENDING,
                arq[1].state == REPLICA_PENDING,
            ];
            if !post.pending.iter().any(|pending| *pending) {
                if !accepted {
                    if let Some(message) = post.message {
                        failed.push(message);
                    }
                }

                ended.push(row);
                continue;
            }

            if let Some(message) = post.message {
                sealed.insert(message);
            }

            kept.push((order, post));
        }

        if !dropped.is_empty() || !ended.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in dropped.into_iter().chain(ended) {
                batch.delete(GROUP_UNSENT, row);
            }

            batch.commit()?;
        }

        // NET-272, IMP-074: no replica took the record before its ARQ gave up.
        for message in failed {
            self.fail(&message, crate::FailureCause::NoReplica, rng)?;
        }

        kept.sort_by_key(|(order, _)| *order);
        self.groups
            .posts
            .extend(kept.into_iter().map(|(_, post)| post));
        let store = &self.open_ref()?.store;
        let mut waiting = Vec::new();
        let mut bad_rows = false;
        for (row, _) in store.list(OUTBOX, None)? {
            let Some(plain) = store.get(umbra_core::store::record::TableId::MESSAGE, &row)? else {
                continue;
            };

            // One row that does not read stops no other record.
            let plain = Zeroizing::new(plain);
            let Ok(conversation) = super::conversation_of(&plain) else {
                bad_rows = true;
                continue;
            };
            if store.get(GROUP, &conversation.0)?.is_none() || sealed.contains(&MsgRef(row)) {
                continue;
            }

            let (Ok(info), Some(app)) = (super::info_of(&plain), plain.get(MESSAGE_PREFIX..))
            else {
                bad_rows = true;
                continue;
            };
            waiting.push((
                info.stored_at_ms,
                conversation,
                MsgRef(row),
                Zeroizing::new(app.to_vec()),
            ));
        }

        if bad_rows {
            self.note_integrity_fault();
        }

        waiting.sort_by_key(|(stored_at, _, _, _)| *stored_at);

        // GRP-246: a record that no seal took yet takes the slot of the last
        // tick, as a send then would. GRP-415: one that cannot be sealed any
        // more fails alone, and the rest go.
        let tick_ms = self.clock.saturating_mul(1_000);
        for (stored_at, conversation, message, app) in waiting {
            if self
                .queue_group_post(
                    conversation,
                    Some(message),
                    &app,
                    stored_at.max(tick_ms),
                    rng,
                )
                .is_err()
            {
                self.fail(&message, crate::FailureCause::NoPath, rng)?;
            }
        }

        Ok(())
    }

    /// Puts each `GNEW` that no relay answered back into the work list, at
    /// an unlock or after a run of the group queues ended.
    pub(super) fn requeue_group_creations(&mut self) -> Result<(), Error> {
        self.groups.creations.clear();
        let store = &self.open_ref()?.store;
        let mut jobs = Vec::new();
        let mut bad = false;
        for (_, plain) in store.list(GROUP_QUEUE, None)? {
            let plain = Zeroizing::new(plain);

            // A row that carries its identifier is done.
            if plain.len() != QUEUE_ROW_LEN {
                continue;
            }

            // One row that does not read stops no other group.
            match read_queue_row(&plain) {
                Ok(job) => jobs.push(job),
                Err(_) => bad = true,
            }
        }

        for (group_id, replica, relay) in jobs {
            match self.group_creation(group_id, replica, relay) {
                Ok(job) => self.groups.creations.push_back(job),
                Err(Error::Integrity | Error::Malformed | Error::NotFound) => bad = true,
                Err(fault) => return Err(fault),
            }
        }

        if bad {
            self.note_integrity_fault();
        }

        Ok(())
    }

    /// The `GNEW` job of one queue row.
    fn group_creation(
        &self,
        group_id: [u8; 32],
        replica: u8,
        relay: [u8; 32],
    ) -> Result<GroupQueueJob, Error> {
        let conversation = self.conversation_of_group(&group_id)?;
        let group = self.group_of(conversation)?;
        let credentials = group.credentials().ok_or(Error::Integrity)?;
        let own = group.owner(usize::from(replica)).ok_or(Error::Integrity)?;

        Ok(GroupQueueJob {
            group_id,
            replica,
            relay,
            read_pk: credentials.read_public(),
            write_pk: credentials.write_public(),
            own: secret_of(own.expose())?,
        })
    }
}

/// The row of a kept record: its order, the conversation, whether it
/// starts an epoch, the credentials, the two replicas, and the record.
fn unsent_row(
    order: u64,
    post: &GroupPost,
    arq: &[ReplicaArq; GROUP_REPLICAS],
) -> Zeroizing<Vec<u8>> {
    let mut value = Zeroizing::new(Vec::with_capacity(
        (UNSENT_HEAD + GROUP_REPLICAS * REPLICA_ARQ_LEN).saturating_add(post.record.len()),
    ));
    value.push(UNSENT_ARQ_VERSION);
    value.extend_from_slice(&order.to_be_bytes());
    value.extend_from_slice(&post.conversation.0);
    value.push(u8::from(post.is_rotation));
    value.push(u8::from(post.fallback.is_some()));
    value.extend_from_slice(post.write.expose());
    value.extend_from_slice(
        post.fallback
            .as_ref()
            .map_or(&[0u8; 32], |held| held.expose()),
    );
    for replica in &post.replicas {
        value.extend_from_slice(&replica.relay);
        value.extend_from_slice(&replica.group_queue_id);
    }

    value.push(u8::from(post.message.is_some()));
    value.extend_from_slice(&post.message.map_or([0u8; 16], |message| message.0));
    for replica in arq {
        value.push(replica.state);
        value.extend_from_slice(&replica.attempts.to_be_bytes());
        value.extend_from_slice(&replica.first.to_be_bytes());
    }

    value.extend_from_slice(&post.record);
    value
}

/// The first byte of a kept record that names its message. A row of the
/// first form starts with its order, whose first byte is zero.
const UNSENT_VERSION: u8 = 2;

/// The first byte of a kept record that holds the ARQ of each replica
/// after the message.
const UNSENT_ARQ_VERSION: u8 = 3;

/// The width of the ARQ of one replica: its state, its sends, and the time
/// of its first send.
const REPLICA_ARQ_LEN: usize = 1 + 4 + 8;

/// The fixed part of a kept record ahead of the record.
const UNSENT_HEAD: usize = 1 + 8 + 16 + 1 + 1 + 32 + 32 + GROUP_REPLICAS * 64 + 1 + 16;

/// The fixed part of a row of the first form, which names no message.
const UNSENT_HEAD_V1: usize = 8 + 16 + 1 + 1 + 32 + 32 + GROUP_REPLICAS * 64;

fn read_unsent_row(plain: &[u8], row: [u8; 16]) -> Option<(u64, GroupPost)> {
    read_unsent(plain, row).map(|(order, post, _)| (order, post))
}

/// A kept record with the ARQ of each replica. A row of an earlier form
/// holds none, and each replica then takes the record.
fn read_unsent(
    plain: &[u8],
    row: [u8; 16],
) -> Option<(u64, GroupPost, [ReplicaArq; GROUP_REPLICAS])> {
    let has_arq = plain.first() == Some(&UNSENT_ARQ_VERSION);
    let (body, head) = if plain.first() == Some(&UNSENT_VERSION) || has_arq {
        (plain.get(1..)?, UNSENT_HEAD - 1)
    } else {
        (plain, UNSENT_HEAD_V1)
    };
    let mut arq = [ReplicaArq::default(); GROUP_REPLICAS];
    let head = if has_arq {
        let arq_end = head.checked_add(GROUP_REPLICAS * REPLICA_ARQ_LEN)?;
        let (fields, _) = body.get(head..arq_end)?.as_chunks::<REPLICA_ARQ_LEN>();
        for (replica, field) in arq.iter_mut().zip(fields) {
            replica.state = *field.first()?;
            replica.attempts = u32::from_be_bytes(field.get(1..5)?.try_into().ok()?);
            replica.first = u64::from_be_bytes(field.get(5..13)?.try_into().ok()?);
        }

        arq_end
    } else {
        head
    };
    let take = |from: usize| -> Option<[u8; 32]> { body.get(from..)?.get(..32)?.try_into().ok() };
    let order = u64::from_be_bytes(body.get(..8)?.try_into().ok()?);
    let conversation = ConversationId(body.get(8..24)?.try_into().ok()?);
    let is_rotation = *body.get(24)? == 1;
    let has_fallback = *body.get(25)? == 1;
    let write = secret_of(body.get(26..58)?).ok()?;
    let fallback = has_fallback
        .then(|| body.get(58..90))
        .flatten()
        .and_then(|bytes| secret_of(bytes).ok());
    let replica = |at: usize| -> Option<GroupReplica> {
        Some(GroupReplica {
            relay: take(at)?,
            group_queue_id: take(at.checked_add(32)?)?,
        })
    };
    let replicas = [replica(90)?, replica(154)?];
    let message = if head == UNSENT_HEAD_V1 {
        None
    } else {
        let has_message = *body.get(218)? == 1;
        let id: [u8; 16] = body.get(219..235)?.try_into().ok()?;
        has_message.then_some(MsgRef(id))
    };
    let record = body.get(head..)?.to_vec();
    if record.is_empty() {
        return None;
    }

    let pending = [
        arq[0].state == REPLICA_PENDING,
        arq[1].state == REPLICA_PENDING,
    ];

    Some((
        order,
        GroupPost {
            message,
            conversation,
            replicas,
            write,
            fallback,
            record,
            is_rotation,
            unsent: Some(row),
            pending,
        },
        arq,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use umbra_core::{
        session::node::ContactId,
        store::{
            engine::{Batch, MemoryBackend, StoredRow, StoredTable},
            wrap::{Cost, SecureElement},
        },
        Error as CoreError,
    };
    use umbra_crypto::{
        hmac::{digest::KeyInit, Hmac, Mac},
        rand_core::{TryCryptoRng, TryRng},
        sha2::Sha256,
    };

    use super::*;

    struct Rng(u64);

    impl TryRng for Rng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            Ok(self.0 >> 11 ^ self.0 << 7)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }

            Ok(())
        }
    }

    impl TryCryptoRng for Rng {}

    #[derive(Clone)]
    struct Element([u8; 32]);

    impl SecureElement for Element {
        fn keyed(&self, input: &[u8]) -> Result<[u8; 32], CoreError> {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&self.0).map_err(|_| CoreError::Malformed)?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().into())
        }
    }

    std::thread_local! {
        /// The count of store batches that each device of this test thread
        /// takes before its store stops, or none for no bound.
        static WRITES_LEFT: core::cell::Cell<Option<u32>> = const { core::cell::Cell::new(None) };
    }

    /// A store in memory that stops after `WRITES_LEFT` batches, as the
    /// store of a process that ends there.
    #[derive(Default)]
    struct Halting(MemoryBackend);

    impl Backend for Halting {
        fn read(&self, table: TableId, row_id: &RowId) -> Result<Option<StoredRow>, CoreError> {
            self.0.read(table, row_id)
        }

        fn rows(&self, table: TableId, owner: Option<&RowId>) -> Result<Vec<StoredRow>, CoreError> {
            self.0.rows(table, owner)
        }

        fn row_ids(
            &self,
            table: TableId,
            after: Option<&RowId>,
            limit: usize,
        ) -> Result<Vec<RowId>, CoreError> {
            self.0.row_ids(table, after, limit)
        }

        fn tables(&self) -> Result<Vec<(TableId, StoredTable)>, CoreError> {
            self.0.tables()
        }

        fn apply(&mut self, batch: &Batch) -> Result<(), CoreError> {
            let stopped = WRITES_LEFT.with(|left| match left.get() {
                Some(0) => true,
                Some(count) => {
                    left.set(Some(count - 1));
                    false
                }
                None => false,
            });
            if stopped {
                return Err(CoreError::Storage);
            }

            self.0.apply(batch)
        }
    }

    type Device = Client<Halting, Element>;

    /// Runs `act` on stores that take `writes` more batches and then stop.
    fn stop_after<T>(writes: u32, act: impl FnOnce() -> T) -> T {
        WRITES_LEFT.with(|left| left.set(Some(writes)));
        let out = act();
        WRITES_LEFT.with(|left| left.set(None));
        out
    }

    /// A new start of a device: its memory goes, and the store stays.
    fn restart(client: &mut Device, now: u64, rng: &mut Rng) {
        client.lock();
        client.unlock(&units("correct horse"), now).unwrap();
        client.resume_group_work(rng).unwrap();
    }

    const CHEAP: Cost = Cost { m_kib: 64, t: 1 };
    const RELAYS: [[u8; 32]; 2] = [[0xA1; 32], [0xB2; 32]];
    const QUEUES: [[u8; 32]; 2] = [[0xC3; 32], [0xD4; 32]];
    const T0: u64 = 1_700_000_000;
    const DAY: u64 = 86_400;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn new_client(rng: &mut Rng) -> Device {
        Client::create(
            Halting::default(),
            Element([1; 32]),
            &units("correct horse"),
            CHEAP,
            1_000,
            rng,
        )
        .unwrap()
    }

    /// A group of `admin` with both of its queues.
    fn new_group(admin: &mut Device, rng: &mut Rng) -> ConversationId {
        let group = admin.create_group("Summit", RELAYS, T0, rng).unwrap();
        let group_id = admin.group_info(group).unwrap().group_id;
        for (replica, (relay, queue)) in RELAYS.into_iter().zip(QUEUES).enumerate() {
            admin
                .group_queue_made(&group_id, replica as u8, relay, queue, rng)
                .unwrap();
        }
        while admin.take_group_creation().is_some() {}
        group
    }

    /// Puts one record of a contact into a client, as the network would.
    fn deliver(client: &mut Device, from: &ContactId, app: &[u8], now_ms: u64, rng: &mut Rng) {
        client
            .commit_network(&[], &[(*from, app.to_vec())], now_ms, rng)
            .unwrap();
    }

    /// Each waiting post of `from` goes, each replica answers it, and each
    /// device of `to` reads it from the first replica.
    fn carry(from: &mut Device, to: &mut [&mut Device], seq: &mut u32, now: u64, rng: &mut Rng) {
        while let Some(post) = from.take_group_post() {
            if let Some(row) = post.unsent {
                for (replica, at) in post.replicas.iter().zip([7, 9]) {
                    from.group_post_sent(&row, &replica.relay, now, rng)
                        .unwrap();
                    from.group_post_accepted(&row, &replica.relay, rng).unwrap();
                    from.add_answered(&row, &replica.relay, at, now * 1_000, rng)
                        .unwrap();
                }
            }
            *seq += 1;
            for reader in to.iter_mut() {
                reader
                    .on_group_record(&QUEUES[0], *seq, &post.record, now * 1_000, rng)
                    .unwrap();
            }
        }
    }

    /// Brings `joiner` into `group` of `admin` with the offer, the join
    /// record, the add and the admit of §11.9.1. `peers` names the joiner at
    /// the admin and the admin at the joiner.
    fn invite(
        admin: &mut Device,
        joiner: &mut Device,
        group: ConversationId,
        peers: (ContactId, ContactId),
        now: u64,
        rng: &mut Rng,
    ) -> ConversationId {
        invite_with(admin, joiner, group, peers, now, rng, <[u8]>::to_vec)
    }

    /// As [`invite`], and the joiner fetches the snapshot that `fetched`
    /// makes of the one that the admin wrote.
    fn invite_with(
        admin: &mut Device,
        joiner: &mut Device,
        group: ConversationId,
        peers: (ContactId, ContactId),
        now: u64,
        rng: &mut Rng,
        fetched: fn(&[u8]) -> Vec<u8>,
    ) -> ConversationId {
        let (at_joiner, group_id, snapshot) = admit(admin, joiner, group, peers, now, rng);
        let member = joiner
            .accept_group_admit(at_joiner, &group_id, &fetched(&snapshot), now + 1, rng)
            .unwrap();
        while admin.next_event().is_some() {}
        while joiner.next_event().is_some() {}
        member
    }

    /// The steps of [`invite`] up to the admit at the joiner. The result is
    /// the conversation of the admin at the joiner, the group identifier,
    /// and the snapshot that the admin wrote.
    fn admit(
        admin: &mut Device,
        joiner: &mut Device,
        group: ConversationId,
        peers: (ContactId, ContactId),
        now: u64,
        rng: &mut Rng,
    ) -> (ConversationId, [u8; 32], Vec<u8>) {
        admit_beside(admin, joiner, &mut [], group, peers, now, rng)
    }

    /// As [`admit`], and each of `members` reads the add.
    fn admit_beside(
        admin: &mut Device,
        joiner: &mut Device,
        members: &mut [&mut Device],
        group: ConversationId,
        peers: (ContactId, ContactId),
        now: u64,
        rng: &mut Rng,
    ) -> (ConversationId, [u8; 32], Vec<u8>) {
        let at_admin = admin.conversation_for(&peers.0 .0).unwrap();
        let at_joiner = joiner.conversation_for(&peers.1 .0).unwrap();
        let group_id = admin.group_info(group).unwrap().group_id;
        admin
            .offer_group(group, at_admin, now * 1_000, rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();
        deliver(joiner, &peers.1, &offer.app, now * 1_000 + 100, rng);
        let offers = joiner.group_offers().unwrap();
        let held = offers
            .iter()
            .find(|offer| offer.from == at_joiner && offer.group_id == group_id)
            .unwrap();
        joiner
            .accept_group_offer(held, now * 1_000 + 200, rng)
            .unwrap();
        let asked = joiner.take_outgoing().unwrap();
        deliver(admin, &peers.0, &asked.app, now * 1_000 + 300, rng);
        let joiners = admin.group_joiners().unwrap();
        let waiting = joiners
            .iter()
            .find(|held| held.from == at_admin && held.group_id == group_id)
            .unwrap();
        let admission = admin.add_joiner(waiting, now * 1_000 + 400, rng).unwrap();
        carry(admin, members, &mut 0, now, rng);
        admin
            .admit_joiner(
                waiting,
                admission.index,
                b"a descriptor",
                now * 1_000 + 500,
                rng,
            )
            .unwrap();
        let admit = admin.take_outgoing().unwrap();
        deliver(joiner, &peers.1, &admit.app, now * 1_000 + 600, rng);
        (at_joiner, group_id, admission.snapshot)
    }

    /// One pump of the run of the group queues at `now`, as the bindings
    /// make it. The pump makes the subscriptions, the `GSUB` of each group
    /// that `reading` does not hold, and the look at the silent members.
    /// The tick that names each group that a subscription reads comes last.
    fn pump(
        client: &mut Device,
        reading: &mut BTreeSet<ConversationId>,
        now: u64,
        rng: &mut Rng,
    ) -> Vec<(ConversationId, u16, Silence)> {
        for subscription in client.group_subscriptions(rng).unwrap() {
            if reading.insert(subscription.conversation) {
                client
                    .group_reads(&[subscription.conversation], now * 1_000, rng)
                    .unwrap();
            }
        }

        while client.take_epoch_upload().is_some() {}
        let silent = client.members_to_evict(now * 1_000, rng).unwrap();
        let read: Vec<ConversationId> = reading.iter().copied().collect();
        client.group_reads(&read, now * 1_000, rng).unwrap();
        silent
    }

    fn say(
        client: &mut Device,
        conversation: ConversationId,
        text: &str,
        now: u64,
        rng: &mut Rng,
    ) -> MsgRef {
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units(text)).unwrap();
        client.send_draft(draft, now * 1_000, rng).unwrap()
    }

    const AT_ADMIN: ContactId = ContactId([0x51; 32]);
    const AT_JOINER: ContactId = ContactId([0x52; 32]);

    #[test]
    fn a_hint_of_a_group_queue_gives_no_stale_answer() {
        let mut rng = Rng(332);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        for queue in QUEUES {
            assert_eq!(client.conversation_of_queue(&queue).unwrap(), Some(group));
        }

        // A hint that names a conversation whose group does not hold the
        // queue passes no check, and the scan answers.
        client
            .groups
            .queue_hints
            .insert(QUEUES[0], ConversationId([0xEE; 16]));
        assert_eq!(
            client.conversation_of_queue(&QUEUES[0]).unwrap(),
            Some(group)
        );
        client.groups.queue_hints.insert([0xAB; 32], group);
        assert_eq!(client.conversation_of_queue(&[0xAB; 32]).unwrap(), None);
    }

    #[test]
    fn a_gkey_row_that_does_not_parse_is_a_fault_and_no_empty_row() {
        let mut rng = Rng(331);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        assert!(client.gkey_row(group).is_ok());

        let open = client.open_mut().unwrap();
        let row = open.store.row_id(GROUP_OWNERS, &Device::gkey_key(group));
        let mut batch = open.store.begin();
        batch
            .put(GROUP_OWNERS, row, None, &[0x7F, 1, 2], &mut rng)
            .unwrap();
        batch.commit().unwrap();

        assert!(matches!(client.gkey_row(group), Err(Error::Integrity)));
    }

    #[test]
    fn a_gkey_row_keeps_each_owed_delivery_one_time_and_reads_a_row_of_version_1() {
        let mut held = GkeyRow::default();
        held.owe(7);
        held.owe(3);
        held.owe(7);
        let parsed = GkeyRow::parse(&held.encode()).unwrap();
        assert_eq!(parsed.owed, [7, 3]);

        // A row of version 1 ends after the replicas, and it owes nothing.
        let mut old = held.encode();
        old[0] = GKEY_ROW_VERSION_V1;
        let end = old.len() - 1 - 2 * held.owed.len();
        let parsed = GkeyRow::parse(&old[..end]).unwrap();
        assert!(parsed.owed.is_empty());
    }

    #[test]
    fn an_owed_delivery_of_a_member_that_is_no_admin_goes_and_sends_nothing() {
        let mut rng = Rng(337);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let mut held = client.gkey_row(group).unwrap();
        held.owe(41);
        client.put_gkey_row(group, &held, &mut rng).unwrap();

        let posts = client.groups.posts.len();
        client
            .deliver_owed_owners(group, T0 * 1_000, &mut rng)
            .unwrap();
        assert!(client.gkey_row(group).unwrap().owed.is_empty());
        assert_eq!(client.groups.posts.len(), posts);
    }

    #[test]
    fn a_fault_after_the_commit_of_a_batch_fails_no_commit() {
        let mut rng = Rng(341);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        admin
            .offer_group(group, at_admin, T0 * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();

        // IMP-132: the batch of the record is in the store, and the write of
        // the offer after it fails. The commit gives Ok, thus the ACK goes,
        // and the fault waits for the caller.
        let committed = stop_after(1, || {
            joiner.commit_network(&[], &[(AT_JOINER, offer.app.clone())], T0 * 1_000, &mut rng)
        });
        assert_eq!(committed, Ok(()));
        assert_eq!(joiner.take_commit_fault(), Some(Error::Storage));
        assert_eq!(joiner.take_commit_fault(), None);
    }

    #[test]
    fn a_group_message_whose_steps_did_not_end_takes_them_at_its_next_copy() {
        let mut rng = Rng(342);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        say(&mut other, member, "meet at 8", T0 + 10, &mut rng);
        let post = other.take_group_post().unwrap();
        let held = client
            .on_group_record(&QUEUES[0], 30, &post.record, (T0 + 11) * 1_000, &mut rng)
            .unwrap()
            .unwrap();
        let sender = client.group_sender(&held).unwrap().unwrap();
        assert!(!client.group_steps_wait(&held, sender).unwrap());

        // A run that ended after the batch of the message left the sender
        // row with its wait mark.
        let waits = super::super::group_changes::group_sender_value(group, sender, false, true);
        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        batch
            .put(
                super::super::group_changes::GROUP_SENDER,
                held.0,
                Some(group.0),
                &waits,
                &mut rng,
            )
            .unwrap();
        batch.commit().unwrap();
        while client.next_event().is_some() {}
        assert!(client.group_steps_wait(&held, sender).unwrap());
        assert!(!client
            .group_steps_wait(&held, sender.wrapping_add(1))
            .unwrap());

        // The copy of the other replica runs the steps again, and the mark
        // goes last. The view learns of the message, which it did not.
        let again = client
            .on_group_record(&QUEUES[1], 30, &post.record, (T0 + 12) * 1_000, &mut rng)
            .unwrap();
        assert_eq!(again, Some(held));
        assert!(!client.group_steps_wait(&held, sender).unwrap());
        assert_eq!(client.group_sender(&held).unwrap(), Some(sender));
        assert!(
            std::iter::from_fn(|| client.next_event()).any(|event| matches!(
                event,
                Event::Message { message, .. } if message == held
            ))
        );

        // A copy after the steps ended drops at its `msg_id`.
        assert!(client
            .on_group_record(&QUEUES[1], 30, &post.record, (T0 + 13) * 1_000, &mut rng)
            .unwrap()
            .is_none());
        assert_eq!(client.messages(group).unwrap().len(), 1);
    }

    #[test]
    fn a_group_takes_no_queue_that_another_group_holds() {
        let mut rng = Rng(343);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);

        // A relay that names the queue of the first group for a second one
        // gives no queue to the second group.
        let second = client.create_group("Ridge", RELAYS, T0, &mut rng).unwrap();
        let second_id = client.group_info(second).unwrap().group_id;
        assert_eq!(
            client.group_queue_made(&second_id, 0, RELAYS[0], QUEUES[0], &mut rng),
            Err(Error::Malformed)
        );
        assert_eq!(
            client.group_queue_made(&second_id, 0, RELAYS[0], [0xE5; 32], &mut rng),
            Ok(false)
        );
        assert_eq!(
            client.group_queue_made(&second_id, 1, RELAYS[1], [0xF6; 32], &mut rng),
            Ok(true)
        );
        assert_eq!(
            client.conversation_of_queue(&QUEUES[0]).unwrap(),
            Some(group)
        );
        assert_eq!(
            client.conversation_of_queue(&[0xF6; 32]).unwrap(),
            Some(second)
        );

        // An admit that names the queues of a group of the joiner adopts
        // no group.
        let mut joiner = new_client(&mut rng);
        let own = new_group(&mut joiner, &mut rng);
        let (at_joiner, group_id, snapshot) = admit(
            &mut client,
            &mut joiner,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        assert_eq!(
            joiner
                .accept_group_admit(at_joiner, &group_id, &snapshot, T0 + 2, &mut rng)
                .map(|_| ()),
            Err(Error::Malformed)
        );
        assert_eq!(joiner.conversation_of_queue(&QUEUES[0]).unwrap(), Some(own));
    }

    #[test]
    fn a_group_row_that_does_not_restore_stops_no_scan_of_the_queues() {
        let mut rng = Rng(344);
        let mut client = new_client(&mut rng);
        let broken = new_group(&mut client, &mut rng);
        let second = client.create_group("Ridge", RELAYS, T0, &mut rng).unwrap();
        let second_id = client.group_info(second).unwrap().group_id;
        for (replica, queue) in [[0xE5; 32], [0xF6; 32]].into_iter().enumerate() {
            client
                .group_queue_made(&second_id, replica as u8, RELAYS[replica], queue, &mut rng)
                .unwrap();
        }
        while client.next_event().is_some() {}

        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        batch
            .put(GROUP, broken.0, None, &[0x7F; 40], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        client.groups.queue_hints.clear();

        // The scan passes the group that does not restore, and the user
        // learns of the fault one time.
        assert_eq!(
            client.conversation_of_queue(&[0xF6; 32]).unwrap(),
            Some(second)
        );
        client.groups.queue_hints.clear();
        assert_eq!(client.conversation_of_queue(&[0xAB; 32]).unwrap(), None);
        let faults = std::iter::from_fn(|| client.next_event())
            .filter(|event| *event == Event::IntegrityFault)
            .count();
        assert_eq!(faults, 1);
    }

    #[test]
    fn a_member_that_left_takes_a_new_invitation_into_the_conversation_it_held() {
        let mut rng = Rng(301);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        assert_eq!(joiner.group_info(member).unwrap().own_index, 1);
        let before = joiner.group_state_object(member, T0 + 2).unwrap();
        let subject = umbra_core::devset::sync::group_subject(
            &joiner.open_ref().unwrap().device_set_key,
            &group_id,
        );
        let mut seq = 20;
        say(&mut admin, group, "before", T0 + 10, &mut rng);
        carry(&mut admin, &mut [&mut joiner], &mut seq, T0 + 10, &mut rng);
        assert_eq!(joiner.messages(member).unwrap().len(), 1);

        // GRP-153: an offer to a group that this device is a member of is
        // no offer.
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        admin
            .offer_group(group, at_admin, (T0 + 11) * 1_000, &mut rng)
            .unwrap();
        let again = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &again.app,
            (T0 + 12) * 1_000,
            &mut rng,
        );
        assert!(joiner.group_offers().unwrap().is_empty());

        // The member leaves, and the row of its membership stays.
        joiner
            .leave_group(member, (T0 + 20) * 1_000, &mut rng)
            .unwrap();
        carry(&mut joiner, &mut [&mut admin], &mut seq, T0 + 20, &mut rng);
        assert!(!joiner.group_info(member).unwrap().is_member);
        assert_eq!(admin.group_info(group).unwrap().members, 1);
        admin
            .rotate_group(group, (T0 + 21) * 1_000, &mut rng)
            .unwrap();
        carry(&mut admin, &mut [], &mut seq, T0 + 21, &mut rng);
        assert_eq!(admin.group_info(group).unwrap().epoch, 2);

        // Part 11 §11.12: a membership that ended takes a new invitation.
        // The group of its admit takes the place of the row, in the
        // conversation that the device held.
        let back = invite(&mut admin, &mut joiner, group, peers, T0 + 30, &mut rng);
        assert_eq!(back, member);
        let info = joiner.group_info(member).unwrap();
        assert!(info.is_member && !info.is_closed);
        assert_eq!((info.own_index, info.members), (2, 2));
        assert_eq!(joiner.messages(member).unwrap().len(), 1);
        joiner.lock();
        joiner.unlock(&units("correct horse"), T0 + 40).unwrap();
        assert_eq!(joiner.group_info(member).unwrap().own_index, 2);
        say(&mut admin, group, "after", T0 + 50, &mut rng);
        carry(&mut admin, &mut [&mut joiner], &mut seq, T0 + 50, &mut rng);
        assert_eq!(joiner.messages(member).unwrap().len(), 2);

        // GRP-414: the state of an earlier admission that arrives late at
        // a device of the set replaces nothing.
        let now = joiner.group_state_object(member, T0 + 60).unwrap();
        joiner
            .apply_group_state(&subject, &before, &mut rng)
            .unwrap();
        assert_eq!(joiner.group_info(member).unwrap().own_index, 2);

        // The state of a membership takes the place of a row whose own
        // membership ended.
        joiner
            .leave_group(member, (T0 + 70) * 1_000, &mut rng)
            .unwrap();
        while joiner.take_group_post().is_some() {}
        assert!(!joiner.group_info(member).unwrap().is_member);
        joiner.apply_group_state(&subject, &now, &mut rng).unwrap();
        let info = joiner.group_info(member).unwrap();
        assert!(info.is_member);
        assert_eq!(info.own_index, 2);
        assert_eq!(joiner.messages(member).unwrap().len(), 2);
    }

    #[test]
    fn the_admin_of_an_offer_is_the_one_that_the_contact_of_the_admit_named() {
        let mut rng = Rng(302);
        let mut admin = new_client(&mut rng);
        let mut insider = new_client(&mut rng);
        let mut invited = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let inside = invite(
            &mut admin,
            &mut insider,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );

        // The admin offers the group. A member that is a contact of the
        // invited device then sends an offer of its own for the same group.
        // That offer names the roster key of the member as the key of the
        // admin.
        let peers = (ContactId([0x61; 32]), ContactId([0x62; 32]));
        let insider_at_invited = ContactId([0x63; 32]);
        let at_admin = admin.conversation_for(&peers.0 .0).unwrap();
        let admin_at_invited = invited.conversation_for(&peers.1 .0).unwrap();
        admin
            .offer_group(group, at_admin, (T0 + 10) * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();
        deliver(
            &mut invited,
            &peers.1,
            &offer.app,
            (T0 + 11) * 1_000,
            &mut rng,
        );
        let held = insider.group_of(inside).unwrap();
        let own_pk = held.own_roster_pk();
        let creator_pk = held.roster().member(0).unwrap().roster_pk.clone().unwrap();
        let invitation = GroupInvitation {
            group_id,
            stage: InvitationStage::Offer {
                name: "Summit",
                admin_roster_pk: &own_pk,
                creator_roster_pk: &creator_pk,
            },
        };
        let mut payload = vec![0u8; 4_096];
        let used = invitation.encode(&mut payload).unwrap();
        let control = GroupControl {
            control_type: ControlType::Invitation,
            payload: &payload[..used],
        };
        let mut body = vec![0u8; used + 8];
        let used = control.encode(&mut body).unwrap();
        let forged = AppMessage {
            kind: AppKind::GroupControl,
            msg_id: [0x77; 16],
            sent_at: (T0 + 12) * 1_000,
            body: &body[..used],
        };
        let mut app = vec![0u8; forged.len()];
        forged.encode(&mut app).unwrap();
        deliver(
            &mut invited,
            &insider_at_invited,
            &app,
            (T0 + 12) * 1_000,
            &mut rng,
        );
        assert_eq!(invited.group_offers().unwrap().len(), 2);

        // The invited device takes the offer of the admin, and the admin
        // admits it.
        let offers = invited.group_offers().unwrap();
        let taken = offers
            .iter()
            .find(|offer| offer.from == admin_at_invited)
            .unwrap();
        invited
            .accept_group_offer(taken, (T0 + 13) * 1_000, &mut rng)
            .unwrap();
        let asked = invited.take_outgoing().unwrap();
        deliver(
            &mut admin,
            &peers.0,
            &asked.app,
            (T0 + 14) * 1_000,
            &mut rng,
        );
        let joiners = admin.group_joiners().unwrap();
        let admission = admin
            .add_joiner(&joiners[0], (T0 + 15) * 1_000, &mut rng)
            .unwrap();
        carry(&mut admin, &mut [], &mut 0, T0 + 15, &mut rng);
        admin
            .admit_joiner(
                &joiners[0],
                admission.index,
                b"a descriptor",
                (T0 + 16) * 1_000,
                &mut rng,
            )
            .unwrap();
        let admit = admin.take_outgoing().unwrap();
        deliver(
            &mut invited,
            &peers.1,
            &admit.app,
            (T0 + 17) * 1_000,
            &mut rng,
        );
        let member = invited
            .accept_group_admit(
                admin_at_invited,
                &group_id,
                &admission.snapshot,
                T0 + 18,
                &mut rng,
            )
            .unwrap();

        // GRP-244: the contact of the admit shows at the index that its own
        // offer named. It shows at no index that the offer of another
        // contact named.
        let members = invited.group_members(member).unwrap();
        let contact_of = |index: u16| {
            members
                .iter()
                .find(|held| held.index == index)
                .unwrap()
                .contact
        };
        assert_eq!(contact_of(0), Some(admin_at_invited));
        assert_eq!(contact_of(1), None);

        // The offer of the other contact left with the join.
        assert!(invited.group_offers().unwrap().is_empty());
    }

    #[test]
    fn an_admin_counts_silence_over_the_time_that_it_read_the_group_alone() {
        let mut rng = Rng(303);
        let mut admin = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let mut third = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        invite(
            &mut admin,
            &mut second,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        invite(
            &mut admin,
            &mut third,
            group,
            (ContactId([0x53; 32]), ContactId([0x54; 32])),
            T0 + 2,
            &mut rng,
        );
        let mut reading = BTreeSet::new();
        let start = T0 + 100;

        // GRP-396: a `GSUB` that just left read no backlog yet, and nobody
        // is silent before the watch starts.
        assert!(pump(&mut admin, &mut reading, start, &mut rng).is_empty());
        let watched = start + WATCH_QUIET;
        assert!(pump(&mut admin, &mut reading, watched, &mut rng).is_empty());

        // Each hour a tick names the group as read, for thirty days.
        let silent = watched + GROUP_SILENT_EVICT;
        let mut at = watched;
        while at < silent {
            at += 3_600;
            admin.group_reads(&[group], at * 1_000, &mut rng).unwrap();
        }

        // GRP-397: the backoff comes first. GRP-134: the replica of this
        // session gave no answer yet, thus one presence record asks it for
        // a `GSEQ`. No removal comes before that answer.
        assert!(pump(&mut admin, &mut reading, silent, &mut rng).is_empty());
        assert!(pump(&mut admin, &mut reading, silent + 3_600, &mut rng).is_empty());
        let probe = admin.take_group_post().unwrap();
        assert!(probe.message.is_none() && probe.unsent.is_none());
        assert!(pump(&mut admin, &mut reading, silent + 3_601, &mut rng).is_empty());
        assert!(admin.take_group_post().is_none());
        for relay in RELAYS {
            admin
                .group_replica_reached(group, &relay, true, &mut rng)
                .unwrap();
        }

        assert_eq!(
            pump(&mut admin, &mut reading, silent + 3_602, &mut rng),
            vec![(group, 1, Silence::Remove), (group, 2, Silence::Remove)]
        );

        // The device is off for 31 days. At its return each member is as
        // silent as before on the clock, and the admin watched none of that
        // time. No removal comes before the backlog arrived, and none after
        // it.
        admin.lock();
        let back = silent + 31 * DAY;
        admin.unlock(&units("correct horse"), back).unwrap();
        reading.clear();
        assert!(pump(&mut admin, &mut reading, back, &mut rng).is_empty());
        assert!(pump(&mut admin, &mut reading, back + WATCH_QUIET, &mut rng).is_empty());
        assert!(pump(
            &mut admin,
            &mut reading,
            back + WATCH_QUIET + 3_600,
            &mut rng
        )
        .is_empty());
        assert!(pump(
            &mut admin,
            &mut reading,
            back + WATCH_QUIET + 7_200,
            &mut rng
        )
        .is_empty());

        // A tick that is missing for more than `CLOCK_SKEW` ends the watch,
        // and the time of the hole counts for no silence.
        let hole = back + 40 * DAY;
        assert!(pump(&mut admin, &mut reading, hole, &mut rng).is_empty());
        assert!(pump(&mut admin, &mut reading, hole + WATCH_QUIET, &mut rng).is_empty());
        assert!(pump(
            &mut admin,
            &mut reading,
            hole + WATCH_QUIET + 3_600,
            &mut rng
        )
        .is_empty());

        // SCP-019: a movement of the clock starts each silence again.
        let moved = hole + 40 * DAY;
        admin.clock_check(moved * 1_000, &mut rng);
        assert!(pump(&mut admin, &mut reading, moved, &mut rng).is_empty());
        assert!(pump(&mut admin, &mut reading, moved + 3_600, &mut rng).is_empty());

        // A subscription that ended watches nothing.
        reading.clear();
        admin
            .group_reads(&[], (moved + 3_601) * 1_000, &mut rng)
            .unwrap();
        let far = moved + 60 * DAY;
        assert!(admin
            .members_to_evict(far * 1_000, &mut rng)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_gkey_of_new_owner_credentials_goes_again_until_a_gseq_follows_it() {
        let mut rng = Rng(304);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let mut seq = 20;
        let owners = |client: &Device| -> [[u8; 32]; 2] {
            let held = client.group_of(group).unwrap();
            [
                *held.owner(0).unwrap().expose(),
                *held.owner(1).unwrap().expose(),
            ]
        };
        client
            .set_group_role(group, 1, Role::Admin, (T0 + 10) * 1_000, &mut rng)
            .unwrap();
        carry(&mut client, &mut [&mut other], &mut seq, T0 + 10, &mut rng);
        while client.take_group_rekey().is_some() {}
        let old = owners(&client);

        // GRP-401: the demotion draws new owner credentials, and the `GKEY`
        // of each replica goes under the ones that they replace.
        client
            .set_group_role(group, 1, Role::Member, (T0 + 20) * 1_000, &mut rng)
            .unwrap();
        let new = owners(&client);
        assert_ne!(new, old);
        let first: Vec<GroupRekey> = core::iter::from_fn(|| client.take_group_rekey()).collect();
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|job| job.next_own_pk.is_some()));

        // The run ends before either `GKEY` left. The credentials before
        // are in the store, and the next session sends each `GKEY` again,
        // once it read its backlog.
        client.lock();
        client.unlock(&units("correct horse"), T0 + 100).unwrap();
        assert!(client.take_group_rekey().is_none());
        let mut reading = BTreeSet::new();
        pump(&mut client, &mut reading, T0 + 100, &mut rng);
        assert!(client.take_group_rekey().is_none());
        pump(&mut client, &mut reading, T0 + 100 + WATCH_QUIET, &mut rng);
        let again: Vec<GroupRekey> = core::iter::from_fn(|| client.take_group_rekey()).collect();
        for (which, relay) in RELAYS.iter().enumerate() {
            let carried: Vec<&GroupRekey> = again
                .iter()
                .filter(|job| job.relay == *relay && job.next_own_pk.is_some())
                .collect();
            assert_eq!(carried.len(), 1);
            assert_eq!(*carried[0].own.expose(), old[which]);
            assert!(again.iter().any(|job| job.relay == *relay
                && job.next_own_pk.is_none()
                && *job.own.expose() == new[which]));
        }

        let held = client.gkey_row(group).unwrap();
        assert!(held.replaced.iter().all(|before| before.len() == 1));

        // A record that leaves after them takes its `GSEQ` at each replica:
        // each `GKEY` arrived, and the credentials before leave the store.
        say(&mut client, group, "after the rotation", T0 + 300, &mut rng);
        carry(&mut client, &mut [&mut other], &mut seq, T0 + 300, &mut rng);
        let held = client.gkey_row(group).unwrap();
        assert!(held.replaced.iter().all(Vec::is_empty));
        assert!(held.taken.iter().all(Option::is_some));
        client.lock();
        client.unlock(&units("correct horse"), T0 + 1_000).unwrap();
        reading.clear();
        pump(&mut client, &mut reading, T0 + 1_000, &mut rng);
        pump(
            &mut client,
            &mut reading,
            T0 + 1_000 + WATCH_QUIET,
            &mut rng,
        );
        assert!(client.take_group_rekey().is_none());
    }

    #[test]
    fn a_closed_group_fails_a_message_and_opens_when_a_replica_answers() {
        let mut rng = Rng(305);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        client.close_group(group, &mut rng).unwrap();
        assert!(client.group_info(group).unwrap().is_closed);

        // GRP-210: the message did not go, and the view shows it.
        let message = say(&mut client, group, "into a closed group", T0 + 10, &mut rng);
        assert!(client.take_group_post().is_none());
        assert_eq!(client.info(&message).unwrap().delivery, Delivery::Failed);
        while client.next_event().is_some() {}
        // A replica that answers under the credentials of this device holds
        // the group queue, thus the group is not gone.
        client.group_queue_reached(&QUEUES[1], &mut rng).unwrap();
        assert!(!client.group_info(group).unwrap().is_closed);
        assert_eq!(client.next_event(), Some(Event::Conversations));
        client
            .send_again(&message, (T0 + 20) * 1_000, &mut rng)
            .unwrap();
        assert!(client.take_group_post().is_some());
    }

    #[test]
    fn a_subscription_moves_the_replica_when_its_gsub_goes_and_not_before() {
        let mut rng = Rng(306);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let relay_of = |client: &mut Device| {
            let held = client.group_subscriptions(&mut Rng(1)).unwrap();
            assert_eq!(held.len(), 1);
            held[0].relay
        };

        // GRP-204: a pump that sends no `GSUB` changes nothing.
        let stored = client.group_of(group).unwrap().export().unwrap();
        let first = relay_of(&mut client);
        assert_eq!(relay_of(&mut client), first);
        assert_eq!(client.group_of(group).unwrap().export().unwrap(), stored);

        // The `GSUB` goes, and the next one takes the other replica. That
        // is in the same session after a `GSUB` that found no circuit
        // (`GRP-391`), and in the next session else.
        client
            .group_reads(&[group], (T0 + 10) * 1_000, &mut rng)
            .unwrap();
        while client.take_epoch_upload().is_some() {}
        let second = relay_of(&mut client);
        assert_ne!(second, first);
        assert_eq!(relay_of(&mut client), second);
        client
            .group_reads(&[group], (T0 + 20) * 1_000, &mut rng)
            .unwrap();
        while client.take_epoch_upload().is_some() {}
        assert_eq!(relay_of(&mut client), first);

        // A tick that names the group as read sends no `GSUB`.
        while client.take_epoch_upload().is_some() {}
        client
            .group_reads(&[group], (T0 + 21) * 1_000, &mut rng)
            .unwrap();
        assert_eq!(relay_of(&mut client), first);

        // NTF-093: the `GNREG` of the replica of a `GSUB` goes with it, and
        // no other one before its time.
        while client.take_epoch_upload().is_some() {}
        client
            .set_group_notify(
                group,
                [9; 32],
                &[7; umbra_wire::address::LEN],
                T0 + 30,
                &mut rng,
            )
            .unwrap();
        for due in client.notify_registrations_due(T0 + 30).unwrap() {
            // A `GNREG` that settled for another notify queue marks nothing.
            client
                .notify_registered(group, due.which, &[8; 4], T0 + 30, &mut rng)
                .unwrap();
        }
        assert!(!client.notify_registrations_due(T0 + 30).unwrap().is_empty());
        for due in client.notify_registrations_due(T0 + 30).unwrap() {
            client
                .notify_registered(group, due.which, &due.queue, T0 + 30, &mut rng)
                .unwrap();
        }

        assert!(client.notify_registrations_due(T0 + 31).unwrap().is_empty());
        let next = relay_of(&mut client);
        client
            .group_reads(&[group], (T0 + 40) * 1_000, &mut rng)
            .unwrap();
        let due = client.notify_registrations_due(T0 + 40).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].relay, next);
        client
            .notify_registered(group, due[0].which, &due[0].queue, T0 + 40, &mut rng)
            .unwrap();
        assert!(client.notify_registrations_due(T0 + 41).unwrap().is_empty());
    }

    #[test]
    fn a_record_that_a_replica_did_not_take_goes_again_inside_the_run() {
        let mut rng = Rng(307);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let sent = T0 + 10;
        say(&mut client, group, "hello", sent, &mut rng);
        let post = client.take_group_post().unwrap();
        let row = post.unsent.unwrap();
        for relay in RELAYS {
            client
                .group_post_sent(&row, &relay, sent, &mut rng)
                .unwrap();
        }

        // GRP-196: no replica answered, and no wait ran out yet.
        client
            .expire_group_holds((sent + RESEND_FIRST - 1) * 1_000, &mut rng)
            .unwrap();
        assert!(client.take_group_post().is_none());

        // The same bytes go again to each replica after the first wait.
        let again = sent + RESEND_FIRST + RESEND_SWEEP;
        client.expire_group_holds(again * 1_000, &mut rng).unwrap();
        let second = client.take_group_post().unwrap();
        assert_eq!(second.record, post.record);
        assert_eq!(second.unsent, Some(row));
        assert_eq!(second.pending, [true, true]);
        assert!(client.take_group_post().is_none());

        // One replica takes it, and the other one alone gets it once more,
        // after twice the wait.
        for relay in RELAYS {
            client
                .group_post_sent(&row, &relay, again, &mut rng)
                .unwrap();
        }

        client
            .group_post_accepted(&row, &RELAYS[0], &mut rng)
            .unwrap();
        client
            .expire_group_holds((again + RESEND_FIRST + RESEND_SWEEP) * 1_000, &mut rng)
            .unwrap();
        assert!(client.take_group_post().is_none());
        client
            .expire_group_holds((again + 2 * RESEND_FIRST + RESEND_SWEEP) * 1_000, &mut rng)
            .unwrap();
        let third = client.take_group_post().unwrap();
        assert_eq!(third.pending, [false, true]);
    }

    #[test]
    fn a_deletion_that_came_before_its_target_and_one_after_a_rekey_both_apply() {
        let mut rng = Rng(308);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;

        // DEV-093: one replica gives the deletion before the message. The
        // deletion waits. DEV-102: the client never held the message, thus
        // the view shows nothing at that position and no alert goes.
        let mine = say(&mut other, member, "a secret", T0 + 10, &mut rng);
        let message = other.take_group_post().unwrap();
        other
            .delete_for_everyone(&mine, ms(T0 + 11), &mut rng)
            .unwrap();
        let deletion = other.take_group_post().unwrap();
        assert!(client
            .on_group_record(&QUEUES[0], 31, &deletion.record, ms(T0 + 12), &mut rng)
            .unwrap()
            .is_none());
        assert!(client.messages(group).unwrap().is_empty());
        while client.next_event().is_some() {}
        assert!(client
            .on_group_record(&QUEUES[0], 30, &message.record, ms(T0 + 13), &mut rng)
            .unwrap()
            .is_none());
        // The copy of the other replica stays out as well.
        assert!(client
            .on_group_record(&QUEUES[1], 30, &message.record, ms(T0 + 14), &mut rng)
            .unwrap()
            .is_none());
        assert!(client.messages(group).unwrap().is_empty());
        while let Some(event) = client.next_event() {
            assert!(!matches!(event, Event::Message { .. }));
        }

        // An edit waits in the same way.
        let mine = say(&mut other, member, "meet at 8", T0 + 20, &mut rng);
        let message = other.take_group_post().unwrap();
        let mut draft = other.new_draft(member);
        draft.set_text(&units("meet at 9")).unwrap();
        other.edit(&mine, draft, ms(T0 + 21), &mut rng).unwrap();
        let edit = other.take_group_post().unwrap();
        client
            .on_group_record(&QUEUES[0], 33, &edit.record, ms(T0 + 22), &mut rng)
            .unwrap();
        let held = client
            .on_group_record(&QUEUES[0], 32, &message.record, ms(T0 + 23), &mut rng)
            .unwrap()
            .unwrap();
        assert_eq!(client.info(&held).unwrap().revisions, 1);

        // Part 11 §11.12: a re-key moves the member to a new index, and it
        // keeps its messages. Its deletion after the re-key applies to a
        // message that it sent before.
        let mut seq = 40;
        let mine = say(&mut other, member, "from the old index", T0 + 30, &mut rng);
        let post = other.take_group_post().unwrap();
        let held = client
            .on_group_record(&QUEUES[0], 34, &post.record, ms(T0 + 31), &mut rng)
            .unwrap()
            .unwrap();
        assert_eq!(client.info(&held).unwrap().sender, Some(1));
        other.rekey_groups(ms(T0 + 40), &mut rng).unwrap();
        carry(&mut other, &mut [&mut client], &mut seq, T0 + 40, &mut rng);
        assert_eq!(other.group_info(member).unwrap().own_index, 2);
        other
            .delete_for_everyone(&mine, ms(T0 + 50), &mut rng)
            .unwrap();
        carry(&mut other, &mut [&mut client], &mut seq, T0 + 50, &mut rng);
        assert!(client.info(&held).unwrap().deleted);
    }

    #[test]
    fn a_kind_that_is_no_message_of_a_group_makes_no_row_and_no_alert() {
        let mut rng = Rng(311);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        while client.next_event().is_some() {}
        // WIR-075, GRP-299, GRP-300: a receipt, a typing indicator, a
        // reaction, and a kind of the pairwise channel.
        let commit = [0x11u8; 64];
        let reveal = [0x22u8; 32];
        let kinds: [(AppKind, &[u8]); 6] = [
            (AppKind::Reaction, b"\x01\x02"),
            (AppKind::DeliveryReceipt, b"\x01"),
            (AppKind::ReadReceipt, b"\x01"),
            (AppKind::Typing, b"\x01"),
            (AppKind::VerifyCommit, &commit),
            (AppKind::VerifyReveal, &reveal),
        ];
        for (place, (kind, body)) in kinds.into_iter().enumerate() {
            let record = AppMessage {
                kind,
                msg_id: [0x60 + u8::try_from(place).unwrap(); 16],
                sent_at: (T0 + 10) * 1_000,
                body,
            };
            let mut app = vec![0u8; record.len()];
            record.encode(&mut app).unwrap();
            assert!(AppMessage::parse(&app, umbra_wire::app::Channel::Group).is_ok());
            let mut posting = other.group_of(member).unwrap();
            let sealed = posting.post(&app, T0 + 10, &mut rng).unwrap();
            other.save_group(member, &posting, &mut rng).unwrap();
            assert!(client
                .on_group_record(&QUEUES[0], 30, &sealed, (T0 + 11) * 1_000, &mut rng)
                .unwrap()
                .is_none());
        }

        assert!(client.messages(group).unwrap().is_empty());
        while let Some(event) = client.next_event() {
            assert!(!matches!(event, Event::Message { .. }));
        }
    }

    #[test]
    fn a_rich_record_around_no_text_is_no_message_of_a_group() {
        let mut rng = Rng(309);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );

        // DEV-174: a rich record takes its class from the kind that it goes
        // around, and one around a vote is no message.
        let rich = umbra_wire::app::rich::RichRecord {
            reply_target: [0; 16],
            thread_root: [0; 16],
            forward_depth: 0,
            mentions: Vec::new(),
            inner_kind: AppKind::PollVote,
            inner_body: b"no text at all",
        };
        let mut body = vec![0u8; rich.len()];
        rich.encode(umbra_wire::app::Channel::Group, &mut body)
            .unwrap();
        let record = AppMessage {
            kind: AppKind::Rich,
            msg_id: [0x42; 16],
            sent_at: (T0 + 10) * 1_000,
            body: &body,
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app).unwrap();
        let sealed = other
            .group_of(member)
            .unwrap()
            .post(&app, T0 + 10, &mut rng)
            .unwrap();
        assert!(client
            .on_group_record(&QUEUES[0], 30, &sealed, (T0 + 11) * 1_000, &mut rng)
            .unwrap()
            .is_none());
        assert!(client.messages(group).unwrap().is_empty());
    }

    #[test]
    fn a_rekey_record_for_an_index_that_no_rival_moved_removes_nobody() {
        let mut rng = Rng(310);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let member = invite(
            &mut admin,
            &mut joiner,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );

        // The member moves to new keys after it lost a device, and no rival
        // re-key ever came.
        let mut stolen = joiner.group_of(member).unwrap();
        joiner.rekey_groups((T0 + 10) * 1_000, &mut rng).unwrap();
        let rekey = joiner.take_group_post().unwrap();
        admin
            .on_group_record(&QUEUES[0], 21, &rekey.record, (T0 + 11) * 1_000, &mut rng)
            .unwrap();
        let moved = admin.group_of(group).unwrap().roster().successor_of(1);
        assert_eq!(moved, Some(2));
        while admin.take_group_post().is_some() {}
        // The lost device reads the same record, and its index left the
        // roster.
        let Outcome::Content {
            app, sender, slot, ..
        } = stolen.receive(&rekey.record, T0 + 11).unwrap()
        else {
            panic!("the lost device read no re-key");
        };
        let parsed = AppMessage::parse(&app, umbra_wire::app::Channel::Group).unwrap();
        stolen
            .apply_control_at(
                &GroupControl::parse(parsed.body).unwrap(),
                sender,
                slot,
                T0 + 11,
            )
            .unwrap();

        // GRP-349: the holder of the lost device signs a record for the old
        // index under its roster key, and sends it to the admin. No rival
        // moved that index, thus the admin discards the record: the index
        // that follows it holds the keys of the member itself.
        let fresh = umbra_core::group::join::JoinKeys::make(&mut rng).unwrap();
        let object = stolen.pairwise_rekey_object(&fresh, &mut rng).unwrap();
        let forged = AppMessage {
            kind: AppKind::GroupControl,
            msg_id: [0x66; 16],
            sent_at: (T0 + 20) * 1_000,
            body: &object,
        };
        let mut app = vec![0u8; forged.len()];
        forged.encode(&mut app).unwrap();
        deliver(&mut admin, &AT_ADMIN, &app, (T0 + 20) * 1_000, &mut rng);
        let held = admin.group_of(group).unwrap();
        assert!(held.roster().member(2).unwrap().active);
        assert!(admin.group_joiners().unwrap().is_empty());
        assert!(admin.take_group_post().is_none());
    }

    #[test]
    fn a_creator_that_rekeyed_invites_and_its_joiner_verifies_the_role() {
        let mut rng = Rng(331);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        invite(
            &mut admin,
            &mut first,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );

        // GRP-345: the creator lost a device, and it moves to new keys at
        // index 2 with its role.
        let mut seq = 20;
        admin.rekey_groups((T0 + 10) * 1_000, &mut rng).unwrap();
        carry(&mut admin, &mut [&mut first], &mut seq, T0 + 10, &mut rng);
        assert_eq!(admin.group_info(group).unwrap().own_index, 2);

        // GRP-426, GRP-427: the re-key is the path of its role, thus a
        // joiner verifies the owner at index 2 under the key of the
        // creation (GRP-428).
        let peers = (ContactId([0x71; 32]), ContactId([0x72; 32]));
        let joined = invite(&mut admin, &mut second, group, peers, T0 + 20, &mut rng);
        let info = second.group_info(joined).unwrap();
        assert!(info.is_member);
        assert_eq!(info.own_index, 3);
    }

    #[test]
    fn an_admin_behind_a_rekey_of_the_creator_recovers_and_builds_a_path_that_verifies() {
        let mut rng = Rng(337);
        let mut admin = new_client(&mut rng);
        let mut behind = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let member = invite(
            &mut admin,
            &mut behind,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Admin, (T0 + 10) * 1_000, &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut behind], &mut seq, T0 + 10, &mut rng);

        // GRP-345: the creator moves to index 2, and the admin misses it.
        admin.rekey_groups((T0 + 20) * 1_000, &mut rng).unwrap();
        carry(&mut admin, &mut [], &mut seq, T0 + 20, &mut rng);
        assert_eq!(admin.group_info(group).unwrap().own_index, 2);

        // GRP-330: the admin takes a snapshot of the creator.
        let held = admin.group_of(group).unwrap();
        let path = admin.authority_path(group, &held).unwrap();
        let snapshot = held.snapshot(&path).unwrap();
        behind
            .recovery_fetched(member, &snapshot, (T0 + 30) * 1_000, &mut rng)
            .unwrap();

        // GRP-430: the admin keeps the re-key of that path, thus a joiner
        // or a member that recovers verifies its own snapshot.
        let mut held = behind.group_of(member).unwrap();
        assert_eq!(held.roster().member(2).unwrap().role, Role::Owner);
        let creator_pk = behind.creator_roster_pk(member, &mut held).unwrap();
        let path = behind.authority_path(member, &held).unwrap();
        let own = held.snapshot(&path).unwrap();
        let own = umbra_wire::group::control::RosterSnapshot::parse(&own).unwrap();
        umbra_core::group::roster::Roster::from_snapshot(&own, &creator_pk, T0 + 40).unwrap();
    }

    #[test]
    fn a_creator_that_rekeyed_before_the_path_kept_rekeys_invites_from_its_last_object() {
        let mut rng = Rng(339);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        invite(
            &mut admin,
            &mut first,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let mut seq = 20;
        admin.rekey_groups((T0 + 10) * 1_000, &mut rng).unwrap();
        carry(&mut admin, &mut [&mut first], &mut seq, T0 + 10, &mut rng);

        // A device before GRP-427 kept the re-key as its last roster object
        // alone.
        let open = admin.open_mut().unwrap();
        let rows = open.store.list(GROUP_GRANTS, Some(&group.0)).unwrap();
        assert_eq!(rows.len(), 1);
        let mut batch = open.store.begin();
        for (row, _) in rows {
            batch.delete(GROUP_GRANTS, row);
        }
        batch.commit().unwrap();

        // The path takes that object, and the add of the next invitation
        // puts it in the table before it takes its place.
        let held = admin.group_of(group).unwrap();
        assert!(!admin.authority_path(group, &held).unwrap().is_empty());
        let peers = (ContactId([0x75; 32]), ContactId([0x76; 32]));
        let joined = invite(&mut admin, &mut second, group, peers, T0 + 20, &mut rng);
        assert!(second.group_info(joined).unwrap().is_member);
        let open = admin.open_ref().unwrap();
        assert_eq!(
            open.store.list(GROUP_GRANTS, Some(&group.0)).unwrap().len(),
            1
        );
    }

    #[test]
    fn an_owner_gives_an_admin_whose_rekey_it_did_not_keep_its_role_again() {
        let mut rng = Rng(347);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let member = invite(
            &mut admin,
            &mut first,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Admin, ms(T0 + 10), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut first], &mut seq, T0 + 10, &mut rng);

        // GRP-345: the admin moves to index 2. A device before GRP-427
        // kept no re-key of another member.
        first.rekey_groups(ms(T0 + 20), &mut rng).unwrap();
        carry(&mut first, &mut [&mut admin], &mut seq, T0 + 20, &mut rng);
        assert_eq!(first.group_info(member).unwrap().own_index, 2);
        forget_path_entries(&mut admin, group, |control| {
            control.control_type == ControlType::Rekey
        });

        // GRP-441: the owner gives the admin the role that it holds, and a
        // second act finds the role backed and changes nothing. No view
        // shows a change of role.
        let epoch = |client: &Device| client.group_of(group).unwrap().roster().epoch_index();
        let before = epoch(&admin);
        let notes = (role_notes(&admin, group), role_notes(&first, member));
        admin
            .set_group_role(group, 2, Role::Admin, ms(T0 + 30), &mut rng)
            .unwrap();
        assert_eq!(epoch(&admin), before + 1);
        carry(&mut admin, &mut [&mut first], &mut seq, T0 + 30, &mut rng);
        let at_first = first.group_of(member).unwrap();
        assert_eq!(at_first.roster().epoch_index(), before + 1);
        assert_eq!(
            (role_notes(&admin, group), role_notes(&first, member)),
            notes
        );
        admin
            .set_group_role(group, 2, Role::Admin, ms(T0 + 31), &mut rng)
            .unwrap();
        assert_eq!(epoch(&admin), before + 1);

        // The grant is the path of the role, thus a joiner verifies it.
        let peers = (ContactId([0x77; 32]), ContactId([0x78; 32]));
        let joined = invite(&mut admin, &mut second, group, peers, T0 + 40, &mut rng);
        let held = second.group_of(joined).unwrap();
        assert_eq!(held.roster().member(2).unwrap().role, Role::Admin);
    }

    /// Deletes each entry of the authority path that `which` names, as a
    /// device before `GRP-427` kept none or lost one.
    fn forget_path_entries(
        client: &mut Device,
        group: ConversationId,
        which: impl Fn(&GroupControl<'_>) -> bool,
    ) {
        let open = client.open_mut().unwrap();
        let rows = open.store.list(GROUP_GRANTS, Some(&group.0)).unwrap();
        let mut batch = open.store.begin();
        for (row, entry) in rows {
            if GroupControl::parse(&entry).is_ok_and(|control| which(&control)) {
                batch.delete(GROUP_GRANTS, row);
            }
        }
        batch.commit().unwrap();
    }

    /// The count of the notes of a change of role in a group.
    fn role_notes(client: &Device, conversation: ConversationId) -> usize {
        client
            .roster_notes(conversation)
            .unwrap()
            .iter()
            .filter(|note| note.kind == crate::client::NOTE_ROLE)
            .count()
    }

    #[test]
    fn an_admission_gives_an_admin_whose_rekey_the_owner_did_not_keep_its_role_first() {
        let mut rng = Rng(359);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let member = invite(
            &mut admin,
            &mut first,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Admin, ms(T0 + 10), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut first], &mut seq, T0 + 10, &mut rng);
        first.rekey_groups(ms(T0 + 20), &mut rng).unwrap();
        carry(&mut first, &mut [&mut admin], &mut seq, T0 + 20, &mut rng);
        assert_eq!(first.group_info(member).unwrap().own_index, 2);
        forget_path_entries(&mut admin, group, |control| {
            control.control_type == ControlType::Rekey
        });

        // GRP-443: the grant goes before the add with no act of the user,
        // thus the joiner verifies the role of the admin.
        let epoch = |client: &Device| client.group_of(group).unwrap().roster().epoch_index();
        let before = epoch(&admin);
        let notes = role_notes(&admin, group);
        let peers = (ContactId([0x77; 32]), ContactId([0x78; 32]));
        let joined = invite(&mut admin, &mut second, group, peers, T0 + 40, &mut rng);
        let held = second.group_of(joined).unwrap();
        assert_eq!(held.roster().member(2).unwrap().role, Role::Admin);
        assert_eq!(epoch(&admin), before + 2);
        assert_eq!(role_notes(&admin, group), notes);
    }

    #[test]
    fn an_admission_repairs_the_path_that_one_entry_breaks_and_grants_no_other_role() {
        let mut rng = Rng(361);
        let mut admin = new_client(&mut rng);
        let mut moderator = new_client(&mut rng);
        let mut rekeyed = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        invite(
            &mut admin,
            &mut moderator,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let peers = (ContactId([0x77; 32]), ContactId([0x78; 32]));
        let member = invite(&mut admin, &mut rekeyed, group, peers, T0 + 2, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Moderator, ms(T0 + 10), &mut rng)
            .unwrap();
        admin
            .set_group_role(group, 2, Role::Admin, ms(T0 + 11), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut rekeyed], &mut seq, T0 + 11, &mut rng);

        // The admin moves to index 3, and the owner keeps that re-key. It
        // lost the grant before it, thus the re-key names an index that no
        // entry gives a role, and the path verifies for no holder.
        rekeyed.rekey_groups(ms(T0 + 20), &mut rng).unwrap();
        carry(&mut rekeyed, &mut [&mut admin], &mut seq, T0 + 20, &mut rng);
        assert_eq!(rekeyed.group_info(member).unwrap().own_index, 3);
        forget_path_entries(&mut admin, group, |control| {
            control.control_type == ControlType::GrantingEpoch
                && GrantingEpoch::parse(control.payload).is_ok_and(|grant| grant.grantee_index == 2)
        });

        // GRP-441: a grant of the role of the moderator leaves the path
        // broken, thus it does not go.
        let epoch = |client: &Device| client.group_of(group).unwrap().roster().epoch_index();
        let before = epoch(&admin);
        admin
            .set_group_role(group, 1, Role::Moderator, ms(T0 + 30), &mut rng)
            .unwrap();
        assert_eq!(epoch(&admin), before);

        // GRP-443: the grant of the admin repairs the path before the add,
        // and it is the one grant.
        let peers = (ContactId([0x79; 32]), ContactId([0x7A; 32]));
        let joined = invite(&mut admin, &mut joiner, group, peers, T0 + 40, &mut rng);
        let held = joiner.group_of(joined).unwrap();
        assert_eq!(held.roster().member(3).unwrap().role, Role::Admin);
        assert_eq!(held.roster().member(1).unwrap().role, Role::Moderator);
        assert_eq!(epoch(&admin), before + 2);
    }

    /// A request of `asker` for the snapshot of `group`.
    fn ask_snapshot(admin: &mut Device, group: ConversationId, asker: SnapshotAsker, now: u64) {
        let held = admin.group_of(group).unwrap();
        let request = KeyRequest {
            scope: KeyScope::RosterSnapshot,
            id: *held.group_id(),
            epoch: 0,
            index: 0,
        };
        admin.on_snapshot_request(group, &held, asker, &request, now);
    }

    #[test]
    fn a_snapshot_for_a_member_behind_waits_until_the_path_backs_each_role() {
        let mut rng = Rng(365);
        let mut admin = new_client(&mut rng);
        let mut rekeyed = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut rekeyed, group, peers, T0 + 1, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Admin, ms(T0 + 10), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut rekeyed], &mut seq, T0 + 10, &mut rng);
        rekeyed.rekey_groups(ms(T0 + 20), &mut rng).unwrap();
        carry(&mut rekeyed, &mut [&mut admin], &mut seq, T0 + 20, &mut rng);

        // The owner lost the grant before the re-key, thus its path verifies
        // for no holder.
        forget_path_entries(&mut admin, group, |control| {
            control.control_type == ControlType::GrantingEpoch
        });
        ask_snapshot(&mut admin, group, SnapshotAsker::Member(2), T0 + 30);
        assert!(admin.take_snapshot_job().is_none());

        // GRP-443: the sweep repairs the path, and the snapshot then goes.
        admin
            .expire_group_holds(ms(T0 + 40 + DAY), &mut rng)
            .unwrap();
        let job = admin.take_snapshot_job().unwrap();
        let snapshot = umbra_wire::group::control::RosterSnapshot::parse(&job.snapshot).unwrap();
        let mut held = admin.group_of(group).unwrap();
        let creator_pk = admin.creator_roster_pk(group, &mut held).unwrap();
        assert!(held
            .roster()
            .unbacked(snapshot.path, &creator_pk)
            .is_empty());
        assert!(admin.take_snapshot_job().is_none());
    }

    #[test]
    fn a_member_that_asks_for_snapshots_again_and_again_leaves_the_answers_of_another() {
        let mut rng = Rng(366);
        let mut admin = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut other, group, peers, T0 + 1, &mut rng);

        // GRP-451: the admin answers two requests of one member in a day.
        let served = (0..umbra_core::group::KEY_REQUEST_RATE)
            .filter(|_| {
                ask_snapshot(&mut admin, group, SnapshotAsker::Member(1), T0 + 10);
                admin.take_snapshot_job().is_some()
            })
            .count();
        assert_eq!(served, 2);

        ask_snapshot(&mut admin, group, SnapshotAsker::Member(2), T0 + 11);
        assert!(admin.take_snapshot_job().is_some());
        ask_snapshot(&mut admin, group, SnapshotAsker::Member(1), T0 + 11 + DAY);
        assert!(admin.take_snapshot_job().is_some());
    }

    #[test]
    fn a_message_that_waited_while_its_member_fell_to_observer_fails_on_each_device() {
        for linked in [false, true] {
            let mut rng = Rng(363);
            let mut admin = new_client(&mut rng);
            let mut other = new_client(&mut rng);
            let group = new_group(&mut admin, &mut rng);
            let member = invite(
                &mut admin,
                &mut other,
                group,
                (AT_ADMIN, AT_JOINER),
                T0 + 1,
                &mut rng,
            );

            // A stop after the message went to the store and before its
            // seal leaves it in the outbox with no record.
            let waiting = say(&mut other, member, "before", T0 + 5, &mut rng);
            while let Some(post) = other.take_group_post() {
                if post.message == Some(waiting) {
                    let open = other.open_mut().unwrap();
                    let mut batch = open.store.begin();
                    batch.delete(GROUP_UNSENT, post.unsent.unwrap());
                    batch.commit().unwrap();
                }
            }

            let mut seq = 20;
            admin
                .set_group_role(group, 1, Role::Observer, (T0 + 10) * 1_000, &mut rng)
                .unwrap();
            carry(&mut admin, &mut [&mut other], &mut seq, T0 + 10, &mut rng);
            assert_eq!(
                other.group_of(member).unwrap().own_role(),
                Some(Role::Observer)
            );
            if linked {
                other.ensure_device_set("phone", &mut rng).unwrap();
                let open = other.open_mut().unwrap();
                let row = open
                    .store
                    .row_id(super::super::devices::DEVICE_SELF, b"self");
                let mut identity = open
                    .store
                    .get(super::super::devices::DEVICE_SELF, &row)
                    .unwrap()
                    .unwrap();
                identity[0] = 0;
                let mut batch = open.store.begin();
                batch
                    .put(
                        super::super::devices::DEVICE_SELF,
                        row,
                        None,
                        &identity,
                        &mut rng,
                    )
                    .unwrap();
                batch.commit().unwrap();
                assert!(!other.owns_channels().unwrap());
            }

            // GRP-442: each member rejects the record, thus the message
            // shows that it did not go.
            other.resume_group_work(&mut rng).unwrap();
            let info = other.info(&waiting).unwrap();
            assert_eq!(info.delivery, Delivery::Failed);
            assert_eq!(info.failure, Some(crate::FailureCause::Refused));
            assert!(other.take_group_post().is_none());
        }
    }

    /// The snapshot with a `chain_hash` that no member holds.
    fn false_head(snapshot: &[u8]) -> Vec<u8> {
        let mut parsed = umbra_wire::group::control::RosterSnapshot::parse(snapshot).unwrap();
        parsed.chain_hash = [0x5A; 32];
        let mut out = vec![0u8; parsed.len()];
        let n = parsed.encode(&mut out).unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn a_joiner_under_a_false_head_asks_for_a_snapshot_and_takes_the_head_of_the_group() {
        let mut rng = Rng(349);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite_with(
            &mut admin,
            &mut joiner,
            group,
            peers,
            T0 + 1,
            &mut rng,
            false_head,
        );
        let ms = |seconds: u64| seconds * 1_000;

        // GRP-440: the next roster object names the head that the admin
        // holds. The joiner holds another head, thus the object waits.
        let mut seq = 20;
        admin
            .set_group_role(group, 1, Role::Moderator, ms(T0 + 10), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut joiner], &mut seq, T0 + 10, &mut rng);
        let head = *admin.group_of(group).unwrap().roster().chain_hash();
        let held = joiner.group_of(member).unwrap();
        assert_eq!(held.roster().member(1).unwrap().role, Role::Member);
        assert_ne!(*held.roster().chain_hash(), head);

        // The request goes on the group queue, and the admin answers with
        // a snapshot of its roster (GRP-329, GRP-330).
        carry(&mut joiner, &mut [&mut admin], &mut seq, T0 + 11, &mut rng);
        let job = admin.take_snapshot_job().unwrap();
        admin
            .post_snapshot_notice(
                group,
                job.roster_epoch,
                job.behind,
                b"a descriptor",
                ms(T0 + 12),
                &mut rng,
            )
            .unwrap();
        carry(&mut admin, &mut [&mut joiner], &mut seq, T0 + 12, &mut rng);
        let fetches = joiner.recovery_fetches().unwrap();
        assert_eq!(fetches.len(), 1);
        assert_eq!(fetches[0].1, b"a descriptor".to_vec());
        joiner
            .recovery_fetched(member, &job.snapshot, ms(T0 + 13), &mut rng)
            .unwrap();

        let held = joiner.group_of(member).unwrap();
        assert_eq!(*held.roster().chain_hash(), head);
        assert_eq!(held.roster().member(1).unwrap().role, Role::Moderator);
    }

    #[test]
    fn an_observer_sends_votes_edits_and_forwards_nothing_and_still_deletes() {
        let mut rng = Rng(353);
        let mut admin = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let member = invite(
            &mut admin,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;

        // A message of the member and a poll of the admin, before the
        // demotion.
        let mut seq = 20;
        let mine = say(&mut other, member, "before", T0 + 5, &mut rng);
        carry(&mut other, &mut [&mut admin], &mut seq, T0 + 5, &mut rng);
        admin
            .send_poll(
                group,
                "When?",
                &["8", "9"],
                false,
                false,
                0,
                ms(T0 + 6),
                &mut rng,
            )
            .unwrap();
        let post = admin.take_group_post().unwrap();
        let poll = other
            .on_group_record(&QUEUES[0], 30, &post.record, ms(T0 + 6), &mut rng)
            .unwrap()
            .unwrap();
        seq = 30;
        admin
            .set_group_role(group, 1, Role::Observer, ms(T0 + 10), &mut rng)
            .unwrap();
        carry(&mut admin, &mut [&mut other], &mut seq, T0 + 10, &mut rng);
        assert_eq!(
            other.group_of(member).unwrap().own_role(),
            Some(Role::Observer)
        );
        let before = other.messages(member).unwrap().len();

        // GRP-442: each member rejects these records (GRP-425), thus none
        // goes and none changes this device.
        let mut draft = other.new_draft(member);
        draft.set_text(&units("from an observer")).unwrap();
        assert_eq!(
            other.send_draft(draft, ms(T0 + 20), &mut rng).err(),
            Some(Error::Closed)
        );
        assert_eq!(
            other.vote(&poll, &[0], ms(T0 + 21), &mut rng),
            Err(Error::Closed)
        );
        let mut draft = other.new_draft(member);
        draft.set_text(&units("edited")).unwrap();
        assert_eq!(
            other.edit(&mine, draft, ms(T0 + 22), &mut rng),
            Err(Error::Closed)
        );
        assert_eq!(
            other.forward(&mine, member, ms(T0 + 23), &mut rng).err(),
            Some(Error::Closed)
        );
        assert!(other.take_group_post().is_none());
        assert_eq!(other.messages(member).unwrap().len(), before);
        assert_eq!(other.info(&mine).unwrap().revisions, 0);

        // The deletion of its own message still goes.
        other
            .delete_for_everyone(&mine, ms(T0 + 24), &mut rng)
            .unwrap();
        assert!(other.take_group_post().is_some());
    }

    #[derive(Default)]
    struct View(Vec<u16>);

    impl crate::Sink for View {
        fn put(&mut self, code_units: &[u16]) {
            self.0 = code_units.to_vec();
        }
    }

    #[test]
    fn an_edit_that_each_replica_gives_applies_once_and_its_late_copy_changes_nothing() {
        let mut rng = Rng(311);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;
        let text = |client: &Device, message: &MsgRef| {
            let mut view = View::default();
            client.render(message, &mut view).unwrap();
            String::from_utf16(&view.0).unwrap()
        };
        let mine = say(&mut other, member, "meet at 8", T0 + 10, &mut rng);
        let message = other.take_group_post().unwrap();
        let held = client
            .on_group_record(&QUEUES[0], 30, &message.record, ms(T0 + 11), &mut rng)
            .unwrap()
            .unwrap();
        let mut edit = |to: &str, at: u64, rng: &mut Rng| {
            let mut draft = other.new_draft(member);
            draft.set_text(&units(to)).unwrap();
            other.edit(&mine, draft, ms(at), rng).unwrap();
            other.take_group_post().unwrap()
        };

        // GRP-206: a reader takes each record from each replica in turn.
        // The second copy of an edit counts no second revision.
        let first = edit("meet at 9", T0 + 12, &mut rng);
        for queue in &QUEUES {
            client
                .on_group_record(queue, 31, &first.record, ms(T0 + 13), &mut rng)
                .unwrap();
        }

        assert_eq!(client.info(&held).unwrap().revisions, 1);
        assert_eq!(text(&client, &held), "meet at 9");

        // The second replica never took the second edit. A later session
        // there gives the first one again, and the newer text stays.
        let second = edit("meet at 10", T0 + 14, &mut rng);
        client
            .on_group_record(&QUEUES[0], 32, &second.record, ms(T0 + 15), &mut rng)
            .unwrap();
        assert_eq!(client.info(&held).unwrap().revisions, 2);
        client
            .on_group_record(&QUEUES[1], 31, &first.record, ms(T0 + 600), &mut rng)
            .unwrap();
        assert_eq!(client.info(&held).unwrap().revisions, 2);
        assert_eq!(text(&client, &held), "meet at 10");

        // A copy of the message itself drops at its `msg_id`.
        assert!(client
            .on_group_record(&QUEUES[1], 30, &message.record, ms(T0 + 601), &mut rng)
            .unwrap()
            .is_none());
        assert_eq!(client.messages(group).unwrap().len(), 1);
    }

    #[test]
    fn an_epoch_of_the_backlog_sends_no_gkey_before_the_backlog_ends() {
        let mut rng = Rng(312);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let member = invite(
            &mut client,
            &mut other,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let ms = |seconds: u64| seconds * 1_000;
        while client.take_group_rekey().is_some() {}
        // GRP-360: the epoch is aged, and the plain member rotates while
        // the admin is away.
        let later = T0 + 31 * DAY;
        other.rotate_group(member, ms(later), &mut rng).unwrap();
        let rotation = other.take_group_post().unwrap();
        assert!(rotation.is_rotation);

        // The admin comes back, and the record of its backlog installs the
        // epoch. The group can hold a later epoch that this backlog gives
        // next, thus no `GKEY` goes yet (§11.4.1).
        let mut reading = BTreeSet::new();
        pump(&mut client, &mut reading, later + 10, &mut rng);
        client
            .on_group_record(&QUEUES[0], 40, &rotation.record, ms(later + 11), &mut rng)
            .unwrap();
        assert_eq!(client.group_of(group).unwrap().epoch(), 2);
        assert!(client.take_group_rekey().is_none());

        // The backlog ended: the `GKEY` of the epoch that stands goes to
        // each replica.
        pump(
            &mut client,
            &mut reading,
            later + 11 + WATCH_QUIET,
            &mut rng,
        );
        let write_pk = client
            .group_of(group)
            .unwrap()
            .credentials()
            .unwrap()
            .write_public();
        let jobs: Vec<GroupRekey> = core::iter::from_fn(|| client.take_group_rekey()).collect();
        assert_eq!(jobs.len(), GROUP_REPLICAS);
        assert!(jobs.iter().all(|job| job.write_pk == write_pk));

        // A record that leaves after them, and after the grace of the
        // epoch before, goes under the pair of the new epoch alone. Its
        // `GSEQ` tells that each `GKEY` arrived (`GRP-398`).
        let mut seq = 50;
        let after = later + 2 * DAY;
        say(&mut client, group, "under the new epoch", after, &mut rng);
        carry(&mut client, &mut [], &mut seq, after, &mut rng);
        assert!(client
            .gkey_row(group)
            .unwrap()
            .taken
            .iter()
            .all(|taken| *taken == Some(write_pk)));
        // GRP-363: each replica then refuses that pair, as after a `GKEY`
        // of an older epoch moved it back. The mark of the `GKEY` goes. The
        // next session sends it again after its backlog, to a group that
        // this device shows as closed too.
        client.close_group(group, &mut rng).unwrap();
        assert!(client
            .gkey_row(group)
            .unwrap()
            .taken
            .iter()
            .all(Option::is_none));
        client.lock();
        client
            .unlock(&units("correct horse"), after + 1_000)
            .unwrap();
        reading.clear();
        pump(&mut client, &mut reading, after + 1_000, &mut rng);
        assert!(client.take_group_rekey().is_none());
        pump(
            &mut client,
            &mut reading,
            after + 1_000 + WATCH_QUIET,
            &mut rng,
        );
        let again: Vec<GroupRekey> = core::iter::from_fn(|| client.take_group_rekey()).collect();
        assert_eq!(again.len(), GROUP_REPLICAS);
        assert!(again.iter().all(|job| job.write_pk == write_pk));
    }

    /// The record `bytes` with the epoch field `epoch` in place of `from`,
    /// as a party makes it that holds the write key alone.
    fn with_epoch(bytes: &[u8], from: u32, epoch: u32) -> Vec<u8> {
        let at = bytes
            .windows(4)
            .position(|field| field == from.to_be_bytes())
            .unwrap();
        let mut out = bytes.to_vec();
        out[at..at + 4].copy_from_slice(&epoch.to_be_bytes());
        out
    }

    #[test]
    fn a_false_record_of_a_later_epoch_stops_no_gkey_and_no_request_of_a_true_epoch() {
        let mut rng = Rng(314);
        let mut client = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut client, &mut other, group, peers, T0 + 1, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;
        while client.take_group_rekey().is_some() {}

        // The member rotates an aged epoch and writes under the new one.
        let later = T0 + 31 * DAY;
        other.rotate_group(member, ms(later), &mut rng).unwrap();
        let rotation = other.take_group_post().unwrap();
        assert!(rotation.is_rotation);
        let record_of = |other: &mut Device, text: &str, rng: &mut Rng| {
            say(other, member, text, later, rng);
            other.take_group_post().unwrap().record
        };
        let genuine = record_of(&mut other, "genuine", &mut rng);
        let first = with_epoch(&record_of(&mut other, "first", &mut rng), 2, u32::MAX);
        let second = with_epoch(&record_of(&mut other, "second", &mut rng), 2, u32::MAX);

        let mut reading = BTreeSet::new();
        pump(&mut client, &mut reading, later + 10, &mut rng);
        for (seq, record) in [(40, &first), (41, &second), (42, &genuine)] {
            client
                .on_group_record(&QUEUES[0], seq, record, ms(later + 11), &mut rng)
                .unwrap();
        }

        // GRP-449: the requests take each epoch in turn.
        let asked = client.groups_lacking_epoch(ms(later + 11)).unwrap();
        assert_eq!(asked, [(group, u32::MAX)]);
        let asked = client
            .groups_lacking_epoch(ms(later + 11 + GROUP_SLOT))
            .unwrap();
        assert_eq!(asked, [(group, 2)]);

        // GRP-450: the epoch installs, and its `GKEY` waits for the bound of
        // the false records.
        client
            .on_group_record(&QUEUES[0], 43, &rotation.record, ms(later + 12), &mut rng)
            .unwrap();
        assert_eq!(client.group_of(group).unwrap().epoch(), 2);
        let end = later + 11 + umbra_core::group::GKEY_HOLD;
        for at in (later + 60..end).step_by(60) {
            pump(&mut client, &mut reading, at, &mut rng);
            assert!(client.take_group_rekey().is_none());
        }
        pump(&mut client, &mut reading, end, &mut rng);
        let jobs: Vec<GroupRekey> = core::iter::from_fn(|| client.take_group_rekey()).collect();
        assert_eq!(jobs.len(), GROUP_REPLICAS);

        // The `GKEY` goes one time.
        pump(&mut client, &mut reading, end + 60, &mut rng);
        assert!(client.take_group_rekey().is_none());
    }

    #[test]
    fn a_rekey_that_a_rate_holds_back_goes_again_when_the_rate_takes_it() {
        let mut rng = Rng(313);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;

        // GRP-076: four re-keys of one member in a day, and the fifth
        // waits. The device that left the set holds keys of the group
        // until it goes.
        for step in 0..u64::from(umbra_core::group::REKEY_RATE_DAY) {
            client.rekey_groups(ms(T0 + 10 + step), &mut rng).unwrap();
        }

        let index = client.group_info(group).unwrap().own_index;
        assert_eq!(index, 4);
        assert!(matches!(
            client.rekey_groups(ms(T0 + 20), &mut rng),
            Err(Error::Busy)
        ));
        while client.take_group_post().is_some() {}
        // A sweep inside the day posts nothing, and the re-key still waits.
        client.expire_group_holds(ms(T0 + 100), &mut rng).unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index);

        // The rate takes it a day later, and the sweep posts it.
        let later = T0 + 25 * 3_600;
        client.expire_group_holds(ms(later), &mut rng).unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index + 1);

        // It goes once.
        client
            .expire_group_holds(ms(later + 120), &mut rng)
            .unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index + 1);
    }

    /// DEV-263, Part 7 §7.7.1: a re-key that a rate holds back at a reset
    /// goes at a later sweep, and the reset stands. Before this, the reset
    /// gave `Busy` after its commit, and the platform showed the refusal of
    /// a set of more than one device and kept the run of the old root.
    #[test]
    fn a_reset_whose_rekey_a_rate_holds_back_still_resets() {
        let mut rng = Rng(314);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;
        for step in 0..u64::from(umbra_core::group::REKEY_RATE_DAY) {
            client.rekey_groups(ms(T0 + 10 + step), &mut rng).unwrap();
        }
        let index = client.group_info(group).unwrap().own_index;

        let summary = client.reset_identity(ms(T0 + 20), &mut rng).unwrap();
        assert_eq!(summary.groups, 1);
        assert_eq!(client.group_info(group).unwrap().own_index, index);

        while client.take_group_post().is_some() {}
        client
            .expire_group_holds(ms(T0 + 25 * 3_600), &mut rng)
            .unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index + 1);
    }

    /// DEV-172, DEV-173: the new device set commits with the new root. Before
    /// this, a store that stopped after the commit of the root failed the
    /// reset after it took place, and the new root stood with the device
    /// identity and the roster of the old set.
    #[test]
    fn a_reset_keeps_its_device_set_in_the_commit_of_the_new_root() {
        let mut rng = Rng(315);
        let mut client = new_client(&mut rng);
        client.ensure_device_set("Phone", &mut rng).unwrap();
        let before = client.device_identity().unwrap().unwrap().device_id;

        let reset = stop_after(1, || client.reset_identity(T0 * 1_000, &mut rng));
        assert!(reset.is_ok());

        let after = client.device_identity().unwrap().unwrap().device_id;
        assert_ne!(after, before);
        assert!(client.owns_channels().unwrap());
        let devices = client.devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, after);
        assert_eq!(devices[0].added_epoch, 0);
    }

    /// The body of a pairwise `KeyRequest` of scope `0x02` that names the
    /// member at `index` (`WIR-523`).
    fn epoch_request(group_id: [u8; 32], epoch: u32, index: u16) -> Vec<u8> {
        let request = KeyRequest {
            scope: KeyScope::GroupEpoch,
            id: group_id,
            epoch,
            index: u32::from(index) + 1,
        };
        let mut body = [0u8; 64];
        let used = request.encode(&mut body).unwrap();
        body[..used].to_vec()
    }

    /// The count of the records that `client` posts, each of which a
    /// replica takes.
    fn posted(client: &mut Device, seq: &mut u32, now: u64, rng: &mut Rng) -> u32 {
        let before = *seq;
        carry(client, &mut [], seq, now, rng);
        *seq - before
    }

    #[test]
    fn a_contact_spends_its_own_rate_of_epoch_requests_and_a_new_start_gives_none_back() {
        let mut rng = Rng(314);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut first, group, peers, T0 + 1, &mut rng);
        let peers = (ContactId([0x61; 32]), ContactId([0x62; 32]));
        invite(&mut admin, &mut second, group, peers, T0 + 2, &mut rng);
        let mut seq = 0;
        posted(&mut admin, &mut seq, T0 + 3, &mut rng);
        let from = admin.conversation_for(&AT_ADMIN.0).unwrap();
        let epoch = admin.group_info(group).unwrap().epoch;
        let ask = |admin: &mut Device, index: u16, at: u64, seq: &mut u32, rng: &mut Rng| {
            for _ in 0..umbra_core::group::KEY_REQUEST_RATE {
                let body = epoch_request(group_id, epoch, index);
                admin
                    .on_pairwise_key_request(from, &body, at * 1_000, rng)
                    .unwrap();
            }
            posted(admin, seq, at, rng)
        };

        // WIR-338: each request of one contact counts against the rate of
        // that contact, whichever member it names.
        assert!(ask(&mut admin, 1, T0 + 10, &mut seq, &mut rng) > 0);
        assert_eq!(ask(&mut admin, 2, T0 + 20, &mut seq, &mut rng), 0);

        // The count stays over a new start.
        restart(&mut admin, T0 + 30, &mut rng);
        assert_eq!(ask(&mut admin, 1, T0 + 40, &mut seq, &mut rng), 0);

        // The rate of the contact comes back after the day.
        assert!(ask(&mut admin, 1, T0 + DAY + 50, &mut seq, &mut rng) > 0);
    }

    #[test]
    fn a_roster_act_in_a_closed_group_fails_and_the_roster_stays() {
        let mut rng = Rng(315);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        let mut seq = 20;
        say(&mut joiner, member, "a message", T0 + 10, &mut rng);
        carry(&mut joiner, &mut [&mut admin], &mut seq, T0 + 10, &mut rng);
        let message = admin.messages(group).unwrap().into_iter().next().unwrap();
        admin.close_group(group, &mut rng).unwrap();
        joiner.close_group(member, &mut rng).unwrap();
        let at = (T0 + 20) * 1_000;

        // GRP-434: a closed group takes no record, thus no act applies.
        assert_eq!(
            admin.remove_from_group(group, 1, at, &mut rng),
            Err(Error::Closed)
        );
        assert_eq!(
            admin.set_group_role(group, 1, Role::Moderator, at, &mut rng),
            Err(Error::Closed)
        );
        let hide = super::super::moderation::MOD_HIDE;
        assert_eq!(
            admin.moderate(&message, hide, at, &mut rng),
            Err(Error::Closed)
        );
        assert_eq!(joiner.leave_group(member, at, &mut rng), Err(Error::Closed));
        assert_eq!(admin.group_info(group).unwrap().members, 2);
        assert!(joiner.group_info(member).unwrap().is_member);
        assert!(admin.moderation_of(&message).unwrap().is_none());
        assert!(admin.take_group_post().is_none());
        assert!(joiner.take_group_post().is_none());
    }

    #[test]
    fn a_stop_inside_a_roster_act_keeps_its_record_and_its_change_together() {
        for writes in 0..8 {
            let mut rng = Rng(316 + u64::from(writes) * 7);
            let mut admin = new_client(&mut rng);
            let mut joiner = new_client(&mut rng);
            let group = new_group(&mut admin, &mut rng);
            let peers = (AT_ADMIN, AT_JOINER);
            let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
            let mut seq = 0;
            posted(&mut admin, &mut seq, T0 + 2, &mut rng);
            posted(&mut joiner, &mut seq, T0 + 2, &mut rng);

            // GRP-389: a re-key goes with its new keys and its seed, or
            // neither goes.
            let index = admin.group_info(group).unwrap().own_index;
            let _ = stop_after(writes, || admin.rekey_groups((T0 + 10) * 1_000, &mut rng));
            restart(&mut admin, T0 + 20, &mut rng);
            let moved = admin.group_info(group).unwrap().own_index != index;
            let kept = posted(&mut admin, &mut seq, T0 + 20, &mut rng);
            assert_eq!(kept > 0, moved, "a re-key with {writes} batches");

            // A self-removal leaves the roster with its record alone.
            let _ = stop_after(writes, || {
                joiner.leave_group(member, (T0 + 30) * 1_000, &mut rng)
            });
            restart(&mut joiner, T0 + 40, &mut rng);
            let left = !joiner.group_info(member).unwrap().is_member;
            let kept = posted(&mut joiner, &mut seq, T0 + 40, &mut rng);
            assert_eq!(kept > 0, left, "a self-removal with {writes} batches");
        }
    }

    #[test]
    fn a_recovery_whose_fetch_failed_asks_again_after_its_wait_and_ends_at_its_bound() {
        let mut rng = Rng(317);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let mut seq = 0;
        let ms = |seconds: u64| seconds * 1_000;
        client
            .request_roster_snapshot(group, ms(T0 + 10), &mut rng)
            .unwrap();
        assert_eq!(posted(&mut client, &mut seq, T0 + 10, &mut rng), 1);

        // GRP-433: a fetch that failed waits as a request with no answer.
        client
            .recovery_failed(group, ms(T0 + 20), &mut rng)
            .unwrap();
        client.expire_group_holds(ms(T0 + 100), &mut rng).unwrap();
        assert_eq!(posted(&mut client, &mut seq, T0 + 100, &mut rng), 0);
        let again = T0 + 20 + DAY;
        client.expire_group_holds(ms(again), &mut rng).unwrap();
        assert_eq!(posted(&mut client, &mut seq, again, &mut rng), 1);
        client
            .expire_group_holds(ms(again + 120), &mut rng)
            .unwrap();
        assert_eq!(posted(&mut client, &mut seq, again + 120, &mut rng), 0);

        // The recovery ends at the bound of its first request, and the
        // failure did not move that bound.
        let end = T0 + 15 + umbra_queue::params::GROUP_RETENTION;
        client.expire_group_holds(ms(end), &mut rng).unwrap();
        client.expire_group_holds(ms(end + DAY), &mut rng).unwrap();
        assert_eq!(posted(&mut client, &mut seq, end + DAY, &mut rng), 0);
    }

    #[test]
    fn a_notice_whose_fetch_fails_each_day_ends_the_recovery_at_the_bound_of_its_first_request() {
        let mut rng = Rng(321);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let mut seq = 0;
        let ms = |seconds: u64| seconds * 1_000;
        let first = T0 + 10;
        client
            .request_roster_snapshot(group, ms(first), &mut rng)
            .unwrap();
        assert_eq!(posted(&mut client, &mut seq, first, &mut rng), 1);

        // An admin answers each request with a notice whose fetch fails.
        let held = client.group_of(group).unwrap();
        let notice = umbra_wire::group::control::SnapshotNotice {
            group_id: *held.group_id(),
            roster_epoch: held.roster().epoch_index() + 1,
            descriptor: b"a descriptor",
        };
        let mut payload = [0u8; 128];
        let used = notice.encode(&mut payload).unwrap();
        let mut asked_at = Vec::new();
        for step in 0..40 {
            let at = T0 + 20 + step * (DAY + 100);
            client
                .on_snapshot_notice(group, &held, held.own_index(), &payload[..used], &mut rng)
                .unwrap();
            for (conversation, _) in client.recovery_fetches().unwrap() {
                client
                    .recovery_failed(conversation, ms(at), &mut rng)
                    .unwrap();
            }

            let sweep = at + DAY + 10;
            client.expire_group_holds(ms(sweep), &mut rng).unwrap();
            if posted(&mut client, &mut seq, sweep, &mut rng) > 0 {
                asked_at.push(sweep);
            }
        }

        // GRP-433: the requests stop at the bound of the first request.
        let bound = first + umbra_queue::params::GROUP_RETENTION;
        assert!(!asked_at.is_empty());
        assert!(asked_at.iter().all(|at| *at < bound));
        assert!(client.recovery_fetches().unwrap().is_empty());
    }

    #[test]
    fn an_offer_with_a_long_name_joins_under_the_name_cut_at_a_character() {
        let mut rng = Rng(318);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        let at_joiner = joiner.conversation_for(&AT_JOINER.0).unwrap();
        admin
            .offer_group(group, at_admin, T0 * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();

        // Another client gives a name of 80 bytes, which the wire takes.
        let long = "ü".repeat(40);
        let parsed = AppMessage::parse(&offer.app, umbra_wire::app::Channel::Pairwise).unwrap();
        let control = GroupControl::parse(parsed.body).unwrap();
        let invitation = GroupInvitation::parse(control.payload).unwrap();
        let InvitationStage::Offer {
            admin_roster_pk,
            creator_roster_pk,
            ..
        } = invitation.stage
        else {
            panic!("an offer");
        };
        let renamed = GroupInvitation {
            group_id,
            stage: InvitationStage::Offer {
                name: &long,
                admin_roster_pk,
                creator_roster_pk,
            },
        };
        let mut payload = vec![0u8; 8_000];
        let used = renamed.encode(&mut payload).unwrap();
        payload.truncate(used);
        let mut body = vec![0u8; payload.len() + 8];
        let control = GroupControl {
            control_type: ControlType::Invitation,
            payload: &payload,
        };
        let used = control.encode(&mut body).unwrap();
        body.truncate(used);
        let record = AppMessage {
            kind: AppKind::GroupControl,
            msg_id: [0x77; 16],
            sent_at: T0 * 1_000,
            body: &body,
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app).unwrap();
        deliver(&mut joiner, &AT_JOINER, &app, T0 * 1_000 + 100, &mut rng);

        // The name is cut by bytes, the unit of the store of a group.
        let held = joiner
            .group_offers()
            .unwrap()
            .into_iter()
            .find(|offer| offer.from == at_joiner && offer.group_id == group_id)
            .unwrap();
        assert_eq!(held.name, "ü".repeat(32));
        joiner
            .accept_group_offer(&held, T0 * 1_000 + 200, &mut rng)
            .unwrap();
        let asked = joiner.take_outgoing().unwrap();
        deliver(
            &mut admin,
            &AT_ADMIN,
            &asked.app,
            T0 * 1_000 + 300,
            &mut rng,
        );
        let waiting = admin
            .group_joiners()
            .unwrap()
            .into_iter()
            .find(|held| held.group_id == group_id)
            .unwrap();
        let admission = admin
            .add_joiner(&waiting, T0 * 1_000 + 400, &mut rng)
            .unwrap();
        carry(&mut admin, &mut [], &mut 0, T0, &mut rng);
        admin
            .admit_joiner(
                &waiting,
                admission.index,
                b"a descriptor",
                T0 * 1_000 + 500,
                &mut rng,
            )
            .unwrap();
        let admit = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &admit.app,
            T0 * 1_000 + 600,
            &mut rng,
        );
        while joiner.next_event().is_some() {}
        let member = joiner
            .accept_group_admit(at_joiner, &group_id, &admission.snapshot, T0 + 1, &mut rng)
            .unwrap();
        assert!(joiner.group_info(member).unwrap().is_member);
        assert!(joiner.group_admits().unwrap().is_empty());

        // The view lists the group with no restart.
        let mut events = std::iter::from_fn(|| joiner.next_event());
        assert!(events.any(|event| event == Event::Conversations));
    }

    #[test]
    fn a_stop_inside_an_accept_keeps_the_seed_of_the_join_that_went() {
        for writes in 0..4 {
            let mut rng = Rng(319 + u64::from(writes) * 11);
            let mut admin = new_client(&mut rng);
            let mut joiner = new_client(&mut rng);
            let group = new_group(&mut admin, &mut rng);
            let group_id = admin.group_info(group).unwrap().group_id;
            let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
            let at_joiner = joiner.conversation_for(&AT_JOINER.0).unwrap();
            admin
                .offer_group(group, at_admin, T0 * 1_000, &mut rng)
                .unwrap();
            let offer = admin.take_outgoing().unwrap();
            deliver(
                &mut joiner,
                &AT_JOINER,
                &offer.app,
                T0 * 1_000 + 100,
                &mut rng,
            );
            let offered = |joiner: &Device| {
                joiner
                    .group_offers()
                    .unwrap()
                    .into_iter()
                    .find(|offer| offer.group_id == group_id)
            };

            // The device stops inside the accept, and the user accepts
            // again after a new start.
            let held = offered(&joiner).unwrap();
            let _ = stop_after(writes, || {
                joiner.accept_group_offer(&held, T0 * 1_000 + 200, &mut rng)
            });
            let mut joins: Vec<Vec<u8>> = core::iter::from_fn(|| joiner.take_outgoing())
                .map(|out| out.app)
                .collect();
            restart(&mut joiner, T0 + 1, &mut rng);
            while joiner.take_outgoing().is_some() {}
            if let Some(again) = offered(&joiner) {
                joiner
                    .accept_group_offer(&again, T0 * 1_000 + 1_200, &mut rng)
                    .unwrap();
                joins.extend(core::iter::from_fn(|| joiner.take_outgoing()).map(|out| out.app));
            }

            // The admin adds the first join before a second one arrives.
            let mut joins = joins.into_iter();
            let first = joins.next().unwrap();
            deliver(&mut admin, &AT_ADMIN, &first, T0 * 1_000 + 1_300, &mut rng);
            let waiting = admin
                .group_joiners()
                .unwrap()
                .into_iter()
                .find(|held| held.group_id == group_id)
                .unwrap();
            let admission = admin
                .add_joiner(&waiting, T0 * 1_000 + 1_400, &mut rng)
                .unwrap();
            carry(&mut admin, &mut [], &mut 0, T0 + 1, &mut rng);
            for later in joins {
                deliver(&mut admin, &AT_ADMIN, &later, T0 * 1_000 + 1_450, &mut rng);
            }
            admin
                .admit_joiner(
                    &waiting,
                    admission.index,
                    b"a descriptor",
                    T0 * 1_000 + 1_500,
                    &mut rng,
                )
                .unwrap();
            for out in core::iter::from_fn(|| admin.take_outgoing()) {
                deliver(
                    &mut joiner,
                    &AT_JOINER,
                    &out.app,
                    T0 * 1_000 + 1_600,
                    &mut rng,
                );
            }

            // GRP-052: the admit names the keys of the seed that the store
            // kept, thus it opens.
            let member = joiner.accept_group_admit(
                at_joiner,
                &group_id,
                &admission.snapshot,
                T0 + 2,
                &mut rng,
            );
            assert!(member.is_ok(), "an accept with {writes} batches");
        }
    }

    #[test]
    fn a_closed_group_keeps_its_roster_records_over_a_new_start_and_sends_them_when_it_opens() {
        let mut rng = Rng(320);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        let mut seq = 0;
        posted(&mut admin, &mut seq, T0 + 2, &mut rng);
        admin
            .remove_from_group(group, 1, (T0 + 10) * 1_000, &mut rng)
            .unwrap();
        let sealed = core::iter::from_fn(|| admin.take_group_post()).count();
        assert!(sealed > 0);

        // GRP-210: no replica took the records, and the group closed.
        admin.close_group(group, &mut rng).unwrap();
        restart(&mut admin, T0 + 20, &mut rng);
        assert!(admin.take_group_post().is_none());

        // GRP-436: the group opens again, and each record goes.
        admin.group_queue_reached(&QUEUES[1], &mut rng).unwrap();
        assert!(!admin.group_info(group).unwrap().is_closed);
        let again = core::iter::from_fn(|| admin.take_group_post()).count();
        assert_eq!(again, sealed);
    }

    #[test]
    fn a_message_that_went_to_a_group_that_closed_fails_and_goes_no_more_when_it_opens() {
        let mut rng = Rng(322);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let sent = T0 + 10;
        let message = say(&mut client, group, "hello", sent, &mut rng);
        let post = client.take_group_post().unwrap();
        let row = post.unsent.unwrap();
        for relay in RELAYS {
            client
                .group_post_sent(&row, &relay, sent, &mut rng)
                .unwrap();
        }

        // GRP-210: no replica took the message, and it fails.
        client.close_group(group, &mut rng).unwrap();
        assert_eq!(client.info(&message).unwrap().delivery, Delivery::Failed);

        // The group opens in the same run, and the record that failed does
        // not go after its wait.
        client.group_queue_reached(&QUEUES[1], &mut rng).unwrap();
        assert!(!client.group_info(group).unwrap().is_closed);
        let later = sent + RESEND_FIRST + RESEND_SWEEP;
        client.expire_group_holds(later * 1_000, &mut rng).unwrap();
        assert!(client.take_group_post().is_none());
    }

    #[test]
    fn a_roster_object_that_an_epoch_displaced_in_a_closed_group_goes_when_it_opens() {
        let mut rng = Rng(323);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let ms = |seconds: u64| seconds * 1_000;
        client.rekey_groups(ms(T0 + 10), &mut rng).unwrap();
        while client.take_group_post().is_some() {}
        let index = client.group_info(group).unwrap().own_index;
        let store = &client.open_ref().unwrap().store;
        let row = store.row_id(OWN_EPOCH, &group.0);
        let object = store.get(OWN_EPOCH, &row).unwrap().unwrap();
        let hash = GroupControl::parse(&object).unwrap().epoch_hash();

        // GRP-434: an epoch displaced the re-key in a closed group, which
        // takes no record.
        client.close_group(group, &mut rng).unwrap();
        client
            .repost_displaced(group, hash, ms(T0 + 20), &mut rng)
            .unwrap();
        assert!(client.take_group_post().is_none());
        assert_eq!(client.group_info(group).unwrap().own_index, index);

        // GRP-119: the group opens, and the sweep posts the re-key again,
        // once.
        client.group_queue_reached(&QUEUES[1], &mut rng).unwrap();
        while client.take_group_post().is_some() {}
        client.expire_group_holds(ms(T0 + 100), &mut rng).unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index + 1);
        assert!(client.take_group_post().is_some());
        client.expire_group_holds(ms(T0 + 200), &mut rng).unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, index + 1);
    }

    #[test]
    fn a_contact_that_names_an_epoch_that_nobody_supplies_leaves_half_of_the_requests_of_a_member()
    {
        let mut rng = Rng(324);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        let mut seq = 0;
        posted(&mut admin, &mut seq, T0 + 2, &mut rng);
        let from = admin.conversation_for(&AT_ADMIN.0).unwrap();
        let epoch = admin.group_info(group).unwrap().epoch;

        // GRP-437: no member holds the epoch that each request names, thus
        // the admin carries the requests, up to half of the rate.
        let at = T0 + 10;
        let rate = umbra_core::group::KEY_REQUEST_RATE;
        for _ in 0..rate {
            let body = epoch_request(group_id, epoch + 5, 1);
            admin
                .on_pairwise_key_request(from, &body, at * 1_000, &mut rng)
                .unwrap();
        }
        assert_eq!(posted(&mut admin, &mut seq, at, &mut rng), rate / 2);

        // The other half stays for the own requests of the admin.
        let own = &mut admin.groups.key_requests.get_mut(&group).unwrap().0;
        let left = (0..rate).filter(|_| own.allow(at)).count();
        assert_eq!(left, CARRY_RATE);
    }

    #[test]
    fn the_key_requests_of_each_scope_to_one_peer_share_one_rate() {
        let mut rng = Rng(325);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        while admin.take_outgoing().is_some() {}
        let peer = admin.conversation_for(&AT_ADMIN.0).unwrap();
        let epoch = admin.group_info(group).unwrap().epoch;
        let ms = |seconds: u64| seconds * 1_000;

        // WIR-337: the epoch requests to the peer take the whole rate, and
        // no request of another scope goes to it in that day.
        for _ in 0..umbra_core::group::KEY_REQUEST_RATE {
            let asked = admin
                .request_epoch_pairwise(group, epoch, ms(T0 + 10), &mut rng)
                .unwrap();
            assert_eq!(asked, 1);
        }
        let asked = admin
            .request_epoch_pairwise(group, epoch, ms(T0 + 20), &mut rng)
            .unwrap();
        assert_eq!(asked, 0);
        assert!(!admin.lost_record(peer, 9, ms(T0 + 30), &mut rng).unwrap());

        // The rate comes back after the day.
        let asked = admin
            .request_epoch_pairwise(group, epoch, ms(T0 + 20 + DAY), &mut rng)
            .unwrap();
        assert_eq!(asked, 1);
    }

    #[test]
    fn a_timed_group_message_holds_its_deadline_in_the_commit_of_the_message() {
        let mut rng = Rng(61);
        let mut admin = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        admin
            .put_timer(group, 3_600, T0 * 1_000, true, &mut rng)
            .unwrap();

        let msg_id = [0x71; 16];
        let record = AppMessage {
            kind: AppKind::Text,
            msg_id,
            sent_at: T0 * 1_000,
            body: b"timed",
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app).unwrap();

        // The store takes the batch of the message and then stops.
        let before = admin
            .open_ref()
            .unwrap()
            .store
            .count(crate::client::timers::DEADLINES, Some(&group.0))
            .unwrap();
        let _ = stop_after(1, || {
            admin.post_to_group(group, msg_id, &app, T0 * 1_000, &mut rng)
        });

        let after = admin
            .open_ref()
            .unwrap()
            .store
            .count(crate::client::timers::DEADLINES, Some(&group.0))
            .unwrap();
        assert_eq!(after, before + 1);
    }

    #[test]
    fn a_group_poll_holds_its_close_time_in_the_commit_of_the_message() {
        let mut rng = Rng(62);
        let mut admin = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);

        // The store takes the batch of the message and then stops.
        let _ = stop_after(1, || {
            admin.send_poll(
                group,
                "Where?",
                &["Here", "There"],
                false,
                true,
                3_600,
                T0 * 1_000,
                &mut rng,
            )
        });

        let polls = admin
            .open_ref()
            .unwrap()
            .store
            .count(crate::client::polls::POLLS, Some(&group.0))
            .unwrap();
        assert_eq!(polls, 1);
    }

    const AT_OTHER: ContactId = ContactId([0x53; 32]);

    #[test]
    fn a_contact_that_asks_with_the_keys_of_a_member_gets_no_admit() {
        let mut rng = Rng(401);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        let at_joiner = joiner.conversation_for(&AT_JOINER.0).unwrap();
        let at_other = admin.conversation_for(&AT_OTHER.0).unwrap();

        // The member joins, and the test keeps its join record.
        admin
            .offer_group(group, at_admin, T0 * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &offer.app,
            T0 * 1_000 + 100,
            &mut rng,
        );
        let held = joiner.group_offers().unwrap().remove(0);
        joiner
            .accept_group_offer(&held, T0 * 1_000 + 200, &mut rng)
            .unwrap();
        let asked = joiner.take_outgoing().unwrap();
        deliver(
            &mut admin,
            &AT_ADMIN,
            &asked.app,
            T0 * 1_000 + 300,
            &mut rng,
        );
        let waiting = admin.group_joiners().unwrap().remove(0);
        let admission = admin
            .add_joiner(&waiting, T0 * 1_000 + 400, &mut rng)
            .unwrap();
        carry(&mut admin, &mut [], &mut 0, T0, &mut rng);
        admin
            .admit_joiner(
                &waiting,
                admission.index,
                b"a descriptor",
                T0 * 1_000 + 500,
                &mut rng,
            )
            .unwrap();
        let admit = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &admit.app,
            T0 * 1_000 + 600,
            &mut rng,
        );
        joiner
            .accept_group_admit(at_joiner, &group_id, &admission.snapshot, T0 + 1, &mut rng)
            .unwrap();
        let named = |admin: &Device| {
            admin
                .group_members(group)
                .unwrap()
                .into_iter()
                .find(|member| member.index == admission.index)
                .and_then(|member| member.contact)
        };
        assert_eq!(named(&admin), Some(at_admin));

        // Another contact sends the same keys, which the roster shows to
        // each member. The admin adds it, and no admit goes.
        deliver(
            &mut admin,
            &AT_OTHER,
            &asked.app,
            T0 * 1_000 + 2_000,
            &mut rng,
        );
        let rival = admin
            .group_joiners()
            .unwrap()
            .into_iter()
            .find(|held| held.from == at_other)
            .unwrap();
        let added = admin.add_joiner(&rival, T0 * 1_000 + 2_100, &mut rng);
        assert_eq!(added.err(), Some(Error::Malformed));
        assert_eq!(named(&admin), Some(at_admin));
        assert!(admin.take_group_post().is_none());
        assert_eq!(admin.group_info(group).unwrap().members, 2);
    }

    #[test]
    fn an_add_whose_run_ended_before_its_row_takes_its_index_again() {
        let mut rng = Rng(402);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        admin
            .offer_group(group, at_admin, T0 * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &offer.app,
            T0 * 1_000 + 100,
            &mut rng,
        );
        let held = joiner.group_offers().unwrap().remove(0);
        joiner
            .accept_group_offer(&held, T0 * 1_000 + 200, &mut rng)
            .unwrap();
        let asked = joiner.take_outgoing().unwrap();
        deliver(
            &mut admin,
            &AT_ADMIN,
            &asked.app,
            T0 * 1_000 + 300,
            &mut rng,
        );
        let waiting = admin.group_joiners().unwrap().remove(0);

        // GRP-306: the add went to the store, and the run ended before the
        // row of the join. The next call takes the index of that add.
        let mut first = None;
        for writes in 1..8 {
            let added = stop_after(writes, || {
                admin.add_joiner(&waiting, T0 * 1_000 + 400, &mut rng)
            });
            if admin.group_info(group).unwrap().members == 2 {
                first = Some(added.is_ok());
                break;
            }
        }
        assert_eq!(
            first,
            Some(false),
            "no stop fell between the add and its row"
        );

        restart(&mut admin, T0 + 1, &mut rng);
        let again = admin
            .add_joiner(&waiting, T0 * 1_000 + 2_000, &mut rng)
            .unwrap();
        assert_eq!(again.index, 1);
        assert_eq!(admin.group_info(group).unwrap().members, 2);
    }

    #[test]
    fn the_supply_notice_of_a_member_for_an_index_ends_the_answer_that_waits_for_it() {
        let mut rng = Rng(403);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let epoch = admin.group_info(group).unwrap().epoch;
        let mut seq = 40;
        carry(&mut admin, &mut [&mut joiner], &mut seq, T0 + 2, &mut rng);

        // The admin means to answer a request for index 0.
        admin.groups.key_answers.insert((group, 0), T0 + 600);

        // A notice of another epoch, and one that names another member,
        // end nothing. GRP-375: the notice of an active member for that
        // index does.
        for (named_epoch, index, ends) in
            [(epoch + 1, 0, false), (epoch, 1, false), (epoch, 0, true)]
        {
            let supply = KeySupply {
                request: KeyRequest {
                    scope: KeyScope::GroupEpoch,
                    id: group_id,
                    epoch: named_epoch,
                    index: index + 1,
                },
                status: SupplyStatus::Posted,
                body: &[],
            };
            let mut body = [0u8; 64];
            let used = supply.encode(&mut body).unwrap();
            joiner
                .post_group_app(
                    member,
                    AppKind::KeySupply,
                    &body[..used],
                    (T0 + 3) * 1_000,
                    &mut rng,
                )
                .unwrap();
            carry(&mut joiner, &mut [&mut admin], &mut seq, T0 + 3, &mut rng);
            assert_eq!(admin.groups.key_answers.contains_key(&(group, 0)), !ends);
        }
    }

    #[test]
    fn a_stop_inside_a_rotation_keeps_its_epoch_and_its_record_together() {
        for writes in 0..3 {
            let mut rng = Rng(404 + u64::from(writes) * 7);
            let mut admin = new_client(&mut rng);
            let group = new_group(&mut admin, &mut rng);
            let mut seq = 0;
            posted(&mut admin, &mut seq, T0 + 1, &mut rng);
            let before = admin.group_info(group).unwrap().epoch;
            let _ = stop_after(writes, || {
                admin.rotate_group(group, (T0 + 10) * 1_000, &mut rng)
            });
            restart(&mut admin, T0 + 20, &mut rng);
            let moved = admin.group_info(group).unwrap().epoch != before;
            let kept = posted(&mut admin, &mut seq, T0 + 20, &mut rng);
            assert_eq!(kept > 0, moved, "a rotation with {writes} batches");
        }
    }

    #[test]
    fn the_slots_of_a_chunked_rotation_wait_in_the_store_for_a_new_run() {
        let mut rng = Rng(405);
        let mut admin = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let epoch = admin.group_info(group).unwrap().epoch;
        let upload = |epoch: u32| EpochUpload {
            conversation: group,
            epoch,
            chunked: ChunkedEpoch {
                object: vec![0x5A; 300],
                slots_per_chunk: 3,
                slot_count: 7,
                start_slot: 11,
                roster_epoch: 2,
            },
            write: Secret::new([0x61; 32]),
            fallback: Some(Secret::new([0x62; 32])),
            tries: 2,
        };

        // The stored form gives each field back, and the tries start again.
        let held = upload(epoch);
        let read = EpochUpload::restore(group, &held.stored()).unwrap();
        assert_eq!(read.epoch, epoch);
        assert_eq!(read.chunked.object, held.chunked.object);
        assert_eq!(
            (read.chunked.slots_per_chunk, read.chunked.slot_count),
            (3, 7)
        );
        assert_eq!(
            (read.chunked.start_slot, read.chunked.roster_epoch),
            (11, 2)
        );
        assert_eq!(read.write.expose(), held.write.expose());
        assert_eq!(read.fallback.unwrap().expose(), &[0x62; 32]);
        assert_eq!(read.tries, 0);
        assert!(EpochUpload::restore(group, &[0; 80]).is_none());

        // GRP-362: the row of an upload holds the `GKEY` back, and a new
        // run takes the upload again.
        let row = admin.upload_row(group).unwrap();
        let put = |admin: &mut Device, epoch: u32, rng: &mut Rng| {
            let value = upload(epoch).stored();
            let write = RowWrite::Put(OWN_EPOCH, row, Some(group.0), value);
            admin.commit_writes(vec![write], rng).unwrap();
        };
        put(&mut admin, epoch, &mut rng);
        let waits = |admin: &Device| {
            let held = admin.group_of(group).unwrap();
            admin.rotation_waits(group, &held).unwrap()
        };
        assert_eq!(waits(&admin), [true; GROUP_REPLICAS]);
        restart(&mut admin, T0 + 1, &mut rng);
        let taken = admin.take_epoch_upload().unwrap();
        assert_eq!(taken.epoch, epoch);

        // GRP-362: a run that gives the upload up sends no `GKEY` of an
        // epoch that no replica took, and the next run uploads it again.
        let mut failed = taken;
        failed.tries = EPOCH_UPLOAD_TRIES;
        admin.epoch_upload_failed(failed);
        assert!(admin.take_epoch_upload().is_none());
        assert_eq!(waits(&admin), [true; GROUP_REPLICAS]);
        while admin.take_group_rekey().is_some() {}
        let held = admin.group_of(group).unwrap();
        admin.queue_gkeys(group, &held, false).unwrap();
        assert!(admin.take_group_rekey().is_none());
        restart(&mut admin, T0 + 1, &mut rng);
        assert!(admin.take_epoch_upload().is_some());

        // The slots of an epoch that the group left go at the new run.
        put(&mut admin, epoch + 5, &mut rng);
        restart(&mut admin, T0 + 2, &mut rng);
        assert!(admin.take_epoch_upload().is_none());
        assert_eq!(waits(&admin), [false; GROUP_REPLICAS]);
    }

    #[test]
    fn an_offer_under_another_creator_takes_no_place_of_a_group_that_ended() {
        let mut rng = Rng(406);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let mut other = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let group_id = admin.group_info(group).unwrap().group_id;
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        joiner
            .leave_group(member, (T0 + 20) * 1_000, &mut rng)
            .unwrap();
        while joiner.take_group_post().is_some() {}
        assert!(!joiner.group_info(member).unwrap().is_member);

        // GRP-444: a contact that knows the group identifier offers a
        // group of its own under it.
        let false_key = vec![7u8; ROSTER_PK_LEN];
        let invitation = GroupInvitation {
            group_id,
            stage: InvitationStage::Offer {
                name: "Summit",
                admin_roster_pk: &false_key,
                creator_roster_pk: &false_key,
            },
        };
        let mut payload = vec![0u8; 4_096];
        let used = invitation.encode(&mut payload).unwrap();
        payload.truncate(used);
        let control = GroupControl {
            control_type: ControlType::Invitation,
            payload: &payload,
        };
        let mut body = vec![0u8; payload.len() + 8];
        let used = control.encode(&mut body).unwrap();
        body.truncate(used);
        let to = other.conversation_for(&AT_ADMIN.0).unwrap();
        other
            .send_pairwise_control(to, &body, (T0 + 30) * 1_000, &mut rng)
            .unwrap();
        let forged = other.take_outgoing().unwrap();
        joiner.conversation_for(&AT_OTHER.0).unwrap();
        deliver(
            &mut joiner,
            &AT_OTHER,
            &forged.app,
            (T0 + 31) * 1_000,
            &mut rng,
        );
        assert!(joiner.group_offers().unwrap().is_empty());

        // The offer of the group itself still comes.
        let at_admin = admin.conversation_for(&AT_ADMIN.0).unwrap();
        admin
            .offer_group(group, at_admin, (T0 + 40) * 1_000, &mut rng)
            .unwrap();
        let offer = admin.take_outgoing().unwrap();
        deliver(
            &mut joiner,
            &AT_JOINER,
            &offer.app,
            (T0 + 41) * 1_000,
            &mut rng,
        );
        assert_eq!(joiner.group_offers().unwrap().len(), 1);
    }

    #[test]
    fn a_stop_between_the_two_queues_of_a_group_leaves_a_group_that_a_new_run_completes() {
        for writes in 0..3 {
            let mut rng = Rng(407 + u64::from(writes) * 5);
            let mut admin = new_client(&mut rng);
            let group = admin.create_group("Summit", RELAYS, T0, &mut rng).unwrap();
            let group_id = admin.group_info(group).unwrap().group_id;
            admin
                .group_queue_made(&group_id, 0, RELAYS[0], QUEUES[0], &mut rng)
                .unwrap();

            // The second queue is made, and the store stops inside its step.
            let _ = stop_after(writes, || {
                admin.group_queue_made(&group_id, 1, RELAYS[1], QUEUES[1], &mut rng)
            });
            restart(&mut admin, T0 + 1, &mut rng);

            // The row of the second queue is in the store or it is not. A
            // group that holds both rows is ready, and one that lacks a row
            // asks for its `GNEW` again.
            let is_ready = admin.group_info(group).unwrap().is_ready;
            let asks_again = admin.take_group_creation().is_some();
            assert_ne!(is_ready, asks_again, "a second queue with {writes} batches");
        }
    }

    #[test]
    fn a_stop_inside_the_accept_of_an_admit_leaves_no_group_or_a_whole_one() {
        for writes in 0..3 {
            let mut rng = Rng(408 + u64::from(writes) * 3);
            let mut admin = new_client(&mut rng);
            let mut joiner = new_client(&mut rng);
            let group = new_group(&mut admin, &mut rng);
            let peers = (AT_ADMIN, AT_JOINER);
            let (at_joiner, group_id, snapshot) =
                admit(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
            let _ = stop_after(writes, || {
                joiner.accept_group_admit(at_joiner, &group_id, &snapshot, T0 + 2, &mut rng)
            });
            restart(&mut joiner, T0 + 3, &mut rng);

            // A group that is in the store has the contact that brought the
            // device in (`GRP-290`). With no group, the admit waits and the
            // next call takes it.
            let conversation = joiner.conversation_of_group(&group_id).unwrap();
            if joiner.is_group(conversation).unwrap() {
                let via = joiner.contacts_in(conversation).unwrap();
                assert!(via.contains(&at_joiner), "an accept with {writes} batches");
            } else {
                joiner
                    .accept_group_admit(at_joiner, &group_id, &snapshot, T0 + 4, &mut rng)
                    .unwrap();
            }
        }
    }

    #[test]
    fn a_stop_inside_the_repost_of_a_displaced_object_loses_no_act() {
        let mut rng = Rng(409);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        let mut seq = 0;
        posted(&mut admin, &mut seq, T0 + 2, &mut rng);

        // The last roster object of the admin is the add. The test names it
        // displaced, and the store stops after the batch that moves it.
        let object = admin.own_epoch(group).unwrap().unwrap();
        let displaced = GroupControl::parse(&object).unwrap().epoch_hash();
        let reposted = stop_after(1, || {
            admin.repost_displaced(group, displaced, (T0 + 10) * 1_000, &mut rng)
        });
        let mark = {
            let store = &admin.open_ref().unwrap().store;
            let mark = store.row_id(OWN_EPOCH, &displaced_key(group));
            store.get(OWN_EPOCH, &mark).unwrap()
        };

        // The roster holds the member of the add, thus the repost ends with
        // no new object. A store that stopped keeps the object in the mark.
        match reposted {
            Ok(()) => assert!(mark.is_none()),
            Err(_) => {
                assert!(mark.is_some_and(|held| held.ends_with(&object)));
                restart(&mut admin, T0 + 20, &mut rng);
                admin
                    .repost_marked(group, (T0 + 21) * 1_000, &mut rng)
                    .unwrap();
                let store = &admin.open_ref().unwrap().store;
                let mark = store.row_id(OWN_EPOCH, &displaced_key(group));
                assert!(store.get(OWN_EPOCH, &mark).unwrap().is_none());
            }
        }
    }

    /// GRP-445: a message that left the store does not come back from the
    /// copy of the other replica.
    #[test]
    fn a_removed_message_does_not_come_back_from_the_other_replica() {
        let mut rng = Rng(410);
        let mut admin = new_client(&mut rng);
        let mut joiner = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let peers = (AT_ADMIN, AT_JOINER);
        let member = invite(&mut admin, &mut joiner, group, peers, T0 + 1, &mut rng);
        while admin.take_group_post().is_some() {}

        let sent = say(&mut admin, group, "gone", T0 + 10, &mut rng);
        let record = admin.take_group_post().unwrap().record;
        let at = (T0 + 11) * 1_000;
        let held = joiner
            .on_group_record(&QUEUES[0], 1, &record, at, &mut rng)
            .unwrap()
            .unwrap();
        joiner.delete_for_me(&held).unwrap();
        restart(&mut joiner, T0 + 12, &mut rng);
        let copy = joiner.on_group_record(&QUEUES[1], 1, &record, at, &mut rng);
        assert_eq!(copy.unwrap(), None);
        assert!(joiner.messages(member).unwrap().is_empty());

        // The mark names its sender, thus another member takes no message
        // away with the same identifier.
        let held_group = joiner.group_of(member).unwrap();
        assert!(joiner.was_taken(&held_group, &held.0, 0).unwrap());
        assert!(!joiner.was_taken(&held_group, &held.0, 1).unwrap());

        // A placeholder that the user clears leaves no way back either.
        let record = {
            say(&mut admin, group, "removed", T0 + 20, &mut rng);
            admin.take_group_post().unwrap().record
        };
        let at = (T0 + 21) * 1_000;
        let held = joiner
            .on_group_record(&QUEUES[0], 2, &record, at, &mut rng)
            .unwrap()
            .unwrap();
        joiner.leave_placeholder(member, held, &mut rng).unwrap();
        joiner.delete_for_me(&held).unwrap();
        let copy = joiner.on_group_record(&QUEUES[1], 2, &record, at, &mut rng);
        assert_eq!(copy.unwrap(), None);
        assert!(joiner.messages(member).unwrap().is_empty());

        // No copy opens after `GROUP_TAKEN_TTL`, and the marks go.
        let marks = |client: &Device| {
            let store = &client.open_ref().unwrap().store;
            store.count(GROUP_TAKEN, None).unwrap()
        };
        joiner.sweep_taken(T0 + 11 + GROUP_TAKEN_TTL - 1).unwrap();
        assert_eq!(marks(&joiner), 2);
        joiner
            .sweep_taken(T0 + 21 + GROUP_TAKEN_TTL + GROUP_SLOT)
            .unwrap();
        assert_eq!(marks(&joiner), 0);
        assert_eq!(admin.messages(group).unwrap().len(), 2);
        assert!(admin.info(&sent).is_ok());
    }

    /// GRP-446: a closed group owes the re-key, and it goes when the group
    /// opens.
    #[test]
    fn a_closed_group_rekeys_when_it_opens() {
        let mut rng = Rng(411);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        client.close_group(group, &mut rng).unwrap();
        client.rekey_groups((T0 + 10) * 1_000, &mut rng).unwrap();
        client
            .expire_group_holds((T0 + 100) * 1_000, &mut rng)
            .unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, 0);

        restart(&mut client, T0 + 110, &mut rng);
        client.group_queue_reached(&QUEUES[1], &mut rng).unwrap();
        client
            .expire_group_holds((T0 + 200) * 1_000, &mut rng)
            .unwrap();
        assert_eq!(client.group_info(group).unwrap().own_index, 1);
        assert!(!client.rekey_waits(group).unwrap());
    }

    /// Makes `client` a linked device that does not hold `group` yet. The
    /// two devices of a set share the keys of the row identifiers, thus one
    /// store plays both.
    fn link_without(client: &mut Device, group: ConversationId, rng: &mut Rng) {
        let identity = umbra_core::devset::link::DeviceIdentity::generate("Tablet", rng);
        client.put_device_identity(&identity, false, rng).unwrap();

        let rows = client.membership_rows(group).unwrap();
        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        for (table, row) in rows {
            batch.delete(table, row);
        }
        batch.delete(GROUP, group.0);
        batch.commit().unwrap();
        restart(client, T0 + 3, rng);
        assert!(!client.is_group(group).unwrap());
    }

    /// DEV-363: the item that names a group state stays until the state is
    /// here or its object is gone.
    #[test]
    fn a_group_state_item_outlives_a_restart_and_a_failed_fetch() {
        use umbra_wire::descriptor::{ChunkRef, FileDescriptor, Level};
        let mut rng = Rng(412);
        let mut tablet = new_client(&mut rng);
        let group = new_group(&mut tablet, &mut rng);
        let group_id = tablet.group_info(group).unwrap().group_id;
        let state = tablet.group_state_object(group, T0 + 2).unwrap();
        link_without(&mut tablet, group, &mut rng);
        let set_key = &tablet.open_ref().unwrap().device_set_key;
        let subject = umbra_core::devset::sync::group_subject(set_key, &group_id);
        let item = |seed: u8| {
            let descriptor = FileDescriptor {
                level: Level::Data,
                file_key: Secret::new([seed; 32]),
                file_nonce: [7; 24],
                commit: [8; 32],
                digest: [9; 32],
                media_seconds: 0,
                padded_size: umbra_wire::descriptor::CHUNK_SIZE,
                mime_class: 0,
                pixel_w: 0,
                pixel_h: 0,
                refs: vec![ChunkRef {
                    relay_id: [1; 32],
                    chunk_id: [2; 32],
                    cred_pk: [3; 32],
                    replicas: [[4; 12], [5; 12]],
                }],
            };
            let mut value = vec![0u8; descriptor.len()];
            descriptor.encode(&mut value).unwrap();
            value
        };
        let now = crate::clock::unix_now();

        // One fetch of an item runs at a time, and a new run starts it
        // again.
        tablet
            .on_group_state_item(subject, &item(6), &mut rng)
            .unwrap();
        assert!(tablet.take_group_fetch(now).is_some());
        assert!(tablet.take_group_fetch(now).is_none());
        restart(&mut tablet, now, &mut rng);
        let (_, first, _) = tablet.take_group_fetch(now).unwrap();

        // A fetch that failed goes again after its wait.
        tablet.group_fetch_ended(&subject, &first, false, now);
        assert!(tablet.take_group_fetch(now).is_none());
        let later = now + 3_600;
        assert!(tablet.take_group_fetch(later).is_some());

        // A later item goes at once, and the end of the first fetch takes
        // nothing from it.
        tablet
            .on_group_state_item(subject, &item(7), &mut rng)
            .unwrap();
        let (_, second, _) = tablet.take_group_fetch(later).unwrap();
        assert_ne!(first, second);
        tablet.group_fetch_ended(&subject, &first, true, later);
        restart(&mut tablet, later, &mut rng);
        assert!(tablet.take_group_fetch(later).is_some());

        tablet
            .group_fetched(&subject, &second, &state, later, &mut rng)
            .unwrap();
        assert_eq!(tablet.group_conversations().unwrap().len(), 1);
        restart(&mut tablet, later, &mut rng);
        assert!(tablet.take_group_fetch(later + DAY).is_none());

        // An object that is gone ends its item, and so does the age.
        tablet
            .on_group_state_item(subject, &item(8), &mut rng)
            .unwrap();
        let (_, gone, _) = tablet.take_group_fetch(later).unwrap();
        tablet.group_fetch_ended(&subject, &gone, true, later);
        assert!(tablet.take_group_fetch(later + DAY).is_none());
        tablet
            .on_group_state_item(subject, &item(9), &mut rng)
            .unwrap();
        assert!(tablet.take_group_fetch(later + 31 * DAY).is_none());
    }

    /// DEV-301: two re-keys that arrive before the state of their group both
    /// wait, and they apply in the order of the chain.
    #[test]
    fn two_rekey_items_of_one_group_wait_together() {
        let mut rng = Rng(413);
        let mut tablet = new_client(&mut rng);
        let group = new_group(&mut tablet, &mut rng);
        let group_id = tablet.group_info(group).unwrap().group_id;
        let state = tablet.group_state_object(group, T0 + 2).unwrap();
        let mut held = tablet.group_of(group).unwrap();
        let mut rekey = |at: u64| {
            let fresh = umbra_core::group::join::JoinKeys::make(&mut rng).unwrap();
            let object = held.rekey_object(&fresh, &mut rng).unwrap();
            held.adopt_rekey(&object, &fresh.seed, at).unwrap();
            [fresh.seed.expose().as_slice(), &object].concat()
        };
        let (first, second) = (rekey(T0 + 3), rekey(T0 + 4));

        link_without(&mut tablet, group, &mut rng);
        let set_key = &tablet.open_ref().unwrap().device_set_key;
        let subject = umbra_core::devset::sync::group_subject(set_key, &group_id);
        // The arrival of the state reads the clock of the device.
        let at = crate::clock::unix_now() * 1_000;
        for item in [&second, &first, &second] {
            tablet
                .on_group_rekey_item(subject, item, at, &mut rng)
                .unwrap();
        }
        tablet
            .apply_group_state(&subject, &state, &mut rng)
            .unwrap();
        assert_eq!(tablet.group_info(group).unwrap().own_index, 2);
        let store = &tablet.open_ref().unwrap().store;
        let held = store.list(crate::client::group_sync::REKEY_HELD, None);
        assert!(held.unwrap().is_empty());
    }

    /// GRP-364: a content record under the alternate secret moves the
    /// current one with no install, and each replica takes its `GKEY`.
    #[test]
    fn a_message_under_the_alternate_secret_sends_its_gkey() {
        let mut rng = Rng(414);
        let mut admin = new_client(&mut rng);
        let mut first = new_client(&mut rng);
        let mut second = new_client(&mut rng);
        let mut writer = new_client(&mut rng);
        let group = new_group(&mut admin, &mut rng);
        let at_first = invite(
            &mut admin,
            &mut first,
            group,
            (AT_ADMIN, AT_JOINER),
            T0 + 1,
            &mut rng,
        );
        let mut join = |joiner: &mut Device, members: &mut [&mut Device], seed: u8, now: u64| {
            let peers = (ContactId([seed; 32]), ContactId([seed + 1; 32]));
            let (from, group_id, snapshot) =
                admit_beside(&mut admin, joiner, members, group, peers, now, &mut rng);
            joiner
                .accept_group_admit(from, &group_id, &snapshot, now + 1, &mut rng)
                .unwrap()
        };
        let at_second = join(&mut second, &mut [&mut first], 0x61, T0 + 10);
        let at_writer = join(&mut writer, &mut [&mut first, &mut second], 0x71, T0 + 20);

        // GRP-360: the epoch is aged, and two plain members rotate at one
        // time. The writer reads the record of the second one alone.
        let later = T0 + 31 * DAY;
        let ms = later * 1_000;
        first.rotate_group(at_first, ms, &mut rng).unwrap();
        second.rotate_group(at_second, ms, &mut rng).unwrap();
        let one = first.take_group_post().unwrap();
        let two = second.take_group_post().unwrap();
        assert!(one.is_rotation && two.is_rotation);
        writer
            .on_group_record(&QUEUES[0], 50, &two.record, ms + 1_000, &mut rng)
            .unwrap();
        say(
            &mut writer,
            at_writer,
            "under the second",
            later + 2,
            &mut rng,
        );
        let text = writer.take_group_post().unwrap();

        for (seq, post) in [(50, &one), (51, &two)] {
            admin
                .on_group_record(&QUEUES[0], seq, &post.record, ms + 1_000, &mut rng)
                .unwrap();
        }
        assert_eq!(admin.group_of(group).unwrap().epoch_rotator(), Some(1));
        while admin.take_group_rekey().is_some() {}

        admin
            .on_group_record(&QUEUES[0], 52, &text.record, ms + 3_000, &mut rng)
            .unwrap()
            .unwrap();
        let held = admin.group_of(group).unwrap();
        assert_eq!(held.epoch_rotator(), Some(2));
        let write_pk = held.credentials().unwrap().write_public();
        let jobs: Vec<GroupRekey> = core::iter::from_fn(|| admin.take_group_rekey()).collect();
        assert_eq!(jobs.len(), GROUP_REPLICAS);
        assert!(jobs.iter().all(|job| job.write_pk == write_pk));
    }

    /// A send that gives an error stored no message, thus a second send of
    /// the same text makes no second message.
    #[test]
    fn a_send_that_fails_leaves_no_message_behind() {
        for writes in 0..6 {
            let mut rng = Rng(415 + u64::from(writes) * 7);
            let mut client = new_client(&mut rng);
            let group = new_group(&mut client, &mut rng);
            while client.take_group_post().is_some() {}
            let mut draft = client.new_draft(group);
            draft.set_text(&units("once")).unwrap();
            let sent = stop_after(writes, || {
                client.send_draft(draft, (T0 + 10) * 1_000, &mut rng)
            });
            restart(&mut client, T0 + 20, &mut rng);
            let held = client.messages(group).unwrap().len();
            assert_eq!(held, usize::from(sent.is_ok()), "{writes} batches");
        }
    }

    #[test]
    fn a_group_that_does_not_read_stops_no_scan() {
        let mut rng = Rng(422);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let row = [0; 16];
        let write = RowWrite::Put(GROUP, row, None, Zeroizing::new(vec![0xFF; 40]));
        client.commit_writes(vec![write], &mut rng).unwrap();
        assert_eq!(client.group_conversations().unwrap().len(), 2);

        let at = (T0 + 10) * 1_000;
        client.ask_lost_groups(at, &mut rng).unwrap();
        client.groups_owing_owners(at, &mut rng).unwrap();
        client.groups_to_ask_pairwise(at).unwrap();
        assert!(client.group_info(group).is_ok());
    }

    /// GRP-089: a second hide of one message changes nothing, and it leaves
    /// no note.
    #[test]
    fn a_repeated_hide_leaves_no_second_note() {
        use crate::client::MOD_HIDE;
        let mut rng = Rng(423);
        let mut client = new_client(&mut rng);
        let group = new_group(&mut client, &mut rng);
        let message = say(&mut client, group, "off topic", T0 + 10, &mut rng);
        let action = umbra_wire::group::control::ModAction {
            action: MOD_HIDE,
            target: [0x5E; 16],
            author_hint: 0xFFFF,
        };
        assert!(client.info(&message).is_ok());
        for at in [T0 + 11, T0 + 12] {
            client
                .apply_moderation(group, Role::Owner, &[action], at * 1_000, &mut rng)
                .unwrap();
        }
        let notes = client.moderation_notes(group).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].hidden, 1);
    }
}
