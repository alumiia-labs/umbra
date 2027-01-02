//! The client behind the surface of Part 14 §14.6.1: the locked and the
//! unlocked state over the store of §14.6.4, the send of a draft, the
//! render of a message into a sink, and the one event stream.
//!
//! Each network, ratchet, queue, and onion function stays on the Rust
//! side. The runtime takes each outgoing record from
//! [`Client::take_outgoing`] and gives each received record to
//! [`Client::receive`], and the platform sees handles and events only.

use crate::clock::unix_now;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod alerts;
mod backup;
mod block;
mod catch_up;
mod dead;
mod devices;
mod discovery;
mod drafts;
mod files;
mod forward;
mod gossip;
mod group_changes;
mod group_sync;
mod groups;
mod held_handles;
mod history;
mod intros;
mod key_changes;
mod key_supply;
mod moderation;
mod modes;
mod notify;
mod own_delete;
mod pictures;
mod pins;
mod polls;
mod quota;
mod remove_contact;
mod renewal_guard;
mod reset;
mod retention;
mod roster_fork;
mod roster_notes;
mod search;
mod snapshot_recovery;
mod social;
mod sync;
mod takeover;
mod timers;
mod tokens;
mod typing;

pub use alerts::{
    ALERT_ALL, ALERT_MENTIONS, ALERT_NONE, MUTE_FOREVER, PREVIEW_DEFAULT, PREVIEW_HIDE,
    PREVIEW_SHOW,
};
pub use backup::{BackupUpload, PendingBackup, RestoredBackup, RootWrite};
pub use catch_up::CatchUp;
pub use dead::DeadWork;
pub use devices::{DeviceInfo, REVOCATION_NOTICE_TTL};
pub use discovery::{ContactRequest, EntryKind, PendingWrite, Published, PROFILE_NAME_MAX};
pub use files::{DownloadJob, ErasureJob, FileExtras, FileInfo, FileState, OpenUploads, UploadJob};
use files::{FileQueues, CHUNK_CRED, ERASE_DUE, FILE_DATA, FILE_STATE};
pub use forward::{ForwardSetting, ForwardSide};
pub use gossip::{GossipWarning, HeadCheck};
#[cfg(feature = "bindings")]
pub(crate) use groups::EPOCH_CHUNKS_MAX;
pub use groups::{
    EpochUpload, GroupAdmitWaiting, GroupInfo, GroupJoiner, GroupOffer, GroupPost, GroupQueueJob,
    GroupSubscription, Silence, GROUP_NAME_MAX,
};
pub use history::HistoryHole;
pub use intros::Introduction;
pub use key_changes::PendingKeyChange;
pub use key_supply::NOTE_LOST;
pub use moderation::{ModNote, MOD_HIDE, MOD_REMOVE, MOD_UNHIDE};
pub use notify::{NdrCall, WatchEntry, WAKE_SILENT};
pub use pictures::PET_AVATAR_MAX;
pub use polls::{PollView, POLL_OPEN_MAX, POLL_OPEN_MIN};
pub use quota::HOLD_RETRY;
pub use reset::ResetSummary;
pub use retention::{HISTORY_AGE_ALL, HISTORY_AGE_MIN};
pub use roster_fork::{RosterFork, FORK_ONE_SIGNER, FORK_PEER, FORK_REVOKED};
pub use roster_notes::{
    RosterNote, NOTE_EVICTED, NOTE_FORK, NOTE_GAP, NOTE_JOINED, NOTE_LEFT, NOTE_NOBODY, NOTE_ROLE,
};
pub use search::{
    SearchFrom, SearchHit, SearchOptions, SearchOrder, SEARCH_RESULTS_MAX, TIER_NEAR, TIER_PHRASE,
    TIER_WORDS,
};
pub use snapshot_recovery::SnapshotJob;
pub use social::{GivenShare, HeldShare};
pub use sync::SyncSend;
pub use takeover::TakeOverCount;
pub use timers::{timer_body, TimerSetting, TIMER_VALUES};
pub use typing::{EPHEMERAL, TYPING_INTERVAL_MS, TYPING_TTL_MS};
use umbra_core::{
    devset::edits::Deadline,
    directory::path::IngressPins,
    identity::address::safety_number,
    session::node::{stored_contact_keys, ContactId, StateChange},
    store::{
        engine::{Backend, Store},
        record::{RowId, TableId},
        wrap::{AutoLock, Cost, SecureElement, WrapHeader, AUTO_LOCK_DEFAULT, AUTO_LOCK_MAX},
    },
};
use umbra_crypto::{hierarchy::RootIdentity, rand_core::CryptoRng, secret::Secret};
use umbra_queue::client::receipts::ReceiptHold;
use umbra_wire::app::{
    edit::{DeleteBody, DeleteScope, EditBody},
    keys::{DigestBody, KeyRequest, KeyScope},
    msg_ref,
    poll::Poll,
    rich::RichRecord,
    signal::{ReactionAction, ReactionBody, ReceiptBody, TypingState},
    AppKind, AppMessage, Channel,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    draft::Draft, ConversationId, ConversationSummary, Delivery, DueReceipt, Error, Event,
    MessageInfo, MsgRef, Reaction, ReceiptSettings, ReplyTarget, Sink, CONTACT_NAME_MAX,
};

/// The row of the read marker in the mutable state of Part 7 §7.5.3, the
/// first row of its table.
pub(crate) const ITEM_READ_MARKER: u8 = 1;
/// The row of the verification state, the fifth row of that table.
pub(crate) const ITEM_VERIFICATION: u8 = 5;
const ROOT_KEY: &[u8] = b"root";
const OUTGOING: u8 = 1;
const INCOMING: u8 = 2;
/// The bytes of a stored message before its `AppMessage`: the direction,
/// the delivery state, the conversation, the insertion stamp, and the clock
/// of this device at the store of the message, both in milliseconds. The
/// conversation sits in the plaintext, because the owner column of a row is
/// outside the associated data (`IMP-121`). The stamp orders a conversation
/// view, because the send time is a value of the peer. The clock gives the
/// age of the message: one clock jump moves the stamp of each later
/// message, and it moves the clock of no later message.
const MESSAGE_PREFIX: usize = 2 + 16 + 8 + 8;
const STORED_AT: core::ops::Range<usize> = 18..26;
const CLOCK_AT: core::ops::Range<usize> = 26..34;
/// The place of the delivery state in a stored message.
const ROW_DELIVERY: usize = 1;
/// The table of the records that wait for the send path. A row holds the
/// file references of its draft, under the row identifier of its message.
/// A lock clears the queue in RAM, and an unlock fills it again from here.
const OUTBOX: TableId = TableId(0x07);
/// The table of the invitations that wait for their flight 1. A row holds
/// the `RecipientId` of the queue and then the stored form of the node,
/// with the one-time prekey in it (Part 5 rule `CRY-089`).
const INVITATION: TableId = TableId(0x08);
/// The table of what this device alone knows of a conversation: the time
/// up to which the user saw its messages, and the name that the user gave
/// the contact. A row holds the conversation, the time, and the name.
const CONVERSATION: TableId = TableId(0x09);
const READ_UP_TO: core::ops::Range<usize> = 16..24;
const CONVERSATION_PREFIX: usize = 16 + 8;

/// The table of the receipts that wait for a slot of the cover clock
/// (`NET-053`). A row holds the conversation, the kind of the receipt, the
/// `msg_id` of its target, and the time that it reports.
const RECEIPT: TableId = TableId(0x0B);
const RECEIPT_ROW_LEN: usize = 16 + 1 + 16 + 8;
/// The place of the receipt kind in a held receipt, after the conversation.
pub(super) const RECEIPT_KIND: usize = 16;
/// The name of the receipt setting of a conversation, before its identifier.
const RECEIPT_SETTING: &[u8] = b"receipts/";
const SENDS_DELIVERY: u8 = 0x01;
const SENDS_READ: u8 = 0x02;

/// The pending reference table of Part 7 §7.5.6: a deletion of the contact
/// whose target did not arrive yet. A row holds the conversation, the
/// `msg_ref` of the target, and the time of the deletion, in seconds.
const PENDING: TableId = TableId(0x0C);
const PENDING_ROW_LEN: usize = 16 + 16 + 8;
/// The table of the reactions. A row holds the conversation, the `msg_ref`
/// of the target (`WIR-280`), the direction, and the emoji. One party holds
/// one row for one emoji on one message.
const REACTION: TableId = TableId(0x0E);
const REACTION_PREFIX: usize = 16 + 16 + 1;
/// The most emoji that one party holds on one message. A contact cannot
/// grow the table past this count for each message that the device holds.
pub const REACTIONS_MAX: usize = 16;

/// Whether each code point of `emoji` is one that an emoji sequence uses. The
/// wire checks UTF-8 alone, thus 64 bytes of a reaction could carry a text.
/// This check keeps a reaction a reaction: no letter of a script passes, and
/// no digit, because a keycap sequence starts with one.
pub fn is_emoji(emoji: &str) -> bool {
    !emoji.is_empty()
        && emoji.chars().all(|c| {
            matches!(
                u32::from(c),
                0x00A9 | 0x00AE | 0x200D | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x24C2
                    | 0x3030 | 0x303D | 0x3297 | 0x3299 | 0xFE0F
                    | 0x2190..=0x21FF
                    | 0x2300..=0x23FF
                    | 0x25A0..=0x25FF
                    | 0x2600..=0x27BF
                    | 0x2934..=0x2935
                    | 0x2B00..=0x2BFF
                    | 0x1F000..=0x1FAFF
                    | 0xE0020..=0xE007F
            )
        })
}

fn reaction_row(
    conversation: ConversationId,
    reference: &[u8; 16],
    direction: u8,
    emoji: &str,
) -> Vec<u8> {
    [
        conversation.0.as_slice(),
        reference,
        &[direction],
        emoji.as_bytes(),
    ]
    .concat()
}

/// The table of the edits of a message: the row of the message, and how
/// many times its sender changed the text. A message with no row here shows
/// no edited mark.
const REVISION: TableId = TableId(0x0D);

/// The place of a synced record in the order of its source (`DEV-015`). The
/// place is the device that sent it on the sync channel, and its causal
/// counter.
type SyncPlace = (umbra_core::devset::DeviceId, u64);

/// The count of a revision row, and the high-water mark of `DEV-034`: the
/// place of the newest revision that a sync channel gave. A row of one
/// byte, which an earlier build wrote, holds no mark. Neither does a
/// message whose revisions all came on its own ratchet.
fn revision_of(row: Option<&[u8]>) -> Result<(u8, Option<SyncPlace>), Error> {
    let Some(row) = row else {
        return Ok((0, None));
    };

    let count = *row.first().ok_or(Error::Integrity)?;
    let mark = match (row.get(1..17), row.get(17..25)) {
        (Some(source), Some(counter)) => source
            .try_into()
            .ok()
            .zip(counter.try_into().ok().map(u64::from_be_bytes)),
        _ => None,
    };

    Ok((count, mark))
}

fn revision_row((count, mark): (u8, Option<SyncPlace>)) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match mark {
        Some((source, counter)) => [&[count][..], &source, &counter.to_be_bytes()].concat(),
        None => vec![count],
    })
}

/// The natural key of a pending reference (`DEV-093`): the conversation, the
/// target, and the direction of the record that waits. The row keeps the
/// layout of an earlier build, whose key named no direction.
fn pending_key(natural: &[u8], from_user: bool) -> Vec<u8> {
    let direction = if from_user { OUTGOING } else { INCOMING };
    [natural, &[direction]].concat()
}

/// The natural key of a deletion for the devices of the user whose target
/// did not arrive (`DEV-093`). It names no direction, since such a
/// deletion takes a message of either party.
fn own_pending_key(natural: &[u8]) -> Vec<u8> {
    [natural, b"own"].concat()
}

/// The stored form of a record copy that waits for the other devices of the
/// set. The form is its place in the order of the commits, the
/// conversation, then the record. A row of an earlier build holds no place.
const PUBLISH_ORDER_LEN: usize = 8 + 4;

/// Reads a waiting copy: its place, its conversation, and its record. A row
/// of an earlier build, which starts with the conversation, takes the first
/// place.
fn pending_copy(plain: &[u8]) -> Option<(Vec<u8>, ConversationId, &[u8])> {
    let conversation_at = |at: usize| -> Option<ConversationId> {
        let bytes = plain.get(at..at.checked_add(16)?)?;
        Some(ConversationId(bytes.try_into().ok()?))
    };
    let is_record = |app: &[u8]| {
        AppMessage::parse(app, Channel::Pairwise).is_ok()
            || AppMessage::parse(app, Channel::Group).is_ok()
    };
    if let (Some(conversation), Some(app)) = (
        conversation_at(PUBLISH_ORDER_LEN),
        plain.get(PUBLISH_ORDER_LEN.saturating_add(16)..),
    ) {
        if is_record(app) {
            let order = plain.get(..PUBLISH_ORDER_LEN)?.to_vec();
            return Some((order, conversation, app));
        }
    }
    let app = plain.get(16..)?;
    is_record(app).then_some(())?;

    Some((Vec::new(), conversation_at(0)?, app))
}

/// `EDIT_WINDOW`, in milliseconds. A receiver measures it from its own store
/// time of the target (`DEV-087`).
pub const EDIT_WINDOW_MS: u64 = 24 * 3_600 * 1_000;
/// `EDIT_MAX`: the revisions of one message.
pub const EDIT_MAX: u8 = 8;
/// `REF_ORPHAN_TTL`.
const REF_ORPHAN_TTL: u64 = 45 * 24 * 3_600;
/// `REF_ORPHAN_MAX`, for each conversation.
const REF_ORPHAN_MAX: usize = 4_096;
/// `DELETE_RATE_LIMIT`: one record of kind `0x05` in this time, in seconds,
/// for each conversation.
const DELETE_RATE_LIMIT: u64 = 10;
/// The messages of one deletion batch of a long history. A batch takes
/// about twelve rows of each message, and one checkpoint of the log.
const DELETE_BATCH: usize = 512;
/// The name of the time of the last deletion request of a conversation,
/// before its identifier.
const LAST_DELETE_SETTING: &[u8] = b"last-delete/";

/// The table of the settings of this device. A row holds one value under
/// the name of its setting.
const SETTINGS: TableId = TableId(0x0A);
/// The stored form of each notify queue of Part 8 §8.5.2, under its
/// `RecipientId`.
pub(crate) const NOTIFY_STATE: TableId = TableId(0x1D);
const AUTO_LOCK_SETTING: &[u8] = b"auto-lock";
/// Whether the platform keeps each window of the client out of a
/// screenshot (`IMP-202`). One byte, and zero is off.
const SCREEN_BLOCK_SETTING: &[u8] = b"screen-block";
/// The automatic download limit of this device, in bytes (`IMP-167`).
pub(crate) const AUTO_DOWNLOAD_SETTING: &[u8] = b"auto-download";
/// Whether the automatic download waits for a network with no cost by the
/// byte (`IMP-168`).
pub(crate) const UNMETERED_ONLY_SETTING: &[u8] = b"auto-download-unmetered";
/// `AUTO_DOWNLOAD_DEFAULT` of Part 12 §12.7, which equals
/// `LARGE_FILE_WARN`.
pub const AUTO_DOWNLOAD_DEFAULT: u64 = umbra_core::attach::LARGE_FILE_WARN;
/// The highest epoch of a directory root that this device verified
/// (Part 10 rule `REL-034`).
const DIRECTORY_EPOCH_SETTING: &[u8] = b"directory-epoch";
/// The cause of each failed message of this device, under the row of the
/// message: one byte of `FailureCause` (`IMP-074`).
const FAILURE: TableId = TableId(0x4F);
/// Each record of a contact that goes to the other devices of the set, in
/// the commit that stores it (`DEV-293`): the conversation of 16 bytes, then
/// the record.
/// The publish reads it after the commit, thus a crash between the two
/// loses no copy.
const PUBLISH_PENDING: TableId = TableId(0x50);
/// The clock correction of the relay directory in seconds, signed
/// (Part 10 `REL-114`).
const DIRECTORY_CORRECTION_SETTING: &[u8] = b"directory-correction";
/// The pinned ingress relays of this device (Part 10 §10.6.1).
const INGRESS_PINS_SETTING: &[u8] = b"ingress-pins";
/// The idle limit under the setting "when the app leaves the screen". The
/// platform locks at that moment, and this limit covers a device that stays
/// on the screen with no action.
const AUTO_LOCK_ON_LEAVE_IDLE: u64 = 5 * 60;

/// The bytes of a contact row and of an invitation row before the stored
/// form: the `RecipientId` of the queue.
const QUEUE_ID_LEN: usize = 32;

/// The state of the client node that the store holds between two runs.
pub struct StoredNetwork {
    /// Each contact, with its conversation and its stored form.
    pub contacts: Vec<(ConversationId, Zeroizing<Vec<u8>>)>,
    /// The stored form of each invitation that waits.
    pub invitations: Vec<Zeroizing<Vec<u8>>>,
    /// The stored form of each notify queue of Part 8 §8.5.2.
    pub notify_queues: Vec<Zeroizing<Vec<u8>>>,
    /// The stored form of each rendezvous queue of Part 9 §9.6.
    pub rendezvous_queues: Vec<Zeroizing<Vec<u8>>>,
}

/// A record that waits for the send path.
#[derive(Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// The message.
    pub message: MsgRef,
    /// The conversation.
    pub conversation: ConversationId,
    /// The encoded `AppMessage`.
    pub app: Vec<u8>,
}

/// The record is plaintext of the user, thus a debug line shows its length
/// alone.
impl core::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Outgoing")
            .field("message", &self.message)
            .field("conversation", &self.conversation)
            .field("app_len", &self.app.len())
            .finish()
    }
}

struct Open<B: Backend> {
    store: Store<B>,
    device_set_key: Secret<32>,
    /// The insertion stamp of each message that this device stores.
    stamp: Stamp,
    /// Whether the store holds the mark that it wrote the MAC of its set
    /// of tables (`IDN-193`).
    set_marked: bool,
}

/// The period of one pass of the scan of `IDN-162`: 24 hours, less one
/// hour for the steps of the pass.
const AUDIT_PERIOD: u64 = 23 * 3_600;

/// The place of the scan of `IDN-162`: the index of the next table, and the
/// start of the pass. The first pass starts at the first step of the run.
#[derive(Debug, Default, Clone, Copy)]
struct Audit {
    next: usize,
    started: u64,
}

/// The local insertion sequence of Part 7 §7.5.3 and Part 11 §11.7: a
/// monotone stamp for each message that this device stores. It follows the
/// clock in milliseconds and never goes back, thus a clock that moves back
/// changes no order of a view (`DEV-031`, `GRP-042`), and the read mark
/// covers each message. The store keeps its floor across runs. The stamp
/// is no time: a clock that jumped forward leaves it above the clock, thus
/// each age reads [`StoredAt::clock_ms`].
#[derive(Debug, Default, Clone, Copy)]
struct Stamp {
    last: u64,
    kept: u64,
}

impl Stamp {
    /// The stamp of the next message at `now_ms`, with that clock.
    fn next(&mut self, now_ms: u64) -> StoredAt {
        self.last = self.last.saturating_add(1).max(now_ms);
        StoredAt {
            order_ms: self.last,
            clock_ms: now_ms,
        }
    }
}

/// What a stored message holds of the moment of its store.
#[derive(Debug, Clone, Copy)]
struct StoredAt {
    /// The insertion stamp, which orders a view.
    order_ms: u64,
    /// The clock of this device, which gives an age.
    clock_ms: u64,
}

/// The setting that holds the floor of [`Stamp`].
const STAMP_FLOOR: &[u8] = b"insertion-stamp";
/// The row of the local identity that marks a store whose set of tables
/// carries a MAC (`IDN-193`). A party that drops it with each MAC row
/// leaves the root seed, and `IDN-200` finds that store.
const SET_MARK: &[u8] = b"table-set";

enum State<B: Backend> {
    Locked(B),
    Unlocked(Box<Open<B>>),
    /// A transition failed part way, and the backend is gone.
    Closed,
}

/// The client of one device.
pub struct Client<B: Backend, E: SecureElement> {
    element: E,
    header: WrapHeader,
    state: State<B>,
    events: VecDeque<Event>,
    outgoing: VecDeque<Outgoing>,
    files: FileQueues,
    groups: groups::GroupQueues,
    auto_lock: AutoLock,
    /// The scan of `IDN-162`, one table at each step.
    audit: Audit,
    /// The search index, which sits in memory alone (`IMP-176`).
    search: search::Search,
    /// The last clock of the platform tick, in seconds, or 0 before one.
    clock: u64,
    /// The records for the sync channels (Part 7 §7.5).
    sync_out: VecDeque<sync::SyncSend>,
    /// The records that a peer handed to this device, which the peer
    /// publishes, thus their send publishes nothing.
    synced_out: BTreeSet<MsgRef>,
    /// The blinded subject of each contact conversation (`DEV-292`).
    subjects: BTreeMap<ConversationId, [u8; 32]>,
    /// The time of the last typing record to each peer (`WIR-285`).
    typing_sent: BTreeMap<ConversationId, u64>,
    /// The conversations whose queue a relay named full (Part 14 §14.9.2).
    full_queues: BTreeSet<ConversationId>,
    /// Each record that a full queue refused, with its conversation and the
    /// time of the refusal, in seconds.
    held_sends: BTreeMap<MsgRef, (ConversationId, u64)>,
    /// The sends of each record that a full queue refused, and the time of
    /// the first refusal, in seconds. The two are the bounds of its ARQ
    /// (`NET-219`, `NET-220`).
    limit_sends: BTreeMap<MsgRef, (u32, u64)>,
    /// The records whose wait after a `LIMIT` ended in this run. Each one
    /// goes in a slot of the cover clock (`NET-071`).
    slot_sends: BTreeSet<MsgRef>,
    /// The queues whose bind is on its way, each with whether a
    /// registration of its handle overtook it (`NTF-125`).
    binding: BTreeMap<[u8; 32], bool>,
    /// The time of the last request for the rotations that a revocation
    /// owes, in seconds, or 0 before one (Part 7 §7.7 step 2c).
    rotation_asked: u64,
    /// The contacts whose rotation of the last revocation this run asked
    /// for with its new guard (`NET-357`). A rotation of another contact
    /// ends nothing that the revocation owes.
    rotation_guarded: BTreeSet<ConversationId>,
    /// The head epoch up to which this run sent the kept roster epochs on
    /// each sync channel (`DEV-229`). A channel takes them once for one
    /// head, thus a copy of an epoch that comes again starts no echo.
    roster_chain_sent: BTreeMap<ConversationId, u64>,
    /// The conversations whose held records wait for the commit of the
    /// sync engine, while a batch of sync bodies applies. None at each
    /// other time. A replay publishes through the stored engine, and the
    /// batch holds a copy that it stores after. A replay before that store
    /// would give one counter to two bodies.
    replays_wait: Option<Vec<([u8; 32], ConversationId)>>,
    /// The conversations that a removal erased, until the bridge of the
    /// run drops them (`DEV-340`).
    erased: Vec<ConversationId>,
    /// The first fault of a step after a commit, which the commit did not
    /// give (`IMP-132`). [`Client::take_commit_fault`] reads it.
    commit_fault: Option<Error>,
}

/// One record for the commit path: of a contact, or of the sync channel.
struct Record {
    conversation: ConversationId,
    app: Vec<u8>,
    /// Whether the user wrote the record, on another device of the set.
    from_user: bool,
    /// Whether the record came on a sync channel (`DEV-268`).
    synced: bool,
    /// The `expires_in` of a sync copy, or zero (`DEV-244`).
    expires_in: u32,
}

/// Whether the sync inbox keeps its records after `error` (`DEV-013`). A
/// fault of the storage, or a lock, ends with a later run. Another fault
/// would come again at each start, and each start would apply the group
/// edits and votes of the inbox again.
fn keeps_sync_inbox(error: Error) -> bool {
    matches!(error, Error::Storage | Error::Locked)
}

/// A secret of 32 bytes from a stored row. The bytes go straight into the
/// secret, because a plain array on the stack gets no wipe.
pub(crate) fn secret_of(bytes: &[u8]) -> Result<Secret<32>, Error> {
    if bytes.len() != 32 {
        return Err(Error::Integrity);
    }

    let mut secret = Secret::<32>::zeroed();
    secret.expose_mut().copy_from_slice(bytes);
    Ok(secret)
}

fn passphrase_bytes(code_units: &[u16]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(code_units.len().saturating_mul(3)));
    for decoded in char::decode_utf16(code_units.iter().copied()) {
        let character = decoded.map_err(|_| Error::Malformed)?;
        let mut utf8 = [0u8; 4];
        bytes.extend_from_slice(character.encode_utf8(&mut utf8).as_bytes());
    }

    Ok(bytes)
}

/// What the derivation of an unlock key reads of a client.
#[derive(Debug, Clone, Copy)]
pub struct UnlockParams {
    header: WrapHeader,
}

/// The key of an unlock, with the header that it opens. The key wipes at
/// the drop.
pub struct UnlockKey {
    store_key: Secret<32>,
    header: WrapHeader,
}

impl core::fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnlockKey(..)")
    }
}

/// Derives the key of an unlock from the passphrase. This is the slow step
/// of an unlock, and it reads no client, thus a caller holds no lock of
/// the client across it. A wrong passphrase and another secure element
/// give `WrongPassphrase`.
pub fn derive_unlock<E: SecureElement>(
    params: &UnlockParams,
    passphrase: &[u16],
    element: &E,
) -> Result<UnlockKey, Error> {
    let store_key = params
        .header
        .unwrap(&passphrase_bytes(passphrase)?, element)
        .map_err(|_| Error::WrongPassphrase)?;

    Ok(UnlockKey {
        store_key,
        header: params.header,
    })
}

/// The row of a record that waits for the send path, before its first
/// send. The row of the message holds the record. After a send the row
/// also holds the count of the sends and the time of the first one
/// ([`outbox_sends`]).
fn outbox_row() -> Vec<u8> {
    vec![0, 0]
}

/// The row of a record that left `sends` times, the first time at `first`,
/// in seconds.
fn outbox_sent(sends: u32, first: u64) -> Vec<u8> {
    [&[0, 0][..], &sends.to_be_bytes(), &first.to_be_bytes()].concat()
}

/// The count of the sends of a waiting record and the time of the first
/// one, from its row. A row of a record that never left holds neither.
fn outbox_sends(row: &[u8]) -> (u32, u64) {
    let sends = row.get(2..6).and_then(|bytes| bytes.try_into().ok());
    let first = row.get(6..14).and_then(|bytes| bytes.try_into().ok());
    match (sends, first) {
        (Some(sends), Some(first)) => (u32::from_be_bytes(sends), u64::from_be_bytes(first)),
        _ => (0, 0),
    }
}

/// What a stored record of kind `0x05` is. A placeholder names its own
/// `msg_id`: it stands in the row of the message that a deletion took. A
/// request names another message: it is the record of this device that
/// waits for its relay, and no view shows it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tombstone {
    Placeholder,
    Request,
    /// A deletion of the whole conversation (`DEV-334`): the request of
    /// this device, or the trace of the request of the contact.
    Cleared,
}

fn tombstone_of(parsed: &AppMessage<'_>) -> Result<Option<Tombstone>, Error> {
    if parsed.kind != AppKind::Delete {
        return Ok(None);
    }

    let body = DeleteBody::parse(parsed.body)?;
    if body.scope == DeleteScope::Conversation {
        return Ok(Some(Tombstone::Cleared));
    }

    Ok(Some(if body.targets == [parsed.msg_id] {
        Tombstone::Placeholder
    } else {
        Tombstone::Request
    }))
}

/// An encoded deletion record.
fn deletion_record(msg_id: [u8; 16], sent_at: u64, target: [u8; 16]) -> Result<Vec<u8>, Error> {
    let body = DeleteBody {
        scope: DeleteScope::OtherParty,
        targets: vec![target],
    };
    let mut encoded = vec![0u8; body.len()];
    body.encode(&mut encoded)?;
    let record = AppMessage {
        kind: AppKind::Delete,
        msg_id,
        sent_at,
        body: &encoded,
    };
    let mut app = vec![0u8; record.len()];
    record.encode(&mut app)?;

    Ok(app)
}

/// The record with a new innermost text (`WIR-261`). A reply keeps its
/// target and each other field (`WIR-262`), and a record of another kind
/// takes no edit (`WIR-260`, `WIR-081`).
fn with_text(app: &[u8], text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    let body = match parsed.kind {
        AppKind::Text => Zeroizing::new(text.to_vec()),
        AppKind::Rich => {
            let rich = RichRecord::parse(parsed.body, Channel::Group)?;
            if rich.inner_kind != AppKind::Text {
                return Err(Error::Malformed);
            }

            let changed = RichRecord {
                inner_body: text,
                ..rich
            };
            let mut encoded = Zeroizing::new(vec![0u8; changed.len()]);
            changed.encode(Channel::Group, &mut encoded)?;
            encoded
        }
        _ => return Err(Error::Malformed),
    };
    let record = AppMessage {
        kind: parsed.kind,
        msg_id: parsed.msg_id,
        sent_at: parsed.sent_at,
        body: &body,
    };
    let mut changed = Zeroizing::new(vec![0u8; record.len()]);
    record.encode(&mut changed)?;

    Ok(changed)
}

/// A stored message with a new text, under the same header.
fn row_with_text(plain: &[u8], text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let prefix = plain.get(..MESSAGE_PREFIX).ok_or(Error::Integrity)?;
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    Ok(Zeroizing::new(
        [prefix, with_text(app, text)?.as_slice()].concat(),
    ))
}

/// The placeholder of a stored message: the same row with the same header,
/// and a record in the place of its content that names itself. DEV-100: the
/// content is overwritten, and the row is not hidden alone.
fn placeholder_of(plain: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let prefix = plain.get(..MESSAGE_PREFIX).ok_or(Error::Integrity)?;
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    let record = deletion_record(parsed.msg_id, parsed.sent_at, parsed.msg_id)?;
    Ok(Zeroizing::new([prefix, &record].concat()))
}

/// The text of a record: the body of a text, or the inner body of a rich
/// record around a text. Each other kind has no text.
fn text_of<'a>(parsed: &AppMessage<'a>) -> Result<&'a [u8], Error> {
    match parsed.kind {
        AppKind::Text => Ok(parsed.body),
        // A stored record passed the check of its channel at its arrival,
        // and the layout of a group is the wider one.
        AppKind::Rich => {
            let rich = RichRecord::parse(parsed.body, Channel::Group)?;
            if rich.inner_kind != AppKind::Text {
                return Err(Error::Malformed);
            }

            Ok(rich.inner_body)
        }
        _ => Err(Error::Malformed),
    }
}

/// The place of `reply_target` in an encoded record with a rich body, or
/// `None` for a record that answers no message. The field follows the
/// version byte of the rich record.
fn reply_field(app: &[u8]) -> Result<Option<core::ops::Range<usize>>, Error> {
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    if parsed.kind != AppKind::Rich {
        return Ok(None);
    }

    let rich = RichRecord::parse(parsed.body, Channel::Group)?;
    if rich.reply_target == [0; 16] {
        return Ok(None);
    }

    let body_at = app.len().saturating_sub(parsed.body.len());
    let at = body_at.saturating_add(1);

    Ok(Some(at..at.saturating_add(16)))
}

/// WIR-170: a stored record holds `reply_target` as the keyed reference, and
/// not as the raw `msg_id` of the wire.
fn keep_reply_as_reference(app: &mut [u8], key: &Secret<32>) -> Result<(), Error> {
    // WIR-272: the thread root of a group takes the stored form too.
    for field in [reply_field(app)?, thread_field(app)?]
        .into_iter()
        .flatten()
    {
        let raw: [u8; 16] = app
            .get(field.clone())
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let reference = msg_ref(key, &raw);
        app.get_mut(field)
            .ok_or(Error::Integrity)?
            .copy_from_slice(&reference);
    }

    Ok(())
}

/// The place of `thread_root` in an encoded record with a rich body, or
/// `None` for a record in no thread. The field follows `reply_target`.
fn thread_field(app: &[u8]) -> Result<Option<core::ops::Range<usize>>, Error> {
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    if parsed.kind != AppKind::Rich {
        return Ok(None);
    }

    let rich = RichRecord::parse(parsed.body, Channel::Group)?;
    if rich.thread_root == [0; 16] {
        return Ok(None);
    }

    let body_at = app.len().saturating_sub(parsed.body.len());
    let at = body_at.saturating_add(17);

    Ok(Some(at..at.saturating_add(16)))
}

/// The held receipts of one peer and one kind: the conversation, the hold,
/// and the row of each target.
type PeerHold = (ConversationId, ReceiptHold, Vec<(RowId, [u8; 16])>);

/// The reaction rows that the store holds for one conversation.
type StoredReactions = Vec<(RowId, Zeroizing<Vec<u8>>)>;

fn held_receipt(
    conversation: ConversationId,
    kind: AppKind,
    target: &[u8; 16],
    at: u64,
) -> Vec<u8> {
    [
        conversation.0.as_slice(),
        &[kind as u8],
        target,
        &at.to_be_bytes(),
    ]
    .concat()
}

/// The natural key of a held receipt. One target holds one receipt of each
/// kind.
fn held_receipt_key(conversation: ConversationId, kind: AppKind, target: &[u8; 16]) -> Vec<u8> {
    [conversation.0.as_slice(), &[kind as u8], target].concat()
}

/// Writes the delivery state of a stored message.
pub(super) fn write_delivery(plain: &mut [u8], delivery: Delivery) -> Result<(), Error> {
    *plain.get_mut(ROW_DELIVERY).ok_or(Error::Integrity)? = delivery as u8;
    Ok(())
}

fn stored_message(
    direction: u8,
    delivery: Delivery,
    conversation: ConversationId,
    stored_at: StoredAt,
    app: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(MESSAGE_PREFIX.saturating_add(app.len())));
    plain.push(direction);
    plain.push(delivery as u8);
    plain.extend_from_slice(&conversation.0);
    plain.extend_from_slice(&stored_at.order_ms.to_be_bytes());
    plain.extend_from_slice(&stored_at.clock_ms.to_be_bytes());
    plain.extend_from_slice(app);
    plain
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// Makes the store of a new device: a root seed from `rng`, `K_store`
    /// from it, and the wrap under the passphrase. The platform keeps
    /// [`Client::header`] beside the database. The client starts unlocked.
    pub fn create<R: CryptoRng + ?Sized>(
        backend: B,
        element: E,
        passphrase: &[u16],
        cost: Cost,
        now: u64,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let mut seed = Secret::<32>::zeroed();
        rng.fill_bytes(seed.expose_mut());
        Self::create_with_seed(backend, element, passphrase, cost, now, seed, rng)
    }

    /// Makes the store of a device under a root seed that a restore of
    /// Part 4 §4.7.2 gave: `K_store` comes from it, thus each row of the
    /// backup takes its place again.
    pub fn create_with_seed<R: CryptoRng + ?Sized>(
        backend: B,
        element: E,
        passphrase: &[u16],
        cost: Cost,
        now: u64,
        seed: Secret<32>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);

        let root = RootIdentity::new(secret_of(seed.expose())?);
        let store_key = root.storage_key();
        let header = WrapHeader::wrap(
            &store_key,
            &passphrase_bytes(passphrase)?,
            cost,
            salt,
            nonce,
            &element,
        )?;

        let mut store = Store::unlock(backend, store_key)?;
        let row = store.row_id(TableId::LOCAL_IDENTITY, ROOT_KEY);
        let mark = store.row_id(TableId::LOCAL_IDENTITY, SET_MARK);
        let repaired = store.row_id(SETTINGS, notify::PUSH_REPAIRED_SETTING);
        let mut batch = store.begin();
        batch.put(TableId::LOCAL_IDENTITY, row, None, seed.expose(), rng)?;
        batch.put(TableId::LOCAL_IDENTITY, mark, None, &[1], rng)?;

        // A store of this build holds no push path of an earlier build.
        // Without the mark, the repair at its first unlock would drop each
        // binding of its first run.
        batch.put(SETTINGS, repaired, None, &[1], rng)?;
        batch.commit()?;

        let mut client = Client {
            element,
            header,
            state: State::Unlocked(Box::new(Open {
                stamp: Stamp::default(),
                store,
                device_set_key: root.device_set_key(),
                set_marked: true,
            })),
            events: VecDeque::new(),
            outgoing: VecDeque::new(),
            sync_out: VecDeque::new(),
            synced_out: BTreeSet::new(),
            subjects: BTreeMap::new(),
            typing_sent: BTreeMap::new(),
            full_queues: BTreeSet::new(),
            held_sends: BTreeMap::new(),
            limit_sends: BTreeMap::new(),
            slot_sends: BTreeSet::new(),
            binding: BTreeMap::new(),
            rotation_asked: 0,
            rotation_guarded: BTreeSet::new(),
            roster_chain_sent: BTreeMap::new(),
            replays_wait: None,
            erased: Vec::new(),
            commit_fault: None,
            files: FileQueues::default(),
            groups: groups::GroupQueues::default(),
            auto_lock: AutoLock::new(now),
            audit: Audit::default(),
            search: search::Search::default(),
            clock: 0,
        };

        // IDN-070: the recovery code comes at the first launch.
        client.recovery_code(rng)?;

        Ok(client)
    }

    /// Opens the store of a device that exists, in the locked state.
    pub fn open(backend: B, element: E, header: WrapHeader, now: u64) -> Self {
        Client {
            element,
            header,
            state: State::Locked(backend),
            events: VecDeque::new(),
            outgoing: VecDeque::new(),
            sync_out: VecDeque::new(),
            synced_out: BTreeSet::new(),
            subjects: BTreeMap::new(),
            typing_sent: BTreeMap::new(),
            full_queues: BTreeSet::new(),
            held_sends: BTreeMap::new(),
            limit_sends: BTreeMap::new(),
            slot_sends: BTreeSet::new(),
            binding: BTreeMap::new(),
            rotation_asked: 0,
            rotation_guarded: BTreeSet::new(),
            roster_chain_sent: BTreeMap::new(),
            replays_wait: None,
            erased: Vec::new(),
            commit_fault: None,
            files: FileQueues::default(),
            groups: groups::GroupQueues::default(),
            auto_lock: AutoLock::new(now),
            audit: Audit::default(),
            search: search::Search::default(),
            clock: 0,
        }
    }

    /// The header that opens the store again.
    pub fn header(&self) -> &WrapHeader {
        &self.header
    }

    /// Whether the client holds `K_store`.
    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, State::Unlocked(_))
    }

    /// Unlocks with the passphrase of a `CharArray`, which the caller
    /// overwrites after this call. A wrong passphrase leaves the client
    /// locked. A table whose MAC does not match gives an
    /// [`Event::IntegrityFault`], and the client does not continue
    /// silently (`IDN-039`, `IDN-040`).
    ///
    /// The result is success only when the client is unlocked after the
    /// call (`IMP-188`). An open client checks the passphrase too.
    pub fn unlock(&mut self, passphrase: &[u16], now: u64) -> Result<(), Error> {
        let key = derive_unlock(&self.unlock_params()?, passphrase, &self.element)?;
        self.unlock_with_key(key, now)
    }

    /// What [`derive_unlock`] needs of this client. The call is cheap, thus
    /// a caller makes it under its lock and derives the key outside it. A
    /// closed client gives `Closed` before the slow step.
    pub fn unlock_params(&self) -> Result<UnlockParams, Error> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }

        Ok(UnlockParams {
            header: self.header,
        })
    }

    /// Unlocks with the key of [`derive_unlock`], as [`Client::unlock`]
    /// does with the passphrase. A header that changed after
    /// [`Client::unlock_params`] gives `Busy` and leaves the state: the key
    /// is of the earlier header, and the caller derives it again.
    pub fn unlock_with_key(&mut self, key: UnlockKey, now: u64) -> Result<(), Error> {
        if key.header != self.header {
            return Err(Error::Busy);
        }

        let UnlockKey { store_key, .. } = key;
        match self.state {
            State::Locked(_) => {}
            State::Unlocked(_) => {
                self.drop_stale_lock();
                self.auto_lock.touch(now);
                return Ok(());
            }
            State::Closed => return Err(Error::Closed),
        }
        let State::Locked(backend) = core::mem::replace(&mut self.state, State::Closed) else {
            return Err(Error::Closed);
        };

        let store = match Store::unlock(backend, store_key) {
            Ok(store) => store,
            Err(_) => {
                self.events.push_back(Event::IntegrityFault);
                return Err(Error::Integrity);
            }
        };

        // IDN-039, IDN-040: a row of the identity that does not read after
        // the store opened is a fault of the file, and the user learns it.
        let read = (|| -> Result<(bool, Secret<32>, u64), Error> {
            // IDN-193: a store that wrote the MAC of its set of tables and
            // holds none lost a table to a party with the file.
            let mark = store.row_id(TableId::LOCAL_IDENTITY, SET_MARK);
            let set_marked = store.get(TableId::LOCAL_IDENTITY, &mark)?.is_some();
            if set_marked && !store.indexed() {
                return Err(Error::Integrity);
            }

            // IDN-200: the commit of the root seed wrote a table MAC, thus
            // a store with no table MAC lost each one, and its mark too.
            if store.table_ids().is_empty() {
                return Err(Error::Integrity);
            }

            let row = store.row_id(TableId::LOCAL_IDENTITY, ROOT_KEY);
            let seed = Zeroizing::new(
                store
                    .get(TableId::LOCAL_IDENTITY, &row)?
                    .ok_or(Error::Integrity)?,
            );
            let seed = secret_of(&seed)?;
            let floor_row = store.row_id(SETTINGS, STAMP_FLOOR);
            let floor = store
                .get(SETTINGS, &floor_row)?
                .and_then(|bytes| bytes.as_slice().try_into().ok())
                .map_or(0, u64::from_be_bytes);
            Ok((set_marked, seed, floor))
        })();
        let (set_marked, seed, floor) = match read {
            Ok(read) => read,
            Err(_) => {
                self.events.push_back(Event::IntegrityFault);
                return Err(Error::Integrity);
            }
        };
        let root = RootIdentity::new(seed);
        self.state = State::Unlocked(Box::new(Open {
            store,
            device_set_key: root.device_set_key(),
            stamp: Stamp {
                last: floor,
                kept: floor,
            },
            set_marked,
        }));

        // IMP-188: a step below that fails leaves no key in RAM, thus the
        // platform, which shows the lock view at the fault, shows no open
        // store under it.
        if let Err(error) = self.resume_queues() {
            self.drop_key();
            return Err(error);
        }

        self.drop_stale_lock();
        self.auto_lock.touch(now);

        Ok(())
    }

    /// The steps of an unlock after the store opened: each record that
    /// waited for the send path at the lock waits again, the auto-lock
    /// takes its setting, and each other setting that the platform shows
    /// with the open store reads.
    ///
    /// The passphrase and the table MACs passed, thus a row that does not
    /// read here is a fault of that row. It stops no step and no unlock,
    /// and the user learns of it one time (`IDN-039`, `IMP-188`). An unlock
    /// that failed for it would fail at each try, and the store would not
    /// open again. Only a fault of the storage gives an error.
    fn resume_queues(&mut self) -> Result<(), Error> {
        let waiting = row_fault(self.requeue_rows())?.unwrap_or(false);
        let transfers = row_fault(self.requeue_transfer_rows())?.unwrap_or(false);
        let setting = row_fault(self.auto_lock_setting())?;
        self.apply_auto_lock(setting.unwrap_or(AUTO_LOCK_DEFAULT));
        let shown = self.shown_settings_read()?;
        if !waiting || !transfers || setting.is_none() || !shown {
            self.events.push_back(Event::IntegrityFault);
        }

        Ok(())
    }

    /// Whether each setting that the platform reads with the open store,
    /// other than the auto-lock, reads. A read of one that does not read
    /// gives the value of no row (`IMP-188`).
    fn shown_settings_read(&self) -> Result<bool, Error> {
        let limit = row_fault(self.auto_download_setting())?;
        let unmetered = row_fault(self.unmetered_setting())?;
        let owns = row_fault(self.owns_channels())?;
        let backup = row_fault(self.last_backup_at())?;

        Ok(limit.is_some() && unmetered.is_some() && owns.is_some() && backup.is_some())
    }

    /// Drops each lock event that waits. The client is open, thus such an
    /// event would show the lock view over an open store (`IMP-188`).
    fn drop_stale_lock(&mut self) {
        self.events.retain(|event| *event != Event::Locked);
    }

    /// Moves a store of an earlier build to the current form of its records
    /// (`IMP-130`). The move runs at the unlock and before the first write
    /// of the run. A store of the current form changes nothing.
    ///
    /// A pass that finds a table that does not match its MAC, or a row that
    /// does not read, met a fault of the file. It gives an
    /// [`Event::IntegrityFault`] (`IDN-039`) before a view reads a row. A
    /// party that puts the MACs of the earlier form back shows here. A pass
    /// that the storage ends, as a full disk does, is no such fault and
    /// gives no such event. The call gives [`Error::Storage`], and each
    /// write of this run fails with it and runs no second pass. The next
    /// unlock runs the pass again.
    pub fn migrate_store<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        match self.open_mut()?.store.migrate(rng) {
            Ok(true) => Ok(()),
            Err(umbra_core::Error::Storage) => Err(Error::Storage),
            Ok(false) | Err(_) => {
                self.events.push_back(Event::IntegrityFault);
                Err(Error::Integrity)
            }
        }
    }

    /// Whether a move of the store in this run found a table that did not
    /// match its MAC (`IDN-039`). The pass of the first write has no caller
    /// that takes its result, thus the platform reads the sign here and
    /// shows the fault. A locked client gives `Locked`.
    pub fn migration_was_unsound(&self) -> Result<bool, Error> {
        Ok(self.open_ref()?.store.migration_was_unsound())
    }

    /// Writes the floor of the insertion stamp when it moved, thus a later
    /// run starts above each stamp of this one.
    pub fn keep_stamp<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let open = self.open_mut()?;
        if open.stamp.last == open.stamp.kept && open.set_marked {
            return Ok(());
        }

        let row = open.store.row_id(SETTINGS, STAMP_FLOOR);
        let mark = open.store.row_id(TableId::LOCAL_IDENTITY, SET_MARK);
        let last = open.stamp.last;
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &last.to_be_bytes(), rng)?;

        // IDN-193: the commit writes the MAC of the set of tables, and the
        // mark says so from now on.
        if !open.set_marked {
            batch.put(TableId::LOCAL_IDENTITY, mark, None, &[1], rng)?;
        }

        batch.commit()?;
        open.stamp.kept = last;
        open.set_marked = true;

        Ok(())
    }

    /// Locks the client: `K_store` leaves RAM, and each record that waits
    /// for the send path stays in the store.
    pub fn lock(&mut self) {
        // The floor of the insertion stamp survives the lock. A build with
        // no runtime has no entropy source here, and the tick of its
        // caller keeps the floor.
        #[cfg(feature = "runtime")]
        let _ = self.keep_stamp(&mut crate::runtime::OsRng);

        // ATT-204: the chunks of each upload that runs go to the store while
        // it is open, and their task sends nothing more. drop_key gives the
        // file queues a new list for the run after the unlock.
        #[cfg(feature = "runtime")]
        if self.is_unlocked() {
            self.keep_open_uploads(&mut crate::runtime::OsRng);
        }

        if self.drop_key() {
            self.events.push_back(Event::Locked);
        }
    }

    /// The lock with no event: `K_store` and each queue leave RAM. The
    /// result says whether the client was unlocked. A locked client keeps
    /// its backend.
    fn drop_key(&mut self) -> bool {
        if !self.is_unlocked() {
            return false;
        }
        let State::Unlocked(open) = core::mem::replace(&mut self.state, State::Closed) else {
            return false;
        };
        self.state = State::Locked(open.store.lock());

        // IMP-126, IMP-127: each queue in RAM leaves with the key, and its
        // plaintext is wiped. The store holds each record again at the
        // unlock: the send queue in its rows, and a sync record in its
        // retained body, which the next run sends again. A sync
        // acknowledgment or a catch-up descriptor that waited goes at the
        // next record of its peer. The marks of the records that a peer
        // handed hold no text, and they stay.
        for outgoing in &mut self.outgoing {
            outgoing.app.zeroize();
        }
        for send in &mut self.sync_out {
            send.app.zeroize();
        }

        self.outgoing.clear();
        self.sync_out.clear();
        self.subjects.clear();
        self.typing_sent.clear();
        self.held_sends.clear();
        self.limit_sends.clear();
        self.slot_sends.clear();
        self.roster_chain_sent.clear();
        self.replays_wait = None;
        self.erased.clear();

        // A file job holds the file in the clear, and a group job an owner
        // credential, thus both leave the memory with the key. The store
        // brings them back at the unlock.
        self.files = FileQueues::default();
        self.groups = groups::GroupQueues::default();

        // IMP-177: the search index leaves the memory with the key.
        self.search = search::Search::default();

        true
    }

    /// The clock of the platform. An idle client locks itself.
    pub fn tick(&mut self, now: u64) {
        self.clock = now;
        if self.is_unlocked() && self.auto_lock.due(now) {
            self.lock();
        }
    }

    /// The user acted at `now`.
    pub fn touch(&mut self, now: u64) {
        self.auto_lock.touch(now);
    }

    fn open_mut(&mut self) -> Result<&mut Open<B>, Error> {
        match &mut self.state {
            State::Unlocked(open) => Ok(open),
            State::Locked(_) => Err(Error::Locked),
            State::Closed => Err(Error::Closed),
        }
    }

    fn open_ref(&self) -> Result<&Open<B>, Error> {
        match &self.state {
            State::Unlocked(open) => Ok(open),
            State::Locked(_) => Err(Error::Locked),
            State::Closed => Err(Error::Closed),
        }
    }

    /// Commits what one call of the client node gave, in one batch
    /// (`IMP-132`): each change of the node state, and each record that the
    /// node opened. The runtime acknowledges the records to the relay after
    /// this call (`WIR-115`), and it writes no capsule of the call before
    /// it. A record that the store holds gives no second event.
    pub fn commit_network<R: CryptoRng + ?Sized>(
        &mut self,
        changes: &[StateChange],
        received: &[(ContactId, Vec<u8>)],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let received: Vec<(ContactId, &[u8])> = received
            .iter()
            .map(|(contact, app)| (*contact, app.as_slice()))
            .collect();
        self.commit_received(changes, &received, now_ms, rng)
    }

    /// [`Client::commit_network`] over records that the caller borrows,
    /// thus the runtime keeps no second list of the plaintext. The commit
    /// copies each record that it takes one time, into a [`Record`].
    ///
    /// The call gives Ok when the batch is in the store, also when a step
    /// after the commit failed (`IMP-132`). [`Client::take_commit_fault`]
    /// gives such a fault.
    pub fn commit_received<R: CryptoRng + ?Sized>(
        &mut self,
        changes: &[StateChange],
        received: &[(ContactId, &[u8])],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut records = Vec::with_capacity(received.len());
        for (contact, app) in received {
            let conversation = self.conversation_for(&contact.0)?;

            // A channel that a revocation ended takes nothing (Part 7 §7.7).
            if self.is_ended_channel(conversation)? {
                continue;
            }

            // DEV-257: a channel that waits for the notice of its revocation
            // sends that notice, and it takes no record.
            if self.is_leaving_channel(conversation)? {
                continue;
            }

            records.push(Record {
                conversation,
                app: app.to_vec(),
                from_user: false,
                synced: false,
                expires_in: 0,
            });
        }

        let mut kept: Vec<&StateChange> = Vec::with_capacity(changes.len());
        for change in changes {
            if let StateChange::Contact { contact, .. } = change {
                if self.is_ended_channel(self.conversation_for(&contact.0)?)? {
                    continue;
                }
            }

            kept.push(change);
        }

        // DEV-319: a channel whose peer moved to a new queue, that a
        // renewal made again, or that took a new renewal guard, goes to the
        // other devices of the set. The bridge publishes the channel of a
        // new contact.
        let mut moved: Vec<ConversationId> = Vec::new();
        let mut asked: Vec<ConversationId> = Vec::new();
        for change in &kept {
            let StateChange::Contact { contact, state } = change else {
                continue;
            };

            let conversation = self.conversation_for(&contact.0)?;
            let held = self
                .open_ref()?
                .store
                .get(TableId::CONTACT, &conversation.0)?
                .map(Zeroizing::new);
            let before = held
                .as_ref()
                .and_then(|plain| plain.get(QUEUE_ID_LEN..))
                .and_then(Self::channel_end_of);
            if before.is_some() && before != Self::channel_end_of(state) {
                moved.push(conversation);
            }

            // NET-355: a bundle of the contact waits for the user, or it
            // waits no more.
            let waited = held
                .as_ref()
                .and_then(|plain| plain.get(QUEUE_ID_LEN..))
                .is_some_and(Self::asks_renewal);
            if waited != Self::asks_renewal(state) {
                asked.push(conversation);
            }
        }

        self.commit_records(&kept, &records, now_ms, rng)?;
        for conversation in moved {
            // The batch is in the store, and an item that did not go ends
            // no run.
            let _ = self.publish_channel_entry(conversation, rng);
        }
        for conversation in asked {
            self.events.push_back(Event::RenewalAsk { conversation });
        }

        // IMP-132: the batch is in the store, thus a fault below fails no
        // commit. A failed commit sends no ACK, and the relay would give
        // each record of the batch again.
        let mut fault = None;

        // DEV-290: an invitation that left the node waits for no retirement.
        let ended: Vec<[u8; 32]> = changes
            .iter()
            .filter_map(|change| match change {
                StateChange::InvitationEnded { queue } => Some(*queue),
                _ => None,
            })
            .collect();
        if !ended.is_empty() {
            fault = self.forget_device_invitations(&ended, rng).err();
        }

        // Part 3 §3.2.6: each record here opened under the ratchet of its
        // contact. Thus it is a sign of the peer, and the silence of its
        // channel ends.
        let mut heard: Vec<ConversationId> = Vec::new();
        for record in &records {
            if !heard.contains(&record.conversation) {
                heard.push(record.conversation);
                if let Err(error) = self.peer_heard(record.conversation) {
                    fault.get_or_insert(error);
                }
            }
        }

        self.defer_fault(fault);
        Ok(())
    }

    /// Keeps the first fault of a step after a commit. The batch is in the
    /// store, thus the commit gives no error for it (`IMP-132`). A fault of
    /// the file also tells the user (`IDN-039`), one time while the event
    /// waits.
    fn defer_fault(&mut self, fault: Option<Error>) {
        let Some(fault) = fault else {
            return;
        };

        if fault == Error::Integrity {
            self.note_integrity_fault();
        }
        self.commit_fault.get_or_insert(fault);
    }

    /// Tells the user of a fault of the file (`IDN-039`). An event that
    /// waits already tells it, thus a fault that comes again makes no flood.
    pub(super) fn note_integrity_fault(&mut self) {
        if !self.events.contains(&Event::IntegrityFault) {
            self.events.push_back(Event::IntegrityFault);
        }
    }

    /// The first fault of a step after a commit since the last call, or
    /// none. The commit of that step gave Ok, because its batch is in the
    /// store (`IMP-132`).
    pub fn take_commit_fault(&mut self) -> Option<Error> {
        self.commit_fault.take()
    }

    /// Publishes each record copy that waits for the other devices of the
    /// set, and drops its row (`DEV-293`). A copy that a crash left goes
    /// with the next commit.
    fn publish_pending<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let pending = self.open_ref()?.store.list(PUBLISH_PENDING, None)?;
        if pending.is_empty() {
            return Ok(());
        }

        let mut done = Vec::new();

        // DEV-031 to DEV-035: the copies go in the order in which this
        // device took their records. The order of the store is the order of
        // a keyed hash, thus each row holds its place.
        let mut ordered = Vec::with_capacity(pending.len());
        for (row, plain) in pending {
            let plain = Zeroizing::new(plain);
            match pending_copy(&plain) {
                Some((order, conversation, app)) => {
                    ordered.push((order, row, conversation, Zeroizing::new(app.to_vec())));
                }
                // A row that holds no record goes.
                None => done.push(row),
            }
        }

        ordered.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        for (_, row, conversation, app) in ordered {
            match self.publish_sync(conversation, &app, false, None, now, rng) {
                // A copy that no later try can publish goes.
                Ok(()) | Err(Error::Malformed | Error::TooLong | Error::NotFound) => done.push(row),
                // A copy that does not go stays for the next commit, and
                // each copy after it too, thus no later record overtakes it.
                Err(_) => break,
            }
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in done {
            batch.delete(PUBLISH_PENDING, row);
        }

        Ok(batch.commit()?)
    }

    /// The commit of [`Client::commit_network`], for the records of a
    /// contact and for the records that a sync channel gave (Part 7 §7.5).
    /// A synced record of the user takes the direction of this device, and
    /// the owner of the channels sends one that a peer handed to it
    /// (`DEV-047`, `DEV-048`).
    fn commit_records<R: CryptoRng + ?Sized>(
        &mut self,
        changes: &[&StateChange],
        records: &[Record],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.commit_records_at(changes, records, &[], now_ms, rng)
    }

    /// [`Client::commit_records`], with the place of each record that a
    /// sync channel gave, in the order of `records`. A record with no place
    /// came on its own ratchet, or from a table that keeps none.
    ///
    /// An error says that the batch is not in the store. A fault of a step
    /// after the commit goes to [`Client::take_commit_fault`].
    fn commit_records_at<R: CryptoRng + ?Sized>(
        &mut self,
        changes: &[&StateChange],
        records: &[Record],
        places: &[Option<SyncPlace>],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let fault = self.commit_batch(changes, records, places, &[], now_ms, rng)?;
        self.defer_fault(fault);

        Ok(())
    }

    /// [`Client::commit_records`] for records that a table of this device
    /// held. The rows in `held` leave in the commit of the records. With a
    /// second commit, a stop between the two would store each record again
    /// at the next run.
    fn commit_held_records<R: CryptoRng + ?Sized>(
        &mut self,
        records: &[Record],
        held: &[(TableId, RowId)],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let fault = self.commit_batch(&[], records, &[], held, now_ms, rng)?;
        self.defer_fault(fault);

        Ok(())
    }

    /// The work of [`Client::commit_records_at`]. The outer error says that
    /// the batch is not in the store. The inner value is the first fault of
    /// a step after the commit.
    fn commit_batch<R: CryptoRng + ?Sized>(
        &mut self,
        changes: &[&StateChange],
        records: &[Record],
        places: &[Option<SyncPlace>],
        replayed: &[(TableId, RowId)],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Option<Error>, Error> {
        let (context, timers) = self.batch_context(records, now_ms)?;
        let open = self.open_mut()?;

        let mut plan = BatchPlan {
            timers,
            ..BatchPlan::default()
        };
        plan_changes(open, &mut plan.planned, changes);
        for (index, record) in records.iter().enumerate() {
            let place = places.get(index).copied().flatten();
            plan_record(open, &context, &mut plan, record, place)?;
        }

        // A clear of a conversation keeps the messages that this batch
        // stored after it. A receipt below stores no message, thus its
        // writes are not in that range.
        let read_from = plan.planned.len();
        plan_reads(open, &mut plan)?;

        let copies = pending_copies(open, &plan.to_publish, now_ms)?;
        write_batch(open, &plan, replayed, &copies, rng)?;
        self.events.extend(core::mem::take(&mut plan.events));

        Ok(self.after_batch(plan, read_from, now_ms, rng))
    }

    /// Reads what the plan of a batch needs before the plan borrows the
    /// store. The second value is the timer of each conversation of the
    /// records.
    fn batch_context(
        &self,
        records: &[Record],
        now_ms: u64,
    ) -> Result<(BatchContext, BTreeMap<ConversationId, u32>), Error> {
        let owns = self.owns_channels()?;
        let device_peers = self.device_peers()?;
        let mut sends_delivery = Vec::new();
        for record in records.iter().filter(|record| !record.synced) {
            if self.receipt_settings(record.conversation)?.delivery {
                sends_delivery.push(record.conversation);
            }
        }

        let mut blocked = Vec::new();

        // The timer of each conversation, which a timer record of this
        // batch moves for each record after it (`DEV-203`).
        let mut timers: BTreeMap<ConversationId, u32> = BTreeMap::new();
        for record in records {
            if !blocked.contains(&record.conversation) && self.is_blocked(record.conversation)? {
                blocked.push(record.conversation);
            }
            if let std::collections::btree_map::Entry::Vacant(slot) =
                timers.entry(record.conversation)
            {
                slot.insert(self.timer_seconds(record.conversation)?);
            }
        }

        // IMP-167, IMP-168: a file above this size waits for a tap.
        let limit = self.download_limit_now()?;

        let context = BatchContext {
            owns,
            device_peers,
            sends_delivery,
            blocked,
            limit,
            now_ms,
        };

        Ok((context, timers))
    }

    /// Runs each step that follows the commit of a batch, and gives the
    /// first fault of a step.
    fn after_batch<R: CryptoRng + ?Sized>(
        &mut self,
        plan: BatchPlan<'_>,
        read_from: usize,
        now_ms: u64,
        rng: &mut R,
    ) -> Option<Error> {
        let BatchPlan {
            planned,
            sync_bodies,
            digests,
            handoffs,
            wanted,
            control,
            key_requests,
            votes,
            key_changes,
            shares,
            intros,
            supplies,
            delivered,
            clears,
            erased,
            ..
        } = plan;

        // IMP-132: the batch is in the store, and the relay gives no record
        // of it again. Thus each step below runs to its end. A record that
        // one step does not take is one drop, and a fault of the store in
        // one step stops no other step. The first such fault is the inner
        // value, and it fails no commit.
        let mut fault: Option<Error> = None;
        let mut settle = |result: Result<(), Error>| match result {
            Ok(()) | Err(Error::Malformed | Error::TooLong | Error::NotFound | Error::Busy) => {}
            Err(error) => {
                fault.get_or_insert(error);
            }
        };
        if !erased.is_empty() {
            self.search.forget(&erased);
            self.outgoing
                .retain(|waiting| !erased.contains(&waiting.message));
            self.files
                .uploads
                .retain(|job| !erased.contains(&job.message));
            settle(self.drop_sync_sent_of(&erased));
        }

        settle(self.publish_pending(now_ms / 1_000, rng));

        // DEV-304: each other device of the set holds a copy of the message.
        for (row, delivery) in delivered {
            settle(self.publish_delivery(&row, delivery, rng));
        }

        self.files.downloads.extend(wanted);
        for outgoing in handoffs {
            self.synced_out.insert(outgoing.message);
            self.outgoing.push_back(outgoing);
        }
        for (conversation, app, bound, before) in clears {
            // A message that this batch stored after the request stays.
            let later: Vec<RowId> = planned
                .get(before..read_from)
                .unwrap_or(&[])
                .iter()
                .filter_map(|write| match write {
                    Planned::Put(table, row, Some(owner), _)
                        if *table == TableId::MESSAGE && *owner == conversation.0 =>
                    {
                        Some(*row)
                    }
                    _ => None,
                })
                .collect();
            settle(self.take_clear(conversation, app, bound, &later, now_ms, rng));
        }
        for (conversation, body) in control {
            settle(self.on_pairwise_control(conversation, body, now_ms, rng));
        }
        for (conversation, body) in key_requests {
            // WIR-455: a request of scope 0x01 names a record of this
            // device on this channel, and the others name a group.
            let is_session =
                KeyRequest::parse(body).is_ok_and(|request| request.scope == KeyScope::Session);
            settle(if is_session {
                self.on_session_key_request(conversation, body, now_ms, rng)
            } else {
                self.on_pairwise_key_request(conversation, body, now_ms, rng)
            });
        }
        for (conversation, body) in supplies {
            settle(self.on_key_supply(conversation, body, now_ms, rng));
        }
        for (conversation, body) in shares {
            settle(self.take_share(conversation, body, now_ms, rng));
        }
        for (conversation, body) in intros {
            settle(self.take_intro(conversation, body, now_ms, rng));
        }
        for (conversation, body) in key_changes {
            settle(self.take_key_change(conversation, body, now_ms, rng));
        }
        for (conversation, body, voter) in votes {
            settle(
                self.take_vote(conversation, body, voter, now_ms, now_ms / 1_000, rng)
                    .map(|_| ()),
            );
        }

        if !digests.is_empty() {
            settle(self.take_digests(&digests, now_ms / 1_000, rng));
        }
        if !sync_bodies.is_empty() {
            match self.take_sync_bodies(sync_bodies, now_ms / 1_000, rng) {
                Ok((synced, inbox)) => match self.store_synced(synced, now_ms, rng) {
                    // DEV-013: the store holds each record, thus the inbox
                    // lets go. A record that did not store stays in it.
                    Ok(()) => settle(self.drop_sync_inbox(&inbox)),
                    // A fault that the next run does not repair would keep
                    // each record in the inbox for good, and the inbox would
                    // grow at each batch.
                    Err(error) if !keeps_sync_inbox(error) => {
                        settle(Err(error));
                        settle(self.drop_sync_inbox(&inbox));
                    }
                    Err(error) => settle(Err(error)),
                },
                Err(error) => settle(Err(error)),
            }
        }

        fault
    }

    /// Stores the records that a sync channel gave, in the conversations
    /// they name (Part 7 §7.5).
    fn store_synced<R: CryptoRng + ?Sized>(
        &mut self,
        synced: Vec<sync::Synced>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // DEV-126: a deletion of the user on another device of the set. It
        // runs after the other records of the batch, thus it takes a target
        // that came in the same batch.
        let (synced, own) = own_delete::split_own_deletions(synced);

        // DEV-015: each synced message keeps its source and counter. A
        // record whose app does not parse keeps none.
        type Origin = (
            ConversationId,
            Option<[u8; 16]>,
            umbra_core::devset::DeviceId,
            u64,
        );
        let origins: Vec<Origin> = synced
            .iter()
            .map(|record| {
                let msg_id = AppMessage::parse(&record.app, Channel::Pairwise)
                    .ok()
                    .map(|parsed| parsed.msg_id);
                (
                    record.conversation,
                    msg_id,
                    record.origin.0,
                    record.origin.1,
                )
            })
            .collect();
        let (groups, synced): (Vec<_>, Vec<_>) =
            synced.into_iter().partition(|synced| synced.is_group);

        // A record that does not apply ends no batch. A fault of the store
        // is the result after each other step, thus the inbox keeps the
        // record for the next run.
        let mut fault = None;
        for record in groups {
            let applied = self
                .apply_synced_group(
                    record.conversation,
                    &record.app,
                    record.expires_in,
                    now_ms,
                    rng,
                )
                .and_then(|()| {
                    self.drop_deleted_group_record(record.conversation, &record.app, now_ms)
                });
            match applied {
                Ok(()) | Err(Error::Malformed | Error::TooLong | Error::NotFound) => {}
                Err(error) => {
                    fault.get_or_insert(error);
                }
            }
        }

        let places: Vec<Option<SyncPlace>> =
            synced.iter().map(|synced| Some(synced.origin)).collect();
        let records: Vec<Record> = synced
            .into_iter()
            .map(|synced| Record {
                conversation: synced.conversation,
                app: synced.app,
                from_user: synced.from_user,
                synced: true,
                expires_in: synced.expires_in,
            })
            .collect();
        if !records.is_empty() {
            if let Some(error) = self.commit_batch(&[], &records, &places, &[], now_ms, rng)? {
                fault.get_or_insert(error);
            }
        }

        for (conversation, msg_id, source, counter) in origins {
            let Some(msg_id) = msg_id else {
                continue;
            };

            let open = self.open_ref()?;
            let reference = msg_ref(&open.device_set_key, &msg_id);
            let natural = [conversation.0.as_slice(), &reference].concat();
            let row = open.store.row_id(TableId::MESSAGE, &natural);
            self.keep_sync_origin(row, &source, counter, rng)?;
        }

        self.take_own_deletions(own, now_ms, rng)?;
        fault.map_or(Ok(()), Err)
    }

    /// Stores each record that an earlier run took from a sync channel and
    /// did not store, at the start of a run (`DEV-013`). A record that does
    /// not store now goes, as it would have gone in its own run. A fault of
    /// the store keeps the inbox for the next run, because the relay gives
    /// no record of it again.
    pub fn replay_sync_inbox<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let (synced, rows) = self.sync_inbox()?;
        if rows.is_empty() {
            return Ok(());
        }

        match self.store_synced(synced, now_ms, rng) {
            Err(error) if keeps_sync_inbox(error) => Err(error),
            _ => self.drop_sync_inbox(&rows),
        }
    }

    /// The state of the client node from the earlier runs. The tables that
    /// hold ratchets and handshakes pass the scan of `IDN-195` first: a row
    /// that a party with the file put back from an earlier state would seal
    /// under a message key that the device used before. A difference gives
    /// an [`Event::IntegrityFault`], and no run starts.
    pub fn stored_network(&mut self) -> Result<StoredNetwork, Error> {
        let store = &self.open_ref()?.store;
        if [TableId::CONTACT, INVITATION]
            .iter()
            .any(|table| store.audit(*table).is_err())
        {
            self.events.push_back(Event::IntegrityFault);
            return Err(Error::Integrity);
        }
        let store = &self.open_ref()?.store;
        let state_of = |plain: Vec<u8>| -> Result<Zeroizing<Vec<u8>>, Error> {
            let plain = Zeroizing::new(plain);
            let state = plain.get(QUEUE_ID_LEN..).ok_or(Error::Integrity)?;
            Ok(Zeroizing::new(state.to_vec()))
        };
        let mut contacts = Vec::new();
        for (row, plain) in store.list(TableId::CONTACT, None)? {
            contacts.push((ConversationId(row), state_of(plain)?));
        }

        let mut invitations = Vec::new();
        for (_, plain) in store.list(INVITATION, None)? {
            invitations.push(state_of(plain)?);
        }

        let mut notify_queues = Vec::new();
        for (_, plain) in store.list(NOTIFY_STATE, None)? {
            notify_queues.push(state_of(plain)?);
        }

        // DEV-287: the snapshot of a link carries the rendezvous queues of
        // the device that owns the channels, and that device reads them. A
        // second reader would take a hello away from it.
        let mut rendezvous_queues = Vec::new();
        if self.owns_channels()? {
            for (_, plain) in store.list(discovery::RENDEZVOUS_STATE, None)? {
                rendezvous_queues.push(state_of(plain)?);
            }
        }

        Ok(StoredNetwork {
            contacts,
            invitations,
            notify_queues,
            rendezvous_queues,
        })
    }

    /// The conversations of the device: one for each contact, and one for
    /// each group of Part 11. The list needs no network. A sync channel of
    /// Part 7 `DEV-286` is no conversation.
    pub fn conversations(&self) -> Result<Vec<ConversationId>, Error> {
        let device_peers = self.device_peers()?;
        let store = &self.open_ref()?.store;
        let rows = store.list(TableId::CONTACT, None)?;
        let mut out: Vec<ConversationId> = rows
            .into_iter()
            .map(|(row, plain)| {
                drop(Zeroizing::new(plain));
                ConversationId(row)
            })
            .filter(|conversation| !device_peers.contains(conversation))
            .collect();
        out.extend(self.group_conversations()?);

        Ok(out)
    }

    /// Whether the store holds `conversation`: a contact or a group. A sync
    /// channel of Part 7 `DEV-286` is no conversation.
    fn holds_conversation(&self, conversation: ConversationId) -> Result<bool, Error> {
        if self.is_group(conversation)? {
            return Ok(true);
        }

        let store = &self.open_ref()?.store;
        let Some(plain) = store.get(TableId::CONTACT, &conversation.0)? else {
            return Ok(false);
        };
        drop(Zeroizing::new(plain));

        Ok(!self.device_peers()?.contains(&conversation))
    }

    /// The idle time of the auto-lock, in seconds. Zero means that the
    /// platform locks when the app leaves the screen. With no stored value
    /// the default of `IMP-119` holds.
    ///
    /// A value that does not read takes that default too. The platform
    /// reads this value before it shows an open store, and the unlock told
    /// the user of the fault already (`IMP-188`).
    pub fn auto_lock_seconds(&self) -> Result<u64, Error> {
        Ok(row_fault(self.auto_lock_setting())?.unwrap_or(AUTO_LOCK_DEFAULT))
    }

    /// The stored idle time of the auto-lock, or an error for a value that
    /// does not read.
    fn auto_lock_setting(&self) -> Result<u64, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, AUTO_LOCK_SETTING);
        let Some(plain) = store.get(SETTINGS, &row)? else {
            return Ok(AUTO_LOCK_DEFAULT);
        };

        let seconds: [u8; 8] = plain.as_slice().try_into().map_err(|_| Error::Integrity)?;

        Ok(u64::from_be_bytes(seconds))
    }

    /// Whether the screen block is on (`IMP-202`). It is on with no stored
    /// value, and on for a value that does not read (`IMP-203`, `IMP-188`).
    pub fn screen_block(&self) -> Result<bool, Error> {
        let stored = row_fault(self.screen_block_setting())?;

        Ok(stored.flatten() != Some(false))
    }

    /// The stored value of the screen block, if the store holds one.
    fn screen_block_setting(&self) -> Result<Option<bool>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, SCREEN_BLOCK_SETTING);
        let Some(plain) = store.get(SETTINGS, &row)? else {
            return Ok(None);
        };

        match plain.as_slice() {
            [0] => Ok(Some(false)),
            [1] => Ok(Some(true)),
            _ => Err(Error::Integrity),
        }
    }

    /// Turns the screen block of this device on or off (`IMP-204`).
    pub fn set_screen_block<R: CryptoRng + ?Sized>(
        &mut self,
        is_on: bool,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, SCREEN_BLOCK_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &[u8::from(is_on)], rng)?;
        Ok(batch.commit()?)
    }

    /// The largest padded size of a received file whose download starts at
    /// once (`IMP-167`). Zero turns the automatic download off, and
    /// `u64::MAX` downloads each file.
    ///
    /// A value that does not read takes the default, as the auto-lock
    /// does, and the unlock told the user of the fault (`IMP-188`).
    pub fn auto_download_limit(&self) -> Result<u64, Error> {
        Ok(row_fault(self.auto_download_setting())?.unwrap_or(AUTO_DOWNLOAD_DEFAULT))
    }

    /// The stored automatic download limit, or an error for a value that
    /// does not read.
    fn auto_download_setting(&self) -> Result<u64, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, AUTO_DOWNLOAD_SETTING);
        let Some(plain) = store.get(SETTINGS, &row)? else {
            return Ok(AUTO_DOWNLOAD_DEFAULT);
        };

        let bytes: [u8; 8] = plain.as_slice().try_into().map_err(|_| Error::Integrity)?;

        Ok(u64::from_be_bytes(bytes))
    }

    /// Whether the automatic download waits for a network with no cost by
    /// the byte (`IMP-168`). Off with no stored value, and off for a value
    /// that does not read (`IMP-188`).
    pub fn unmetered_only(&self) -> Result<bool, Error> {
        Ok(row_fault(self.unmetered_setting())?.unwrap_or(false))
    }

    fn unmetered_setting(&self) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, UNMETERED_ONLY_SETTING);
        Ok(store
            .get(SETTINGS, &row)?
            .is_some_and(|plain| plain.first() == Some(&1)))
    }

    /// Limits the automatic download to a network with no cost by the
    /// byte, or takes that limit away.
    pub fn set_unmetered_only<R: CryptoRng + ?Sized>(
        &mut self,
        is_on: bool,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, UNMETERED_ONLY_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &[u8::from(is_on)], rng)?;
        Ok(batch.commit()?)
    }

    /// Sets the automatic download limit of this device. It acts on each
    /// file that arrives after it, and on none that arrived before.
    pub fn set_auto_download_limit<R: CryptoRng + ?Sized>(
        &mut self,
        bytes: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, AUTO_DOWNLOAD_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &bytes.to_be_bytes(), rng)?;
        Ok(batch.commit()?)
    }

    /// The highest epoch of a directory root that this device verified, or
    /// zero before the first one.
    pub fn directory_epoch(&self) -> Result<u64, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, DIRECTORY_EPOCH_SETTING);
        let Some(plain) = store.get(SETTINGS, &row)? else {
            return Ok(0);
        };

        let epoch: [u8; 8] = plain.as_slice().try_into().map_err(|_| Error::Integrity)?;

        Ok(u64::from_be_bytes(epoch))
    }

    /// The clock correction of the relay directory, if the device holds
    /// one (`REL-113`, `REL-114`).
    pub fn directory_correction(&self) -> Result<Option<i64>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, DIRECTORY_CORRECTION_SETTING);
        let Some(plain) = store.get(SETTINGS, &row)? else {
            return Ok(None);
        };

        let value: [u8; 8] = plain.as_slice().try_into().map_err(|_| Error::Integrity)?;

        Ok(Some(i64::from_be_bytes(value)))
    }

    /// Keeps the clock correction that an accepted root gave (`REL-114`,
    /// `REL-044`).
    pub fn set_directory_correction<R: CryptoRng + ?Sized>(
        &mut self,
        correction: i64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.directory_correction()? == Some(correction) {
            return Ok(());
        }

        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, DIRECTORY_CORRECTION_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &correction.to_be_bytes(), rng)?;
        batch.commit()?;

        Ok(())
    }

    /// Discards the clock correction after a clock movement (`REL-115`).
    pub fn clear_directory_correction(&mut self) -> Result<(), Error> {
        if self.directory_correction()?.is_none() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, DIRECTORY_CORRECTION_SETTING);
        let mut batch = open.store.begin();
        batch.delete(SETTINGS, row);
        batch.commit()?;

        Ok(())
    }

    /// Keeps the epoch of a root that the device verified. The value only
    /// goes up, thus a root that a later run gets cannot be an older one.
    pub fn set_directory_epoch<R: CryptoRng + ?Sized>(
        &mut self,
        epoch: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if epoch <= self.directory_epoch()? {
            return Ok(());
        }

        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, DIRECTORY_EPOCH_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &epoch.to_be_bytes(), rng)?;
        batch.commit()?;

        Ok(())
    }

    /// The pinned ingress relays of this device, or none before the first
    /// relay set.
    pub fn ingress_pins(&self) -> Result<IngressPins, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SETTINGS, INGRESS_PINS_SETTING);
        match store.get(SETTINGS, &row)? {
            Some(plain) => IngressPins::parse(&plain).map_err(|_| Error::Integrity),
            None => Ok(IngressPins::empty()),
        }
    }

    /// Keeps the pinned ingress relays.
    pub fn set_ingress_pins<R: CryptoRng + ?Sized>(
        &mut self,
        pins: &IngressPins,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, INGRESS_PINS_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &pins.encode(), rng)?;
        batch.commit()?;

        Ok(())
    }

    /// Keeps what one verified relay set gives, in one commit: the clock
    /// correction, the new pins, and the epoch (`REL-147`). A fault of the
    /// store thus leaves no part of a set beside the parts of an older one.
    pub fn accept_relay_set<R: CryptoRng + ?Sized>(
        &mut self,
        correction: Option<i64>,
        pins: Option<&IngressPins>,
        epoch: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let held = self.directory_correction()?;
        let correction = correction.filter(|new| held != Some(*new));
        let is_newer = epoch > self.directory_epoch()?;

        let open = self.open_mut()?;
        let correction_row = open.store.row_id(SETTINGS, DIRECTORY_CORRECTION_SETTING);
        let pins_row = open.store.row_id(SETTINGS, INGRESS_PINS_SETTING);
        let epoch_row = open.store.row_id(SETTINGS, DIRECTORY_EPOCH_SETTING);
        let mut batch = open.store.begin();
        if let Some(correction) = correction {
            batch.put(
                SETTINGS,
                correction_row,
                None,
                &correction.to_be_bytes(),
                rng,
            )?;
        }
        if let Some(pins) = pins {
            batch.put(SETTINGS, pins_row, None, &pins.encode(), rng)?;
        }
        if is_newer {
            batch.put(SETTINGS, epoch_row, None, &epoch.to_be_bytes(), rng)?;
        }
        batch.commit()?;

        Ok(())
    }

    /// Sets the idle time of the auto-lock. `IMP-119` bounds it at 30
    /// minutes, and a value above that bound is an error and no change.
    pub fn set_auto_lock<R: CryptoRng + ?Sized>(
        &mut self,
        seconds: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if seconds > AUTO_LOCK_MAX {
            return Err(Error::TooLong);
        }

        let open = self.open_mut()?;
        let row = open.store.row_id(SETTINGS, AUTO_LOCK_SETTING);
        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &seconds.to_be_bytes(), rng)?;
        batch.commit()?;
        self.apply_auto_lock(seconds);

        Ok(())
    }

    fn apply_auto_lock(&mut self, seconds: u64) {
        self.auto_lock.set_limit(if seconds == 0 {
            AUTO_LOCK_ON_LEAVE_IDLE
        } else {
            seconds
        });
    }

    /// The secure element of the store, for a [`Client::rewrap`] with no
    /// lock of the client held.
    pub fn element(&self) -> &E {
        &self.element
    }

    /// A new header for the same `K_store` under `new` (`IMP-118`), at the
    /// `cost` of a new calibration (`IMP-117`). `header` is the header of
    /// the client, and the current passphrase proves that the user of the
    /// device asks. It reads no state of the client: its two Argon2id tries
    /// take seconds, and the caller holds no lock of the client for them.
    /// The platform writes the header beside the database, and then it
    /// gives it to [`Client::set_header`]. Each record key comes from
    /// `K_store`, thus no record changes.
    pub fn rewrap<R: CryptoRng + ?Sized>(
        header: &WrapHeader,
        element: &E,
        current: &[u16],
        new: &[u16],
        cost: Cost,
        rng: &mut R,
    ) -> Result<WrapHeader, Error> {
        if new.is_empty() {
            return Err(Error::Malformed);
        }

        let store_key = header
            .unwrap(&passphrase_bytes(current)?, element)
            .map_err(|_| Error::WrongPassphrase)?;
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);

        Ok(WrapHeader::wrap(
            &store_key,
            &passphrase_bytes(new)?,
            cost,
            salt,
            nonce,
            element,
        )?)
    }

    /// Takes the header that the platform wrote beside the database.
    pub fn set_header(&mut self, header: WrapHeader) {
        self.header = header;
    }

    /// The two pairwise identity keys of a conversation: the key of this
    /// device, and the key of the contact.
    fn identity_keys(&self, conversation: ConversationId) -> Result<([u8; 32], [u8; 32]), Error> {
        let store = &self.open_ref()?.store;
        let plain = store
            .get(TableId::CONTACT, &conversation.0)?
            .ok_or(Error::NotFound)?;
        let plain = Zeroizing::new(plain);
        let state = plain.get(QUEUE_ID_LEN..).ok_or(Error::Integrity)?;

        Ok(stored_contact_keys(state, &self.root_identity()?)?)
    }

    /// The two keys that a verification compares: the key of this device,
    /// and the key of the contact. While a key-change notice waits, the key
    /// of the contact is the new key, thus the user checks that key before
    /// the answer (`IDN-090`).
    fn compared_keys(&self, conversation: ConversationId) -> Result<([u8; 32], [u8; 32]), Error> {
        let (own, peer) = self.identity_keys(conversation)?;
        let peer = self.waiting_key(conversation)?.unwrap_or(peer);

        Ok((own, peer))
    }

    /// The 60-digit safety number of a conversation, in groups of five
    /// (Part 4 §4.5), under the key that a verification compares. It needs
    /// no network.
    pub fn safety_number(&self, conversation: ConversationId) -> Result<String, Error> {
        let (own, peer) = self.compared_keys(conversation)?;
        Ok(safety_number(&own, &peer))
    }

    /// Records that the user verified `peer_static` for a conversation
    /// (`IDN-147`). The caller is the ceremony of the node after a user
    /// confirmation, or [`Client::verify_by_number`].
    pub fn set_verified<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        peer_static: &[u8; 32],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.put_verified(conversation, peer_static, now_ms, rng)?;

        // DEV-197: each other device of the set takes the state.
        if self.has_sync_peers()? {
            let Some(subject) = self.subject_of(conversation)? else {
                return Ok(());
            };

            let value = [peer_static.as_slice(), &now_ms.to_be_bytes()].concat();
            self.publish_mutable(ITEM_VERIFICATION, &subject, &value, rng)?;
        }

        Ok(())
    }

    /// Keeps the verification state of a conversation.
    fn put_verified<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        peer_static: &[u8; 32],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(TableId::VERIFICATION, &conversation.0);
        let plain = [
            conversation.0.as_slice(),
            peer_static,
            &now_ms.to_be_bytes(),
        ]
        .concat();
        let mut batch = open.store.begin();
        batch.put(TableId::VERIFICATION, row, None, &plain, rng)?;

        Ok(batch.commit()?)
    }

    /// Whether the user verified the key that the contact holds now. A
    /// state for an earlier key of the contact counts for nothing
    /// (`IDN-026`).
    pub fn is_verified(&self, conversation: ConversationId) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(TableId::VERIFICATION, &conversation.0);
        let Some(plain) = store.get(TableId::VERIFICATION, &row)? else {
            return Ok(false);
        };
        if plain.get(..16) != Some(conversation.0.as_slice()) {
            return Err(Error::Integrity);
        }

        // DEV-294: a contact whose channel another device owns holds the
        // salt alone here. This device cannot compare the key, thus it shows
        // no verified mark, and the device that owns the channel shows it.
        if self.is_shadow_contact(conversation)? {
            return Ok(false);
        }

        let (_, peer) = self.identity_keys(conversation)?;

        Ok(plain.get(16..48) == Some(peer.as_slice()))
    }

    /// Whether the stored contact of a conversation is the shadow form of
    /// `DEV-294`. That form is the salt of a contact whose channel another
    /// device of the set owns. It holds no key of the peer and no ratchet.
    pub(super) fn is_shadow_contact(&self, conversation: ConversationId) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let Some(plain) = store.get(TableId::CONTACT, &conversation.0)? else {
            return Ok(false);
        };

        let plain = Zeroizing::new(plain);
        let state = plain.get(QUEUE_ID_LEN..).ok_or(Error::Integrity)?;
        let root = self.root_identity()?;
        Ok(stored_contact_keys(state, &root).is_err()
            && umbra_core::session::node::stored_contact_salt(state).is_ok())
    }

    /// Compares a safety number that the user scanned or typed with the
    /// number of this device, by its digits alone. A match is a
    /// verification by the user, and the store takes the state. While a
    /// key-change notice waits, the match is for the new key, and it counts
    /// from the acceptance on (`IDN-175`).
    pub fn verify_by_number<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        given: &str,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        let digits = |text: &str| -> Vec<u8> { text.bytes().filter(u8::is_ascii_digit).collect() };
        let (own, peer) = self.compared_keys(conversation)?;
        if digits(given) != digits(&safety_number(&own, &peer)) {
            return Ok(false);
        }

        self.set_verified(conversation, &peer, now_ms, rng)?;

        Ok(true)
    }

    /// The read marker and the local name of a conversation. A
    /// conversation with no row has the marker zero and no name.
    fn conversation_meta(&self, conversation: ConversationId) -> Result<(u64, String), Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(CONVERSATION, &conversation.0);
        let Some(plain) = store.get(CONVERSATION, &row)? else {
            return Ok((0, String::new()));
        };

        // IMP-121: the plaintext names its owner.
        if plain.get(..16) != Some(conversation.0.as_slice()) {
            return Err(Error::Integrity);
        }

        let marker: [u8; 8] = plain
            .get(READ_UP_TO)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let name = plain.get(CONVERSATION_PREFIX..).ok_or(Error::Integrity)?;
        let name = core::str::from_utf8(name).map_err(|_| Error::Integrity)?;

        Ok((u64::from_be_bytes(marker), name.to_owned()))
    }

    fn put_conversation_meta<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        read_up_to: u64,
        name: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        let (row, plain) = self.conversation_meta_row(conversation, read_up_to, name)?;
        let mut batch = self.open_mut()?.store.begin();
        batch.put(CONVERSATION, row, None, &plain, rng)?;

        Ok(batch.commit()?)
    }

    /// The row of a conversation with its read mark and its name, for a
    /// batch that writes more than this row.
    fn conversation_meta_row(
        &self,
        conversation: ConversationId,
        read_up_to: u64,
        name: &str,
    ) -> Result<(RowId, Vec<u8>), Error> {
        let row = self.open_ref()?.store.row_id(CONVERSATION, &conversation.0);
        let mut plain = Vec::with_capacity(CONVERSATION_PREFIX.saturating_add(name.len()));
        plain.extend_from_slice(&conversation.0);
        plain.extend_from_slice(&read_up_to.to_be_bytes());
        plain.extend_from_slice(name.as_bytes());

        Ok((row, plain))
    }

    /// Gives a contact a name on this device. No peer and no relay learns
    /// it. An empty name takes the name away.
    pub fn set_contact_name<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        name: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        let name = name.trim();
        if name.len() > CONTACT_NAME_MAX {
            return Err(Error::TooLong);
        }

        let (read_up_to, _) = self.conversation_meta(conversation)?;
        self.put_conversation_meta(conversation, read_up_to, name, rng)?;

        // DEV-197: the name is mutable state of the set.
        self.publish_contact_name(conversation, name, rng)
    }

    /// The name of a contact that another device of the set gave.
    pub(super) fn apply_contact_name<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        name: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        if name.len() > CONTACT_NAME_MAX {
            return Err(Error::TooLong);
        }

        let (read_up_to, _) = self.conversation_meta(conversation)?;
        self.put_conversation_meta(conversation, read_up_to, name, rng)
    }

    /// The user saw each message of the conversation that the store holds
    /// at `now_ms`.
    pub fn mark_read<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // DEV-031: a message stores the insertion stamp, which a clock that
        // moved back leaves above the clock; the marker covers each one.
        let now_ms = now_ms.max(self.open_ref()?.stamp.last);
        let (read_up_to, name) = self.conversation_meta(conversation)?;
        if now_ms <= read_up_to {
            return Ok(());
        }

        // NET-042: the user opened the conversation, and no other act gives
        // a read receipt. ABU-031: a blocked contact gets none. A receipt
        // that this device cannot send would wait before each other one.
        if self.receipt_settings(conversation)?.read
            && !self.is_blocked(conversation)?
            && self.sends_receipts(conversation)?
        {
            self.hold_read_receipts(conversation, read_up_to, now_ms / 1_000, rng)?;
        }

        self.put_conversation_meta(conversation, now_ms, &name, rng)?;
        self.auto_lock.touch(now_ms / 1_000);

        // DEV-197: the read marker converges across the set.
        if self.has_sync_peers()? {
            let Some(subject) = self.subject_of(conversation)? else {
                return Ok(());
            };

            self.publish_mutable(ITEM_READ_MARKER, &subject, &now_ms.to_be_bytes(), rng)?;
        }

        Ok(())
    }

    /// Whether this device can send a receipt in a conversation. A group
    /// and a removed contact have no pairwise channel, and the channel of
    /// a shadow contact is at another device of the set (`DEV-294`).
    fn sends_receipts(&self, conversation: ConversationId) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let held = store
            .get(TableId::CONTACT, &conversation.0)?
            .map(Zeroizing::new);
        if held.is_none() {
            return Ok(false);
        }

        Ok(!self.is_group(conversation)? && !self.is_shadow_contact(conversation)?)
    }

    /// Whether the set holds another device, thus a mutable item goes on.
    fn has_sync_peers(&self) -> Result<bool, Error> {
        Ok(self.sync_engine()?.is_some())
    }

    /// Takes the read marker or the verification state of another device
    /// of the set. A read marker moves forward alone, and it sends no read
    /// receipt, since the device that read sent it.
    pub(super) fn apply_converged_item<R: CryptoRng + ?Sized>(
        &mut self,
        item: u8,
        subject: &[u8; 32],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(conversation) = self.conversation_of_subject(subject)? else {
            return Ok(());
        };

        match item {
            ITEM_READ_MARKER => {
                let at: [u8; 8] = value.try_into().map_err(|_| Error::Malformed)?;
                let at = u64::from_be_bytes(at);
                let (read_up_to, name) = self.conversation_meta(conversation)?;
                if at > read_up_to {
                    self.put_conversation_meta(conversation, at, &name, rng)?;
                    self.events.push_back(Event::Conversations);
                }
            }
            ITEM_VERIFICATION => {
                let peer_static: [u8; 32] = value
                    .get(..32)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Malformed)?;
                let at: [u8; 8] = value
                    .get(32..)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Malformed)?;
                self.put_verified(conversation, &peer_static, u64::from_be_bytes(at), rng)?;
                self.events.push_back(Event::Conversations);
            }
            _ => {}
        }

        Ok(())
    }

    fn hold_read_receipts<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        read_up_to: u64,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;

        // WIR-514: a read receipt names the newest message that the user
        // saw, and it covers each earlier one.
        // The order of a conversation view: two messages of one batch hold
        // one store time.
        let mut newest: Option<((u64, RowId), [u8; 16])> = None;
        let mut owner_fault = false;
        for (row, plain) in open.store.list(TableId::MESSAGE, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);

            // IMP-121: the plaintext names its owner. A receipt to this
            // contact names no record of another conversation. This call
            // skips such a row, and the user learns of the fault one time
            // (`IDN-039`). The read receipts of the contact still go.
            if conversation_of(&plain).ok() != Some(conversation) {
                owner_fault = true;
                continue;
            }

            let info = info_of(&plain)?;
            if info.outgoing || info.stored_at_ms <= read_up_to {
                continue;
            }

            // DEV-032: the stamp orders, and the row breaks a tie.
            let order = (info.stored_at_ms, row);
            if newest.is_none_or(|(held, _)| order > held) {
                let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
                let target = AppMessage::parse(app, Channel::Pairwise)?.msg_id;
                newest = Some((order, target));
            }
        }

        let Some((_, target)) = newest else {
            if owner_fault {
                self.events.push_back(Event::IntegrityFault);
            }
            return Ok(());
        };

        // NET-307: the one that waited names an older message, and it goes.
        let mut earlier = Vec::new();
        for (row, plain) in open.store.list(RECEIPT, Some(&conversation.0))? {
            if plain.get(RECEIPT_KIND) == Some(&(AppKind::ReadReceipt as u8)) {
                earlier.push(row);
            }
        }

        let key = held_receipt_key(conversation, AppKind::ReadReceipt, &target);
        let row = open.store.row_id(RECEIPT, &key);
        let plain = held_receipt(conversation, AppKind::ReadReceipt, &target, now);
        let mut batch = open.store.begin();
        for held in earlier {
            batch.delete(RECEIPT, held);
        }

        batch.put(RECEIPT, row, Some(conversation.0), &plain, rng)?;
        batch.commit()?;
        if owner_fault {
            self.events.push_back(Event::IntegrityFault);
        }

        Ok(())
    }

    /// Removes a message, or the placeholder of a deleted one, from this
    /// device (`DEV-105`). No record leaves the device, and the store erases
    /// the row and its key.
    pub fn delete_for_me(&mut self, message: &MsgRef) -> Result<(), Error> {
        self.remove_message(message, true)?;

        // DEV-099: no copy of the record waits for another device.
        self.drop_sync_sent_of(&[*message])
    }

    /// Removes each message of `messages` as [`Client::delete_if_held`]
    /// does, and drops their copies for the other devices in one pass. A
    /// long history goes in batches of `DELETE_BATCH`, thus it takes one
    /// commit and one checkpoint for each batch, and not for each message
    /// (`DEV-337`).
    pub(crate) fn delete_all_held(&mut self, messages: &[MsgRef]) -> Result<(), Error> {
        for part in messages.chunks(DELETE_BATCH) {
            self.remove_messages(part, true)?;
        }

        self.drop_sync_sent_of(messages)
    }

    /// Removes a message whose period of the history ended on this device
    /// (Part 7 §7.5.2). `ATT-161` erases the chunks of a file at a
    /// tombstone or at a timer expiry, and the end of that period is
    /// neither. The contact can still hold the descriptor and no file. Thus
    /// the chunks stay at their relays until their own life ends. The
    /// credential row and its copy for the erase go with the message, since
    /// no later deletion can name them. A row that a deletion erased first
    /// counts as done.
    pub(crate) fn remove_aged(&mut self, message: &MsgRef) -> Result<(), Error> {
        match self.remove_message(message, false) {
            Err(Error::NotFound) => Ok(()),
            other => other,
        }
    }

    /// The removal of [`Client::delete_for_me`]. `erases` says whether the
    /// chunks of a file that this device uploaded go at their relays too.
    fn remove_message(&mut self, message: &MsgRef, erases: bool) -> Result<(), Error> {
        if self.remove_messages(core::slice::from_ref(message), erases)? == 0 {
            return Err(Error::NotFound);
        }

        Ok(())
    }

    /// Removes each message of `messages` that the store holds, in one
    /// batch, and gives their count. A message that a deletion took first
    /// counts as done.
    fn remove_messages(&mut self, messages: &[MsgRef], erases: bool) -> Result<usize, Error> {
        let targets: BTreeSet<RowId> = messages.iter().map(|message| message.0).collect();
        self.outgoing
            .retain(|waiting| !targets.contains(&waiting.message.0));
        self.files
            .uploads
            .retain(|job| !targets.contains(&job.message.0));
        self.files
            .downloads
            .retain(|job| !targets.contains(&job.message.0));

        let mut held = Vec::with_capacity(messages.len());
        let mut conversations = BTreeSet::new();
        for message in messages {
            match self.conversation_of_message(message) {
                Ok(conversation) => {
                    conversations.insert(conversation);
                    held.push(*message);
                }
                Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        if held.is_empty() {
            return Ok(0);
        }

        // One read of the reactions and the votes of a conversation serves
        // each message of the batch.
        let mut reactions = Vec::new();
        let mut votes = Vec::new();
        for conversation in conversations {
            reactions.extend(self.reactions_to(&targets, conversation)?);
            votes.extend(self.votes_on(&targets, conversation)?);
        }

        // ATT-161: a deletion takes the hold, thus the copy of the
        // credentials is due. The end of the history period erases no
        // chunk, and it takes the copy too.
        let mut erasures = Vec::new();
        let mut erase_rows = Vec::new();
        for message in &held {
            if erases {
                let erasure = self.file_erasures(message)?;
                erase_rows.extend(erasure.rows(message));
                erasures.push((*message, erasure));
            } else {
                erase_rows.extend(self.erase_rows(message)?);
            }
        }

        let open = self.open_mut()?;

        // The wait of a record that a full queue held goes with it.
        let hold_rows: Vec<RowId> = held
            .iter()
            .map(|message| {
                let name = [quota::HELD_SETTING, message.0.as_slice()].concat();
                open.store.row_id(SETTINGS, &name)
            })
            .collect();
        let mut batch = open.store.begin();
        for row in reactions {
            batch.delete(REACTION, row);
        }
        for row in votes {
            batch.delete(polls::VOTES, row);
        }
        for row in erase_rows {
            batch.delete(ERASE_DUE, row);
        }
        for message in &held {
            // DEV-016: the source row of a synced copy goes with its
            // message. A row that stays reads as a record that this device
            // holds, and the watermark of its source stops below it.
            for table in [
                TableId::MESSAGE,
                OUTBOX,
                REVISION,
                FAILURE,
                timers::DEADLINES,
                polls::POLLS,
                groups::MENTIONED,
                moderation::MODERATED,
                group_changes::GROUP_SENDER,
                FILE_STATE,
                FILE_DATA,
                CHUNK_CRED,
                retention::SYNC_ORIGIN,
            ] {
                batch.delete(table, message.0);
            }
        }
        for row in hold_rows {
            batch.delete(SETTINGS, row);
        }

        batch.commit()?;
        self.search.forget(&held);

        // ATT-161: a deletion of a record with a file that this device
        // uploaded erases each chunk at its relays.
        for (message, erasure) in erasures {
            self.start_erasures(&message, erasure);
        }

        Ok(held.len())
    }

    /// Removes a message as [`Client::delete_for_me`] does, and takes a row
    /// that a deletion erased first as done. Any other fault stays, thus a
    /// sweep keeps the row that points at the message.
    pub(crate) fn delete_if_held(&mut self, message: &MsgRef) -> Result<(), Error> {
        match self.delete_for_me(message) {
            Err(Error::NotFound) => Ok(()),
            other => other,
        }
    }

    /// The reactions to a message: those of this device first, and each
    /// party in the order of its emoji.
    pub fn reactions(&self, message: &MsgRef) -> Result<Vec<Reaction>, Error> {
        let open = self.open_ref()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let conversation = conversation_of(&plain)?;
        let mut found = Vec::new();
        for (_, row) in open.store.list(REACTION, Some(&conversation.0))? {
            let reference = row.get(16..32).ok_or(Error::Integrity)?;
            let natural = [conversation.0.as_slice(), reference].concat();
            if open.store.row_id(TableId::MESSAGE, &natural) != message.0 {
                continue;
            }

            let emoji = row.get(REACTION_PREFIX..).ok_or(Error::Integrity)?;
            found.push(Reaction {
                emoji: core::str::from_utf8(emoji)
                    .map_err(|_| Error::Integrity)?
                    .to_owned(),
                mine: row.get(32) == Some(&OUTGOING),
            });
        }

        found.sort_by(|a, b| (!a.mine, &a.emoji).cmp(&(!b.mine, &b.emoji)));

        Ok(found)
    }

    /// Adds the reaction of this device to a message, or removes it when the
    /// device holds it already. The table changes at once, and one record of
    /// kind `0x03` waits for the send path.
    pub fn react<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        emoji: &str,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !is_emoji(emoji) {
            return Err(Error::Malformed);
        }

        let open = self.open_mut()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        if info_of(&plain)?.deleted || is_request(&plain)? {
            return Err(Error::Malformed);
        }

        let conversation = conversation_of(&plain)?;

        // A group carries a reaction on its own queue, and Part 11 gives
        // that path no rule yet. The view offers none, and this call
        // refuses one.
        if self.is_group(conversation)? {
            return Err(Error::Malformed);
        }

        let open = self.open_mut()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
        let target = AppMessage::parse(app, Channel::Pairwise)?.msg_id;
        let reference = msg_ref(&open.device_set_key, &target);
        let held = reaction_row(conversation, &reference, OUTGOING, emoji);
        let held_row = open.store.row_id(REACTION, &held);
        let exists = open.store.get(REACTION, &held_row)?.is_some();
        if !exists {
            let mut mine = 0usize;
            for (_, other) in open.store.list(REACTION, Some(&conversation.0))? {
                let same = other.get(16..REACTION_PREFIX)
                    == Some([reference.as_slice(), &[OUTGOING]].concat().as_slice());
                mine = mine.saturating_add(usize::from(same));
            }

            if mine >= REACTIONS_MAX {
                return Err(Error::TooLong);
            }
        }

        let body = ReactionBody {
            target,
            action: if exists {
                ReactionAction::Remove
            } else {
                ReactionAction::Add
            },
            emoji,
        };
        let mut encoded = vec![0u8; 19usize.saturating_add(emoji.len())];
        body.encode(&mut encoded)?;
        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let record = AppMessage {
            kind: AppKind::Reaction,
            msg_id,
            sent_at: now_ms,
            body: &encoded,
        };
        let mut request = vec![0u8; record.len()];
        record.encode(&mut request)?;
        let request_ref = msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &request_ref].concat();
        let request_row = open.store.row_id(TableId::MESSAGE, &natural);
        let stored = stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &request,
        );

        let mut batch = open.store.begin();
        if exists {
            batch.delete(REACTION, held_row);
        } else {
            batch.put(REACTION, held_row, Some(conversation.0), &held, rng)?;
        }

        batch.put(
            TableId::MESSAGE,
            request_row,
            Some(conversation.0),
            &stored,
            rng,
        )?;
        batch.put(OUTBOX, request_row, None, &outbox_row(), rng)?;
        batch.commit()?;

        self.outgoing.push_back(Outgoing {
            message: MsgRef(request_row),
            conversation,
            app: request,
        });
        self.auto_lock.touch(now_ms / 1_000);

        Ok(())
    }

    /// Puts one record of this device into the pairwise send path.
    pub(super) fn push_outgoing(
        &mut self,
        message: MsgRef,
        conversation: ConversationId,
        app: Vec<u8>,
    ) {
        self.outgoing.push_back(Outgoing {
            message,
            conversation,
            app,
        });
    }

    /// Erases each reaction to a message, in a batch of the caller.
    fn reaction_rows(
        &self,
        message: &MsgRef,
        conversation: ConversationId,
    ) -> Result<Vec<RowId>, Error> {
        self.reactions_to(&BTreeSet::from([message.0]), conversation)
    }

    /// The rows of the reactions in a conversation to each message of
    /// `targets`.
    fn reactions_to(
        &self,
        targets: &BTreeSet<RowId>,
        conversation: ConversationId,
    ) -> Result<Vec<RowId>, Error> {
        let open = self.open_ref()?;
        let mut rows = Vec::new();
        for (row, plain) in open.store.list(REACTION, Some(&conversation.0))? {
            let reference = plain.get(16..32).ok_or(Error::Integrity)?;
            let natural = [conversation.0.as_slice(), reference].concat();
            if targets.contains(&open.store.row_id(TableId::MESSAGE, &natural)) {
                rows.push(row);
            }
        }

        Ok(rows)
    }

    /// Changes the text of a message that this device sent, to the text of
    /// `draft` (Part 7 §7.5.6). The row takes the new text at once, under a
    /// new key, and the earlier text goes. One record of kind `0x04` waits
    /// for the send path. The contact applies it inside `EDIT_WINDOW` of its
    /// own receive time, thus this device refuses an edit after that time
    /// of its own send, and after `EDIT_MAX` revisions.
    pub fn edit<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        draft: Draft,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.edit_kept(message, &mut Some(draft), now_ms, rng)
    }

    /// Edits with the draft of `held`, as [`Client::edit`] does. An edit
    /// that this call refuses leaves the draft in `held`, thus the user
    /// loses no text to a lock, the edit window, or `EDIT_MAX`. After the
    /// store took the edit, `held` is empty and the draft is zero bytes
    /// (`IMP-039`). An empty `held` gives `NotFound`.
    pub fn edit_kept<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        held: &mut Option<Draft>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let draft = held.as_ref().ok_or(Error::NotFound)?;
        self.edit_checked(message, draft, now_ms, rng)?;
        *held = None;

        Ok(())
    }

    /// The edit of [`Client::edit_kept`], with each of its checks. It reads
    /// the draft and changes nothing in it.
    fn edit_checked<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        draft: &Draft,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if draft.is_empty() || draft.conversation() != self.conversation_of_message(message)? {
            return Err(Error::Malformed);
        }

        // An edit in a group is one group record (Part 7 §7.5.6).
        let is_group = self.is_group(draft.conversation())?;
        self.refuse_observer(draft.conversation(), AppKind::Edit)?;
        let open = self.open_mut()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let info = info_of(&plain)?;
        if !info.outgoing || info.deleted || !info.has_text || is_request(&plain)? {
            return Err(Error::Malformed);
        }

        let (count, mark) = revision_of(open.store.get(REVISION, &message.0)?.as_deref())?;
        if count >= EDIT_MAX || now_ms.saturating_sub(info.clock_at_ms) >= EDIT_WINDOW_MS {
            return Err(Error::TooLong);
        }

        let conversation = conversation_of(&plain)?;
        let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
        let target = AppMessage::parse(app, Channel::Pairwise)?.msg_id;
        let text = core::str::from_utf8(draft.text()).map_err(|_| Error::Malformed)?;

        let body = EditBody {
            target,
            new_body: text,
        };
        let mut encoded = Zeroizing::new(vec![0u8; body.len()]);
        body.encode(&mut encoded)?;
        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let record = AppMessage {
            kind: AppKind::Edit,
            msg_id,
            sent_at: now_ms,
            body: &encoded,
        };
        let mut request = Zeroizing::new(vec![0u8; record.len()]);
        record.encode(&mut request)?;
        let reference = msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let request_row = open.store.row_id(TableId::MESSAGE, &natural);
        let stored = stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &request,
        );
        let changed = row_with_text(&plain, draft.text())?;
        let changed_app = changed
            .get(MESSAGE_PREFIX..)
            .ok_or(Error::Integrity)?
            .to_vec();

        let mut batch = open.store.begin();
        batch.put(
            TableId::MESSAGE,
            message.0,
            Some(conversation.0),
            &changed,
            rng,
        )?;
        batch.put(
            REVISION,
            message.0,
            None,
            &revision_row((count.saturating_add(1), mark)),
            rng,
        )?;

        // IMP-154: the earlier text leaves the log of the store.
        batch.erase_earlier();

        // The request is in the commit of the change, in a group too. A
        // change with no request would stay on this device alone.
        batch.put(
            TableId::MESSAGE,
            request_row,
            Some(conversation.0),
            &stored,
            rng,
        )?;
        batch.put(OUTBOX, request_row, None, &outbox_row(), rng)?;
        batch.commit()?;
        if is_group {
            self.post_stored_request(conversation, MsgRef(request_row), &request, now_ms, rng);
            self.auto_lock.touch(now_ms / 1_000);
            return Ok(());
        }

        // A message that the send path did not take yet goes with its new
        // text, and the edit follows it.
        for waiting in self.outgoing.iter_mut().filter(|w| w.message == *message) {
            waiting.app.clone_from(&changed_app);
        }

        self.outgoing.push_back(Outgoing {
            message: MsgRef(request_row),
            conversation,
            app: request.to_vec(),
        });
        self.auto_lock.touch(now_ms / 1_000);

        Ok(())
    }

    /// Queues a request of this device for a group, after the commit that
    /// holds its row and its `OUTBOX` row. A fault here fails no call: the
    /// change is in the store, and the next unlock sends the request from
    /// its `OUTBOX` row.
    fn post_stored_request<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        request: MsgRef,
        app: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) {
        let queued = self.queue_group_post(conversation, Some(request), app, now_ms, rng);
        if let Err(fault) = queued {
            self.defer_fault(Some(fault));
        }
    }

    /// Sends a message of this device again after a failure. A failed
    /// record goes again only by an action of the user (`IMP-075`). A file
    /// takes its own path, thus this call refuses one.
    pub fn send_again<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_ref()?;
        let mut plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let info = info_of(&plain)?;
        if !info.outgoing
            || info.delivery != Delivery::Failed
            || info.deleted
            || is_request(&plain)?
        {
            return Err(Error::Malformed);
        }
        if open.store.get(FILE_STATE, &message.0)?.is_some() {
            return Err(Error::Malformed);
        }

        let conversation = conversation_of(&plain)?;
        let app = plain
            .get(MESSAGE_PREFIX..)
            .ok_or(Error::Integrity)?
            .to_vec();
        if self.is_group(conversation)? {
            let kind = AppMessage::parse(&app, Channel::Group)?.kind;
            self.refuse_observer(conversation, kind)?;
        }

        write_delivery(&mut plain, Delivery::Queued)?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(
            TableId::MESSAGE,
            message.0,
            Some(conversation.0),
            &plain,
            rng,
        )?;
        batch.put(OUTBOX, message.0, None, &outbox_row(), rng)?;
        batch.commit()?;
        self.events.push_back(Event::Delivery {
            message: *message,
            delivery: Delivery::Queued,
        });
        if self.is_group(conversation)? {
            self.queue_group_post(conversation, Some(*message), &app, now_ms, rng)?;
        } else {
            self.outgoing.push_back(Outgoing {
                message: *message,
                conversation,
                app,
            });
        }

        self.auto_lock.touch(now_ms / 1_000);

        Ok(())
    }

    /// The conversation of a message.
    pub fn conversation_of_message(&self, message: &MsgRef) -> Result<ConversationId, Error> {
        let plain = Zeroizing::new(
            self.open_ref()?
                .store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        conversation_of(&plain)
    }

    /// Asks the contact to delete a message that this device sent. The
    /// content leaves this device at once (`DEV-106`), and a placeholder
    /// stands in its row. The request is one record of kind `0x05` for the
    /// send path. `DELETE_RATE_LIMIT` permits one such record in 10 seconds
    /// for one conversation, and a call before that time is
    /// [`Error::Busy`] and changes nothing.
    pub fn delete_for_everyone<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        // A deletion in a group is one group record (Part 7 §7.5.6).
        let of_message = self.conversation_of_message(message)?;
        let is_group = self.is_group(of_message)?;

        // GRP-442: an act that each member rejects changes nothing here.
        self.refuse_observer(of_message, AppKind::Delete)?;
        let open = self.open_mut()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let info = info_of(&plain)?;

        // A contact takes a deletion for a message of this device alone.
        if !info.outgoing || info.deleted || is_request(&plain)? {
            return Err(Error::Malformed);
        }

        let conversation = conversation_of(&plain)?;
        let reactions = self.reaction_rows(message, conversation)?;
        let votes = self.vote_rows(message, conversation)?;
        let open = self.open_mut()?;
        let limit = [LAST_DELETE_SETTING, conversation.0.as_slice()].concat();
        let limit_row = open.store.row_id(SETTINGS, &limit);
        let now = now_ms / 1_000;
        if let Some(last) = open.store.get(SETTINGS, &limit_row)? {
            let last: [u8; 8] = last.as_slice().try_into().map_err(|_| Error::Integrity)?;
            if now.saturating_sub(u64::from_be_bytes(last)) < DELETE_RATE_LIMIT {
                return Err(Error::Busy);
            }
        }

        // The rate comes first, and the hold of the erase leaves in the
        // batch below: a call that changes nothing makes no chunk due.
        let erasure = self.file_erasures(message)?;
        let open = self.open_mut()?;
        let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
        let target = AppMessage::parse(app, Channel::Pairwise)?.msg_id;
        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let request = deletion_record(msg_id, now_ms, target)?;
        let reference = msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let request_row = open.store.row_id(TableId::MESSAGE, &natural);
        let stored = stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &request,
        );

        let mut batch = open.store.begin();
        batch.put(
            TableId::MESSAGE,
            message.0,
            Some(conversation.0),
            &placeholder_of(&plain)?,
            rng,
        )?;

        // The message itself waits for no relay now, and a placeholder has
        // no edited mark, no reaction, no file, no poll, and no deadline.
        batch.delete(OUTBOX, message.0);
        batch.delete(REVISION, message.0);
        for table in [
            FILE_STATE,
            FILE_DATA,
            CHUNK_CRED,
            polls::POLLS,
            timers::DEADLINES,
        ] {
            batch.delete(table, message.0);
        }
        for row in erasure.rows(message) {
            batch.delete(ERASE_DUE, row);
        }
        for row in reactions {
            batch.delete(REACTION, row);
        }
        for row in votes {
            batch.delete(polls::VOTES, row);
        }

        // The request is in the commit of the placeholder, in a group too.
        // A placeholder with no request would leave the content with each
        // other party, and a second call finds no message to name.
        batch.put(
            TableId::MESSAGE,
            request_row,
            Some(conversation.0),
            &stored,
            rng,
        )?;
        batch.put(OUTBOX, request_row, None, &outbox_row(), rng)?;
        batch.put(SETTINGS, limit_row, None, &now.to_be_bytes(), rng)?;
        batch.commit()?;
        self.search.forget(core::slice::from_ref(message));
        if is_group {
            self.start_erasures(message, erasure);
            self.files.uploads.retain(|job| job.message != *message);
            self.outgoing.retain(|waiting| waiting.message != *message);
            self.post_stored_request(conversation, MsgRef(request_row), &request, now_ms, rng);
            self.auto_lock.touch(now);

            // DEV-099: no copy of the content waits for another device.
            return self.drop_sync_sent_of(&[*message]);
        }

        // ATT-161: the chunks of a file that this device uploaded go too.
        self.start_erasures(message, erasure);
        self.files.uploads.retain(|job| job.message != *message);
        self.outgoing.retain(|waiting| waiting.message != *message);
        self.outgoing.push_back(Outgoing {
            message: MsgRef(request_row),
            conversation,
            app: request,
        });
        self.auto_lock.touch(now);

        // DEV-099: no copy of the content waits for another device.
        self.drop_sync_sent_of(&[*message])
    }

    /// Which receipts this device sends to the contact of a conversation.
    pub fn receipt_settings(&self, conversation: ConversationId) -> Result<ReceiptSettings, Error> {
        let store = &self.open_ref()?.store;
        let name = [RECEIPT_SETTING, conversation.0.as_slice()].concat();
        let flags = match store.get(SETTINGS, &store.row_id(SETTINGS, &name))? {
            None => 0,
            Some(plain) => *plain.first().ok_or(Error::Integrity)?,
        };

        Ok(ReceiptSettings {
            delivery: flags & SENDS_DELIVERY != 0,
            read: flags & SENDS_READ != 0,
        })
    }

    /// Sets the receipts of one contact. A kind that goes off erases each
    /// receipt of that kind that waits (`NET-054`).
    pub fn set_receipt_settings<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        settings: ReceiptSettings,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let name = [RECEIPT_SETTING, conversation.0.as_slice()].concat();
        let row = open.store.row_id(SETTINGS, &name);
        let delivery = if settings.delivery { SENDS_DELIVERY } else { 0 };
        let read = if settings.read { SENDS_READ } else { 0 };
        let flags = delivery | read;
        let mut ended = Vec::new();
        for (held, plain) in open.store.list(RECEIPT, Some(&conversation.0))? {
            let kind = plain.get(RECEIPT_KIND).copied();
            let is_on = match kind {
                Some(kind) if kind == AppKind::DeliveryReceipt as u8 => settings.delivery,
                Some(kind) if kind == AppKind::ReadReceipt as u8 => settings.read,
                _ => false,
            };
            if !is_on {
                ended.push(held);
            }
        }

        let mut batch = open.store.begin();
        batch.put(SETTINGS, row, None, &[flags], rng)?;
        for held in ended {
            batch.delete(RECEIPT, held);
        }

        Ok(batch.commit()?)
    }

    /// The batch of receipts that may leave at `now`, or `None`. A receipt
    /// that waited for longer than `RECEIPT_MAX_HOLD` leaves the store here
    /// and goes to no peer (`NET-052`).
    pub fn due_receipt<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<Option<DueReceipt>, Error> {
        self.due_receipt_among(now, |_| true, rng)
    }

    /// [`Client::due_receipt`] for the peers that `has_channel` accepts.
    /// A receipt for another peer stays in the store and blocks no batch:
    /// the run holds no channel to that peer now, and a later run can.
    pub fn due_receipt_among<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        has_channel: impl Fn(&ConversationId) -> bool,
        rng: &mut R,
    ) -> Result<Option<DueReceipt>, Error> {
        let listed = self.open_ref()?.store.list(RECEIPT, None)?;

        // A receipt that this device cannot send leaves here. The caller
        // would get it again at each call, and no other receipt would go.
        let mut unsendable: Vec<ConversationId> = Vec::new();
        for (_, plain) in &listed {
            let Some(conversation) = plain.get(..16).and_then(|bytes| bytes.try_into().ok()) else {
                continue;
            };

            let conversation = ConversationId(conversation);
            if unsendable.contains(&conversation) {
                continue;
            }

            // A contact row that does not read sends nothing either.
            let sends = row_fault(self.sends_receipts(conversation))?.unwrap_or(false);
            if !sends {
                unsendable.push(conversation);
            }
        }

        let open = self.open_mut()?;
        let mut stale = Vec::new();
        let mut due = None;
        for kind in [AppKind::DeliveryReceipt, AppKind::ReadReceipt] {
            // One hold for each peer and each kind: the rows of one batch.
            let mut holds: Vec<PeerHold> = Vec::new();
            for (row, plain) in &listed {
                if plain.len() != RECEIPT_ROW_LEN {
                    return Err(Error::Integrity);
                }
                if plain.get(RECEIPT_KIND) != Some(&(kind as u8)) {
                    continue;
                }

                let field = |at: usize, len: usize| plain.get(at..at.saturating_add(len));
                let conversation: [u8; 16] = field(0, 16)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Integrity)?;
                let target: [u8; 16] = field(17, 16)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Integrity)?;
                let at: [u8; 8] = field(33, 8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Integrity)?;
                let at = u64::from_be_bytes(at);
                if now.saturating_sub(at) >= umbra_queue::params::RECEIPT_MAX_HOLD {
                    stale.push(*row);
                    continue;
                }

                let conversation = ConversationId(conversation);
                if unsendable.contains(&conversation) {
                    stale.push(*row);
                    continue;
                }
                if !has_channel(&conversation) {
                    continue;
                }

                let at_peer = holds.iter().position(|(held, _, _)| *held == conversation);
                let index = at_peer.unwrap_or_else(|| {
                    holds.push((conversation, ReceiptHold::default(), Vec::new()));
                    holds.len().saturating_sub(1)
                });
                if let Some((_, hold, rows)) = holds.get_mut(index) {
                    hold.push(target, at);
                    rows.push((*row, target));
                }
            }

            for (conversation, mut hold, rows) in holds {
                let targets = hold.take_batch(now);
                if due.is_some() || targets.is_empty() {
                    continue;
                }

                let body = ReceiptBody { targets };
                let mut encoded =
                    vec![0u8; 2usize.saturating_add(body.targets.len().saturating_mul(16))];
                body.encode(&mut encoded)?;
                let mut msg_id = [0u8; 16];
                rng.fill_bytes(&mut msg_id);
                let record = AppMessage {
                    kind,
                    msg_id,
                    sent_at: now.saturating_mul(1_000),
                    body: &encoded,
                };
                let mut app = vec![0u8; record.len()];
                record.encode(&mut app)?;
                due = Some(DueReceipt {
                    conversation,
                    app,
                    rows: rows
                        .iter()
                        .filter(|(_, target)| body.targets.contains(target))
                        .map(|(row, _)| *row)
                        .collect(),
                });
            }
        }

        if !stale.is_empty() {
            let mut batch = open.store.begin();
            for row in stale {
                batch.delete(RECEIPT, row);
            }

            batch.commit()?;
        }

        Ok(due)
    }

    /// The batch left in a slot, and the store erases its rows (`NET-054`).
    pub fn receipt_sent(&mut self, receipt: &DueReceipt) -> Result<(), Error> {
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in &receipt.rows {
            batch.delete(RECEIPT, *row);
        }

        Ok(batch.commit()?)
    }

    /// One summary for each contact and for each group: the pinned ones
    /// first, and the newest conversation first in each part. The list
    /// needs no network.
    ///
    /// The call skips a row that does not read, or that names another
    /// owner. The list of the conversations is the way to each other
    /// conversation, thus it never fails as a whole for one row. Such a row
    /// is a fault of the file, and the call gives one
    /// [`Event::IntegrityFault`] for it (`IDN-039`, `IDN-040`). A shorter
    /// history and a lower count with no word would hide the fault.
    pub fn summaries(&mut self) -> Result<Vec<ConversationSummary>, Error> {
        let (out, is_sound) = self.read_summaries()?;
        if !is_sound {
            self.events.push_back(Event::IntegrityFault);
        }

        Ok(out)
    }

    /// The summaries, and whether each row of them read.
    fn read_summaries(&self) -> Result<(Vec<ConversationSummary>, bool), Error> {
        let store = &self.open_ref()?.store;
        let mut out = Vec::new();
        let mut is_sound = true;
        for conversation in self.conversations()? {
            // The line of the developer names the fault in a debug build.
            let (read_up_to, name) = self.conversation_meta(conversation).unwrap_or_else(|_| {
                crate::devlog::line("summaries: a conversation row does not read");
                is_sound = false;
                (0, String::new())
            });
            let mut last: Option<(u64, RowId)> = None;
            let mut unread = 0u32;
            for (row, plain) in store.list(TableId::MESSAGE, Some(&conversation.0))? {
                let plain = Zeroizing::new(plain);

                // IMP-121: the plaintext names its owner, and a row of
                // another conversation counts for none here.
                if conversation_of(&plain).ok() != Some(conversation) {
                    crate::devlog::line("summaries: a message row names another owner");
                    is_sound = false;
                    continue;
                }
                let (Ok(is_hidden), Ok(info)) = (is_request(&plain), info_of(&plain)) else {
                    crate::devlog::line("summaries: a message row does not read");
                    is_sound = false;
                    continue;
                };
                if is_hidden {
                    continue;
                }

                if !info.outgoing && info.stored_at_ms > read_up_to {
                    unread = unread.saturating_add(1);
                }

                let key = (info.stored_at_ms, row);
                if last.is_none_or(|newest| key > newest) {
                    last = Some(key);
                }
            }

            out.push(ConversationSummary {
                conversation,
                name,
                last: last.map(|(_, row)| MsgRef(row)),
                last_at_ms: last.map_or(0, |(stored_at, _)| stored_at),
                unread,
                verified: self.is_verified(conversation).unwrap_or_else(|_| {
                    crate::devlog::line("summaries: a verification row does not read");
                    is_sound = false;
                    false
                }),
                pinned: self.is_pinned(conversation).unwrap_or_else(|_| {
                    crate::devlog::line("summaries: a flags row does not read");
                    is_sound = false;
                    false
                }),
                muted_until_ms: self.muted_until(conversation).unwrap_or_else(|_| {
                    crate::devlog::line("summaries: an alert row does not read");
                    is_sound = false;
                    0
                }),
            });
        }

        // DEV-330: the pinned conversations first, the newest first in each.
        out.sort_by_key(|summary| {
            (
                core::cmp::Reverse(summary.pinned),
                core::cmp::Reverse(summary.last_at_ms),
            )
        });

        Ok((out, is_sound))
    }

    /// Puts each record that waits in the store back into the send queue.
    /// A run of the network that ended took records that no relay
    /// accepted, and the next run sends them again under their `msg_id`.
    ///
    /// A record that does not read stays in the store, and it holds back no
    /// other record. The call gives one [`Event::IntegrityFault`] for it
    /// (`IDN-039`).
    pub fn requeue_waiting(&mut self) -> Result<(), Error> {
        if !self.requeue_rows()? {
            self.events.push_back(Event::IntegrityFault);
        }

        Ok(())
    }

    /// The work of [`Client::requeue_waiting`], and whether each record
    /// that waits read.
    fn requeue_rows(&mut self) -> Result<bool, Error> {
        self.outgoing.clear();

        // A new run sends each record that waits when it is ready, and
        // no slot of a run that ended holds one back.
        self.slot_sends.clear();
        let mut waiting_records = Vec::new();
        let mut is_sound = true;
        for (row, _) in self.open_ref()?.store.list(OUTBOX, None)? {
            match row_fault(self.waiting_record(row))? {
                Some(Some(record)) => waiting_records.push(record),
                Some(None) => {}
                None => is_sound = false,
            }
        }

        // The order of the store is the order of a keyed hash.
        waiting_records.sort_by_key(|(stored_at, _)| *stored_at);
        self.outgoing
            .extend(waiting_records.into_iter().map(|(_, record)| record));

        Ok(is_sound)
    }

    /// The record of one row of `OUTBOX` for the send queue, with the time
    /// of its store. A record that left gives none.
    fn waiting_record(&self, row: RowId) -> Result<Option<(u64, Outgoing)>, Error> {
        let store = &self.open_ref()?.store;
        let Some(plain) = store.get(TableId::MESSAGE, &row)? else {
            return Ok(None);
        };

        let plain = Zeroizing::new(plain);
        let conversation = conversation_of(&plain)?;

        // A record of a group takes the run of the group queues.
        if self.is_group(conversation)? {
            return Ok(None);
        }

        let info = info_of(&plain)?;
        Ok(Some((
            info.stored_at_ms,
            Outgoing {
                message: MsgRef(row),
                conversation,
                app: plain
                    .get(MESSAGE_PREFIX..)
                    .ok_or(Error::Integrity)?
                    .to_vec(),
            },
        )))
    }

    /// `K_rng_harden` of this store (Part 5 §5.2, Part 14 `IMP-093`). It
    /// comes from the storage seed, thus a reset of the identity keeps it.
    pub fn rng_harden_key(&self) -> Result<Secret<32>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(TableId::LOCAL_IDENTITY, ROOT_KEY);
        let seed = Zeroizing::new(
            store
                .get(TableId::LOCAL_IDENTITY, &row)?
                .ok_or(Error::Integrity)?,
        );

        Ok(RootIdentity::new(secret_of(&seed)?).rng_harden_key())
    }

    /// The seed of the root identity: the identity root of a reset, or the
    /// seed of the store.
    fn root_seed(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut out = Zeroizing::new([0u8; 32]);
        if let Some(seed) = self.identity_seed()? {
            out.copy_from_slice(seed.expose());
            return Ok(out);
        }

        let store = &self.open_ref()?.store;
        let row = store.row_id(TableId::LOCAL_IDENTITY, ROOT_KEY);
        let seed = Zeroizing::new(
            store
                .get(TableId::LOCAL_IDENTITY, &row)?
                .ok_or(Error::Integrity)?,
        );

        out.copy_from_slice(secret_of(&seed)?.expose());
        Ok(out)
    }

    /// Gives the root seed to `sink` as `RecoveryDigits` of type `0x0004`
    /// (Part 4 `IDN-003`, `IDN-149`). It rebuilds the root identity and no
    /// contact.
    pub fn render_root_seed(&self, sink: &mut dyn Sink) -> Result<(), Error> {
        let seed = self.root_seed()?;
        let digits = umbra_core::identity::recovery::to_digits(
            umbra_core::identity::recovery::DigitsType::Root,
            seed.as_slice(),
        )?;
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(digits.encode_utf16().collect());
        sink.put(&units);

        Ok(())
    }

    /// The root identity of the device, for the network runtime.
    pub fn root_identity(&self) -> Result<RootIdentity, Error> {
        // Part 7 §7.7.1: a reset gives an identity root of its own.
        if let Some(seed) = self.identity_seed()? {
            return Ok(RootIdentity::new(seed));
        }

        let store = &self.open_ref()?.store;
        let row = store.row_id(TableId::LOCAL_IDENTITY, ROOT_KEY);
        let seed = Zeroizing::new(
            store
                .get(TableId::LOCAL_IDENTITY, &row)?
                .ok_or(Error::Integrity)?,
        );

        Ok(RootIdentity::new(secret_of(&seed)?))
    }

    /// The conversation of a contact: the surrogate of the contact under
    /// the store key, thus the owner column of a message names no queue to
    /// a party without `K_store`.
    pub fn conversation_for(&self, contact: &[u8; 32]) -> Result<ConversationId, Error> {
        let store = &self.open_ref()?.store;
        Ok(ConversationId(store.row_id(TableId::CONTACT, contact)))
    }

    /// An empty draft for one conversation.
    pub fn new_draft(&self, conversation: ConversationId) -> Draft {
        Draft::new(conversation)
    }

    /// Sends a draft: the client draws `msg_id`, stores the message in the
    /// queued state, and hands the record to the send path. The draft
    /// drops here, and its buffer is zero bytes after that, whether this
    /// call succeeds or fails (`IMP-039`). A caller that keeps the text of
    /// the user after a failure calls [`Client::send_draft_kept`].
    pub fn send_draft<R: CryptoRng + ?Sized>(
        &mut self,
        draft: Draft,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        self.send_draft_kept(&mut Some(draft), now_ms, rng)
    }

    /// Sends the draft of `held`, as [`Client::send_draft`] does. A send
    /// that fails before the store took the message leaves the draft in
    /// `held`, with its text and its file, thus the user loses nothing to a
    /// lock, a full store, or a refusal. After the store took the message,
    /// `held` is empty and the draft is zero bytes (`IMP-039`), also when a
    /// later step gives an error. An empty `held` gives `NotFound`.
    pub fn send_draft_kept<R: CryptoRng + ?Sized>(
        &mut self,
        held: &mut Option<Draft>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        let draft = held.as_mut().ok_or(Error::NotFound)?;
        if draft.is_empty() {
            return Err(Error::Malformed);
        }

        let conversation = draft.conversation();
        let message = self.send_checked(draft, now_ms, rng)?;
        *held = None;

        // DEV-201: a send erases the draft from the set. A send that this
        // call refused sent nothing, thus the stored draft of each device
        // stays for the next try.
        self.clear_draft(conversation, rng)?;

        Ok(message)
    }

    /// The send of [`Client::send_draft_kept`], with each of its checks. An
    /// error leaves the draft as it was.
    fn send_checked<R: CryptoRng + ?Sized>(
        &mut self,
        draft: &mut Draft,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        let conversation = draft.conversation();
        // A row for a conversation that the store does not hold would show
        // in no view and would stay in the outbox.
        if !self.holds_conversation(conversation)? {
            return Err(Error::NotFound);
        }

        // DEV-181: a removed device that owns no channel has no path to a
        // contact, thus its message would wait with no end. DEV-180: a
        // device that still owns its channels sends on, because an epoch
        // with no claim takes nothing from it.
        if self.removed_from_set()? && !self.owns_channels()? {
            return Err(Error::Refused);
        }

        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        if let Some(file) = draft.file() {
            // The record of a file answers nothing, and its text is a
            // caption of CAPTION_MAX at most (WIR-535).
            if draft.reply_to().is_some() {
                return Err(Error::Malformed);
            }
            if draft.text().len() > umbra_wire::descriptor::CAPTION_MAX {
                return Err(Error::TooLong);
            }

            let message = self.store_file(conversation, msg_id, file, draft.text(), now_ms, rng)?;

            // The store holds the message, thus the file leaves the draft
            // for the transfer task with no copy.
            if let Some(file) = draft.take_file() {
                self.queue_upload(message, file);
            }
            return Ok(message);
        }

        // A mention names a member of a group by its pair key (`GRP-334`).
        let is_group = self.is_group(conversation)?;
        let mentions = if is_group && !draft.mentions().is_empty() {
            self.mention_ids(conversation, draft.mentions())?
        } else if draft.mentions().is_empty() {
            Vec::new()
        } else {
            // WIR-175: a pairwise record names no member.
            return Err(Error::Malformed);
        };
        let channel = if is_group {
            Channel::Group
        } else {
            Channel::Pairwise
        };

        // A reply is a rich record around the text. The wire carries the raw
        // `msg_id` of the target, which the row of the target holds.
        let rich = match draft.reply_to() {
            None if mentions.is_empty() => None,
            None => {
                let record = RichRecord {
                    reply_target: [0; 16],
                    thread_root: [0; 16],
                    forward_depth: 0,
                    mentions,
                    inner_kind: AppKind::Text,
                    inner_body: draft.text(),
                };
                let mut body = Zeroizing::new(vec![0u8; record.len()]);
                record.encode(channel, &mut body)?;
                Some(body)
            }
            Some(target) => {
                let plain = Zeroizing::new(
                    self.open_ref()?
                        .store
                        .get(TableId::MESSAGE, &target.0)?
                        .ok_or(Error::NotFound)?,
                );

                // WIR-171: an answer stays inside its conversation.
                if conversation_of(&plain)? != conversation {
                    return Err(Error::Malformed);
                }

                let held = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;

                // WIR-269: a pairwise record is in no thread.
                let thread_root = if is_group {
                    self.thread_root_for(&plain, &info_of(&plain)?)?
                } else {
                    [0; 16]
                };

                // The row of a message of this device holds the raw
                // `msg_id` of its answer while no relay took it, and the
                // raw `msg_id` of the message itself at each time.
                let record = RichRecord {
                    reply_target: AppMessage::parse(held, Channel::Group)?.msg_id,
                    thread_root,
                    forward_depth: 0,
                    mentions,
                    inner_kind: AppKind::Text,
                    inner_body: draft.text(),
                };
                let mut body = Zeroizing::new(vec![0u8; record.len()]);
                record.encode(channel, &mut body)?;
                Some(body)
            }
        };
        let message = AppMessage {
            kind: if rich.is_some() {
                AppKind::Rich
            } else {
                AppKind::Text
            },
            msg_id,
            sent_at: now_ms,
            body: rich.as_ref().map_or(draft.text(), |body| body.as_slice()),
        };
        let mut app = Zeroizing::new(vec![0u8; message.len()]);
        message.encode(&mut app)?;
        drop(rich);
        self.send_app(conversation, msg_id, &app, is_group, now_ms, rng)
    }

    /// Stores one encoded record of this device in its conversation and
    /// hands it to the send path: the group queue of a group, or the
    /// pairwise channel of a contact.
    pub(super) fn send_app<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        msg_id: [u8; 16],
        app: &[u8],
        is_group: bool,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        // DEV-340: a contact that a removal erased takes no record, as from
        // a view that is still open on it.
        if !is_group && self.is_ended_channel(conversation)? {
            return Err(Error::NotFound);
        }

        // IDN-025: a conversation with a key change that waits takes no
        // message before the answer of the user.
        if !is_group && self.key_change(conversation)?.is_some() {
            return Err(Error::Busy);
        }

        // A group record goes to the two replicas of its group queue and
        // on no pairwise channel (Part 11 §11.2).
        if is_group {
            let message = self.post_to_group(conversation, msg_id, app, now_ms, rng)?;
            self.auto_lock.touch(now_ms / 1_000);
            return Ok(message);
        }

        // DEV-215, DEV-245: the deadline of a timed message is in the
        // commit of the message. Thus no crash leaves a message of a timed
        // conversation that never expires.
        let seconds = self.timer_seconds(conversation)?;
        let open = self.open_mut()?;

        // IMP-024, IMP-025: the store holds the keyed form of `msg_id`.
        let reference = msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open.store.row_id(TableId::MESSAGE, &natural);
        let plain = stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            app,
        );
        let mut batch = open.store.begin();
        batch.put(TableId::MESSAGE, row, Some(conversation.0), &plain, rng)?;
        batch.put(OUTBOX, row, None, &outbox_row(), rng)?;
        if seconds > 0 {
            let deadline = Deadline::received(now_ms / 1_000, seconds);
            batch.put(
                timers::DEADLINES,
                row,
                Some(conversation.0),
                &timers::deadline_row(conversation, deadline.at),
                rng,
            )?;
        }

        batch.commit()?;

        let message = MsgRef(row);
        self.outgoing.push_back(Outgoing {
            message,
            conversation,
            app: app.to_vec(),
        });
        self.auto_lock.touch(now_ms / 1_000);

        Ok(message)
    }

    /// Stores a message with a file, and gives the file to the transfer
    /// task.
    fn send_file<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        msg_id: [u8; 16],
        file: crate::draft::DraftFile,
        caption: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        let message = self.store_file(conversation, msg_id, &file, caption, now_ms, rng)?;
        self.queue_upload(message, file);

        Ok(message)
    }

    /// Gives the file of a stored message to the transfer task.
    fn queue_upload(&mut self, message: MsgRef, file: crate::draft::DraftFile) {
        self.files.uploads.push_back(UploadJob {
            message,
            plain: file.plain,
            shape: file.shape,
        });
    }

    /// Stores a message with a file. The caller gives the file to the
    /// transfer task after this call. The record has no descriptor before
    /// the relays hold each chunk, thus it waits outside the send path
    /// until [`Client::upload_done`]. An error leaves the file with the
    /// caller.
    fn store_file<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        msg_id: [u8; 16],
        file: &crate::draft::DraftFile,
        caption: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        // DEV-340: as in `send_app`.
        if self.is_ended_channel(conversation)? {
            return Err(Error::NotFound);
        }
        self.refuse_observer(conversation, AppKind::Attachment)?;

        // The stored record holds the caption alone until the upload ends,
        // and the body with the descriptor takes its place then.
        let record = AppMessage {
            kind: AppKind::Attachment,
            msg_id,
            sent_at: now_ms,
            body: caption,
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app)?;

        // DEV-215: the deadline is in the commit of the message.
        let seconds = self.timer_seconds(conversation)?;
        let open = self.open_mut()?;
        let reference = msg_ref(&open.device_set_key, &msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open.store.row_id(TableId::MESSAGE, &natural);
        let plain = stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &app,
        );
        let mut batch = open.store.begin();
        batch.put(TableId::MESSAGE, row, Some(conversation.0), &plain, rng)?;
        batch.put(
            FILE_STATE,
            row,
            Some(conversation.0),
            &files::outgoing_state_row(
                &file.shape,
                u64::try_from(file.plain.len()).unwrap_or(u64::MAX),
                &FileExtras {
                    name: file.name.clone(),
                    preview: file.preview.clone(),
                },
            ),
            rng,
        )?;
        batch.put(FILE_DATA, row, Some(conversation.0), &file.plain, rng)?;
        if seconds > 0 {
            let deadline = Deadline::received(now_ms / 1_000, seconds);
            batch.put(
                timers::DEADLINES,
                row,
                Some(conversation.0),
                &timers::deadline_row(conversation, deadline.at),
                rng,
            )?;
        }

        batch.commit()?;
        self.auto_lock.touch(now_ms / 1_000);

        Ok(MsgRef(row))
    }

    /// Cancels a send that the send path did not take yet. The message
    /// leaves the store as a deletion on this device does, with each row
    /// of its file, and the chunks that the relays hold go (`ATT-161`).
    ///
    /// An edit or a deletion request is no message to cancel. Its change
    /// is in the store already, and a cancel would keep that change from
    /// the contact.
    pub fn cancel_send(&mut self, message: &MsgRef) -> Result<bool, Error> {
        if !self.outgoing.iter().any(|o| o.message == *message) {
            return Ok(false);
        }

        let held = self.open_ref()?.store.get(TableId::MESSAGE, &message.0)?;
        if let Some(plain) = held.map(Zeroizing::new) {
            if is_request(&plain)? {
                return Ok(false);
            }
        }

        match self.remove_message(message, true) {
            Ok(()) | Err(Error::NotFound) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// A stored record of this device in the form that goes again on the
    /// wire (`WIR-071`). After the first send the row holds the target of a
    /// reply, and the root of a thread, as a keyed reference. The row of
    /// that target holds its raw `msg_id`. A target that left the store
    /// keeps its reference, and the contact shows it as absent.
    pub(super) fn with_raw_targets(
        &self,
        conversation: ConversationId,
        app: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut out = app.to_vec();
        let store = &self.open_ref()?.store;
        let fields = [reply_field(app), thread_field(app)];
        for field in fields.into_iter().filter_map(Result::ok).flatten() {
            let Some(reference) = app.get(field.clone()) else {
                continue;
            };

            let natural = [conversation.0.as_slice(), reference].concat();
            let row = store.row_id(TableId::MESSAGE, &natural);
            let Some(target) = store.get(TableId::MESSAGE, &row)? else {
                continue;
            };

            let target = Zeroizing::new(target);
            let raw = target
                .get(MESSAGE_PREFIX..)
                .and_then(|held| AppMessage::parse(held, Channel::Group).ok())
                .map(|parsed| parsed.msg_id);
            if let (Some(raw), Some(place)) = (raw, out.get_mut(field)) {
                place.copy_from_slice(&raw);
            }
        }

        Ok(out)
    }

    /// The next record for the send path of the runtime.
    pub fn take_outgoing(&mut self) -> Option<Outgoing> {
        self.outgoing.pop_front()
    }

    /// The count of the sends of a record that waits for its relay, and
    /// the time of the first one in seconds (`NET-219`, `NET-220`). The
    /// store holds the two, thus they count across each run. A record that
    /// never left gives zero for both.
    pub fn send_counts(&self, message: &MsgRef) -> Result<(u32, u64), Error> {
        let store = &self.open_ref()?.store;
        Ok(store
            .get(OUTBOX, &message.0)?
            .map_or((0, 0), |row| outbox_sends(&row)))
    }

    /// One send of `message` left at `now`, in seconds, for each reason:
    /// the first send, and each one after a refusal or after no answer. A
    /// record that waits no more counts nothing.
    pub fn note_send<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let Some(row) = open.store.get(OUTBOX, &message.0)? else {
            return Ok(());
        };

        let (sends, first) = outbox_sends(&row);
        let first = if sends == 0 { now.max(1) } else { first };
        let mut batch = open.store.begin();
        batch.put(
            OUTBOX,
            message.0,
            None,
            &outbox_sent(sends.saturating_add(1), first),
            rng,
        )?;

        Ok(batch.commit()?)
    }

    /// Fails a message of this device and keeps its cause (`IMP-074`).
    pub fn fail<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        cause: crate::FailureCause,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.set_delivery_with(message, Delivery::Failed, Some(cause), rng)
    }

    /// The send path reports a delivery state of a message.
    pub fn set_delivery<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        delivery: Delivery,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.set_delivery_with(message, delivery, None, rng)
    }

    /// A delivery state and, for a failure, its cause, in one commit.
    fn set_delivery_with<R: CryptoRng + ?Sized>(
        &mut self,
        message: &MsgRef,
        delivery: Delivery,
        cause: Option<crate::FailureCause>,
        rng: &mut R,
    ) -> Result<(), Error> {
        // DEV-313: the notice of a revocation is no message, and its state
        // ends the channel of the revoked device.
        if self.notice_delivery(message, delivery, rng)? {
            return Ok(());
        }

        // Part 3 §3.2.6: the acknowledgment of a relay starts the silence
        // of the channel, which a record of the peer ends.
        if delivery == Delivery::Accepted {
            self.relay_accepted(message, rng)?;
        }

        let open = self.open_mut()?;
        let mut plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let conversation = conversation_of(&plain)?;
        let is_notice = plain
            .get(MESSAGE_PREFIX..)
            .and_then(|app| AppMessage::parse(app, Channel::Pairwise).ok())
            .is_some_and(|parsed| parsed.kind == AppKind::KeyChange);
        if is_request(&plain)? && !matches!(delivery, Delivery::Queued | Delivery::Failed) {
            // WIR-071: the request held a raw `msg_id` for its send, and a
            // relay has it now. No view showed the row.
            let mut batch = open.store.begin();
            batch.delete(TableId::MESSAGE, message.0);
            batch.delete(OUTBOX, message.0);

            // IDN-063: a relay took the key-change notice of this contact,
            // and it waits for no second send.
            if is_notice {
                batch.delete(reset::RESET_NOTICES, conversation.0);
            }
            return Ok(batch.commit()?);
        }

        // DEV-304: a state goes up only. A copy that went again reports
        // `accepted`, or fails, after a receipt named the first copy, and
        // the receipt stays.
        if matches!(
            info_of(&plain)?.delivery,
            Delivery::Delivered | Delivery::Read
        ) && !info_of(&plain)?.delivery.is_below(delivery)
        {
            let mut batch = open.store.begin();
            batch.delete(OUTBOX, message.0);
            return Ok(batch.commit()?);
        }

        // A failed record keeps its raw target, because the user can send it
        // again (`IMP-075`).
        if info_of(&plain)?.delivery == Delivery::Queued
            && !matches!(delivery, Delivery::Queued | Delivery::Failed)
        {
            // WIR-071: the raw target served the send, and its time ends.
            let app = plain.get_mut(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
            keep_reply_as_reference(app, &open.device_set_key)?;
        }
        write_delivery(&mut plain, delivery)?;
        let mut batch = open.store.begin();
        batch.put(
            TableId::MESSAGE,
            message.0,
            Some(conversation.0),
            &plain,
            rng,
        )?;
        if delivery != Delivery::Queued {
            // A relay took the record, or the ARQ stopped. It waits no more.
            batch.delete(OUTBOX, message.0);
        }

        match (delivery, cause) {
            (Delivery::Failed, Some(cause)) => {
                batch.put(FAILURE, message.0, None, &[cause as u8], rng)?;
            }
            (Delivery::Failed, None) => {}
            // A record that goes again, or that a relay took, fails no more.
            _ => batch.delete(FAILURE, message.0),
        }

        // IDN-063: a key-change notice that reached no relay goes again
        // after a new delay of its own, in the commit of the failure. No
        // view shows its row, thus no user could send it again.
        if delivery == Delivery::Failed && is_notice {
            let mut draw = [0u8; 8];
            rng.fill_bytes(&mut draw);
            let due = unix_now().saturating_add(
                umbra_core::identity::keychange::sweep_delay(u64::from_be_bytes(draw)).max(1),
            );
            let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
            let value =
                Zeroizing::new([conversation.0.as_slice(), &due.to_be_bytes(), app].concat());
            batch.put(
                reset::RESET_NOTICES,
                conversation.0,
                Some(conversation.0),
                &value,
                rng,
            )?;
        }

        batch.commit()?;
        if delivery != Delivery::Queued {
            self.limit_sends.remove(message);
        }

        self.events.push_back(Event::Delivery {
            message: *message,
            delivery,
        });

        // The view of the identity shows a notice that waits again.
        if delivery == Delivery::Failed && is_notice {
            self.events.push_back(Event::Conversations);
        }

        // DEV-114: the user sees an edit or a deletion that reached no relay.
        if delivery == Delivery::Failed {
            if let Some(is_delete) = change_kind(&plain)? {
                self.events.push_back(Event::ChangeFailed {
                    conversation,
                    is_delete,
                });
            }
        }

        // DEV-304: a message that no relay took ends on each device.
        if delivery == Delivery::Failed {
            self.publish_delivery(&message.0, delivery, rng)?;
        }

        Ok(())
    }

    /// The receive path gives one application record of a conversation.
    /// The client commits it before the runtime acknowledges it to the
    /// relay (`WIR-115`), and a record that the store holds gives no
    /// second event.
    pub fn receive<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        app: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<MsgRef, Error> {
        let parsed = AppMessage::parse(app, Channel::Pairwise)?;
        let open = self.open_mut()?;
        let reference = msg_ref(&open.device_set_key, &parsed.msg_id);
        let natural = [conversation.0.as_slice(), &reference].concat();
        let row = open.store.row_id(TableId::MESSAGE, &natural);
        let message = MsgRef(row);
        if open.store.get(TableId::MESSAGE, &row)?.is_some() {
            return Ok(message);
        }

        let plain = stored_message(
            INCOMING,
            Delivery::Delivered,
            conversation,
            open.stamp.next(now_ms),
            app,
        );
        let mut batch = open.store.begin();
        batch.put(TableId::MESSAGE, row, Some(conversation.0), &plain, rng)?;
        batch.commit()?;
        self.events.push_back(Event::Message {
            conversation,
            message,
        });

        Ok(message)
    }

    /// Whether the stream holds an event.
    pub fn has_event(&self) -> bool {
        !self.events.is_empty() || !self.groups.noted.is_empty()
    }

    /// The next event of the one stream from Rust to the platform.
    pub fn next_event(&mut self) -> Option<Event> {
        // A note of a roster comes after each event of the change that made
        // it, thus it takes no place before them.
        self.events
            .pop_front()
            .or_else(|| self.groups.noted.pop_first().map(|_| Event::Conversations))
    }

    /// Renders the text of a message into a sink of the platform, as
    /// UTF-16 code units. The plaintext leaves no copy on the Rust side
    /// after the call.
    pub fn render(&self, message: &MsgRef, sink: &mut dyn Sink) -> Result<(), Error> {
        let open = self.open_ref()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let bytes = shown_text(&plain)?;
        let text = core::str::from_utf8(bytes).map_err(|_| Error::Integrity)?;
        let mut units = Zeroizing::new(Vec::with_capacity(text.len()));
        units.extend(text.encode_utf16());
        sink.put(&units);

        Ok(())
    }

    /// The direction, the delivery state, and the send time of a message.
    pub fn info(&self, message: &MsgRef) -> Result<MessageInfo, Error> {
        let open = self.open_ref()?;
        let plain = Zeroizing::new(
            open.store
                .get(TableId::MESSAGE, &message.0)?
                .ok_or(Error::NotFound)?,
        );
        let mut info = info_of(&plain)?;
        info.file = self.file_info(message)?;
        info.expires_at = self.deadline_of(message)?.map(|deadline| deadline.at);
        info.mentions_me = open.store.get(groups::MENTIONED, &message.0)?.is_some();
        info.sender = self.group_sender(message)?;
        info.recovered = self.is_recovered(message)?;
        info.no_forward = self.forward_prohibited_of(&plain)?;

        // IMP-074: a failed message names its cause.
        if info.delivery == Delivery::Failed {
            info.failure = open
                .store
                .get(FAILURE, &message.0)?
                .and_then(|value| value.first().copied())
                .and_then(crate::FailureCause::from_byte);
        }

        if let Some((state, role)) = self.moderation_of(message)? {
            info.moderation = state;
            info.moderator_role = role;
        }

        info.revisions = match open.store.get(REVISION, &message.0)? {
            None => 0,
            Some(count) => *count.first().ok_or(Error::Integrity)?,
        };
        let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
        if let Some(field) = reply_field(app)? {
            let held: [u8; 16] = app
                .get(field)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Integrity)?;
            // A record that waits for its relay, or that failed, holds the
            // raw target still.
            let reference =
                if info.outgoing && matches!(info.delivery, Delivery::Queued | Delivery::Failed) {
                    msg_ref(&open.device_set_key, &held)
                } else {
                    held
                };
            // WIR-171, WIR-172: the target is a message of this conversation.
            let natural = [conversation_of(&plain)?.0.as_slice(), &reference].concat();
            let row = open.store.row_id(TableId::MESSAGE, &natural);
            info.reply = match open.store.get(TableId::MESSAGE, &row)? {
                Some(_) => ReplyTarget::Message(MsgRef(row)),
                None => ReplyTarget::Absent,
            };
        }

        // WIR-271, WIR-273: the root of the thread of a group record, in
        // its conversation alone.
        if let Some(field) = thread_field(app)? {
            let held: [u8; 16] = app
                .get(field)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Integrity)?;
            let reference =
                if info.outgoing && matches!(info.delivery, Delivery::Queued | Delivery::Failed) {
                    msg_ref(&open.device_set_key, &held)
                } else {
                    held
                };
            let natural = [conversation_of(&plain)?.0.as_slice(), &reference].concat();
            let row = open.store.row_id(TableId::MESSAGE, &natural);
            info.thread = open.store.get(TableId::MESSAGE, &row)?.map(|_| MsgRef(row));
        }

        Ok(info)
    }

    /// The raw `msg_id` of the root of the thread that a reply to `target`
    /// joins (`WIR-266` to `WIR-268`): the root of the target, or the
    /// target itself when it answers nothing, or none when the target is a
    /// reply outside each thread.
    fn thread_root_for(&self, target: &[u8], target_info: &MessageInfo) -> Result<[u8; 16], Error> {
        let app = target.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
        let parsed = AppMessage::parse(app, Channel::Group)?;
        if let Some(field) = thread_field(app)? {
            let held: [u8; 16] = app
                .get(field)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Integrity)?;
            // A record that waits for its relay holds the raw root.
            if target_info.outgoing
                && matches!(target_info.delivery, Delivery::Queued | Delivery::Failed)
            {
                return Ok(held);
            }
            let natural = [conversation_of(target)?.0.as_slice(), &held].concat();
            let store = &self.open_ref()?.store;
            let row = store.row_id(TableId::MESSAGE, &natural);
            let Some(root) = store.get(TableId::MESSAGE, &row)? else {
                return Ok([0; 16]);
            };

            let root = Zeroizing::new(root);
            let root_app = root.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
            return Ok(AppMessage::parse(root_app, Channel::Group)?.msg_id);
        }

        if reply_field(app)?.is_none() {
            return Ok(parsed.msg_id);
        }

        Ok([0; 16])
    }

    /// The messages of one conversation, as handles, in the order in which
    /// this device stored them. The row identifier is a keyed hash, thus
    /// the order of the store says nothing.
    pub fn messages(&self, conversation: ConversationId) -> Result<Vec<MsgRef>, Error> {
        let open = self.open_ref()?;
        let mut found = Vec::new();
        for (row, plain) in open.store.list(TableId::MESSAGE, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);

            // IMP-121: the plaintext names its owner.
            if conversation_of(&plain)? != conversation {
                return Err(Error::Integrity);
            }
            if is_request(&plain)? {
                continue;
            }

            let info = info_of(&plain)?;

            // DEV-031, DEV-032: the insertion stamp orders, and the row
            // breaks a tie.
            found.push((info.stored_at_ms, row));
        }

        found.sort_unstable();

        Ok(found.into_iter().map(|(_, row)| MsgRef(row)).collect())
    }

    /// Compares each table with its accumulator by a scan, outside the
    /// unlock path (`IDN-162`). A difference gives an
    /// [`Event::IntegrityFault`].
    pub fn audit(&mut self) -> Result<(), Error> {
        let open = self.open_ref()?;
        let tables = open.store.table_ids();
        if tables.iter().any(|table| open.store.audit(*table).is_err()) {
            self.events.push_back(Event::IntegrityFault);
            return Err(Error::Integrity);
        }

        Ok(())
    }

    /// Discards each pending reference older than `REF_ORPHAN_TTL` at
    /// `now` (`DEV-095`).
    fn sweep_pending_refs(&mut self, now: u64) -> Result<(), Error> {
        let mut gone = Vec::new();
        for (row, entry) in self.open_ref()?.store.list(PENDING, None)? {
            let entry = Zeroizing::new(entry);
            let at = entry
                .get(32..40)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes);
            if at.is_none_or(|at| now.saturating_sub(at) >= REF_ORPHAN_TTL) {
                gone.push(row);
            }
        }

        if gone.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in gone {
            batch.delete(PENDING, row);
        }

        Ok(batch.commit()?)
    }

    /// One step of the scan of `IDN-162` at `now`: one table, and a pass
    /// over each table of the store in each `AUDIT_PERIOD`. The platform
    /// tick calls it, thus no step holds the store for long.
    pub fn audit_step(&mut self, now: u64) -> Result<(), Error> {
        let tables = self.open_ref()?.store.table_ids();
        if self.audit.next == 0 && now.saturating_sub(self.audit.started) < AUDIT_PERIOD {
            return Ok(());
        }

        if self.audit.next == 0 {
            self.audit.started = now;

            // DEV-095: a pending reference above REF_ORPHAN_TTL goes, thus
            // an expired one takes no place under REF_ORPHAN_MAX.
            self.sweep_pending_refs(now)?;
        }

        let Some(table) = tables.get(self.audit.next).copied() else {
            self.audit.next = 0;
            return Ok(());
        };

        self.audit.next = self.audit.next.saturating_add(1);
        if self.open_ref()?.store.audit(table).is_err() {
            self.events.push_back(Event::IntegrityFault);
            return Err(Error::Integrity);
        }

        Ok(())
    }
}

/// The text that a view shows for a stored message: the text of a text
/// message, the caption of a file, or the question of a poll.
fn shown_text(plain: &[u8]) -> Result<&[u8], Error> {
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;

    // The text of a file is its caption (WIR-535). A file of this
    // device holds the caption alone until its upload ends.
    Ok(match parsed.kind {
        AppKind::Attachment => match umbra_wire::descriptor::AttachmentBody::parse(parsed.body) {
            Ok(body) => body.caption.map_or(&[][..], str::as_bytes),
            // A body that is no descriptor and no text shows no
            // caption, and the rest of the conversation shows.
            Err(_) if info_of(plain)?.outgoing && core::str::from_utf8(parsed.body).is_ok() => {
                parsed.body
            }
            Err(_) => &[][..],
        },
        // The mark of a timer change or of a policy change holds no
        // text.
        AppKind::ConversationTimer | AppKind::ForwardPolicy => &[][..],
        // The trace of a deletion of the conversation holds no text either.
        AppKind::Delete if tombstone_of(&parsed)? == Some(Tombstone::Cleared) => &[][..],
        // A poll shows its question.
        AppKind::Poll => umbra_wire::app::poll::Poll::parse(parsed.body)
            .map_or(&[][..], |poll| poll.question.as_bytes()),
        _ => text_of(&parsed)?,
    })
}

fn info_of(plain: &[u8]) -> Result<MessageInfo, Error> {
    let direction = *plain.first().ok_or(Error::Integrity)?;
    let delivery = plain
        .get(ROW_DELIVERY)
        .copied()
        .and_then(Delivery::from_byte);
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    let stored_at: [u8; 8] = plain
        .get(STORED_AT)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Integrity)?;
    let clock_at: [u8; 8] = plain
        .get(CLOCK_AT)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Integrity)?;

    Ok(MessageInfo {
        outgoing: direction == OUTGOING,
        stored_at_ms: u64::from_be_bytes(stored_at),
        clock_at_ms: u64::from_be_bytes(clock_at),
        delivery: delivery.ok_or(Error::Integrity)?,
        sent_at_ms: parsed.sent_at,
        // The store resolves the target: see `Client::info`.
        reply: ReplyTarget::None,
        deleted: tombstone_of(&parsed)? == Some(Tombstone::Placeholder),
        has_text: text_of(&parsed).is_ok(),
        // The store holds the count: see `Client::info`.
        revisions: 0,
        // The store holds the state of a file: see `Client::info`.
        file: None,
        timer: if parsed.kind == AppKind::ConversationTimer {
            timers::timer_body(parsed.body)
        } else {
            None
        },
        forward_policy: if parsed.kind == AppKind::ForwardPolicy {
            forward::policy_body(parsed.body)
        } else {
            None
        },
        cleared: tombstone_of(&parsed)? == Some(Tombstone::Cleared),
        // The store holds the policy: see `Client::info`.
        no_forward: false,
        // The store holds the deadline: see `Client::info`.
        expires_at: None,
        poll: parsed.kind == AppKind::Poll,
        // The store holds the mark: see `Client::info`.
        mentions_me: false,
        recovered: false,
        // The store resolves the root: see `Client::info`.
        thread: None,
        // WIR-177: the depth of a forward, and zero for an original.
        forward_depth: plain.get(MESSAGE_PREFIX..).map_or(0, forward::depth_of),
        // The store holds the cause: see `Client::info`.
        failure: None,
        // The store holds the state: see `Client::info`.
        moderation: 0,
        moderator_role: 0,
        // The store holds the sender: see `Client::info`.
        sender: None,
    })
}

/// Whether a stored row is a request of this device to its contact: a
/// deletion or an edit that waits for its relay. No view shows such a row.
/// An edit of the contact changes its target and is never a row.
fn is_request(plain: &[u8]) -> Result<bool, Error> {
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;

    // A reaction of the contact changes the reaction table and is never a row.
    // A group control object of Part 11 travels on a pairwise channel and
    // is no message of that conversation (`GRP-309`, `GRP-312`).
    Ok(matches!(
        parsed.kind,
        AppKind::Edit
            | AppKind::Reaction
            | AppKind::PollVote
            | AppKind::KeyChange
            | AppKind::RecoveryShare
            | AppKind::GroupControl
            | AppKind::KeyRequest
    ) || match tombstone_of(&parsed)? {
        Some(Tombstone::Request) => true,
        // The request of this device shows no row, and the trace of the
        // request of the contact shows one.
        Some(Tombstone::Cleared) => plain.first() == Some(&OUTGOING),
        _ => false,
    })
}

/// Whether a stored record is an edit (`false`) or a deletion request
/// (`true`) of this device, or none for another record.
fn change_kind(plain: &[u8]) -> Result<Option<bool>, Error> {
    let app = plain.get(MESSAGE_PREFIX..).ok_or(Error::Integrity)?;
    let parsed = AppMessage::parse(app, Channel::Pairwise)?;
    if parsed.kind == AppKind::Edit {
        return Ok(Some(false));
    }

    Ok((tombstone_of(&parsed)? == Some(Tombstone::Request)).then_some(true))
}

fn conversation_of(plain: &[u8]) -> Result<ConversationId, Error> {
    let bytes: [u8; 16] = plain
        .get(2..18)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Integrity)?;
    Ok(ConversationId(bytes))
}

/// One write of a batch.
// The batch borrows the store, thus each row identifier and each
// duplicate check comes first.
enum Planned {
    Put(TableId, RowId, Option<RowId>, Zeroizing<Vec<u8>>),
    Delete(TableId, RowId),
}

/// The newest write of this batch to a row: the value of a put, or
/// none for a deletion. The outer none is a row that the batch does
/// not touch, thus the store holds its value.
fn planned_row(
    planned: &[Planned],
    table: TableId,
    row: RowId,
) -> Option<Option<Zeroizing<Vec<u8>>>> {
    planned.iter().rev().find_map(|write| match write {
        Planned::Put(at_table, at, _, value) if *at_table == table && *at == row => {
            Some(Some(value.clone()))
        }
        Planned::Delete(at_table, at) if *at_table == table && *at == row => Some(None),
        _ => None,
    })
}

/// What the client reads before the plan of a batch borrows the store.
struct BatchContext {
    /// Whether this device owns the channels.
    owns: bool,
    device_peers: Vec<ConversationId>,
    /// The conversations whose records get a delivery receipt.
    sends_delivery: Vec<ConversationId>,
    blocked: Vec<ConversationId>,
    // IMP-167, IMP-168: a file above this size waits for a tap.
    limit: u64,
    now_ms: u64,
}

/// What the plan of one batch holds: the writes of the commit, the events,
/// and the records that a step after the commit takes.
#[derive(Default)]
struct BatchPlan<'a> {
    planned: Vec<Planned>,

    // The timer of each conversation, which a timer record of this
    // batch moves for each record after it (`DEV-203`).
    timers: BTreeMap<ConversationId, u32>,

    sync_bodies: Vec<(ConversationId, Vec<u8>)>,
    digests: Vec<DigestBody>,
    to_publish: Vec<(ConversationId, &'a [u8])>,
    handoffs: Vec<Outgoing>,
    wanted: Vec<DownloadJob>,
    control: Vec<(ConversationId, &'a [u8])>,

    // The requests of Part 11 §11.4.3 of a member that lacks an epoch.
    key_requests: Vec<(ConversationId, &'a [u8])>,
    votes: Vec<(ConversationId, &'a [u8], u16)>,
    key_changes: Vec<(ConversationId, &'a [u8])>,
    shares: Vec<(ConversationId, &'a [u8])>,
    intros: Vec<(ConversationId, &'a [u8])>,
    supplies: Vec<(ConversationId, &'a [u8])>,

    events: Vec<Event>,
    owner_fault: bool,
    target_fault: bool,
    delivered: Vec<(RowId, Delivery)>,

    // What this batch plans and the store does not hold yet. The plan
    // holds the count and the mark of each revised message, each
    // pending reference, and the reactions that each party adds to each
    // message.
    revised: BTreeMap<RowId, (u8, Option<SyncPlace>)>,
    pended: BTreeMap<RowId, (ConversationId, Zeroizing<Vec<u8>>)>,
    reacted: BTreeMap<(RowId, u8), usize>,

    // The reactions and the count of the pending references that the
    // store holds for each conversation. One read serves each record of
    // the batch. A contact sets the count of the records, and a read
    // for each one would cost the count times the size of the table.
    stored_reactions: BTreeMap<ConversationId, StoredReactions>,
    stored_pending: BTreeMap<ConversationId, usize>,

    // The forward policy of each conversation that this batch moves.
    forwards: BTreeMap<ConversationId, ForwardSetting>,

    // DEV-335: each deletion of a whole conversation, with its bound and
    // the count of the writes that this batch planned before it.
    clears: Vec<(ConversationId, &'a [u8], [u8; 16], usize)>,

    // The messages that a deletion of this batch overwrote, whose copies
    // for the other devices of the set go after the commit (`DEV-099`).
    erased: Vec<MsgRef>,

    // The newest message that a read receipt of this batch named, for
    // each conversation (`WIR-514`).
    read_up_to: BTreeMap<ConversationId, u64>,
}

/// One record of a batch that passed the first checks, with the facts that
/// each part of its plan reads.
struct Item<'a> {
    record: &'a Record,
    parsed: AppMessage<'a>,
    /// The place of a record that a sync channel gave.
    place: Option<SyncPlace>,
    /// Whether a copy of the record goes to the other devices of the set.
    publishes: bool,
    /// Whether this device sends the record for a peer that handed it over.
    handoff: bool,
    direction: u8,
}

/// The names of one message in the store.
struct Named {
    reference: [u8; 16],
    natural: Vec<u8>,
    row: RowId,
}

/// Gives the names of the message that `msg_id` names in a conversation.
fn named<B: Backend>(open: &Open<B>, conversation: ConversationId, msg_id: &[u8; 16]) -> Named {
    let reference = msg_ref(&open.device_set_key, msg_id);
    let natural = [conversation.0.as_slice(), &reference].concat();
    let row = open.store.row_id(TableId::MESSAGE, &natural);

    Named {
        reference,
        natural,
        row,
    }
}

/// What waited for a message before its arrival (`DEV-093`).
enum Waited {
    /// A deletion: the message makes no row.
    Deletion,
    /// An edit, with the text that the message takes.
    Edit(Zeroizing<Vec<u8>>),
    Nothing,
}

/// Plans the write of each change of the node state.
fn plan_changes<B: Backend>(open: &Open<B>, planned: &mut Vec<Planned>, changes: &[&StateChange]) {
    for change in changes {
        planned.push(match change {
            StateChange::Contact { contact, state } => Planned::Put(
                TableId::CONTACT,
                open.store.row_id(TableId::CONTACT, &contact.0),
                None,
                Zeroizing::new([contact.0.as_slice(), state].concat()),
            ),
            StateChange::Invitation { queue, state } => Planned::Put(
                INVITATION,
                open.store.row_id(INVITATION, queue),
                None,
                Zeroizing::new([queue.as_slice(), state].concat()),
            ),
            StateChange::InvitationEnded { queue } => {
                Planned::Delete(INVITATION, open.store.row_id(INVITATION, queue))
            }
            StateChange::NotifyQueue { queue, state } => Planned::Put(
                NOTIFY_STATE,
                open.store.row_id(NOTIFY_STATE, queue),
                None,
                Zeroizing::new([queue.as_slice(), state].concat()),
            ),
            StateChange::NotifyQueueEnded { queue } => {
                Planned::Delete(NOTIFY_STATE, open.store.row_id(NOTIFY_STATE, queue))
            }
            StateChange::RendezvousQueue { queue, state } => Planned::Put(
                discovery::RENDEZVOUS_STATE,
                open.store.row_id(discovery::RENDEZVOUS_STATE, queue),
                None,
                Zeroizing::new([queue.as_slice(), state].concat()),
            ),
            StateChange::RendezvousQueueEnded { queue } => Planned::Delete(
                discovery::RENDEZVOUS_STATE,
                open.store.row_id(discovery::RENDEZVOUS_STATE, queue),
            ),
        });
    }
}

/// Plans the writes of one record of a batch, or keeps the record for a
/// step after the commit. A record that changes nothing is one silent drop.
fn plan_record<'a, B: Backend>(
    open: &mut Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    record: &'a Record,
    place: Option<SyncPlace>,
) -> Result<(), Error> {
    let app = &record.app;
    let conversation = record.conversation;
    let from_user = record.from_user;

    // A record whose app does not parse is one silent drop, as
    // GRP-251 has it for a group. A fault here would end the commit
    // of the batch, and no ACK would leave. The relay would give
    // the record again at each connection, and one record of a
    // contact would stop the client for good.
    let Ok(parsed) = AppMessage::parse(app, Channel::Pairwise) else {
        return Ok(());
    };

    // DEV-052: a sync channel carries kind 0x20 alone, and no view
    // shows its records.
    if context.device_peers.contains(&conversation) {
        if parsed.kind == AppKind::DeviceSet {
            plan.sync_bodies.push((conversation, parsed.body.to_vec()));
        }
        return Ok(());
    }

    // DEV-050: kind 0x20 on a pairwise channel changes nothing.
    if parsed.kind == AppKind::DeviceSet {
        return Ok(());
    }

    // DIS-033, REL-008: the digest of a contact is no message, and
    // it compares after the batch. A body that does not parse goes.
    if parsed.kind == AppKind::TransparencyDigest {
        if !from_user && !context.blocked.contains(&conversation) {
            if let Ok(body) = DigestBody::parse(parsed.body) {
                plan.digests.push(body);
            }
        }
        return Ok(());
    }

    // WIR-176: a pairwise record names no member, and a poll that
    // does not parse is no poll (WIR-180 to WIR-182).
    // DEV-174: a rich record of a pairwise channel goes around a
    // text. Thus one around another kind, or around bytes that are
    // no UTF-8, is no message.
    let is_invalid = match parsed.kind {
        AppKind::Rich => RichRecord::parse(parsed.body, Channel::Pairwise).map_or(true, |rich| {
            rich.inner_kind != AppKind::Text || core::str::from_utf8(rich.inner_body).is_err()
        }),
        AppKind::Poll => Poll::parse(parsed.body).is_err(),
        _ => false,
    };
    if is_invalid {
        return Ok(());
    }

    // ABU-027 to ABU-030: the record of a blocked contact goes,
    // after its acknowledgment, with no view and no alert. A
    // delivery receipt keeps the rate that held before the block.
    // It names a record that the store would have kept as a
    // message, and no other one. Thus a typing record or an edit of
    // a blocked contact gets no receipt that it did not get before.
    if !from_user && context.blocked.contains(&conversation) {
        plan_blocked(open, context, plan, record, &parsed);
        return Ok(());
    }

    // DEV-247: the owner of the channels forwards no revision that it
    // rejected, thus the copy of an edit waits for its checks below.
    let publishes = !record.synced && context.owns;
    if publishes && parsed.kind != AppKind::Edit {
        plan.to_publish.push((conversation, app.as_slice()));
    }

    // The owner of the channels sends each record that a peer
    // handed to it. The record of an edit, a deletion, or a reaction
    // waits in a request row, as one of this device does.
    let handoff = record.synced && from_user && context.owns;

    // A row of the store reads back with its body, thus a handed
    // record whose body does not parse is one drop and no row.
    let is_unreadable = match parsed.kind {
        AppKind::Delete => DeleteBody::parse(parsed.body).is_err(),
        AppKind::Edit => EditBody::parse(parsed.body).is_err(),
        _ => false,
    };
    if handoff && is_unreadable {
        return Ok(());
    }

    let is_change = matches!(
        parsed.kind,
        AppKind::Reaction | AppKind::Edit | AppKind::Delete | AppKind::PollVote
    );
    if handoff
        && is_change
        && !plan_handoff_request(open, plan, record, &parsed.msg_id, context.now_ms)?
    {
        return Ok(());
    }
    let direction = if from_user { OUTGOING } else { INCOMING };
    let item = Item {
        record,
        parsed,
        place,
        publishes,
        handoff,
        direction,
    };

    if let Some(reported) = Delivery::of_receipt(item.parsed.kind) {
        return plan_receipt(open, plan, conversation, reported, item.parsed.body);
    }
    if keep_for_later(plan, &item) {
        return Ok(());
    }

    match item.parsed.kind {
        AppKind::Reaction => plan_reaction(open, plan, &item),
        AppKind::Edit => plan_edit(open, context, plan, &item),
        AppKind::Delete => plan_delete(open, context, plan, &item),
        _ => plan_message(open, context, plan, &item),
    }
}

/// Plans the delivery receipt of a record that this device holds.
fn plan_delivery_receipt<B: Backend>(
    open: &Open<B>,
    planned: &mut Vec<Planned>,
    conversation: ConversationId,
    msg_id: &[u8; 16],
    now_ms: u64,
) {
    let key = held_receipt_key(conversation, AppKind::DeliveryReceipt, msg_id);
    planned.push(Planned::Put(
        RECEIPT,
        open.store.row_id(RECEIPT, &key),
        Some(conversation.0),
        Zeroizing::new(held_receipt(
            conversation,
            AppKind::DeliveryReceipt,
            msg_id,
            now_ms / 1_000,
        )),
    ));
}

/// Takes the record of a blocked contact: a key request gets its answer,
/// and a record that the store would have kept gets its delivery receipt.
fn plan_blocked<'a, B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    record: &Record,
    parsed: &AppMessage<'a>,
) {
    let conversation = record.conversation;

    // WIR-339: a blocked contact that asks for a record of this
    // device gets the answer that it got before the block.
    if parsed.kind == AppKind::KeyRequest && !record.synced {
        plan.key_requests.push((conversation, parsed.body));
        return;
    }

    let is_kept = match parsed.kind {
        AppKind::Text | AppKind::Rich | AppKind::Attachment | AppKind::Poll => true,
        AppKind::ConversationTimer => timers::timer_body(parsed.body).is_some(),
        AppKind::ForwardPolicy => forward::policy_body(parsed.body).is_some(),
        _ => false,
    };
    if !record.synced && context.sends_delivery.contains(&conversation) && is_kept {
        plan_delivery_receipt(
            open,
            &mut plan.planned,
            conversation,
            &parsed.msg_id,
            context.now_ms,
        );
    }
}

/// Plans the request row of an edit, a deletion, a reaction, or a vote that
/// a peer handed to this device. The result is false for a record that the
/// batch or the store holds already.
fn plan_handoff_request<B: Backend>(
    open: &mut Open<B>,
    plan: &mut BatchPlan<'_>,
    record: &Record,
    msg_id: &[u8; 16],
    now_ms: u64,
) -> Result<bool, Error> {
    let conversation = record.conversation;
    let row = named(open, conversation, msg_id).row;
    let queued = plan.handoffs.iter().any(|held| held.message.0 == row);
    if queued || open.store.get(TableId::MESSAGE, &row)?.is_some() {
        return Ok(false);
    }

    plan.planned.push(Planned::Put(
        TableId::MESSAGE,
        row,
        Some(conversation.0),
        stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(now_ms),
            &record.app,
        ),
    ));
    plan.planned.push(Planned::Put(
        OUTBOX,
        row,
        None,
        Zeroizing::new(outbox_row()),
    ));
    plan.handoffs.push(Outgoing {
        message: MsgRef(row),
        conversation,
        app: record.app.clone(),
    });

    Ok(true)
}

/// Plans the delivery state of each message that a receipt names.
fn plan_receipt<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    conversation: ConversationId,
    reported: Delivery,
    body: &[u8],
) -> Result<(), Error> {
    // A receipt is no message. A body that does not parse
    // changes nothing, and it ends no batch.
    let targets = ReceiptBody::parse(body).map_or(Vec::new(), |body| body.targets);
    let mut named_rows = Vec::new();
    for target in targets {
        let row = named(open, conversation, &target).row;
        let Some(plain) = open.store.get(TableId::MESSAGE, &row)? else {
            continue;
        };
        let plain = Zeroizing::new(plain);

        // WIR-293: a receipt names a message of this device to
        // this peer.
        let Some(info) = target_info(&plain, &mut plan.target_fault, &mut plan.events)? else {
            continue;
        };
        if info.outgoing {
            named_rows.push((row, plain, info));
        }
    }

    if reported == Delivery::Read && !named_rows.is_empty() {
        // WIR-514: the peer saw each message up to the newest
        // one that the receipt names. The scan for them runs
        // after the loop, one time for each conversation. A
        // contact sends many receipts, and each one would read
        // each message of the conversation again.
        let mut up_to = 0;
        for (_, _, info) in &named_rows {
            up_to = up_to.max(info.stored_at_ms);
        }
        let newest = plan.read_up_to.entry(conversation).or_insert(0);
        *newest = (*newest).max(up_to);
    }

    for (row, mut plain, info) in named_rows {
        // A state goes up only.
        if !info.delivery.is_below(reported) {
            continue;
        }
        write_delivery(&mut plain, reported)?;
        plan.planned.push(Planned::Put(
            TableId::MESSAGE,
            row,
            Some(conversation.0),
            plain,
        ));
        plan.planned.push(Planned::Delete(OUTBOX, row));
        plan.delivered.push((row, reported));
        plan.events.push(Event::Delivery {
            message: MsgRef(row),
            delivery: reported,
        });
    }

    Ok(())
}

/// Keeps a record that is no message and that a step after the commit
/// takes, or raises the event of a typing record. The result says whether
/// the record was of such a kind.
fn keep_for_later<'a>(plan: &mut BatchPlan<'a>, item: &Item<'a>) -> bool {
    let record = item.record;
    let parsed = &item.parsed;
    let conversation = record.conversation;
    let from_user = record.from_user;

    if parsed.kind == AppKind::GroupControl {
        // The join flow of Part 11 §11.9.1 runs after this loop,
        // because it reads and writes groups of its own. The device
        // that owns the channels runs it.
        if !record.synced {
            plan.control.push((conversation, parsed.body));
        }
        return true;
    }

    if parsed.kind == AppKind::KeyRequest {
        if !record.synced {
            plan.key_requests.push((conversation, parsed.body));
        }
        return true;
    }

    // WIR-459: the supply of a request of scope 0x01 comes on the
    // channel of the request, and it is no message.
    if parsed.kind == AppKind::KeySupply {
        if !from_user && !record.synced {
            plan.supplies.push((conversation, parsed.body));
        }
        return true;
    }

    // WIR-287: a typing record of the contact moves a state of the
    // view, and no store holds it. A group takes none (GRP-300).
    if parsed.kind == AppKind::Typing {
        if !from_user && !record.synced {
            if let Ok(state) = TypingState::parse(parsed.body) {
                plan.events.push(Event::Typing {
                    conversation,
                    is_typing: state == TypingState::Started,
                });
            }
        }
        return true;
    }

    // IDN-059: a key-change notice of the contact comes on its
    // receiving chain, and it waits for the user. It is no message.
    if parsed.kind == AppKind::KeyChange {
        if !from_user {
            plan.key_changes.push((conversation, parsed.body));
        }
        return true;
    }

    // WIR-196, WIR-358: a contact share is no message, and a request
    // or an offer waits for the user.
    if parsed.kind == AppKind::ContactShare {
        if !from_user && !record.synced {
            plan.intros.push((conversation, parsed.body));
        }
        return true;
    }

    // IDN-189: a share of a contact is no message, and this device
    // holds it for the day that contact needs it.
    if parsed.kind == AppKind::RecoveryShare {
        if !from_user {
            plan.shares.push((conversation, parsed.body));
        }
        return true;
    }

    if parsed.kind == AppKind::PollVote {
        // A vote is no message: it moves the count of its poll
        // after the batch.
        let voter = if from_user {
            polls::VOTER_SELF
        } else {
            polls::VOTER_PEER
        };
        plan.votes.push((conversation, parsed.body, voter));
        return true;
    }

    false
}

/// Reads the reactions of a conversation into the plan, one time for the
/// batch.
fn load_reactions<B: Backend>(
    open: &Open<B>,
    stored_reactions: &mut BTreeMap<ConversationId, StoredReactions>,
    conversation: ConversationId,
) -> Result<(), Error> {
    if let Entry::Vacant(vacant) = stored_reactions.entry(conversation) {
        let listed = open.store.list(REACTION, Some(&conversation.0))?;
        vacant.insert(
            listed
                .into_iter()
                .map(|(held, other)| (held, Zeroizing::new(other)))
                .collect(),
        );
    }

    Ok(())
}

/// Counts the pending references of a conversation: those of the store,
/// which one read gives for the batch, and those of this batch.
fn pending_count<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    conversation: ConversationId,
) -> Result<usize, Error> {
    let stored = match plan.stored_pending.get(&conversation) {
        Some(count) => *count,
        None => {
            let count = open.store.count(PENDING, Some(&conversation.0))?;
            plan.stored_pending.insert(conversation, count);
            count
        }
    };

    Ok(stored.saturating_add(
        plan.pended
            .values()
            .filter(|(held, _)| *held == conversation)
            .count(),
    ))
}

/// Plans the row of a reaction that a record adds or removes.
fn plan_reaction<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
) -> Result<(), Error> {
    let conversation = item.record.conversation;
    let direction = item.direction;

    // A reaction is no message. One that does not parse, one
    // with a text in the place of an emoji, and one to a message
    // that this device does not hold change nothing (`WIR-282`).
    let Ok(reaction) = ReactionBody::parse(item.parsed.body) else {
        return Ok(());
    };
    if !is_emoji(reaction.emoji) {
        return Ok(());
    }

    let Named {
        reference,
        row: target,
        ..
    } = named(open, conversation, &reaction.target);

    // A target that came earlier in this batch is in the plan.
    let held = match planned_row(&plan.planned, TableId::MESSAGE, target) {
        Some(held) => held,
        None => open
            .store
            .get(TableId::MESSAGE, &target)?
            .map(Zeroizing::new),
    };
    let Some(held) = held else {
        return Ok(());
    };
    let Some(info) = target_info(&held, &mut plan.target_fault, &mut plan.events)? else {
        return Ok(());
    };
    if info.deleted || is_request(&held)? {
        return Ok(());
    }

    let plain = reaction_row(conversation, &reference, direction, reaction.emoji);
    let row = open.store.row_id(REACTION, &plain);
    let exists = match planned_row(&plan.planned, REACTION, row) {
        Some(held) => held.is_some(),
        None => open.store.get(REACTION, &row)?.is_some(),
    };
    match reaction.action {
        ReactionAction::Add if !exists => {
            load_reactions(open, &mut plan.stored_reactions, conversation)?;

            let prefix = [reference.as_slice(), &[direction]].concat();
            let of_contact = plan
                .stored_reactions
                .get(&conversation)
                .map_or(0, |listed| {
                    listed
                        .iter()
                        .filter(|(_, other)| {
                            other.get(16..REACTION_PREFIX) == Some(prefix.as_slice())
                        })
                        .count()
                });

            // The reactions that this batch adds count too.
            let added = plan.reacted.entry((target, direction)).or_insert(0usize);
            if of_contact.saturating_add(*added) >= REACTIONS_MAX {
                return Ok(());
            }
            *added = added.saturating_add(1);
            plan.planned.push(Planned::Put(
                REACTION,
                row,
                Some(conversation.0),
                Zeroizing::new(plain),
            ));
        }
        // WIR-281: the same sender, emoji, and target.
        ReactionAction::Remove if exists => plan.planned.push(Planned::Delete(REACTION, row)),
        _ => return Ok(()),
    }

    plan.events.push(Event::Reacted {
        conversation,
        message: MsgRef(target),
    });

    Ok(())
}

/// Plans an edit: it revises a target that the batch or the store holds,
/// or it holds the edit for a target that did not arrive.
fn plan_edit<'a, B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    item: &Item<'a>,
) -> Result<(), Error> {
    // An edit is no message. A body that does not parse
    // changes nothing.
    let Ok(edit) = EditBody::parse(item.parsed.body) else {
        return Ok(());
    };

    let target = named(open, item.record.conversation, &edit.target);
    let row = target.row;

    // A target that came earlier in this batch is in the plan.
    let held = match planned_row(&plan.planned, TableId::MESSAGE, row) {
        Some(held) => held,
        None => open.store.get(TableId::MESSAGE, &row)?.map(Zeroizing::new),
    };
    match held {
        Some(plain) => revise_message(open, context, plan, item, row, &plain, edit.new_body),
        // DEV-093: the target did not arrive yet. A deletion
        // that waits for the same target stays.
        None => hold_edit(open, context, plan, item, &target, edit.new_body),
    }
}

/// Plans the new text of a message that an edit names, after the checks of
/// the edit.
fn revise_message<'a, B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    item: &Item<'a>,
    row: RowId,
    plain: &[u8],
    new_body: &str,
) -> Result<(), Error> {
    let record = item.record;
    let conversation = record.conversation;
    let place = item.place;

    let Some(info) = target_info(plain, &mut plan.target_fault, &mut plan.events)? else {
        return Ok(());
    };

    // An earlier edit of this batch moved the count and
    // the mark, and the store does not hold them yet.
    let held = match plan.revised.get(&row) {
        Some(held) => *held,
        None => revision_of(open.store.get(REVISION, &row)?.as_deref())?,
    };
    let (count, mark) = held;

    // WIR-082: the sender of the target alone. DEV-087:
    // inside the window from the store time of this
    // device. DEV-088: below the limit. DEV-246: a copy
    // from a sync channel passed the checks of the
    // device that took the revision. This device
    // measures no window and no limit for it.
    let in_window = context.now_ms.saturating_sub(info.clock_at_ms) < EDIT_WINDOW_MS;
    if info.outgoing != record.from_user
        || info.deleted
        || (!record.synced && (!in_window || count >= EDIT_MAX))
    {
        return Ok(());
    }

    // DEV-034, DEV-035: a copy at or below the newest
    // revision that its source gave is an older text.
    // It never takes the place of a newer one. The
    // counters of two sources do not compare.
    let is_older = matches!(
        (place, mark),
        (Some((source, counter)), Some((held, newest)))
            if source == held && counter <= newest
    );
    if is_older {
        return Ok(());
    }

    // WIR-260: a target with no text takes no edit. The
    // plan holds the text of an earlier edit of this
    // batch.
    let Ok(changed) = row_with_text(plain, new_body.as_bytes()) else {
        return Ok(());
    };

    if item.publishes {
        plan.to_publish.push((conversation, record.app.as_slice()));
    }

    // The earlier text goes: the row gets a new key.
    plan.planned.push(Planned::Put(
        TableId::MESSAGE,
        row,
        Some(conversation.0),
        changed,
    ));
    let next = (count.saturating_add(1), place.or(mark));
    plan.revised.insert(row, next);
    plan.planned
        .push(Planned::Put(REVISION, row, None, revision_row(next)));
    plan.events.push(Event::Edited {
        conversation,
        message: MsgRef(row),
    });

    Ok(())
}

/// Holds an edit whose target did not arrive yet (`DEV-093`).
fn hold_edit<'a, B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    item: &Item<'a>,
    target: &Named,
    new_body: &str,
) -> Result<(), Error> {
    let record = item.record;
    let conversation = record.conversation;

    let pending = open
        .store
        .row_id(PENDING, &pending_key(&target.natural, record.from_user));
    let is_deleted = match plan.pended.get(&pending) {
        Some((_, entry)) => entry.len() == PENDING_ROW_LEN,
        None => open
            .store
            .get(PENDING, &pending)?
            .is_some_and(|entry| entry.len() == PENDING_ROW_LEN),
    };

    // DEV-095: the entries of this batch count too.
    let held = pending_count(open, plan, conversation)?;
    if is_deleted || held >= REF_ORPHAN_MAX {
        return Ok(());
    }

    if item.publishes {
        plan.to_publish.push((conversation, record.app.as_slice()));
    }

    let entry = Zeroizing::new(
        [
            conversation.0.as_slice(),
            &target.reference,
            &(context.now_ms / 1_000).to_be_bytes(),
            new_body.as_bytes(),
        ]
        .concat(),
    );
    plan.pended.insert(pending, (conversation, entry.clone()));
    plan.planned
        .push(Planned::Put(PENDING, pending, Some(conversation.0), entry));

    Ok(())
}

/// Plans a deletion: it keeps the order to clear a conversation, it erases
/// each target that the batch or the store holds, and it holds the deletion
/// for a target that did not arrive.
fn plan_delete<'a, B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    item: &Item<'a>,
) -> Result<(), Error> {
    let record = item.record;
    let conversation = record.conversation;
    let from_user = record.from_user;

    // A deletion is no message. WIR-084: a contact deletes for
    // the other party, and a record of another scope, or one
    // that does not parse, changes nothing.
    let body = DeleteBody::parse(item.parsed.body).ok();

    // DEV-335: the contact deletes the whole conversation after
    // this batch. A copy of a request of the user is no order:
    // the deletions of scope 0x01 of DEV-333 reach this device.
    if let Some(body) = body
        .as_ref()
        .filter(|body| body.scope == DeleteScope::Conversation)
    {
        if let (false, Some(bound)) = (from_user, body.targets.first()) {
            plan.clears.push((
                conversation,
                record.app.as_slice(),
                *bound,
                plan.planned.len(),
            ));
        }
        return Ok(());
    }
    let targets = match body {
        Some(body) if body.scope == DeleteScope::OtherParty => body.targets,
        _ => Vec::new(),
    };
    for msg_id in targets {
        let target = named(open, conversation, &msg_id);

        // A target that came earlier in this batch is in the
        // plan, and the store does not hold it yet.
        let held = match planned_row(&plan.planned, TableId::MESSAGE, target.row) {
            Some(held) => held,
            None => open
                .store
                .get(TableId::MESSAGE, &target.row)?
                .map(Zeroizing::new),
        };
        match held {
            Some(plain) => erase_message(open, plan, item, &target, msg_id, &plain)?,
            // DEV-093: the target did not arrive yet.
            None => hold_deletion(open, context, plan, item, &target)?,
        }
    }

    Ok(())
}

/// Plans the placeholder of a message that its sender deleted, and takes
/// each row and each step of this batch that the message had.
fn erase_message<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
    target: &Named,
    msg_id: [u8; 16],
    plain: &[u8],
) -> Result<(), Error> {
    let conversation = item.record.conversation;
    let reference = target.reference;
    let row = target.row;

    // DEV-081, DEV-085: the contact names a message
    // that the contact sent, and no other one.
    let Some(info) = target_info(plain, &mut plan.target_fault, &mut plan.events)? else {
        return Ok(());
    };
    if info.outgoing != item.record.from_user || info.deleted {
        return Ok(());
    }

    plan.planned.push(Planned::Put(
        TableId::MESSAGE,
        row,
        Some(conversation.0),
        placeholder_of(plain)?,
    ));

    // A placeholder holds no reaction, no vote, no
    // poll, and no deadline.
    let mut gone: Vec<(TableId, RowId)> = Vec::new();
    load_reactions(open, &mut plan.stored_reactions, conversation)?;
    for (held, other) in plan
        .stored_reactions
        .get(&conversation)
        .into_iter()
        .flatten()
    {
        if other.get(16..32) == Some(reference.as_slice()) {
            gone.push((REACTION, *held));
        }
    }
    for write in &plan.planned {
        if let Planned::Put(table, held, _, other) = write {
            if *table == REACTION && other.get(16..32) == Some(reference.as_slice()) {
                gone.push((REACTION, *held));
            }
        }
    }

    for (held, other) in open.store.list(polls::VOTES, Some(&conversation.0))? {
        if other.get(16..32) == Some(row.as_slice()) {
            gone.push((polls::VOTES, held));
        }
    }

    // The contact uploaded the file, thus this device
    // holds no credential that erases a chunk. A
    // message of the user from another device leaves
    // no relay now.
    for table in [
        REVISION,
        FILE_STATE,
        FILE_DATA,
        polls::POLLS,
        timers::DEADLINES,
        OUTBOX,
    ] {
        gone.push((table, row));
    }
    plan.planned.extend(
        gone.into_iter()
            .map(|(table, held)| Planned::Delete(table, held)),
    );
    let message = MsgRef(row);
    plan.wanted.retain(|job| job.message != message);
    plan.handoffs.retain(|held| held.message != message);

    // DEV-099: no copy of the content goes to the
    // other devices of the set.
    plan.to_publish.retain(|(held, copy)| {
        *held != conversation
            || AppMessage::parse(copy, Channel::Pairwise).map_or(true, |copy| copy.msg_id != msg_id)
    });

    // A message of this batch raises no alert now.
    plan.events
        .retain(|event| !matches!(event, Event::Message { message: m, .. } if *m == message));
    plan.events.push(Event::Deleted {
        conversation,
        message,
    });
    plan.erased.push(message);

    Ok(())
}

/// Holds a deletion whose target did not arrive yet (`DEV-093`).
fn hold_deletion<B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
    target: &Named,
) -> Result<(), Error> {
    let conversation = item.record.conversation;

    let held = pending_count(open, plan, conversation)?;
    if held >= REF_ORPHAN_MAX {
        return Ok(());
    }

    let pending = open.store.row_id(
        PENDING,
        &pending_key(&target.natural, item.record.from_user),
    );
    let entry = Zeroizing::new(
        [
            conversation.0.as_slice(),
            &target.reference,
            &(context.now_ms / 1_000).to_be_bytes(),
        ]
        .concat(),
    );
    plan.pended.insert(pending, (conversation, entry.clone()));
    plan.planned
        .push(Planned::Put(PENDING, pending, Some(conversation.0), entry));

    Ok(())
}

/// Plans the rows of a record that the store keeps as a message.
fn plan_message<'a, B: Backend>(
    open: &mut Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'a>,
    item: &Item<'a>,
) -> Result<(), Error> {
    let record = item.record;
    let parsed = &item.parsed;
    let conversation = record.conversation;

    let target = named(open, conversation, &parsed.msg_id);
    let row = target.row;
    let message = MsgRef(row);

    let edited_text = match waited_change(open, plan, &target, record.from_user, context.now_ms)? {
        Waited::Deletion => return Ok(()),
        Waited::Edit(text) => Some(text),
        Waited::Nothing => None,
    };

    let in_batch = plan.events.iter().any(|event| {
        matches!(
            event,
            Event::Message { message: m, .. } | Event::Delivery { message: m, .. }
                if *m == message
        )
    });
    if in_batch || open.store.get(TableId::MESSAGE, &row)?.is_some() {
        return Ok(());
    }

    // DEV-205: either party sets the timer, and the record stays in
    // the conversation as the mark of the change (`DEV-207`).
    if parsed.kind == AppKind::ConversationTimer && !plan_timer(open, context, plan, item) {
        return Ok(());
    }

    // DEV-321, DEV-323: each party sets the policy of its own
    // messages, and an older record changes nothing and is no row.
    if parsed.kind == AppKind::ForwardPolicy && !plan_forward_policy(open, plan, item)? {
        return Ok(());
    }

    // DEV-208, DEV-244: the period runs from the receive time here,
    // and a sync copy brings the rest of its own.
    let now = context.now_ms / 1_000;
    let deadline = if !timers::is_timed_kind(parsed.kind) {
        None
    } else if record.synced {
        (record.expires_in > 0).then(|| Deadline::from_sync(now, record.expires_in))
    } else {
        plan.timers
            .get(&conversation)
            .filter(|seconds| **seconds > 0)
            .map(|seconds| Deadline::received(now, *seconds))
    };
    if let Some(deadline) = deadline {
        plan.planned.push(Planned::Put(
            timers::DEADLINES,
            row,
            Some(conversation.0),
            timers::deadline_row(conversation, deadline.at),
        ));
    }

    if item.handoff {
        plan_handoff_message(open, context, plan, item, row);
        return Ok(());
    }

    plan_kept_message(open, context, plan, item, row, edited_text)
}

/// Takes the deletion or the edit that waited for a message, and plans the
/// end of its entry.
fn waited_change<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    target: &Named,
    from_user: bool,
    now_ms: u64,
) -> Result<Waited, Error> {
    let natural = &target.natural;

    // A deletion that came first takes the message at its arrival:
    // the view shows nothing at that position (Part 7 §7.5.6).
    // DEV-093: the entry of the party that sent the message alone.
    // Thus an edit or a deletion of the contact takes no record of
    // the user. An entry of an earlier build names no direction,
    // and it came from the contact.
    let mut pending = open.store.row_id(PENDING, &pending_key(natural, from_user));
    let mut waiting = match plan.pended.remove(&pending) {
        Some((_, entry)) => Some(entry),
        None => open.store.get(PENDING, &pending)?.map(Zeroizing::new),
    };
    if waiting.is_none() && !from_user {
        pending = open.store.row_id(PENDING, natural);
        waiting = open.store.get(PENDING, &pending)?.map(Zeroizing::new);
    }

    // DEV-093: a deletion of another device of the user came first.
    // It takes the message, and an edit that waits goes with it.
    let own = open.store.row_id(PENDING, &own_pending_key(natural));
    if let Some(entry) = open.store.get(PENDING, &own)?.map(Zeroizing::new) {
        plan.planned.push(Planned::Delete(PENDING, own));
        let at = entry
            .get(32..PENDING_ROW_LEN)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map_or(0, u64::from_be_bytes);
        if (now_ms / 1_000).saturating_sub(at) < REF_ORPHAN_TTL {
            if waiting.is_some() {
                plan.planned.push(Planned::Delete(PENDING, pending));
            }
            return Ok(Waited::Deletion);
        }
    }

    let mut waited = Waited::Nothing;
    if let Some(entry) = waiting {
        let at: [u8; 8] = entry
            .get(32..PENDING_ROW_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        plan.planned.push(Planned::Delete(PENDING, pending));

        // DEV-095: an entry above its time counts for nothing.
        if (now_ms / 1_000).saturating_sub(u64::from_be_bytes(at)) < REF_ORPHAN_TTL {
            let text = entry.get(PENDING_ROW_LEN..).ok_or(Error::Integrity)?;

            // An entry with no text is a deletion.
            if text.is_empty() {
                return Ok(Waited::Deletion);
            }

            waited = Waited::Edit(Zeroizing::new(text.to_vec()));
        }
    }

    Ok(waited)
}

/// Plans the timer that a timer record sets. The result is false for a
/// record whose body gives no timer.
fn plan_timer<B: Backend>(
    open: &Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
) -> bool {
    let conversation = item.record.conversation;
    let Some(seconds) = timers::timer_body(item.parsed.body) else {
        return false;
    };

    plan.timers.insert(conversation, seconds);
    let setting = TimerSetting {
        seconds,
        set_at_ms: context.now_ms,
        by_user: item.record.from_user,
    };
    plan.planned.push(Planned::Put(
        timers::TIMERS,
        open.store.row_id(timers::TIMERS, &conversation.0),
        Some(conversation.0),
        setting.encode(),
    ));

    true
}

/// Plans the forward policy that a policy record sets. The result is false
/// for a record that does not parse and for one that changes nothing.
fn plan_forward_policy<B: Backend>(
    open: &Open<B>,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
) -> Result<bool, Error> {
    let conversation = item.record.conversation;
    let Ok(policy) = umbra_wire::app::signal::ForwardPolicy::parse(item.parsed.body) else {
        return Ok(false);
    };

    let mut setting = match plan.forwards.get(&conversation) {
        Some(held) => *held,
        None => forward::setting_in(&open.store, conversation)?,
    };
    if !setting.take(&policy, item.record.from_user) {
        return Ok(false);
    }

    plan.forwards.insert(conversation, setting);
    plan.planned.push(Planned::Put(
        forward::FORWARD_POLICY,
        open.store.row_id(forward::FORWARD_POLICY, &conversation.0),
        Some(conversation.0),
        setting.encode(),
    ));

    Ok(true)
}

/// Plans the rows of a message that a peer handed to this device for its
/// send.
fn plan_handoff_message<B: Backend>(
    open: &mut Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
    row: RowId,
) {
    let record = item.record;
    let conversation = record.conversation;
    let message = MsgRef(row);

    // The record goes as the peer wrote it: its reply target
    // becomes a reference at the send (`WIR-071`).
    plan.planned.push(Planned::Put(
        TableId::MESSAGE,
        row,
        Some(conversation.0),
        stored_message(
            OUTGOING,
            Delivery::Queued,
            conversation,
            open.stamp.next(context.now_ms),
            &record.app,
        ),
    ));
    plan.planned.push(Planned::Put(
        OUTBOX,
        row,
        None,
        Zeroizing::new(outbox_row()),
    ));
    if item.parsed.kind == AppKind::Attachment {
        let (state, _) = files::incoming_state_row(item.parsed.body, 0);
        plan.planned.push(Planned::Put(
            FILE_STATE,
            row,
            Some(conversation.0),
            Zeroizing::new(state),
        ));
    }

    plan.handoffs.push(Outgoing {
        message,
        conversation,
        app: record.app.clone(),
    });
    plan.events.push(Event::Delivery {
        message,
        delivery: Delivery::Queued,
    });
}

/// Plans the rows of a message that this device keeps, and its event.
fn plan_kept_message<B: Backend>(
    open: &mut Open<B>,
    context: &BatchContext,
    plan: &mut BatchPlan<'_>,
    item: &Item<'_>,
    row: RowId,
    edited_text: Option<Zeroizing<Vec<u8>>>,
) -> Result<(), Error> {
    let record = item.record;
    let parsed = &item.parsed;
    let conversation = record.conversation;
    let from_user = record.from_user;
    let now_ms = context.now_ms;
    let now = now_ms / 1_000;
    let message = MsgRef(row);

    let mut kept = Zeroizing::new(record.app.clone());

    // An edit that came first gives the message its text and the
    // edited mark. A target with no text keeps what it has.
    if let Some(text) = edited_text {
        if let Ok(changed) = with_text(&kept, &text) {
            kept = changed;
            plan.revised.insert(row, (1, None));
            plan.planned
                .push(Planned::Put(REVISION, row, None, Zeroizing::new(vec![1])));
        }
    }

    keep_reply_as_reference(&mut kept, &open.device_set_key)?;

    // A record of the user from another device left the owner of
    // the channels, or waits there.
    let delivery = if from_user {
        Delivery::Accepted
    } else {
        Delivery::Delivered
    };
    plan.planned.push(Planned::Put(
        TableId::MESSAGE,
        row,
        Some(conversation.0),
        stored_message(
            item.direction,
            delivery,
            conversation,
            open.stamp.next(now_ms),
            &kept,
        ),
    ));

    // WIR-187: the period of a poll runs from its receive time.
    if parsed.kind == AppKind::Poll {
        let open_seconds = Poll::parse(parsed.body).map_or(0, |poll| poll.open_seconds);
        plan.planned.push(Planned::Put(
            polls::POLLS,
            row,
            Some(conversation.0),
            polls::poll_row(conversation, open_seconds, now),
        ));
    }

    if parsed.kind == AppKind::Attachment {
        let (state, descriptor) = files::incoming_state_row(parsed.body, context.limit);
        plan.planned.push(Planned::Put(
            FILE_STATE,
            row,
            Some(conversation.0),
            Zeroizing::new(state),
        ));
        if let Some(descriptor) = descriptor {
            plan.wanted.push(DownloadJob {
                message,
                descriptor: Box::new(descriptor),
            });
        }
    }

    // A record of the user raises no alert.
    plan.events.push(if from_user {
        Event::Delivery { message, delivery }
    } else {
        Event::Message {
            conversation,
            message,
        }
    });

    // NET-041: this device holds the message now.
    if !record.synced && context.sends_delivery.contains(&conversation) {
        plan_delivery_receipt(
            open,
            &mut plan.planned,
            conversation,
            &parsed.msg_id,
            now_ms,
        );
    }

    Ok(())
}

/// Plans the read state of each message up to the newest one that a read
/// receipt of the batch named (`WIR-514`).
fn plan_reads<B: Backend>(open: &Open<B>, plan: &mut BatchPlan<'_>) -> Result<(), Error> {
    for (conversation, up_to) in core::mem::take(&mut plan.read_up_to) {
        for (row, plain) in open.store.list(TableId::MESSAGE, Some(&conversation.0))? {
            let plain = Zeroizing::new(plain);

            // IMP-121: the plaintext names its owner. A receipt of this
            // contact moves no record of another conversation. Such a
            // row is a fault of the file that the user learns of one
            // time (`IDN-039`). It ends no batch. A batch that failed
            // for it would acknowledge no record, and each receipt of
            // this contact would come again at each run.
            if conversation_of(&plain).ok() != Some(conversation) {
                if !plan.owner_fault {
                    plan.owner_fault = true;
                    plan.events.push(Event::IntegrityFault);
                }
                continue;
            }

            // A message that no relay took is not one that the peer saw.
            let Some(info) = target_info(&plain, &mut plan.target_fault, &mut plan.events)? else {
                continue;
            };
            let is_sent = matches!(info.delivery, Delivery::Accepted | Delivery::Delivered);
            if !info.outgoing || !is_sent || info.stored_at_ms > up_to {
                continue;
            }

            // The receipt changes the state of the newest value of the
            // row in this batch, thus it puts back no earlier text.
            let mut plain = match planned_row(&plan.planned, TableId::MESSAGE, row) {
                Some(Some(value)) => value,
                Some(None) => continue,
                None => plain,
            };
            let Some(newest) = target_info(&plain, &mut plan.target_fault, &mut plan.events)?
            else {
                continue;
            };
            if !newest.delivery.is_below(Delivery::Read) {
                continue;
            }

            write_delivery(&mut plain, Delivery::Read)?;
            plan.planned.push(Planned::Put(
                TableId::MESSAGE,
                row,
                Some(conversation.0),
                plain,
            ));
            plan.planned.push(Planned::Delete(OUTBOX, row));
            plan.delivered.push((row, Delivery::Read));
            plan.events.push(Event::Delivery {
                message: MsgRef(row),
                delivery: Delivery::Read,
            });
        }
    }

    Ok(())
}

/// The rows of the record copies of one batch.
type PendingCopies = Vec<(RowId, Zeroizing<Vec<u8>>)>;

/// Makes the row of each record copy that waits for the other devices of
/// the set.
fn pending_copies<B: Backend>(
    open: &Open<B>,
    to_publish: &[(ConversationId, &[u8])],
    now_ms: u64,
) -> Result<PendingCopies, Error> {
    // DEV-268, DEV-293: each record of a contact goes to each device of
    // the set, and its copy waits in the same commit as the record. Each
    // copy holds its place: the time of this commit, above each copy
    // that an earlier commit left, and its index in the batch.
    let mut order_ms = now_ms;
    if !to_publish.is_empty() {
        for (_, held) in open.store.list(PUBLISH_PENDING, None)? {
            let held = Zeroizing::new(held);
            let at = pending_copy(&held)
                .and_then(|(order, _, _)| <[u8; 8]>::try_from(order.get(..8)?).ok())
                .map_or(0, u64::from_be_bytes);
            order_ms = order_ms.max(at.saturating_add(1));
        }
    }

    Ok(to_publish
        .iter()
        .enumerate()
        .map(|(index, (conversation, app))| {
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            let order = [order_ms.to_be_bytes().as_slice(), &index.to_be_bytes()].concat();
            (
                open.store.row_id(PUBLISH_PENDING, &order),
                Zeroizing::new([order.as_slice(), &conversation.0, app].concat()),
            )
        })
        .collect())
}

/// Writes the plan of a batch, the rows that it replays, and the record
/// copies into one store batch, and commits it.
fn write_batch<B: Backend, R: CryptoRng + ?Sized>(
    open: &mut Open<B>,
    plan: &BatchPlan<'_>,
    replayed: &[(TableId, RowId)],
    pending_copies: &[(RowId, Zeroizing<Vec<u8>>)],
    rng: &mut R,
) -> Result<(), Error> {
    let mut batch = open.store.begin();
    for write in &plan.planned {
        match write {
            Planned::Put(table, row, owner, plain) => {
                batch.put(*table, *row, *owner, plain, rng)?;
            }
            Planned::Delete(table, row) => batch.delete(*table, *row),
        }
    }
    for (table, row) in replayed {
        batch.delete(*table, *row);
    }

    // IMP-154: an edit keeps no earlier text in the log of the store.
    if plan
        .events
        .iter()
        .any(|event| matches!(event, Event::Edited { .. }))
    {
        batch.erase_earlier();
    }
    for (row, value) in pending_copies {
        batch.put(PUBLISH_PENDING, *row, None, value, rng)?;
    }

    batch.commit()?;

    Ok(())
}

/// The fields of a stored message that a record of a batch names, or none
/// for a row that does not parse. Such a row is a fault of the file that
/// the user learns of one time (`IDN-039`). It ends no batch: a batch that
/// failed for it would acknowledge no record, and the relay would give the
/// record again at each run.
fn target_info(
    plain: &[u8],
    is_reported: &mut bool,
    events: &mut Vec<Event>,
) -> Result<Option<MessageInfo>, Error> {
    let info = row_fault(info_of(plain))?;
    if info.is_none() && !*is_reported {
        *is_reported = true;
        events.push(Event::IntegrityFault);
    }

    Ok(info)
}

/// The value of a read, or none for a row that does not read or parse. A
/// fault of the storage, and each other error, stays an error.
fn row_fault<T>(read: Result<T, Error>) -> Result<Option<T>, Error> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(Error::Integrity | Error::Malformed) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The row identifier type of the store, for a platform crate that names a
/// conversation.
pub type ConversationRow = RowId;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::search::SearchOptions;
    use umbra_core::{
        session::node::{shadow_contact_state, ContactId, StateChange},
        store::{
            engine::MemoryBackend,
            wrap::{Cost, SecureElement},
        },
        Error as CoreError,
    };
    use umbra_crypto::{
        hmac::{digest::KeyInit, Hmac, Mac},
        rand_core::{TryCryptoRng, TryRng},
        sha2::Sha256,
    };
    use umbra_wire::app::{
        edit::{DeleteBody, DeleteScope, EditBody},
        keys::{KeyChangeNotice, KeyRequest, KeyScope, KeySupply, SupplyStatus},
        rich::RichRecord,
        signal::{ReactionAction, ReactionBody, ReceiptBody, TypingState},
        AppKind, AppMessage, Channel,
    };
    use zeroize::Zeroizing;

    use super::{Client, Record, EDIT_WINDOW_MS, NOTE_LOST};
    use crate::{ConversationId, Delivery, Error, Event, MsgRef, ReceiptSettings, Sink};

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

    #[derive(Default)]
    struct View(Vec<u16>);

    impl Sink for View {
        fn put(&mut self, code_units: &[u16]) {
            self.0 = code_units.to_vec();
        }
    }

    type TestClient = Client<MemoryBackend, Element>;

    const T0: u64 = 1_700_000_000_000;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// A stored contact with a salt and a key of the peer, as a node of an
    /// early build wrote it.
    fn contact_state(seed: u8) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&[0x01][..], &[seed; 16], &[seed; 32]].concat())
    }

    /// A client with one contact, and the conversation of that contact.
    fn client_with_contact(seed: u64) -> (TestClient, Rng, ContactId, ConversationId) {
        let mut rng = Rng(seed);
        let mut client = Client::create(
            MemoryBackend::default(),
            Element([1; 32]),
            &units("correct horse"),
            Cost { m_kib: 64, t: 1 },
            1_000,
            &mut rng,
        )
        .unwrap();
        let contact = ContactId([9; 32]);
        let change = StateChange::Contact {
            contact,
            state: contact_state(5),
        };
        client
            .commit_network(&[change], &[], T0 - 1_000, &mut rng)
            .unwrap();
        let conversation = client.conversation_for(&contact.0).unwrap();
        (client, rng, contact, conversation)
    }

    fn record(kind: AppKind, msg_id: [u8; 16], body: &[u8]) -> Vec<u8> {
        let message = AppMessage {
            kind,
            msg_id,
            sent_at: 0,
            body,
        };
        let mut out = vec![0u8; message.len()];
        message.encode(&mut out).unwrap();
        out
    }

    fn edit_record(target: [u8; 16], text: &str, msg_id: u8) -> Vec<u8> {
        let body = EditBody {
            target,
            new_body: text,
        };
        let mut encoded = vec![0u8; body.len()];
        body.encode(&mut encoded).unwrap();
        record(AppKind::Edit, [msg_id; 16], &encoded)
    }

    fn text_of(client: &TestClient, message: &MsgRef) -> String {
        let mut view = View::default();
        client.render(message, &mut view).unwrap();
        String::from_utf16(&view.0).unwrap()
    }

    fn send(
        client: &mut TestClient,
        conversation: ConversationId,
        text: &str,
        now_ms: u64,
    ) -> MsgRef {
        let mut rng = Rng(now_ms);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units(text)).unwrap();
        let message = client.send_draft(draft, now_ms, &mut rng).unwrap();
        while client.take_outgoing().is_some() {}
        message
    }

    /// Gives the client a device set with one other device, and the sync
    /// channel of that device.
    fn link_device(
        client: &mut TestClient,
        rng: &mut Rng,
    ) -> (umbra_core::devset::DeviceId, ConversationId) {
        use umbra_core::devset::link::{DeviceIdentity, LinkHello};
        client.ensure_device_set("Phone", rng).unwrap();
        let tablet = DeviceIdentity::generate("Tablet", rng);
        let hello = LinkHello {
            device_id: tablet.device_id,
            device_pk: tablet.device_key().public().clone(),
            roster_pk: tablet.roster_key().verifying_key().to_bytes().to_vec(),
            label: tablet.label,
            ct: umbra_crypto::kem::Ciphertext::from_bytes(&[0; umbra_crypto::kem::CIPHERTEXT_LEN])
                .unwrap(),
        };
        let epoch = client.sign_linked_device(&hello, rng).unwrap();
        client.commit_roster(&epoch, rng).unwrap();
        let channel = client.conversation_for(&[0x7C; 32]).unwrap();
        client
            .set_pending_peer(tablet.device_id, &tablet.label, rng)
            .unwrap();
        client.mark_device_peer(channel, rng).unwrap();
        while client.take_sync_send().is_some() {}
        (tablet.device_id, channel)
    }

    /// Whether a sync record carries `inner`.
    fn carries(app: &[u8], inner: &[u8]) -> bool {
        app.windows(inner.len()).any(|window| window == inner)
    }

    #[test]
    fn a_fault_of_the_store_keeps_the_sync_inbox_for_the_next_run() {
        use super::sync::{encode_synced, Synced, SYNC_INBOX};
        use crate::faulty::{fail_next, Faulty};

        let mut rng = Rng(331);
        let mut client = Client::create(
            Faulty::default(),
            Element([1; 32]),
            &units("correct horse"),
            Cost { m_kib: 64, t: 1 },
            1_000,
            &mut rng,
        )
        .unwrap();
        let contact = ContactId([9; 32]);
        let change = StateChange::Contact {
            contact,
            state: contact_state(5),
        };
        client
            .commit_network(&[change], &[], T0 - 1_000, &mut rng)
            .unwrap();
        let conversation = client.conversation_for(&contact.0).unwrap();

        // An earlier run took the record from the sync channel, and the
        // store did not take it.
        let synced = Synced {
            conversation,
            origin: ([7; 16], 1),
            app: record(AppKind::Text, [0x31; 16], b"kept"),
            from_user: false,
            is_group: false,
            expires_in: 0,
        };
        let value = Zeroizing::new(encode_synced(&synced));
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(SYNC_INBOX, b"inbox");
        let mut batch = open.store.begin();
        batch.put(SYNC_INBOX, row, None, &value, &mut rng).unwrap();
        batch.commit().unwrap();

        // The batch of the record fails, and the inbox keeps it.
        fail_next(1);
        assert_eq!(client.replay_sync_inbox(T0, &mut rng), Err(Error::Storage));
        assert_eq!(client.sync_inbox().unwrap().1, vec![row]);
        assert!(client.messages(conversation).unwrap().is_empty());

        // The next run stores it, and the inbox lets it go.
        client.replay_sync_inbox(T0 + 1_000, &mut rng).unwrap();
        assert!(client.sync_inbox().unwrap().1.is_empty());
        let messages = client.messages(conversation).unwrap();
        assert_eq!(messages.len(), 1);
    }

    /// Puts one record into the sync inbox, as an earlier run that did
    /// not store it left it.
    fn put_in_inbox(client: &mut TestClient, synced: &super::sync::Synced, rng: &mut Rng) {
        use super::sync::{encode_synced, SYNC_INBOX};

        let value = Zeroizing::new(encode_synced(synced));
        let digest = umbra_crypto::hash::sha3_256(&[&value]);
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(SYNC_INBOX, &digest);
        let mut batch = open.store.begin();
        batch.put(SYNC_INBOX, row, None, &value, rng).unwrap();
        batch.commit().unwrap();
    }

    #[test]
    fn a_fault_that_a_later_run_does_not_repair_drops_the_sync_inbox() {
        use super::sync::Synced;

        let (mut client, mut rng, _, conversation) = client_with_contact(342);
        let synced = Synced {
            conversation,
            origin: ([7; 16], 1),
            app: record(AppKind::Text, [0x31; 16], b"lost"),
            from_user: false,
            is_group: false,
            expires_in: 0,
        };
        put_in_inbox(&mut client, &synced, &mut rng);

        // The timer row of the conversation does not parse, thus each run
        // would meet the same fault. The inbox lets the record go.
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(super::timers::TIMERS, &conversation.0);
        let mut batch = open.store.begin();
        batch
            .put(
                super::timers::TIMERS,
                row,
                Some(conversation.0),
                &[1],
                &mut rng,
            )
            .unwrap();
        batch.commit().unwrap();

        client.replay_sync_inbox(T0, &mut rng).unwrap();
        assert!(client.sync_inbox().unwrap().1.is_empty());
        assert!(client.messages(conversation).unwrap().is_empty());
    }

    #[test]
    fn a_synced_group_record_that_meets_a_fault_is_no_silent_drop() {
        use super::sync::Synced;

        let (mut client, mut rng, _, conversation) = client_with_contact(343);

        // A group row that does not restore gives a fault of the file, and
        // no drop of a record that does not apply.
        let group = ConversationId([0x44; 16]);
        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        batch
            .put(super::groups::GROUP, group.0, None, &[1, 2, 3], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        let timer = Synced {
            conversation: group,
            origin: ([7; 16], 1),
            app: record(AppKind::ConversationTimer, [0x32; 16], &[0, 0, 0, 60]),
            from_user: true,
            is_group: true,
            expires_in: 0,
        };
        let text = Synced {
            conversation,
            origin: ([7; 16], 2),
            app: record(AppKind::Text, [0x33; 16], b"kept"),
            from_user: false,
            is_group: false,
            expires_in: 0,
        };

        // The record of a missing group is one drop. The fault is the
        // result, and the other record of the batch still stores.
        let missing = Synced {
            conversation: ConversationId([0x45; 16]),
            origin: ([7; 16], 3),
            app: timer.app.clone(),
            from_user: true,
            is_group: true,
            expires_in: 0,
        };
        assert_eq!(client.store_synced(vec![missing], T0, &mut rng), Ok(()));
        assert_eq!(
            client.store_synced(vec![timer, text], T0, &mut rng),
            Err(Error::Integrity)
        );
        assert_eq!(client.messages(conversation).unwrap().len(), 1);
    }

    #[test]
    fn a_rich_record_around_no_text_is_no_message() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(301);
        let rich = |inner_kind, inner_body: &[u8]| {
            let rich = RichRecord {
                reply_target: [0; 16],
                thread_root: [0; 16],
                forward_depth: 0,
                mentions: Vec::new(),
                inner_kind,
                inner_body,
            };
            let mut body = vec![0u8; rich.len()];

            // The wire check of a rich record refuses some of these, and
            // the client then takes the bytes as a peer could send them.
            if rich.encode(Channel::Pairwise, &mut body).is_err() {
                body = vec![0x01];
                body.extend_from_slice(&[0; 33]);
                body.push(0);
                body.push(inner_kind as u8);
                body.extend_from_slice(inner_body);
            }

            body
        };
        let delete = DeleteBody {
            scope: DeleteScope::OtherParty,
            targets: vec![[4; 16]],
        };
        let mut encoded = vec![0u8; delete.len()];
        delete.encode(&mut encoded).unwrap();
        let received = [
            (
                contact,
                record(AppKind::Rich, [1; 16], &rich(AppKind::Delete, &encoded)),
            ),
            (
                contact,
                record(AppKind::Rich, [2; 16], &rich(AppKind::Text, &[0xFF, 0xFE])),
            ),
            (
                contact,
                record(AppKind::Rich, [3; 16], &rich(AppKind::Text, b"kept")),
            ),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        let messages = client.messages(conversation).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(text_of(&client, &messages[0]), "kept");
        assert_eq!(client.summaries().unwrap().len(), 1);
    }

    #[test]
    fn a_blocked_contact_gets_a_delivery_receipt_for_a_message_and_for_no_other_record() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(302);
        client
            .set_receipt_settings(
                conversation,
                ReceiptSettings {
                    delivery: true,
                    read: true,
                },
                &mut rng,
            )
            .unwrap();
        // ABU-031: a read receipt that waits goes with the block.
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [1; 16], b"before"))],
                T0,
                &mut rng,
            )
            .unwrap();
        client.mark_read(conversation, T0 + 10, &mut rng).unwrap();
        while let Some(due) = client.due_receipt(T0 / 1_000 + 1, &mut rng).unwrap() {
            let parsed = AppMessage::parse(&due.app, Channel::Pairwise).unwrap();
            if parsed.kind == AppKind::ReadReceipt {
                break;
            }

            client.receipt_sent(&due).unwrap();
        }

        client.set_blocked(conversation, true, &mut rng).unwrap();
        while let Some(due) = client.due_receipt(T0 / 1_000 + 2, &mut rng).unwrap() {
            let parsed = AppMessage::parse(&due.app, Channel::Pairwise).unwrap();
            assert_eq!(parsed.kind, AppKind::DeliveryReceipt);
            client.receipt_sent(&due).unwrap();
        }

        // ABU-030: a typing record and an edit got no receipt before the
        // block, and they get none after it. A message gets one.
        let mut typing = [0u8; 2];
        TypingState::Started.encode(&mut typing).unwrap();
        let received = [
            (contact, record(AppKind::Typing, [2; 16], &typing)),
            (contact, edit_record([1; 16], "edited", 3)),
            (contact, record(AppKind::Text, [4; 16], b"after")),
        ];
        client
            .commit_network(&[], &received, T0 + 60_000, &mut rng)
            .unwrap();
        let mut named = Vec::new();
        while let Some(due) = client.due_receipt(T0 / 1_000 + 3_600, &mut rng).unwrap() {
            let parsed = AppMessage::parse(&due.app, Channel::Pairwise).unwrap();
            assert_eq!(parsed.kind, AppKind::DeliveryReceipt);
            named.extend(ReceiptBody::parse(parsed.body).unwrap().targets);
            client.receipt_sent(&due).unwrap();
        }

        assert_eq!(named, [[4; 16]]);

        // ABU-027, ABU-028: no record of the blocked contact is in a view.
        assert_eq!(client.messages(conversation).unwrap().len(), 1);
    }

    /// DEV-337, DEV-339, DEV-340: a removal erases each row of the contact,
    /// and sends nothing to it. The node of the run brings back no state
    /// and no record, and a push of its queue shows nothing.
    #[test]
    fn a_removed_contact_leaves_no_row_and_comes_back_through_no_path() {
        use umbra_core::{notify::wakekey::WakeTable, store::record::TableId};
        use umbra_wire::ndr::TokenCarrier;

        let (mut client, mut rng, contact, conversation) = client_with_contact(420);
        client
            .set_push_token(Some((TokenCarrier::Fcm, "fcm-token")), &mut rng)
            .unwrap();
        client
            .queues_to_bind(&[(contact.0, [0xA1; 32])], T0 / 1_000, &mut rng)
            .unwrap();
        let binding = client.binding_of(&contact.0).unwrap().unwrap();
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [1; 16], b"hello"))],
                T0,
                &mut rng,
            )
            .unwrap();
        client
            .set_contact_name(conversation, "Dana", &mut rng)
            .unwrap();
        client.set_pinned(conversation, true, &mut rng).unwrap();
        client.set_blocked(conversation, true, &mut rng).unwrap();
        while client.next_event().is_some() {}

        client.remove_contact(conversation, &mut rng).unwrap();
        assert!(client.take_outgoing().is_none());
        assert!(client.conversations().unwrap().is_empty());
        assert!(client.summaries().unwrap().is_empty());
        assert!(client.stored_network().unwrap().contacts.is_empty());
        assert!(!client.is_pinned(conversation).unwrap());
        assert!(!client.is_blocked(conversation).unwrap());
        let events: Vec<Event> = core::iter::from_fn(|| client.next_event()).collect();
        assert!(events.contains(&Event::WakeTable));
        let store = &client.open_ref().unwrap().store;
        for table in 0..=0x59 {
            let rows = store.list(TableId(table), Some(&conversation.0)).unwrap();
            assert!(rows.is_empty(), "table {table:#04x}");
        }

        // The node of this run still holds the contact.
        let change = StateChange::Contact {
            contact,
            state: contact_state(5),
        };
        let again = record(AppKind::Text, [2; 16], b"again");
        client
            .commit_network(&[change], &[(contact, again)], T0 + 1_000, &mut rng)
            .unwrap();
        assert!(client.conversations().unwrap().is_empty());
        assert!(client.messages(conversation).unwrap().is_empty());

        let table = WakeTable::parse(&client.wake_table().unwrap()).unwrap();
        assert_eq!(table.aliases, [(binding.queue_alias, super::WAKE_SILENT)]);
        client.audit().unwrap();
    }

    /// DEV-341: the removal goes to each device as one item. A device that
    /// takes it erases the contact. A later identity entry, and a record of
    /// that subject, make no conversation again.
    #[test]
    fn a_removal_goes_to_each_device_and_no_later_entry_brings_the_contact_back() {
        use umbra_core::{
            devset::{
                engine::SyncEngine,
                sync::{
                    IdentityEntry, Origin, AUTHOR_PEER, ITEM_CONTACT_REMOVED, ITEM_IDENTITY_ENTRY,
                    SCOPE_PAIRWISE,
                },
            },
            session::node::stored_contact_salt,
            store::record::TableId,
        };

        // A removal on one device goes as one item.
        let (mut client, mut rng, _, conversation) = client_with_contact(421);
        link_device(&mut client, &mut rng);
        client.remove_contact(conversation, &mut rng).unwrap();
        assert_eq!(core::iter::from_fn(|| client.take_sync_send()).count(), 1);

        // A device takes the removal of another one.
        let (mut client, mut rng, _, conversation) = client_with_contact(422);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let subject = client.subject_of(conversation).unwrap().unwrap();
        let row = Zeroizing::new(
            client
                .open_ref()
                .unwrap()
                .store
                .get(TableId::CONTACT, &conversation.0)
                .unwrap()
                .unwrap(),
        );
        let entry = IdentityEntry {
            salt: stored_contact_salt(&row[32..]).unwrap(),
            conversation: row[..32].try_into().unwrap(),
        };

        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut item = |kind: u8, value: &[u8], msg_id: u8| {
            let lamport = 1_000 + u64::from(msg_id);
            let item = engine
                .relay_mutable(kind, &subject, value, lamport, tablet, [msg_id; 16], 10)
                .unwrap();
            record(AppKind::DeviceSet, [msg_id; 16], &item.body)
        };
        let removal = item(ITEM_CONTACT_REMOVED, &[1], 1);
        let entry = item(ITEM_IDENTITY_ENTRY, &entry.encode(), 2);
        client
            .commit_network(&[], &[(channel, removal)], T0, &mut rng)
            .unwrap();
        assert!(client.conversations().unwrap().is_empty());
        client
            .commit_network(&[], &[(channel, entry)], T0, &mut rng)
            .unwrap();
        assert!(client.conversations().unwrap().is_empty());

        let origin = Origin {
            scope: SCOPE_PAIRWISE,
            subject,
            author: AUTHOR_PEER,
        };
        let inner = record(AppKind::Text, [3; 16], b"late");
        let published = engine.publish(&inner, origin, [3; 16], 0, 20).unwrap();
        let carried = record(AppKind::DeviceSet, [3; 16], &published.body);
        client
            .commit_network(&[], &[(channel, carried)], T0, &mut rng)
            .unwrap();
        assert!(client.conversations().unwrap().is_empty());
        let held = client
            .open_ref()
            .unwrap()
            .store
            .list(super::sync::PAIRWISE_HELD, None);
        assert!(held.unwrap().is_empty());
        client.audit().unwrap();
    }

    /// DEV-337, DEV-340: a removal erases a long history in a few deletion
    /// batches, with each reaction and each note of the conversation. The
    /// bridge of the run drops the contact, and an open view sends nothing.
    #[test]
    fn a_removal_erases_a_long_history_in_a_few_batches() {
        use super::{State, TableId};
        let (mut client, mut rng, contact, conversation) = client_with_contact(334);
        let mut received: Vec<(ContactId, Vec<u8>)> = (1..=40u8)
            .map(|n| (contact, record(AppKind::Text, [n; 16], b"held")))
            .collect();
        received.push((
            contact,
            record(AppKind::Reaction, [41; 16], &reaction_body([3; 16], "👍")),
        ));
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        client.delivery_gap(conversation, T0, &mut rng).unwrap();
        assert_eq!(client.messages(conversation).unwrap().len(), 40);

        let deletions = |client: &mut TestClient| {
            client.lock();
            let State::Locked(backend) = &client.state else {
                panic!("the client did not lock");
            };
            let count = backend.deletion_batches;
            client.unlock(&units("correct horse"), 1_000).unwrap();
            count
        };
        let before = deletions(&mut client);
        client.remove_contact(conversation, &mut rng).unwrap();
        assert_eq!(client.take_erased(), [conversation]);
        assert!(client.take_erased().is_empty());
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("late")).unwrap();
        assert_eq!(
            client.send_draft(draft, T0 + 1, &mut rng).err(),
            Some(Error::NotFound)
        );
        let taken = deletions(&mut client) - before;
        assert!(taken <= 4, "{taken} deletion batches");

        let store = &client.open_ref().unwrap().store;
        for table in 0..=0x59 {
            let rows = store.list(TableId(table), Some(&conversation.0)).unwrap();
            assert!(rows.is_empty(), "table {table:#04x}");
        }
        client.audit().unwrap();
    }

    /// DEV-341: a removal that finds no conversation of its subject drops
    /// each synced record of that subject that waits for its identity
    /// entry. A record of a contact before its removal in one batch goes
    /// with the contact.
    #[test]
    fn a_removal_drops_each_synced_record_of_its_subject() {
        use umbra_core::devset::{
            engine::SyncEngine,
            sync::{Origin, AUTHOR_PEER, ITEM_CONTACT_REMOVED, SCOPE_PAIRWISE},
        };

        let held = |client: &TestClient| {
            client
                .open_ref()
                .unwrap()
                .store
                .list(super::sync::PAIRWISE_HELD, None)
                .unwrap()
                .len()
        };
        let (mut client, mut rng, _, conversation) = client_with_contact(423);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut synced = |subject: [u8; 32], msg_id: u8| {
            let origin = Origin {
                scope: SCOPE_PAIRWISE,
                subject,
                author: AUTHOR_PEER,
            };
            let inner = record(AppKind::Text, [msg_id; 16], b"synced");
            let published = engine.publish(&inner, origin, [msg_id; 16], 0, 20).unwrap();
            let carried = record(AppKind::DeviceSet, [msg_id; 16], &published.body);
            let lamport = 1_000 + u64::from(msg_id);
            let removal = engine
                .relay_mutable(
                    ITEM_CONTACT_REMOVED,
                    &subject,
                    &[1],
                    lamport,
                    tablet,
                    [msg_id + 1; 16],
                    10,
                )
                .unwrap();
            let removal = record(AppKind::DeviceSet, [msg_id + 1; 16], &removal.body);
            (carried, removal)
        };

        // The record of a subject with no conversation waits, and the
        // removal of that subject takes it.
        let unknown = [0x55; 32];
        let (carried, removal) = synced(unknown, 3);
        client
            .commit_network(&[], &[(channel, carried)], T0, &mut rng)
            .unwrap();
        assert_eq!(held(&client), 1);
        client
            .commit_network(&[], &[(channel, removal)], T0, &mut rng)
            .unwrap();
        assert!(client.is_removed_subject(&unknown).unwrap());
        assert_eq!(held(&client), 0);

        let subject = client.subject_of(conversation).unwrap().unwrap();
        let (carried, removal) = synced(subject, 5);
        client
            .commit_network(&[], &[(channel, carried), (channel, removal)], T0, &mut rng)
            .unwrap();
        assert!(client.conversations().unwrap().is_empty());
        assert!(client.messages(conversation).unwrap().is_empty());
        client.audit().unwrap();
    }

    #[test]
    fn the_owner_forwards_no_edit_that_it_rejected_and_the_copies_keep_their_order() {
        let (mut client, mut rng, contact, _) = client_with_contact(303);
        link_device(&mut client, &mut rng);
        let first = record(AppKind::Text, [1; 16], b"one");
        let second = record(AppKind::Text, [2; 16], b"two");
        let edit = edit_record([1; 16], "one, edited", 3);
        let again = edit_record([1; 16], "one, edited twice", 4);
        let received = [
            (contact, first.clone()),
            (contact, second.clone()),
            (contact, edit.clone()),
            (contact, again.clone()),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();

        // DEV-031 to DEV-035: one copy of each record, in the order of the
        // records.
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        let place = |inner: &[u8]| sends.iter().position(|send| carries(&send.app, inner));
        let places = [place(&first), place(&second), place(&edit), place(&again)];
        assert!(places.iter().all(Option::is_some));
        assert!(places.windows(2).all(|pair| pair[0] < pair[1]));

        // DEV-247: an edit outside the window changes nothing here, and no
        // copy of it goes to the set.
        let late = edit_record([1; 16], "too late", 5);
        client
            .commit_network(
                &[],
                &[(contact, late.clone())],
                T0 + EDIT_WINDOW_MS,
                &mut rng,
            )
            .unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert!(!sends.iter().any(|send| carries(&send.app, &late)));
    }

    #[test]
    fn a_synced_revision_takes_the_verdict_of_its_source_and_an_older_one_never_wins() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(304);
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [1; 16], b"first text"))],
                T0,
                &mut rng,
            )
            .unwrap();
        let message = client.messages(conversation).unwrap()[0];
        let synced = |app: Vec<u8>| Record {
            conversation,
            app,
            from_user: false,
            synced: true,
            expires_in: 0,
        };
        let source = [7u8; 16];

        // DEV-246: the device that owns the ratchet measured the window,
        // and this device measures none for the copy.
        let late = T0 + 2 * EDIT_WINDOW_MS;
        client
            .commit_records_at(
                &[],
                &[synced(edit_record([1; 16], "second text", 2))],
                &[Some((source, 9))],
                late,
                &mut rng,
            )
            .unwrap();
        assert_eq!(text_of(&client, &message), "second text");

        // DEV-035: the copy of an earlier revision that comes after it.
        client
            .commit_records_at(
                &[],
                &[synced(edit_record([1; 16], "older text", 3))],
                &[Some((source, 8))],
                late,
                &mut rng,
            )
            .unwrap();
        assert_eq!(text_of(&client, &message), "second text");
        assert_eq!(client.info(&message).unwrap().revisions, 1);
        client
            .commit_records_at(
                &[],
                &[synced(edit_record([1; 16], "third text", 4))],
                &[Some((source, 10))],
                late,
                &mut rng,
            )
            .unwrap();
        assert_eq!(text_of(&client, &message), "third text");

        // A revision that the contact sends on its ratchet is still inside
        // the window of this device.
        client
            .commit_network(
                &[],
                &[(contact, edit_record([1; 16], "outside", 5))],
                late,
                &mut rng,
            )
            .unwrap();
        assert_eq!(text_of(&client, &message), "third text");
    }

    #[test]
    fn a_pending_reference_of_the_contact_takes_no_record_of_the_user() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(305);

        // DEV-093: the contact deletes a target that this device does not
        // hold, and the entry waits.
        let delete = DeleteBody {
            scope: DeleteScope::OtherParty,
            targets: vec![[1; 16]],
        };
        let mut encoded = vec![0u8; delete.len()];
        delete.encode(&mut encoded).unwrap();
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Delete, [2; 16], &encoded))],
                T0,
                &mut rng,
            )
            .unwrap();
        // A record of the user under that `msg_id` comes from another
        // device of the set: the entry of the contact does not name it.
        let own = Record {
            conversation,
            app: record(AppKind::Text, [1; 16], b"mine"),
            from_user: true,
            synced: true,
            expires_in: 0,
        };
        client
            .commit_records(&[], &[own], T0 + 1, &mut rng)
            .unwrap();
        let messages = client.messages(conversation).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(text_of(&client, &messages[0]), "mine");

        // The entry still takes the record of the contact that it names.
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [1; 16], b"theirs"))],
                T0 + 2,
                &mut rng,
            )
            .unwrap();
        assert_eq!(client.messages(conversation).unwrap().len(), 1);

        // An edit and its target in one batch: the target takes the text.
        let received = [
            (contact, edit_record([8; 16], "edited", 9)),
            (contact, record(AppKind::Text, [8; 16], b"plain")),
        ];
        client
            .commit_network(&[], &received, T0 + 3, &mut rng)
            .unwrap();
        let messages = client.messages(conversation).unwrap();
        assert_eq!(text_of(&client, messages.last().unwrap()), "edited");
    }

    #[test]
    fn a_shadow_contact_fails_no_list_and_blocks_no_conversation() {
        let (mut client, mut rng, _, conversation) = client_with_contact(306);
        let shadow = ContactId([0x44; 32]);
        let change = StateChange::Contact {
            contact: shadow,
            state: Zeroizing::new(shadow_contact_state(&[3; 16])),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();
        let held = client.conversation_for(&shadow.0).unwrap();

        // DEV-197: the verification state of the owner of the channel
        // arrives, and this device holds no key to compare.
        client.put_verified(held, &[6; 32], T0, &mut rng).unwrap();
        assert!(!client.is_verified(held).unwrap());
        let summaries = client.summaries().unwrap();
        assert_eq!(summaries.len(), 2);
        assert!(summaries.iter().all(|summary| !summary.verified));

        // IDN-061: a notice for a shadow contact waits at the owner of the
        // channel, and the conversation takes a draft here.
        let notice = KeyChangeNotice {
            new_x25519_pk: [8; 32],
            new_mlkem_pk: &[0; 1_184],
        };
        let mut body = vec![0u8; umbra_wire::app::keys::KEY_CHANGE_LEN];
        notice.encode(&mut body).unwrap();
        client.take_key_change(held, &body, T0, &mut rng).unwrap();
        assert!(client.key_change(held).unwrap().is_none());

        // A contact with a key of its own takes the notice as before.
        client
            .take_key_change(conversation, &body, T0, &mut rng)
            .unwrap();
        assert!(client.key_change(conversation).unwrap().is_some());
    }

    #[test]
    fn a_send_that_the_client_refuses_keeps_the_stored_draft() {
        let (mut client, mut rng, _, conversation) = client_with_contact(307);
        client
            .set_draft(conversation, &units("not yet"), &mut rng)
            .unwrap();
        let notice = KeyChangeNotice {
            new_x25519_pk: [8; 32],
            new_mlkem_pk: &[0; 1_184],
        };
        let mut body = vec![0u8; umbra_wire::app::keys::KEY_CHANGE_LEN];
        notice.encode(&mut body).unwrap();
        client
            .take_key_change(conversation, &body, T0, &mut rng)
            .unwrap();
        // IDN-025: the conversation takes no message, and DEV-201 erases
        // the draft of a send alone.
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("not yet")).unwrap();
        assert_eq!(client.send_draft(draft, T0, &mut rng), Err(Error::Busy));
        assert_eq!(*client.draft(conversation).unwrap(), units("not yet"));
        // A number that the prompt did not show accepts nothing.
        assert_eq!(
            client.accept_key_change(conversation, "000000", &mut rng),
            Err(Error::NotFound)
        );
        assert!(client.key_change(conversation).unwrap().is_some());

        // A second notice takes the place of the first one, and the number
        // of the first one accepts nothing then.
        let first = client.key_change(conversation).unwrap().unwrap();
        let later = KeyChangeNotice {
            new_x25519_pk: [9; 32],
            new_mlkem_pk: &[0; 1_184],
        };
        later.encode(&mut body).unwrap();
        client
            .take_key_change(conversation, &body, T0, &mut rng)
            .unwrap();
        assert_eq!(
            client.accept_key_change(conversation, &first.new_safety_number, &mut rng),
            Err(Error::NotFound)
        );

        let shown = client.key_change(conversation).unwrap().unwrap();
        assert_ne!(shown.new_safety_number, first.new_safety_number);
        let (_, key) = client
            .accept_key_change(conversation, &shown.new_safety_number, &mut rng)
            .unwrap();
        assert_eq!(key, [9; 32]);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("not yet")).unwrap();
        client.send_draft(draft, T0, &mut rng).unwrap();
        assert!(client.draft(conversation).unwrap().is_empty());
    }

    #[test]
    fn a_state_goes_up_only_and_a_resend_stays_inside_its_bounds() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(308);
        let day = 86_400_000;
        let old = send(&mut client, conversation, "old", T0);
        let before = send(
            &mut client,
            conversation,
            "before the receipt",
            T0 + 49 * day,
        );
        let receipted = send(&mut client, conversation, "receipted", T0 + 50 * day);
        let after = send(
            &mut client,
            conversation,
            "after the receipt",
            T0 + 51 * day,
        );
        for message in [old, receipted, before, after] {
            client
                .set_delivery(&message, Delivery::Accepted, &mut rng)
                .unwrap();
        }

        // The receipt names the raw `msg_id` of the message.
        let sent = {
            let open = client.open_ref().unwrap();
            let plain = open
                .store
                .get(super::TableId::MESSAGE, &receipted.0)
                .unwrap()
                .unwrap();
            AppMessage::parse(&plain[super::MESSAGE_PREFIX..], Channel::Pairwise)
                .unwrap()
                .msg_id
        };
        let body = ReceiptBody {
            targets: vec![sent],
        };
        let mut encoded = vec![0u8; 2 + 16];
        body.encode(&mut encoded).unwrap();
        client
            .commit_network(
                &[],
                &[(
                    contact,
                    record(AppKind::DeliveryReceipt, [0x77; 16], &encoded),
                )],
                T0 + 52 * day,
                &mut rng,
            )
            .unwrap();
        assert_eq!(
            client.info(&receipted).unwrap().delivery,
            Delivery::Delivered
        );

        // DEV-304: the report of a second copy does not take the receipt.
        client
            .set_delivery(&receipted, Delivery::Accepted, &mut rng)
            .unwrap();
        assert_eq!(
            client.info(&receipted).unwrap().delivery,
            Delivery::Delivered
        );

        // NET-193: the record after the newest receipted one goes again.
        // The one that this device stored before it arrived too, and the
        // one above `MSG_TTL` left each queue.
        client.resend_unreceipted(conversation).unwrap();
        let again: Vec<MsgRef> = core::iter::from_fn(|| client.take_outgoing())
            .map(|outgoing| outgoing.message)
            .collect();
        assert_eq!(again, [after]);
    }

    #[test]
    fn a_reply_that_goes_again_carries_the_raw_target() {
        let (mut client, mut rng, _, conversation) = client_with_contact(309);
        let target = send(&mut client, conversation, "question", T0);
        client
            .set_delivery(&target, Delivery::Accepted, &mut rng)
            .unwrap();
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("answer")).unwrap();
        draft.set_reply_to(Some(target));
        let reply = client.send_draft(draft, T0 + 1, &mut rng).unwrap();
        let first = core::iter::from_fn(|| client.take_outgoing())
            .find(|outgoing| outgoing.message == reply)
            .unwrap();
        client
            .set_delivery(&reply, Delivery::Accepted, &mut rng)
            .unwrap();
        client.resend_unreceipted(conversation).unwrap();
        let again = core::iter::from_fn(|| client.take_outgoing())
            .find(|outgoing| outgoing.message == reply)
            .unwrap();
        // WIR-071: the same bytes as the first send, and no reference.
        assert_eq!(again.app, first.app);
    }

    #[test]
    fn a_hole_above_the_rate_of_key_requests_shows_one_gap_in_a_day() {
        use super::NOTE_GAP;

        let (mut client, mut rng, _, conversation) = client_with_contact(424);
        let rate = umbra_core::group::KEY_REQUEST_RATE as u16;
        let day = 86_400_000;
        let gaps = |client: &TestClient| {
            client
                .roster_notes(conversation)
                .unwrap()
                .iter()
                .filter(|note| note.kind == NOTE_GAP)
                .count()
        };
        for index in 0..rate {
            assert!(client
                .lost_record(conversation, index, T0, &mut rng)
                .unwrap());
        }
        assert_eq!(gaps(&client), 0);

        // WIR-572: a hole above the rate gets no request, and the
        // conversation shows a gap. Before, the record went with no trace.
        assert!(!client
            .lost_record(conversation, rate, T0 + 1_000, &mut rng)
            .unwrap());
        assert_eq!(gaps(&client), 1);

        // One gap stands for each such hole of that day.
        assert!(!client
            .lost_record(conversation, rate + 1, T0 + 2_000, &mut rng)
            .unwrap());
        assert_eq!(gaps(&client), 1);

        // The row of the gap takes no place of the rate, and the requests
        // go again after the day.
        assert!(client
            .lost_record(conversation, rate + 2, T0 + day, &mut rng)
            .unwrap());
    }

    #[test]
    fn a_receiver_answers_key_requests_up_to_the_rate_and_one_supply_is_one_note() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(310);
        let rate = umbra_core::group::KEY_REQUEST_RATE as usize;
        let request = |index: u32| KeyRequest {
            scope: KeyScope::Session,
            id: [0; 32],
            epoch: 0,
            index,
        };
        let received: Vec<_> = (0..rate as u32 + 5)
            .map(|index| {
                let mut body = vec![0u8; umbra_wire::app::keys::REQUEST_LEN];
                request(index).encode(&mut body).unwrap();
                (
                    contact,
                    record(AppKind::KeyRequest, [index as u8 + 1; 16], &body),
                )
            })
            .collect();
        client.commit_network(&[], &received, T0, &mut rng).unwrap();

        // WIR-338: one supply for each request inside the rate.
        let supplies = core::iter::from_fn(|| client.take_outgoing())
            .filter(|outgoing| {
                AppMessage::parse(&outgoing.app, Channel::Pairwise)
                    .is_ok_and(|parsed| parsed.kind == AppKind::KeySupply)
            })
            .count();
        assert_eq!(supplies, rate);

        // WIR-347: a second copy of one supply changes nothing.
        assert!(client.lost_record(conversation, 40, T0, &mut rng).unwrap());
        let supply = KeySupply {
            request: request(40),
            status: SupplyStatus::NotHeld,
            body: &[],
        };
        let mut body = vec![0u8; umbra_wire::app::keys::SUPPLY_LEN];
        let used = supply.encode(&mut body).unwrap();
        body.truncate(used);
        for copy in 0..3u8 {
            client
                .commit_network(
                    &[],
                    &[(
                        contact,
                        record(AppKind::KeySupply, [0x90 + copy; 16], &body),
                    )],
                    T0 + 1_000,
                    &mut rng,
                )
                .unwrap();
        }

        let lost = client
            .roster_notes(conversation)
            .unwrap()
            .iter()
            .filter(|note| note.kind == NOTE_LOST)
            .count();
        assert_eq!(lost, 1);

        // A hole at that index a day later is another record.
        assert!(!client
            .lost_record(conversation, 40, T0 + 2_000, &mut rng)
            .unwrap());
        assert!(client
            .lost_record(conversation, 40, T0 + 86_400_000, &mut rng)
            .unwrap());
    }

    #[test]
    fn a_key_change_notice_that_reached_no_relay_goes_again() {
        let (mut client, mut rng, _, conversation) = client_with_contact(311);
        let notice = KeyChangeNotice {
            new_x25519_pk: [8; 32],
            new_mlkem_pk: &[0; 1_184],
        };
        let mut body = vec![0u8; umbra_wire::app::keys::KEY_CHANGE_LEN];
        notice.encode(&mut body).unwrap();
        let app = record(AppKind::KeyChange, [0x21; 16], &body);
        {
            let value = [conversation.0.as_slice(), &10u64.to_be_bytes(), &app].concat();
            let open = client.open_mut().unwrap();
            let mut batch = open.store.begin();
            batch
                .put(
                    super::reset::RESET_NOTICES,
                    conversation.0,
                    Some(conversation.0),
                    &value,
                    &mut rng,
                )
                .unwrap();
            batch.commit().unwrap();
        }
        assert_eq!(client.send_due_notices(11, &mut rng).unwrap(), 1);
        let sent = client.take_outgoing().unwrap();

        // The notice is on the send path, and it goes no second time.
        assert_eq!(client.send_due_notices(12, &mut rng).unwrap(), 0);
        assert_eq!(client.notices_waiting().unwrap(), 1);

        // IDN-063: no relay took it, thus it waits again for a delay.
        client
            .fail(&sent.message, crate::FailureCause::NoPath, &mut rng)
            .unwrap();
        assert_eq!(client.notices_waiting().unwrap(), 1);
        assert_eq!(client.send_due_notices(u64::MAX - 1, &mut rng).unwrap(), 1);
        let again = client.take_outgoing().unwrap();
        assert_eq!(again.app, sent.app);

        // A relay took it, and the row goes.
        client
            .set_delivery(&again.message, Delivery::Accepted, &mut rng)
            .unwrap();
        assert_eq!(client.notices_waiting().unwrap(), 0);
        assert_eq!(client.send_due_notices(u64::MAX - 1, &mut rng).unwrap(), 0);
    }

    #[test]
    fn a_removal_of_a_device_owes_each_rotation_and_its_notice_until_they_are_done() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(312);
        let (tablet, channel) = link_device(&mut client, &mut rng);

        // The channel of the tablet as the node stored it.
        let change = StateChange::Contact {
            contact: ContactId([0x7C; 32]),
            state: contact_state(6),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();

        // No run is up: the removal succeeds, and the store holds what it
        // owes (Part 7 §7.7 step 2c, DEV-313).
        client.revoke_device(tablet, &mut rng).unwrap();
        assert!(client.owes_rotation(conversation).unwrap());
        assert!(!client.owes_rotation(channel).unwrap());
        assert!(client.is_leaving_channel(channel).unwrap());
        assert!(!client.is_ended_channel(channel).unwrap());

        // NET-357: a rotation before the request for the new guard ends
        // nothing that the revocation owes.
        client
            .dead_queue_rotated(conversation, &[0; 4], &mut rng)
            .unwrap();
        assert!(client.owes_rotation(conversation).unwrap());

        // A lock, or the end of the process, takes the queue in RAM.
        while client.take_sync_send().is_some() {}

        // The next run: the channel is still a channel of the node, and the
        // notice goes again. The run asks for the rotation once in its
        // pace.
        client.end_revoked_channels(&mut rng).unwrap();
        assert!(client
            .stored_network()
            .unwrap()
            .contacts
            .iter()
            .any(|(held, _)| *held == channel));
        // DEV-313: the kept epochs that lead to the notice go before it
        // again, since the queue of the first send is gone.
        let mut sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert!(sends.len() > 1);
        assert!(sends.iter().all(|send| send.peer == channel));
        let notice = sends.pop().unwrap();
        assert!(sends.iter().all(|send| send.message.is_none()));

        // The first request sets the new guard, and a later one does not.
        assert_eq!(client.rotation_owed(5_000).unwrap(), [(contact.0, true)]);
        assert!(client.rotation_owed(5_001).unwrap().is_empty());
        assert_eq!(client.rotation_owed(5_100).unwrap(), [(contact.0, false)]);

        // DEV-257: the channel takes no record while it waits.
        let from_tablet = record(AppKind::Text, [0x31; 16], b"still here");
        client
            .commit_network(&[], &[(ContactId([0x7C; 32]), from_tablet)], T0, &mut rng)
            .unwrap();
        // A later epoch goes to no revoked device.
        client.publish_roster(&mut rng).unwrap();
        assert!(client.take_sync_send().is_none());

        // A relay took the notice: the channel ends (step 2a).
        client
            .set_delivery(&notice.message.unwrap(), Delivery::Accepted, &mut rng)
            .unwrap();
        assert!(client.is_ended_channel(channel).unwrap());
        assert!(!client.is_leaving_channel(channel).unwrap());
        assert!(client.device_peers().unwrap().is_empty());
        client.end_revoked_channels(&mut rng).unwrap();
        assert!(client.take_sync_send().is_none());

        // The queue of the contact rotated: the revocation owes nothing.
        client
            .dead_queue_rotated(conversation, &[0; 4], &mut rng)
            .unwrap();
        assert!(!client.owes_rotation(conversation).unwrap());
        assert!(client.rotation_owed(9_000).unwrap().is_empty());
        client.audit().unwrap();
    }

    #[test]
    fn a_removal_of_a_device_owes_each_rendezvous_queue_that_it_knew_a_successor() {
        use super::Published;
        let (mut client, mut rng, _, _) = client_with_contact(320);
        let handle = held_handle();
        let link = Published {
            id: [6; 16],
            kind: super::EntryKind::Address,
            queue: [0x41; 32],
            ..handle.clone()
        };
        client.put_published(&handle, &mut rng).unwrap();
        client.put_published(&link, &mut rng).unwrap();
        let (tablet, _) = link_device(&mut client, &mut rng);
        assert!(client.rendezvous_owed(&mut rng).unwrap().is_empty());

        // DEV-347: the snapshot of the link gave the tablet the reader of
        // each rendezvous queue, thus each one owes a successor.
        client.revoke_device(tablet, &mut rng).unwrap();
        let mut owed = client.rendezvous_owed(&mut rng).unwrap();
        owed.sort_unstable();
        assert_eq!(owed, [handle.queue, link.queue]);

        // An entry made after the removal owes nothing.
        let later = Published {
            id: [7; 16],
            queue: [0x42; 32],
            ..link.clone()
        };
        client.put_published(&later, &mut rng).unwrap();
        assert_eq!(client.rendezvous_owed(&mut rng).unwrap().len(), 2);

        // The handle moves to a new queue, and the link ends: the debt ends
        // with them, and its row leaves the store.
        let moved = Published {
            queue: [0x43; 32],
            version: 2,
            previous: Some((handle.queue, 9_000)),
            ..handle.clone()
        };
        client.put_published(&moved, &mut rng).unwrap();
        assert_eq!(client.rendezvous_owed(&mut rng).unwrap(), [link.queue]);
        client.drop_published(&link.id, &mut rng).unwrap();
        assert!(client.rendezvous_owed(&mut rng).unwrap().is_empty());
        assert!(client
            .setting(super::devices::RENDEZVOUS_OWED)
            .unwrap()
            .is_none());
        client.audit().unwrap();
    }

    /// DEV-357, §7.7.1: a party that held the store before a reset holds the
    /// earlier root, thus the reset marks each published entry for its
    /// tombstone in the commit of the new root, and the upkeep sends it
    /// under DIS-205. Before this, an entry whose retire call failed stayed
    /// under the key of the earlier root, and the upkeep renewed it.
    #[test]
    fn a_reset_marks_each_published_entry_for_its_tombstone() {
        use super::{PendingWrite, Published};
        let (mut client, mut rng, _, _) = client_with_contact(321);
        let handle = held_handle();
        let link = Published {
            id: [6; 16],
            kind: super::EntryKind::Address,
            index: 1,
            rotation: 0,
            queue: [0x41; 32],
            pending: Some(PendingWrite::Register),
            ..handle.clone()
        };
        client.put_published(&handle, &mut rng).unwrap();
        client.put_published(&link, &mut rng).unwrap();
        let key = entry_public(&client, super::EntryKind::Address, 1, 0);

        client.reset_identity(T0, &mut rng).unwrap();
        let marked = client.published().unwrap();
        assert_eq!(marked.len(), 2);
        for entry in &marked {
            let before = if entry.id == handle.id {
                &handle
            } else {
                &link
            };
            assert_eq!(
                *entry,
                Published {
                    pending: Some(PendingWrite::Retire),
                    ..before.clone()
                }
            );
        }

        // DEV-306: the key of the earlier root signs each tombstone.
        assert_eq!(entry_public(&client, super::EntryKind::Address, 1, 0), key);
        client.audit().unwrap();
    }

    /// The stored form of a contact with the renewal guard `guard`, as a
    /// node gives it after it set that guard.
    fn guarded_state(contact: &ContactId, guard: u8) -> Zeroizing<Vec<u8>> {
        use umbra_core::{
            devset::sync::CHANNEL_END_LEN,
            session::node::{bare_contact_state, ChannelEnd},
        };
        let end = ChannelEnd {
            peer_static: [5; 32],
            outbound: Zeroizing::new(vec![7; CHANNEL_END_LEN]),
            guard_seq: u32::from(guard),
            guard_secret: Zeroizing::new([0xA0 + guard; 32]),
        };
        bare_contact_state(&[4; 16], &contact.0, &end).unwrap()
    }

    #[test]
    fn a_new_guard_after_a_removal_goes_to_the_devices_that_stay_alone() {
        use umbra_core::devset::link::{DeviceIdentity, LinkHello};
        let mut rng = Rng(331);
        let mut client = Client::create(
            MemoryBackend::default(),
            Element([1; 32]),
            &units("correct horse"),
            Cost { m_kib: 64, t: 1 },
            1_000,
            &mut rng,
        )
        .unwrap();

        // Two contacts, each with its first guard.
        let contacts = [ContactId([9; 32]), ContactId([10; 32])];
        let commit = |client: &mut TestClient, guard: u8, rng: &mut Rng| {
            let changes: Vec<StateChange> = contacts
                .iter()
                .map(|contact| StateChange::Contact {
                    contact: *contact,
                    state: guarded_state(contact, guard),
                })
                .collect();
            client.commit_network(&changes, &[], T0, rng).unwrap();
        };
        commit(&mut client, 1, &mut rng);
        let conversations: Vec<ConversationId> = contacts
            .iter()
            .map(|contact| client.conversation_for(&contact.0).unwrap())
            .collect();
        // A tablet and a laptop join the set, each on its sync channel.
        let (tablet, to_tablet) = link_device(&mut client, &mut rng);
        let laptop = DeviceIdentity::generate("Laptop", &mut rng);
        let hello = LinkHello {
            device_id: laptop.device_id,
            device_pk: laptop.device_key().public().clone(),
            roster_pk: laptop.roster_key().verifying_key().to_bytes().to_vec(),
            label: laptop.label,
            ct: umbra_crypto::kem::Ciphertext::from_bytes(&[0; umbra_crypto::kem::CIPHERTEXT_LEN])
                .unwrap(),
        };
        let epoch = client.sign_linked_device(&hello, &mut rng).unwrap();
        client.commit_roster(&epoch, &mut rng).unwrap();
        let to_laptop = client.conversation_for(&[0x7D; 32]).unwrap();
        client
            .set_pending_peer(laptop.device_id, &laptop.label, &mut rng)
            .unwrap();
        client.mark_device_peer(to_laptop, &mut rng).unwrap();
        while client.take_sync_send().is_some() {}
        // The channel of each device as the node stored it.
        for queue in [[0x7C; 32], [0x7D; 32]] {
            let change = StateChange::Contact {
                contact: ContactId(queue),
                state: contact_state(6),
            };
            client.commit_network(&[change], &[], T0, &mut rng).unwrap();
        }

        let secret = |guard: u8| [0xA0 + guard; 32];
        let sends = |client: &mut TestClient| -> Vec<(ConversationId, Vec<u8>)> {
            core::iter::from_fn(|| client.take_sync_send())
                .map(|send| (send.peer, send.app))
                .collect()
        };

        // DEV-319: each device of the set holds the guard of each contact.
        for conversation in &conversations {
            client
                .publish_channel_entry(*conversation, &mut rng)
                .unwrap();
        }

        let first = sends(&mut client);
        for device in [to_tablet, to_laptop] {
            let held = first
                .iter()
                .filter(|(peer, app)| *peer == device && carries(app, &secret(1)))
                .count();
            assert_eq!(held, 2);
        }

        // The user removes the tablet. Part 7 §7.7 step 2: each contact
        // owes a rotation, and the node sets a new guard with it.
        client.revoke_device(tablet, &mut rng).unwrap();
        let owed = client.rotation_owed(5_000).unwrap();
        assert_eq!(owed.len(), 2);
        assert!(contacts
            .iter()
            .all(|contact| owed.contains(&(contact.0, true))));
        sends(&mut client);
        commit(&mut client, 2, &mut rng);

        // NET-357: the new secret of each contact goes to the laptop, and
        // no record with it goes to the tablet.
        let second = sends(&mut client);
        let held = second
            .iter()
            .filter(|(peer, app)| *peer == to_laptop && carries(app, &secret(2)))
            .count();
        assert_eq!(held, 2);
        assert!(!second
            .iter()
            .any(|(peer, app)| *peer == to_tablet && carries(app, &secret(2))));
        // A commit that holds the same guard publishes nothing.
        commit(&mut client, 2, &mut rng);
        assert!(sends(&mut client).is_empty());
        client.audit().unwrap();
    }

    #[test]
    fn a_contact_with_no_bundle_that_waits_asks_the_user_nothing() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(332);

        // A stored contact of an earlier form holds no question.
        assert_eq!(client.renewal_ask(conversation).unwrap(), None);
        assert!(client.renewal_contact(conversation).is_err());
        assert!(client
            .answer_renewal_stored(conversation, true, &mut rng)
            .is_err());
        // A form with no channel holds none, and a commit of it tells the
        // view nothing.
        while client.next_event().is_some() {}
        let change = StateChange::Contact {
            contact,
            state: guarded_state(&contact, 1),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();
        assert_eq!(client.renewal_ask(conversation).unwrap(), None);
        assert!(!core::iter::from_fn(|| client.next_event())
            .any(|event| matches!(event, crate::Event::RenewalAsk { .. })));
    }

    /// A handle at rotation 2 and version 1, as a claim and one rotation
    /// left it.
    fn held_handle() -> super::Published {
        super::Published {
            id: [3; 16],
            kind: super::EntryKind::Handle,
            index: 0,
            rotation: 2,
            label: vec![1],
            name: b"name".to_vec(),
            queue: [4; 32],
            rendezvous: vec![5; 8],
            version: 1,
            created_at: 100,
            expires_at: 0,
            renewed_at: 100,
            queue_since: 100,
            previous: None,
            foreign: false,
            pending: None,
        }
    }

    fn entry_public(
        client: &TestClient,
        kind: super::EntryKind,
        index: u32,
        rotation: u32,
    ) -> Vec<u8> {
        client
            .entry_key(kind, index, rotation)
            .unwrap()
            .public()
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn a_reset_keeps_the_key_of_each_published_entry_until_the_log_shows_its_next_key() {
        use super::{EntryKind, Published};
        let (mut client, mut rng, _, _) = client_with_contact(313);
        let entry = held_handle();
        client.put_published(&entry, &mut rng).unwrap();
        let before = entry_public(&client, EntryKind::Handle, 0, 2);
        let unused = entry_public(&client, EntryKind::Address, 7, 0);
        client.reset_identity(T0, &mut rng).unwrap();

        // DEV-306, DIS-093: the directory holds the key of the entry, and
        // this device still answers under it.
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);

        // The rotation of the key, and each new entry, take the new root.
        assert_ne!(entry_public(&client, EntryKind::Address, 7, 0), unused);

        // The log shows the entry as this device holds it: the root stays.
        client.confirm_published(&entry.id, &mut rng).unwrap();
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);

        // The store takes the rotation first. The key before it signs the
        // write, thus it stays while the directory did not take the write.
        let rotated = Published {
            rotation: 3,
            version: 2,
            ..entry.clone()
        };
        client.put_published(&rotated, &mut rng).unwrap();
        client.put_published(&rotated, &mut rng).unwrap();
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);

        // The log shows the rotation under its key: the earlier root has no
        // more use, and it leaves the store.
        client.confirm_published(&entry.id, &mut rng).unwrap();
        assert!(client.earlier_roots_row().unwrap().is_none());
        assert_ne!(entry_public(&client, EntryKind::Handle, 0, 2), before);
        client.drop_published(&entry.id, &mut rng).unwrap();
        client.audit().unwrap();
    }

    #[test]
    fn a_refused_rotation_after_a_reset_leaves_the_key_that_renews_the_handle() {
        use super::{EntryKind, Published};
        let (mut client, mut rng, _, _) = client_with_contact(315);
        let entry = held_handle();
        let link = Published {
            id: [6; 16],
            kind: EntryKind::Address,
            index: 1,
            rotation: 0,
            ..entry.clone()
        };
        client.put_published(&entry, &mut rng).unwrap();
        client.put_published(&link, &mut rng).unwrap();
        let before = entry_public(&client, EntryKind::Handle, 0, 2);
        client.reset_identity(T0, &mut rng).unwrap();
        let roots = client.earlier_roots_row().unwrap().unwrap();

        // The steps of a rotation that the directory refuses: the store
        // takes the next version, and then the version before it again.
        let rotated = Published {
            rotation: 3,
            version: 2,
            queue: [9; 32],
            ..entry.clone()
        };
        client.put_published(&rotated, &mut rng).unwrap();

        // The upkeep of another entry runs between the two writes.
        client.confirm_published(&link.id, &mut rng).unwrap();
        client.put_published(&entry, &mut rng).unwrap();

        // DEV-306: the state is the one before the call, with its roots.
        assert_eq!(client.earlier_roots_row().unwrap().unwrap(), roots);
        assert_eq!(client.published().unwrap().len(), 2);

        // The directory holds the key of the earlier root, and the renewal
        // and the next rotation answer under it.
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);
        client.confirm_published(&entry.id, &mut rng).unwrap();
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);
        client.audit().unwrap();
    }

    #[test]
    fn a_rotation_with_no_answer_after_a_reset_keeps_its_signer_until_the_log_shows_it() {
        use super::{EntryKind, Published};
        let (mut client, mut rng, _, _) = client_with_contact(316);
        let entry = held_handle();
        let link = Published {
            id: [6; 16],
            kind: EntryKind::Address,
            index: 1,
            rotation: 0,
            ..entry.clone()
        };
        client.put_published(&entry, &mut rng).unwrap();
        client.put_published(&link, &mut rng).unwrap();
        let before = entry_public(&client, EntryKind::Handle, 0, 2);
        client.reset_identity(T0, &mut rng).unwrap();

        // The write left, and no answer came: the store keeps the rotation.
        let rotated = Published {
            rotation: 3,
            version: 2,
            ..entry.clone()
        };
        client.put_published(&rotated, &mut rng).unwrap();

        // The upkeep writes each other entry and reads the log for it.
        client.put_published(&link, &mut rng).unwrap();
        client.confirm_published(&link.id, &mut rng).unwrap();

        // The log still shows the version before under the key of the
        // earlier root, which signs the write again (DIS-093).
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);
        let next = entry_public(&client, EntryKind::Handle, 0, 3);
        assert_ne!(next, before);

        // The write goes again, and the store marks its time.
        let again = Published {
            queue_since: 900,
            ..rotated.clone()
        };
        client.put_published(&again, &mut rng).unwrap();
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 2), before);

        // The log shows the rotation: the earlier root of the handle goes,
        // and the one of the link stays.
        client.confirm_published(&entry.id, &mut rng).unwrap();
        assert_ne!(entry_public(&client, EntryKind::Handle, 0, 2), before);
        assert_eq!(entry_public(&client, EntryKind::Handle, 0, 3), next);
        assert!(client.earlier_roots_row().unwrap().is_some());

        // The link goes: no entry holds a name of an earlier root.
        client.drop_published(&link.id, &mut rng).unwrap();
        assert!(client.earlier_roots_row().unwrap().is_none());
        client.audit().unwrap();
    }

    /// The object of a backup write at the relays, as the transfer gives it.
    fn uploaded_backup(tag: u8) -> umbra_core::attach::transfer::Uploaded {
        use umbra_core::attach::{transfer::ChunkCredential, CHUNK_SIZE};
        use umbra_crypto::secret::Secret;
        use umbra_wire::descriptor::{ChunkRef, FileDescriptor, Level};

        umbra_core::attach::transfer::Uploaded {
            descriptor: FileDescriptor {
                level: Level::Data,
                file_key: Secret::new([tag; 32]),
                file_nonce: [2; 24],
                commit: [3; 32],
                digest: [4; 32],
                media_seconds: 0,
                padded_size: CHUNK_SIZE as u32,
                mime_class: 0,
                pixel_w: 0,
                pixel_h: 0,
                refs: vec![ChunkRef {
                    relay_id: [5; 32],
                    chunk_id: [tag; 32],
                    cred_pk: [7; 32],
                    replicas: [[0; 12]; 2],
                }],
            },
            credentials: vec![ChunkCredential {
                chunk_id: [tag; 32],
                cred: Secret::new([8; 32]),
                relays: vec![[5; 32], [9; 32]],
            }],
        }
    }

    #[test]
    fn a_reset_makes_a_new_recovery_code_and_ends_the_backup_of_the_old_one() {
        let (mut client, mut rng, _, conversation) = client_with_contact(317);
        let second = ContactId([0x6B; 32]);
        let change = StateChange::Contact {
            contact: second,
            state: contact_state(6),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();
        let second = client.conversation_for(&second.0).unwrap();
        client
            .split_social(&[conversation, second], 2, T0, &mut rng)
            .unwrap();
        assert_eq!(client.shares_given().unwrap().len(), 2);

        let now = T0 / 1_000;
        let week = 3_000;
        let code = client.recovery_code(&mut rng).unwrap().bytes();
        let upload = client.backup_due(now, true).unwrap().unwrap();
        client
            .backup_uploaded(upload.pending, &uploaded_backup(1), 168 * 3_000, &mut rng)
            .unwrap();
        let old = client.backup_credentials(week, &mut rng).unwrap();
        assert!(client.last_backup_at().unwrap().is_some());

        client.reset_identity(T0, &mut rng).unwrap();

        // DEV-346: a new code, and no state of the backup of the old one.
        // The shares of the old code open nothing, thus the split ends.
        let fresh = client.recovery_code(&mut rng).unwrap().bytes();
        assert_ne!(fresh.expose(), code.expose());
        let new = client.backup_credentials(week, &mut rng).unwrap();
        assert_ne!(new.handle, old.handle);
        assert_ne!(new.key.expose(), old.key.expose());
        assert!(client.last_backup_at().unwrap().is_none());
        assert!(client.shares_given().unwrap().is_empty());

        // The next backup is a full object under the new code, at once.
        let upload = client.backup_due(now + 60, true).unwrap().unwrap();
        assert!(upload.pending.is_full());
        client.audit().unwrap();
    }

    #[test]
    fn a_full_backup_root_takes_its_full_object_at_the_drawn_time() {
        use umbra_core::identity::BACKUP_ROOT_ENTRIES;
        let (mut client, mut rng, _, _) = client_with_contact(318);
        let mut now = T0 / 1_000;

        // IDN-185: the early clock fills a root inside its window. Each
        // write comes after the draw of the one before it.
        for tag in 0..BACKUP_ROOT_ENTRIES {
            let upload = client.backup_due(now, true).unwrap().unwrap();
            assert_eq!(upload.pending.is_full(), tag == 0);
            let tag = u8::try_from(tag).unwrap();
            client
                .backup_uploaded(upload.pending, &uploaded_backup(tag), 168 * 3_000, &mut rng)
                .unwrap();
            now += umbra_core::identity::BACKUP_EARLY_INTERVAL * 3 / 2 + 1;
        }

        // IDN-081: the full object of a full root waits for its own draw,
        // and does not follow the last write at once.
        let last = now - (umbra_core::identity::BACKUP_EARLY_INTERVAL * 3 / 2 + 1);
        assert!(client.backup_due(last + 60, true).unwrap().is_none());
        let upload = client.backup_due(now, true).unwrap().unwrap();
        assert!(upload.pending.is_full());
    }

    #[test]
    fn a_linked_device_takes_the_lamport_counter_of_the_device_that_owns_the_channels() {
        use umbra_core::devset::engine::SyncEngine;
        let (mut client, mut rng, _, _) = client_with_contact(319);
        let (peer, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;

        // The sync channel as the node stored it.
        let channel = ContactId([0x7C; 32]);
        let change = StateChange::Contact {
            contact: channel,
            state: contact_state(6),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();

        // A record of the peer whose Lamport counter is far above the bound
        // of DEV-275. The peer took values of other devices that this
        // device did not see.
        let mut engine = SyncEngine::new(peer, &[own]).unwrap();
        let mut far = |msg_id: u8| {
            let item = engine
                .relay_mutable(0x7F, b"key", b"value", 1 << 40, peer, [msg_id; 16], 10)
                .unwrap();
            record(AppKind::DeviceSet, [msg_id; 16], &item.body)
        };
        let took = |client: &TestClient| {
            let mut engine = client.sync_engine().unwrap().unwrap();
            !engine.acknowledgments(u64::MAX).unwrap().is_empty()
        };

        // This device owns the channels: the bound holds, and it takes
        // neither the counter nor the value.
        client
            .commit_network(&[], &[(channel, far(0x41))], T0, &mut rng)
            .unwrap();
        assert!(!took(&client));

        // The same store as the one of a linked device. Its one peer owns
        // the channels, and the device takes a record of that peer at any
        // value.
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(super::devices::DEVICE_SELF, b"self");
        let mut identity = open
            .store
            .get(super::devices::DEVICE_SELF, &row)
            .unwrap()
            .unwrap();
        identity[0] = 0;
        let mut batch = open.store.begin();
        batch
            .put(super::devices::DEVICE_SELF, row, None, &identity, &mut rng)
            .unwrap();
        batch.commit().unwrap();
        assert!(!client.owns_channels().unwrap());
        client
            .commit_network(&[], &[(channel, far(0x42))], T0, &mut rng)
            .unwrap();
        assert!(took(&client));
    }

    #[test]
    fn the_item_of_a_channel_comes_from_the_device_that_owns_the_channels_alone() {
        use umbra_core::{
            devset::{
                engine::SyncEngine,
                sync::{ChannelEntry, CHANNEL_END_LEN, ITEM_CHANNEL},
            },
            session::node::stored_channel_end,
        };
        let (mut client, mut rng, contact, conversation) = client_with_contact(321);
        let (peer, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let change = StateChange::Contact {
            contact: channel,
            state: contact_state(6),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();
        let subject = client.subject_of(conversation).unwrap().unwrap();
        let entry = |end: u8| ChannelEntry {
            salt: [5; 16],
            conversation: contact.0,
            peer_static: [6; 32],
            outbound: Zeroizing::new(vec![end; CHANNEL_END_LEN]),
            guard_seq: u32::from(end),
            guard_secret: Zeroizing::new([end; 32]),
        };
        let mut engine = SyncEngine::new(peer, &[own]).unwrap();
        let mut item = |end: u8, writer, key: &[u8; 32], msg_id: u8| {
            let item = engine
                .relay_mutable(
                    ITEM_CHANNEL,
                    key,
                    &entry(end).encode(),
                    u64::from(msg_id),
                    writer,
                    [msg_id; 16],
                    10,
                )
                .unwrap();
            record(AppKind::DeviceSet, [msg_id; 16], &item.body)
        };
        let end_of = |client: &mut TestClient| {
            let stored = client.stored_network().unwrap();
            let (_, state) = stored
                .contacts
                .iter()
                .find(|(held, _)| *held == conversation)
                .unwrap();
            stored_channel_end(state)
                .ok()
                .flatten()
                .map(|end| (end.outbound.to_vec(), end.guard_seq, *end.guard_secret))
        };

        // DEV-320: the device that owns the channels takes no such item.
        client
            .commit_network(
                &[],
                &[(channel, item(7, peer, &subject, 0x41))],
                T0,
                &mut rng,
            )
            .unwrap();
        assert_eq!(end_of(&mut client), None);

        // The same store as the one of a linked device, whose one peer
        // owns the channels.
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(super::devices::DEVICE_SELF, b"self");
        let mut identity = open
            .store
            .get(super::devices::DEVICE_SELF, &row)
            .unwrap()
            .unwrap();
        identity[0] = 0;
        let mut batch = open.store.begin();
        batch
            .put(super::devices::DEVICE_SELF, row, None, &identity, &mut rng)
            .unwrap();
        batch.commit().unwrap();

        // An item that another device wrote changes nothing, and neither
        // does one whose subject names another contact.
        client
            .commit_network(
                &[],
                &[(channel, item(8, [0xEE; 16], &subject, 0x42))],
                T0,
                &mut rng,
            )
            .unwrap();
        assert_eq!(end_of(&mut client), None);
        client
            .commit_network(
                &[],
                &[(channel, item(8, peer, &[0x11; 32], 0x43))],
                T0,
                &mut rng,
            )
            .unwrap();
        assert_eq!(end_of(&mut client), None);

        // The item of the device that owns the channels gives the contact
        // the form that a node restores, with the key of the peer.
        client
            .commit_network(
                &[],
                &[(channel, item(9, peer, &subject, 0x44))],
                T0,
                &mut rng,
            )
            .unwrap();
        // The renewal guard comes with it, for the bundle of a take-over.
        assert_eq!(
            end_of(&mut client),
            Some((vec![9; CHANNEL_END_LEN], 9, [9; 32]))
        );
        assert!(!client.is_shadow_contact(conversation).unwrap());
        assert_eq!(client.identity_keys(conversation).unwrap().1, [6; 32]);

        // The conversation keeps its row, and no second one comes.
        assert_eq!(client.conversations().unwrap(), [conversation]);
        client.audit().unwrap();
    }

    #[test]
    fn a_contact_row_from_an_earlier_state_starts_no_run() {
        use super::{Event, State, TableId};
        let (mut client, mut rng, contact, conversation) = client_with_contact(331);
        client.stored_network().unwrap();
        let key = (TableId::CONTACT, conversation.0);
        client.lock();
        let State::Locked(backend) = &mut client.state else {
            panic!("the client did not lock");
        };
        let earlier = backend.rows_mut()[&key].clone();
        client.unlock(&units("correct horse"), 1_000).unwrap();

        // The ratchet of the contact moves on.
        let change = StateChange::Contact {
            contact,
            state: contact_state(7),
        };
        client.commit_network(&[change], &[], T0, &mut rng).unwrap();

        // A party with the file puts the earlier row back. The unlock reads
        // no row of the table (IDN-037).
        client.lock();
        let State::Locked(backend) = &mut client.state else {
            panic!("the client did not lock");
        };
        backend.rows_mut().insert(key, earlier);
        client.unlock(&units("correct horse"), 1_000).unwrap();
        while client.next_event().is_some() {}
        // IDN-195: no run takes the ratchet of that row.
        assert!(matches!(client.stored_network(), Err(Error::Integrity)));
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
    }

    /// IMP-188: an unlock gives success only for an unlocked client, and
    /// each call checks the passphrase.
    #[test]
    fn an_unlock_checks_the_passphrase_at_each_call() {
        use super::Event;
        let (mut client, _, _, conversation) = client_with_contact(332);
        let wrong = units("any text");

        // An open client takes no other passphrase.
        assert_eq!(client.unlock(&wrong, 1_000), Err(Error::WrongPassphrase));
        assert!(client.is_unlocked());

        // A second lock keeps the backend, thus the passphrase opens it.
        client.lock();
        client.lock();
        assert_eq!(client.unlock(&wrong, 1_000), Err(Error::WrongPassphrase));
        client.unlock(&units("correct horse"), 1_000).unwrap();
        assert!(client.is_unlocked());

        // The lock event that no thread read leaves at the unlock.
        assert!(core::iter::from_fn(|| client.next_event()).all(|event| event != Event::Locked));

        // A locked client takes no other passphrase, and it stays locked.
        client.lock();
        assert_eq!(client.unlock(&wrong, 1_000), Err(Error::WrongPassphrase));
        assert!(!client.is_unlocked());
        assert!(matches!(client.messages(conversation), Err(Error::Locked)));
    }

    /// IMP-188: a row that does not read after the store opened stops no
    /// unlock. The user learns of it one time, and each other record waits
    /// again.
    #[test]
    fn a_row_that_does_not_read_after_the_open_stops_no_unlock() {
        use super::{
            files::FILE_STATE, Event, TableId, AUTO_LOCK_DEFAULT, AUTO_LOCK_SETTING, OUTBOX,
            SETTINGS,
        };
        let (mut client, mut rng, _, conversation) = client_with_contact(334);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("waits for its relay")).unwrap();
        let sent = client.send_draft(draft, T0, &mut rng).unwrap();
        while client.take_outgoing().is_some() {}
        client.set_auto_lock(60, &mut rng).unwrap();

        // A record that waits, the state of a file, and the setting of the
        // auto-lock, each in a form that does not parse.
        let open = client.open_mut().unwrap();
        let short = open.store.row_id(TableId::MESSAGE, b"short");
        let setting = open.store.row_id(SETTINGS, AUTO_LOCK_SETTING);
        let mut batch = open.store.begin();
        batch
            .put(
                TableId::MESSAGE,
                short,
                Some(conversation.0),
                &[1, 2],
                &mut rng,
            )
            .unwrap();
        batch.put(OUTBOX, short, None, &[], &mut rng).unwrap();
        batch
            .put(FILE_STATE, short, Some(conversation.0), &[9], &mut rng)
            .unwrap();
        batch
            .put(SETTINGS, setting, None, &[0; 3], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        client.lock();
        while client.next_event().is_some() {}

        client.unlock(&units("correct horse"), 1_000).unwrap();
        assert!(client.is_unlocked());
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
        assert_eq!(client.next_event(), None);
        assert_eq!(
            client.take_outgoing().map(|record| record.message),
            Some(sent)
        );
        assert!(client.take_outgoing().is_none());
        assert!(client.info(&sent).is_ok());

        // The auto-lock takes the default of IMP-119, and not the setting
        // in RAM from before the lock.
        assert_eq!(client.auto_lock_seconds(), Ok(AUTO_LOCK_DEFAULT));
        client.tick(1_000 + 61);
        assert!(client.is_unlocked());
        client.tick(1_000 + AUTO_LOCK_DEFAULT);
        assert!(!client.is_unlocked());

        // The start of a run reads the queues again, and the rows still
        // stop nothing.
        client.unlock(&units("correct horse"), 2_000).unwrap();
        while client.next_event().is_some() {}
        client.requeue_waiting().unwrap();
        client.requeue_transfers().unwrap();
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
        assert_eq!(client.next_event(), None);
        assert_eq!(
            client.take_outgoing().map(|record| record.message),
            Some(sent)
        );
    }

    /// IMP-203, IMP-204: the screen block is on until the user turns it
    /// off, the store keeps the choice, and a value that does not read is
    /// on.
    #[test]
    fn the_screen_block_is_on_until_the_user_turns_it_off() {
        use super::{SCREEN_BLOCK_SETTING, SETTINGS};
        let (mut client, mut rng, _, _) = client_with_contact(337);
        assert_eq!(client.screen_block(), Ok(true));

        client.set_screen_block(false, &mut rng).unwrap();
        assert_eq!(client.screen_block(), Ok(false));
        client.lock();
        client.unlock(&units("correct horse"), 1_000).unwrap();
        assert_eq!(client.screen_block(), Ok(false));

        client.set_screen_block(true, &mut rng).unwrap();
        assert_eq!(client.screen_block(), Ok(true));

        client.set_screen_block(false, &mut rng).unwrap();
        let open = client.open_mut().unwrap();
        let setting = open.store.row_id(SETTINGS, SCREEN_BLOCK_SETTING);
        let mut batch = open.store.begin();
        batch
            .put(SETTINGS, setting, None, &[7; 2], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        assert_eq!(client.screen_block(), Ok(true));
    }

    /// IMP-188: a setting that the platform reads with the open store and
    /// that does not read gives its value of no row, thus the platform
    /// shows the store. The unlock tells the user of the fault one time.
    #[test]
    fn a_setting_that_does_not_read_keeps_no_store_closed() {
        use super::{Event, AUTO_DOWNLOAD_DEFAULT, AUTO_DOWNLOAD_SETTING, SETTINGS};
        let (mut client, mut rng, _, _) = client_with_contact(335);
        client.set_auto_download_limit(1_000, &mut rng).unwrap();

        let open = client.open_mut().unwrap();
        let setting = open.store.row_id(SETTINGS, AUTO_DOWNLOAD_SETTING);
        let mut batch = open.store.begin();
        batch
            .put(SETTINGS, setting, None, &[0; 3], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        client.lock();
        while client.next_event().is_some() {}

        client.unlock(&units("correct horse"), 1_000).unwrap();
        assert!(client.is_unlocked());
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
        assert_eq!(client.next_event(), None);

        assert_eq!(client.auto_download_limit(), Ok(AUTO_DOWNLOAD_DEFAULT));
        assert_eq!(client.unmetered_only(), Ok(false));
        assert_eq!(client.owns_channels_shown(), Ok(true));
        assert_eq!(client.last_backup_at(), Ok(None));
    }

    /// IMP-188: the platform tells the cost of the network before it shows
    /// the open store, thus a file row that does not read fails no call.
    #[test]
    fn a_file_row_that_does_not_read_fails_no_change_of_the_network() {
        use super::{files::FILE_STATE, Event, FileState, TableId};
        let (mut client, mut rng, _, _) = client_with_contact(336);
        client.set_unmetered_only(true, &mut rng).unwrap();

        // A state row that is too short, and a held file whose message row
        // does not read.
        let open = client.open_mut().unwrap();
        let short = open.store.row_id(FILE_STATE, b"short");
        let held = open.store.row_id(FILE_STATE, b"held");
        let held_row = [&[FileState::Held as u8][..], &[0; 7], &7u64.to_be_bytes()].concat();
        let mut batch = open.store.begin();
        batch
            .put(FILE_STATE, short, None, &[0; 3], &mut rng)
            .unwrap();
        batch
            .put(FILE_STATE, held, None, &held_row, &mut rng)
            .unwrap();
        batch
            .put(TableId::MESSAGE, held, None, &[0; 3], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        while client.next_event().is_some() {}

        assert_eq!(client.set_metered(false, &mut rng), Ok(0));
        assert_eq!(client.next_event(), Some(Event::IntegrityFault));
        assert_eq!(client.next_event(), None);
    }

    /// IDN-200: a party with the file that drops each table MAC and the
    /// mark of IDN-193 leaves the root seed, and the unlock fails.
    #[test]
    fn a_store_with_rows_and_no_table_mac_does_not_unlock() {
        use super::{Event, State, TableId, SET_MARK};
        let (mut client, _, _, _) = client_with_contact(333);
        let mark = client
            .open_ref()
            .unwrap()
            .store
            .row_id(TableId::LOCAL_IDENTITY, SET_MARK);
        let header = *client.header();
        client.lock();
        let State::Locked(backend) = &mut client.state else {
            panic!("the client did not lock");
        };
        let mut rows = backend.rows_mut().clone();
        assert!(rows.remove(&(TableId::LOCAL_IDENTITY, mark)).is_some());
        let mut stripped = MemoryBackend::default();
        *stripped.rows_mut() = rows;

        let mut opened = TestClient::open(stripped, Element([1; 32]), header, 1_000);
        assert_eq!(
            opened.unlock(&units("correct horse"), 1_000),
            Err(Error::Integrity)
        );
        assert_eq!(opened.next_event(), Some(Event::IntegrityFault));
    }

    #[test]
    fn a_row_that_does_not_parse_ends_no_batch_of_a_read_receipt() {
        use super::{Event, TableId};
        let (mut client, mut rng, contact, conversation) = client_with_contact(319);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("to the contact")).unwrap();
        let sent = client.send_draft(draft, T0, &mut rng).unwrap();
        while client.take_outgoing().is_some() {}
        client
            .set_delivery(&sent, Delivery::Accepted, &mut rng)
            .unwrap();

        // A row of this conversation whose record does not parse, as a
        // damaged file leaves it.
        let damaged = super::stored_message(
            super::OUTGOING,
            Delivery::Accepted,
            conversation,
            super::StoredAt {
                order_ms: T0 + 1,
                clock_ms: T0 + 1,
            },
            &[0xFF; 3],
        );
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(TableId::MESSAGE, b"a damaged row");
        let mut batch = open.store.begin();
        batch
            .put(
                TableId::MESSAGE,
                row,
                Some(conversation.0),
                &damaged,
                &mut rng,
            )
            .unwrap();
        batch.commit().unwrap();
        while client.next_event().is_some() {}

        // The batch commits, the message of this device moves, and the
        // user learns of the fault one time (IDN-039). A batch that failed
        // would acknowledge no record, and the relay would give the
        // receipt again at each run.
        let sent_id = {
            let open = client.open_ref().unwrap();
            let plain = open.store.get(TableId::MESSAGE, &sent.0).unwrap().unwrap();
            AppMessage::parse(&plain[super::MESSAGE_PREFIX..], Channel::Pairwise)
                .unwrap()
                .msg_id
        };
        let body = ReceiptBody {
            targets: vec![sent_id],
        };
        let mut encoded = vec![0u8; 2 + 16];
        body.encode(&mut encoded).unwrap();
        let receipt = record(AppKind::ReadReceipt, [0x23; 16], &encoded);
        client
            .commit_network(&[], &[(contact, receipt)], T0 + 3, &mut rng)
            .unwrap();
        assert_eq!(client.info(&sent).unwrap().delivery, Delivery::Read);

        let mut faults = 0;
        while let Some(event) = client.next_event() {
            faults += usize::from(event == Event::IntegrityFault);
        }
        assert_eq!(faults, 1);
    }

    #[test]
    fn a_row_that_names_another_owner_ends_no_batch_and_the_user_learns_of_it_once() {
        use super::{Event, TableId};
        let (mut client, mut rng, contact, conversation) = client_with_contact(318);

        // A message of this device that a relay took, and a message of the
        // contact.
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("to the contact")).unwrap();
        let sent = client.send_draft(draft, T0, &mut rng).unwrap();
        while client.take_outgoing().is_some() {}
        client
            .set_delivery(&sent, Delivery::Accepted, &mut rng)
            .unwrap();
        let from_contact = record(AppKind::Text, [0x21; 16], b"from the contact");
        client
            .commit_network(&[], &[(contact, from_contact)], T0 + 1, &mut rng)
            .unwrap();
        // IMP-121: a row in the owner column of this conversation whose
        // plaintext names another one. A store of record version 0x01 that
        // a party changed leaves such a row after the move.
        let other = ConversationId([0x44; 16]);
        let foreign = super::stored_message(
            super::OUTGOING,
            Delivery::Accepted,
            other,
            super::StoredAt {
                order_ms: T0 + 2,
                clock_ms: T0 + 2,
            },
            &record(AppKind::Text, [0x22; 16], b"of another conversation"),
        );
        let open = client.open_mut().unwrap();
        let row = open
            .store
            .row_id(TableId::MESSAGE, b"a row of another owner");
        let mut batch = open.store.begin();
        batch
            .put(
                TableId::MESSAGE,
                row,
                Some(conversation.0),
                &foreign,
                &mut rng,
            )
            .unwrap();
        batch.commit().unwrap();
        while client.next_event().is_some() {}
        let faults = |client: &mut TestClient| {
            let mut faults = 0;
            while let Some(event) = client.next_event() {
                faults += usize::from(event == Event::IntegrityFault);
            }

            faults
        };

        // The list of the conversations still shows the conversation with
        // each row that reads, and one fault for the call (IDN-039).
        let summaries = client.summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].unread, 1);
        assert_eq!(faults(&mut client), 1);

        // A read receipt of the contact: the batch commits, the message of
        // this device moves, the foreign row stays, and the fault shows one
        // time. A batch that failed would acknowledge no record, and the
        // receipt would come again at each run.
        let sent_id = {
            let open = client.open_ref().unwrap();
            let plain = open.store.get(TableId::MESSAGE, &sent.0).unwrap().unwrap();
            AppMessage::parse(&plain[super::MESSAGE_PREFIX..], Channel::Pairwise)
                .unwrap()
                .msg_id
        };
        let body = ReceiptBody {
            targets: vec![sent_id],
        };
        let mut encoded = vec![0u8; 2 + 16];
        body.encode(&mut encoded).unwrap();
        let receipt = record(AppKind::ReadReceipt, [0x23; 16], &encoded);
        client
            .commit_network(&[], &[(contact, receipt)], T0 + 3, &mut rng)
            .unwrap();
        assert_eq!(client.info(&sent).unwrap().delivery, Delivery::Read);
        assert_eq!(faults(&mut client), 1);
        let held = client.open_ref().unwrap().store.get(TableId::MESSAGE, &row);
        assert_eq!(held.unwrap().unwrap(), foreign.to_vec());

        // The read receipt of this device to the contact still waits for
        // its send after the user opened the conversation.
        let settings = super::ReceiptSettings {
            delivery: true,
            read: true,
        };
        client
            .set_receipt_settings(conversation, settings, &mut rng)
            .unwrap();
        client.mark_read(conversation, T0 + 4, &mut rng).unwrap();
        assert_eq!(faults(&mut client), 1);
        let open = client.open_ref().unwrap();
        let waiting = open
            .store
            .list(super::RECEIPT, Some(&conversation.0))
            .unwrap();
        assert!(waiting
            .iter()
            .any(|(_, held)| held.get(super::RECEIPT_KIND) == Some(&(AppKind::ReadReceipt as u8))));
    }

    #[test]
    fn a_download_that_fails_after_the_life_of_its_chunks_is_gone() {
        use super::{Event, FileState};
        use umbra_core::attach::CHUNK_LIFE_MAX;
        let (mut client, mut rng, contact, _) = client_with_contact(317);
        let file = record(AppKind::Attachment, [0x71; 16], &[1, 2, 3]);
        client
            .commit_network(&[], &[(contact, file)], T0, &mut rng)
            .unwrap();
        let message = loop {
            match client.next_event() {
                Some(Event::Message { message, .. }) => break message,
                Some(_) => {}
                None => panic!("no message"),
            }
        };
        let state = |client: &TestClient| client.file_info(&message).unwrap().unwrap().state;

        // ATT-010: a replica that no consensus names answers nothing, and
        // the fetch fails. Inside the life of the chunks a tap tries again.
        client.clock = T0 / 1_000 + CHUNK_LIFE_MAX - 1;
        client.download_failed(&message, &mut rng).unwrap();
        assert_eq!(state(&client), FileState::Failed);

        // ATT-160: no relay holds a chunk after `CHUNK_LIFE_MAX`, thus the
        // file is gone, and no tap fetches it again (ATT-052).
        client.clock = T0 / 1_000 + CHUNK_LIFE_MAX;
        client.download_failed(&message, &mut rng).unwrap();
        assert_eq!(state(&client), FileState::Gone);
        assert!(matches!(
            client.fetch_file(&message, &mut rng),
            Err(Error::Malformed)
        ));
        client.audit().unwrap();
    }

    #[test]
    fn an_upload_with_no_record_keeps_the_erase_of_its_chunks() {
        use umbra_core::attach::transfer::{ChunkCredential, Shape, Uploaded};
        use umbra_crypto::secret::Secret;
        use umbra_wire::descriptor::{ChunkRef, FileDescriptor, Level};
        let uploaded = |seed: u8| {
            let file_key = Secret::new([seed; 32]);
            let file_nonce = [seed; 24];
            Uploaded {
                descriptor: FileDescriptor {
                    level: Level::Data,
                    commit: umbra_core::attach::seal::commit(&file_key, &file_nonce),
                    file_key,
                    file_nonce,
                    digest: [seed; 32],
                    media_seconds: 0,
                    padded_size: 32_650,
                    mime_class: 1,
                    pixel_w: 0,
                    pixel_h: 0,
                    refs: vec![ChunkRef {
                        relay_id: [0x31; 32],
                        chunk_id: [seed; 32],
                        cred_pk: [0x33; 32],
                        replicas: [[0x34; 12], [0x35; 12]],
                    }],
                },
                credentials: vec![ChunkCredential {
                    chunk_id: [seed; 32],
                    cred: Secret::new([0x36; 32]),
                    relays: vec![[0x31; 32], [0x37; 32], [0x38; 32]],
                }],
            }
        };
        let due = |client: &mut TestClient| {
            client.requeue_transfers().unwrap();
            let mut due = Vec::new();
            while let Some(job) = client.take_erasure() {
                due.push(job.chunk_id[0]);
            }
            due
        };
        let (mut client, mut rng, _, conversation) = client_with_contact(315);

        // The user deletes a message while its file goes up.
        let mut draft = client.new_draft(conversation);
        draft
            .attach(Zeroizing::new(vec![7; 64]), Shape::default())
            .unwrap();
        let message = client.send_draft(draft, T0, &mut rng).unwrap();
        client.take_upload().unwrap();
        client.delete_for_me(&message).unwrap();
        assert!(client.take_erasure().is_none());

        // ATT-204: the upload ends with no record to name its chunks, thus
        // they go at their relays, also after a new start.
        assert!(client
            .upload_done(&message, &uploaded(7), &mut rng)
            .is_err());
        assert_eq!(client.take_erasure().unwrap().chunk_id, [7; 32]);
        assert_eq!(due(&mut client), [7]);
        client.chunk_erased(&[7; 32]).unwrap();
        assert!(due(&mut client).is_empty());

        // An upload that a run or a failure ended keeps them the same way.
        client
            .keep_abandoned(&uploaded(8).credentials, &mut rng)
            .unwrap();
        assert_eq!(due(&mut client), [8]);
        client.chunk_erased(&[8; 32]).unwrap();
        assert!(due(&mut client).is_empty());

        // A cancel of a file message that waits for its send takes each
        // row of the file, and its chunks go at their relays (`ATT-161`).
        let mut draft = client.new_draft(conversation);
        draft
            .attach(Zeroizing::new(vec![9; 64]), Shape::default())
            .unwrap();
        let waiting = client.send_draft(draft, T0 + 1, &mut rng).unwrap();
        client.take_upload().unwrap();
        client
            .upload_done(&waiting, &uploaded(9), &mut rng)
            .unwrap();
        assert!(client.cancel_send(&waiting).unwrap());
        assert!(!client.cancel_send(&waiting).unwrap());
        for table in [
            super::TableId::MESSAGE,
            super::OUTBOX,
            super::FILE_DATA,
            super::FILE_STATE,
            super::CHUNK_CRED,
        ] {
            let store = &client.open_ref().unwrap().store;
            assert!(store.get(table, &waiting.0).unwrap().is_none());
        }
        assert_eq!(due(&mut client), [9]);
        client.chunk_erased(&[9; 32]).unwrap();
        assert!(due(&mut client).is_empty());
        client.audit().unwrap();
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn a_lock_keeps_the_erase_of_the_chunks_of_each_upload_that_runs() {
        use umbra_core::attach::transfer::ChunkCredential;
        use umbra_crypto::secret::Secret;
        let credential = |seed: u8, relays: &[[u8; 32]]| ChunkCredential {
            chunk_id: [seed; 32],
            cred: Secret::new([0x36; 32]),
            relays: relays.to_vec(),
        };
        let (mut client, mut rng, _, _) = client_with_contact(316);

        // Three uploads run, and the chunk of the third took a new relay.
        let open = client.open_uploads();
        {
            let mut list = open.lock().unwrap();
            assert!(list.note(1, vec![credential(7, &[[0x31; 32]])]));
            assert!(list.note(2, vec![credential(8, &[[0x31; 32]])]));
            assert!(list.note(3, vec![credential(9, &[[0x31; 32], [0x37; 32]])]));
            assert!(list.note(3, vec![credential(9, &[[0x31; 32], [0x38; 32]])]));
        }

        // ATT-204: the record of an upload that ended well names its chunks,
        // and a failure keeps the chunks of its upload for the erase.
        client.upload_named(1);
        client.upload_left(2, &mut rng).unwrap();
        assert_eq!(client.take_erasure().unwrap().chunk_id, [8; 32]);
        assert!(client.take_erasure().is_none());

        // The lock writes the chunk of the upload that runs to the store,
        // and the task of that upload sends nothing more.
        client.lock();
        {
            let mut list = open.lock().unwrap();
            assert!(list.is_closed());
            assert!(!list.note(4, vec![credential(10, &[[0x31; 32]])]));
        }

        // The run after the unlock erases it at each relay that it took.
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert!(!client.open_uploads().lock().unwrap().is_closed());
        let mut due = Vec::new();
        while let Some(job) = client.take_erasure() {
            due.push((job.chunk_id[0], job.relays));
        }
        due.sort();
        assert_eq!(
            due,
            [
                (8, vec![[0x31; 32]]),
                (9, vec![[0x31; 32], [0x37; 32], [0x38; 32]])
            ]
        );
        client.audit().unwrap();
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn a_chunk_that_a_late_note_puts_in_two_rows_leaves_at_one_erase() {
        use umbra_core::attach::transfer::ChunkCredential;
        use umbra_crypto::secret::Secret;
        let credential = |seed: u8, relay: u8| ChunkCredential {
            chunk_id: [seed; 32],
            cred: Secret::new([0x36; 32]),
            relays: vec![[relay; 32]],
        };
        let (mut client, mut rng, _, _) = client_with_contact(317);
        let due = |client: &mut TestClient| {
            let mut due = Vec::new();
            while let Some(mut job) = client.take_erasure() {
                job.relays.sort_unstable();
                due.push((job.chunk_id[0], job.relays));
            }
            due.sort();
            due
        };

        // ATT-204: a stop of the run took upload 3 out of the list, and its
        // task noted chunk 9 at a new relay before it ended. The lock then
        // writes chunk 9 a second time, under the first chunk of upload 2.
        let open = client.open_uploads();
        assert!(open.lock().unwrap().note(3, vec![credential(9, 0x31)]));
        client.upload_left(3, &mut rng).unwrap();
        assert!(open.lock().unwrap().note(2, vec![credential(5, 0x31)]));
        assert!(open.lock().unwrap().note(3, vec![credential(9, 0x37)]));
        client.lock();
        client.unlock(&units("correct horse"), 2_000).unwrap();

        // Chunk 9 goes once to the relays of the two rows, and its one
        // answer takes the two rows away.
        assert_eq!(
            due(&mut client),
            [(5, vec![[0x31; 32]]), (9, vec![[0x31; 32], [0x37; 32]])]
        );
        client.chunk_erased(&[5; 32]).unwrap();
        client.chunk_erased(&[9; 32]).unwrap();
        client.lock();
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert!(due(&mut client).is_empty());

        // A second write of a row under one first chunk adds to the row.
        client
            .keep_abandoned(&[credential(11, 0x31)], &mut rng)
            .unwrap();
        client
            .keep_abandoned(&[credential(11, 0x38)], &mut rng)
            .unwrap();
        client.lock();
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert_eq!(due(&mut client), [(11, vec![[0x31; 32], [0x38; 32]])]);
        client.audit().unwrap();
    }

    #[test]
    fn a_file_record_at_the_ref_limit_leaves_its_preview_out_for_the_sync_channel() {
        use umbra_core::attach::{
            transfer::{ChunkCredential, Shape, Uploaded},
            MESSAGE_BODY_MAX, MESSAGE_DESCRIPTOR_REFS,
        };
        use umbra_crypto::secret::Secret;
        use umbra_wire::descriptor::{
            class, AttachmentBody, ChunkRef, FileDescriptor, Level, CAPTION_MAX, PREVIEW_MAX,
        };
        let uploaded = |refs: usize| {
            let file_key = Secret::new([0x41; 32]);
            let file_nonce = [0x42; 24];
            Uploaded {
                descriptor: FileDescriptor {
                    level: Level::Data,
                    commit: umbra_core::attach::seal::commit(&file_key, &file_nonce),
                    file_key,
                    file_nonce,
                    digest: [0x43; 32],
                    media_seconds: 9,
                    padded_size: u32::try_from(refs).unwrap() * 32_650,
                    mime_class: class::VIDEO,
                    pixel_w: 640,
                    pixel_h: 480,
                    refs: (0..refs)
                        .map(|_| ChunkRef {
                            relay_id: [0x31; 32],
                            chunk_id: [0x44; 32],
                            cred_pk: [0x33; 32],
                            replicas: [[0x34; 12], [0x35; 12]],
                        })
                        .collect(),
                },
                credentials: vec![ChunkCredential {
                    chunk_id: [0x44; 32],
                    cred: Secret::new([0x36; 32]),
                    relays: vec![[0x31; 32]],
                }],
            }
        };
        let (mut client, mut rng, _, conversation) = client_with_contact(318);
        let mut preview = vec![0x11; PREVIEW_MAX];
        preview[..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        preview[PREVIEW_MAX - 2..].copy_from_slice(&[0xFF, 0xD9]);
        let mut sent = |refs: usize, client: &mut TestClient| {
            let mut draft = client.new_draft(conversation);
            let shape = Shape {
                mime_class: class::VIDEO,
                media_seconds: 9,
                pixel_w: 640,
                pixel_h: 480,
            };
            draft.attach(Zeroizing::new(vec![7; 64]), shape).unwrap();
            draft.set_file_preview(&preview).unwrap();
            draft.set_text(&units(&"c".repeat(CAPTION_MAX))).unwrap();
            let message = client.send_draft(draft, T0, &mut rng).unwrap();
            client.take_upload().unwrap();
            client
                .upload_done(&message, &uploaded(refs), &mut rng)
                .unwrap();
            let app = client.take_outgoing().unwrap().app;
            let parsed = AppMessage::parse(&app, Channel::Pairwise).unwrap();
            let body = AttachmentBody::parse(parsed.body).unwrap();
            (
                parsed.body.len(),
                body.preview.is_some(),
                body.caption.is_some(),
            )
        };

        // ATT-208: with the preview, the body at the ref limit passes the
        // bound of the sync channel, thus the preview stays out.
        let (len, has_preview, has_caption) = sent(MESSAGE_DESCRIPTOR_REFS, &mut client);
        assert!(len <= MESSAGE_BODY_MAX);
        assert!(!has_preview);
        assert!(has_caption);

        // A smaller file keeps its preview.
        let (_, has_preview, _) = sent(12, &mut client);
        assert!(has_preview);
    }

    #[test]
    fn the_end_of_the_history_period_erases_no_chunk_and_a_deletion_erases_each_one() {
        use umbra_core::attach::transfer::{ChunkCredential, Shape, Uploaded};
        use umbra_crypto::secret::Secret;
        use umbra_wire::descriptor::{ChunkRef, FileDescriptor, Level};
        let uploaded = |seed: u8| {
            let file_key = Secret::new([seed; 32]);
            let file_nonce = [seed; 24];
            Uploaded {
                descriptor: FileDescriptor {
                    level: Level::Data,
                    commit: umbra_core::attach::seal::commit(&file_key, &file_nonce),
                    file_key,
                    file_nonce,
                    digest: [seed; 32],
                    media_seconds: 0,
                    padded_size: 32_650,
                    mime_class: 1,
                    pixel_w: 640,
                    pixel_h: 480,
                    refs: vec![ChunkRef {
                        relay_id: [0x31; 32],
                        chunk_id: [seed; 32],
                        cred_pk: [0x33; 32],
                        replicas: [[0x34; 12], [0x35; 12]],
                    }],
                },
                credentials: vec![ChunkCredential {
                    chunk_id: [seed; 32],
                    cred: Secret::new([0x36; 32]),
                    relays: vec![[0x31; 32], [0x37; 32], [0x38; 32]],
                }],
            }
        };
        let (mut client, mut rng, _, conversation) = client_with_contact(314);
        let file = |client: &mut TestClient, seed: u8, now_ms: u64| {
            let mut rng = Rng(u64::from(seed));
            let mut draft = client.new_draft(conversation);
            draft
                .attach(Zeroizing::new(vec![seed; 64]), Shape::default())
                .unwrap();
            let message = client.send_draft(draft, now_ms, &mut rng).unwrap();
            client.take_upload().unwrap();
            client
                .upload_done(&message, &uploaded(seed), &mut rng)
                .unwrap();
            while client.take_outgoing().is_some() {}
            client
                .set_delivery(&message, Delivery::Accepted, &mut rng)
                .unwrap();
            message
        };
        let aged = file(&mut client, 1, T0);
        let deleted = file(&mut client, 2, T0 + 1);
        client
            .set_history_age(super::HISTORY_AGE_MIN, &mut rng)
            .unwrap();
        // ATT-161: the end of the period is no deletion.
        let now = T0 / 1_000 + 2 * super::HISTORY_AGE_MIN;
        assert_eq!(client.sweep_history(now, &mut rng).unwrap(), 2);
        assert!(client.take_erasure().is_none());
        assert!(client.info(&aged).is_err());
        assert!(client.info(&deleted).is_err());

        // No copy of a credential outlives its message there.
        let erase_rows = |client: &TestClient| {
            let store = &client.open_ref().unwrap().store;
            store.list(super::ERASE_DUE, None).unwrap().len()
        };
        assert_eq!(erase_rows(&client), 0);

        let kept = file(&mut client, 3, now * 1_000);
        client.delete_for_me(&kept).unwrap();
        assert_eq!(client.take_erasure().unwrap().chunk_id, [3; 32]);
        assert_eq!(erase_rows(&client), 1);

        // A deletion for everyone inside `DELETE_RATE_LIMIT` changes
        // nothing: the hold of its file stays, and no chunk of it is due
        // at a new start.
        let first = file(&mut client, 4, now * 1_000 + 1);
        let second = file(&mut client, 5, now * 1_000 + 2);
        client
            .delete_for_everyone(&first, now * 1_000 + 3, &mut rng)
            .unwrap();
        assert_eq!(client.take_erasure().unwrap().chunk_id, [4; 32]);
        assert!(matches!(
            client.delete_for_everyone(&second, now * 1_000 + 4, &mut rng),
            Err(Error::Busy)
        ));
        assert!(client.take_erasure().is_none());
        assert_eq!(erase_rows(&client), 4);
        let due = |client: &mut TestClient| {
            client.requeue_transfers().unwrap();
            let mut due = Vec::new();
            while let Some(job) = client.take_erasure() {
                due.push(job.chunk_id[0]);
            }

            due.sort_unstable();
            due
        };
        assert_eq!(due(&mut client), [3, 4]);
        let later = (now + super::DELETE_RATE_LIMIT) * 1_000 + 5;
        client
            .delete_for_everyone(&second, later, &mut rng)
            .unwrap();
        assert_eq!(client.take_erasure().unwrap().chunk_id, [5; 32]);

        // A message that left with its row of `CHUNK_CRED` and no erase, as
        // a removal by a moderator leaves it. The copy and its hold go at
        // the next start, and no `CDEL` leaves for them.
        let removed = file(&mut client, 6, later + 1);
        assert_eq!(erase_rows(&client), 5);
        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        batch.delete(super::CHUNK_CRED, removed.0);
        batch.commit().unwrap();
        assert_eq!(due(&mut client), [3, 4, 5]);
        assert_eq!(erase_rows(&client), 3);
        client.audit().unwrap();
    }

    fn policy_record(seq: u32, prohibits: bool, msg_id: u8) -> Vec<u8> {
        use umbra_wire::app::signal::ForwardPolicy;
        let mut body = [0u8; 6];
        ForwardPolicy { seq, prohibits }.encode(&mut body).unwrap();
        record(AppKind::ForwardPolicy, [msg_id; 16], &body)
    }

    #[test]
    fn a_forward_policy_binds_the_messages_of_its_sender_and_the_forward_refuses() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(401);
        let other = client.conversation_for(&[0x44; 32]).unwrap();
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [1; 16], b"hers"))],
                T0,
                &mut rng,
            )
            .unwrap();
        let hers = client.messages(conversation).unwrap()[0];
        let mine = send(&mut client, conversation, "mine", T0 + 1);

        // With no policy each text takes a forward.
        assert!(!client.info(&hers).unwrap().no_forward);
        client.forward(&hers, other, T0 + 2, &mut rng).unwrap();

        // DEV-321, DEV-322: the policy of the contact binds her messages,
        // the one that came before the record too.
        client
            .commit_network(
                &[],
                &[(contact, policy_record(1, true, 2))],
                T0 + 3,
                &mut rng,
            )
            .unwrap();
        let setting = client.forward_setting(conversation).unwrap();
        assert!(setting.peer.prohibits && !setting.own.prohibits);
        assert!(client.info(&hers).unwrap().no_forward);
        assert!(!client.info(&mine).unwrap().no_forward);
        assert_eq!(
            client.forward(&hers, other, T0 + 4, &mut rng),
            Err(Error::Refused)
        );
        client.forward(&mine, other, T0 + 4, &mut rng).unwrap();

        // DEV-324: the change is a row of the conversation, with no text.
        let rows = client.messages(conversation).unwrap();
        let mark = rows
            .iter()
            .find(|row| client.info(row).unwrap().forward_policy.is_some())
            .unwrap();
        assert_eq!(client.info(mark).unwrap().forward_policy, Some(true));
        assert_eq!(text_of(&client, mark), "");
        assert!(client.forward(mark, other, T0 + 4, &mut rng).is_err());

        // The stored value holds across a restart.
        client.lock();
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert!(client.forward_setting(conversation).unwrap().peer.prohibits);
        assert_eq!(
            client.forward(&hers, other, T0 + 5, &mut rng),
            Err(Error::Refused)
        );

        // DEV-323: an older record and a second copy change nothing, and
        // they are no row.
        let before = client.messages(conversation).unwrap().len();
        client
            .commit_network(
                &[],
                &[
                    (contact, policy_record(1, false, 3)),
                    (contact, policy_record(1, true, 2)),
                ],
                T0 + 6,
                &mut rng,
            )
            .unwrap();
        assert_eq!(client.messages(conversation).unwrap().len(), before);
        assert!(client.forward_setting(conversation).unwrap().peer.prohibits);

        // A body that does not parse changes nothing.
        let odd = record(AppKind::ForwardPolicy, [9; 16], &[1, 0, 0, 0, 9, 7]);
        client
            .commit_network(&[], &[(contact, odd)], T0 + 6, &mut rng)
            .unwrap();
        assert_eq!(client.forward_setting(conversation).unwrap().peer.seq, 1);

        // The two directions are independent: the user sets the own one.
        while client.take_outgoing().is_some() {}
        let change = client
            .set_forward_policy(conversation, true, T0 + 7, &mut rng)
            .unwrap();
        let sent = client.take_outgoing().unwrap();
        assert_eq!(sent.message, change);
        let parsed = AppMessage::parse(&sent.app, Channel::Pairwise).unwrap();
        assert_eq!(parsed.kind, AppKind::ForwardPolicy);
        assert_eq!(parsed.body, &[1, 0, 0, 0, 1, 1]);
        assert!(client.prohibits_forward(conversation).unwrap());
        assert_eq!(client.info(&change).unwrap().forward_policy, Some(true));

        // The policy of the user binds no device of the user.
        client.forward(&mine, other, T0 + 8, &mut rng).unwrap();

        // The contact turns her policy off, and the forward works again.
        client
            .commit_network(
                &[],
                &[(contact, policy_record(2, false, 4))],
                T0 + 9,
                &mut rng,
            )
            .unwrap();
        let setting = client.forward_setting(conversation).unwrap();
        assert!(!setting.peer.prohibits && setting.own.prohibits);
        assert!(!client.info(&hers).unwrap().no_forward);
        client.forward(&hers, other, T0 + 10, &mut rng).unwrap();

        // The next record of the user takes the next counter.
        while client.take_outgoing().is_some() {}
        client
            .set_forward_policy(conversation, false, T0 + 11, &mut rng)
            .unwrap();
        let sent = client.take_outgoing().unwrap();
        let parsed = AppMessage::parse(&sent.app, Channel::Pairwise).unwrap();
        assert_eq!(parsed.body, &[1, 0, 0, 0, 2, 0]);
        client.audit().unwrap();
    }

    #[test]
    fn a_forward_policy_reaches_each_device_of_the_set_and_the_backup() {
        use umbra_core::identity::backup::{BackupObject, BackupRow};

        let (mut client, mut rng, contact, conversation) = client_with_contact(402);
        link_device(&mut client, &mut rng);

        // DEV-293: the record of the contact goes to each linked device.
        let hers = policy_record(1, true, 1);
        client
            .commit_network(&[], &[(contact, hers.clone())], T0, &mut rng)
            .unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert!(sends.iter().any(|send| carries(&send.app, &hers)));

        // A linked device takes the copy in the direction of its author.
        let (mut linked, mut rng2, _, peer_conversation) = client_with_contact(403);
        let synced = |app: Vec<u8>, from_user: bool, conversation| Record {
            conversation,
            app,
            from_user,
            synced: true,
            expires_in: 0,
        };
        linked
            .commit_records_at(
                &[],
                &[synced(hers.clone(), false, peer_conversation)],
                &[Some(([7; 16], 1))],
                T0,
                &mut rng2,
            )
            .unwrap();
        let setting = linked.forward_setting(peer_conversation).unwrap();
        assert!(setting.peer.prohibits && !setting.own.prohibits);

        // DEV-047: the owner of the channels takes the record that the
        // user made on a linked device, applies it, and sends it.
        while client.take_outgoing().is_some() {}
        let own = policy_record(1, true, 2);
        client
            .commit_records_at(
                &[],
                &[synced(own.clone(), true, conversation)],
                &[Some(([7; 16], 2))],
                T0 + 1,
                &mut rng,
            )
            .unwrap();
        assert!(client.prohibits_forward(conversation).unwrap());
        assert_eq!(client.take_outgoing().unwrap().app, own);

        // The next record of this device goes above the synced counter.
        client
            .set_forward_policy(conversation, false, T0 + 2, &mut rng)
            .unwrap();
        let sent = client.take_outgoing().unwrap();
        let parsed = AppMessage::parse(&sent.app, Channel::Pairwise).unwrap();
        assert_eq!(parsed.body, &[1, 0, 0, 0, 2, 0]);

        // DEV-324: a backup carries the policy.
        let upload = client.backup_due(T0 / 1_000 + 20, true).unwrap().unwrap();
        let full = BackupObject::parse(&upload.plain).unwrap();
        let policies = full
            .rows
            .iter()
            .filter(|row| {
                matches!(
                    row,
                    BackupRow::Put { table, .. } if *table == super::forward::FORWARD_POLICY
                )
            })
            .count();
        assert_eq!(policies, 1);
    }

    /// A JPEG with a frame header of the two sides and `fill` bytes in an
    /// application segment.
    fn jpeg(side: u16, fill: usize) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0];
        bytes.extend(u16::try_from(fill + 2).unwrap().to_be_bytes());
        bytes.extend(core::iter::repeat_n(0x4A, fill));
        bytes.extend([0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        bytes.extend(side.to_be_bytes());
        bytes.extend(side.to_be_bytes());
        bytes.extend([0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
        bytes
    }

    #[test]
    fn a_contact_takes_a_picture_inside_the_bound_and_the_removal_erases_it() {
        use umbra_core::identity::backup::{BackupObject, BackupRow};

        let (mut client, mut rng, _, conversation) = client_with_contact(404);

        // A store with no row, as each store of an earlier build is.
        assert!(!client
            .open_ref()
            .unwrap()
            .store
            .table_ids()
            .contains(&super::pictures::PET_AVATARS));
        assert!(client.contact_picture(conversation).unwrap().is_empty());

        let picture = jpeg(192, 100);
        client
            .set_contact_picture(conversation, &picture, &mut rng)
            .unwrap();
        assert_eq!(client.contact_picture(conversation).unwrap(), picture);

        // The largest picture, and one byte above it.
        let overhead = jpeg(192, 0).len();
        let largest = jpeg(192, super::PET_AVATAR_MAX - overhead);
        assert_eq!(largest.len(), super::PET_AVATAR_MAX);
        client
            .set_contact_picture(conversation, &largest, &mut rng)
            .unwrap();
        let above = jpeg(192, super::PET_AVATAR_MAX - overhead + 1);
        assert_eq!(
            client.set_contact_picture(conversation, &above, &mut rng),
            Err(Error::TooLong)
        );

        // Bytes that are no JPEG, and a JPEG with a side above the bound.
        assert_eq!(
            client.set_contact_picture(conversation, b"GIF89a", &mut rng),
            Err(Error::Malformed)
        );
        assert_eq!(
            client.set_contact_picture(conversation, &jpeg(2_000, 0), &mut rng),
            Err(Error::Malformed)
        );

        // A conversation that is no contact takes none.
        let nobody = ConversationId([0x55; 16]);
        assert_eq!(
            client.set_contact_picture(nobody, &picture, &mut rng),
            Err(Error::NotFound)
        );
        assert_eq!(client.contact_picture(conversation).unwrap(), largest);

        // The picture holds across a restart, and a backup carries it.
        client.lock();
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert_eq!(client.contact_picture(conversation).unwrap(), largest);
        let upload = client.backup_due(T0 / 1_000 + 20, true).unwrap().unwrap();
        let full = BackupObject::parse(&upload.plain).unwrap();
        let pictures = full
            .rows
            .iter()
            .filter(|row| {
                matches!(
                    row,
                    BackupRow::Put { table, .. } if *table == super::pictures::PET_AVATARS
                )
            })
            .count();
        assert_eq!(pictures, 1);

        client
            .set_contact_picture(conversation, &[], &mut rng)
            .unwrap();
        assert!(client.contact_picture(conversation).unwrap().is_empty());
        client.audit().unwrap();
    }

    #[test]
    fn a_picture_of_a_contact_and_its_removal_go_to_each_device_of_the_set() {
        use umbra_core::devset::engine::SyncEngine;

        let (mut client, mut rng, _, conversation) = client_with_contact(405);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let subject = client.subject_of(conversation).unwrap().unwrap();

        // DEV-327: the picture of this device goes as one item, and no
        // record of it goes to the contact.
        let picture = jpeg(192, 300);
        client
            .set_contact_picture(conversation, &picture, &mut rng)
            .unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert_eq!(sends.len(), 1);
        assert!(carries(&sends[0].app, &picture));
        assert!(client.take_outgoing().is_none());

        // The same picture again is no change and no item.
        client
            .set_contact_picture(conversation, &picture, &mut rng)
            .unwrap();
        assert!(client.take_sync_send().is_none());

        // The other device gives a newer picture, and then removes it.
        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut item = |value: &[u8], msg_id: u8| {
            let lamport = 1_000 + u64::from(msg_id);
            let item = engine
                .relay_mutable(
                    super::pictures::ITEM_PET_AVATAR,
                    &subject,
                    value,
                    lamport,
                    tablet,
                    [msg_id; 16],
                    10,
                )
                .unwrap();
            record(AppKind::DeviceSet, [msg_id; 16], &item.body)
        };
        let newer = jpeg(64, 50);
        client
            .commit_network(&[], &[(channel, item(&newer, 1))], T0, &mut rng)
            .unwrap();
        assert_eq!(client.contact_picture(conversation).unwrap(), newer);

        // A value that is no picture changes nothing.
        client
            .commit_network(&[], &[(channel, item(b"no picture", 2))], T0, &mut rng)
            .unwrap();
        assert_eq!(client.contact_picture(conversation).unwrap(), newer);
        client
            .commit_network(&[], &[(channel, item(&[], 3))], T0, &mut rng)
            .unwrap();
        assert!(client.contact_picture(conversation).unwrap().is_empty());
        client.audit().unwrap();
    }

    #[test]
    fn a_pin_and_a_mute_go_to_each_device_of_the_set() {
        use super::{ALERT_ALL, ALERT_MENTIONS, ALERT_NONE, MUTE_FOREVER};
        use umbra_core::devset::engine::SyncEngine;

        let (mut client, mut rng, _, conversation) = client_with_contact(407);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let subject = client.subject_of(conversation).unwrap().unwrap();

        // DEV-329: a pin goes as one item, and no record goes to the contact.
        client.set_pinned(conversation, true, &mut rng).unwrap();
        assert_eq!(core::iter::from_fn(|| client.take_sync_send()).count(), 1);
        assert!(client.take_outgoing().is_none());
        assert!(client.is_pinned(conversation).unwrap());

        // DEV-332: a mute keeps the setting, and the two go as one item.
        let end = T0 * 1_000 + 60_000;
        client
            .set_alert_setting(conversation, ALERT_MENTIONS, &mut rng)
            .unwrap();
        client.set_muted_until(conversation, end, &mut rng).unwrap();
        assert_eq!(client.alert_setting(conversation).unwrap(), ALERT_MENTIONS);
        assert_eq!(client.muted_until(conversation).unwrap(), end);
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert_eq!(sends.len(), 2);
        let value = [[ALERT_MENTIONS].as_slice(), &end.to_be_bytes()].concat();
        assert!(carries(&sends[1].app, &value));

        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut item = |kind: u8, value: &[u8], msg_id: u8| {
            let lamport = 1_000 + u64::from(msg_id);
            let item = engine
                .relay_mutable(kind, &subject, value, lamport, tablet, [msg_id; 16], 10)
                .unwrap();
            record(AppKind::DeviceSet, [msg_id; 16], &item.body)
        };
        let mut take = |client: &mut TestClient, kind: u8, value: &[u8], msg_id: u8| {
            client
                .commit_network(&[], &[(channel, item(kind, value, msg_id))], T0, &mut rng)
                .unwrap();
        };

        // DEV-329: the other bits and bytes belong to a later version.
        take(&mut client, super::pins::ITEM_FLAGS, &[0xFE, 0x55], 1);
        assert!(!client.is_pinned(conversation).unwrap());
        take(&mut client, super::pins::ITEM_FLAGS, &[0x03], 2);
        assert!(client.is_pinned(conversation).unwrap());

        // DEV-332: a value of one byte is the setting with no mute.
        take(&mut client, super::alerts::ITEM_ALERT, &[ALERT_ALL], 3);
        assert_eq!(client.alert_setting(conversation).unwrap(), ALERT_ALL);
        assert_eq!(client.muted_until(conversation).unwrap(), 0);
        take(
            &mut client,
            super::alerts::ITEM_ALERT,
            &[ALERT_NONE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            4,
        );
        assert_eq!(client.muted_until(conversation).unwrap(), MUTE_FOREVER);

        // A value of another length changes nothing.
        take(
            &mut client,
            super::alerts::ITEM_ALERT,
            &[ALERT_ALL, 1, 2, 3],
            5,
        );
        assert_eq!(client.alert_setting(conversation).unwrap(), ALERT_NONE);
        assert_eq!(client.muted_until(conversation).unwrap(), MUTE_FOREVER);
        client.audit().unwrap();
    }

    /// DEV-344, DEV-345: the sender and the text of a conversation share the
    /// item of the mute, and a mute and a setting keep them.
    #[test]
    fn the_preview_of_a_conversation_shares_the_item_of_the_mute() {
        use super::{ALERT_ALL, ALERT_MENTIONS, PREVIEW_HIDE, PREVIEW_SHOW};
        use umbra_core::devset::engine::SyncEngine;

        let (mut client, mut rng, _, conversation) = client_with_contact(410);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let subject = client.subject_of(conversation).unwrap().unwrap();
        assert_eq!(client.preview_setting(conversation).unwrap(), 0);

        // The sender shows, and the text hides.
        let preview = PREVIEW_SHOW | PREVIEW_HIDE << 2;
        client
            .set_preview_setting(conversation, preview, &mut rng)
            .unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert_eq!(sends.len(), 1);
        let value = [[0u8].as_slice(), &[0; 8], &[preview]].concat();
        assert!(carries(&sends[0].app, &value));

        client
            .set_alert_setting(conversation, ALERT_MENTIONS, &mut rng)
            .unwrap();
        client
            .set_muted_until(conversation, 60_000, &mut rng)
            .unwrap();
        assert_eq!(client.preview_setting(conversation).unwrap(), preview);

        // A field of 3, and a bit above bit 3, change nothing.
        for wrong in [0x03, 0x10] {
            assert!(client
                .set_preview_setting(conversation, wrong, &mut rng)
                .is_err());
        }

        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut take = |client: &mut TestClient, value: &[u8], msg_id: u8| {
            let item = engine
                .relay_mutable(
                    super::alerts::ITEM_ALERT,
                    &subject,
                    value,
                    1_000 + u64::from(msg_id),
                    tablet,
                    [msg_id; 16],
                    10,
                )
                .unwrap();
            let carried = record(AppKind::DeviceSet, [msg_id; 16], &item.body);
            client
                .commit_network(&[], &[(channel, carried)], T0, &mut rng)
                .unwrap();
        };

        // A value with no preview byte is the default of the device.
        take(&mut client, &[ALERT_ALL], 1);
        assert_eq!(client.preview_setting(conversation).unwrap(), 0);
        let hidden = [[ALERT_ALL].as_slice(), &[0; 8], &[PREVIEW_HIDE]].concat();
        take(&mut client, &hidden, 2);
        assert_eq!(client.preview_setting(conversation).unwrap(), PREVIEW_HIDE);
        let wrong = [[ALERT_ALL].as_slice(), &[0; 8], &[0x0F]].concat();
        take(&mut client, &wrong, 3);
        assert_eq!(client.preview_setting(conversation).unwrap(), PREVIEW_HIDE);
        client.audit().unwrap();
    }

    /// DEV-358: the priority mark is bit 4 of the flags byte. The sender,
    /// the text, the setting, and the mute keep it, and it keeps them.
    #[test]
    fn the_priority_mark_shares_the_flags_byte_of_the_preview() {
        use super::{ALERT_ALL, ALERT_MENTIONS, PREVIEW_HIDE, PREVIEW_SHOW};
        use umbra_core::devset::engine::SyncEngine;

        let (mut client, mut rng, _, conversation) = client_with_contact(411);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let subject = client.subject_of(conversation).unwrap().unwrap();
        assert!(!client.is_priority(conversation).unwrap());

        client.set_priority(conversation, true, &mut rng).unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        assert_eq!(sends.len(), 1);
        let value = [[ALERT_ALL].as_slice(), &[0; 8], &[0x10]].concat();
        assert!(carries(&sends[0].app, &value));
        assert_eq!(client.preview_setting(conversation).unwrap(), 0);

        // The preview, the setting, and the mute keep the mark.
        let preview = PREVIEW_SHOW | PREVIEW_HIDE << 2;
        client
            .set_preview_setting(conversation, preview, &mut rng)
            .unwrap();
        client
            .set_alert_setting(conversation, ALERT_MENTIONS, &mut rng)
            .unwrap();
        client
            .set_muted_until(conversation, 60_000, &mut rng)
            .unwrap();
        assert!(client.is_priority(conversation).unwrap());
        assert_eq!(client.preview_setting(conversation).unwrap(), preview);

        // The end of the mark keeps the preview.
        client.set_priority(conversation, false, &mut rng).unwrap();
        assert!(!client.is_priority(conversation).unwrap());
        assert_eq!(client.preview_setting(conversation).unwrap(), preview);

        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut take = |client: &mut TestClient, value: &[u8], msg_id: u8| {
            let item = engine
                .relay_mutable(
                    super::alerts::ITEM_ALERT,
                    &subject,
                    value,
                    1_000 + u64::from(msg_id),
                    tablet,
                    [msg_id; 16],
                    10,
                )
                .unwrap();
            let carried = record(AppKind::DeviceSet, [msg_id; 16], &item.body);
            client
                .commit_network(&[], &[(channel, carried)], T0, &mut rng)
                .unwrap();
        };

        // Another device marks the conversation, with the text hidden.
        let marked = [[ALERT_ALL].as_slice(), &[0; 8], &[0x10 | PREVIEW_HIDE << 2]].concat();
        take(&mut client, &marked, 1);
        assert!(client.is_priority(conversation).unwrap());
        assert_eq!(
            client.preview_setting(conversation).unwrap(),
            PREVIEW_HIDE << 2
        );

        // A bit above bit 4 changes nothing.
        let wrong = [[ALERT_ALL].as_slice(), &[0; 8], &[0x20]].concat();
        take(&mut client, &wrong, 2);
        assert!(client.is_priority(conversation).unwrap());

        // A value with no flags byte ends the mark.
        take(&mut client, &[ALERT_ALL], 3);
        assert!(!client.is_priority(conversation).unwrap());
        client.audit().unwrap();
    }

    #[test]
    fn a_pinned_conversation_leads_the_list_and_a_deletion_empties_one_conversation() {
        let (mut client, mut rng, _, conversation) = client_with_contact(409);
        let second = ContactId([8; 32]);
        let change = StateChange::Contact {
            contact: second,
            state: contact_state(6),
        };
        client
            .commit_network(&[change], &[], T0 - 500, &mut rng)
            .unwrap();
        let other = client.conversation_for(&second.0).unwrap();
        send(&mut client, conversation, "older", T0 * 1_000);
        send(&mut client, other, "newer", T0 * 1_000 + 5_000);
        let order = |client: &mut TestClient| -> Vec<ConversationId> {
            client
                .summaries()
                .unwrap()
                .iter()
                .map(|summary| summary.conversation)
                .collect()
        };
        assert_eq!(order(&mut client), [other, conversation]);

        // DEV-330: a pinned conversation comes first, whatever its age.
        client.set_pinned(conversation, true, &mut rng).unwrap();
        assert_eq!(order(&mut client), [conversation, other]);
        assert!(client.summaries().unwrap()[0].pinned);

        // DEV-333: each message goes, in records of nine targets at most to
        // the other devices, and nothing to the contact.
        let _ = link_device(&mut client, &mut rng);
        for at in 0..10 {
            send(&mut client, other, "more", T0 * 1_000 + 10_000 + at);
        }

        while client.take_sync_send().is_some() {}
        assert_eq!(client.messages(other).unwrap().len(), 11);
        client
            .delete_conversation(other, T0 * 1_000 + 20_000, &mut rng)
            .unwrap();
        assert!(client.messages(other).unwrap().is_empty());
        assert_eq!(core::iter::from_fn(|| client.take_sync_send()).count(), 2);
        assert!(client.take_outgoing().is_none());
        assert_eq!(client.messages(conversation).unwrap().len(), 1);
        client.audit().unwrap();
    }

    fn build_search(client: &mut TestClient) {
        client.search_begin().unwrap();
        while !client.search_step().unwrap() {}
    }

    fn search_of(client: &TestClient, query: &str) -> Vec<MsgRef> {
        client
            .search(&units(query), &SearchOptions::default())
            .unwrap()
            .into_iter()
            .map(|hit| hit.message)
            .collect()
    }

    #[test]
    fn a_search_finds_a_message_and_marks_the_match_in_the_shown_text() {
        let (mut client, _, _, conversation) = client_with_contact(61);
        let first = send(
            &mut client,
            conversation,
            "Meet me at the Café tomorrow",
            T0,
        );
        let second = send(&mut client, conversation, "the train is late", T0 + 1);

        // No build ran, thus a query finds nothing.
        assert!(search_of(&client, "cafe").is_empty());
        build_search(&mut client);
        assert!(client.is_search_ready());
        let hits = client
            .search(&units("cafe"), &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message, first);
        assert_eq!(hits[0].conversation, conversation);
        assert_eq!(hits[0].tier, super::search::TIER_PHRASE);
        let shown = units(&text_of(&client, &first));
        let marked = &shown[hits[0].start as usize..hits[0].end as usize];
        assert_eq!(String::from_utf16(marked).unwrap(), "Café");
        assert_eq!(search_of(&client, "trian"), [second]);
        assert_eq!(search_of(&client, "the"), [second, first]);
        assert!(search_of(&client, "airport").is_empty());
        assert!(client
            .search(
                &units("cafe"),
                &SearchOptions {
                    scope: Some(ConversationId([7; 16])),
                    ..SearchOptions::default()
                },
            )
            .unwrap()
            .is_empty());
    }

    /// `IMP-178`: the index of an earlier build still names the message,
    /// and the store decides.
    #[test]
    fn a_search_shows_no_deleted_message_and_no_text_before_an_edit() {
        let (mut client, mut rng, _, conversation) = client_with_contact(62);
        let gone = send(&mut client, conversation, "the secret harbor", T0);
        let edited = send(&mut client, conversation, "harbor at nine", T0 + 1);
        build_search(&mut client);
        assert_eq!(search_of(&client, "harbor"), [edited, gone]);
        client.delete_for_me(&gone).unwrap();
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("station at nine")).unwrap();
        client.edit(&edited, draft, T0 + 2, &mut rng).unwrap();
        assert!(search_of(&client, "harbor").is_empty());

        // The new text comes with the next build.
        assert!(search_of(&client, "station").is_empty());
        build_search(&mut client);
        assert_eq!(search_of(&client, "station"), [edited]);
    }

    /// `IMP-177`.
    #[test]
    fn a_lock_removes_the_search_index() {
        let (mut client, _, _, conversation) = client_with_contact(63);
        let message = send(&mut client, conversation, "the harbor", T0);
        build_search(&mut client);
        assert_eq!(search_of(&client, "harbor"), [message]);
        client.lock();
        assert!(!client.is_search_ready());
        assert_eq!(
            client.search(&units("harbor"), &SearchOptions::default()),
            Err(Error::Locked)
        );
        client.unlock(&units("correct horse"), 2_000).unwrap();
        assert!(search_of(&client, "harbor").is_empty());
        build_search(&mut client);
        assert_eq!(search_of(&client, "harbor"), [message]);
    }

    fn delete_body(scope: DeleteScope, targets: Vec<[u8; 16]>) -> Vec<u8> {
        let body = DeleteBody { scope, targets };
        let mut encoded = vec![0u8; body.len()];
        body.encode(&mut encoded).unwrap();
        encoded
    }

    fn reaction_body(target: [u8; 16], emoji: &str) -> Vec<u8> {
        let body = ReactionBody {
            target,
            action: ReactionAction::Add,
            emoji,
        };
        let mut encoded = vec![0u8; 128];
        let n = body.encode(&mut encoded).unwrap();
        encoded.truncate(n);
        encoded
    }

    /// DEV-093: an edit, a deletion, and a reaction that come after their
    /// target in one batch apply to it, and no pending entry stays.
    #[test]
    fn a_change_after_its_target_in_one_batch_applies_to_it() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(331);
        let poll = umbra_wire::app::poll::Poll {
            multiple: false,
            hidden: false,
            open_seconds: 0,
            question: "Lunch?",
            options: vec!["yes", "no"],
        };
        let mut encoded = vec![0u8; 256];
        let n = poll.encode(&mut encoded).unwrap();
        encoded.truncate(n);
        let received = [
            (contact, record(AppKind::Text, [1; 16], b"first")),
            (contact, edit_record([1; 16], "first, edited", 11)),
            (contact, record(AppKind::Poll, [2; 16], &encoded)),
            (
                contact,
                record(
                    AppKind::Delete,
                    [12; 16],
                    &delete_body(DeleteScope::OtherParty, vec![[2; 16]]),
                ),
            ),
            (contact, record(AppKind::Text, [3; 16], b"third")),
            (
                contact,
                record(AppKind::Reaction, [13; 16], &reaction_body([3; 16], "👍")),
            ),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        let messages = client.messages(conversation).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(text_of(&client, &messages[0]), "first, edited");
        assert_eq!(client.info(&messages[0]).unwrap().revisions, 1);
        assert!(client.info(&messages[1]).unwrap().deleted);
        let reactions = client.reactions(&messages[2]).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].emoji, "👍");
        let open = client.open_ref().unwrap();
        assert!(open.store.list(super::PENDING, None).unwrap().is_empty());

        // A placeholder holds no poll (Part 7 §7.5.6).
        assert!(open
            .store
            .get(super::polls::POLLS, &messages[1].0)
            .unwrap()
            .is_none());
        // A later edit counts the revision of this batch.
        client
            .commit_network(
                &[],
                &[(contact, edit_record([1; 16], "first, again", 14))],
                T0 + 1,
                &mut rng,
            )
            .unwrap();
        assert_eq!(client.info(&messages[0]).unwrap().revisions, 2);
    }

    /// DEV-126, DEV-093: a deletion of another device of the user takes a
    /// target of the same batch in either order, and one that comes later.
    #[test]
    fn a_deletion_of_another_device_takes_a_target_that_comes_with_it_or_later() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(332);
        let synced = |app: Vec<u8>, from_user: bool, counter: u64| super::sync::Synced {
            conversation,
            origin: ([7; 16], counter),
            app,
            from_user,
            is_group: false,
            expires_in: 0,
        };
        let own = |id: u8, targets: Vec<[u8; 16]>| {
            record(
                AppKind::Delete,
                [id; 16],
                &delete_body(DeleteScope::OwnDevices, targets),
            )
        };
        let batch = vec![
            // The deletion first, then its target.
            synced(own(10, vec![[1; 16]]), true, 1),
            synced(record(AppKind::Text, [1; 16], b"one"), false, 2),
            // The target first, then the deletion.
            synced(record(AppKind::Text, [2; 16], b"two"), false, 3),
            synced(own(11, vec![[2; 16]]), true, 4),
            synced(record(AppKind::Text, [3; 16], b"kept"), false, 5),
            // A target that this device does not hold yet.
            synced(own(12, vec![[4; 16]]), true, 6),
        ];
        client.store_synced(batch, T0, &mut rng).unwrap();
        let messages = client.messages(conversation).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(text_of(&client, &messages[0]), "kept");

        // The target that comes later stays deleted.
        client
            .commit_network(
                &[],
                &[(contact, record(AppKind::Text, [4; 16], b"four"))],
                T0 + 1,
                &mut rng,
            )
            .unwrap();
        assert_eq!(client.messages(conversation).unwrap().len(), 1);
        let open = client.open_ref().unwrap();
        assert!(open.store.list(super::PENDING, None).unwrap().is_empty());
    }

    fn own_deletion_record(msg_id: u8, targets: Vec<[u8; 16]>) -> Vec<u8> {
        record(
            AppKind::Delete,
            [msg_id; 16],
            &delete_body(DeleteScope::OwnDevices, targets),
        )
    }

    fn rows_of(client: &TestClient, table: super::TableId) -> usize {
        let store = &client.open_ref().unwrap().store;
        store.count(table, None).unwrap()
    }

    /// Puts one row of a held table, as this build or an earlier one
    /// wrote it.
    fn put_held(
        client: &mut TestClient,
        table: super::TableId,
        subject: &[u8; 32],
        order: u64,
        tail: &[u8],
        rng: &mut Rng,
    ) {
        let value = [
            subject.as_slice(),
            &order.to_be_bytes(),
            &0u64.to_be_bytes(),
            tail,
        ]
        .concat();
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(table, &value);
        let mut batch = open.store.begin();
        batch.put(table, row, None, &value, rng).unwrap();
        batch.commit().unwrap();
    }

    /// The subject, the identity entry, and the conversation of a contact
    /// that another device made.
    fn contact_of_other_device(
        client: &mut TestClient,
        salt: [u8; 16],
    ) -> ([u8; 32], Vec<u8>, ConversationId) {
        use umbra_core::devset::{
            roster::{ClaimScope, OwnerClaim},
            sync::IdentityEntry,
        };

        let pairwise = client.root_identity().unwrap().pairwise_identity(&salt);
        let open = client.open_ref().unwrap();
        let subject = OwnerClaim::subject(
            &open.device_set_key,
            ClaimScope::Pairwise,
            &pairwise.public().to_bytes(),
        );
        let entry = IdentityEntry {
            salt,
            conversation: [0x5A; 32],
        };
        let row = open.store.row_id(super::TableId::CONTACT, &[0x5A; 32]);

        (subject, entry.encode().to_vec(), ConversationId(row))
    }

    /// DEV-093: a deletion of another device of the user that comes before
    /// its group message waits for it, from a member and from the user.
    #[test]
    fn a_deletion_of_another_device_takes_a_group_message_that_comes_later() {
        let (mut client, mut rng, _, _) = client_with_contact(335);
        let group = client
            .create_group("Team", [[0xA1; 32], [0xB2; 32]], T0 / 1_000, &mut rng)
            .unwrap();
        let synced = |app: Vec<u8>, counter: u64| super::sync::Synced {
            conversation: group,
            origin: ([7; 16], counter),
            app,
            from_user: true,
            is_group: true,
            expires_in: 0,
        };
        let deletion = synced(own_deletion_record(10, vec![[1; 16], [2; 16]]), 1);
        client.store_synced(vec![deletion], T0, &mut rng).unwrap();

        // Each replica gives the message of a member, thus the entry stays.
        for _ in 0..2 {
            assert!(client
                .held_group_deletion(group, &[1; 16], 1, T0 + 1)
                .unwrap());
        }
        assert!(!client
            .held_group_deletion(group, &[3; 16], 0, T0 + 1)
            .unwrap());

        // DEV-095: an entry above its time counts for nothing.
        let late = T0 + super::REF_ORPHAN_TTL * 1_000;
        assert!(!client
            .held_group_deletion(group, &[1; 16], 0, late)
            .unwrap());

        // A message of the user comes on the sync channel.
        let messages = vec![
            synced(record(AppKind::Text, [2; 16], b"deleted"), 2),
            synced(record(AppKind::Text, [3; 16], b"kept"), 3),
        ];
        client.store_synced(messages, T0 + 2, &mut rng).unwrap();
        let held = client.messages(group).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(text_of(&client, &held[0]), "kept");
    }

    /// DEV-294, DEV-126, DEV-119: a deletion of another device that waits
    /// with its target for the identity entry takes that target, and it
    /// counts for its device.
    #[test]
    fn a_held_deletion_takes_its_target_when_the_identity_entry_comes() {
        use umbra_core::devset::{
            engine::SyncEngine,
            sync::{Origin, AUTHOR_PEER, AUTHOR_USER, ITEM_IDENTITY_ENTRY, SCOPE_PAIRWISE},
        };

        let (mut client, mut rng, _, _) = client_with_contact(336);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let (subject, entry, conversation) = contact_of_other_device(&mut client, [0x21; 16]);
        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut carried = |inner: &[u8], author: u8, msg_id: u8| {
            let origin = Origin {
                scope: SCOPE_PAIRWISE,
                subject,
                author,
            };
            let published = engine.publish(inner, origin, [msg_id; 16], 0, 20).unwrap();
            (
                channel,
                record(AppKind::DeviceSet, [msg_id; 16], &published.body),
            )
        };
        let received = [
            carried(
                &record(AppKind::Text, [1; 16], b"deleted"),
                AUTHOR_PEER,
                0x31,
            ),
            carried(
                &own_deletion_record(10, vec![[1; 16], [3; 16]]),
                AUTHOR_USER,
                0x32,
            ),
            carried(&record(AppKind::Text, [2; 16], b"kept"), AUTHOR_PEER, 0x33),
            carried(
                &record(AppKind::Text, [3; 16], b"deleted"),
                AUTHOR_PEER,
                0x34,
            ),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        assert_eq!(rows_of(&client, super::sync::PAIRWISE_HELD), 4);

        let item = engine
            .publish_mutable(ITEM_IDENTITY_ENTRY, &subject, &entry, [0x35; 16], 20)
            .unwrap();
        let item = record(AppKind::DeviceSet, [0x35; 16], &item.body);
        client
            .commit_network(&[], &[(channel, item)], T0, &mut rng)
            .unwrap();
        let held = client.messages(conversation).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(text_of(&client, &held[0]), "kept");
        assert_eq!(client.deletions_from(&tablet).unwrap(), 1);
        assert_eq!(rows_of(&client, super::sync::PAIRWISE_HELD), 0);
    }

    /// A held row of an earlier build names no source device. It still
    /// reads, and its deletion applies.
    #[test]
    fn a_held_row_of_an_earlier_build_still_applies() {
        use super::{group_sync::GROUP_RECORDS_HELD, sync::PAIRWISE_HELD};

        let (mut client, mut rng, _, conversation) = client_with_contact(337);
        let group = client
            .create_group("Team", [[0xA1; 32], [0xB2; 32]], T0 / 1_000, &mut rng)
            .unwrap();
        let text = |id: u8, body: &[u8]| record(AppKind::Text, [id; 16], body);
        let order = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();

        // The pairwise form of an earlier build has a byte for the author
        // alone, and its group form has none.
        let subject = client.subject_of(conversation).unwrap().unwrap();
        let rows = [
            [&[1], own_deletion_record(10, vec![[1; 16]]).as_slice()].concat(),
            [&[0], text(1, b"deleted").as_slice()].concat(),
            [&[0], text(2, b"kept").as_slice()].concat(),
        ];
        for (at, tail) in (0u64..).zip(&rows) {
            put_held(
                &mut client,
                PAIRWISE_HELD,
                &subject,
                order + at,
                tail,
                &mut rng,
            );
        }

        let subject = client.subject_of(group).unwrap().unwrap();
        let new_form = [[1].as_slice(), &[7; 16], &text(3, b"deleted")].concat();
        let rows = [
            own_deletion_record(11, vec![[1; 16], [3; 16]]),
            text(1, b"deleted"),
            text(2, b"kept"),
            new_form,
        ];
        for (at, tail) in (0u64..).zip(&rows) {
            put_held(
                &mut client,
                GROUP_RECORDS_HELD,
                &subject,
                order + at,
                tail,
                &mut rng,
            );
        }

        client.replay_held_pairwise(&mut rng).unwrap();
        for held in [conversation, group] {
            let messages = client.messages(held).unwrap();
            assert_eq!(messages.len(), 1);
            assert_eq!(text_of(&client, &messages[0]), "kept");
        }
        assert_eq!(rows_of(&client, PAIRWISE_HELD), 0);
        assert_eq!(rows_of(&client, GROUP_RECORDS_HELD), 0);
    }

    /// DEV-366: an item that comes before the entry of its conversation
    /// waits for it. The newest item of one kind holds, and a removal of the
    /// contact drops each one.
    #[test]
    fn an_item_that_comes_before_its_conversation_applies_with_it() {
        use super::{alerts, drafts, pins, sync::ITEMS_HELD};
        use umbra_core::devset::{
            engine::SyncEngine,
            sync::{ITEM_BLOCK, ITEM_CONTACT_NAME, ITEM_CONTACT_REMOVED, ITEM_IDENTITY_ENTRY},
        };

        let (mut client, mut rng, _, _) = client_with_contact(338);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let channel = ContactId([0x7C; 32]);
        let (subject, entry, conversation) = contact_of_other_device(&mut client, [0x22; 16]);
        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let mut msg_id = 0x40;
        let mut item = |kind: u8, subject: &[u8; 32], value: &[u8]| {
            msg_id += 1;
            let item = engine
                .publish_mutable(kind, subject, value, [msg_id; 16], 20)
                .unwrap();
            (
                channel,
                record(AppKind::DeviceSet, [msg_id; 16], &item.body),
            )
        };
        let early = [
            item(ITEM_CONTACT_NAME, &subject, b"Ada"),
            item(alerts::ITEM_ALERT, &subject, &[super::ALERT_NONE]),
            item(pins::ITEM_FLAGS, &subject, &[1]),
            item(pins::ITEM_FLAGS, &subject, &[0]),
            item(drafts::ITEM_DRAFT, &subject, b"first draft"),
            item(super::ITEM_READ_MARKER, &subject, &77u64.to_be_bytes()),
            item(ITEM_BLOCK, &subject, &[1]),
        ];
        client.commit_network(&[], &early, T0, &mut rng).unwrap();
        assert_eq!(rows_of(&client, ITEMS_HELD), 6);

        // An item of the batch of the entry is newer than the one that
        // waited.
        let received = [
            item(ITEM_IDENTITY_ENTRY, &subject, &entry),
            item(drafts::ITEM_DRAFT, &subject, b"second draft"),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        assert_eq!(
            client.conversation_meta(conversation).unwrap(),
            (77, "Ada".to_owned())
        );
        assert_eq!(
            client.alert_setting(conversation).unwrap(),
            super::ALERT_NONE
        );
        assert!(!client.is_pinned(conversation).unwrap());
        assert!(client.is_blocked(conversation).unwrap());
        let draft = client.draft(conversation).unwrap();
        assert_eq!(String::from_utf16(&draft).unwrap(), "second draft");
        assert_eq!(rows_of(&client, ITEMS_HELD), 0);

        // DEV-341: the removal of a contact that this device never held.
        let removed = [0x66; 32];
        let received = [item(pins::ITEM_FLAGS, &removed, &[1])];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        assert_eq!(rows_of(&client, ITEMS_HELD), 1);
        let received = [
            item(ITEM_CONTACT_REMOVED, &removed, &[1]),
            item(alerts::ITEM_ALERT, &removed, &[super::ALERT_NONE]),
        ];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();
        assert_eq!(rows_of(&client, ITEMS_HELD), 0);
        client.audit().unwrap();
    }

    /// DEV-366: an item of a group waits for the state of the group.
    #[test]
    fn an_item_that_comes_before_its_group_applies_with_its_state() {
        use super::{pins::ITEM_FLAGS, sync::ITEMS_HELD};
        use umbra_core::devset::engine::SyncEngine;

        let (mut client, mut rng, _, _) = client_with_contact(339);
        let (tablet, _) = link_device(&mut client, &mut rng);
        let own = client.device_identity().unwrap().unwrap().device_id;
        let group = client
            .create_group("Team", [[0xA1; 32], [0xB2; 32]], T0 / 1_000, &mut rng)
            .unwrap();
        let subject = client.subject_of(group).unwrap().unwrap();
        let state = client.group_state_object(group, T0 / 1_000).unwrap();

        // The device lacks the group again.
        let open = client.open_mut().unwrap();
        let mut batch = open.store.begin();
        batch.delete(super::groups::GROUP, group.0);
        batch.commit().unwrap();
        client.subjects.clear();

        let mut engine = SyncEngine::new(tablet, &[own]).unwrap();
        let item = engine
            .publish_mutable(ITEM_FLAGS, &subject, &[1], [0x51; 16], 20)
            .unwrap();
        let item = record(AppKind::DeviceSet, [0x51; 16], &item.body);
        client
            .commit_network(&[], &[(ContactId([0x7C; 32]), item)], T0, &mut rng)
            .unwrap();
        assert_eq!(rows_of(&client, ITEMS_HELD), 1);
        assert!(!client.is_pinned(group).unwrap());

        client
            .apply_group_state(&subject, &state, &mut rng)
            .unwrap();
        assert!(client.is_pinned(group).unwrap());
        assert_eq!(rows_of(&client, ITEMS_HELD), 0);
    }

    /// DEV-013: the inbox gives its records in the order of their source,
    /// and not in the order of their rows.
    #[test]
    fn the_sync_inbox_gives_its_records_in_their_order() {
        let (mut client, mut rng, _, conversation) = client_with_contact(340);
        for counter in (1..=8u8).rev() {
            let synced = super::sync::Synced {
                conversation,
                origin: ([7; 16], u64::from(counter)),
                app: record(AppKind::Text, [counter; 16], &[b'0' + counter]),
                from_user: false,
                is_group: false,
                expires_in: 0,
            };
            put_in_inbox(&mut client, &synced, &mut rng);
        }

        client.replay_sync_inbox(T0, &mut rng).unwrap();
        let shown: String = client
            .messages(conversation)
            .unwrap()
            .iter()
            .map(|message| text_of(&client, message))
            .collect();
        assert_eq!(shown, "12345678");
    }

    /// DEV-099: a deletion takes each copy of the record that waits for
    /// another device of the set, and the copy of its edit too.
    #[test]
    fn a_deletion_leaves_no_copy_for_the_other_devices() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(333);
        link_device(&mut client, &mut rng);
        let first = record(AppKind::Text, [1; 16], b"first secret");
        let edit = edit_record([1; 16], "edited secret", 5);
        let second = record(AppKind::Text, [2; 16], b"second secret");
        let received = [(contact, first.clone()), (contact, edit.clone())];
        client.commit_network(&[], &received, T0, &mut rng).unwrap();

        // The contact deletes the first message, and a second one comes
        // with its deletion in one batch.
        let received = [
            (
                contact,
                record(
                    AppKind::Delete,
                    [6; 16],
                    &delete_body(DeleteScope::OtherParty, vec![[1; 16]]),
                ),
            ),
            (contact, second.clone()),
            (
                contact,
                record(
                    AppKind::Delete,
                    [7; 16],
                    &delete_body(DeleteScope::OtherParty, vec![[2; 16]]),
                ),
            ),
        ];
        client
            .commit_network(&[], &received, T0 + 1, &mut rng)
            .unwrap();
        let sends: Vec<_> = core::iter::from_fn(|| client.take_sync_send()).collect();
        let open = client.open_ref().unwrap();
        let held: Vec<Vec<u8>> = open
            .store
            .list(super::sync::SYNC_SENT, None)
            .unwrap()
            .into_iter()
            .map(|(_, value)| value)
            .collect();
        for inner in [&first, &edit, &second] {
            assert!(!sends.iter().any(|send| carries(&send.app, inner)));
            assert!(!held.iter().any(|value| carries(value, inner)));
        }

        assert_eq!(client.messages(conversation).unwrap().len(), 2);

        // A deletion for this device alone takes the copy too.
        let third = record(AppKind::Text, [3; 16], b"third secret");
        client
            .commit_network(&[], &[(contact, third.clone())], T0 + 2, &mut rng)
            .unwrap();
        let message = *client.messages(conversation).unwrap().last().unwrap();
        client.delete_for_me(&message).unwrap();
        assert!(
            !core::iter::from_fn(|| client.take_sync_send()).any(|send| carries(&send.app, &third))
        );
        let open = client.open_ref().unwrap();
        assert!(!open
            .store
            .list(super::sync::SYNC_SENT, None)
            .unwrap()
            .iter()
            .any(|(_, value)| carries(value, &third)));
    }

    /// DEV-333: the deletion of a conversation takes an edit of the user
    /// that waits for its relay, and the pending text of the contact.
    #[test]
    fn a_deleted_conversation_sends_no_edit_and_keeps_no_pending_text() {
        let (mut client, mut rng, contact, conversation) = client_with_contact(334);
        let message = send(&mut client, conversation, "draft one", T0);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("draft two")).unwrap();
        client.edit(&message, draft, T0 + 1, &mut rng).unwrap();
        client
            .commit_network(
                &[],
                &[(contact, edit_record([9; 16], "a text that waits", 8))],
                T0 + 2,
                &mut rng,
            )
            .unwrap();
        client
            .delete_conversation(conversation, T0 + 3, &mut rng)
            .unwrap();
        assert!(client.take_outgoing().is_none());
        let open = client.open_ref().unwrap();
        assert!(open
            .store
            .list(super::TableId::MESSAGE, Some(&conversation.0))
            .unwrap()
            .is_empty());
        assert!(open.store.list(super::OUTBOX, None).unwrap().is_empty());
        assert!(open.store.list(super::PENDING, None).unwrap().is_empty());
    }

    /// DEV-331, NTF-135: the wake table holds the end of a timed mute and
    /// names a mute with no end silent. A change of the mute writes it
    /// again. The table holds the root of each group and no root of a
    /// relay, and a group row that does not read stops no call.
    #[test]
    fn the_wake_table_follows_the_mute_and_holds_the_roots_of_the_groups() {
        use umbra_core::notify::wakekey::WakeTable;
        use umbra_wire::ndr::TokenCarrier;
        let (mut client, mut rng, contact, conversation) = client_with_contact(335);
        client
            .set_push_token(Some((TokenCarrier::Fcm, "fcm-token")), &mut rng)
            .unwrap();
        let unbound = client
            .queues_to_bind(&[(contact.0, [0xA1; 32])], T0 / 1_000, &mut rng)
            .unwrap();
        assert_eq!(unbound, [contact.0]);
        let binding = client.binding_of(&contact.0).unwrap().unwrap();
        let table = WakeTable::parse(&client.wake_table().unwrap()).unwrap();
        assert_eq!(table.roots, [*binding.root.expose()]);
        assert_eq!(table.aliases, [(binding.queue_alias, conversation.0)]);
        assert!(table.muted.is_empty());

        while client.next_event().is_some() {}
        let end_ms = T0 + 3_600_500;
        client
            .set_muted_until(conversation, end_ms, &mut rng)
            .unwrap();
        assert!(core::iter::from_fn(|| client.next_event()).any(|event| event == Event::WakeTable));
        let table = WakeTable::parse(&client.wake_table().unwrap()).unwrap();
        assert_eq!(table.aliases, [(binding.queue_alias, conversation.0)]);
        assert_eq!(table.muted, [(binding.queue_alias, end_ms.div_ceil(1_000))]);

        client
            .set_muted_until(conversation, super::MUTE_FOREVER, &mut rng)
            .unwrap();
        let table = WakeTable::parse(&client.wake_table().unwrap()).unwrap();
        assert_eq!(table.aliases, [(binding.queue_alias, super::WAKE_SILENT)]);
        assert!(table.muted.is_empty());

        let open = client.open_mut().unwrap();
        let row = open.store.row_id(super::notify::NOTIFY_GROUP, b"broken");
        let mut batch = open.store.begin();
        batch
            .put(super::notify::NOTIFY_GROUP, row, None, &[1, 2, 3], &mut rng)
            .unwrap();
        batch.commit().unwrap();
        assert!(client.wake_table().is_ok());
        assert_eq!(client.ndr_calls_due(0, &mut rng).unwrap().len(), 1);
    }

    /// One clock that jumps forward and comes back moves the stamp of each
    /// later message, and it moves the age of no later message.
    #[test]
    fn a_clock_jump_changes_no_age_of_a_later_message() {
        let (mut client, _, _, conversation) = client_with_contact(410);
        let year_ms = 365 * 86_400_000;
        let jumped = send(&mut client, conversation, "from the future", T0 + year_ms);
        let later = send(&mut client, conversation, "at the true time", T0 + 1_000);

        // DEV-031: the stamp orders the view, thus it stays above the jump.
        let first = client.info(&jumped).unwrap();
        let second = client.info(&later).unwrap();
        assert!(second.stored_at_ms > first.stored_at_ms);

        // The age reads the clock of the store of the message.
        assert_eq!(second.clock_at_ms, T0 + 1_000);
        assert_eq!(first.clock_at_ms, T0 + year_ms);
    }

    /// The key of an unlock comes from a step that reads no client, and it
    /// opens the header that it came from alone.
    #[test]
    fn an_unlock_key_opens_its_header_and_no_later_one() {
        let (mut client, mut rng, _, _) = client_with_contact(411);
        let element = client.element().clone();
        client.lock();

        let params = client.unlock_params().unwrap();
        assert_eq!(
            super::derive_unlock(&params, &units("wrong horse"), &element).err(),
            Some(Error::WrongPassphrase)
        );
        let key = super::derive_unlock(&params, &units("correct horse"), &element).unwrap();

        // The user changes the passphrase while the key derives.
        let header = TestClient::rewrap(
            client.header(),
            &element,
            &units("correct horse"),
            &units("battery staple"),
            Cost { m_kib: 64, t: 1 },
            &mut rng,
        )
        .unwrap();
        client.set_header(header);
        assert_eq!(client.unlock_with_key(key, 2_000), Err(Error::Busy));
        assert!(!client.is_unlocked());

        let params = client.unlock_params().unwrap();
        let key = super::derive_unlock(&params, &units("battery staple"), &element).unwrap();
        client.unlock_with_key(key, 2_000).unwrap();
        assert!(client.is_unlocked());
    }

    /// A send that fails before the store took the message keeps the draft.
    #[test]
    fn a_send_that_fails_keeps_the_draft_and_a_send_that_stores_takes_it() {
        let (mut client, mut rng, _, conversation) = client_with_contact(412);
        let mut draft = client.new_draft(conversation);
        draft.set_text(&units("kept")).unwrap();
        let mut held = Some(draft);

        client.lock();
        assert_eq!(
            client.send_draft_kept(&mut held, T0, &mut rng),
            Err(Error::Locked)
        );
        assert!(held.as_ref().is_some_and(|draft| !draft.is_empty()));

        client.unlock(&units("correct horse"), 2_000).unwrap();
        let message = client.send_draft_kept(&mut held, T0, &mut rng).unwrap();
        assert!(held.is_none());
        assert_eq!(text_of(&client, &message), "kept");
        assert_eq!(
            client.send_draft_kept(&mut held, T0, &mut rng),
            Err(Error::NotFound)
        );
    }

    /// IDN-107: a handle after a release starts above each `r` that the
    /// handle before it used.
    #[test]
    fn a_handle_after_a_release_takes_no_rotation_again() {
        let (mut client, mut rng, _, _) = client_with_contact(413);
        assert_eq!(client.handle_rotation_floor(0).unwrap(), 0);

        let handle = super::Published {
            rotation: 3,
            ..held_handle()
        };
        client.put_published(&handle, &mut rng).unwrap();
        assert_eq!(client.handle_rotation_floor(handle.index).unwrap(), 4);

        client.drop_published(&handle.id, &mut rng).unwrap();
        assert_eq!(client.handle_rotation_floor(handle.index).unwrap(), 4);

        // A write of an earlier `r` moves the floor to no lower value.
        let stale = super::Published {
            rotation: 1,
            ..handle
        };
        client.put_published(&stale, &mut rng).unwrap();
        assert_eq!(client.handle_rotation_floor(stale.index).unwrap(), 4);
        client.audit().unwrap();
    }
}
