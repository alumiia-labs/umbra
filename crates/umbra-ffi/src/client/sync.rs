//! The history sync of Part 7 §7.5 in the store of one device.
//!
//! The device that owns the channels publishes each record that it takes
//! from a contact and each record that it sends. A linked device hands each
//! record that the user composes on it to the owner, which sends it under
//! the same `msg_id` (`DEV-047`, `DEV-048`). Each record names its
//! conversation by the blinded subject of `DEV-226`, which each device of
//! the set derives from the stored contact (`DEV-292`).
//!
//! The sending device is the durable log of the set (`DEV-013`): the body of
//! each published record stays in the store until each peer acknowledges
//! its counter, and a new run sends again each one that no peer
//! acknowledged.

use crate::clock::unix_now;
use std::collections::BTreeMap;

use umbra_core::{
    devset::{
        engine::{SyncEngine, Taken},
        roster::{ClaimScope, OwnerClaim, Roster},
        sync::{
            group_subject, restamp_expires_in, ChannelEntry, IdentityEntry, Origin, SyncedRecord,
            AUTHOR_PEER, AUTHOR_USER, ITEM_CHANNEL, ITEM_CONTACT_NAME, ITEM_DELIVERY,
            ITEM_GROUP_REKEY, ITEM_GROUP_STATE, ITEM_IDENTITY_ENTRY, SCOPE_GROUP, SCOPE_PAIRWISE,
        },
        DeviceId,
    },
    store::{
        engine::Backend,
        record::{RowId, TableId},
        wrap::SecureElement,
    },
};
use umbra_crypto::rand_core::CryptoRng;
use umbra_wire::app::{
    devset::{ControlType, DeviceSetBody},
    AppKind, AppMessage,
};
use zeroize::Zeroizing;

use super::{devices::DEVICE_PEERS, own_delete::own_deletion, Client};
use crate::{ConversationId, Error, Event, MsgRef};

/// An item of mutable state that the owner of the channels publishes again:
/// its row, its key, its value, its Lamport counter, and its writer
/// (`DEV-308`).
type RelayItem = (u8, Vec<u8>, Vec<u8>, u64, DeviceId);

/// The stored form of the sync engine.
pub(super) const SYNC_STATE: TableId = TableId(0x24);
/// The body of each published record, by its counter, until each peer
/// acknowledged it.
pub(super) const SYNC_SENT: TableId = TableId(0x25);

const ENGINE_KEY: &[u8] = b"engine";
/// Each synced record of a conversation whose identity entry did not come
/// yet, under a random row: the subject, the order of its arrival, its
/// deadline or 0, a byte of flags, the source device, then the record
/// (`DEV-294`). A row of an earlier build has no [`HELD_SOURCE`] and no
/// source device.
pub(super) const PAIRWISE_HELD: TableId = TableId(0x51);
/// Each record that the engine took and the store did not take yet, in the
/// commit of the engine (`DEV-013`).
pub(super) const SYNC_INBOX: TableId = TableId(0x52);
/// The records that a device holds while their entries wait.
const PAIRWISE_HELD_MAX: usize = 1_024;
/// The time that a held record waits for its entry, in seconds.
const PAIRWISE_HELD_AGE: u64 = 30 * 86_400;
/// The flag of a held record that the user wrote.
const HELD_FROM_USER: u8 = 0x01;
/// The flag of a held record whose row names its source device.
const HELD_SOURCE: u8 = 0x02;
/// Each item of mutable state whose conversation this device does not hold
/// yet, under its key and its kind: the time of its arrival in seconds, the
/// kind, the length of the key, the key, then the value (`DEV-366`).
pub(super) const ITEMS_HELD: TableId = TableId(0x59);
/// The items that a device holds while their conversations wait.
const ITEMS_HELD_MAX: usize = 1_024;
/// The time that a held item waits for its conversation, in seconds.
const ITEMS_HELD_AGE: u64 = 30 * 86_400;
/// The prefix of the setting that marks a contact whose changed channel
/// did not go to the other devices of the set yet. The conversation
/// follows it.
const CHANNEL_DUE: &[u8] = b"channel-due/";

/// The key of the setting of [`CHANNEL_DUE`] for one conversation.
pub(super) fn channel_due_key(conversation: ConversationId) -> Vec<u8> {
    [CHANNEL_DUE, conversation.0.as_slice()].concat()
}

/// One record for a sync channel: the conversation of the channel, and the
/// encoded `AppMessage` of kind `0x20`.
pub struct SyncSend {
    /// The sync channel.
    pub peer: ConversationId,
    /// The encoded `AppMessage`.
    pub app: Vec<u8>,
    /// The message of this device that the record hands to the owner, whose
    /// delivery state follows the send of the record.
    pub message: Option<MsgRef>,
}

/// A conversation record that the sync channel gave, for the commit path.
pub(super) struct Synced {
    pub conversation: ConversationId,
    /// The source device and its causal counter (`DEV-015`).
    pub origin: (DeviceId, u64),
    pub app: Vec<u8>,
    pub from_user: bool,
    /// Whether the conversation is a private group (`DEV-296`).
    pub is_group: bool,
    /// The remaining period of a timed record, or zero (`DEV-244`).
    pub expires_in: u32,
}

/// The stored form of a synced record in the inbox: the conversation, the
/// source device, its counter, whether the user wrote it, whether it is of
/// a group, its remaining period, then the record.
pub(super) fn encode_synced(synced: &Synced) -> Vec<u8> {
    [
        synced.conversation.0.as_slice(),
        &synced.origin.0,
        &synced.origin.1.to_be_bytes(),
        &[u8::from(synced.from_user), u8::from(synced.is_group)],
        &synced.expires_in.to_be_bytes(),
        &synced.app,
    ]
    .concat()
}

/// One row of [`ITEMS_HELD`].
struct HeldItem {
    at: u64,
    item: u8,
    key: Vec<u8>,
    value: Zeroizing<Vec<u8>>,
}

impl HeldItem {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key_len = u8::try_from(self.key.len()).map_err(|_| Error::Malformed)?;

        Ok(Zeroizing::new(
            [
                self.at.to_be_bytes().as_slice(),
                &[self.item, key_len],
                &self.key,
                &self.value,
            ]
            .concat(),
        ))
    }

    fn decode(plain: &[u8]) -> Option<Self> {
        let at = u64::from_be_bytes(plain.get(..8)?.try_into().ok()?);
        let item = *plain.get(8)?;
        let key_len = usize::from(*plain.get(9)?);
        let (key, value) = plain.get(10..)?.split_at_checked(key_len)?;

        Some(Self {
            at,
            item,
            key: key.to_vec(),
            value: Zeroizing::new(value.to_vec()),
        })
    }

    /// The subject of the conversation, which starts the key of each kind.
    fn subject(&self) -> Option<[u8; 32]> {
        subject_in(&self.key)
    }
}

fn subject_in(key: &[u8]) -> Option<[u8; 32]> {
    key.get(..32)?.try_into().ok()
}

/// Whether an item belongs to a conversation, thus it waits for one that
/// this device does not hold yet (`DEV-366`).
fn waits_for_conversation(item: u8) -> bool {
    matches!(
        item,
        ITEM_CONTACT_NAME
            | umbra_core::devset::sync::ITEM_BLOCK
            | super::alerts::ITEM_ALERT
            | super::pins::ITEM_FLAGS
            | super::drafts::ITEM_DRAFT
            | super::pictures::ITEM_PET_AVATAR
            | super::ITEM_READ_MARKER
            | super::ITEM_VERIFICATION
    )
}

fn decode_synced(bytes: &[u8]) -> Option<Synced> {
    Some(Synced {
        conversation: ConversationId(bytes.get(..16)?.try_into().ok()?),
        origin: (
            bytes.get(16..32)?.try_into().ok()?,
            u64::from_be_bytes(bytes.get(32..40)?.try_into().ok()?),
        ),
        from_user: *bytes.get(40)? == 1,
        is_group: *bytes.get(41)? == 1,
        expires_in: u32::from_be_bytes(bytes.get(42..46)?.try_into().ok()?),
        app: bytes.get(46..)?.to_vec(),
    })
}

pub(super) fn counter_key(counter: u64) -> [u8; 8] {
    counter.to_be_bytes()
}

fn counter_ref(counter: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[8..].copy_from_slice(&counter.to_be_bytes());
    out
}

/// The record of a file with no preview, when its body is above
/// `MESSAGE_BODY_MAX` with one (Part 12 `ATT-209`). The result is none for
/// each other record: a body that the parser does not take goes as it came.
fn without_preview(record: &AppMessage<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    if record.kind != AppKind::Attachment
        || record.body.len() <= umbra_core::attach::MESSAGE_BODY_MAX
    {
        return Ok(None);
    }
    let Ok(mut attachment) = umbra_wire::descriptor::AttachmentBody::parse(record.body) else {
        return Ok(None);
    };
    if attachment.preview.take().is_none() {
        return Ok(None);
    }

    let mut body = Zeroizing::new(vec![0u8; attachment.len()]);
    attachment.encode(&mut body)?;
    let lighter = AppMessage {
        kind: record.kind,
        msg_id: record.msg_id,
        sent_at: record.sent_at,
        body: &body,
    };
    let mut app = Zeroizing::new(vec![0u8; lighter.len()]);
    lighter.encode(&mut app)?;
    Ok(Some(app))
}

/// The messages of `conversation` that a record names: the message of the
/// record itself, and the target of an edit, which carries its text.
fn record_messages<B: Backend>(
    open: &super::Open<B>,
    conversation: ConversationId,
    app: &[u8],
) -> Vec<MsgRef> {
    let Ok(parsed) = AppMessage::parse(app, umbra_wire::app::Channel::Pairwise)
        .or_else(|_| AppMessage::parse(app, umbra_wire::app::Channel::Group))
    else {
        return Vec::new();
    };
    let mut ids = vec![parsed.msg_id];
    if parsed.kind == AppKind::Edit {
        if let Ok(edit) = umbra_wire::app::edit::EditBody::parse(parsed.body) {
            ids.push(edit.target);
        }
    }

    ids.iter()
        .map(|id| {
            let reference = super::msg_ref(&open.device_set_key, id);
            let natural = [conversation.0.as_slice(), &reference].concat();
            MsgRef(open.store.row_id(TableId::MESSAGE, &natural))
        })
        .collect()
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// The sync channel of each other device, by its `device_id`.
    pub(super) fn peer_channels(&self) -> Result<BTreeMap<DeviceId, ConversationId>, Error> {
        let store = &self.open_ref()?.store;
        let mut out = BTreeMap::new();
        for (row, value) in store.list(DEVICE_PEERS, None)? {
            let device: DeviceId = value
                .get(..16)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Integrity)?;
            out.insert(device, ConversationId(row));
        }

        Ok(out)
    }

    /// The engine of this device, or none while the set holds this device
    /// alone. A device that joined the roster since the last store becomes
    /// a peer.
    pub(super) fn sync_engine(&self) -> Result<Option<SyncEngine>, Error> {
        let Some(identity) = self.device_identity()? else {
            return Ok(None);
        };
        let Some(roster) = self.roster_bytes()? else {
            return Ok(None);
        };

        let roster = Roster::parse(&roster)?;

        // DEV-308: the channels form a star around the device that owns
        // them, thus a peer is a device with a sync channel to this one.
        let channels = self.peer_channels()?;
        let others: Vec<DeviceId> = roster
            .devices
            .iter()
            .map(|entry| entry.device_id)
            .filter(|device| *device != identity.device_id && channels.contains_key(device))
            .collect();
        // A device whose link the user confirmed takes each record from
        // then on, and its sync channel sends them when it opens. The
        // snapshot holds the records before (`DEV-004`).
        let mut others = others;
        if let Some(pending) = self.pending_peer()? {
            if pending != identity.device_id && !others.contains(&pending) {
                others.push(pending);
            }
        }
        if others.is_empty() {
            return Ok(None);
        }

        let store = &self.open_ref()?.store;
        let row = store.row_id(SYNC_STATE, ENGINE_KEY);
        let stored = store.get(SYNC_STATE, &row)?;
        let is_fresh = stored.is_none();
        let mut engine = match stored {
            Some(bytes) => SyncEngine::restore(&Zeroizing::new(bytes))?,
            // DEV-019: a restored store takes the watermarks of its backup.
            None => {
                let mut fresh = SyncEngine::new(identity.device_id, &[])?;
                self.seed_watermarks(&mut fresh)?;
                fresh
            }
        };

        // A device that left the roster leaves the engine, with its
        // retained records (`DEV-257`).
        let gone: Vec<DeviceId> = engine
            .peers()
            .filter(|peer| !others.contains(peer))
            .copied()
            .collect();
        for device in gone {
            engine.remove_peer(&device);
        }
        for device in others {
            engine.add_peer(device)?;
        }

        // DEV-275: a device that owns no channel has one peer, the device
        // that owns them (`DEV-308`), and its Lamport counter follows that
        // peer.
        if !self.owns_channels()? {
            let peers: Vec<DeviceId> = engine.peers().copied().collect();
            if let [owner] = peers.as_slice() {
                engine.set_owner(Some(*owner));
            }
        }

        // DEV-311: a new device takes the records of its link from the
        // snapshot, and the counter of the existing device starts there.
        if is_fresh {
            if let Some(floor) = self.setting(super::devices::LINK_FLOOR_SETTING)? {
                let device = floor.get(..16).and_then(|id| <[u8; 16]>::try_from(id).ok());
                let counter = floor
                    .get(16..24)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_be_bytes);
                if let (Some(device), Some(counter)) = (device, counter) {
                    engine.start_peer_at(&device, counter);
                }

                // A snapshot of an earlier build holds no `lamport`, and
                // the first record of the owner then seeds it.
                let lamport = floor.get(24..32).and_then(|bytes| bytes.try_into().ok());
                if let Some(lamport) = lamport {
                    engine.start_lamport_at(u64::from_be_bytes(lamport));
                }
            }
        }

        Ok(Some(engine))
    }

    /// The causal counter of this device, or 0 before its first record.
    pub fn sync_counter(&self) -> Result<u64, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(SYNC_STATE, ENGINE_KEY);
        Ok(match store.get(SYNC_STATE, &row)? {
            Some(bytes) => SyncEngine::restore(&Zeroizing::new(bytes))?.counter(),
            None => 0,
        })
    }

    pub(super) fn put_engine<R: CryptoRng + ?Sized>(
        &mut self,
        engine: &SyncEngine,
        sent: Option<(u64, &[u8])>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let sent: Vec<(u64, Vec<u8>)> = sent
            .map(|(counter, body)| (counter, body.to_vec()))
            .into_iter()
            .collect();
        self.put_engine_all(engine, &sent, &[], rng).map(|_| ())
    }

    /// Stores the engine and each body that it published, in one commit.
    fn put_engine_all<R: CryptoRng + ?Sized>(
        &mut self,
        engine: &SyncEngine,
        sent: &[(u64, Vec<u8>)],
        inbox: &[Vec<u8>],
        rng: &mut R,
    ) -> Result<Vec<RowId>, Error> {
        let bytes = Zeroizing::new(engine.export()?);
        let open = self.open_mut()?;
        let row = open.store.row_id(SYNC_STATE, ENGINE_KEY);
        let sent_rows: Vec<RowId> = sent
            .iter()
            .map(|(counter, _)| open.store.row_id(SYNC_SENT, &counter_key(*counter)))
            .collect();
        let inbox_rows: Vec<RowId> = inbox
            .iter()
            .map(|value| {
                let digest = umbra_crypto::hash::sha3_256(&[value]);
                open.store.row_id(SYNC_INBOX, &digest)
            })
            .collect();
        let mut batch = open.store.begin();
        batch.put(SYNC_STATE, row, None, &bytes, rng)?;
        for ((counter, body), sent_row) in sent.iter().zip(sent_rows) {
            // The row holds its counter, thus a prune reads it.
            let value = Zeroizing::new([counter_key(*counter).as_slice(), body].concat());
            batch.put(SYNC_SENT, sent_row, None, &value, rng)?;
        }
        for (value, row) in inbox.iter().zip(&inbox_rows) {
            batch.put(SYNC_INBOX, *row, None, &Zeroizing::new(value.clone()), rng)?;
        }

        batch.commit()?;

        Ok(inbox_rows)
    }

    /// The blinded subject of a pairwise conversation (`DEV-226`), or none
    /// for a conversation that is no contact.
    pub(super) fn subject_of(
        &mut self,
        conversation: ConversationId,
    ) -> Result<Option<[u8; 32]>, Error> {
        if let Some(subject) = self.subjects.get(&conversation) {
            return Ok(Some(*subject));
        }
        if self.is_group(conversation)? {
            let group = self.group_of(conversation)?;
            let subject = group_subject(&self.open_ref()?.device_set_key, group.group_id());
            self.subjects.insert(conversation, subject);
            return Ok(Some(subject));
        }

        let open = self.open_ref()?;
        let Some(row) = open.store.get(TableId::CONTACT, &conversation.0)? else {
            return Ok(None);
        };

        let row = Zeroizing::new(row);
        let state = row.get(32..).ok_or(Error::Integrity)?;
        let salt = umbra_core::session::node::stored_contact_salt(state)?;
        let key = self.root_identity()?.pairwise_identity(&salt);
        let open = self.open_ref()?;
        let subject = OwnerClaim::subject(
            &open.device_set_key,
            ClaimScope::Pairwise,
            &key.public().to_bytes(),
        );
        self.subjects.insert(conversation, subject);

        Ok(Some(subject))
    }

    /// The contact conversation that `subject` names on this device.
    pub(super) fn conversation_of_subject(
        &mut self,
        subject: &[u8; 32],
    ) -> Result<Option<ConversationId>, Error> {
        if let Some((conversation, _)) = self.subjects.iter().find(|(_, held)| *held == subject) {
            return Ok(Some(*conversation));
        }

        let peers = self.device_peers()?;
        let rows: Vec<RowId> = self
            .open_ref()?
            .store
            .list(TableId::CONTACT, None)?
            .into_iter()
            .map(|(row, plain)| {
                drop(Zeroizing::new(plain));
                row
            })
            .collect();
        let groups = self.group_conversations()?;
        let candidates = rows.into_iter().map(ConversationId).chain(groups);
        for conversation in candidates.collect::<Vec<_>>() {
            if peers.contains(&conversation) {
                continue;
            }
            if self.subject_of(conversation)?.as_ref() == Some(subject) {
                return Ok(Some(conversation));
            }
        }

        Ok(None)
    }

    /// Whether a record of the user in `conversation` goes to the owner of
    /// the channels, since this device owns none (`DEV-287`).
    pub fn hands_off(&self, conversation: ConversationId) -> Result<bool, Error> {
        Ok(!self.owns_channels()?
            && !self.is_device_peer(conversation)?
            && !self.is_group(conversation)?)
    }

    /// Publishes one conversation record to each device of the set
    /// (`DEV-268`). A set with this device alone publishes nothing.
    pub fn publish_sync<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        app: &[u8],
        from_user: bool,
        message: Option<MsgRef>,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(());
        };
        let Some(subject) = self.subject_of(conversation)? else {
            return Ok(());
        };

        let is_group = self.is_group(conversation)?;
        let channel = if is_group {
            umbra_wire::app::Channel::Group
        } else {
            umbra_wire::app::Channel::Pairwise
        };
        let parsed = AppMessage::parse(app, channel)?;

        // A request for an epoch and its answer belong to the reader of the
        // group, and each device reads the group itself (GRP-343).
        let is_group_request = matches!(parsed.kind, AppKind::KeyRequest | AppKind::KeySupply);
        if !umbra_core::devset::engine::carried_on_sync(parsed.kind) || is_group_request {
            return Ok(());
        }

        let origin = Origin {
            scope: if is_group {
                SCOPE_GROUP
            } else {
                SCOPE_PAIRWISE
            },
            subject,
            author: if from_user { AUTHOR_USER } else { AUTHOR_PEER },
        };

        // ATT-209: a contact can send a record of a file that fits its own
        // channel and no `SyncedRecord`, as a sender before `ATT-208` does.
        // The copy of the set leaves its preview out, and the store of this
        // device keeps the record whole.
        let lighter = without_preview(&parsed)?;
        let inner = lighter.as_deref().map_or(app, Vec::as_slice);

        // DEV-242: a timed record carries the rest of its period.
        let expires_in = self.expires_in_of(conversation, app, now)?;
        let counter = engine.counter().saturating_add(1);
        let published = engine.publish(inner, origin, counter_ref(counter), expires_in, now)?;
        self.put_engine(&engine, Some((published.counter, &published.body)), rng)?;
        let channels = self.peer_channels()?;
        let mut first = message;
        for peer in engine.peers() {
            if let Some(channel) = channels.get(peer) {
                self.queue_sync(*channel, &published.body, first.take(), rng)?;
            }
        }

        Ok(())
    }

    /// Publishes the identity entry of each contact that the engine holds
    /// none of, at the start of a run: an entry that a run lost before it
    /// left goes now, and a linked device holds each conversation
    /// (`DEV-011`, `DEV-294`).
    pub fn ensure_identity_entries<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? {
            return Ok(());
        }
        let Some(engine) = self.sync_engine()? else {
            return Ok(());
        };
        if engine.peers().next().is_none() {
            return Ok(());
        }

        let groups = self.group_conversations()?;
        for conversation in self.conversations()? {
            if groups.contains(&conversation) {
                continue;
            }
            let Some(subject) = self.subject_of(conversation)? else {
                continue;
            };

            if !engine.holds_mutable(ITEM_IDENTITY_ENTRY, &subject) {
                self.publish_identity_entry(conversation, rng)?;
            }

            // DEV-319: a channel whose item no device took yet, as the one
            // of a contact from before this rule, or one whose change did
            // not go out in an earlier run.
            let due_key = channel_due_key(conversation);
            let is_due = self.setting(&due_key)?.is_some();
            if is_due || !engine.holds_mutable(ITEM_CHANNEL, &subject) {
                self.publish_channel_entry(conversation, rng)?;
            }
            if is_due {
                self.remove_setting(&due_key)?;
            }
        }

        Ok(())
    }

    /// Keeps a synced record of a conversation whose identity entry did not
    /// come yet (`DEV-294`).
    fn hold_pairwise_record<R: CryptoRng + ?Sized>(
        &mut self,
        origin: &Origin,
        source: &DeviceId,
        app: &[u8],
        expires_in: u32,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let order = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
            });
        let at = if expires_in > 0 {
            umbra_core::devset::edits::Deadline::from_sync(now, expires_in).at
        } else {
            0
        };
        let open = self.open_mut()?;
        if open.store.count(PAIRWISE_HELD, None)? >= PAIRWISE_HELD_MAX {
            return Ok(());
        }

        // One record holds one row, thus a record that comes again takes
        // no second place.
        let digest = umbra_crypto::hash::sha3_256(&[origin.subject.as_slice(), app]);
        let row = open.store.row_id(PAIRWISE_HELD, &digest);
        let author = if origin.author == AUTHOR_USER {
            HELD_FROM_USER
        } else {
            0
        };
        let value = Zeroizing::new(
            [
                origin.subject.as_slice(),
                &order.to_be_bytes(),
                &at.to_be_bytes(),
                &[HELD_SOURCE | author],
                source,
                app,
            ]
            .concat(),
        );
        let mut batch = open.store.begin();
        batch.put(PAIRWISE_HELD, row, None, &value, rng)?;

        Ok(batch.commit()?)
    }

    /// Stores the held records of each conversation that this device holds
    /// by now, at the start of a run, and drops each one past
    /// `PAIRWISE_HELD_AGE` (`DEV-294`).
    pub fn replay_held_pairwise<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.drop_lapsed_held(unix_now())?;

        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
            });
        let mut subjects = std::collections::BTreeSet::new();
        let mut old = Vec::new();
        for (row, plain) in self.open_ref()?.store.list(PAIRWISE_HELD, None)? {
            let plain = Zeroizing::new(plain);
            let order = plain
                .get(32..40)
                .and_then(|bytes| bytes.try_into().ok())
                .map_or(0, u64::from_be_bytes);
            if now_ns.saturating_sub(order) / 1_000_000_000 > PAIRWISE_HELD_AGE {
                old.push(row);
                continue;
            }

            if let Some(subject) = plain
                .get(..32)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                subjects.insert(subject);
            }
        }

        if !old.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in old {
                batch.delete(PAIRWISE_HELD, row);
            }

            batch.commit()?;
        }

        for subject in subjects {
            if let Some(conversation) = self.conversation_of_subject(&subject)? {
                self.replay_pairwise_records(&subject, conversation, rng)?;
            }
        }

        // DEV-299: a group record that a fault of the store kept.
        self.replay_held_groups(rng)?;

        self.replay_held_items(rng)
    }

    /// Keeps an item of mutable state whose conversation this device does
    /// not hold yet (`DEV-366`). The engine took the item, thus no peer
    /// gives it again. A later item of the same key takes its row.
    fn hold_item<R: CryptoRng + ?Sized>(
        &mut self,
        item: u8,
        key: &[u8],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        // DEV-202: a device with no draft sync keeps no draft of another one.
        if item == super::drafts::ITEM_DRAFT && !self.draft_sync()? {
            return Ok(());
        }

        let held = HeldItem {
            at: unix_now(),
            item,
            key: key.to_vec(),
            value: Zeroizing::new(value.to_vec()),
        };
        let plain = held.encode()?;
        let open = self.open_mut()?;
        let row = open.store.row_id(ITEMS_HELD, &[&[item], key].concat());
        let is_new = open.store.get(ITEMS_HELD, &row)?.is_none();
        if is_new && open.store.count(ITEMS_HELD, None)? >= ITEMS_HELD_MAX {
            return Ok(());
        }

        let mut batch = open.store.begin();
        batch.put(ITEMS_HELD, row, None, &plain, rng)?;

        Ok(batch.commit()?)
    }

    /// Drops the held item that a newer one of the same key replaces.
    fn drop_held_item(&mut self, item: u8, key: &[u8]) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(ITEMS_HELD, &[&[item], key].concat());
        if open.store.get(ITEMS_HELD, &row)?.is_none() {
            return Ok(());
        }

        let mut batch = open.store.begin();
        batch.delete(ITEMS_HELD, row);

        Ok(batch.commit()?)
    }

    /// The held items with their rows, for `subject` alone when it is given.
    /// A row that does not parse gives none.
    fn held_items(&self, subject: Option<&[u8; 32]>) -> Result<Vec<(RowId, HeldItem)>, Error> {
        Ok(self
            .open_ref()?
            .store
            .list(ITEMS_HELD, None)?
            .into_iter()
            .filter_map(|(row, plain)| Some((row, HeldItem::decode(&Zeroizing::new(plain))?)))
            .filter(|(_, held)| subject.is_none_or(|named| held.subject() == Some(*named)))
            .collect())
    }

    fn delete_held_items(&mut self, rows: &[RowId]) -> Result<(), Error> {
        if rows.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in rows {
            batch.delete(ITEMS_HELD, *row);
        }

        Ok(batch.commit()?)
    }

    /// Applies each held item of a conversation that this device holds by
    /// now (`DEV-366`). A fault of the store keeps the rows for the next
    /// run.
    pub(super) fn apply_held_items<R: CryptoRng + ?Sized>(
        &mut self,
        subject: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut taken = Vec::new();
        for (row, held) in self.held_items(Some(subject))? {
            if let Err(error @ (Error::Storage | Error::Closed | Error::Locked | Error::Busy)) =
                self.apply_mutable(held.item, &held.key, &held.value, rng)
            {
                return Err(error);
            }

            taken.push(row);
        }

        self.delete_held_items(&taken)
    }

    /// Applies the held items of each conversation that this device holds by
    /// now, at the start of a run, and drops each one past `ITEMS_HELD_AGE`
    /// (`DEV-366`).
    fn replay_held_items<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let now = unix_now();
        let mut old = Vec::new();
        let mut subjects = std::collections::BTreeSet::new();
        for (row, held) in self.held_items(None)? {
            match held.subject() {
                Some(subject) if now.saturating_sub(held.at) <= ITEMS_HELD_AGE => {
                    subjects.insert(subject);
                }
                _ => old.push(row),
            }
        }

        self.delete_held_items(&old)?;
        for subject in subjects {
            if self.conversation_of_subject(&subject)?.is_some() {
                self.apply_held_items(&subject, rng)?;
            }
        }

        Ok(())
    }

    /// Erases each held record whose period ended at `now`, of a contact
    /// and of a group (`DEV-210`, `DEV-211`). An entry or a group state can
    /// come long after the deadline, and the plaintext must not wait for it.
    pub(super) fn drop_lapsed_held(&mut self, now: u64) -> Result<(), Error> {
        let store = &self.open_ref()?.store;
        let mut lapsed = Vec::new();
        for table in [PAIRWISE_HELD, super::group_sync::GROUP_RECORDS_HELD] {
            for row in store.row_ids(table, None)? {
                // A row that does not open stops no other row.
                let Ok(Some(plain)) = store.get(table, &row) else {
                    continue;
                };

                let plain = Zeroizing::new(plain);
                let at = plain
                    .get(40..48)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map_or(0, u64::from_be_bytes);
                if at != 0 && (umbra_core::devset::edits::Deadline { at }).due(now) {
                    lapsed.push((table, row));
                }
            }
        }

        if lapsed.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for (table, row) in lapsed {
            batch.delete(table, row);
        }

        Ok(batch.commit()?)
    }

    /// Stores each held record of a conversation whose identity entry came,
    /// in order, and then applies its held items. A deletion for the devices
    /// of the user goes after the other records, as in a batch (`DEV-093`).
    fn replay_pairwise_records<R: CryptoRng + ?Sized>(
        &mut self,
        subject: &[u8; 32],
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        // The held rows stay in the store, thus a batch that fails loses
        // no record: the start of the next run stores them.
        if let Some(waiting) = self.replays_wait.as_mut() {
            waiting.push((*subject, conversation));
            return Ok(());
        }

        let mut held: Vec<(u64, RowId, super::Record)> = Vec::new();
        let mut deletions = Vec::new();
        let mut deletion_rows = Vec::new();
        let now = unix_now();
        for (row, plain) in self.open_ref()?.store.list(PAIRWISE_HELD, None)? {
            let plain = Zeroizing::new(plain);
            if plain.get(..32) != Some(subject.as_slice()) {
                continue;
            }

            let field = |range: core::ops::Range<usize>| plain.get(range).ok_or(Error::Integrity);
            let order =
                u64::from_be_bytes(field(32..40)?.try_into().map_err(|_| Error::Integrity)?);
            let at = u64::from_be_bytes(field(40..48)?.try_into().map_err(|_| Error::Integrity)?);
            let flags = *plain.get(48).ok_or(Error::Integrity)?;
            let from_user = flags & HELD_FROM_USER != 0;
            let (source, app) = if flags & HELD_SOURCE == 0 {
                (None, plain.get(49..))
            } else {
                let source = field(49..65)?.try_into().map_err(|_| Error::Integrity)?;
                (Some(source), plain.get(65..))
            };
            let app = app.ok_or(Error::Integrity)?.to_vec();
            if let Some(deletion) = own_deletion(conversation, &app, from_user, source) {
                deletions.push(deletion);
                deletion_rows.push(row);
                continue;
            }

            // A timed record whose period ended stays gone (DEV-210).
            if at != 0 && at <= now {
                held.push((
                    order,
                    row,
                    super::Record {
                        conversation,
                        app: Vec::new(),
                        from_user,
                        synced: true,
                        expires_in: 0,
                    },
                ));
                continue;
            }

            let expires_in = if at == 0 {
                0
            } else {
                u32::try_from(at.saturating_sub(now)).unwrap_or(u32::MAX)
            };
            held.push((
                order,
                row,
                super::Record {
                    conversation,
                    app,
                    from_user,
                    synced: true,
                    expires_in,
                },
            ));
        }

        held.sort_by_key(|(order, _, _)| *order);
        let rows: Vec<(TableId, RowId)> = held
            .iter()
            .map(|(_, row, _)| (PAIRWISE_HELD, *row))
            .collect();
        let records: Vec<super::Record> = held
            .into_iter()
            .map(|(_, _, record)| record)
            .filter(|record| !record.app.is_empty())
            .collect();

        // The held rows leave in the commit of their records. A stop
        // between two commits would apply each held edit a second time.
        let now_ms = now.saturating_mul(1_000);
        if !rows.is_empty() {
            self.commit_held_records(&records, &rows, now_ms, rng)?;
        }

        if !deletions.is_empty() {
            self.take_own_deletions(deletions, now_ms, rng)?;
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in deletion_rows {
                batch.delete(PAIRWISE_HELD, row);
            }

            batch.commit()?;
        }

        self.apply_held_items(subject, rng)
    }

    /// Publishes one item of mutable state to each device of the set
    /// (`DEV-197`).
    pub(super) fn publish_mutable<R: CryptoRng + ?Sized>(
        &mut self,
        item: u8,
        key: &[u8],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(());
        };

        // DEV-366: the change of the user is newer than an item that waits.
        if waits_for_conversation(item) {
            self.drop_held_item(item, key)?;
        }

        let counter = engine.counter().saturating_add(1);
        let published =
            engine.publish_mutable(item, key, value, counter_ref(counter), unix_now())?;
        self.put_engine(&engine, Some((published.counter, &published.body)), rng)?;
        let channels = self.peer_channels()?;
        for peer in engine.peers() {
            if let Some(channel) = channels.get(peer) {
                self.queue_sync(*channel, &published.body, None, rng)?;
            }
        }

        Ok(())
    }

    /// Publishes the entry of the local identity table of a new contact, thus
    /// each device of the set holds its conversation (`DEV-011`, `DEV-294`).
    pub fn publish_identity_entry<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.is_device_peer(conversation)? {
            return Ok(());
        }
        let Some(subject) = self.subject_of(conversation)? else {
            return Ok(());
        };

        let row = Zeroizing::new(
            self.open_ref()?
                .store
                .get(TableId::CONTACT, &conversation.0)?
                .ok_or(Error::NotFound)?,
        );
        let entry = IdentityEntry {
            salt: umbra_core::session::node::stored_contact_salt(
                row.get(32..).ok_or(Error::Integrity)?,
            )?,
            conversation: row
                .get(..32)
                .and_then(|key| key.try_into().ok())
                .ok_or(Error::Integrity)?,
        };
        self.publish_mutable(ITEM_IDENTITY_ENTRY, &subject, &entry.encode(), rng)
    }

    /// Publishes what a renewal needs of the channel of a contact: the
    /// pairwise key of the peer, the writer side of its queue, and the
    /// renewal guard (`DEV-319`). A device that takes the set over renews
    /// the channel from it. The item holds no ratchet and no queue of this
    /// device. A device that owns no channel publishes none.
    pub fn publish_channel_entry<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? || self.is_device_peer(conversation)? {
            return Ok(());
        }
        let Some(subject) = self.subject_of(conversation)? else {
            return Ok(());
        };

        let row = Zeroizing::new(
            self.open_ref()?
                .store
                .get(TableId::CONTACT, &conversation.0)?
                .ok_or(Error::NotFound)?,
        );
        let state = row.get(32..).ok_or(Error::Integrity)?;
        let Some(end) = Self::channel_end_of(state) else {
            return Ok(());
        };

        let entry = ChannelEntry {
            salt: umbra_core::session::node::stored_contact_salt(state)?,
            conversation: row
                .get(..32)
                .and_then(|key| key.try_into().ok())
                .ok_or(Error::Integrity)?,
            peer_static: end.peer_static,
            outbound: end.outbound,
            guard_seq: end.guard_seq,
            guard_secret: end.guard_secret,
        };
        self.publish_mutable(ITEM_CHANNEL, &subject, &entry.encode(), rng)
    }

    /// The pairwise key of the peer, the writer side of its queue, and the
    /// renewal guard in a stored contact, or none for a form that holds
    /// none.
    pub(super) fn channel_end_of(state: &[u8]) -> Option<umbra_core::session::node::ChannelEnd> {
        umbra_core::session::node::stored_channel_end(state)
            .ok()
            .flatten()
    }

    /// Takes the channel of a contact from the device that owns the
    /// channels (`DEV-320`). The store keeps it in the form that a node
    /// restores for a renewal. That form takes the place of an older one,
    /// thus this device holds no ratchet of a channel that moved on.
    fn apply_channel_entry<R: CryptoRng + ?Sized>(
        &mut self,
        subject: [u8; 32],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.owns_channels()? {
            return Ok(());
        }

        let entry = ChannelEntry::parse(value)?;
        let pairwise = self.root_identity()?.pairwise_identity(&entry.salt);
        let peers = self.device_peers()?;
        let open = self.open_mut()?;
        let named = OwnerClaim::subject(
            &open.device_set_key,
            ClaimScope::Pairwise,
            &pairwise.public().to_bytes(),
        );
        let row = open.store.row_id(TableId::CONTACT, &entry.conversation);

        // The subject must name the salt, and a sync channel is no contact,
        // also one that a revocation ended.
        if named != subject
            || peers.contains(&ConversationId(row))
            || self.is_ended_channel(ConversationId(row))?
        {
            return Err(Error::Integrity);
        }

        let open = self.open_mut()?;

        let end = umbra_core::session::node::ChannelEnd {
            peer_static: entry.peer_static,
            outbound: entry.outbound,
            guard_seq: entry.guard_seq,
            guard_secret: entry.guard_secret,
        };
        let state =
            umbra_core::session::node::bare_contact_state(&entry.salt, &entry.conversation, &end)?;
        let is_new = open.store.get(TableId::CONTACT, &row)?.is_none();
        let plain = Zeroizing::new([entry.conversation.as_slice(), &state].concat());
        let mut batch = open.store.begin();
        batch.put(TableId::CONTACT, row, None, &plain, rng)?;
        batch.commit()?;
        if is_new {
            self.subjects.insert(ConversationId(row), subject);
            self.events.push_back(Event::Conversations);
        }

        // DEV-294: each record that came before the conversation takes
        // its place now.
        self.replay_pairwise_records(&subject, ConversationId(row), rng)
    }

    /// Publishes the delivery state of a message that this device sent, to
    /// each other device of the set (`DEV-304`): a message that another
    /// device handed to it, and one of its own, whose copy the other devices
    /// hold.
    pub(super) fn publish_delivery<R: CryptoRng + ?Sized>(
        &mut self,
        message: &RowId,
        delivery: crate::Delivery,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? {
            return Ok(());
        }

        self.publish_mutable(ITEM_DELIVERY, message, &[delivery as u8], rng)
    }

    /// Takes the delivery state of a message that the owner of the channels
    /// sent. A state goes up only, and a failure ends a message that no
    /// receipt reached.
    fn apply_delivery_item<R: CryptoRng + ?Sized>(
        &mut self,
        key: &[u8],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.owns_channels()? {
            return Ok(());
        }

        let row: RowId = key.try_into().map_err(|_| Error::Malformed)?;
        let reported = value
            .first()
            .copied()
            .and_then(crate::Delivery::from_byte)
            .ok_or(Error::Malformed)?;
        let open = self.open_mut()?;
        let Some(plain) = open.store.get(TableId::MESSAGE, &row)? else {
            return Ok(());
        };

        let mut plain = Zeroizing::new(plain);
        let info = super::info_of(&plain)?;
        let moves = match reported {
            crate::Delivery::Failed => {
                matches!(
                    info.delivery,
                    crate::Delivery::Queued | crate::Delivery::Accepted
                )
            }
            _ => info.delivery.is_below(reported),
        };
        if !info.outgoing || !moves {
            return Ok(());
        }

        let conversation = super::conversation_of(&plain)?;
        super::write_delivery(&mut plain, reported)?;
        let mut batch = open.store.begin();
        batch.put(TableId::MESSAGE, row, Some(conversation.0), &plain, rng)?;
        batch.commit()?;
        self.events.push_back(Event::Delivery {
            message: MsgRef(row),
            delivery: reported,
        });

        Ok(())
    }

    /// Publishes the name that the user gave a contact.
    pub(super) fn publish_contact_name<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        name: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(subject) = self.subject_of(conversation)? else {
            return Ok(());
        };

        self.publish_mutable(ITEM_CONTACT_NAME, &subject, name.as_bytes(), rng)
    }

    /// Applies one item of mutable state that won (`DEV-270`). An entry of
    /// the local identity table makes the conversation of a contact whose
    /// channel another device owns (`DEV-294`).
    fn apply_mutable<R: CryptoRng + ?Sized>(
        &mut self,
        item: u8,
        key: &[u8],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        if item == ITEM_DELIVERY {
            return self.apply_delivery_item(key, value, rng);
        }

        // DEV-366: the item can come before the entry or the state that
        // makes its conversation.
        if waits_for_conversation(item) {
            let subject = subject_in(key).ok_or(Error::Malformed)?;
            if self.conversation_of_subject(&subject)?.is_none() {
                if self.is_removed_subject(&subject)? {
                    return Ok(());
                }

                return self.hold_item(item, key, value, rng);
            }
        }
        if item == umbra_core::devset::sync::ITEM_BLOCK {
            return self.apply_block_item(key, value, rng);
        }

        let subject: [u8; 32] = key.try_into().map_err(|_| Error::Malformed)?;

        // DEV-341: a removal is terminal, thus no later entry or channel of
        // that contact makes it again.
        let is_entry = item == ITEM_IDENTITY_ENTRY || item == ITEM_CHANNEL;
        if is_entry && self.is_removed_subject(&subject)? {
            return Ok(());
        }

        match item {
            umbra_core::devset::sync::ITEM_CONTACT_REMOVED => {
                self.apply_contact_removal(subject, rng)?;

                // DEV-341: no conversation of the subject comes again.
                let rows: Vec<RowId> = self
                    .held_items(Some(&subject))?
                    .into_iter()
                    .map(|(row, _)| row)
                    .collect();
                self.delete_held_items(&rows)?;
            }
            ITEM_IDENTITY_ENTRY => {
                let entry = IdentityEntry::parse(value)?;

                // The subject must name the salt, thus a peer names no
                // conversation of another identity.
                let pairwise = self.root_identity()?.pairwise_identity(&entry.salt);
                let open = self.open_mut()?;
                let named = OwnerClaim::subject(
                    &open.device_set_key,
                    ClaimScope::Pairwise,
                    &pairwise.public().to_bytes(),
                );
                if named != subject {
                    return Err(Error::Integrity);
                }

                // A sync channel is no contact, also one that a revocation
                // ended, as `apply_channel_entry` says.
                let row = open.store.row_id(TableId::CONTACT, &entry.conversation);
                if self.is_device_peer(ConversationId(row))?
                    || self.is_ended_channel(ConversationId(row))?
                {
                    return Err(Error::Integrity);
                }

                let open = self.open_mut()?;
                if open.store.get(TableId::CONTACT, &row)?.is_none() {
                    let state = umbra_core::session::node::shadow_contact_state(&entry.salt);
                    let plain = Zeroizing::new([entry.conversation.as_slice(), &state].concat());
                    let mut batch = open.store.begin();
                    batch.put(TableId::CONTACT, row, None, &plain, rng)?;
                    batch.commit()?;
                    self.subjects.insert(ConversationId(row), subject);
                    self.events.push_back(Event::Conversations);
                }

                // DEV-294: each record that came before its entry takes its
                // place now, and one that an earlier try left too.
                self.replay_pairwise_records(&subject, ConversationId(row), rng)?;
            }
            ITEM_CONTACT_NAME => {
                let name = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
                if let Some(conversation) = self.conversation_of_subject(&subject)? {
                    self.apply_contact_name(conversation, name, rng)?;
                    self.events.push_back(Event::Conversations);
                }
            }
            ITEM_CHANNEL => self.apply_channel_entry(subject, value, rng)?,
            ITEM_GROUP_STATE => self.on_group_state_item(subject, value, rng)?,
            super::alerts::ITEM_ALERT => self.apply_alert_item(&subject, value, rng)?,
            super::pins::ITEM_FLAGS => self.apply_flags_item(&subject, value, rng)?,
            super::drafts::ITEM_DRAFT => self.apply_draft_item(&subject, value, rng)?,
            super::pictures::ITEM_PET_AVATAR => self.apply_picture_item(&subject, value, rng)?,
            super::ITEM_READ_MARKER | super::ITEM_VERIFICATION => {
                self.apply_converged_item(item, &subject, value, rng)?
            }
            ITEM_GROUP_REKEY => {
                self.on_group_rekey_item(subject, value, unix_now().saturating_mul(1_000), rng)?
            }
            // An item that this build does not apply changes nothing.
            _ => {}
        }

        Ok(())
    }

    pub(super) fn queue_sync<R: CryptoRng + ?Sized>(
        &mut self,
        peer: ConversationId,
        body: &[u8],
        message: Option<MsgRef>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut msg_id = [0u8; 16];
        rng.fill_bytes(&mut msg_id);
        let record = AppMessage {
            kind: AppKind::DeviceSet,
            msg_id,
            sent_at: 0,
            body,
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app)?;
        self.sync_out.push_back(SyncSend { peer, app, message });

        Ok(())
    }

    /// Whether a peer handed this record to this device. That peer
    /// publishes it, thus its send here publishes nothing.
    pub fn was_handed(&mut self, message: &MsgRef) -> bool {
        self.synced_out.remove(message)
    }

    /// The next record for a sync channel. A timed record that waited in
    /// the queue goes with the period that remains now, and not with the
    /// period of its publish (`DEV-243`). A push-wake session holds such a
    /// record (`NET-097`).
    pub fn take_sync_send(&mut self) -> Option<SyncSend> {
        let mut send = self.sync_out.pop_front()?;
        if let Ok(Some(app)) = self.timed_send_now(&send.app) {
            zeroize::Zeroize::zeroize(&mut send.app);
            send.app = app;
        }

        Some(send)
    }

    /// A queued send again under the period that remains now, when it is
    /// a timed record whose deadline this device holds. The result is none
    /// for each other record, as one that the owner of the channels relays
    /// before its own store took the message.
    fn timed_send_now(&mut self, app: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let Ok(queued) = AppMessage::parse(app, umbra_wire::app::Channel::Pairwise) else {
            return Ok(None);
        };

        let is_timed = queued.kind == AppKind::DeviceSet
            && matches!(
                SyncedRecord::parse(queued.body),
                Ok(record) if record.context.expires_in > 0
            );
        if !is_timed {
            return Ok(None);
        }
        let Some(body) = self.restamped(queued.body.to_vec(), unix_now())? else {
            return Ok(None);
        };

        let record = AppMessage {
            kind: AppKind::DeviceSet,
            msg_id: queued.msg_id,
            sent_at: queued.sent_at,
            body: &body,
        };
        let mut out = vec![0u8; record.len()];
        record.encode(&mut out)?;

        Ok(Some(out))
    }

    /// Each sync acknowledgment that is due at `now` (`DEV-056`, `DEV-057`).
    pub fn queue_sync_acks<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(());
        };

        let due = engine.acknowledgments(now)?;
        if due.is_empty() {
            return Ok(());
        }

        self.put_engine(&engine, None, rng)?;
        let channels = self.peer_channels()?;
        for (peer, body) in due {
            if let Some(channel) = channels.get(&peer) {
                self.queue_sync(*channel, &body, None, rng)?;
            }
        }

        Ok(())
    }

    /// Sends the roster epoch that this device holds to each other device
    /// of the set, as a control record (`DEV-176`). A peer takes an epoch
    /// that follows its own and drops the others.
    pub fn publish_roster<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let Some(roster) = self.roster_bytes()? else {
            return Ok(());
        };

        let channels: Vec<ConversationId> = self.peer_channels()?.into_values().collect();
        for channel in channels {
            // DEV-313: the channel of a revoked device carries the epoch
            // that revokes it, and no later one.
            if self.is_leaving_channel(channel)? {
                continue;
            }

            self.queue_roster(channel, &roster, rng)?;
        }

        Ok(())
    }

    /// Queues one roster epoch on one sync channel.
    pub(super) fn queue_roster<R: CryptoRng + ?Sized>(
        &mut self,
        channel: ConversationId,
        roster: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let body = DeviceSetBody::Control {
            control_type: ControlType::RosterEpoch,
            payload: roster,
        };
        let mut encoded = vec![0u8; roster.len().saturating_add(16)];
        let used = body.encode(&mut encoded)?;
        encoded.truncate(used);
        self.queue_sync(channel, &encoded, None, rng)
    }

    /// Starts the resend of each record that a peer did not acknowledge, at
    /// the start of a run (`DEV-072`). [`Client::resend_one`] paces it. A
    /// peer takes a record once (`DEV-025`). The roster goes again too, since
    /// a control record takes no resend of its own.
    pub fn start_sync_resend<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        // A new run can send the kept epochs to each channel again: the
        // queue of the last run did not live through its end.
        self.roster_chain_sent.clear();
        self.publish_roster(rng)?;
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(());
        };

        let channels = self.peer_channels()?;
        let peers: Vec<DeviceId> = engine.peers().copied().collect();
        for peer in peers.iter().filter(|peer| channels.contains_key(*peer)) {
            engine.new_queue(peer);
        }

        self.put_engine(&engine, None, rng)
    }

    /// A sync record to `channel` reached no relay, or the channel of its
    /// peer was not up. Each record that the peer did not acknowledge goes
    /// again, paced by [`Client::resend_one`] (`DEV-312`, `DEV-073`).
    pub fn sync_send_lost<R: CryptoRng + ?Sized>(
        &mut self,
        channel: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(());
        };

        let Some(peer) = self
            .peer_channels()?
            .into_iter()
            .find_map(|(device, held)| (held == channel).then_some(device))
        else {
            return Ok(());
        };

        // The link can lose a kept epoch that went with the lost record.
        // Thus the channel takes the kept epochs again at the next head of
        // its peer.
        self.roster_chain_sent.remove(&channel);
        if !engine.peers().any(|held| *held == peer) {
            return Ok(());
        }

        engine.new_queue(&peer);
        self.put_engine(&engine, None, rng)
    }

    /// Queues the next record of a resend, one at each call, thus a resend
    /// is no burst (`DEV-073`, `DEV-074`). The result is whether one went.
    pub fn resend_one<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok(false);
        };
        if !engine.resending() {
            return Ok(false);
        }

        let channels = self.peer_channels()?;
        let peers: Vec<DeviceId> = engine.peers().copied().collect();
        for peer in peers {
            let Some(channel) = channels.get(&peer).copied() else {
                continue;
            };
            let Some((_, counter)) = engine.next_resend(&peer) else {
                continue;
            };

            let store = &self.open_ref()?.store;
            let row = store.row_id(SYNC_SENT, &counter_key(counter));
            let body = store
                .get(SYNC_SENT, &row)?
                .map(|value| value.get(8..).map(<[u8]>::to_vec))
                .unwrap_or_default();
            self.put_engine(&engine, None, rng)?;
            let body = match body {
                Some(body) => self.restamped(body, now)?,
                None => None,
            };

            // DEV-069: a counter whose body is gone for good, as that of a
            // timed record whose period ended, goes as a void. The peer
            // takes the counter, thus its acknowledgment point passes it
            // and the later records wait for no second resend. A record
            // that this device relays and does not hold itself yet is no
            // such counter. A void in its place would take a live record
            // from each other device.
            let body = match body {
                Some(body) => body,
                None => engine.void(counter)?,
            };
            self.queue_sync(channel, &body, None, rng)?;
            return Ok(true);
        }

        self.put_engine(&engine, None, rng)?;

        Ok(false)
    }

    /// Takes the sync bodies of each peer that a commit gave: the records
    /// that go into their conversations, and the acknowledgments that end a
    /// resend. The engine state commits here.
    pub(super) fn take_sync_bodies<R: CryptoRng + ?Sized>(
        &mut self,
        bodies: Vec<(ConversationId, Vec<u8>)>,
        now: u64,
        rng: &mut R,
    ) -> Result<(Vec<Synced>, Vec<RowId>), Error> {
        self.replays_wait = Some(Vec::new());
        let taken = self.take_sync_bodies_held(bodies, now, rng);
        let waiting = self.replays_wait.take().unwrap_or_default();
        let taken = taken?;

        // The engine is in the store now. A fault of a replay fails no
        // batch that the store holds (`IMP-132`), and the held rows stay
        // for the next run.
        for (subject, conversation) in waiting {
            if let Err(fault) = self.replay_pairwise_records(&subject, conversation, rng) {
                self.defer_fault(Some(fault));
            }
        }

        Ok(taken)
    }

    /// The work of [`Client::take_sync_bodies`]. Each replay of held
    /// records waits in `replays_wait` during this call.
    fn take_sync_bodies_held<R: CryptoRng + ?Sized>(
        &mut self,
        bodies: Vec<(ConversationId, Vec<u8>)>,
        now: u64,
        rng: &mut R,
    ) -> Result<(Vec<Synced>, Vec<RowId>), Error> {
        let Some(mut engine) = self.sync_engine()? else {
            return Ok((Vec::new(), Vec::new()));
        };

        let devices: BTreeMap<ConversationId, DeviceId> = self
            .peer_channels()?
            .into_iter()
            .map(|(device, channel)| (channel, device))
            .collect();
        // DEV-230: the absence of the device that owns the channels counts
        // from the last record of its sync channel.
        if !self.owns_channels()? && bodies.iter().any(|(held, _)| devices.contains_key(held)) {
            self.note_owner_heard(now, rng)?;
        }

        let mut out = Vec::new();

        // DEV-308: the device that owns the channels relays what one peer
        // publishes to each peer, and a peer drops its own record when the
        // relay brings it back.
        let relays = self.owns_channels()? && engine.peers().count() > 1;
        let mut relay_records: Vec<(Origin, Vec<u8>, u32)> = Vec::new();
        let mut relay_items: Vec<RelayItem> = Vec::new();

        // DEV-075: a record past `SYNC_MAX_AGE` waits for no resend.
        let floor = engine.retained_floor();
        engine.expire(now);
        let mut acked = engine.retained_floor() != floor;
        for (channel, body) in bodies {
            let Some(source) = devices.get(&channel) else {
                continue;
            };

            // DEV-273: a record that does not name its channel changes
            // nothing, and it ends no batch.
            match engine.receive(source, &body, now) {
                Ok(Taken::Record {
                    origin,
                    counter,
                    inner,
                    expires_in,
                }) => {
                    if relays {
                        relay_records.push((origin, inner.clone(), expires_in));
                    } else if self.is_own_echo(&origin, &inner)? {
                        continue;
                    }
                    if let Some(conversation) = self.conversation_of_subject(&origin.subject)? {
                        out.push(Synced {
                            conversation,
                            origin: (*source, counter),
                            app: inner,
                            from_user: origin.author == AUTHOR_USER,
                            is_group: origin.scope == SCOPE_GROUP,
                            expires_in,
                        });
                    } else if origin.scope == SCOPE_GROUP {
                        // DEV-299: the state of the group is on its way on
                        // the chunk path, and its records wait for it.
                        self.hold_group_record(&origin, source, &inner, expires_in, now, rng)?;
                    } else if self.is_removed_subject(&origin.subject)? {
                        // DEV-341: a record of a removed contact goes.
                    } else {
                        // DEV-294: the identity entry of the conversation
                        // comes as an item, and it can come after a record.
                        self.hold_pairwise_record(&origin, source, &inner, expires_in, now, rng)?;
                    }
                }
                Ok(Taken::Acknowledged) => acked = true,
                Ok(Taken::Mutable {
                    item,
                    key,
                    value,
                    lamport,
                    writer,
                }) => {
                    // DEV-320: the device that owns the channels alone writes
                    // the item of a channel. One of another writer changes
                    // nothing, and it goes to no other device.
                    let is_channel = item == ITEM_CHANNEL;
                    if relays && !is_channel {
                        relay_items.push((item, key.clone(), value.clone(), lamport, writer));
                    }
                    if is_channel && writer != *source {
                        continue;
                    }

                    // DEV-341: a record of this batch that came before the
                    // removal of its contact goes with the contact.
                    let removed = match <[u8; 32]>::try_from(key.as_slice()) {
                        Ok(subject) if item == umbra_core::devset::sync::ITEM_CONTACT_REMOVED => {
                            self.conversation_of_subject(&subject).ok().flatten()
                        }
                        _ => None,
                    };

                    // An older item that still waits must not replace this
                    // one later.
                    if waits_for_conversation(item) {
                        self.drop_held_item(item, &key)?;
                    }

                    // An item that does not apply ends no batch. A fault of
                    // the store ends it, thus the engine commits no item
                    // that the store did not take.
                    if let Err(error @ (Error::Storage | Error::Closed | Error::Locked)) =
                        self.apply_mutable(item, &key, &value, rng)
                    {
                        return Err(error);
                    }
                    if let Some(conversation) = removed {
                        if self.is_ended_channel(conversation).unwrap_or(false) {
                            out.retain(|synced: &Synced| synced.conversation != conversation);
                        }
                    }
                }
                // An epoch that does not verify changes nothing.
                Ok(Taken::Control {
                    control_type: ControlType::RosterEpoch,
                    payload,
                }) => {
                    if self
                        .apply_roster_from(Some(*source), &payload, rng)
                        .unwrap_or(false)
                    {
                        self.events.push_back(Event::Conversations);

                        // DEV-257: a device that the epoch revokes gives
                        // nothing more, the later bodies of this batch too.
                        let revoked: Vec<DeviceId> = Roster::parse(&payload)?
                            .revoked
                            .iter()
                            .filter(|device| engine.peers().any(|peer| peer == *device))
                            .copied()
                            .collect();
                        for device in revoked {
                            engine.remove_peer(&device);
                        }
                    } else {
                        // DEV-229: the head of a peer that missed an epoch
                        // is below the head here. That peer verifies the
                        // head only through the epochs between. The channel
                        // takes them once in a run for one head. Each epoch
                        // of a chain that comes a second time is below the
                        // head of its receiver too. An answer to each one
                        // would start an answer to each epoch of that
                        // answer, until the chain ends.
                        let chain = self.roster_chain_after(&payload).unwrap_or_default();
                        let head = chain
                            .last()
                            .and_then(|head| Roster::parse(head).ok())
                            .map(|head| head.epoch);
                        let is_sent = head.is_some_and(|head| {
                            self.roster_chain_sent
                                .get(&channel)
                                .is_some_and(|sent| *sent >= head)
                        });
                        if let (Some(head), false) = (head, is_sent) {
                            for epoch in chain {
                                self.queue_roster(channel, &epoch, rng)?;
                            }

                            self.roster_chain_sent.insert(channel, head);
                        }
                    }
                }
                // DEV-238: the object of a peer waits for its fetch.
                Ok(Taken::Control {
                    control_type: ControlType::CatchUpDescriptor,
                    payload,
                }) => self.keep_catch_up(channel, &payload, rng)?,
                _ => {}
            }
        }

        // DEV-308: each peer takes each counter of this device, thus the
        // relay goes to each peer, the source too. An item keeps the Lamport
        // counter of its write, thus its echo supersedes no later write of
        // the source. The relays commit with the counters that the source
        // took, thus a fault between the two loses no relay.
        let mut relayed: Vec<(u64, Vec<u8>)> = Vec::new();
        for (origin, inner, expires_in) in relay_records {
            let counter = engine.counter().saturating_add(1);
            if let Ok(published) =
                engine.publish(&inner, origin, counter_ref(counter), expires_in, now)
            {
                relayed.push((published.counter, published.body));
            }
        }

        for (item, key, value, lamport, writer) in relay_items {
            let counter = engine.counter().saturating_add(1);
            if let Ok(published) = engine.relay_mutable(
                item,
                &key,
                &value,
                lamport,
                writer,
                counter_ref(counter),
                now,
            ) {
                relayed.push((published.counter, published.body));
            }
        }

        // DEV-013: the records that the engine took wait in the inbox, in
        // the commit of the engine, until the caller stores them. A crash
        // between the two loses no record: the inbox gives it again.
        let inbox: Vec<Vec<u8>> = out.iter().map(encode_synced).collect();
        let inbox_rows = self.put_engine_all(&engine, &relayed, &inbox, rng)?;
        for (_, body) in &relayed {
            self.queue_to_peers(&engine, body, rng)?;
        }

        if acked {
            let below = engine.retained_floor().saturating_sub(1);
            self.prune_sync_sent(below.max(engine.acked_by_all()))?;
        }

        self.keep_history_holes(&engine, now, rng)?;

        Ok((out, inbox_rows))
    }

    /// Drops the inbox rows of records that the store took.
    pub(super) fn drop_sync_inbox(&mut self, rows: &[RowId]) -> Result<(), Error> {
        if rows.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in rows {
            batch.delete(SYNC_INBOX, *row);
        }

        Ok(batch.commit()?)
    }

    /// The records that an earlier run took from a sync channel and did
    /// not store, with their rows (`DEV-013`). A row takes its identifier
    /// from a hash, thus the counter of each source gives the order of its
    /// records again.
    pub(super) fn sync_inbox(&self) -> Result<(Vec<Synced>, Vec<RowId>), Error> {
        let mut out = Vec::new();
        let mut rows = Vec::new();
        for (row, plain) in self.open_ref()?.store.list(SYNC_INBOX, None)? {
            let plain = Zeroizing::new(plain);
            rows.push(row);
            if let Some(synced) = decode_synced(&plain) {
                out.push(synced);
            }
        }

        out.sort_by_key(|synced| synced.origin);

        Ok((out, rows))
    }

    /// Queues one body to each peer of the engine.
    fn queue_to_peers<R: CryptoRng + ?Sized>(
        &mut self,
        engine: &SyncEngine,
        body: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let channels = self.peer_channels()?;
        for peer in engine.peers() {
            if let Some(channel) = channels.get(peer) {
                self.queue_sync(*channel, body, None, rng)?;
            }
        }

        Ok(())
    }

    /// Whether a record that the owner of the channels relayed is one that
    /// this device published: its body waits in `SYNC_SENT` until the owner
    /// acknowledges it, and the relay comes before that acknowledgment
    /// (`DEV-308`).
    fn is_own_echo(&self, origin: &Origin, inner: &[u8]) -> Result<bool, Error> {
        for (_, value) in self.open_ref()?.store.list(SYNC_SENT, None)? {
            let value = Zeroizing::new(value);
            let Some(Ok(record)) = value.get(8..).map(SyncedRecord::parse) else {
                continue;
            };
            if record.origin == *origin && record.inner == inner {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// A body for a resend at `now`: a timed record carries the period that
    /// remains then (`DEV-243`), and one whose period ended goes nowhere.
    ///
    /// The result is none only for a period that ended. The device that
    /// owns the channels relays a record of a conversation that it does not
    /// hold yet (`DEV-294`). It also relays a record that its own store did
    /// not take yet. Such a record is live. It goes with the period of the
    /// deadline that the device keeps for it, or as the store holds it when
    /// the device keeps none. The peer then counts the period from the
    /// resend, which is late by the wait and loses no record.
    pub(super) fn restamped(
        &mut self,
        mut body: Vec<u8>,
        now: u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let (subject, inner) = match SyncedRecord::parse(&body) {
            Ok(record) if record.context.expires_in > 0 => {
                (record.origin.subject, Zeroizing::new(record.inner.to_vec()))
            }
            _ => return Ok(Some(body)),
        };
        let deadline = match self.conversation_of_subject(&subject)? {
            Some(conversation) => match self.expires_in_of(conversation, &inner, now)? {
                0 => None,
                expires_in => Some(expires_in),
            },
            // DEV-294: the record waits for its identity entry, with its
            // deadline. A period that ended there is one that ended.
            None => match self.held_pairwise_deadline(&subject, &inner)? {
                Some(at) if at <= now => return Ok(None),
                Some(at) => Some(u32::try_from(at.saturating_sub(now)).unwrap_or(u32::MAX)),
                None => None,
            },
        };
        if let Some(expires_in) = deadline {
            restamp_expires_in(&mut body, expires_in)?;
        }

        Ok(Some(body))
    }

    /// The deadline of a timed record that waits for the identity entry of
    /// its conversation, or none for a record that does not wait there.
    fn held_pairwise_deadline(&self, subject: &[u8; 32], app: &[u8]) -> Result<Option<u64>, Error> {
        let store = &self.open_ref()?.store;
        let digest = umbra_crypto::hash::sha3_256(&[subject.as_slice(), app]);
        let row = store.row_id(PAIRWISE_HELD, &digest);
        Ok(store
            .get(PAIRWISE_HELD, &row)?
            .map(Zeroizing::new)
            .and_then(|plain| {
                let at: [u8; 8] = plain.get(40..48)?.try_into().ok()?;
                Some(u64::from_be_bytes(at))
            })
            .filter(|at| *at != 0))
    }

    /// Drops each copy of a record of a message in `gone` that waits for
    /// another device of the set: the body for a resend, the copy that
    /// waits for its publish, and a send in RAM. The record of an edit of
    /// such a message goes too, since it carries a text. A timed record
    /// whose period ended goes as no resend (`DEV-211`), and a deleted one
    /// as none either (`DEV-099`). The resend sends a void in its place
    /// (`DEV-069`).
    pub(super) fn drop_sync_sent_of(&mut self, gone: &[MsgRef]) -> Result<(), Error> {
        if gone.is_empty() {
            return Ok(());
        }

        let names = |named: &[MsgRef]| named.iter().any(|one| gone.contains(one));
        let mut sent = Vec::new();
        for (row, value) in self.open_ref()?.store.list(SYNC_SENT, None)? {
            let value = Zeroizing::new(value);
            let Some(body) = value.get(8..) else {
                continue;
            };

            if names(&self.messages_of_sync_body(body)?) {
                sent.push(row);
            }
        }

        // DEV-243: a copy that still waits for its send goes nowhere after
        // the period, as one that a push-wake session held. The peer would
        // keep it for the full period again.
        for mut send in core::mem::take(&mut self.sync_out) {
            let ended = match AppMessage::parse(&send.app, umbra_wire::app::Channel::Pairwise) {
                Ok(queued) if queued.kind == AppKind::DeviceSet => self
                    .messages_of_sync_body(queued.body)
                    .is_ok_and(|named| names(&named)),
                _ => false,
            };
            if ended {
                zeroize::Zeroize::zeroize(&mut send.app);
            } else {
                self.sync_out.push_back(send);
            }
        }

        let mut copies = Vec::new();
        let open = self.open_ref()?;
        for (row, held) in open.store.list(super::PUBLISH_PENDING, None)? {
            let held = Zeroizing::new(held);
            let Some((_, conversation, app)) = super::pending_copy(&held) else {
                continue;
            };

            if names(&record_messages(open, conversation, app)) {
                copies.push(row);
            }
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in sent {
            batch.delete(SYNC_SENT, row);
        }
        for row in copies {
            batch.delete(super::PUBLISH_PENDING, row);
        }

        Ok(batch.commit()?)
    }

    /// The messages that a sync body names, when it is a record of a
    /// conversation that this device holds: the message of the record, and
    /// the target of an edit.
    fn messages_of_sync_body(&mut self, body: &[u8]) -> Result<Vec<MsgRef>, Error> {
        let Ok(record) = SyncedRecord::parse(body) else {
            return Ok(Vec::new());
        };
        let Some(conversation) = self.conversation_of_subject(&record.origin.subject)? else {
            return Ok(Vec::new());
        };

        Ok(record_messages(
            self.open_ref()?,
            conversation,
            record.inner,
        ))
    }

    /// Drops the body of each record that each peer acknowledged.
    fn prune_sync_sent(&mut self, acked: u64) -> Result<(), Error> {
        let open = self.open_mut()?;
        let mut gone = Vec::new();
        for (row, value) in open.store.list(SYNC_SENT, None)? {
            let counter: [u8; 8] = value
                .get(..8)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Integrity)?;
            if u64::from_be_bytes(counter) <= acked {
                gone.push(row);
            }
        }

        let mut batch = open.store.begin();
        for row in gone {
            batch.delete(SYNC_SENT, row);
        }

        Ok(batch.commit()?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use umbra_core::{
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

    use super::*;
    use crate::client::group_sync::GROUP_RECORDS_HELD;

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

    struct Element([u8; 32]);

    impl SecureElement for Element {
        fn keyed(&self, input: &[u8]) -> Result<[u8; 32], CoreError> {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&self.0).map_err(|_| CoreError::Malformed)?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().into())
        }
    }

    type Device = Client<MemoryBackend, Element>;

    const T0: u64 = 1_700_000_000;

    fn new_client(rng: &mut Rng) -> Device {
        let passphrase: Vec<u16> = "correct horse".encode_utf16().collect();
        Client::create(
            MemoryBackend::default(),
            Element([1; 32]),
            &passphrase,
            Cost { m_kib: 64, t: 1 },
            1_000,
            rng,
        )
        .unwrap()
    }

    /// Puts a held row of the form of both tables: the subject, the order,
    /// the deadline, then the record.
    fn hold(client: &mut Device, table: TableId, key: u8, at: u64, rng: &mut Rng) -> RowId {
        let value = [
            [key; 32].as_slice(),
            &1u64.to_be_bytes(),
            &at.to_be_bytes(),
            b"record",
        ]
        .concat();
        let open = client.open_mut().unwrap();
        let row = open.store.row_id(table, &[key]);
        let mut batch = open.store.begin();
        batch.put(table, row, None, &value, rng).unwrap();
        batch.commit().unwrap();
        row
    }

    fn held(client: &Device, table: TableId) -> Vec<RowId> {
        client
            .open_ref()
            .unwrap()
            .store
            .row_ids(table, None)
            .unwrap()
    }

    /// DEV-210, DEV-211: a timed record that waits for its identity entry
    /// or for its group goes at its deadline. Before this, it kept its
    /// plaintext until the entry or the group came, or for ever.
    #[test]
    fn a_held_timed_record_goes_at_its_deadline() {
        let mut rng = Rng(3);
        let mut client = new_client(&mut rng);
        for table in [PAIRWISE_HELD, GROUP_RECORDS_HELD] {
            let lapsed = hold(&mut client, table, 1, T0 + 10, &mut rng);
            let live = hold(&mut client, table, 2, T0 + 100, &mut rng);
            let untimed = hold(&mut client, table, 3, 0, &mut rng);

            client.sweep_timed(T0 + 9).unwrap();
            assert_eq!(held(&client, table).len(), 3);

            client.sweep_timed(T0 + 10).unwrap();
            let mut left = held(&client, table);
            left.sort_unstable();
            let mut expected = [live, untimed];
            expected.sort_unstable();
            assert_eq!(left, expected);
            assert!(!left.contains(&lapsed));
        }
    }
}
