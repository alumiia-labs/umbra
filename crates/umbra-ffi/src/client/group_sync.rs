//! The groups of the user on the other devices of the set (Part 7
//! `DEV-298` to `DEV-301`).
//!
//! A link snapshot carries each group that exists at the link. A group that
//! the device that owns the channels makes or joins later reaches each other
//! device as one backup object on the chunk path, whose descriptor goes as
//! an item of mutable state. A re-key after a removal reaches each other
//! device as the new seed and the re-key object, and each device applies it
//! to its own row, thus its own cursors of the group queue stay
//! (`DEV-261`).

use umbra_core::{
    devset::{
        sync::{group_subject, Origin, AUTHOR_USER, ITEM_GROUP_REKEY, ITEM_GROUP_STATE},
        DeviceId,
    },
    group::state::Group,
    identity::backup::{BackupObject, BackupRow, KIND_FULL},
    store::{
        engine::Backend,
        record::{RowId, TableId},
        wrap::SecureElement,
    },
};
use umbra_crypto::{rand_core::CryptoRng, secret::Secret};
use umbra_wire::descriptor::FileDescriptor;
use zeroize::Zeroizing;

use super::{
    groups::{
        lost_seed_key, previous_seed_key, GROUP, GROUP_GRANTS, GROUP_MEMBER, GROUP_OWNERS,
        GROUP_PRESENCE,
    },
    own_delete::own_deletion,
    Client, CONVERSATION,
};
use crate::{ConversationId, Error};

/// The epoch-key records that a device that does not own the channels read
/// before the roster object that calls for them (`DEV-303`), under the
/// group and the epoch. The owner column names the group.
pub(super) const EPOCH_HELD: TableId = TableId(0x2A);
/// The epoch-key records that one group holds while each waits.
const EPOCH_HELD_MAX: usize = 8;
/// The re-key items of `DEV-301` that did not apply yet, under the subject
/// of the group and the hash of the item: the time of arrival in seconds,
/// the subject, then the item. The group
/// can come later on the chunk path, and the roster epoch before the
/// re-key on the sync channel.
pub(super) const REKEY_HELD: TableId = TableId(0x4E);
/// A held re-key item that applies in no week applies never.
const REKEY_HOLD_MAX: u64 = 7 * 86_400;
/// The most held re-key items. `REKEY_RATE` gives a group 28 of them in
/// `REKEY_HOLD_MAX`, thus the bound stops a fault alone.
const REKEY_HELD_MAX: usize = 1_024;

/// The key of a held re-key item: the subject and the hash of the item.
fn rekey_held_key(subject: &[u8; 32], item: &[u8]) -> Vec<u8> {
    [subject.as_slice(), &umbra_crypto::hash::sha3_256(&[item])].concat()
}

/// The synced records of a group that this device does not hold yet, by
/// their order of arrival: the subject of the group, the order, the
/// deadline or 0, whether the user wrote it, the source device, then the
/// record (`DEV-299`). A row of an earlier build holds the record after the
/// deadline.
pub(super) const GROUP_RECORDS_HELD: TableId = TableId(0x2B);
/// The most held records of groups. A group whose state never comes fills
/// no store. The value is that of the pairwise path (`DEV-294`).
const GROUP_HELD_MAX: usize = 1_024;
/// The longest time that a record of a group waits for its state, in
/// seconds.
const GROUP_HELD_AGE: u64 = 30 * 86_400;
/// The groups whose state waits to go to the other devices of the set, by
/// their conversation. A row stays until the descriptor went out, thus an
/// app that ends before the upload sends it at its next run.
const GROUP_STATE_DUE: TableId = TableId(0x2C);

/// The states of groups that this device fetches, under the subject of the
/// group: the time of arrival in seconds, the subject, then the descriptor.
/// The publisher sends each one once, thus a row stays until the state came
/// (`DEV-363`).
const GROUP_STATE_IN: TableId = TableId(0x5D);
/// The group states that wait for their fetch at one time.
const STATE_IN_MAX: usize = 256;
/// The wait after the first fetch of a group state that failed, in seconds.
const STATE_IN_WAIT: u64 = 30;
/// The times that the wait doubles, up to 32 minutes.
const STATE_IN_WAIT_STEPS: u32 = 6;

/// The fetch of one group state in this run.
#[derive(Default)]
pub(super) struct StateFetch {
    /// The hash of the item that names the state.
    item: [u8; 32],
    is_running: bool,
    /// The fetches that failed.
    ends: u32,
    /// The time of the next fetch, in seconds.
    again_at: u64,
}

/// The parts of a row of [`GROUP_STATE_IN`].
fn state_in_parts(plain: &[u8]) -> Option<(u64, [u8; 32], &[u8])> {
    let at = u64::from_be_bytes(plain.get(..8)?.try_into().ok()?);
    let subject = plain.get(8..40)?.try_into().ok()?;

    Some((at, subject, plain.get(40..)?))
}

/// The tables whose rows of one group go with its state. The owner column
/// of each row names the group. The queue jobs of a group that a creator
/// asked for stay with the creator, since a linked device writes no group
/// queue (`GRP-340`).
const OWNED_BY_GROUP: [TableId; 4] = [GROUP_MEMBER, GROUP_PRESENCE, GROUP_OWNERS, GROUP_GRANTS];

/// Reads the end of a held row: whether the user wrote the record, its
/// source device, and the record. A record starts with its version, which
/// is above 1, thus the first byte tells a row of an earlier build. Such a
/// row names no source, and the user wrote each record of a group
/// (`DEV-296`).
fn held_record(tail: &[u8]) -> Option<(bool, Option<DeviceId>, &[u8])> {
    match tail.split_first()? {
        (flag @ (0 | 1), rest) => {
            let (source, app) = rest.split_at_checked(16)?;
            Some((*flag == 1, Some(source.try_into().ok()?), app))
        }
        _ => Some((true, None, tail)),
    }
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// Marks a group whose state goes to the other devices of the set, when
    /// this device owns the channels and has peers (`DEV-298`).
    pub(super) fn group_state_due<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        if !self.owns_channels()? || self.sync_engine()?.is_none() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_STATE_DUE, &conversation.0);
        let mut batch = open.store.begin();
        batch.put(GROUP_STATE_DUE, row, None, &conversation.0, rng)?;

        Ok(batch.commit()?)
    }

    /// The next group whose state goes up, with the backup object of it. A
    /// group whose upload runs is not taken again.
    pub fn take_group_state(&mut self, now: u64) -> Option<(ConversationId, Zeroizing<Vec<u8>>)> {
        let due: Vec<ConversationId> = self
            .open_ref()
            .ok()?
            .store
            .list(GROUP_STATE_DUE, None)
            .ok()?
            .into_iter()
            .filter_map(|(_, plain)| Some(ConversationId(plain.as_slice().try_into().ok()?)))
            .collect();
        for conversation in due {
            if self.groups.state_out.contains(&conversation) {
                continue;
            }

            match self.group_state_object(conversation, now) {
                Ok(object) => {
                    self.groups.state_out.insert(conversation);
                    return Some((conversation, object));
                }
                // A group that left this device since sends nothing. Any
                // other fault keeps the mark for the next pump.
                Err(Error::NotFound) => {
                    let _ = self.end_group_state_due(conversation);
                }
                Err(_) => {}
            }
        }

        None
    }

    fn end_group_state_due(&mut self, conversation: ConversationId) -> Result<(), Error> {
        self.groups.state_out.remove(&conversation);
        let open = self.open_mut()?;
        let row = open.store.row_id(GROUP_STATE_DUE, &conversation.0);
        let mut batch = open.store.begin();
        batch.delete(GROUP_STATE_DUE, row);

        Ok(batch.commit()?)
    }

    /// The state of one group as a backup object: its row, its seeds, its
    /// name, and each row that it owns in [`OWNED_BY_GROUP`].
    pub(super) fn group_state_object(
        &self,
        conversation: ConversationId,
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let store = &self.open_ref()?.store;
        let group_row = Zeroizing::new(store.get(GROUP, &conversation.0)?.ok_or(Error::NotFound)?);
        let group_id: [u8; 32] = group_row
            .get(..32)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Integrity)?;
        let mut rows = vec![BackupRow::Put {
            table: GROUP,
            row: conversation.0,
            owner: None,
            plain: group_row,
        }];
        for key in [
            group_id.to_vec(),
            previous_seed_key(&group_id),
            lost_seed_key(&group_id),
        ] {
            let row = store.row_id(TableId::LOCAL_IDENTITY, &key);
            if let Some(plain) = store.get(TableId::LOCAL_IDENTITY, &row)? {
                rows.push(BackupRow::Put {
                    table: TableId::LOCAL_IDENTITY,
                    row,
                    owner: None,
                    plain: Zeroizing::new(plain),
                });
            }
        }
        let meta = store.row_id(CONVERSATION, &conversation.0);
        if let Some(plain) = store.get(CONVERSATION, &meta)? {
            rows.push(BackupRow::Put {
                table: CONVERSATION,
                row: meta,
                owner: None,
                plain: Zeroizing::new(plain),
            });
        }

        for table in OWNED_BY_GROUP {
            for (row, plain) in store.list(table, Some(&conversation.0))? {
                rows.push(BackupRow::Put {
                    table,
                    row,
                    owner: Some(conversation.0),
                    plain: Zeroizing::new(plain),
                });
            }
        }

        let object = BackupObject {
            kind: KIND_FULL,
            written_at: now,
            base_at: 0,
            rows,
        };

        Ok(object.encode()?)
    }

    /// The object of a group is on the chunk path: its descriptor goes to
    /// the other devices under the subject of the group.
    pub fn group_state_uploaded<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        descriptor: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let group_id = *self.group_of(conversation)?.group_id();
        let subject = group_subject(&self.open_ref()?.device_set_key, &group_id);
        self.publish_mutable(ITEM_GROUP_STATE, &subject, descriptor, rng)?;
        self.end_group_state_due(conversation)
    }

    /// A group whose upload failed goes again at the next pump: its row
    /// stays.
    pub fn group_state_failed(&mut self, conversation: ConversationId) {
        self.groups.state_out.remove(&conversation);
    }

    /// Takes the descriptor of the state of a group that the owner of the
    /// channels published. A device that holds the group takes nothing.
    pub(super) fn on_group_state_item<R: CryptoRng + ?Sized>(
        &mut self,
        subject: [u8; 32],
        value: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.owns_channels()? {
            return Ok(());
        }

        FileDescriptor::parse(value)?;

        // A later state of one group replaces the one that waits, and the
        // table holds `STATE_IN_MAX` groups at most. The oldest one goes
        // first.
        let now = crate::clock::unix_now();
        let store = &self.open_ref()?.store;
        let row = store.row_id(GROUP_STATE_IN, &subject);
        let is_full = store.get(GROUP_STATE_IN, &row)?.is_none()
            && store.count(GROUP_STATE_IN, None)? >= STATE_IN_MAX;
        let oldest = if is_full {
            store
                .list(GROUP_STATE_IN, None)?
                .into_iter()
                .min_by_key(|(_, plain)| state_in_parts(plain).map(|(at, _, _)| at))
                .map(|(row, _)| row)
        } else {
            None
        };

        let held = [now.to_be_bytes().as_slice(), &subject, value].concat();
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        if let Some(oldest) = oldest {
            batch.delete(GROUP_STATE_IN, oldest);
        }
        batch.put(GROUP_STATE_IN, row, None, &Zeroizing::new(held), rng)?;

        Ok(batch.commit()?)
    }

    /// The next group state to fetch at `now`: the subject of the group, the
    /// hash of the item that names the state, and the descriptor. The item
    /// stays in the store until [`Client::group_fetched`] took the state or
    /// its object is gone (`DEV-363`).
    pub fn take_group_fetch(
        &mut self,
        now: u64,
    ) -> Option<([u8; 32], [u8; 32], Box<FileDescriptor>)> {
        let held = self
            .open_ref()
            .ok()?
            .store
            .list(GROUP_STATE_IN, None)
            .ok()?;
        for (row, plain) in held {
            let plain = Zeroizing::new(plain);
            let parsed = state_in_parts(&plain).and_then(|(at, subject, value)| {
                let is_young = now.saturating_sub(at) <= GROUP_HELD_AGE;
                let descriptor = FileDescriptor::parse(value).ok()?;
                is_young.then_some((subject, umbra_crypto::hash::sha3_256(&[value]), descriptor))
            });
            let Some((subject, item, descriptor)) = parsed else {
                let _ = self.drop_group_item(row);
                continue;
            };

            let fetch = self.groups.state_in.entry(subject).or_default();
            if fetch.item != item {
                *fetch = StateFetch {
                    item,
                    ..StateFetch::default()
                };
            }
            if fetch.is_running || now < fetch.again_at {
                continue;
            }

            fetch.is_running = true;
            return Some((subject, item, Box::new(descriptor)));
        }

        None
    }

    /// Takes the state that the fetch of `item` brought. A fault of the
    /// store keeps the item, and the fetch goes again. Any other fault is
    /// one of the object, which no later fetch changes.
    pub fn group_fetched<R: CryptoRng + ?Sized>(
        &mut self,
        subject: &[u8; 32],
        item: &[u8; 32],
        plain: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        let taken = self.apply_group_state(subject, plain, rng);
        let waits = matches!(
            taken,
            Err(Error::Storage | Error::Closed | Error::Locked | Error::Busy)
        );
        self.group_fetch_ended(subject, item, !waits, now);

        taken
    }

    /// Ends the fetch of `item`. An item that is `done` leaves the store,
    /// and another one goes again after a wait that doubles. An item that a
    /// later one of its group replaced changes nothing.
    pub fn group_fetch_ended(&mut self, subject: &[u8; 32], item: &[u8; 32], done: bool, now: u64) {
        let Ok(open) = self.open_ref() else {
            return;
        };

        let row = open.store.row_id(GROUP_STATE_IN, subject);
        let held = open.store.get(GROUP_STATE_IN, &row).ok().flatten();
        let is_same = held.map(Zeroizing::new).is_some_and(|plain| {
            state_in_parts(&plain)
                .is_some_and(|(_, _, value)| umbra_crypto::hash::sha3_256(&[value]) == *item)
        });
        if !is_same {
            return;
        }

        if done && self.drop_group_item(row).is_ok() {
            self.groups.state_in.remove(subject);
            return;
        }

        let fetch = self.groups.state_in.entry(*subject).or_default();
        let wait = STATE_IN_WAIT << fetch.ends.min(STATE_IN_WAIT_STEPS);
        fetch.item = *item;
        fetch.is_running = false;
        fetch.ends = fetch.ends.saturating_add(1);
        fetch.again_at = now.saturating_add(wait);
    }

    fn drop_group_item(&mut self, row: RowId) -> Result<(), Error> {
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.delete(GROUP_STATE_IN, row);

        Ok(batch.commit()?)
    }

    /// Writes the state of a group that arrived (`DEV-299`). Each row must
    /// belong to the group that the subject names. A group that this device
    /// holds keeps its own row, with its own cursors (`DEV-261`). The state
    /// of a new admission replaces a row whose membership ended, or that
    /// names an earlier index of the member (`GRP-414`, `GRP-421`). The
    /// device that owns the channels joined the group again, and the row
    /// here opens nothing that the group sends now.
    pub fn apply_group_state<R: CryptoRng + ?Sized>(
        &mut self,
        subject: &[u8; 32],
        plain: &[u8],
        rng: &mut R,
    ) -> Result<ConversationId, Error> {
        let object = BackupObject::parse(plain)?;
        let group_id: [u8; 32] = object
            .rows
            .iter()
            .find_map(|row| match row {
                BackupRow::Put {
                    table,
                    plain,
                    owner: None,
                    ..
                } if *table == GROUP => plain.get(..32)?.try_into().ok(),
                _ => None,
            })
            .ok_or(Error::Malformed)?;
        let open = self.open_ref()?;
        if group_subject(&open.device_set_key, &group_id) != *subject {
            return Err(Error::Integrity);
        }

        let conversation = self.conversation_of_group(&group_id)?;
        let replaces = self.is_group(conversation)?;
        if replaces && !self.state_replaces(conversation, &group_id, &object)? {
            return Ok(conversation);
        }

        // The rows of the membership before leave with it. The read mark
        // and the name of the conversation are of this device, and they
        // stay.
        let stale = if replaces {
            self.forget_group_work(conversation);
            let store = &self.open_ref()?.store;
            let mut rows = self.membership_rows(conversation)?;
            for key in [previous_seed_key(&group_id), lost_seed_key(&group_id)] {
                rows.push((
                    TableId::LOCAL_IDENTITY,
                    store.row_id(TableId::LOCAL_IDENTITY, &key),
                ));
            }

            rows
        } else {
            Vec::new()
        };
        let store = &self.open_ref()?.store;
        let allowed = |table: TableId, row: &RowId, owner: Option<&RowId>| -> bool {
            if table == GROUP {
                return *row == conversation.0 && owner.is_none();
            }
            if table == TableId::LOCAL_IDENTITY {
                let seed = store.row_id(TableId::LOCAL_IDENTITY, &group_id);
                let previous = store.row_id(TableId::LOCAL_IDENTITY, &previous_seed_key(&group_id));
                let lost = store.row_id(TableId::LOCAL_IDENTITY, &lost_seed_key(&group_id));
                return (*row == seed || *row == previous || *row == lost) && owner.is_none();
            }
            if table == CONVERSATION {
                return *row == store.row_id(CONVERSATION, &conversation.0) && owner.is_none();
            }

            OWNED_BY_GROUP.contains(&table) && owner == Some(&conversation.0)
        };
        for row in &object.rows {
            match row {
                BackupRow::Put {
                    table, row, owner, ..
                } if allowed(*table, row, owner.as_ref()) => {}
                _ => return Err(Error::Integrity),
            }
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for (table, row) in stale {
            batch.delete(table, row);
        }
        for row in &object.rows {
            if let BackupRow::Put {
                table,
                row,
                owner,
                plain,
            } = row
            {
                if replaces && *table == CONVERSATION {
                    continue;
                }

                batch.put(*table, *row, *owner, plain, rng)?;
            }
        }

        batch.commit()?;
        self.events.push_back(super::Event::Conversations);
        self.replay_group_records(subject, conversation, rng)?;
        self.apply_held_items(subject, rng)?;

        // DEV-301: a re-key item that came before the group applies now.
        self.retry_rekey_items(crate::clock::unix_now().saturating_mul(1_000), rng)?;

        Ok(conversation)
    }

    /// Whether the state of a group that arrived takes the place of the row
    /// that this device holds. The state must hold a member of an open
    /// group. It replaces a row whose own index left the roster, and a row
    /// that names a lower index. An admin gives each admission and each
    /// re-key a higher index (`GRP-305`, `GRP-306`). Thus the state of an
    /// earlier admission that arrives late replaces nothing.
    fn state_replaces(
        &self,
        conversation: ConversationId,
        group_id: &[u8; 32],
        object: &BackupObject,
    ) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let find = |table: TableId, at: RowId| {
            object.rows.iter().find_map(|row| match row {
                BackupRow::Put {
                    table: held,
                    row,
                    plain,
                    ..
                } if *held == table && *row == at => Some(plain),
                _ => None,
            })
        };
        let seed_of = |key: &[u8]| -> Option<Secret<32>> {
            let plain = find(
                TableId::LOCAL_IDENTITY,
                store.row_id(TableId::LOCAL_IDENTITY, key),
            )?;
            super::secret_of(plain).ok()
        };
        let (Some(row), Some(seed)) = (find(GROUP, conversation.0), seed_of(group_id)) else {
            return Ok(false);
        };

        // The byte after the identifier is the state of the group at the
        // device that wrote the row, and 0 is an open group.
        let Some((&[0], stored)) = row.get(32..).and_then(|rest| rest.split_at_checked(1)) else {
            return Ok(false);
        };

        let previous = seed_of(&previous_seed_key(group_id));
        let Ok(incoming) = Group::restore_with_previous(stored, &seed, previous.as_ref()) else {
            return Ok(false);
        };
        if incoming.own_role().is_none() {
            return Ok(false);
        }

        let held = self.group_of(conversation)?;

        Ok(held.own_role().is_none() || incoming.own_index() > held.own_index())
    }

    /// Keeps a synced record of a group that this device does not hold.
    pub(super) fn hold_group_record<R: CryptoRng + ?Sized>(
        &mut self,
        origin: &Origin,
        source: &DeviceId,
        app: &[u8],
        expires_in: u32,
        now: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        if self.owns_channels()? {
            return Ok(());
        }

        let order = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
            });
        let open = self.open_mut()?;
        if open.store.count(GROUP_RECORDS_HELD, None)? >= GROUP_HELD_MAX {
            return Ok(());
        }

        // One record holds one row, thus a record that comes again takes
        // no second place.
        let digest = umbra_crypto::hash::sha3_256(&[origin.subject.as_slice(), app]);
        let row = open.store.row_id(GROUP_RECORDS_HELD, &digest);

        // DEV-244: a timed record waits with its deadline, thus the wait
        // does not lengthen its period.
        let at = if expires_in > 0 {
            umbra_core::devset::edits::Deadline::from_sync(now, expires_in).at
        } else {
            0
        };
        let value = Zeroizing::new(
            [
                origin.subject.as_slice(),
                &order.to_be_bytes(),
                &at.to_be_bytes(),
                &[u8::from(origin.author == AUTHOR_USER)],
                source,
                app,
            ]
            .concat(),
        );
        let mut batch = open.store.begin();
        batch.put(GROUP_RECORDS_HELD, row, None, &value, rng)?;

        Ok(batch.commit()?)
    }

    /// Applies the held records of each group that this device holds by
    /// now, at the start of a run. A fault of the store kept them in an
    /// earlier run.
    pub(super) fn replay_held_groups<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<(), Error> {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
            });
        let store = &self.open_ref()?.store;
        let mut subjects = std::collections::BTreeSet::new();
        let mut old = Vec::new();
        for row in store.row_ids(GROUP_RECORDS_HELD, None)? {
            // A row that does not open stops no other group.
            let Ok(Some(plain)) = store.get(GROUP_RECORDS_HELD, &row) else {
                continue;
            };

            // A record past `GROUP_HELD_AGE` goes, as on the pairwise path.
            let plain = Zeroizing::new(plain);
            let order = plain
                .get(32..40)
                .and_then(|bytes| bytes.try_into().ok())
                .map_or(0, u64::from_be_bytes);
            if now_ns.saturating_sub(order) / 1_000_000_000 > GROUP_HELD_AGE {
                old.push(row);
                continue;
            }

            if let Some(subject) = plain.get(..32).and_then(|bytes| bytes.try_into().ok()) {
                subjects.insert(subject);
            }
        }

        if !old.is_empty() {
            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            for row in old {
                batch.delete(GROUP_RECORDS_HELD, row);
            }

            batch.commit()?;
        }

        for subject in subjects {
            if let Some(conversation) = self.conversation_of_group_subject(&subject)? {
                self.replay_group_records(&subject, conversation, rng)?;
            }
        }

        Ok(())
    }

    /// Applies each held record of a group whose state arrived, in order. A
    /// deletion for the devices of the user goes last, as in a batch
    /// (`DEV-093`).
    fn replay_group_records<R: CryptoRng + ?Sized>(
        &mut self,
        subject: &[u8; 32],
        conversation: ConversationId,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut held: Vec<(u64, RowId, u64, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut deletions = Vec::new();
        let mut deletion_rows = Vec::new();
        for (row, plain) in self.open_ref()?.store.list(GROUP_RECORDS_HELD, None)? {
            let plain = Zeroizing::new(plain);
            if plain.get(..32) != Some(subject.as_slice()) {
                continue;
            }

            let order = u64::from_be_bytes(
                plain
                    .get(32..40)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Integrity)?,
            );
            let at = u64::from_be_bytes(
                plain
                    .get(40..48)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Integrity)?,
            );
            let (from_user, source, app) = plain
                .get(48..)
                .and_then(held_record)
                .ok_or(Error::Integrity)?;
            if let Some(deletion) = own_deletion(conversation, app, from_user, source) {
                deletions.push(deletion);
                deletion_rows.push(row);
                continue;
            }

            held.push((order, row, at, Zeroizing::new(app.to_vec())));
        }

        held.sort_by_key(|(order, _, _, _)| *order);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        for (_, row, at, app) in held {
            // A record that does not apply ends no replay, and a timed one
            // whose period ended goes (DEV-210). A fault of the store keeps
            // the record and each later one, in order, for the replay at
            // the start of the next run.
            let expires_in = u32::try_from(at.saturating_sub(now_ms / 1_000)).unwrap_or(u32::MAX);
            if at == 0 || expires_in > 0 {
                let applied = self
                    .apply_synced_group(conversation, &app, expires_in, now_ms, rng)
                    .and_then(|()| self.drop_deleted_group_record(conversation, &app, now_ms));
                if let Err(Error::Storage | Error::Closed | Error::Locked | Error::Busy) = applied {
                    return Ok(());
                }
            }

            let open = self.open_mut()?;
            let mut batch = open.store.begin();
            batch.delete(GROUP_RECORDS_HELD, row);
            batch.commit()?;
        }

        if deletions.is_empty() {
            return Ok(());
        }

        self.take_own_deletions(deletions, now_ms, rng)?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in deletion_rows {
            batch.delete(GROUP_RECORDS_HELD, row);
        }

        Ok(batch.commit()?)
    }

    /// Publishes the new seed of a group and its re-key object to the other
    /// devices of the set (`DEV-300`).
    pub(super) fn publish_group_rekey<R: CryptoRng + ?Sized>(
        &mut self,
        group_id: &[u8; 32],
        seed: &Secret<32>,
        object: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let subject = group_subject(&self.open_ref()?.device_set_key, group_id);
        let value = Zeroizing::new([seed.expose().as_slice(), object].concat());
        self.publish_mutable(ITEM_GROUP_REKEY, &subject, &value, rng)
    }

    /// Applies the re-key of the member that the owner of the channels made
    /// (`DEV-301`): the device moves its own row to the new index and the
    /// new seed.
    pub(super) fn on_group_rekey_item<R: CryptoRng + ?Sized>(
        &mut self,
        subject: [u8; 32],
        value: &[u8],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        self.take_rekey_item(subject, value, now_ms, now_ms / 1_000, rng)
            .map(|_| ())
    }

    /// Applies a re-key item that arrived at `since` seconds, or holds it
    /// under that time. The answer says whether the item waits.
    fn take_rekey_item<R: CryptoRng + ?Sized>(
        &mut self,
        subject: [u8; 32],
        value: &[u8],
        now_ms: u64,
        since: u64,
        rng: &mut R,
    ) -> Result<bool, Error> {
        if self.owns_channels()? {
            return Ok(false);
        }

        // DEV-301: a group that this device does not hold yet takes the
        // item when it comes.
        let Some(conversation) = self.conversation_of_group_subject(&subject)? else {
            self.hold_rekey_item(subject, value, since, rng)?;
            return Ok(true);
        };

        let seed = value
            .get(..32)
            .map(super::secret_of)
            .ok_or(Error::Malformed)?
            .map_err(|_| Error::Malformed)?;
        let object = value.get(32..).ok_or(Error::Malformed)?;
        let mut group = self.group_of(conversation)?;
        match group.adopt_rekey(object, &seed, now_ms / 1_000) {
            Ok(_) => {}
            // A re-key that this row holds already changes nothing.
            Err(umbra_core::Error::Stale) => return Ok(false),
            // A roster that does not reach the epoch before the re-key
            // takes the item after the next roster object.
            Err(_) => {
                self.hold_rekey_item(subject, value, since, rng)?;
                return Ok(true);
            }
        }

        self.store_rekeyed(conversation, &group, object, &seed, rng)?;

        // DEV-303: an epoch key of the new index that came on the group
        // queue before the seed waits, and it installs now.
        self.retry_epoch_keys(conversation, now_ms, rng)?;
        self.events.push_back(super::Event::Conversations);

        Ok(false)
    }

    /// The group whose subject is `subject`, on this device.
    fn conversation_of_group_subject(
        &self,
        subject: &[u8; 32],
    ) -> Result<Option<ConversationId>, Error> {
        for conversation in self.group_conversations()? {
            let Some(group) = self.readable_group(conversation)? else {
                continue;
            };
            let set_key = &self.open_ref()?.device_set_key;
            if group_subject(set_key, group.group_id()) == *subject {
                return Ok(Some(conversation));
            }
        }

        Ok(None)
    }
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// Holds a re-key item under the time of its first arrival, thus a
    /// retry that holds it again moves no clock of `REKEY_HOLD_MAX`. Each
    /// item has a row of its own: a second re-key extends the first one, and
    /// neither applies without it.
    fn hold_rekey_item<R: CryptoRng + ?Sized>(
        &mut self,
        subject: [u8; 32],
        value: &[u8],
        since: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open
            .store
            .row_id(REKEY_HELD, &rekey_held_key(&subject, value));
        if open
            .store
            .get(REKEY_HELD, &row)?
            .map(Zeroizing::new)
            .is_some()
            || open.store.count(REKEY_HELD, None)? >= REKEY_HELD_MAX
        {
            return Ok(());
        }

        let held = Zeroizing::new([since.to_be_bytes().as_slice(), &subject, value].concat());
        let mut batch = open.store.begin();
        batch.put(REKEY_HELD, row, None, &held, rng)?;

        Ok(batch.commit()?)
    }

    /// Applies each held re-key item again (`DEV-301`), after a roster
    /// object or a group state. An item that still does not apply waits
    /// again, and one older than `REKEY_HOLD_MAX` goes.
    pub(super) fn retry_rekey_items<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut held: Vec<(RowId, Zeroizing<Vec<u8>>)> = self
            .open_ref()?
            .store
            .list(REKEY_HELD, None)?
            .into_iter()
            .map(|(row, plain)| (row, Zeroizing::new(plain)))
            .collect();
        if held.is_empty() {
            return Ok(());
        }

        // The row starts with its time of arrival. An item that applies can
        // free one that arrived in the same second and came first here.
        held.sort_by(|(_, a), (_, b)| a.get(..8).cmp(&b.get(..8)));
        let passes = held.len();
        let mut done = Vec::new();
        for _ in 0..passes {
            let ended = self.try_rekey_items(&held, now_ms, rng)?;
            held.retain(|(row, _)| !ended.contains(row));
            let is_stuck = ended.is_empty() || held.is_empty();
            done.extend(ended);
            if is_stuck {
                break;
            }
        }
        if done.is_empty() {
            return Ok(());
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in done {
            batch.delete(REKEY_HELD, row);
        }

        Ok(batch.commit()?)
    }

    /// One pass over the held re-key items: the rows of each one that
    /// applied or that waits no more.
    fn try_rekey_items<R: CryptoRng + ?Sized>(
        &mut self,
        held: &[(RowId, Zeroizing<Vec<u8>>)],
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Vec<RowId>, Error> {
        let now = now_ms / 1_000;
        let mut done = Vec::new();
        for (row, plain) in held {
            let row = *row;
            let at = plain
                .get(..8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes);
            let subject = plain
                .get(8..40)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
            let (Some(at), Some(subject), Some(item)) = (at, subject, plain.get(40..)) else {
                done.push(row);
                continue;
            };
            if now.saturating_sub(at) > REKEY_HOLD_MAX {
                done.push(row);
                continue;
            }

            // An item that applied goes; one that waits again kept its row
            // and its time; a fault keeps the row for the next try, and it
            // stops no other item. An earlier build held an item under the
            // subject alone, and the item now waits in a row of its own.
            let store = &self.open_ref()?.store;
            let own_row = store.row_id(REKEY_HELD, &rekey_held_key(&subject, item));
            match self.take_rekey_item(subject, item, now_ms, at, rng) {
                Ok(false) => done.push(row),
                Ok(true) if row != own_row => done.push(row),
                _ => {}
            }
        }

        Ok(done)
    }

    /// Keeps an epoch-key record of the next epoch that did not install.
    /// Each record keeps a row of its own, thus a record of a rival rotator
    /// or a key supply for another member takes no place of the one that
    /// holds this device's slot (`DEV-303`, `GRP-273`). A group holds at
    /// most `EPOCH_HELD_MAX` of them.
    pub(super) fn hold_epoch_key<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        epoch: u32,
        start_slot: u32,
        body: &[u8],
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        if open.store.count(EPOCH_HELD, Some(&conversation.0))? >= EPOCH_HELD_MAX {
            return Ok(());
        }

        let digest = umbra_crypto::hash::sha3_256(&[body]);
        let key = [conversation.0.as_slice(), &epoch.to_be_bytes(), &digest].concat();
        let row = open.store.row_id(EPOCH_HELD, &key);
        let value = Zeroizing::new(
            [
                epoch.to_be_bytes().as_slice(),
                &start_slot.to_be_bytes(),
                body,
            ]
            .concat(),
        );
        let mut batch = open.store.begin();
        batch.put(EPOCH_HELD, row, Some(conversation.0), &value, rng)?;

        Ok(batch.commit()?)
    }

    /// Installs each held epoch-key record of a group that installs now,
    /// and drops each one below the current epoch.
    pub(super) fn retry_epoch_keys<R: CryptoRng + ?Sized>(
        &mut self,
        conversation: ConversationId,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut held: Vec<(RowId, u32, u32, Zeroizing<Vec<u8>>)> = Vec::new();
        for (row, plain) in self
            .open_ref()?
            .store
            .list(EPOCH_HELD, Some(&conversation.0))?
        {
            let plain = Zeroizing::new(plain);
            let epoch = u32::from_be_bytes(
                plain
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Integrity)?,
            );
            let start_slot = u32::from_be_bytes(
                plain
                    .get(4..8)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Integrity)?,
            );
            let body = Zeroizing::new(plain.get(8..).ok_or(Error::Integrity)?.to_vec());
            held.push((row, epoch, start_slot, body));
        }
        if held.is_empty() {
            return Ok(());
        }

        held.sort_by_key(|(_, epoch, _, _)| *epoch);
        let now = now_ms / 1_000;
        let mut group = self.group_of(conversation)?;
        let before = super::groups::Before::of(&group);
        let mut done = Vec::new();
        let mut outcomes = std::collections::VecDeque::new();
        let mut installed = false;
        for (row, epoch, start_slot, body) in held {
            // A record of the epoch that installed may be the rival of a
            // lower rotator, which takes the place of the one that
            // installed (GRP-273); an older one goes.
            if epoch < group.epoch() {
                done.push(row);
                continue;
            }

            if epoch == group.epoch() {
                if group
                    .install_epoch_key(epoch, start_slot, &body, now)
                    .is_ok()
                {
                    installed = true;
                }
                done.push(row);
                continue;
            }

            if group
                .install_epoch_key(epoch, start_slot, &body, now)
                .is_ok()
            {
                installed = true;
                done.push(row);
                outcomes.extend(group.retry_held(now));
            }
        }

        // The group that holds the key goes to the store before the rows
        // of the key go. A fault between the two keeps the rows, and the
        // next call installs them again.
        if installed {
            self.take_outcomes(conversation, group, outcomes, before, true, now_ms, rng)?;
        }

        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        for row in done {
            batch.delete(EPOCH_HELD, row);
        }

        Ok(batch.commit()?)
    }
}
