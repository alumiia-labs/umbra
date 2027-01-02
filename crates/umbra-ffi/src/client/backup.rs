//! The recovery code of Part 4 §4.7.1 and the encrypted backup of §4.7.2.
//!
//! The code is two independent CSPRNG outputs (`IDN-070`), and the store
//! keeps it beside the root seed. It leaves the core only as the digits of
//! §4.7.7, through a sink of the platform (`IMP-037`), and never as hex
//! (`IDN-041`).

use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use umbra_core::{
    attach::{
        segment::pad_handle_object,
        transfer::{ChunkCredential, Uploaded},
        BACKUP_OBJECT_MAX,
    },
    identity::{
        backup::{BackupObject, BackupRow, KIND_DELTA, KIND_FULL},
        recovery::{
            to_digits, BackupEntry, BackupRoot, BackupRootKey, DigitsType, EpochCredentials,
            RecoveryCode,
        },
        BACKUP_EARLY_INTERVAL, BACKUP_EARLY_WINDOW, BACKUP_FULL_INTERVAL, BACKUP_HISTORY_DAYS,
        BACKUP_INTERVAL, BACKUP_ROOT_ENTRIES,
    },
    session::dead::week_of,
    store::{
        engine::Backend,
        record::{RowId, RowKey, TableId},
        wrap::SecureElement,
    },
};
use umbra_crypto::{
    hash::sha3_256,
    hierarchy::RootIdentity,
    rand_core::CryptoRng,
    secret::Secret,
    stored::{Reader, Writer},
    zeroize::Zeroizing,
};

use super::{devices::RowWrite, Client};
use crate::{Error, Sink};

/// The row of the recovery code in the local identity table.
const RECOVERY_CODE_KEY: &[u8] = b"recovery-code";

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// The recovery code of this device. A store that holds none makes one
    /// now: a store of a build before the code, or a new one (`IDN-070`).
    pub fn recovery_code<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<RecoveryCode, Error> {
        let open = self.open_mut()?;
        let row = open
            .store
            .row_id(TableId::LOCAL_IDENTITY, RECOVERY_CODE_KEY);
        if let Some(bytes) = open.store.get(TableId::LOCAL_IDENTITY, &row)? {
            let bytes = Zeroizing::new(bytes);
            return Ok(RecoveryCode::from_bytes(&bytes)?);
        }

        // IDN-070: two independent outputs of the CSPRNG.
        let mut user = Secret::new([0u8; 16]);
        rng.fill_bytes(user.expose_mut());
        let mut social = Secret::new([0u8; 16]);
        rng.fill_bytes(social.expose_mut());
        let code = RecoveryCode::new(user, social);
        let mut batch = open.store.begin();
        batch.put(
            TableId::LOCAL_IDENTITY,
            row,
            None,
            code.bytes().expose(),
            rng,
        )?;
        batch.commit()?;

        Ok(code)
    }

    /// Writes the recovery code into `sink` as `RecoveryDigits` of type
    /// `0x0001`, 87 digits in groups of five (`IDN-149`).
    pub fn render_recovery_code<R: CryptoRng + ?Sized>(
        &mut self,
        sink: &mut dyn Sink,
        rng: &mut R,
    ) -> Result<(), Error> {
        let code = self.recovery_code(rng)?;
        let digits = to_digits(DigitsType::Code, code.bytes().expose())?;
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(digits.encode_utf16().collect());
        sink.put(&units);
        Ok(())
    }

    /// The writes that give this device a new recovery code and no state
    /// of a backup (`DEV-316`, `DEV-346`). Another party can hold the code
    /// before: the absent device of a take-over, or the party that a reset
    /// cuts off. The next backup is a full object under a root that it
    /// cannot derive. The shares of a split belong to the old code, thus
    /// the split ends with it (Part 4 §4.7.1).
    pub(super) fn new_recovery_code_writes<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<Vec<RowWrite>, Error> {
        let store = &self.open_ref()?.store;

        // IDN-070: two independent outputs of the CSPRNG.
        let mut code = Zeroizing::new(vec![0u8; 32]);
        let (user, social) = code.split_at_mut(16);
        rng.fill_bytes(user);
        rng.fill_bytes(social);
        let mut writes = vec![
            RowWrite::Put(
                TableId::LOCAL_IDENTITY,
                store.row_id(TableId::LOCAL_IDENTITY, RECOVERY_CODE_KEY),
                code,
            ),
            RowWrite::Delete(BACKUP_STATE, store.row_id(BACKUP_STATE, STATE_KEY)),
            RowWrite::Delete(BACKUP_STATE, store.row_id(BACKUP_STATE, ROOT_KEY_KEY)),
        ];
        for row in store.row_ids(BACKUP_INDEX, None)? {
            writes.push(RowWrite::Delete(BACKUP_INDEX, row));
        }
        for row in store.row_ids(super::social::SHARES_GIVEN, None)? {
            writes.push(RowWrite::Delete(super::social::SHARES_GIVEN, row));
        }

        Ok(writes)
    }
}

/// The hash of each row that the last backup object carried, by the table
/// and the surrogate identifier of the row: a delta holds the rows whose
/// hash moved and the rows that left (`IDN-179`).
const BACKUP_INDEX: TableId = TableId(0x1F);
/// The state of the backup of this device: the schedule and the entries of
/// the root with the credentials of their chunks. A backup carries neither.
const BACKUP_STATE: TableId = TableId(0x20);
const STATE_KEY: &[u8] = b"backup-state";
/// `BackupRootKey`, which the KDF of `IDN-177` gives once for the device.
const ROOT_KEY_KEY: &[u8] = b"backup-root-key";
const INDEX_VALUE_LEN: usize = 1 + 16 + 32;

/// The tables that a backup carries (`IDN-179`). Invitations, push
/// registrations, the dead-channel state, the files, and the state of the
/// backup itself stay on the device (`IDN-180`). The state of each file goes
/// as one that waits for a tap (`IDN-186`). A timed record stays, and the
/// timer of its conversation goes (`DEV-215`). The published entries go
/// with their rendezvous queues, thus a restored handle keeps its current
/// `r` (`IDN-108`); blocks and held handle keys go as the user set them.
/// The forward policy and the pet-avatar of each contact go too, thus a
/// restore and a link keep them (`DEV-324`, `DEV-328`). The messages come
/// first, because a row of a message follows its message (`IDN-202`).
const BACKED_UP: [TableId; 39] = [
    TableId::MESSAGE,
    super::files::FILE_STATE,
    TableId::TOMBSTONE,
    TableId::CONTACT,
    TableId::QUEUE,
    TableId::VERIFICATION,
    TableId::LOCAL_IDENTITY,
    super::OUTBOX,
    super::CONVERSATION,
    super::SETTINGS,
    super::RECEIPT,
    super::PENDING,
    super::REVISION,
    super::REACTION,
    super::groups::GROUP,
    super::groups::GROUP_QUEUE,
    super::groups::GROUP_JOIN,
    super::groups::GROUP_MEMBER,
    super::groups::GROUP_PRESENCE,
    super::groups::GROUP_OWNERS,
    super::groups::GROUP_GRANTS,
    super::timers::TIMERS,
    super::polls::POLLS,
    super::polls::VOTES,
    super::groups::MENTIONED,
    super::moderation::MODERATED,
    super::moderation::MOD_NOTES,
    super::group_changes::GROUP_SENDER,
    super::roster_notes::ROSTER_NOTES,
    super::key_changes::KEY_CHANGES,
    super::reset::RESET_NOTICES,
    super::social::SHARES_HELD,
    super::social::SHARES_GIVEN,
    super::discovery::PUBLISHED,
    super::discovery::RENDEZVOUS_STATE,
    super::block::BLOCKED,
    super::held_handles::HELD_HANDLES,
    super::forward::FORWARD_POLICY,
    super::pictures::PET_AVATARS,
];

/// The rows that belong to this device alone, for `stays`.
struct LocalRows {
    /// The sync channels of this device (`DEV-286`).
    device_peers: BTreeSet<RowId>,
    /// The settings of `local_setting_rows`.
    settings: BTreeSet<RowId>,
    /// The messages that the object carries.
    messages: BTreeSet<RowId>,
}

/// The bytes of an object before its rows.
const OBJECT_HEAD: usize = 1 + 1 + 8 + 8 + 4;

/// The bytes of a row in its object (Part 4 §4.7.2).
fn row_len(row: &BackupRow) -> usize {
    const HEAD: usize = 1 + 1 + 16;

    match row {
        BackupRow::Put { owner, plain, .. } => (HEAD + 1 + 4)
            .saturating_add(owner.map_or(0, |owner| owner.len()))
            .saturating_add(plain.len()),
        BackupRow::Delete { .. } => HEAD,
    }
}

/// The tables that a link snapshot carries beside [`BACKED_UP`]: the
/// roster of the set, its hash, and its parent (`DEV-286`).
const RESTORED: [TableId; 3] = [
    super::devices::DEVICE_ROSTER,
    super::roster_fork::ROSTER_HASHES,
    super::roster_fork::ROSTER_PARENT,
];

/// A backup object that is due: its bytes, which go up as a file of the
/// backup class, and what its upload commits.
pub struct BackupUpload {
    /// The encoded `BackupObject`.
    pub plain: Zeroizing<Vec<u8>>,
    /// What the upload commits.
    pub pending: PendingBackup,
}

/// A backup object that goes up, with the index that its upload commits.
pub struct PendingBackup {
    kind: u8,
    written_at: u64,
    index: Vec<(RowId, Option<Vec<u8>>)>,
}

impl PendingBackup {
    /// Whether the object is a full one.
    pub fn is_full(&self) -> bool {
        self.kind == KIND_FULL
    }
}

/// The write of the backup root of the week (`IDN-093`, `IDN-098`), and
/// the chunks that go after it (`IDN-099`).
pub struct RootWrite {
    /// `backup_handle_epoch`, the `chunk_id` of the root.
    pub handle: [u8; 32],
    /// `backup_write_cred`.
    pub cred: Secret<32>,
    /// The public half of `backup_read_cred`.
    pub read_pk: [u8; 32],
    /// The sealed and padded root.
    pub chunk: Vec<u8>,
    /// The chunks of each object that the new root names no more. They go
    /// after the root is written.
    pub erase: Vec<ChunkCredential>,
}

struct StoredEntry {
    kind: u8,
    /// The descriptor holds the file key of the object.
    descriptor: Zeroizing<Vec<u8>>,
    credentials: Vec<ChunkCredential>,
}

#[derive(Default)]
struct BackupState {
    next_full_at: u64,
    next_delta_at: u64,
    last_written_at: u64,
    entries: Vec<StoredEntry>,
    /// The time of the first backup write of this install, or zero for a
    /// state that an earlier version wrote.
    first_written_at: u64,
    /// Whether the relays do not hold the root of `entries` yet (`IDN-205`).
    is_root_due: bool,
    /// The chunks of each object that the root names no more. They go after
    /// the root is written (`IDN-099`).
    erase: Vec<ChunkCredential>,
}

fn write_credentials(writer: &mut Writer, credentials: &[ChunkCredential]) -> Result<(), Error> {
    writer.u32(u32::try_from(credentials.len()).map_err(|_| Error::Integrity)?);
    for credential in credentials {
        writer.bytes(&credential.chunk_id);
        writer.bytes(credential.cred.expose());
        writer.u8(u8::try_from(credential.relays.len()).map_err(|_| Error::Integrity)?);
        for relay in &credential.relays {
            writer.bytes(relay);
        }
    }

    Ok(())
}

fn read_credentials(reader: &mut Reader<'_>) -> Result<Vec<ChunkCredential>, Error> {
    let mut credentials = Vec::new();
    for _ in 0..reader.u32()? {
        let chunk_id = reader.array()?;
        let cred = super::secret_of(reader.take(32)?)?;
        let mut relays = Vec::new();
        for _ in 0..reader.u8()? {
            relays.push(reader.array()?);
        }

        credentials.push(ChunkCredential {
            chunk_id,
            cred,
            relays,
        });
    }

    Ok(credentials)
}

fn copy_credentials(credentials: &[ChunkCredential]) -> Result<Vec<ChunkCredential>, Error> {
    credentials
        .iter()
        .map(|credential| {
            Ok(ChunkCredential {
                chunk_id: credential.chunk_id,
                cred: super::secret_of(credential.cred.expose())?,
                relays: credential.relays.clone(),
            })
        })
        .collect()
}

impl BackupState {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut writer = Writer::new();
        writer.u64(self.next_full_at);
        writer.u64(self.next_delta_at);
        writer.u64(self.last_written_at);
        writer.u8(u8::try_from(self.entries.len()).map_err(|_| Error::Integrity)?);
        for entry in &self.entries {
            writer.u8(entry.kind);
            writer.var(&entry.descriptor)?;
            write_credentials(&mut writer, &entry.credentials)?;
        }

        writer.u64(self.first_written_at);
        writer.flag(self.is_root_due);
        write_credentials(&mut writer, &self.erase)?;

        Ok(writer.finish())
    }

    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let next_full_at = reader.u64()?;
        let next_delta_at = reader.u64()?;
        let last_written_at = reader.u64()?;
        let count = reader.u8()?;
        let mut entries = Vec::new();
        for _ in 0..count {
            let kind = reader.u8()?;
            let descriptor = Zeroizing::new(reader.var()?.to_vec());
            entries.push(StoredEntry {
                kind,
                descriptor,
                credentials: read_credentials(&mut reader)?,
            });
        }

        // A state of an earlier version ends after the entries, or after
        // the time of the first write.
        let first_written_at = if reader.end().is_ok() {
            0
        } else {
            reader.u64()?
        };
        let (is_root_due, erase) = if reader.end().is_ok() {
            (false, Vec::new())
        } else {
            (reader.flag()?, read_credentials(&mut reader)?)
        };
        reader.end()?;

        Ok(BackupState {
            next_full_at,
            next_delta_at,
            last_written_at,
            entries,
            first_written_at,
            is_root_due,
            erase,
        })
    }
}

/// The time of the next write of an interval: a uniform draw over one
/// interval, centered on it, thus the time follows no act of the user
/// (`IDN-048`, `IDN-081`).
fn next_write<R: CryptoRng + ?Sized>(now: u64, interval: u64, rng: &mut R) -> u64 {
    let mut draw = [0u8; 8];
    rng.fill_bytes(&mut draw);
    now.saturating_add(interval / 2)
        .saturating_add(u64::from_be_bytes(draw).checked_rem(interval).unwrap_or(0))
}

fn index_key(table: TableId, row: &RowId) -> Vec<u8> {
    [&[table.0][..], row].concat()
}

fn row_hash(table: TableId, row: &RowId, owner: Option<&RowId>, plain: &[u8]) -> [u8; 32] {
    let owner_part: &[u8] = owner.map_or(&[0u8][..], |owner| owner.as_slice());
    let flag = [u8::from(owner.is_some())];
    sha3_256(&[
        b"umbra/backup-index",
        &[table.0],
        row,
        &flag,
        owner_part,
        plain,
    ])
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    fn backup_state(&self) -> Result<Option<BackupState>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(BACKUP_STATE, STATE_KEY);
        match store.get(BACKUP_STATE, &row)? {
            Some(bytes) => Ok(Some(BackupState::parse(&Zeroizing::new(bytes))?)),
            None => Ok(None),
        }
    }

    /// The time of the last backup object that went up, or none.
    pub fn last_backup_at(&self) -> Result<Option<u64>, Error> {
        Ok(self
            .backup_state()?
            .map(|state| state.last_written_at)
            .filter(|at| *at != 0))
    }

    /// The four values of the weekly epoch `week` (§4.7.2). The KDF of
    /// `IDN-177` runs once, and the state of the backup keeps its result.
    pub fn backup_credentials<R: CryptoRng + ?Sized>(
        &mut self,
        week: u32,
        rng: &mut R,
    ) -> Result<EpochCredentials, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(BACKUP_STATE, ROOT_KEY_KEY);
        if let Some(bytes) = store.get(BACKUP_STATE, &row)? {
            let bytes = Zeroizing::new(bytes);
            let key = super::secret_of(&bytes)?;
            return Ok(BackupRootKey::from_secret(key).epoch(week));
        }

        let key = self.recovery_code(rng)?.backup_root_key()?;
        let open = self.open_mut()?;
        let mut batch = open.store.begin();
        batch.put(
            BACKUP_STATE,
            row,
            None,
            key.expose_for_store().expose(),
            rng,
        )?;
        batch.commit()?;

        Ok(key.epoch(week))
    }

    /// The rows of the settings that count something for this device
    /// alone (`IDN-180`): the correction of its clock, the absence of the
    /// owner as it saw it, and the counts of one contact, one record, or
    /// one entry. A setting row has a keyed identifier, thus the names
    /// come from the rows that they count for.
    fn local_setting_rows(&self) -> Result<BTreeSet<RowId>, Error> {
        let store = &self.open_ref()?.store;
        let mut rows = BTreeSet::new();
        for name in [
            super::DIRECTORY_CORRECTION_SETTING,
            super::takeover::OWNER_HEARD_SETTING,
        ] {
            rows.insert(store.row_id(super::SETTINGS, name));
        }

        let counted = [
            (TableId::CONTACT, super::dead::UNANSWERED_SETTING),
            (super::OUTBOX, super::quota::HELD_SETTING),
            (
                super::discovery::PUBLISHED,
                super::discovery::HELLO_COUNT_SETTING,
            ),
        ];
        for (table, prefix) in counted {
            for id in self.local_setting_ids(table)? {
                let name = [prefix, id.as_slice()].concat();
                rows.insert(store.row_id(super::SETTINGS, &name));
            }
        }

        Ok(rows)
    }

    /// The identifiers that name the counted settings of one table: the
    /// row of a contact or of a record, and the identifier of an entry.
    fn local_setting_ids(&self, table: TableId) -> Result<Vec<RowId>, Error> {
        if table != super::discovery::PUBLISHED {
            return Ok(self.open_ref()?.store.row_ids(table, None)?);
        }

        // An entry that does not parse fails no backup.
        Ok(self
            .published()
            .unwrap_or_default()
            .iter()
            .map(|entry| entry.id)
            .collect())
    }

    /// The message that a row of `table` belongs to, or none. A message
    /// belongs to itself.
    fn message_of(
        &self,
        table: TableId,
        row: &RowId,
        owner: Option<&RowId>,
        plain: &[u8],
    ) -> Result<Option<RowId>, Error> {
        if table == super::REACTION {
            let (Some(conversation), Some(reference)) = (owner, plain.get(16..32)) else {
                return Ok(None);
            };
            let natural = [conversation.as_slice(), reference].concat();
            let store = &self.open_ref()?.store;
            return Ok(Some(store.row_id(TableId::MESSAGE, &natural)));
        }
        if table == super::polls::VOTES {
            return Ok(plain.get(16..32).and_then(|poll| poll.try_into().ok()));
        }

        let is_of_message = [
            TableId::MESSAGE,
            super::OUTBOX,
            super::REVISION,
            super::files::FILE_STATE,
            super::polls::POLLS,
            super::groups::MENTIONED,
            super::moderation::MODERATED,
            super::group_changes::GROUP_SENDER,
        ]
        .contains(&table);
        Ok(is_of_message.then_some(*row))
    }

    /// Whether a row of a carried table stays on the device: a setting of
    /// this device alone (`IDN-180`), a message older than
    /// `BACKUP_HISTORY_DAYS` (`IDN-082`), or a row of a message that the
    /// object does not carry (`IDN-202`).
    fn stays(
        &self,
        table: TableId,
        row: &RowId,
        owner: Option<&RowId>,
        plain: &[u8],
        now: u64,
        local: &LocalRows,
    ) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let device_peers = &local.device_peers;

        // DEV-286: a sync channel belongs to this device alone.
        if device_peers.contains(row) || owner.is_some_and(|owner| device_peers.contains(owner)) {
            return Ok(true);
        }

        if table == super::SETTINGS {
            if local.settings.contains(row) {
                return Ok(true);
            }

            if super::notify::DEVICE_SETTINGS
                .iter()
                .any(|key| store.row_id(super::SETTINGS, key) == *row)
            {
                return Ok(true);
            }

            let local = [
                super::INGRESS_PINS_SETTING,
                super::AUTO_DOWNLOAD_SETTING,
                super::UNMETERED_ONLY_SETTING,
                super::devices::PENDING_PEER_SETTING,
                super::devices::SYNC_BUNDLE_SETTING,
                super::devices::LINK_FLOOR_SETTING,
                super::devices::DEVICE_INVITES_SETTING,
                RESTORE_STALE_SETTING,
            ];
            return Ok(local
                .iter()
                .any(|key| store.row_id(super::SETTINGS, key) == *row));
        }

        let Some(message) = self.message_of(table, row, owner, plain)? else {
            return Ok(false);
        };

        // DEV-215: a timed record enters no store but the local database,
        // and each row of it stays with it.
        if store.get(super::timers::DEADLINES, &message)?.is_some() {
            return Ok(true);
        }

        if table == TableId::MESSAGE {
            return Ok(super::info_of(plain).is_ok_and(|info| {
                let age_ms = now.saturating_mul(1_000).saturating_sub(info.clock_at_ms);
                age_ms > BACKUP_HISTORY_DAYS * 86_400 * 1_000
            }));
        }
        if local.messages.contains(&message) {
            return Ok(false);
        }

        // IDN-202: a moderation can come before its message, and the mark
        // then waits for that message (`GRP-082`).
        Ok(table != super::moderation::MODERATED
            || store.get(TableId::MESSAGE, &message)?.is_some())
    }

    /// Whether a backup and the snapshot of a link carry the list of the
    /// sync invitations at `now`, and whether they carry another setting.
    #[cfg(test)]
    pub(crate) fn backup_rows_for_test(&self, now: u64) -> (bool, bool) {
        let Ok(open) = self.open_ref() else {
            return (false, false);
        };

        let list = open
            .store
            .row_id(super::SETTINGS, super::devices::DEVICE_INVITES_SETTING);
        let rows = self
            .carried_rows(now, &[super::SETTINGS])
            .unwrap_or_default();
        let is_list = |row: &BackupRow| matches!(row, BackupRow::Put { row, .. } if *row == list);
        (
            rows.iter().any(is_list),
            rows.iter().any(|row| !is_list(row)),
        )
    }

    /// Each row of `tables` that a backup carries at `now`.
    fn carried_rows(&self, now: u64, tables: &[TableId]) -> Result<Vec<BackupRow>, Error> {
        let device_peers: BTreeSet<RowId> = self
            .device_peers()?
            .into_iter()
            .map(|conversation| conversation.0)
            .collect();
        let settings = if tables.contains(&super::SETTINGS) {
            self.local_setting_rows()?
        } else {
            BTreeSet::new()
        };
        let mut local = LocalRows {
            device_peers,
            settings,
            messages: BTreeSet::new(),
        };
        let mut current: Vec<BackupRow> = Vec::new();
        for &table in tables {
            let rows = self.open_ref()?.store.list_owned(table)?;
            for (row, owner, plain) in rows {
                let mut plain = Zeroizing::new(plain);
                if table == super::files::FILE_STATE {
                    super::files::carried_state(&mut plain);
                }
                if !self.stays(table, &row, owner.as_ref(), &plain, now, &local)? {
                    if table == TableId::MESSAGE {
                        local.messages.insert(row);
                    }
                    current.push(BackupRow::Put {
                        table,
                        row,
                        owner,
                        plain,
                    });
                }
            }
        }

        Ok(current)
    }

    /// Takes messages out of `rows`, each with its rows, until an object of
    /// them holds `limit` bytes at most (`IDN-203`). The oldest message of
    /// the conversation with the most bytes goes first, thus a party that
    /// floods one conversation takes no history of another one away.
    fn fit_rows(&self, rows: &mut Vec<BackupRow>, limit: usize) -> Result<(), Error> {
        let mut total = rows
            .iter()
            .fold(OBJECT_HEAD, |sum, row| sum.saturating_add(row_len(row)));
        if total <= limit {
            return Ok(());
        }

        // The bytes of each message with its rows, and the message of each
        // row, in the order of the rows.
        let mut message_bytes: BTreeMap<RowId, usize> = BTreeMap::new();
        let mut messages: Vec<Option<RowId>> = Vec::with_capacity(rows.len());
        let mut by_age: Vec<(u64, RowId, RowId)> = Vec::new();
        for put in rows.iter() {
            let BackupRow::Put {
                table,
                row,
                owner,
                plain,
            } = put
            else {
                messages.push(None);
                continue;
            };

            let message = self.message_of(*table, row, owner.as_ref(), plain)?;
            messages.push(message);
            if let Some(message) = message {
                let bytes = message_bytes.entry(message).or_default();
                *bytes = bytes.saturating_add(row_len(put));
            }
            if *table == TableId::MESSAGE {
                let at = super::info_of(plain).map_or(0, |info| info.clock_at_ms);
                by_age.push((at, *row, super::conversation_of(plain)?.0));
            }
        }

        // The oldest message of each conversation is at the end of its list.
        by_age.sort_unstable_by(|one, other| other.cmp(one));
        let mut conversations: BTreeMap<RowId, (usize, Vec<RowId>)> = BTreeMap::new();
        for (_, message, conversation) in by_age {
            let (bytes, listed) = conversations.entry(conversation).or_default();
            *bytes = bytes.saturating_add(message_bytes.get(&message).copied().unwrap_or(0));
            listed.push(message);
        }

        let mut largest: BinaryHeap<(usize, RowId)> = conversations
            .iter()
            .map(|(conversation, (bytes, _))| (*bytes, *conversation))
            .collect();
        let mut left: BTreeSet<RowId> = BTreeSet::new();
        while total > limit {
            let Some((bytes, conversation)) = largest.pop() else {
                break;
            };
            let Some(message) = conversations
                .get_mut(&conversation)
                .and_then(|(_, listed)| listed.pop())
            else {
                continue;
            };

            let freed = message_bytes.get(&message).copied().unwrap_or(0);
            total = total.saturating_sub(freed);
            left.insert(message);
            largest.push((bytes.saturating_sub(freed), conversation));
        }

        let mut messages = messages.into_iter();
        rows.retain(|_| {
            messages
                .next()
                .flatten()
                .is_none_or(|message| !left.contains(&message))
        });

        Ok(())
    }

    /// The snapshot of a link (Part 7 `DEV-004`): one full backup object,
    /// which touches neither the index nor the schedule of the backup, with
    /// the rows of the link. A record that waits to go stays here, since its
    /// sender is this device (`DEV-287`).
    pub fn link_snapshot(
        &self,
        now: u64,
        roster: &[u8],
        sync_bundle: &[u8],
        sync_floor: u64,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let tables: Vec<TableId> = BACKED_UP
            .into_iter()
            .filter(|table| *table != super::OUTBOX)
            .collect();
        let mut rows = self.carried_rows(now, &tables)?;

        // The recovery code opens each later backup, thus a device that the
        // user removes later must not hold it (§7.7). The device that owns
        // the channels writes the backups and keeps the code.
        let code = self
            .open_ref()?
            .store
            .row_id(TableId::LOCAL_IDENTITY, RECOVERY_CODE_KEY);
        rows.retain(|row| {
            !matches!(
                row,
                BackupRow::Put { table, row, .. }
                    if *table == TableId::LOCAL_IDENTITY && *row == code
            )
        });

        // IDN-189: a share that waits for its relay is a request row of
        // this device. The shares rebuild the social half of the recovery
        // secret, thus no device that the user can remove later holds one.
        rows.retain(|row| {
            !matches!(
                row,
                BackupRow::Put { table, plain, .. }
                    if *table == TableId::MESSAGE && super::social::is_share_row(plain)
            )
        });
        rows.extend(self.link_rows(roster, sync_bundle, sync_floor)?);
        let object = BackupObject {
            kind: KIND_FULL,
            written_at: now,
            base_at: 0,
            rows,
        };

        Ok(object.encode()?)
    }

    /// The backup object that is due at `now`, in the foreground only
    /// (`IDN-080`): a full object at `BACKUP_FULL_INTERVAL`, and a delta at
    /// `BACKUP_INTERVAL` between two full ones (`IDN-078`, `IDN-079`). A
    /// delta with no row goes too, thus the cadence shows no activity.
    pub fn backup_due(
        &mut self,
        now: u64,
        is_foreground: bool,
    ) -> Result<Option<BackupUpload>, Error> {
        if !is_foreground {
            return Ok(None);
        }

        self.backup_due_within(now, BACKUP_OBJECT_MAX)
    }

    /// The backup object that is due at `now`, with `limit` bytes at most.
    fn backup_due_within(&self, now: u64, limit: usize) -> Result<Option<BackupUpload>, Error> {
        let state = self.backup_state()?;
        let kind = match &state {
            None => KIND_FULL,
            Some(state) if now >= state.next_full_at => KIND_FULL,
            Some(state) if now < state.next_delta_at || state.entries.is_empty() => {
                return Ok(None)
            }
            // IDN-081: a root with no room for a delta takes a full object
            // at the time of the next delta, thus that write keeps the delay
            // of its own draw.
            Some(state) if state.entries.len() >= BACKUP_ROOT_ENTRIES => KIND_FULL,
            Some(_) => KIND_DELTA,
        };
        let base_at = state.map_or(0, |state| state.last_written_at);

        // IDN-204: the puts and the deletes of a delta can pass the limit
        // that the carried rows keep, and a full object holds no delete.
        let mut due = self.backup_object(kind, base_at, now, limit)?;
        if kind == KIND_DELTA && due.plain.len() > limit {
            due = self.backup_object(KIND_FULL, base_at, now, limit)?;
        }

        // No root can name this object, thus its upload would be for nothing.
        if due.plain.len() > limit {
            return Err(Error::TooLong);
        }

        Ok(Some(due))
    }

    /// One backup object of the rows at `now`. A delta follows the object
    /// of `base_at`.
    fn backup_object(
        &self,
        kind: u8,
        base_at: u64,
        now: u64,
        limit: usize,
    ) -> Result<BackupUpload, Error> {
        let mut current = self.carried_rows(now, &BACKED_UP)?;
        self.fit_rows(&mut current, limit)?;

        let store = &self.open_ref()?.store;
        let mut indexed: BTreeMap<RowId, Vec<u8>> = BTreeMap::new();
        for (key, value) in store.list(BACKUP_INDEX, None)? {
            indexed.insert(key, value);
        }

        let mut rows = Vec::new();
        let mut index = Vec::new();
        let mut kept: BTreeSet<RowId> = BTreeSet::new();
        for put in current {
            let BackupRow::Put {
                table,
                row,
                owner,
                plain,
            } = &put
            else {
                continue;
            };
            let (table, row) = (*table, *row);
            let hash = row_hash(table, &row, owner.as_ref(), plain);
            let key = store.row_id(BACKUP_INDEX, &index_key(table, &row));
            kept.insert(key);
            let value = [&[table.0][..], &row, &hash].concat();
            let is_same = indexed.get(&key).is_some_and(|held| *held == value);
            if kind == KIND_DELTA && is_same {
                continue;
            }

            if !is_same {
                index.push((key, Some(value)));
            }

            rows.push(put);
        }

        for (key, value) in &indexed {
            if kept.contains(key) {
                continue;
            }

            index.push((*key, None));
            if kind == KIND_DELTA && value.len() == INDEX_VALUE_LEN {
                let table = TableId(value.first().copied().ok_or(Error::Integrity)?);
                let row: RowId = value
                    .get(1..17)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(Error::Integrity)?;
                rows.push(BackupRow::Delete { table, row });
            }
        }

        let object = BackupObject {
            kind,
            written_at: now,
            base_at: if kind == KIND_DELTA { base_at } else { 0 },
            rows,
        };

        Ok(BackupUpload {
            plain: object.encode()?,
            pending: PendingBackup {
                kind,
                written_at: now,
                index,
            },
        })
    }

    /// The object of `pending` is at the relays: its index commits, the
    /// schedule moves, and the root of the week names it with the objects
    /// before it. A full object replaces each entry, and their chunks go
    /// after the new root (`IDN-097` to `IDN-099`). The root is due until
    /// [`Client::backup_root_written`] (`IDN-205`).
    pub fn backup_uploaded<R: CryptoRng + ?Sized>(
        &mut self,
        pending: PendingBackup,
        uploaded: &Uploaded,
        consensus_epoch: u64,
        rng: &mut R,
    ) -> Result<RootWrite, Error> {
        let held = self.backup_state()?;
        let is_first = held.is_none();
        let mut state = held.unwrap_or_default();
        let mut descriptor = Zeroizing::new(alloc_vec(uploaded.descriptor.len()));
        uploaded.descriptor.encode(&mut descriptor)?;
        let entry = StoredEntry {
            kind: pending.kind,
            descriptor,
            credentials: copy_credentials(&uploaded.credentials)?,
        };
        let now = pending.written_at;
        if pending.kind == KIND_FULL {
            for old in core::mem::take(&mut state.entries) {
                state.erase.extend(old.credentials);
            }

            state.next_full_at = next_write(now, BACKUP_FULL_INTERVAL, rng);
        }

        state.entries.push(entry);
        if is_first {
            state.first_written_at = now;
        }

        // IDN-185: a new install writes more often, on a clock that follows
        // the age of the install and no act of the user.
        let is_early = state.first_written_at != 0
            && now < state.first_written_at.saturating_add(BACKUP_EARLY_WINDOW);
        let interval = if is_early {
            BACKUP_EARLY_INTERVAL
        } else {
            BACKUP_INTERVAL
        };
        state.next_delta_at = next_write(now, interval, rng);
        state.last_written_at = now;
        state.is_root_due = true;

        let root = self.root_write(&state, consensus_epoch, rng)?;
        let encoded = state.encode()?;
        let open = self.open_mut()?;
        let state_row = open.store.row_id(BACKUP_STATE, STATE_KEY);
        let mut batch = open.store.begin();
        batch.put(BACKUP_STATE, state_row, None, &encoded, rng)?;
        for (key, value) in pending.index {
            match value {
                Some(value) => batch.put(BACKUP_INDEX, key, None, &value, rng)?,
                None => batch.delete(BACKUP_INDEX, key),
            }
        }

        batch.commit()?;

        Ok(root)
    }

    /// The write of the root of `state` in the week of `consensus_epoch`.
    fn root_write<R: CryptoRng + ?Sized>(
        &mut self,
        state: &BackupState,
        consensus_epoch: u64,
        rng: &mut R,
    ) -> Result<RootWrite, Error> {
        let credentials = self.backup_credentials(week_of(consensus_epoch), rng)?;
        let root = BackupRoot {
            entries: state
                .entries
                .iter()
                .map(|entry| BackupEntry {
                    kind: entry.kind,
                    descriptor: &entry.descriptor,
                })
                .collect(),
        };
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        let sealed = root.seal(&credentials, nonce)?;
        let chunk = pad_handle_object(&sealed)?;
        let read_pk = umbra_crypto::seal::public_of(&credentials.read);

        Ok(RootWrite {
            handle: credentials.handle,
            cred: super::secret_of(credentials.write.expose())?,
            read_pk,
            chunk,
            erase: copy_credentials(&state.erase)?,
        })
    }

    /// The write of a root that did not reach its relays, or none
    /// (`IDN-205`). A lock, a lost link, or a kill can end the write after
    /// the commit of its object.
    pub fn backup_root_due<R: CryptoRng + ?Sized>(
        &mut self,
        consensus_epoch: u64,
        rng: &mut R,
    ) -> Result<Option<RootWrite>, Error> {
        match self.backup_state()? {
            Some(state) if state.is_root_due => {
                Ok(Some(self.root_write(&state, consensus_epoch, rng)?))
            }
            _ => Ok(None),
        }
    }

    /// The root is at its relays, and the chunks of `erase` go (`IDN-099`).
    /// The erase rows come before the commit of the state, thus a kill
    /// between the two loses no credential.
    pub fn backup_root_written<R: CryptoRng + ?Sized>(
        &mut self,
        erase: &[ChunkCredential],
        rng: &mut R,
    ) -> Result<(), Error> {
        self.keep_abandoned(erase, rng)?;

        // A new recovery code takes the state of the old one away.
        let Some(mut state) = self.backup_state()? else {
            return Ok(());
        };

        state.is_root_due = false;
        state.erase.clear();
        let encoded = state.encode()?;
        let open = self.open_mut()?;
        let row = open.store.row_id(BACKUP_STATE, STATE_KEY);
        let mut batch = open.store.begin();
        batch.put(BACKUP_STATE, row, None, &encoded, rng)?;

        Ok(batch.commit()?)
    }
}

fn alloc_vec(len: usize) -> Vec<u8> {
    vec![0u8; len]
}

/// The setting that lists each contact of a restore whose channel waits
/// for its renewal. Each run marks them stale again, until the renewal of
/// each one ends (`IDN-183`).
pub(super) const RESTORE_STALE_SETTING: &[u8] = b"restore-stale";
/// The handle entries of a restore that did not look for their current key
/// yet (`IDN-109`), 16 bytes each.
const RESTORE_RESYNC_SETTING: &[u8] = b"restore-resync";

/// The rows of a restore: the full object and each delta after it, in the
/// order of the root (`IDN-182`), with the root seed that they hold.
pub struct RestoredBackup {
    seed: Secret<32>,
    rows: Vec<BackupRow>,
    contacts: Vec<[u8; 32]>,
}

impl RestoredBackup {
    /// Applies `objects` in order, and finds the root seed among the rows
    /// of the local identity table: the one row whose seed names that row
    /// under its own `K_store`. A backup with no such row recovered no
    /// identity (`IDN-155`), and the result is `NotFound`.
    pub fn assemble(objects: &[Zeroizing<Vec<u8>>]) -> Result<Self, Error> {
        let mut rows: BTreeMap<(u8, RowId), BackupRow> = BTreeMap::new();
        for (at, bytes) in objects.iter().enumerate() {
            let object = BackupObject::parse(bytes)?;

            // IDN-102: the full object first, and then each delta.
            if (at == 0) != (object.kind == KIND_FULL) {
                return Err(Error::Malformed);
            }

            for row in object.rows {
                match row {
                    BackupRow::Put { table, row: id, .. } => {
                        let key = (table.0, id);
                        rows.insert(key, row);
                    }
                    BackupRow::Delete { table, row: id } => {
                        rows.remove(&(table.0, id));
                    }
                }
            }
        }

        // The seed is the row whose identifier its own store key names.
        let seed_of = |plain: &[u8], row: &RowId| -> Option<Secret<32>> {
            let store_key = RootIdentity::new(super::secret_of(plain).ok()?).storage_key();
            let is_root =
                RowKey::derive(&store_key).row_id(TableId::LOCAL_IDENTITY, super::ROOT_KEY) == *row;
            is_root.then(|| super::secret_of(plain).ok()).flatten()
        };
        let seed = rows
            .values()
            .find_map(|row| match row {
                BackupRow::Put {
                    table, row, plain, ..
                } if *table == TableId::LOCAL_IDENTITY => seed_of(plain, row),
                _ => None,
            })
            .ok_or(Error::NotFound)?;
        let contacts = rows
            .values()
            .filter_map(|row| match row {
                BackupRow::Put { table, plain, .. } if *table == TableId::CONTACT => {
                    plain.get(..32).and_then(|id| id.try_into().ok())
                }
                _ => None,
            })
            .collect();

        Ok(RestoredBackup {
            seed,
            rows: rows.into_values().collect(),
            contacts,
        })
    }

    /// The root seed, for the store of the restored device.
    pub fn seed(&self) -> Secret<32> {
        let mut seed = Secret::zeroed();
        seed.expose_mut().copy_from_slice(self.seed.expose());
        seed
    }

    /// The count of the contacts that the backup holds.
    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }
}

impl<B: Backend, E: SecureElement> Client<B, E> {
    /// Writes each row of a restore into the store that
    /// [`Client::create_with_seed`] made under its seed, and lists each
    /// contact for the stale mark of its next run (`IDN-183`).
    pub fn apply_restore<R: CryptoRng + ?Sized>(
        &mut self,
        restored: &RestoredBackup,
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let listed = open.store.row_id(super::SETTINGS, RESTORE_STALE_SETTING);
        let holds = open
            .store
            .row_id(super::SETTINGS, super::own_delete::HOLDS_DELETIONS);
        // IDN-180: an object of an earlier build carries the push path of
        // its device, and this device takes none of it. The same holds for
        // each setting that decides what this device does on its network:
        // an object must not choose the ingress relays or the downloads.
        let local: Vec<RowId> = super::notify::DEVICE_SETTINGS
            .iter()
            .copied()
            .chain([
                super::INGRESS_PINS_SETTING,
                super::AUTO_DOWNLOAD_SETTING,
                super::UNMETERED_ONLY_SETTING,
                super::DIRECTORY_CORRECTION_SETTING,
                super::takeover::OWNER_HEARD_SETTING,
            ])
            .map(|key| open.store.row_id(super::SETTINGS, key))
            .collect();
        let mut batch = open.store.begin();
        for row in &restored.rows {
            if let BackupRow::Put {
                table,
                row,
                owner,
                plain,
            } = row
            {
                // An object writes the tables that a backup or a link
                // carries, and no other one. A row of another table would
                // set state that no backup holds, as the ownership of the
                // channels or a deadline.
                if !RESTORED.contains(table) && !BACKED_UP.contains(table) {
                    continue;
                }
                if *table == super::SETTINGS && local.contains(row) {
                    continue;
                }
                batch.put(*table, *row, *owner, plain, rng)?;
            }
        }

        batch.put(
            super::SETTINGS,
            listed,
            None,
            &restored.contacts.concat(),
            rng,
        )?;

        // DEV-117: the deletions of the other devices wait for the user.
        batch.put(super::SETTINGS, holds, None, &[1], rng)?;
        batch.commit()?;

        // IDN-109: each handle of the restore looks for its current key
        // once; a device that no restore made takes no newer version of
        // its handle in silence (DIS-138).
        self.mark_resync(rng)
    }

    /// Each handle entry that this device holds looks for its current key
    /// once, as after a restore (`IDN-109`).
    pub fn mark_resync<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let ids: Vec<u8> = self
            .published()?
            .iter()
            .filter(|entry| entry.kind == super::discovery::EntryKind::Handle)
            .flat_map(|entry| entry.id)
            .collect();
        let open = self.open_mut()?;
        let row = open.store.row_id(super::SETTINGS, RESTORE_RESYNC_SETTING);
        let mut batch = open.store.begin();
        batch.put(super::SETTINGS, row, None, &ids, rng)?;

        Ok(batch.commit()?)
    }

    /// Whether the handle entry `id` came from a restore and did not look
    /// for its current key yet (`IDN-109`).
    pub fn awaits_resync(&self, id: &[u8; 16]) -> Result<bool, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(super::SETTINGS, RESTORE_RESYNC_SETTING);
        Ok(store
            .get(super::SETTINGS, &row)?
            .is_some_and(|bytes| bytes.as_chunks::<16>().0.contains(id)))
    }

    /// The handle entry `id` looked for its current key.
    pub fn resync_done<R: CryptoRng + ?Sized>(
        &mut self,
        id: &[u8; 16],
        rng: &mut R,
    ) -> Result<(), Error> {
        let open = self.open_mut()?;
        let row = open.store.row_id(super::SETTINGS, RESTORE_RESYNC_SETTING);
        let Some(bytes) = open.store.get(super::SETTINGS, &row)? else {
            return Ok(());
        };

        let kept: Vec<u8> = bytes
            .as_chunks::<16>()
            .0
            .iter()
            .filter(|held| *held != id)
            .flatten()
            .copied()
            .collect();
        let mut batch = open.store.begin();
        if kept.is_empty() {
            batch.delete(super::SETTINGS, row);
        } else {
            batch.put(super::SETTINGS, row, None, &kept, rng)?;
        }

        Ok(batch.commit()?)
    }

    /// Each contact of a restore whose renewal did not end yet.
    pub fn restored_stale(&self) -> Result<Vec<[u8; 32]>, Error> {
        let store = &self.open_ref()?.store;
        let row = store.row_id(super::SETTINGS, RESTORE_STALE_SETTING);
        let Some(bytes) = store.get(super::SETTINGS, &row)? else {
            return Ok(Vec::new());
        };

        Ok(bytes.as_chunks::<32>().0.to_vec())
    }

    /// The renewal of a contact of a restore ended: its run marks it stale
    /// no more.
    pub fn restored_renewed<R: CryptoRng + ?Sized>(
        &mut self,
        contact: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut listed = self.restored_stale()?;
        if !listed.contains(contact) {
            return Ok(());
        }

        listed.retain(|held| held != contact);
        let open = self.open_mut()?;
        let row = open.store.row_id(super::SETTINGS, RESTORE_STALE_SETTING);
        let mut batch = open.store.begin();
        if listed.is_empty() {
            batch.delete(super::SETTINGS, row);
        } else {
            batch.put(super::SETTINGS, row, None, &listed.concat(), rng)?;
        }

        Ok(batch.commit()?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use umbra_core::{
        session::node::{ContactId, StateChange},
        store::{engine::MemoryBackend, wrap::Cost},
        Error as CoreError,
    };
    use umbra_crypto::{
        hmac::{digest::KeyInit, Hmac, Mac},
        rand_core::{TryCryptoRng, TryRng},
        sha2::Sha256,
    };
    use umbra_wire::{
        app::{AppKind, AppMessage},
        descriptor::{ChunkRef, FileDescriptor, Level},
    };

    use super::*;
    use crate::{ConversationId, MsgRef};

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

    struct Element;

    impl SecureElement for Element {
        fn keyed(&self, input: &[u8]) -> Result<[u8; 32], CoreError> {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&[1; 32]).map_err(|_| CoreError::Malformed)?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().into())
        }
    }

    type Device = Client<MemoryBackend, Element>;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;
    const EPOCH: u64 = 168 * 3_000;

    fn passphrase() -> Vec<u16> {
        "correct horse".encode_utf16().collect()
    }

    fn new_client(rng: &mut Rng) -> Device {
        Client::create(
            MemoryBackend::default(),
            Element,
            &passphrase(),
            Cost { m_kib: 64, t: 1 },
            NOW,
            rng,
        )
        .unwrap()
    }

    fn add_contact(client: &mut Device, id: u8, rng: &mut Rng) -> ConversationId {
        let change = StateChange::Contact {
            contact: ContactId([id; 32]),
            state: Zeroizing::new(vec![0x04, 2, 3]),
        };
        client
            .commit_network(&[change], &[], NOW * 1_000, rng)
            .unwrap();
        client.conversation_for(&[id; 32]).unwrap()
    }

    /// Text `number` of the contact `id`, which arrives at `at`, in seconds.
    fn arrive(client: &mut Device, id: u8, number: u16, len: usize, at: u64, rng: &mut Rng) {
        let mut msg_id = [id; 16];
        msg_id[..2].copy_from_slice(&number.to_be_bytes());
        let text = vec![b'a'; len];
        let record = AppMessage {
            kind: AppKind::Text,
            msg_id,
            sent_at: at * 1_000,
            body: &text,
        };
        let mut app = vec![0u8; record.len()];
        record.encode(&mut app).unwrap();
        client
            .commit_network(&[], &[(ContactId([id; 32]), app)], at * 1_000, rng)
            .unwrap();
    }

    fn put(
        client: &mut Device,
        table: TableId,
        row: RowId,
        owner: ConversationId,
        plain: &[u8],
        rng: &mut Rng,
    ) {
        let mut batch = client.open_mut().unwrap().store.begin();
        batch.put(table, row, Some(owner.0), plain, rng).unwrap();
        batch.commit().unwrap();
    }

    /// The rows that `plain` puts into `table`.
    fn puts(plain: &[u8], table: TableId) -> BTreeSet<RowId> {
        BackupObject::parse(plain)
            .unwrap()
            .rows
            .iter()
            .filter_map(|row| match row {
                BackupRow::Put {
                    table: held, row, ..
                } if *held == table => Some(*row),
                _ => None,
            })
            .collect()
    }

    fn rows_of(messages: &[MsgRef]) -> BTreeSet<RowId> {
        messages.iter().map(|message| message.0).collect()
    }

    fn uploaded(tag: u8) -> Uploaded {
        Uploaded {
            descriptor: FileDescriptor {
                level: Level::Data,
                file_key: Secret::new([tag; 32]),
                file_nonce: [2; 24],
                commit: [3; 32],
                digest: [4; 32],
                media_seconds: 0,
                padded_size: umbra_wire::descriptor::CHUNK_SIZE,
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
    fn a_row_of_a_message_that_the_backup_leaves_out_stays() {
        let mut rng = Rng(11);
        let mut client = new_client(&mut rng);
        let conversation = add_contact(&mut client, 9, &mut rng);
        arrive(&mut client, 9, 1, 10, NOW, &mut rng);
        arrive(&mut client, 9, 2, 10, NOW + 50 * DAY, &mut rng);
        let messages = client.messages(conversation).unwrap();
        let (old, new) = (messages[0], messages[1]);

        // The state row of a file holds its name and its preview.
        for message in [old, new] {
            for table in [
                super::super::files::FILE_STATE,
                super::super::groups::MENTIONED,
                super::super::moderation::MODERATED,
            ] {
                put(
                    &mut client,
                    table,
                    message.0,
                    conversation,
                    &[1; 40],
                    &mut rng,
                );
            }
            client
                .react(&message, "\u{1F44D}", (NOW + 50 * DAY) * 1_000, &mut rng)
                .unwrap();
        }

        // A removal that came before its message waits for it.
        let absent = [0x77; 16];
        put(
            &mut client,
            super::super::moderation::MODERATED,
            absent,
            conversation,
            &[1; 18],
            &mut rng,
        );

        // IDN-082, IDN-202: the old message is past the history of a backup,
        // and no row of it goes.
        let now = NOW + 51 * DAY;
        let upload = client.backup_due(now, true).unwrap().unwrap();
        assert!(!puts(&upload.plain, TableId::MESSAGE).contains(&old.0));
        assert!(puts(&upload.plain, TableId::MESSAGE).contains(&new.0));
        for table in [
            super::super::files::FILE_STATE,
            super::super::groups::MENTIONED,
        ] {
            assert_eq!(puts(&upload.plain, table), BTreeSet::from([new.0]));
        }
        assert_eq!(
            puts(&upload.plain, super::super::moderation::MODERATED),
            BTreeSet::from([new.0, absent])
        );
        assert_eq!(puts(&upload.plain, super::super::REACTION).len(), 1);
    }

    #[test]
    fn a_backup_above_its_limit_drops_the_oldest_messages_of_the_largest_conversation() {
        let mut rng = Rng(12);
        let mut client = new_client(&mut rng);
        let quiet = add_contact(&mut client, 8, &mut rng);
        let loud = add_contact(&mut client, 9, &mut rng);
        for number in 0..5 {
            arrive(&mut client, 8, number, 100, NOW, &mut rng);
        }
        for number in 0..40 {
            let at = NOW + 60 + u64::from(number);
            arrive(&mut client, 9, number, 1_000, at, &mut rng);
        }
        let now = NOW + 3_600;
        let whole = client.backup_due(now, true).unwrap().unwrap().plain.len();

        // The lengths of `row_len` are the lengths of the object.
        let rows = BackupObject::parse(&client.backup_due(now, true).unwrap().unwrap().plain)
            .unwrap()
            .rows;
        let counted = rows.iter().map(row_len).sum::<usize>() + OBJECT_HEAD;
        assert_eq!(counted, whole);

        // IDN-203: the messages of the quiet contact are older, and they
        // stay. The newest ones of the other contact stay with them.
        let limit = whole - 20_000;
        let upload = client.backup_due_within(now, limit).unwrap().unwrap();
        assert!(upload.pending.is_full());
        assert!(upload.plain.len() <= limit);
        let held = puts(&upload.plain, TableId::MESSAGE);
        assert!(held.is_superset(&rows_of(&client.messages(quiet).unwrap())));
        let loud_rows = client.messages(loud).unwrap();
        let kept = held.len() - 5;
        assert!((19..=21).contains(&kept));
        assert!(held.is_superset(&rows_of(&loud_rows[loud_rows.len() - kept..])));

        // The next delta does not bring the dropped messages back.
        client
            .backup_uploaded(upload.pending, &uploaded(1), EPOCH, &mut rng)
            .unwrap();
        let delta = client.backup_due_within(now + DAY, limit).unwrap().unwrap();
        assert!(!delta.pending.is_full());
        assert!(puts(&delta.plain, TableId::MESSAGE).is_empty());

        // No message can leave any more, and no object goes up.
        assert!(matches!(
            client.backup_due_within(now + DAY, 100),
            Err(Error::TooLong)
        ));
    }

    #[test]
    fn a_delta_above_the_limit_goes_as_a_full_object() {
        let mut rng = Rng(13);
        let mut client = new_client(&mut rng);
        add_contact(&mut client, 9, &mut rng);
        for number in 0..200 {
            arrive(&mut client, 9, number, 1, NOW, &mut rng);
        }
        let now = NOW + 60;
        let upload = client.backup_due(now, true).unwrap().unwrap();
        let limit = upload.plain.len();
        client
            .backup_uploaded(upload.pending, &uploaded(1), EPOCH, &mut rng)
            .unwrap();

        // IDN-204: as many new messages push the earlier ones out, and the
        // deletes take the delta above the limit.
        for number in 200..400 {
            arrive(&mut client, 9, number, 1, now + 60, &mut rng);
        }
        let upload = client.backup_due_within(now + DAY, limit).unwrap().unwrap();
        assert!(upload.pending.is_full());
        assert!(upload.plain.len() <= limit);
        assert_eq!(BackupObject::parse(&upload.plain).unwrap().base_at, 0);
    }

    #[test]
    fn a_root_stays_due_across_a_lock_until_its_relays_hold_it() {
        let mut rng = Rng(14);
        let mut client = new_client(&mut rng);
        let upload = client.backup_due(NOW, true).unwrap().unwrap();
        assert!(client.backup_root_due(EPOCH, &mut rng).unwrap().is_none());
        client
            .backup_uploaded(upload.pending, &uploaded(1), EPOCH, &mut rng)
            .unwrap();
        client.backup_root_written(&[], &mut rng).unwrap();
        assert!(client.backup_root_due(EPOCH, &mut rng).unwrap().is_none());

        // A full object replaces the first one, and its root does not go.
        let month = NOW + 46 * DAY;
        let upload = client.backup_due(month, true).unwrap().unwrap();
        assert!(upload.pending.is_full());
        let lost = client
            .backup_uploaded(upload.pending, &uploaded(2), EPOCH, &mut rng)
            .unwrap();
        client.lock();
        client.unlock(&passphrase(), month).unwrap();

        // IDN-205: the store still names the root, and the old object too.
        let root = client.backup_root_due(EPOCH, &mut rng).unwrap().unwrap();
        assert_eq!(root.handle, lost.handle);
        let erased = |root: &RootWrite| {
            root.erase
                .iter()
                .map(|credential| credential.chunk_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(erased(&root), [[1; 32]]);
        let credentials = client.backup_credentials(3_000, &mut rng).unwrap();
        let sealed = umbra_core::attach::segment::unpad_handle_object(&root.chunk).unwrap();
        let mut buf = Vec::new();
        let opened = BackupRoot::open(&credentials, sealed, &mut buf).unwrap();
        let descriptor = FileDescriptor::parse(opened.entries[0].descriptor).unwrap();
        assert_eq!(descriptor.refs[0].chunk_id, [2; 32]);

        // IDN-099: the old chunks go after the root, and a lock keeps them.
        assert!(client.take_erasure().is_none());
        client.backup_root_written(&root.erase, &mut rng).unwrap();
        assert!(client.backup_root_due(EPOCH, &mut rng).unwrap().is_none());
        assert_eq!(client.take_erasure().unwrap().chunk_id, [1; 32]);
        client.lock();
        client.unlock(&passphrase(), month + 1).unwrap();
        assert_eq!(client.take_erasure().unwrap().chunk_id, [1; 32]);
        client.audit().unwrap();
    }

    #[test]
    fn a_backup_state_of_an_earlier_version_still_opens() {
        let state = BackupState {
            next_full_at: 1,
            next_delta_at: 2,
            last_written_at: 3,
            entries: vec![StoredEntry {
                kind: KIND_FULL,
                descriptor: Zeroizing::new(vec![4; 20]),
                credentials: uploaded(6).credentials,
            }],
            first_written_at: 5,
            is_root_due: true,
            erase: uploaded(7).credentials,
        };
        let bytes = state.encode().unwrap();
        let now = BackupState::parse(&bytes).unwrap();
        assert!(now.is_root_due);
        assert_eq!(now.erase[0].chunk_id, [7; 32]);

        // The form before the root mark ends after the first write time.
        let mark_len = 1 + 4 + 32 + 32 + 1 + 2 * 32;
        let before = BackupState::parse(&bytes[..bytes.len() - mark_len]).unwrap();
        assert!(!before.is_root_due && before.erase.is_empty());
        assert_eq!(before.first_written_at, 5);
        assert_eq!(before.entries[0].credentials[0].chunk_id, [6; 32]);

        // The form before that ends after the entries.
        let first = BackupState::parse(&bytes[..bytes.len() - mark_len - 8]).unwrap();
        assert_eq!((first.first_written_at, first.next_delta_at), (0, 2));
    }
}
