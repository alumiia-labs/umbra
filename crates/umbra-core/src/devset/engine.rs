//! The sync engine of one device (Part 7 §7.5): it ties the machines of
//! [`super::sync`] into the path of a record through the device set. A
//! device publishes each record to each peer and retains it until the peer
//! acknowledges it. It takes the records of each peer, acknowledges the
//! point below which it needs no resend, and applies mutable state by the
//! last writer.
//!
//! The sending device is the durable log of the set (`DEV-013`). The
//! engine holds the counters and the references, and the local database
//! holds the bodies under their `msg_ref`.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use umbra_wire::app::{
    devset::{ControlType, DeviceSetBody},
    rich::RichRecord,
    AppKind, AppMessage, Channel, Class,
};

use umbra_crypto::stored;

use super::{
    sync::{
        bounded, AckBatch, CausalContext, InteractiveBucket, MutableItem, Origin, RetainedLog,
        SyncedRecord, Watermarks, ITEM_VOID, SCOPE_GROUP,
    },
    DeviceId, MAX_DEVICES, SYNC_AHEAD_MAX, SYNC_LAMPORT_LEAD,
};
use crate::Error;

/// What the engine holds for one peer device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Peer {
    log: RetainedLog,
    acks: AckBatch,
    bucket: InteractiveBucket,
    /// Each record of the peer at or below this counter needs no resend
    /// (`DEV-055`).
    contiguous: u64,
    /// The counters above `contiguous` that the device holds.
    ahead: BTreeSet<u64>,
    /// The counter below which the paced resend already went out.
    resent_to: u64,
    /// A resend is in progress (`DEV-076`).
    resending: bool,
}

/// A record that the engine published: the body of an `AppMessage` of kind
/// `0x20`, which goes to each peer on its sync channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The causal counter of the record.
    pub counter: u64,
    /// The body bytes.
    pub body: Vec<u8>,
}

/// What the engine made of an inbound sync body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// A conversation record to apply, with the remaining period of its
    /// timer.
    Record {
        /// The conversation and the author.
        origin: Origin,
        /// The causal counter of the source, which the retention of
        /// §7.5.2 names in a watermark (`DEV-015`).
        counter: u64,
        /// The `AppMessage` bytes of the peer.
        inner: Vec<u8>,
        /// The `expires_in` of the context, or zero.
        expires_in: u32,
    },
    /// An item of mutable state that wins, to apply.
    Mutable {
        /// The row of the mutable-state table.
        item: u8,
        /// The scope of the row.
        key: Vec<u8>,
        /// The new value.
        value: Vec<u8>,
        /// The Lamport counter of the write, which a relay keeps.
        lamport: u64,
        /// The device that wrote the value, which a relay keeps.
        writer: DeviceId,
    },
    /// An item of mutable state that loses to the value held (`DEV-270`).
    Superseded,
    /// A record that the device holds already (`DEV-025`).
    Duplicate,
    /// A record at or below the watermark of its source (`DEV-037`). The
    /// device acknowledges it, thus the peer stops the resend.
    Declined,
    /// The place of a record whose body the source holds no more
    /// (`DEV-069`). The device takes the counter and stores nothing, thus
    /// its acknowledgment point passes that counter.
    Void,
    /// A sync acknowledgment of the peer. A resend starts (`DEV-071`).
    Acknowledged,
    /// A control record that another module applies: a roster epoch, an
    /// ownership claim, or a catch-up descriptor.
    Control {
        /// The type.
        control_type: ControlType,
        /// The payload.
        payload: Vec<u8>,
    },
}

/// The winners of mutable items that an engine holds at most (`DEV-310`).
const MUTABLE_HELD: usize = 65_536;
/// The winners above `MUTABLE_HELD` before a trim.
const MUTABLE_SLACK: usize = 4_096;

/// The highest `lamport` that a count of writes can reach. A value above it
/// would leave a device no next one for its own writes.
const LAMPORT_MAX: u64 = u64::MAX / 2;

/// The sync state of one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEngine {
    own: DeviceId,
    lamport: u64,
    counter: u64,
    peers: BTreeMap<DeviceId, Peer>,
    watermarks: Watermarks,
    /// The Lamport counter and the writer of each mutable item held.
    mutable: BTreeMap<(u8, Vec<u8>), (u64, DeviceId)>,
    /// The delivery items of `mutable`, thus an insert under the bound of
    /// `DEV-310` reads no other item.
    deliveries: usize,
    /// The device that owns the channels of the set, when it is a peer of
    /// this device (`DEV-308`). The stored form holds none: the caller
    /// names it at each load ([`SyncEngine::set_owner`]).
    owner: Option<DeviceId>,
}

/// The class of a synced record of the conversation that `scope` names. The
/// scope gives the channel that carried the record (`DEV-292`, `DEV-296`),
/// and the body holds the rules of that channel. A kind that a pairwise
/// channel alone carries syncs for a pairwise conversation. The fields that
/// a group alone carries sync for a group.
fn class_of(inner: &[u8], scope: u8) -> Result<Class, Error> {
    let channel = if scope == SCOPE_GROUP {
        Channel::Group
    } else {
        Channel::Pairwise
    };
    let message = AppMessage::parse(inner, channel)?;

    // DEV-174: a wrapper takes the class of its inner kind.
    Ok(match message.kind.class() {
        Class::Inner => RichRecord::parse(message.body, channel)?.inner_kind.class(),
        class => class,
    })
}

impl SyncEngine {
    /// The engine of `own` with the other devices of the roster.
    pub fn new(own: DeviceId, peers: &[DeviceId]) -> Result<Self, Error> {
        if peers.len() >= MAX_DEVICES || peers.contains(&own) {
            return Err(Error::Malformed);
        }

        Ok(SyncEngine {
            own,
            lamport: 0,
            counter: 0,
            peers: peers.iter().map(|peer| (*peer, Peer::default())).collect(),
            watermarks: Watermarks::default(),
            mutable: BTreeMap::new(),
            deliveries: 0,
            owner: None,
        })
    }

    /// Names the peer that owns the channels of the set, or none on the
    /// device that owns them itself. The Lamport counter of this device
    /// then follows that peer with no bound (`DEV-275`).
    pub fn set_owner(&mut self, owner: Option<DeviceId>) {
        self.owner = owner;
    }

    /// The causal counter of this device.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// The Lamport counter of this device (`DEV-275`).
    pub fn lamport(&self) -> u64 {
        self.lamport
    }

    /// The snapshot of a link holds the state at `lamport` of the device
    /// that owns the channels, thus the first write of this device goes
    /// above it (`DEV-364`). A value that no count of writes reaches is a
    /// fault, and the first record of that device then seeds the counter.
    pub fn start_lamport_at(&mut self, lamport: u64) {
        if lamport <= LAMPORT_MAX {
            self.lamport = self.lamport.max(lamport);
        }
    }

    /// The watermarks, which a backup and an archive carry (`DEV-019`).
    pub fn watermarks(&self) -> &Watermarks {
        &self.watermarks
    }

    /// The watermarks, for a prune under §7.5.2 and for a `live` link.
    pub fn watermarks_mut(&mut self) -> &mut Watermarks {
        &mut self.watermarks
    }

    /// A device joined the roster (`DEV-009`).
    pub fn add_peer(&mut self, peer: DeviceId) -> Result<(), Error> {
        // A peer that the engine holds already counts once.
        if self.peers.contains_key(&peer) {
            return Ok(());
        }
        if self.peers.len().saturating_add(1) >= MAX_DEVICES || peer == self.own {
            return Err(Error::NoPath);
        }

        self.peers.entry(peer).or_default();
        Ok(())
    }

    /// Each record of `peer` at or below `counter` came by another path, as
    /// the snapshot of a link (`DEV-311`), thus the peer resends none of
    /// them and the next one names no hole.
    pub fn start_peer_at(&mut self, peer: &DeviceId, counter: u64) {
        if let Some(held) = self.peers.get_mut(peer) {
            if counter > held.contiguous {
                held.contiguous = counter;
                held.ahead.retain(|ahead| *ahead > counter);
                while held.ahead.remove(&held.contiguous.saturating_add(1)) {
                    held.contiguous = held.contiguous.saturating_add(1);
                }
            }
        }
    }

    /// A device left the roster. Its retained records leave with it.
    pub fn remove_peer(&mut self, peer: &DeviceId) {
        self.peers.remove(peer);
    }

    /// DEV-275: one more than the Lamport counter held. A counter at its
    /// last value is a fault of the engine, and no record goes: a counter
    /// that stays would order no later write.
    fn context(&mut self, expires_in: u32) -> Result<CausalContext, Error> {
        self.lamport = self.lamport.checked_add(1).ok_or(Error::Stale)?;
        let lamport = self.lamport;
        Ok(self.context_at(lamport, expires_in))
    }

    /// DEV-275: takes the Lamport counter of a counted record of a peer. A
    /// value more than `SYNC_LAMPORT_LEAD` above the own one is no count of
    /// the writes of a set, and the device rejects its record. One such
    /// value would else be the counter of each later write of each device,
    /// and no write would win over another.
    ///
    /// The bound is relative to this device. A device that was behind
    /// stays behind. Thus a value that the owner took in two steps can be
    /// more than one bound above such a device. Each record of the set
    /// reaches such a device through the owner (`DEV-308`), which applied
    /// the bound to each write that it took. Thus the device takes a record
    /// of the owner at any value, and its Lamport counter starts again from
    /// that value. Without that, the device would reject each record of the
    /// owner permanently.
    fn take_lamport(&self, source: &DeviceId, lamport: u64) -> Result<u64, Error> {
        // A value above the maximum comes from an owner with a fault.
        if lamport > LAMPORT_MAX {
            return Err(Error::Unverified);
        }

        let is_far = lamport.saturating_sub(self.lamport) > SYNC_LAMPORT_LEAD;
        if is_far && self.owner != Some(*source) {
            return Err(Error::Unverified);
        }

        Ok(self.lamport.max(lamport))
    }

    /// A context of the next counter under `lamport`, which a relay keeps
    /// from the item that it carries (`DEV-308`).
    fn context_at(&mut self, lamport: u64, expires_in: u32) -> CausalContext {
        self.counter = self.counter.saturating_add(1);

        let mut vector: Vec<(DeviceId, u64)> = self
            .peers
            .iter()
            .map(|(device, peer)| (*device, peer.contiguous))
            .collect();
        vector.push((self.own, self.counter));
        vector.sort_unstable();

        CausalContext {
            lamport,
            vector,
            expires_in,
        }
    }

    fn retain(&mut self, reference: [u8; 16], now: u64) {
        let counter = self.counter;
        for peer in self.peers.values_mut() {
            peer.log.sent(reference, counter, now);
        }
    }

    /// Publishes a conversation record to the device set. `inner` is the
    /// `AppMessage`, and `msg_ref` is its stored reference. A peer signal
    /// and an ephemeral record do not travel on a sync channel (`DEV-023`,
    /// `DEV-042`).
    pub fn publish(
        &mut self,
        inner: &[u8],
        origin: Origin,
        msg_ref: [u8; 16],
        expires_in: u32,
        now: u64,
    ) -> Result<Published, Error> {
        if matches!(
            class_of(inner, origin.scope)?,
            Class::PeerSignal | Class::Ephemeral
        ) {
            return Err(Error::Malformed);
        }

        let record = SyncedRecord {
            context: self.context(expires_in)?,
            origin,
            inner,
        };
        let mut body = alloc::vec![0u8; inner.len().saturating_add(256)];
        let used = record.encode(&mut body)?;
        body.truncate(used);

        self.retain(msg_ref, now);
        Ok(Published {
            counter: self.counter,
            body,
        })
    }

    /// Publishes one item of mutable state. `slot_ref` names the item in
    /// the local database, thus a resend carries the value that the device
    /// holds then.
    pub fn publish_mutable(
        &mut self,
        item: u8,
        key: &[u8],
        value: &[u8],
        slot_ref: [u8; 16],
        now: u64,
    ) -> Result<Published, Error> {
        let mutable = MutableItem {
            context: self.context(0)?,
            writer: self.own,
            item,
            key,
            value,
        };
        let mut body = alloc::vec![0u8; key.len().saturating_add(value.len()).saturating_add(256)];
        let used = mutable.encode(&mut body)?;
        body.truncate(used);

        self.put_mutable((item, key.to_vec()), (self.lamport, self.own));
        self.retain(slot_ref, now);
        Ok(Published {
            counter: self.counter,
            body,
        })
    }

    /// Publishes again an item of mutable state that a peer published, at
    /// the Lamport counter and under the writer of that write (`DEV-308`).
    /// The item takes a counter of this device, and it keeps the time and
    /// the writer of its write, thus it supersedes no later write of any
    /// device, and a tie breaks as at the writer.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one field of the write of the peer, and the item keeps each one"
    )]
    pub fn relay_mutable(
        &mut self,
        item: u8,
        key: &[u8],
        value: &[u8],
        lamport: u64,
        writer: DeviceId,
        slot_ref: [u8; 16],
        now: u64,
    ) -> Result<Published, Error> {
        let mutable = MutableItem {
            context: self.context_at(lamport, 0),
            writer,
            item,
            key,
            value,
        };
        let mut body = alloc::vec![0u8; key.len().saturating_add(value.len()).saturating_add(256)];
        let used = mutable.encode(&mut body)?;
        body.truncate(used);

        self.retain(slot_ref, now);
        Ok(Published {
            counter: self.counter,
            body,
        })
    }

    /// The body that goes in the place of the record at `counter` when its
    /// body is gone (`DEV-069`). A timed record whose period ended is such a
    /// record. The body is a `MutableItem` of item 0, which is no row of the
    /// table. It has no key and no value, and it goes under the counter of
    /// that record. It takes no new counter and no new Lamport value. A peer
    /// takes the counter and applies nothing. Thus its acknowledgment point
    /// passes the counter, and the resend of the later records ends.
    pub fn void(&self, counter: u64) -> Result<Vec<u8>, Error> {
        if counter == 0 || counter > self.counter {
            return Err(Error::Malformed);
        }

        let mut vector: Vec<(DeviceId, u64)> = self
            .peers
            .iter()
            .map(|(device, peer)| (*device, peer.contiguous))
            .collect();
        vector.push((self.own, counter));
        vector.sort_unstable();

        let void = MutableItem {
            context: CausalContext {
                lamport: self.lamport,
                vector,
                expires_in: 0,
            },
            writer: self.own,
            item: ITEM_VOID,
            key: &[],
            value: &[],
        };
        let mut body = alloc::vec![0u8; 256];
        let used = void.encode(&mut body)?;
        body.truncate(used);
        Ok(body)
    }

    /// Whether an interactive record to `peer` goes at once. With an empty
    /// bucket the record waits for the pacing clock, and the interface
    /// says so (`DEV-195`, `DEV-241`).
    pub fn interactive(&mut self, peer: &DeviceId, now: u64) -> bool {
        self.peers
            .get_mut(peer)
            .is_some_and(|state| state.bucket.take(now))
    }

    /// Takes the counter of a record of `source` into the acknowledgment
    /// state. Returns false for a counter that the device holds. The device
    /// refuses a counter above a hole while it holds `SYNC_AHEAD_MAX` of
    /// them. The source retains that record and sends it again, and the
    /// stored engine keeps its bound.
    fn take_counter(&mut self, source: &DeviceId, counter: u64, now: u64) -> Result<bool, Error> {
        let peer = self.peers.get_mut(source).ok_or(Error::Unverified)?;
        if counter <= peer.contiguous || peer.ahead.contains(&counter) {
            return Ok(false);
        }
        if counter != peer.contiguous.saturating_add(1) && peer.ahead.len() >= SYNC_AHEAD_MAX {
            return Err(Error::NoPath);
        }

        peer.ahead.insert(counter);
        while peer.ahead.remove(&peer.contiguous.saturating_add(1)) {
            peer.contiguous = peer.contiguous.saturating_add(1);
        }
        peer.acks.took(peer.contiguous, now);
        Ok(true)
    }

    /// Takes the body of an `AppMessage` of kind `0x20` that arrived on
    /// the sync channel of `source`. The caller rejects that kind on each
    /// other channel (`DEV-052`).
    pub fn receive(&mut self, source: &DeviceId, body: &[u8], now: u64) -> Result<Taken, Error> {
        // DEV-257: a device that is no peer, as one that the roster
        // revoked, gives nothing to this device.
        if !self.peers.contains_key(source) {
            return Err(Error::Unverified);
        }

        match DeviceSetBody::parse(body)? {
            DeviceSetBody::Record(_) => {
                let record = SyncedRecord::parse(body)?;
                let counter = record.context.counter_of(source).ok_or(Error::Malformed)?;
                if matches!(
                    class_of(record.inner, record.origin.scope)?,
                    Class::PeerSignal | Class::Ephemeral
                ) {
                    return Err(Error::Malformed);
                }

                let lamport = self.take_lamport(source, record.context.lamport)?;
                // A record below the watermark is one that the device
                // pruned or declined. It needs no resend.
                let declined = !self.watermarks.accepts(source, counter);
                if !self.take_counter(source, counter, now)? {
                    return Ok(Taken::Duplicate);
                }

                self.lamport = lamport;
                if declined {
                    return Ok(Taken::Declined);
                }

                Ok(Taken::Record {
                    origin: record.origin,
                    counter,
                    inner: record.inner.to_vec(),
                    expires_in: record.context.expires_in,
                })
            }

            DeviceSetBody::MutableState(_) => {
                let item = MutableItem::parse(body)?;
                let counter = item.context.counter_of(source).ok_or(Error::Malformed)?;
                // DEV-270, DEV-308: a device writes under its own id, and only
                // the owner relays the write of another. Else a peer could
                // write under a lower id and win each tie.
                if item.writer != *source && self.owner != Some(*source) {
                    return Err(Error::Unverified);
                }

                let lamport = self.take_lamport(source, item.context.lamport)?;
                if !self.take_counter(source, counter, now)? {
                    return Ok(Taken::Duplicate);
                }

                self.lamport = lamport;
                // DEV-069: the place of a record that the source holds no
                // more. The device takes the counter, and no item applies.
                if item.item == ITEM_VOID {
                    return Ok(Taken::Void);
                }

                let slot = (item.item, item.key.to_vec());
                let offered = (item.context.lamport, item.writer);
                // DEV-270: the higher Lamport counter, then the lower writer.
                // A relay keeps both (DEV-308), thus one write holds one
                // pair, and each device ends on one value.
                let wins = self.mutable.get(&slot).is_none_or(|(lamport, writer)| {
                    offered.0 > *lamport || (offered.0 == *lamport && offered.1 < *writer)
                });
                if !wins {
                    return Ok(Taken::Superseded);
                }

                self.put_mutable(slot, offered);
                Ok(Taken::Mutable {
                    item: item.item,
                    key: item.key.to_vec(),
                    value: item.value.to_vec(),
                    lamport: item.context.lamport,
                    writer: item.writer,
                })
            }

            control @ DeviceSetBody::Control { .. } => {
                if let Some(counter) = control.sync_ack() {
                    let peer = self.peers.get_mut(source).ok_or(Error::Unverified)?;
                    // A peer cannot acknowledge a record that no one sent.
                    if counter > self.counter {
                        return Err(Error::Unverified);
                    }

                    peer.log.acknowledged(counter);
                    peer.resent_to = peer.log.acked();
                    peer.resending = peer.log.to_resend().next().is_some();
                    return Ok(Taken::Acknowledged);
                }

                let DeviceSetBody::Control {
                    control_type,
                    payload,
                } = control
                else {
                    return Err(Error::Malformed);
                };
                Ok(Taken::Control {
                    control_type,
                    payload: payload.to_vec(),
                })
            }
        }
    }

    /// The sync acknowledgments that are due at `now`, as the body of an
    /// `AppMessage` of kind `0x20` for each peer. The engine does not
    /// retain them and does not count them (`DEV-062`, `DEV-063`).
    pub fn acknowledgments(&mut self, now: u64) -> Result<Vec<(DeviceId, Vec<u8>)>, Error> {
        let mut out = Vec::new();
        for (device, peer) in &mut self.peers {
            let Some(counter) = peer.acks.due(now) else {
                continue;
            };

            let payload = counter.to_be_bytes();
            let body = DeviceSetBody::Control {
                control_type: ControlType::SyncAck,
                payload: &payload,
            };
            let mut bytes = [0u8; 11];
            let used = body.encode(&mut bytes)?;
            out.push((*device, bytes.get(..used).ok_or(Error::Malformed)?.to_vec()));
            peer.acks.sent();
        }

        Ok(out)
    }

    /// The sync channel of `peer` has a new queue, thus each retained
    /// record goes again (`DEV-072`).
    pub fn new_queue(&mut self, peer: &DeviceId) {
        if let Some(state) = self.peers.get_mut(peer) {
            state.resent_to = state.log.acked();
            state.resending = state.log.to_resend().next().is_some();
        }
    }

    /// The reference and the counter of the next record to resend to
    /// `peer`. The caller sends one at each send opportunity of the
    /// channel, and never a burst (`DEV-073`, `DEV-074`).
    pub fn next_resend(&mut self, peer: &DeviceId) -> Option<([u8; 16], u64)> {
        let state = self.peers.get_mut(peer)?;
        if !state.resending {
            return None;
        }

        let floor = state.resent_to;
        let next = state
            .log
            .to_resend()
            .find(|retained| retained.counter > floor)
            .map(|retained| (retained.msg_ref, retained.counter));

        match next {
            Some((_, counter)) => state.resent_to = counter,
            None => state.resending = false,
        }

        next
    }

    /// Whether a resend is in progress, thus the interface shows that the
    /// history still arrives (`DEV-076`).
    pub fn resending(&self) -> bool {
        self.peers.values().any(|peer| peer.resending)
    }

    /// Whether `peer` lags enough for a catch-up object (`DEV-236`).
    pub fn needs_catch_up(&self, peer: &DeviceId) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|state| state.log.needs_catch_up(self.counter))
    }

    /// The first counter range of `source` that the device does not hold
    /// while it holds a later one. After `SYNC_MAX_AGE` with no resend the
    /// interface shows that range as a history gap (`DEV-077`).
    pub fn missing(&self, source: &DeviceId) -> Option<(u64, u64)> {
        let state = self.peers.get(source)?;
        let first_held = *state.ahead.first()?;
        Some((
            state.contiguous.saturating_add(1),
            first_held.saturating_sub(1),
        ))
    }

    /// Drops each retained record past `SYNC_MAX_AGE` (`DEV-075`).
    pub fn expire(&mut self, now: u64) {
        for peer in self.peers.values_mut() {
            peer.log.expire(now);
        }
    }

    /// The counter at or below which `peer` acknowledged each record.
    pub fn acked_of(&self, peer: &DeviceId) -> Option<u64> {
        self.peers.get(peer).map(|state| state.log.acked())
    }

    /// Each counter that `peer` did not acknowledge and that the log
    /// retains, in order: the records of a catch-up object (`DEV-236`).
    pub fn retained_counters(&self, peer: &DeviceId) -> Vec<u64> {
        self.peers
            .get(peer)
            .map(|state| state.log.to_resend().map(|held| held.counter).collect())
            .unwrap_or_default()
    }

    /// The lowest counter that the log of a peer still retains, or the
    /// next counter when no log retains one: each stored body below it
    /// waits for no resend.
    pub fn retained_floor(&self) -> u64 {
        self.peers
            .values()
            .filter_map(|peer| peer.log.oldest())
            .min()
            .unwrap_or_else(|| self.counter.saturating_add(1))
    }

    /// Forgets the winners of the oldest delivery items once the engine
    /// holds more than `MUTABLE_HELD` of them (`DEV-310`): an item of each
    /// message would grow the engine with each message, and the stored
    /// engine past its bound would open no more. A delivery item converges
    /// forward, thus a late write that wins again changes no device; an
    /// item of another table keeps its winner. The drop takes
    /// `MUTABLE_SLACK` at once, thus its cost spreads over the inserts.
    fn trim_mutable(&mut self) {
        if self.deliveries <= MUTABLE_HELD.saturating_add(MUTABLE_SLACK) {
            return;
        }

        // Exactly the excess leaves, the lowest Lamport counter first and the
        // key on a tie. A cut at a Lamport value alone keeps each item at
        // that value, and many equal values would keep the engine above the
        // bound and trim at each insert.
        let mut oldest: Vec<(u64, &(u8, Vec<u8>))> = self
            .mutable
            .iter()
            .filter(|(key, _)| key.0 == super::sync::ITEM_DELIVERY)
            .map(|(key, (lamport, _))| (*lamport, key))
            .collect();
        let held = oldest.len();
        let excess = held.saturating_sub(MUTABLE_HELD);
        if excess == 0 {
            return;
        }
        oldest.select_nth_unstable(excess);
        let gone: Vec<(u8, Vec<u8>)> = oldest
            .iter()
            .take(excess)
            .map(|(_, key)| (*key).clone())
            .collect();

        for key in &gone {
            self.mutable.remove(key);
        }
        self.deliveries = held.saturating_sub(gone.len());
    }

    /// Holds the winner of one item, and trims the delivery items
    /// (`DEV-310`).
    fn put_mutable(&mut self, slot: (u8, Vec<u8>), winner: (u64, DeviceId)) {
        let is_delivery = slot.0 == super::sync::ITEM_DELIVERY;
        if self.mutable.insert(slot, winner).is_none() && is_delivery {
            self.deliveries = self.deliveries.saturating_add(1);
        }

        self.trim_mutable();
    }

    /// Whether the engine holds a write of the item `item` under `key`.
    pub fn holds_mutable(&self, item: u8, key: &[u8]) -> bool {
        self.mutable.contains_key(&(item, key.to_vec()))
    }

    /// The peers of the engine.
    pub fn peers(&self) -> impl Iterator<Item = &DeviceId> {
        self.peers.keys()
    }

    /// The counter at or below which each peer acknowledged each record,
    /// thus no record there waits for a resend.
    pub fn acked_by_all(&self) -> u64 {
        self.peers
            .values()
            .map(|peer| peer.log.acked())
            .min()
            .unwrap_or(self.counter)
    }

    /// The stored form of the engine, which the device keeps across runs
    /// (`DEV-013`). The token bucket starts full at a restore.
    pub fn export(&self) -> Result<Vec<u8>, Error> {
        let mut w = stored::Writer::new();
        w.u8(0x01);
        w.bytes(&self.own);
        w.u64(self.lamport);
        w.u64(self.counter);

        w.u8(u8::try_from(self.peers.len()).map_err(|_| Error::Malformed)?);
        for (device, peer) in &self.peers {
            w.bytes(device);
            peer.log.export(&mut w);
            peer.acks.export(&mut w);
            w.u64(peer.contiguous);
            w.u32(u32::try_from(peer.ahead.len()).map_err(|_| Error::Malformed)?);
            for counter in &peer.ahead {
                w.u64(*counter);
            }
            w.u64(peer.resent_to);
            w.u8(u8::from(peer.resending));
        }

        self.watermarks.export(&mut w);

        w.u32(u32::try_from(self.mutable.len()).map_err(|_| Error::Malformed)?);
        for ((item, key), (lamport, writer)) in &self.mutable {
            w.u8(*item);
            w.var(key)?;
            w.u64(*lamport);
            w.bytes(writer);
        }

        Ok(w.finish().to_vec())
    }

    /// An engine from its stored form.
    pub fn restore(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = stored::Reader::new(bytes);
        if r.u8()? != 0x01 {
            return Err(Error::Malformed);
        }

        let own: DeviceId = r.array()?;
        let lamport = r.u64()?;
        let counter = r.u64()?;
        let count = usize::from(r.u8()?);
        if count >= MAX_DEVICES {
            return Err(Error::Malformed);
        }

        let mut peers = BTreeMap::new();
        for _ in 0..count {
            let device: DeviceId = r.array()?;
            let log = RetainedLog::restore(&mut r)?;
            let acks = AckBatch::restore(&mut r)?;
            let contiguous = r.u64()?;
            let mut ahead = BTreeSet::new();
            for _ in 0..bounded(r.u32()?)? {
                ahead.insert(r.u64()?);
            }
            let resent_to = r.u64()?;
            let resending = r.u8()? == 1;
            peers.insert(
                device,
                Peer {
                    log,
                    acks,
                    bucket: InteractiveBucket::default(),
                    contiguous,
                    ahead,
                    resent_to,
                    resending,
                },
            );
        }

        let watermarks = Watermarks::restore(&mut r)?;

        let mut mutable = BTreeMap::new();
        for _ in 0..bounded(r.u32()?)? {
            let item = r.u8()?;
            let key = r.var()?.to_vec();
            let lamport = r.u64()?;
            let writer: DeviceId = r.array()?;
            mutable.insert((item, key), (lamport, writer));
        }
        r.end()?;

        let deliveries = mutable
            .keys()
            .filter(|(item, _)| *item == super::sync::ITEM_DELIVERY)
            .count();

        Ok(SyncEngine {
            own,
            lamport,
            counter,
            peers,
            watermarks,
            mutable,
            deliveries,
            owner: None,
        })
    }
}

/// Whether a sync channel carries an application kind, for a caller that
/// holds the parsed message.
pub fn carried_on_sync(kind: AppKind) -> bool {
    !matches!(kind.class(), Class::PeerSignal | Class::Ephemeral)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::devset::{SYNC_ACK_BATCH, SYNC_ACK_MAX_DELAY, SYNC_CATCHUP_LAG, SYNC_MAX_AGE};

    const PHONE: DeviceId = [1; 16];
    const LAPTOP: DeviceId = [2; 16];
    const TABLET: DeviceId = [3; 16];
    const ORIGIN: Origin = Origin {
        scope: crate::devset::sync::SCOPE_PAIRWISE,
        subject: [7; 32],
        author: crate::devset::sync::AUTHOR_PEER,
    };

    fn message(kind: AppKind, tag: u8) -> Vec<u8> {
        let body: &[u8] = match kind {
            AppKind::Text => b"hello",
            _ => &[],
        };
        let app = AppMessage {
            kind,
            msg_id: [tag; 16],
            sent_at: 0,
            body,
        };
        let mut out = alloc::vec![0u8; app.len()];
        app.encode(&mut out).unwrap();
        out
    }

    fn pair() -> (SyncEngine, SyncEngine) {
        (
            SyncEngine::new(PHONE, &[LAPTOP, TABLET]).unwrap(),
            SyncEngine::new(LAPTOP, &[PHONE, TABLET]).unwrap(),
        )
    }

    #[test]
    fn a_second_link_starts_at_the_counter_of_its_snapshot() {
        // DEV-311: the phone published two records before the laptop
        // linked, and the snapshot holds them; the third names no hole.
        let (mut phone, _) = pair();
        for tag in 1..=2 {
            phone
                .publish(&message(AppKind::Text, tag), ORIGIN, [tag; 16], 0, 5)
                .unwrap();
        }
        let third = phone
            .publish(&message(AppKind::Text, 3), ORIGIN, [3; 16], 0, 6)
            .unwrap();

        let mut late = SyncEngine::new(LAPTOP, &[PHONE]).unwrap();
        late.start_peer_at(&PHONE, 2);
        late.receive(&PHONE, &third.body, 7).unwrap();
        assert_eq!(late.missing(&PHONE), None);

        // With no start point, the two earlier records are a hole.
        let mut blind = SyncEngine::new(LAPTOP, &[PHONE]).unwrap();
        blind.receive(&PHONE, &third.body, 7).unwrap();
        assert_eq!(blind.missing(&PHONE), Some((1, 2)));
    }

    #[test]
    fn a_trim_forgets_the_oldest_delivery_items_alone() {
        // DEV-310: the delivery winners past the bound go, the oldest
        // first, and an item of another table keeps its winner.
        let (mut phone, _) = pair();
        let delivery = crate::devset::sync::ITEM_DELIVERY;
        phone.put_mutable((1, alloc::vec![0]), (0, PHONE));

        let count = MUTABLE_HELD + MUTABLE_SLACK + 1;
        for at in 0..count {
            let key = u32::try_from(at).unwrap().to_be_bytes().to_vec();
            phone.put_mutable((delivery, key), (u64::try_from(at).unwrap() + 1, PHONE));
        }

        assert!(phone.holds_mutable(1, &[0]));
        assert!(!phone.holds_mutable(delivery, &0u32.to_be_bytes()));
        let newest = u32::try_from(count - 1).unwrap().to_be_bytes();
        assert!(phone.holds_mutable(delivery, &newest));
        assert_eq!(phone.mutable.len(), MUTABLE_HELD + 1);
        assert_eq!(phone.deliveries, MUTABLE_HELD);

        let back = SyncEngine::restore(&phone.export().unwrap()).unwrap();
        assert_eq!(back, phone);
    }

    #[test]
    fn a_trim_of_items_of_one_lamport_value_takes_the_bound() {
        // Each delivery item holds one Lamport value. The trim still takes
        // the count to the bound, thus the next trim waits for the slack.
        let (mut phone, _) = pair();
        let delivery = crate::devset::sync::ITEM_DELIVERY;
        let count = MUTABLE_HELD + MUTABLE_SLACK + 1;
        for at in 0..count {
            let key = u32::try_from(at).unwrap().to_be_bytes().to_vec();
            phone.put_mutable((delivery, key), (5, PHONE));
        }

        assert_eq!(phone.deliveries, MUTABLE_HELD);
        assert_eq!(phone.mutable.len(), MUTABLE_HELD);
        // The tie breaks by the key, thus the lowest keys left.
        assert!(!phone.holds_mutable(delivery, &0u32.to_be_bytes()));
        let newest = u32::try_from(count - 1).unwrap().to_be_bytes();
        assert!(phone.holds_mutable(delivery, &newest));
    }

    #[test]
    fn the_stored_form_holds_the_counters_the_log_and_the_items() {
        let (mut phone, mut laptop) = pair();
        let first = phone
            .publish(&message(AppKind::Text, 1), ORIGIN, [1; 16], 0, 5)
            .unwrap();
        phone
            .publish(&message(AppKind::Text, 2), ORIGIN, [2; 16], 0, 6)
            .unwrap();
        phone
            .publish_mutable(1, &[3; 32], &[1], [3; 16], 7)
            .unwrap();
        laptop.receive(&PHONE, &first.body, 8).unwrap();

        for engine in [&phone, &laptop] {
            let back = SyncEngine::restore(&engine.export().unwrap()).unwrap();
            assert_eq!(&back, engine);
        }

        // The laptop holds counter 1 after a restart, thus the record is a
        // duplicate there.
        let mut back = SyncEngine::restore(&laptop.export().unwrap()).unwrap();
        assert_eq!(
            back.receive(&PHONE, &first.body, 9).unwrap(),
            Taken::Duplicate
        );

        assert!(SyncEngine::restore(&[0x02]).is_err());
    }

    #[test]
    fn a_record_reaches_the_peer_one_time_and_the_acknowledgment_ends_the_resend() {
        let (mut phone, mut laptop) = pair();
        let text = message(AppKind::Text, 1);
        let published = phone.publish(&text, ORIGIN, [1; 16], 0, 100).unwrap();
        assert_eq!(published.counter, 1);
        assert_eq!(
            laptop.receive(&PHONE, &published.body, 110).unwrap(),
            Taken::Record {
                origin: ORIGIN,
                counter: 1,
                inner: text.clone(),
                expires_in: 0
            }
        );
        assert_eq!(
            laptop.receive(&PHONE, &published.body, 111).unwrap(),
            Taken::Duplicate
        );
        assert!(
            laptop.receive(&[9; 16], &published.body, 111).is_err(),
            "no such device"
        );

        // One record is no batch, thus the period gives the acknowledgment.
        assert!(laptop
            .acknowledgments(110 + SYNC_ACK_MAX_DELAY - 1)
            .unwrap()
            .is_empty());
        let acks = laptop.acknowledgments(110 + SYNC_ACK_MAX_DELAY).unwrap();
        assert_eq!(acks.len(), 1);
        assert_eq!((acks[0].0, acks[0].1.len()), (PHONE, 11));
        assert!(
            laptop.acknowledgments(u64::MAX).unwrap().is_empty(),
            "no new record, no ack"
        );

        phone.new_queue(&LAPTOP);
        assert_eq!(phone.next_resend(&LAPTOP), Some(([1; 16], 1)));
        assert_eq!(
            phone.receive(&LAPTOP, &acks[0].1, 200).unwrap(),
            Taken::Acknowledged
        );
        assert_eq!(phone.next_resend(&LAPTOP), None);

        // The tablet acknowledged nothing, thus its copy stays.
        phone.new_queue(&TABLET);
        assert!(phone.resending());
        assert_eq!(phone.next_resend(&TABLET), Some(([1; 16], 1)));
        assert_eq!(phone.next_resend(&TABLET), None);
        assert!(!phone.resending());
    }

    #[test]
    fn a_batch_of_records_gives_one_acknowledgment_at_the_contiguous_point() {
        let (mut phone, mut laptop) = pair();
        let mut bodies = Vec::new();
        for n in 0..SYNC_ACK_BATCH + 1 {
            let text = message(AppKind::Text, n as u8);
            bodies.push(
                phone
                    .publish(&text, ORIGIN, [n as u8; 16], 0, 100)
                    .unwrap()
                    .body,
            );
        }
        // The second record is late.
        for (position, body) in bodies.iter().enumerate() {
            if position != 1 {
                laptop.receive(&PHONE, body, 100).unwrap();
            }
        }
        assert_eq!(laptop.missing(&PHONE), Some((2, 2)));

        let acks = laptop.acknowledgments(100).unwrap();
        let body = DeviceSetBody::parse(&acks[0].1).unwrap();
        assert_eq!(body.sync_ack(), Some(1), "the point stays below the hole");

        phone.receive(&LAPTOP, &acks[0].1, 101).unwrap();
        assert_eq!(phone.next_resend(&LAPTOP), Some(([1; 16], 2)));
        laptop.receive(&PHONE, &bodies[1], 102).unwrap();
        assert_eq!(laptop.missing(&PHONE), None);

        let acks = laptop.acknowledgments(102 + SYNC_ACK_MAX_DELAY).unwrap();
        let body = DeviceSetBody::parse(&acks[0].1).unwrap();
        assert_eq!(body.sync_ack(), Some(u64::from(SYNC_ACK_BATCH) + 1));

        // An acknowledgment above the own counter names no record.
        let forged = DeviceSetBody::Control {
            control_type: ControlType::SyncAck,
            payload: &1_000u64.to_be_bytes(),
        };
        let mut bytes = [0u8; 11];
        forged.encode(&mut bytes).unwrap();
        assert!(phone.receive(&LAPTOP, &bytes, 103).is_err());
    }

    #[test]
    fn the_last_writer_wins_and_the_lower_device_breaks_a_tie() {
        let (mut phone, mut laptop) = pair();
        let from_phone = phone
            .publish_mutable(1, b"conversation", b"read to 5", [7; 16], 10)
            .unwrap();
        let from_laptop = laptop
            .publish_mutable(1, b"conversation", b"read to 9", [7; 16], 10)
            .unwrap();

        // The two writes hold one Lamport counter, thus the lower device wins.
        assert_eq!(
            laptop.receive(&PHONE, &from_phone.body, 11).unwrap(),
            Taken::Mutable {
                item: 1,
                key: b"conversation".to_vec(),
                value: b"read to 5".to_vec(),
                lamport: 1,
                writer: PHONE,
            }
        );
        assert_eq!(
            phone.receive(&LAPTOP, &from_laptop.body, 11).unwrap(),
            Taken::Superseded
        );

        // DEV-308: the tablet owns the channels, and its relay of the write
        // of the phone keeps the phone as its writer. The laptop took its own
        // write at the same counter, and the relay wins there as it won at
        // the tablet, and not by the device of the tablet.
        let (mut phone2, mut laptop2) = pair();
        phone2.set_owner(Some(TABLET));
        laptop2.set_owner(Some(TABLET));
        let mut tablet = SyncEngine::new(TABLET, &[PHONE, LAPTOP]).unwrap();

        let a = phone2
            .publish_mutable(1, b"conversation", b"read to 5", [7; 16], 10)
            .unwrap();
        let b = laptop2
            .publish_mutable(1, b"conversation", b"read to 9", [7; 16], 10)
            .unwrap();

        let Taken::Mutable {
            lamport, writer, ..
        } = tablet.receive(&PHONE, &a.body, 11).unwrap()
        else {
            panic!("the first write applies");
        };
        assert_eq!(
            tablet.receive(&LAPTOP, &b.body, 11).unwrap(),
            Taken::Superseded
        );

        let relay = tablet
            .relay_mutable(
                1,
                b"conversation",
                b"read to 5",
                lamport,
                writer,
                [8; 16],
                12,
            )
            .unwrap();

        assert!(matches!(
            laptop2.receive(&TABLET, &relay.body, 13).unwrap(),
            Taken::Mutable { writer: PHONE, .. }
        ));
        assert_eq!(
            phone2.receive(&TABLET, &relay.body, 13).unwrap(),
            Taken::Superseded
        );

        // A later write of the laptop wins at each device.
        let later = laptop
            .publish_mutable(1, b"conversation", b"read to 12", [7; 16], 20)
            .unwrap();
        assert!(matches!(
            phone.receive(&LAPTOP, &later.body, 21).unwrap(),
            Taken::Mutable { .. }
        ));
    }

    #[test]
    fn a_peer_that_does_not_own_the_channels_writes_under_its_own_id_alone() {
        let (mut phone, _) = pair();
        let mut laptop = SyncEngine::new(LAPTOP, &[PHONE, TABLET]).unwrap();
        let mut tablet = SyncEngine::new(TABLET, &[PHONE, LAPTOP]).unwrap();

        // The laptop puts the id of the phone, the lower one, on its write.
        let forged = laptop
            .relay_mutable(1, b"conversation", b"read to 9", 1, PHONE, [7; 16], 10)
            .unwrap();
        assert_eq!(
            tablet.receive(&LAPTOP, &forged.body, 11),
            Err(Error::Unverified)
        );
        assert!(!tablet.holds_mutable(1, b"conversation"));

        // The owner of the channels relays the write of another device.
        phone.set_owner(Some(TABLET));
        let relay = tablet
            .relay_mutable(1, b"conversation", b"read to 9", 1, LAPTOP, [8; 16], 12)
            .unwrap();
        assert!(matches!(
            phone.receive(&TABLET, &relay.body, 13).unwrap(),
            Taken::Mutable { writer: LAPTOP, .. }
        ));
    }

    #[test]
    fn a_void_lets_the_acknowledgment_point_pass_a_record_whose_body_is_gone() {
        // DEV-055, DEV-069: the second record of the phone is a timed one
        // whose period ended before it reached the laptop.
        let (mut phone, mut laptop) = pair();
        let mut bodies = Vec::new();
        for tag in 1..=3 {
            let text = message(AppKind::Text, tag);
            bodies.push(phone.publish(&text, ORIGIN, [tag; 16], 0, 10).unwrap());
        }

        laptop.receive(&PHONE, &bodies[0].body, 11).unwrap();
        laptop.receive(&PHONE, &bodies[2].body, 11).unwrap();
        assert_eq!(laptop.missing(&PHONE), Some((2, 2)));

        let lamport = phone.lamport;
        let void = phone.void(2).unwrap();
        // The void takes no counter and no Lamport value of its own.
        assert_eq!((phone.counter(), phone.lamport), (3, lamport));
        assert_eq!(laptop.receive(&PHONE, &void, 12).unwrap(), Taken::Void);
        assert_eq!(laptop.missing(&PHONE), None);
        assert!(!laptop.holds_mutable(ITEM_VOID, &[]));

        let acks = laptop.acknowledgments(12 + SYNC_ACK_MAX_DELAY).unwrap();
        assert_eq!(
            DeviceSetBody::parse(&acks[0].1).unwrap().sync_ack(),
            Some(3)
        );
        phone.receive(&LAPTOP, &acks[0].1, 13).unwrap();
        assert_eq!(phone.next_resend(&LAPTOP), None);

        // A second copy is a duplicate, and a void names a sent counter.
        assert_eq!(laptop.receive(&PHONE, &void, 14).unwrap(), Taken::Duplicate);
        assert!(phone.void(0).is_err());
        assert!(phone.void(4).is_err());
    }

    #[test]
    fn a_lamport_counter_far_above_the_own_one_is_rejected() {
        // DEV-275: a device of the set writes one item at the last value.
        let (mut phone, mut laptop) = pair();
        phone.lamport = u64::MAX - 1;
        let poison = phone
            .publish_mutable(1, b"conversation", b"x", [7; 16], 10)
            .unwrap();
        assert_eq!(
            laptop.receive(&PHONE, &poison.body, 11),
            Err(Error::Unverified)
        );
        assert_eq!(laptop.lamport, 0);
        assert!(!laptop.holds_mutable(1, b"conversation"));
        // The device did not take the counter, thus no acknowledgment covers
        // it.
        assert!(laptop.acknowledgments(u64::MAX).unwrap().is_empty());

        // The same holds for a conversation record.
        let record = phone
            .publish(&message(AppKind::Text, 1), ORIGIN, [1; 16], 0, 10)
            .unwrap_err();
        assert_eq!(
            record,
            Error::Stale,
            "the counter of the writer is at its end"
        );

        let mut far = SyncEngine::new(PHONE, &[LAPTOP, TABLET]).unwrap();
        far.lamport = SYNC_LAMPORT_LEAD + 1;
        let record = far
            .publish(&message(AppKind::Text, 1), ORIGIN, [1; 16], 0, 10)
            .unwrap();
        assert_eq!(
            laptop.receive(&PHONE, &record.body, 11),
            Err(Error::Unverified)
        );

        // A value at the bound is a count of writes, and the device takes
        // it.
        let mut near = SyncEngine::new(PHONE, &[LAPTOP, TABLET]).unwrap();
        near.lamport = SYNC_LAMPORT_LEAD - 1;
        let record = near
            .publish(&message(AppKind::Text, 2), ORIGIN, [2; 16], 0, 10)
            .unwrap();
        assert!(matches!(
            laptop.receive(&PHONE, &record.body, 11).unwrap(),
            Taken::Record { .. }
        ));
        assert_eq!(laptop.lamport, SYNC_LAMPORT_LEAD);

        // A write of the laptop then wins over the item of each device.
        let later = laptop
            .publish_mutable(1, b"conversation", b"y", [7; 16], 12)
            .unwrap();
        assert!(matches!(
            near.receive(&LAPTOP, &later.body, 13).unwrap(),
            Taken::Mutable { .. }
        ));
    }

    #[test]
    fn a_device_takes_the_lamport_counter_of_the_owner_of_the_channels_at_any_value() {
        // The phone owns the channels. The laptop writes two records, each
        // one at the bound above the phone, and the phone takes both.
        let mut phone = SyncEngine::new(PHONE, &[LAPTOP, TABLET]).unwrap();
        let mut laptop = SyncEngine::new(LAPTOP, &[PHONE]).unwrap();
        for step in 1..=2u64 {
            laptop.lamport = phone.lamport + SYNC_LAMPORT_LEAD - 1;
            let record = laptop
                .publish(
                    &message(AppKind::Text, step as u8),
                    ORIGIN,
                    [step as u8; 16],
                    0,
                    10,
                )
                .unwrap();
            assert!(matches!(
                phone.receive(&LAPTOP, &record.body, 11).unwrap(),
                Taken::Record { .. }
            ));
        }
        assert_eq!(phone.lamport, 2 * SYNC_LAMPORT_LEAD);

        // The phone still rejects a value above the bound from a device
        // that owns no channel.
        laptop.lamport = phone.lamport + SYNC_LAMPORT_LEAD;
        let far = laptop
            .publish(&message(AppKind::Text, 3), ORIGIN, [3; 16], 0, 12)
            .unwrap();
        assert_eq!(
            phone.receive(&LAPTOP, &far.body, 13),
            Err(Error::Unverified)
        );

        // A tablet that the phone links after that starts at zero. With no
        // owner named, the bound rejects each record of the phone
        // permanently.
        let relayed = phone
            .publish(&message(AppKind::Text, 4), ORIGIN, [4; 16], 0, 14)
            .unwrap();
        let mut tablet = SyncEngine::new(TABLET, &[PHONE]).unwrap();
        assert_eq!(
            tablet.receive(&PHONE, &relayed.body, 15),
            Err(Error::Unverified)
        );

        // DEV-275: the phone owns the channels, and its record seeds the
        // Lamport counter of the tablet.
        tablet.set_owner(Some(PHONE));
        assert!(matches!(
            tablet.receive(&PHONE, &relayed.body, 15).unwrap(),
            Taken::Record { .. }
        ));
        assert_eq!(tablet.lamport, phone.lamport);

        // A void of the phone carries its Lamport counter too.
        let mut behind = SyncEngine::new(TABLET, &[PHONE]).unwrap();
        behind.set_owner(Some(PHONE));
        let void = phone.void(relayed.counter).unwrap();
        assert_eq!(behind.receive(&PHONE, &void, 16).unwrap(), Taken::Void);
        assert_eq!(behind.lamport, phone.lamport);

        // A write of the tablet then wins on the phone, inside the bound.
        let later = tablet
            .publish_mutable(1, b"conversation", b"y", [7; 16], 17)
            .unwrap();
        assert!(matches!(
            phone.receive(&TABLET, &later.body, 18).unwrap(),
            Taken::Mutable { .. }
        ));

        // The stored form holds no owner, and the caller names it again.
        let mut again = SyncEngine::restore(&tablet.export().unwrap()).unwrap();
        assert_eq!(again.owner, None);
        again.set_owner(Some(PHONE));
        assert_eq!(again, tablet);
    }

    #[test]
    fn a_first_write_of_a_new_device_wins_over_the_state_of_its_snapshot() {
        let mut phone = SyncEngine::new(PHONE, &[TABLET]).unwrap();
        for value in [b"a", b"b", b"c"] {
            phone
                .publish_mutable(1, b"conversation", value, [1; 16], 10)
                .unwrap();
        }

        // DEV-364: the snapshot carries the counter of the phone.
        let mut tablet = SyncEngine::new(TABLET, &[PHONE]).unwrap();
        tablet.set_owner(Some(PHONE));
        tablet.start_lamport_at(phone.lamport());
        let first = tablet
            .publish_mutable(1, b"conversation", b"d", [7; 16], 11)
            .unwrap();
        assert!(matches!(
            phone.receive(&TABLET, &first.body, 12).unwrap(),
            Taken::Mutable { .. }
        ));

        // No value goes back, and none leaves the device no next one.
        let held = tablet.lamport();
        tablet.start_lamport_at(1);
        tablet.start_lamport_at(u64::MAX);
        assert_eq!(tablet.lamport(), held);
    }

    #[test]
    fn the_counters_above_a_hole_hold_a_bound() {
        let (_, mut laptop) = pair();
        let peer = laptop.peers.get_mut(&PHONE).unwrap();
        peer.ahead = (2..2 + SYNC_AHEAD_MAX as u64).collect();

        // A record above the hole waits for its resend.
        assert_eq!(
            laptop.take_counter(&PHONE, 1_000_000, 5),
            Err(Error::NoPath)
        );
        assert!(laptop.take_counter(&PHONE, 2, 5).is_ok_and(|taken| !taken));

        // The device takes the record that fills the hole, and the stored
        // engine opens again.
        assert!(laptop.take_counter(&PHONE, 1, 5).unwrap());
        assert_eq!(laptop.missing(&PHONE), None);
        assert!(laptop.take_counter(&PHONE, 1_000_000, 5).unwrap());

        let back = SyncEngine::restore(&laptop.export().unwrap()).unwrap();
        assert_eq!(back, laptop);
    }

    #[test]
    fn a_watermark_declines_history_and_still_acknowledges_it() {
        let (mut phone, mut laptop) = pair();
        let old = phone
            .publish(&message(AppKind::Text, 1), ORIGIN, [1; 16], 0, 10)
            .unwrap();
        let new = phone
            .publish(&message(AppKind::Text, 2), ORIGIN, [2; 16], 0, 20)
            .unwrap();

        // The laptop linked with the live scope after the first record.
        laptop.watermarks_mut().set_live(&[(PHONE, 1)]);
        assert_eq!(
            laptop.receive(&PHONE, &old.body, 30).unwrap(),
            Taken::Declined
        );
        assert!(matches!(
            laptop.receive(&PHONE, &new.body, 31).unwrap(),
            Taken::Record { .. }
        ));

        let acks = laptop.acknowledgments(31 + SYNC_ACK_MAX_DELAY).unwrap();
        assert_eq!(
            DeviceSetBody::parse(&acks[0].1).unwrap().sync_ack(),
            Some(2)
        );
    }

    /// A rich record of `channel` around `inner_kind` with `mentions`, as
    /// an `AppMessage`.
    fn wrapped(
        inner_kind: AppKind,
        inner_body: &[u8],
        mentions: &[[u8; 16]],
        channel: Channel,
    ) -> Vec<u8> {
        let rich = RichRecord {
            reply_target: [0; 16],
            thread_root: [0; 16],
            forward_depth: 0,
            mentions: mentions.to_vec(),
            inner_kind,
            inner_body,
        };
        let mut body = alloc::vec![0u8; rich.len()];
        rich.encode(channel, &mut body).unwrap();

        let app = AppMessage {
            kind: AppKind::Rich,
            msg_id: [9; 16],
            sent_at: 0,
            body: &body,
        };
        let mut out = alloc::vec![0u8; app.len()];
        app.encode(&mut out).unwrap();
        out
    }

    #[test]
    fn a_wrapper_holds_the_rules_of_the_channel_of_its_conversation() {
        use crate::devset::sync::{SCOPE_GROUP, SCOPE_PAIRWISE};

        // A kind that a pairwise channel alone carries, in a wrapper: it
        // syncs for a pairwise conversation, and for no group.
        let address = [0u8; umbra_wire::address::LEN];
        let pairwise_only = wrapped(AppKind::QueueAddress, &address, &[], Channel::Pairwise);
        assert!(class_of(&pairwise_only, SCOPE_PAIRWISE).is_ok());
        assert!(class_of(&pairwise_only, SCOPE_GROUP).is_err());

        // A mention is a field of a group alone.
        let mention = wrapped(AppKind::Text, b"hello", &[[5; 16]], Channel::Group);
        assert!(class_of(&mention, SCOPE_GROUP).is_ok());
        assert!(class_of(&mention, SCOPE_PAIRWISE).is_err());

        // The engine takes each one under the origin of its record.
        let (mut phone, mut laptop) = pair();
        let group = Origin {
            scope: SCOPE_GROUP,
            ..ORIGIN
        };
        let synced = phone.publish(&mention, group, [1; 16], 0, 5).unwrap();
        assert!(matches!(
            laptop.receive(&PHONE, &synced.body, 6).unwrap(),
            Taken::Record { .. }
        ));
        assert!(phone.publish(&mention, ORIGIN, [2; 16], 0, 5).is_err());
    }

    #[test]
    fn a_sync_channel_carries_no_peer_signal_and_no_ephemeral_record() {
        let (mut phone, _) = pair();
        assert!(phone
            .publish(&message(AppKind::ReadReceipt, 1), ORIGIN, [1; 16], 0, 0)
            .is_err());
        assert!(phone
            .publish(&message(AppKind::Typing, 1), ORIGIN, [1; 16], 0, 0)
            .is_err());
        assert_eq!(phone.counter(), 0, "a rejected record takes no counter");
        assert!(carried_on_sync(AppKind::Delete) && !carried_on_sync(AppKind::Typing));
    }

    #[test]
    fn a_lagging_peer_needs_a_catch_up_object_and_old_records_expire() {
        let (mut phone, _) = pair();
        for n in 0..=SYNC_CATCHUP_LAG {
            phone
                .publish(
                    &message(AppKind::Text, 1),
                    ORIGIN,
                    [(n % 251) as u8; 16],
                    0,
                    50,
                )
                .unwrap();
        }
        assert!(phone.needs_catch_up(&LAPTOP));
        assert!(phone.interactive(&LAPTOP, 60));

        let floor = phone.retained_floor();
        phone.expire(50 + SYNC_MAX_AGE);
        assert!(phone.retained_floor() > floor);
        phone.new_queue(&LAPTOP);
        assert_eq!(phone.next_resend(&LAPTOP), None);

        assert!(SyncEngine::new(PHONE, &[PHONE]).is_err());
        let mut full = SyncEngine::new(
            PHONE,
            &[
                [2; 16], [3; 16], [4; 16], [5; 16], [6; 16], [7; 16], [8; 16],
            ],
        )
        .unwrap();
        assert!(full.add_peer([9; 16]).is_err(), "MAX_DEVICES");
    }
}
