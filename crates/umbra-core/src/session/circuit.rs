//! The session of one circuit to one relay (Part 3 §3.4, Part 6 §6.3,
//! §6.4): the ready commands go into `DATA` cells under the three onion
//! layers, and each inbound cell comes back as the answers and the records
//! that it carries.
//!
//! The session reads no clock and opens no socket. The caller moves the
//! cells through the link of the transport crate, and it takes a cover
//! cell from here when the cover clock ticks with nothing ready.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use umbra_onion::circuit::Circuit;
use umbra_queue::Reject;
use umbra_wire::{
    bucket::Bucket,
    cell::{pad_body, unpad_body, Cell, CellCommand},
    command::{Cmd, Command},
    group::GroupCmd,
    nack::{NackPayload, Reason},
};

use super::batch::{smallest_bucket, unpack, Batcher, Range};
use crate::Error;

/// What an inbound cell carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A `MSG` of a queue that this session subscribed to.
    Message {
        /// `RecipientId`.
        queue_id: [u8; 32],
        /// The bucket of the cell, which gives the record length.
        bucket: Bucket,
        /// The payload of the `MSG`.
        payload: Vec<u8>,
    },
    /// The relay answered a command of this session. For a `SEND` the
    /// answer is a `QUOTA`, which is the relay acknowledgment of the ARQ.
    Answered {
        /// The handle that the caller gave the command.
        handle: u64,
        /// The command of the answer.
        cmd: Cmd,
        /// The payload of the answer.
        payload: Vec<u8>,
    },
    /// The relay rejected a command of this session. The reason goes to
    /// the ARQ and to the user, and to no other party (`WIR-326`).
    Rejected {
        /// The handle that the caller gave the command.
        handle: u64,
        /// The reason of the `NACK`.
        reason: Reject,
    },
    /// A loop cell of this client came back from the end of the chain
    /// (Part 3 `NET-060`).
    LoopReturned,
    /// A command that the relay started, other than a `MSG`.
    Relay {
        /// The command.
        cmd: Cmd,
        /// The identifier that the command names.
        queue_id: [u8; 32],
        /// The payload.
        payload: Vec<u8>,
    },
}

fn reject_of(reason: Reason) -> Reject {
    match reason {
        Reason::Rejected => Reject::Rejected,
        Reason::Admission => Reject::Admission,
        Reason::Limit => Reject::Limit,
        Reason::Busy => Reject::Busy,
        Reason::Version => Reject::Version,
    }
}

/// One circuit with the commands that wait on it.
pub struct CircuitSession {
    circuit: Circuit,
    relay_session_pk: [u8; 32],
    batcher: Batcher,
    /// The handle of each command that holds no answer yet, by `corr_id`.
    pending: BTreeMap<[u8; 16], u64>,
    /// The last `SUB` and `GSUB` commands, whose only answer is a `NACK`: a
    /// queue that the relay does not hold (Part 3 `NET-324`), or a group
    /// credential that it does not hold yet (`GRP-398`).
    watched: VecDeque<([u8; 16], u64)>,
}

/// How many `SUB` and `GSUB` commands a session watches for a `NACK`.
const WATCHED_SUBS: usize = 256;

impl CircuitSession {
    /// A session over a built circuit. `relay_session_pk` is the `er` of
    /// the reply of the last hop. The session carries the commands of one
    /// range.
    pub fn new(circuit: Circuit, relay_session_pk: [u8; 32], range: Range) -> Self {
        CircuitSession {
            circuit,
            relay_session_pk,
            batcher: Batcher::new(range),
            pending: BTreeMap::new(),
            watched: VecDeque::new(),
        }
    }

    /// Forgets each command that waits for a cell or for an answer. The
    /// session of the circuit parks, and the run that continues it holds
    /// no handle of this one.
    pub fn forget_commands(&mut self) {
        self.batcher.clear();
        self.pending.clear();
        self.watched.clear();
    }

    /// The cells sent and received, against `CIRCUIT_MAX_CELLS`.
    pub fn cells(&self) -> (u32, u32) {
        self.circuit.cells()
    }

    /// The identifier of the circuit, which leads each cell of it.
    pub fn circ_id(&self) -> [u8; 16] {
        self.circuit.circ_id()
    }

    /// `RelaySession_pk`, which keys the authenticator of each command on
    /// this circuit.
    pub fn relay_session_pk(&self) -> &[u8; 32] {
        &self.relay_session_pk
    }

    /// The count of the commands that hold no answer.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The handle of each command that an answer or a `NACK` can still name.
    pub fn open_handles(&self) -> impl Iterator<Item = u64> + '_ {
        let watched = self.watched.iter().map(|(_, handle)| *handle);
        self.pending.values().copied().chain(watched)
    }

    /// Whether a command waits for a cell.
    pub fn has_ready(&self) -> bool {
        !self.batcher.is_empty()
    }

    /// Queues an encoded command under a handle of the caller. The session
    /// rejects a `corr_id` of a command that still waits for its answer,
    /// because the answer would name two commands (`WIR-498`). The session
    /// holds no list of each value that it used. The caller draws 16 bytes
    /// from the CSPRNG for each command, and the relay rejects a repeated
    /// value (`NET-122`). The result says whether an answer will name the
    /// handle.
    pub fn queue(&mut self, encoded: Vec<u8>, handle: u64) -> Result<bool, Error> {
        let (cmd, corr_id) = {
            // A `SEND` fills the command area of its bucket, thus the
            // smallest bucket that holds the command is its bucket.
            let bucket = smallest_bucket(encoded.len()).ok_or(Error::Malformed)?;
            let (command, used) = Command::parse(&encoded, bucket)?;
            if used != encoded.len() {
                return Err(Error::Malformed);
            }

            (command.cmd, command.corr_id)
        };
        if self.pending.contains_key(&corr_id) {
            return Err(Error::Stale);
        }

        self.batcher.push(cmd, encoded)?;

        // A relay gives these no answer but a `NACK`, thus nothing waits
        // for one. A `NACK` of one of them names no command here, and
        // `WIR-323` drops it: the records of a lost `ACK` come again. A
        // `SUB` is the one that the session watches below.
        // A `CRNW` of Part 12 has no answer at all (`ATT-126`), and neither
        // has an `NBIND` (`NTF-129`) or an `NSUB` (`NTF-142`). Of the group
        // range only a `GNEW` and a `GPOST` are answered (§6.4.5).
        const CRNW: u8 = 0x7A;
        let awaits = !matches!(
            cmd,
            Cmd::Ack
                | Cmd::Sub
                | Cmd::Unsub
                | Cmd::Del
                | Cmd::Nbind
                | Cmd::Nsub
                | Cmd::Attachment(CRNW)
                | Cmd::Group(
                    GroupCmd::Gsub
                        | GroupCmd::Gunsub
                        | GroupCmd::Gkey
                        | GroupCmd::Gdel
                        | GroupCmd::Gnreg
                        | GroupCmd::Gnunreg
                )
        );
        if awaits {
            self.pending.insert(corr_id, handle);
        }

        // A `SUB` has no answer, and a `NACK` of it names its queue as gone.
        // A `GSUB` has none either, and a `NACK` of it sends it again under
        // the credentials of the epoch before (`GRP-398`).
        if matches!(cmd, Cmd::Sub | Cmd::Group(GroupCmd::Gsub)) {
            self.watched.push_back((corr_id, handle));
            if self.watched.len() > WATCHED_SUBS {
                self.watched.pop_front();
            }
            return Ok(true);
        }

        Ok(awaits)
    }

    /// Puts a `COVER` of the shape of a `B0` `SEND` with the ready commands
    /// (`WIR-015`). A relay gives no answer, thus nothing waits for one.
    pub fn queue_cover(&mut self, corr_id: [u8; 16]) -> Result<(), Error> {
        const PAYLOAD: [u8; Bucket::B0.l5_payload()] = [0; Bucket::B0.l5_payload()];
        let cover = Command {
            cmd: Cmd::Cover,
            corr_id,
            queue_id: [0; 32],
            auth: [0; 32],
            payload: &PAYLOAD,
        };

        let mut encoded = alloc::vec![0u8; cover.len()];
        cover.encode(&mut encoded)?;
        self.batcher.push(Cmd::Cover, encoded)
    }

    fn seal_cell(
        &mut self,
        bucket: Bucket,
        command: CellCommand,
        content: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut cell = alloc::vec![0u8; bucket.cell_len()];
        let (head, body) = cell.split_at_mut(32);
        pad_body(bucket, command, content, body)?;
        let tag = self.circuit.seal(body).map_err(|_| Error::Unverified)?;

        let (circ_id, tag_out) = head.split_at_mut(16);
        circ_id.copy_from_slice(&self.circuit.circ_id());
        tag_out.copy_from_slice(&tag);
        Ok(cell)
    }

    /// The next cell with the ready commands, or `None` when none waits.
    pub fn next_cell(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some((bucket, content)) = self.batcher.next_cell() else {
            return Ok(None);
        };

        self.seal_cell(bucket, CellCommand::Data, &content)
            .map(Some)
    }

    /// A loop cover cell for a tick of the cover clock with nothing ready
    /// (Part 3 §3.6). Each hop sees a cell of the common shape.
    pub fn cover_cell(&mut self, bucket: Bucket) -> Result<Vec<u8>, Error> {
        self.seal_cell(bucket, CellCommand::Loop, &[])
    }

    /// The `DESTROY` cell of this circuit, in the shape of a `B0` cell. The
    /// relay at the end of the chain ends its part at it (Part 3
    /// `NET-322`), and with it each subscription of the circuit.
    pub fn destroy_cell(&mut self) -> Result<Vec<u8>, Error> {
        self.seal_cell(Bucket::B0, CellCommand::Destroy, &[])
    }

    /// The loop cell of a probe of an isolation query, and the tag that each
    /// hop reads, hop 1 first (Part 10 `REL-110`, `REL-111`). The cell is a
    /// loop of the common shape, thus no relay tells it from a cover cell.
    pub fn probe_cell(&mut self, bucket: Bucket) -> Result<(Vec<u8>, [[u8; 16]; 3]), Error> {
        let mut cell = alloc::vec![0u8; bucket.cell_len()];
        let (head, body) = cell.split_at_mut(32);
        pad_body(bucket, CellCommand::Loop, &[], body)?;
        let tags = self
            .circuit
            .seal_with_tags(body)
            .map_err(|_| Error::Unverified)?;

        let (circ_id, tag_out) = head.split_at_mut(16);
        circ_id.copy_from_slice(&self.circuit.circ_id());
        tag_out.copy_from_slice(&tags[0]);
        Ok((cell, tags))
    }

    /// Removes the three layers of an inbound cell and reads its commands.
    /// A cell that fails the check of the onion layer gives an error, and
    /// the caller tears the circuit down (`NET-130`).
    pub fn receive_cell(&mut self, cell: &[u8]) -> Result<Vec<Event>, Error> {
        self.receive_cell_in_place(&mut cell.to_vec())
    }

    /// [`Self::receive_cell`] in the buffer of the caller. The layers come
    /// off in that buffer, thus the caller does not read the cell after it.
    pub(crate) fn receive_cell_in_place(&mut self, cell: &mut [u8]) -> Result<Vec<Event>, Error> {
        let (parsed, bucket) = Cell::parse(cell)?;
        if *parsed.circ_id != self.circuit.circ_id() {
            return Err(Error::Unverified);
        }

        let tag = *parsed.tag;
        let body = cell.get_mut(32..).ok_or(Error::Malformed)?;
        self.circuit
            .open(&tag, body)
            .map_err(|_| Error::Unverified)?;
        let (command, content) = unpad_body(body)?;

        // NET-060: a loop of this client came back (REL-163).
        if command == CellCommand::Loop {
            return Ok(alloc::vec![Event::LoopReturned]);
        }
        if command != CellCommand::Data {
            // A padding cell carries no command.
            return Ok(Vec::new());
        }

        let mut events = Vec::new();
        for command in unpack(content, bucket)? {
            events.extend(self.event_of(&command, bucket));
        }
        Ok(events)
    }

    /// The event of one command of a cell. A command that names nothing
    /// gives none, and it stops no other command of the cell.
    fn event_of(&mut self, command: &Command<'_>, bucket: Bucket) -> Option<Event> {
        match command.cmd {
            Cmd::Cover => None,
            Cmd::Msg => Some(Event::Message {
                queue_id: command.queue_id,
                bucket,
                payload: command.payload.to_vec(),
            }),
            Cmd::Nack => {
                // The relay controls the payload. A `NACK` that does not
                // parse drops, and the events before it in the cell stay.
                let nack = NackPayload::parse(command.payload).ok()?;
                // WIR-494: the `corr_id` of the header and the one of the
                // payload agree. A `NACK` whose two values differ names no
                // command, and it drops.
                if nack.corr_id != command.corr_id {
                    return None;
                }

                // WIR-323: a NACK that names no command of this session.
                let watched = self
                    .watched
                    .iter()
                    .position(|(corr_id, _)| *corr_id == nack.corr_id)
                    .and_then(|at| self.watched.remove(at))
                    .map(|(_, handle)| handle);
                self.pending
                    .remove(&nack.corr_id)
                    .or(watched)
                    .map(|handle| Event::Rejected {
                        handle,
                        reason: reject_of(nack.reason),
                    })
            }
            cmd => {
                let payload = command.payload.to_vec();
                Some(match self.pending.remove(&command.corr_id) {
                    Some(handle) => Event::Answered {
                        handle,
                        cmd,
                        payload,
                    },
                    None => Event::Relay {
                        cmd,
                        queue_id: command.queue_id,
                        payload,
                    },
                })
            }
        }
    }
}
