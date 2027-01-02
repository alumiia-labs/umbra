//! The acknowledgment cursor of one queue at a recipient (Part 6 §6.4.3
//! rule 7): a cumulative `ACK` never crosses a hole, except after
//! `ACK_HOLE_TIMEOUT`, and then the conversation shows a gap.

use alloc::collections::BTreeMap;

use umbra_crypto::stored::{Reader, Writer};

use crate::params::{ACK_HOLE_TIMEOUT, DRAIN_THRESHOLD, IN_FLIGHT_WINDOW, RECEIPT_MIN_DELAY};

/// The distance above the cursor at which the cursor takes a record. A queue
/// rotates near `ROTATE_AFTER_MESSAGES`, thus no relay gives a number this
/// far above a cursor of its queue.
pub const SEQ_REACH: u32 = 1 << 24;

/// The cursor of one queue.
pub struct AckCursor {
    acked: u32,
    received: BTreeMap<u32, u64>,
    /// The floor of the start of each hole: a clock movement moves it up
    /// (`SCP-019`). A hole starts at the arrival of the first record above
    /// it, and never below this floor.
    hole_since: Option<u64>,
    gap_shown: bool,
}

/// What the cursor offers to acknowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckPoint {
    /// The `s` of the `ACK`.
    pub seq: u32,
    /// Whether the `ACK` crosses a hole, which the conversation must show
    /// as a delivery gap (`WIR-117`).
    pub crosses_hole: bool,
}

impl Default for AckCursor {
    fn default() -> Self {
        Self::new(0)
    }
}

impl AckCursor {
    /// Writes the cursor for the at-rest store. A client stores it in the
    /// batch that commits the records it covers (`WIR-115`), thus a record
    /// that arrives a second time after a restart is a duplicate.
    pub fn export(&self, writer: &mut Writer) -> Result<(), umbra_crypto::Error> {
        writer.u32(self.acked);
        let count = u32::try_from(self.received.len());
        writer.u32(count.map_err(|_| umbra_crypto::Error::Length)?);
        for (seq, at) in &self.received {
            writer.u32(*seq);
            writer.u64(*at);
        }

        writer.option(self.hole_since.as_ref(), |w, since| w.u64(*since));
        writer.flag(self.gap_shown);
        Ok(())
    }

    /// Reads the cursor that [`AckCursor::export`] wrote.
    pub fn restore(reader: &mut Reader<'_>) -> Result<Self, umbra_crypto::Error> {
        let acked = reader.u32()?;
        let count = reader.u32()?;
        if count > IN_FLIGHT_WINDOW {
            return Err(umbra_crypto::Error::Length);
        }

        let mut received = BTreeMap::new();
        for _ in 0..count {
            let seq = reader.u32()?;
            received.insert(seq, reader.u64()?);
        }

        Ok(AckCursor {
            acked,
            received,
            hole_since: reader.option(|r| r.u64())?,
            gap_shown: reader.flag()?,
        })
    }

    /// A cursor whose last acknowledged sequence is `acked`.
    pub fn new(acked: u32) -> Self {
        AckCursor {
            acked,
            received: BTreeMap::new(),
            hole_since: None,
            gap_shown: false,
        }
    }

    /// The last acknowledged sequence number, the cursor of the peek.
    pub fn acked(&self) -> u32 {
        self.acked
    }

    /// Records a `MSG` at `seq`, committed to the store. A record that
    /// cannot be decrypted counts as received (`WIR-114`). Returns false
    /// for a sequence the cursor already covers.
    ///
    /// `IN_FLIGHT_WINDOW` bounds the count of the records above the cursor
    /// and not their distance from it. A record far above the cursor is a
    /// record above a hole: the relay let the numbers below it expire, or
    /// it holds them back. The cursor takes that record, thus the hole
    /// rules apply to it. The `ACK` crosses the hole with a shown gap
    /// after `ACK_HOLE_TIMEOUT` (`WIR-116`, `WIR-117`). The cursor refuses
    /// a record only while it holds a full window. The relay emits
    /// that record again at the next `SUB`, as each record that no `ACK`
    /// covers (`WIR-110`).
    ///
    /// A record more than `SEQ_REACH` above the cursor is none that a relay
    /// gives in the life of a queue. The cursor refuses it. Else one such
    /// record would move the cursor to the end of the numbers after
    /// `ACK_HOLE_TIMEOUT`, and each later record would be a duplicate.
    pub fn receive(&mut self, seq: u32, now: u64) -> bool {
        if seq <= self.acked || self.received.contains_key(&seq) {
            return false;
        }

        if seq.saturating_sub(self.acked) > SEQ_REACH {
            return false;
        }

        let held = u32::try_from(self.received.len()).unwrap_or(u32::MAX);
        if held >= IN_FLIGHT_WINDOW {
            return false;
        }

        self.received.insert(seq, now);

        if self
            .received
            .keys()
            .next()
            .is_some_and(|first| *first > self.acked.saturating_add(1))
            && self.hole_since.is_none()
        {
            self.hole_since = Some(now);
        }
        true
    }

    /// Starts each duration again at `now`, after a clock movement: the age
    /// of each record and the hole timer. The point then crosses no hole on
    /// an interrupted duration (Part 1 `SCP-019`, `SCP-021`). The result
    /// says whether the stored form changed.
    ///
    /// The movement can go back. A time that stayed above `now` would hold
    /// each `ACK` until the clock reaches it again.
    pub fn clock_moved(&mut self, now: u64) -> bool {
        let mut changed = false;
        for arrived in self.received.values_mut() {
            changed |= *arrived != now;
            *arrived = now;
        }

        // A hole behind a contiguous record holds no start of its own yet,
        // thus the floor takes the movement too.
        let floor = self.hole().map(|_| now);
        changed |= self.hole_since != floor;
        self.hole_since = floor;
        changed
    }

    /// Moves each time that is later than `now` back to `now`. The clock can
    /// move back while the process is off, and no clock check sees that
    /// movement. Each interrupted duration then starts again (`SCP-019`).
    pub fn settle_clock(&mut self, now: u64) {
        for arrived in self.received.values_mut() {
            *arrived = (*arrived).min(now);
        }
        self.hole_since = self.hole_since.map(|since| since.min(now));
    }

    /// The lowest sequence the recipient did not receive above the cursor,
    /// if one exists below a received record.
    pub fn hole(&self) -> Option<u32> {
        let mut expect = self.acked.saturating_add(1);
        for seq in self.received.keys() {
            if *seq != expect {
                return Some(expect);
            }
            expect = expect.saturating_add(1);
        }
        None
    }

    /// The `ACK` the cursor can send now, or `None` when nothing new is
    /// contiguous. After `ACK_HOLE_TIMEOUT` the point may cross a hole
    /// (`WIR-116`), and the point then says so. Each hole counts from the
    /// arrival of the first record above it, thus a stale hole crosses no
    /// later hole that is young. The point stops below a record that
    /// arrived less than `RECEIPT_MIN_DELAY` ago (`NET-050`).
    pub fn ack_point(&self, now: u64) -> Option<AckPoint> {
        let mut point = self.acked;
        let mut expect = self.acked.saturating_add(1);
        let mut crosses = false;
        let floor = self.hole_since.unwrap_or(0);

        for (seq, arrived) in &self.received {
            if now.saturating_sub(*arrived) < RECEIPT_MIN_DELAY {
                break;
            }

            if *seq != expect {
                let since = (*arrived).max(floor);
                if now.saturating_sub(since) < ACK_HOLE_TIMEOUT {
                    break;
                }
                crosses = true;
            }
            point = *seq;
            expect = seq.saturating_add(1);
        }

        (point > self.acked).then_some(AckPoint {
            seq: point,
            crosses_hole: crosses,
        })
    }

    /// Commits an `ACK` at `point`, which the caller sent.
    pub fn acknowledged(&mut self, point: AckPoint) {
        self.acked = point.seq;
        self.received.retain(|seq, _| *seq > point.seq);
        if point.crosses_hole {
            self.gap_shown = true;
        }

        self.hole_since = match self.hole() {
            Some(_) => self.hole_since,
            None => None,
        };
    }

    /// Whether the conversation shows a delivery gap (`WIR-118`).
    pub fn gap_shown(&self) -> bool {
        self.gap_shown
    }

    /// Whether a peek of `backlog` records is above `DRAIN_THRESHOLD`, thus
    /// the relay answers it in one unpaced response (`NET-037`).
    pub const fn drains(backlog: usize) -> bool {
        backlog > DRAIN_THRESHOLD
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

    #[test]
    fn the_ack_stops_below_a_hole_until_the_timeout() {
        let mut c = AckCursor::new(0);
        assert!(c.receive(1, 100));
        assert!(c.receive(2, 101));
        assert!(c.receive(4, 102));
        assert!(!c.receive(2, 103));
        assert_eq!(c.hole(), Some(3));

        let p = c.ack_point(200).unwrap();
        assert_eq!(
            p,
            AckPoint {
                seq: 2,
                crosses_hole: false
            }
        );

        c.acknowledged(p);
        assert_eq!(c.acked(), 2);
        assert_eq!(c.ack_point(200), None);

        // The hole closes when 3 arrives.
        assert!(c.receive(3, 300));
        // NET-050: the record at 3 is too new, and the point waits for it.
        assert_eq!(c.ack_point(300 + RECEIPT_MIN_DELAY - 1), None);
        let p = c.ack_point(300 + RECEIPT_MIN_DELAY).unwrap();
        assert_eq!(p.seq, 4);
        assert!(!p.crosses_hole);
        c.acknowledged(p);
        assert!(!c.gap_shown());
    }

    #[test]
    fn each_hole_counts_from_the_first_record_above_it() {
        // A hole that an ACK leaves at the head starts its own timer.
        let mut c = AckCursor::new(0);
        c.receive(1, 100);
        c.receive(3, 200);
        let p = c.ack_point(200 + RECEIPT_MIN_DELAY).unwrap();
        assert_eq!(p.seq, 1);
        c.acknowledged(p);
        assert_eq!(c.ack_point(200 + ACK_HOLE_TIMEOUT - 1), None);
        let p = c.ack_point(200 + ACK_HOLE_TIMEOUT).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (3, true));

        // A stale hole crosses no young hole above it.
        let mut c = AckCursor::new(0);
        c.receive(2, 1_000);
        c.receive(4, 1_000 + ACK_HOLE_TIMEOUT - 10);
        let p = c.ack_point(1_000 + ACK_HOLE_TIMEOUT).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (2, true));
    }

    #[test]
    fn a_stale_hole_may_be_crossed_and_shows_a_gap() {
        let mut c = AckCursor::new(10);
        c.receive(12, 1_000);
        assert_eq!(c.ack_point(1_000 + ACK_HOLE_TIMEOUT - 1), None);

        // SCP-019, SCP-021: a clock movement starts the timer again, and
        // the point crosses no hole on the interrupted duration.
        let mut moved = AckCursor::new(10);
        moved.receive(12, 1_000);
        assert!(moved.clock_moved(1_000 + ACK_HOLE_TIMEOUT));
        assert!(!moved.clock_moved(1_000 + ACK_HOLE_TIMEOUT));
        assert_eq!(moved.ack_point(1_000 + ACK_HOLE_TIMEOUT), None);
        assert_eq!(moved.ack_point(1_000 + 2 * ACK_HOLE_TIMEOUT - 1), None);
        assert!(
            moved
                .ack_point(1_000 + 2 * ACK_HOLE_TIMEOUT)
                .unwrap()
                .crosses_hole
        );

        let p = c.ack_point(1_000 + ACK_HOLE_TIMEOUT).unwrap();
        assert_eq!(
            p,
            AckPoint {
                seq: 12,
                crosses_hole: true
            }
        );
        c.acknowledged(p);
        assert!(c.gap_shown());

        assert!(!c.receive(11, 2_000));
        assert!(AckCursor::drains(61));
        assert!(!AckCursor::drains(60));
    }

    #[test]
    fn a_clock_that_moves_back_holds_no_ack() {
        let ahead = 1_000_000_000;
        let mut c = AckCursor::new(0);
        c.receive(1, ahead);
        c.receive(3, ahead);
        assert_eq!(c.ack_point(500), None);

        // SCP-019: each duration starts again at the corrected time.
        assert!(c.clock_moved(500));
        assert_eq!(c.ack_point(500 + RECEIPT_MIN_DELAY - 1), None);
        let p = c.ack_point(500 + RECEIPT_MIN_DELAY).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (1, false));
        c.acknowledged(p);

        assert_eq!(c.ack_point(500 + ACK_HOLE_TIMEOUT - 1), None);
        let p = c.ack_point(500 + ACK_HOLE_TIMEOUT).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (3, true));

        // A movement while the process was off has no clock check.
        let mut c = AckCursor::new(0);
        c.receive(1, ahead);
        c.settle_clock(500);
        c.settle_clock(600);
        assert_eq!(c.ack_point(500 + RECEIPT_MIN_DELAY).unwrap().seq, 1);
    }

    #[test]
    fn a_record_far_above_the_cursor_is_a_hole_and_not_a_duplicate() {
        // The relay let more than a window of numbers expire.
        let far = 10 + IN_FLIGHT_WINDOW + 5;
        let mut c = AckCursor::new(10);
        assert!(c.receive(far, 1_000));
        assert!(c.receive(far + 1, 1_001));
        assert!(!c.receive(far, 1_002));
        assert_eq!(c.hole(), Some(11));

        // WIR-113: the point stays below the hole until the timeout.
        assert_eq!(c.ack_point(1_000 + ACK_HOLE_TIMEOUT - 1), None);
        // WIR-116, WIR-117: it then crosses the hole and shows the gap.
        let p = c.ack_point(1_001 + ACK_HOLE_TIMEOUT).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (far + 1, true));

        c.acknowledged(p);
        assert_eq!(c.acked(), far + 1);
        assert!(c.gap_shown());
    }

    #[test]
    fn a_record_past_the_reach_of_the_cursor_moves_no_cursor() {
        let mut c = AckCursor::new(10);
        assert!(!c.receive(u32::MAX, 1_000));
        assert!(!c.receive(10 + SEQ_REACH + 1, 1_000));
        assert_eq!(c.ack_point(1_000 + 2 * ACK_HOLE_TIMEOUT), None);

        // The last number inside the reach is a record above a hole.
        assert!(c.receive(10 + SEQ_REACH, 1_000));
    }

    #[test]
    fn a_full_window_refuses_a_record_until_an_ack_frees_it() {
        let mut c = AckCursor::new(0);
        for seq in 1..=IN_FLIGHT_WINDOW {
            assert!(c.receive(seq, 100));
        }

        // The count bounds the cursor, thus the stored form reads back.
        assert!(!c.receive(IN_FLIGHT_WINDOW + 1, 100));

        let mut writer = Writer::new();
        c.export(&mut writer).unwrap();
        let stored = writer.finish();
        let mut c = AckCursor::restore(&mut Reader::new(&stored)).unwrap();

        let p = c.ack_point(100 + RECEIPT_MIN_DELAY).unwrap();
        assert_eq!((p.seq, p.crosses_hole), (IN_FLIGHT_WINDOW, false));
        c.acknowledged(p);
        assert!(c.receive(IN_FLIGHT_WINDOW + 1, 200));
    }
}
