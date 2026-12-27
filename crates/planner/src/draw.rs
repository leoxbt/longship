//! The schedule draw: the one home for how schedules are drawn (deepen-core 04).
//!
//! - **Usual ranges** ([`usual_range`], [`usual_send_range`]) come from many simulated
//!   schedules on ONE fixed seed with one draw-count rule, so the same plan at the same pace
//!   always shows the same range: on the dial, on Review and on the Change pace card.
//! - A **[`Draw`]** is one real random schedule: the exact absolute send windows for a
//!   plan's waiting sends, in the order they are applied. What is shown is what is written.
//!   Real draws use the OS random generator; the `_with` constructors take any generator
//!   so tests can seed one.
//!
//! The scheduling step itself stays in `plan.rs` ([`crate::plan`]'s pace slots and
//! spreads); this module owns the policy around it: seed, draw count, shuffle and the
//! conversion to absolute windows.

use rand::rngs::{OsRng, StdRng};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use crate::plan::{pace_slots, percentiles, schedule_spread, send_spread};
use crate::types::{Dial, KeyExposure, ScheduleSpread, SendOrder, SendSpread};

/// The fixed seed every usual range and every dry-run preview runs on: the numbers stay
/// put while the user slides. Since D106 every dial runs on the same seed (the output
/// counts, amounts and fees ignore the dial, so previews differ only in timing).
const USUAL_RANGE_SEED: u64 = 0x5eed_d1a1_u64;

/// How many simulated schedules a usual range is drawn from: 1000 (p10/p90 good to ~2%),
/// fewer for a very large plan so the dial screen's ten ranges stay within a few
/// milliseconds.
fn simulated_draws(n_txs: usize) -> usize {
    if n_txs <= 200 { 1000 } else { (200_000 / n_txs).max(300) }
}

/// The generator every preview is drawn with — the usual ranges and the dial screen's
/// dry-run plan: one fixed seed, so the same coins at the same pace always preview the same
/// plan and the same range. A real plan is drawn from the OS generator.
pub fn preview_rng() -> StdRng {
    StdRng::seed_from_u64(USUAL_RANGE_SEED)
}

/// D125: how long a plan of `n_txs` sends at `dial` usually runs from Start (first window
/// opening and completion, p10/p50/p90). The dial screen and Review.
pub fn usual_range(n_txs: usize, dial: Dial) -> ScheduleSpread {
    schedule_spread(n_txs, dial, simulated_draws(n_txs), &mut preview_rng())
}

/// D126: when the sends of a [`Draw::pace`] for `n_waiting` sends at `dial` usually go out,
/// as offsets from the change (first and last window opening, p10/p50/p90). The Change
/// pace card. Same seed and draw count as [`usual_range`].
pub fn usual_send_range(n_waiting: usize, dial: Dial) -> SendSpread {
    send_spread(n_waiting, dial, simulated_draws(n_waiting), &mut preview_rng())
}

/// When the last Key visible coin of a plan of `sends` at `dial` usually leaves: the middle
/// of when that send's window opens, in seconds from Start, over the same simulated schedules
/// as [`usual_range`]. `None` without such a send: Not known is not Key visible, and a send
/// with no record (a plan of an older version) says nothing.
///
/// The key-visible sends take random places among all of the plan's, or among its first part
/// under [`SendOrder::KeyVisibleFirst`]. The places are drawn from a generator of their own,
/// so that the schedules stay the usual range's. Two sends of one very large address are
/// placed apart here, though a plan keeps them neighbours: a little late, never early.
pub fn usual_last_key_visible(sends: &[Option<KeyExposure>], order: SendOrder, dial: Dial) -> Option<u64> {
    let visible = sends.iter().filter(|e| **e == Some(KeyExposure::Visible)).count();
    if visible == 0 {
        return None;
    }
    let places = match order {
        SendOrder::Shuffled => sends.len(),
        SendOrder::KeyVisibleFirst => sends.iter().flatten().filter(|e| e.goes_first()).count(),
    };
    let mut schedules = preview_rng();
    let mut order_rng = StdRng::seed_from_u64(USUAL_RANGE_SEED ^ 1);
    let mut last: Vec<u64> = (0..simulated_draws(sends.len()))
        .map(|_| {
            let slots = pace_slots(sends.len(), dial, &mut schedules);
            let taken = rand::seq::index::sample(&mut order_rng, places, visible);
            slots[taken.iter().max().unwrap_or(0)].0
        })
        .collect();
    Some(percentiles(&mut last)[1])
}

/// The geometry the re-schedule action asks for, in seconds: the first window opens
/// `start_secs` from now, later ones follow at random gaps around `mean_gap_secs`, each
/// window `window_secs` long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescheduleGeometry {
    pub start_secs: i64,
    pub mean_gap_secs: i64,
    pub window_secs: i64,
}

/// One exponential draw (`-ln(U) * mean`): the Poisson-process approximation the planner's
/// own gaps use.
fn exp_draw<R: Rng>(mean: f64, rng: &mut R) -> f64 {
    let u: f64 = rng.gen_range(0.0001..1.0);
    -u.ln() * mean
}

/// What an order must keep of one waiting send when a [`Draw`] is laid on it
/// ([`Draw::in_order`]). The default keeps nothing: the send goes wherever it is drawn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Place {
    /// It leaves before every send that does not: the plan sends key-visible coins first and
    /// this send holds such a coin ([`crate::KeyExposure::goes_first`]).
    pub goes_first: bool,
    /// Sends with the same number are the parts of one address group split for its size: they
    /// leave next to each other.
    pub part_of: Option<usize>,
}

/// One real random schedule: the exact absolute `(not_before, not_after)` send windows for
/// a plan's waiting sends, in the order they are applied — window `i` goes to the `i`-th
/// waiting send (earliest window first, the engine's waiting-send order). The order is
/// shuffled, so the order the sends leave in is not the plan's order; [`Draw::in_order`] then
/// keeps what the plan asks of it. A value: it can be shown, cached and applied unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draw {
    windows: Vec<(i64, i64)>,
}

impl Draw {
    /// D126 Change pace: a fresh schedule for `n` waiting sends at `dial`, drawn exactly as a
    /// plan created at that pace draws its windows, from `now` (the first window opens one
    /// random gap later — at least 17 s), on the OS random generator.
    pub fn pace(n: usize, dial: Dial, now: u64) -> Draw {
        Self::pace_with(n, dial, now, &mut OsRng)
    }

    /// [`Self::pace`] on a given generator (tests seed one).
    pub fn pace_with<R: Rng>(n: usize, dial: Dial, now: u64, rng: &mut R) -> Draw {
        let mut windows: Vec<(i64, i64)> = pace_slots(n, dial, rng)
            .into_iter()
            .map(|(nb, na)| ((now + nb) as i64, (now + na) as i64))
            .collect();
        windows.shuffle(rng);
        Draw { windows }
    }

    /// The older re-schedule action (`POST /plan/reschedule`, audit F6): `n` windows, the
    /// first opening exactly `start_secs` after `now` (the click itself is the random event),
    /// later ones at exponential gaps around `mean_gap_secs` plus a small non-round offset
    /// that scales with the mean (a fixed `i × spacing` cadence is a clean fingerprint, and
    /// uniform draws would be one too), each `window_secs` long; assigned in a shuffled
    /// order. On the OS random generator.
    pub fn reschedule(n: usize, now: i64, geometry: RescheduleGeometry) -> Draw {
        Self::reschedule_with(n, now, geometry, &mut OsRng)
    }

    /// [`Self::reschedule`] on a given generator (tests seed one).
    pub fn reschedule_with<R: Rng>(n: usize, now: i64, geometry: RescheduleGeometry, rng: &mut R) -> Draw {
        let RescheduleGeometry { start_secs, mean_gap_secs, window_secs } = geometry;
        let mut in_time_order = Vec::with_capacity(n);
        let mut clock = now + start_secs;
        let offset_max = mean_gap_secs.clamp(1, 60);
        for i in 0..n {
            if i > 0 {
                let gap = exp_draw(mean_gap_secs as f64, rng) as i64;
                clock += gap.max(1) + rng.gen_range(0..=offset_max);
            }
            in_time_order.push((clock, clock + window_secs));
        }
        // Shuffled assignment: slot `k` in time order goes to send `order[k]`.
        let mut order: Vec<usize> = (0..n).collect();
        order.shuffle(rng);
        let mut windows = vec![(0, 0); n];
        for (slot, &send) in order.iter().enumerate() {
            windows[send] = in_time_order[slot];
        }
        Draw { windows }
    }

    /// The same windows, handed out again so that the order keeps what `places` ask for
    /// (`places[i]` is the `i`-th waiting send's, one for each window). Nothing more is drawn:
    /// the sends that go first come in their drawn order, then the rest in theirs, and the
    /// parts of a split group stand where the first of them in the list was drawn, so a group
    /// takes one place in the shuffle, as in a new plan. When no place asks for anything this is
    /// the drawn schedule, and always the same set of windows, so where it lands against the
    /// usual range does not change either.
    pub fn in_order(self, places: &[Place]) -> Draw {
        assert_eq!(places.len(), self.windows.len(), "one place for each window");
        let mut order: Vec<usize> = (0..places.len()).collect();
        order.sort_by_key(|&i| self.windows[i]);
        let in_time_order: Vec<(i64, i64)> = order.iter().map(|&i| self.windows[i]).collect();

        let mut turn = vec![0; places.len()];
        for (t, &i) in order.iter().enumerate() {
            turn[i] = t;
        }
        let mut speaker = std::collections::HashMap::new();
        let speaks_for: Vec<usize> =
            places.iter().enumerate().map(|(i, p)| p.part_of.map_or(i, |g| *speaker.entry(g).or_insert(i))).collect();
        // Stable: the parts of one group keep their drawn order.
        order.sort_by_key(|&i| (!places[speaks_for[i]].goes_first, turn[speaks_for[i]]));

        let mut windows = self.windows;
        for (&i, w) in order.iter().zip(in_time_order) {
            windows[i] = w;
        }
        Draw { windows }
    }

    /// The windows, in the order they are applied to the waiting sends.
    pub fn windows(&self) -> &[(i64, i64)] {
        &self.windows
    }

    /// The windows, owned, in the order they are applied.
    pub fn into_windows(self) -> Vec<(i64, i64)> {
        self.windows
    }

    /// How many sends the draw schedules.
    pub fn len(&self) -> usize {
        self.windows.len()
    }

    /// True when the draw schedules nothing.
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// When the earliest window opens.
    pub fn first_opens_at(&self) -> Option<i64> {
        self.windows.iter().map(|w| w.0).min()
    }

    /// When the latest window opens (the last send usually leaves then).
    pub fn last_opens_at(&self) -> Option<i64> {
        self.windows.iter().map(|w| w.0).max()
    }

    /// When the latest window closes.
    pub fn last_closes_at(&self) -> Option<i64> {
        self.windows.iter().map(|w| w.1).max()
    }

    /// D127: where this draw lands against `usual` ([`usual_send_range`] for its size and
    /// pace): its last opening, counted from `drawn_at`, against the last send's `[p10,
    /// p90]`. Like with like: openings on both sides. An empty draw is usual.
    pub fn position(&self, drawn_at: u64, usual: &SendSpread) -> Position {
        let Some(last) = self.last_opens_at() else { return Position::Usual };
        let offset = last - drawn_at as i64;
        let [p10, _, p90] = usual.last_send;
        if offset < p10 as i64 {
            Position::Early
        } else if offset > p90 as i64 {
            Position::Late
        } else {
            Position::Usual
        }
    }
}

/// D127: where a [`Draw`] lands against the usual range ([`Draw::position`]). D125's
/// boundary rule: only strictly before p10 is early and strictly after p90 late; the ends
/// count as usual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    Early,
    Usual,
    Late,
}

impl Position {
    /// The wire name (`"early"`, `"usual"`, `"late"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Position::Early => "early",
            Position::Usual => "usual",
            Position::Late => "late",
        }
    }
}
