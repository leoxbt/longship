//! The Change pace card's memory of its schedules (D127): the **Draw** each open card has
//! shown, per **pace**, so that what the card shows is what Apply writes.
//!
//! - A card is opened by the first ask that carries no card id, or one this module no
//!   longer holds. It is bound to the session's lifecycle generation, the plan id and the
//!   plan's creation time ([`Binding`]); plan ids are reused after a reset.
//! - Asking for a pace ([`PaceCards::show`]) returns the schedule held for it, or draws one
//!   (anchored at the moment it is drawn) and holds it. A schedule drawn for other waiting
//!   sends than the ones waiting now is replaced, and so is one that ran out: held
//!   [`HOLD_SECS`] (15 minutes), or its first send under [`FIRST_SEND_MARGIN_SECS`]
//!   (2 minutes) away ([`Schedule::expires_at`]). The answer says why ([`Replaced`]). A new
//!   draw whose first send opens under 2 minutes away is drawn again until it clears.
//! - A held schedule records where it lands against the usual range ([`Position`]). Draw
//!   again ([`PaceCards::draw_again`]) replaces it only when it is earlier or later than usual;
//!   inside the range it is refused ([`Refusal::InsideUsualRange`]) and nothing changes.
//! - Apply ([`PaceCards::apply`]) hands the held schedule to a writer, only when it is the
//!   one the card showed ([`Schedule::id`]): one that replaced it while the confirmation was
//!   open is refused ([`Refusal::NotShown`]). Each refusal has its
//!   own reason and words ([`Refusal`]). A schedule leaves the module only when the writer
//!   has written it (single use); a writer's refusal leaves it held.
//! - Cards whose session or plan changed are pruned on every call; at most [`MAX_CARDS`]
//!   are held, the oldest dropped first. In memory only: a restart forgets every card.
//!
//! It never touches the store: the caller passes the clock (`now`) and the random
//! generator, and reads the waiting sends itself.

use std::collections::{BTreeMap, VecDeque};

use engine::{DrawForSends, WaitingSend};
use planner::draw::{usual_send_range, Draw, Place, Position};
use planner::Dial;
use rand::Rng;

/// How many cards are held at once; opening one more drops the oldest.
pub const MAX_CARDS: usize = 4;

/// How long a shown schedule is held: 15 minutes from when it was drawn.
pub const HOLD_SECS: u64 = 15 * 60;

/// A shown schedule runs out this long before its first send opens (2 minutes), so Apply
/// never commits a send that is due or about to be.
pub const FIRST_SEND_MARGIN_SECS: u64 = 2 * 60;

/// What a card is bound to: the session (lifecycle generation) and the plan (id and
/// creation time — the id alone is reused after a reset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub generation: u64,
    pub plan_id: i64,
    pub plan_created_at: i64,
}

/// One shown schedule: the pace it was drawn at, when, where it lands against the usual
/// range, the waiting sends it was drawn for and its windows (window `i` goes to
/// `sends[i]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// Which schedule this is: unique among the schedules this module has held since the
    /// server started. Apply names it, so it writes only the schedule the card showed.
    pub id: u64,
    pub dial: Dial,
    pub drawn_at: u64,
    /// Against the usual range for its size and pace ([`Draw::position`]).
    pub position: Position,
    sends: Vec<WaitingSend>,
    draw: Draw,
}

impl Schedule {
    /// The draw: the windows in the order they are applied, and its first and last times.
    pub fn draw(&self) -> &Draw {
        &self.draw
    }

    /// Whether Draw again may replace it: only when it lands earlier or later than usual
    /// (D127 decision 3, D125's rule).
    pub fn can_draw_again(&self) -> bool {
        self.position != Position::Usual
    }

    /// The windows sorted by opening, each with the send it goes to: `(send, opens, closes)`
    /// (what the card lists).
    pub fn windows_by_opening(&self) -> Vec<(i64, i64, i64)> {
        let mut w: Vec<_> = self.sends.iter().zip(self.draw.windows()).map(|(s, &(nb, na))| (s.id, nb, na)).collect();
        w.sort_unstable_by_key(|&(id, nb, na)| (nb, na, id));
        w
    }

    /// When the schedule runs out: the earlier of [`HOLD_SECS`] after it was drawn and
    /// [`FIRST_SEND_MARGIN_SECS`] before its first send opens.
    pub fn expires_at(&self) -> u64 {
        let held_until = self.drawn_at + HOLD_SECS;
        match self.first_send_margin_at() {
            Some(t) => held_until.min(t),
            None => held_until,
        }
    }

    /// [`FIRST_SEND_MARGIN_SECS`] before the first send opens.
    fn first_send_margin_at(&self) -> Option<u64> {
        self.draw.first_opens_at().map(|t| (t.max(0) as u64).saturating_sub(FIRST_SEND_MARGIN_SECS))
    }

    /// Why this schedule can no longer be shown or applied for `waiting` at `now`, if so.
    fn stale(&self, waiting: &[WaitingSend], now: u64) -> Option<Replaced> {
        if self.sends != waiting {
            Some(Replaced::SendsChanged)
        } else if now >= self.drawn_at + HOLD_SECS {
            Some(Replaced::Expired)
        } else if self.first_send_margin_at().is_some_and(|t| now >= t) {
            Some(Replaced::FirstSendSoon)
        } else {
            None
        }
    }

    fn for_sends(&self) -> DrawForSends {
        DrawForSends { sends: self.sends.iter().map(|s| s.id).collect(), windows: self.draw.windows().to_vec() }
    }
}

/// Why the schedule shown is not the one held before for that pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaced {
    /// The waiting sends are not the ones it was drawn for: a send went out, or one was
    /// retried.
    SendsChanged,
    /// It was held for [`HOLD_SECS`] (15 minutes) and ran out.
    Expired,
    /// Its first send was less than [`FIRST_SEND_MARGIN_SECS`] (2 minutes) away.
    FirstSendSoon,
}

impl Replaced {
    /// The wire name (`draw.replaced`).
    pub fn as_str(self) -> &'static str {
        match self {
            Replaced::SendsChanged => "sends_changed",
            Replaced::Expired => "expired",
            Replaced::FirstSendSoon => "first_send_soon",
        }
    }
}

/// The answer to an ask: the card (new when none or an unknown one was given), the
/// schedule for the pace, and why it replaced the one held before, if it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub card: String,
    pub schedule: Schedule,
    pub replaced: Option<Replaced>,
}

/// Why Apply cannot take a schedule. Nothing was written. The words live here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The card is not held: the server restarted, or the card was dropped.
    UnknownCard,
    /// The vault was locked (or another opened) since the card was opened.
    SessionChanged,
    /// The current plan is another plan.
    PlanChanged,
    /// The plan id is the same but the plan was made again (a reset).
    PlanRemade,
    /// No schedule is held for this pace on the card.
    NoSchedule { dial: u8 },
    /// The waiting sends are not the ones the schedule was drawn for. Reads as the
    /// engine's own refusal ([`engine::Error::WaitingSendsChanged`]).
    SendsChanged { plan_id: i64 },
    /// The schedule was held for [`HOLD_SECS`] (15 minutes) and ran out.
    Expired,
    /// The schedule's first send is less than [`FIRST_SEND_MARGIN_SECS`] (2 minutes) away.
    FirstSendSoon,
    /// Draw again for a schedule inside the usual range: nothing was changed.
    InsideUsualRange { dial: u8 },
    /// The schedule Apply names is not the one held for the pace (it ran out or was
    /// replaced while the confirmation was open).
    NotShown { dial: u8 },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const AGAIN: &str = "nothing was moved; the card now shows a new schedule";
        match self {
            Refusal::UnknownCard => write!(f, "the server no longer holds this card's schedules (it restarted, or the card was closed) — {AGAIN}"),
            Refusal::SessionChanged => write!(f, "the vault was locked or reopened since this schedule was drawn — {AGAIN}"),
            Refusal::PlanChanged => write!(f, "the current plan is not the one this schedule was drawn for — {AGAIN}"),
            Refusal::PlanRemade => write!(f, "the plan was reset and made again since this schedule was drawn — {AGAIN}"),
            Refusal::NoSchedule { dial } => write!(f, "this card shows no schedule for pace {dial} — move the dial to it to see one; nothing was moved"),
            Refusal::SendsChanged { plan_id } => write!(f, "{}", engine::Error::WaitingSendsChanged { plan_id: *plan_id }),
            Refusal::Expired => write!(f, "this schedule ran out: a schedule is held for {} minutes — {AGAIN}", HOLD_SECS / 60),
            Refusal::FirstSendSoon => write!(f, "this schedule's first send is less than {} minutes away — {AGAIN}", FIRST_SEND_MARGIN_SECS / 60),
            Refusal::NotShown { dial } => write!(f, "the schedule shown is no longer the one held for pace {dial} — {AGAIN}"),
            Refusal::InsideUsualRange { dial } => write!(f, "this schedule at pace {dial} is inside the usual range — Draw again is only for a schedule earlier or later than usual; nothing was changed"),
        }
    }
}

/// Apply's failure: the module refused, or the writer did (the schedule stays held).
#[derive(Debug)]
pub enum ApplyError<E> {
    Refused(Refusal),
    Write(E),
}

struct Card {
    id: String,
    binding: Binding,
    held: BTreeMap<u8, Schedule>,
}

/// The schedules every open Change pace card has shown. See the module docs.
#[derive(Default)]
pub struct PaceCards {
    /// Oldest first.
    cards: VecDeque<Card>,
    /// The id of the last schedule drawn ([`Schedule::id`]).
    last_schedule: u64,
}

impl PaceCards {
    pub fn new() -> Self {
        Self::default()
    }

    /// The schedule `card` holds for `dial`, or a new one drawn now for `waiting` (the
    /// waiting sends, in waiting-send order, [`engine::Engine::waiting_order`]) and held. With no card, or one not held (or
    /// bound to another session or plan), a card is opened.
    pub fn show<R: Rng>(
        &mut self,
        card: Option<&str>,
        at: Binding,
        dial: Dial,
        waiting: &[WaitingSend],
        now: u64,
        rng: &mut R,
    ) -> Shown {
        self.prune(at);
        let idx = match card.and_then(|id| self.position(id)) {
            Some(i) => i,
            None => self.open(at, rng),
        };
        let (replaced, fresh) = match self.cards[idx].held.get(&dial.value()) {
            None => (None, true),
            Some(s) => match s.stale(waiting, now) {
                None => (None, false),
                why => (why, true),
            },
        };
        if fresh {
            self.last_schedule += 1;
            let c = &mut self.cards[idx];
            c.held.insert(dial.value(), draw(self.last_schedule, dial, waiting, now, rng));
        }
        let c = &self.cards[idx];
        Shown { card: c.id.clone(), schedule: c.held[&dial.value()].clone(), replaced }
    }

    /// Draw again: a new schedule for `dial` in place of the one `card` holds, allowed only
    /// when that one lands earlier or later than usual ([`Schedule::can_draw_again`]); inside
    /// the usual range it is refused and nothing changes. With nothing current to replace
    /// (no card, an unknown one, no schedule for the pace, or one that ran out or was drawn
    /// for other waiting sends) it answers as [`Self::show`] does, with the reason said.
    pub fn draw_again<R: Rng>(
        &mut self,
        card: Option<&str>,
        at: Binding,
        dial: Dial,
        waiting: &[WaitingSend],
        now: u64,
        rng: &mut R,
    ) -> Result<Shown, Refusal> {
        self.prune(at);
        if let Some(idx) = card.and_then(|id| self.position(id)) {
            let held = &mut self.cards[idx].held;
            if let Some(s) = held.get(&dial.value()).filter(|s| s.stale(waiting, now).is_none()) {
                if !s.can_draw_again() {
                    return Err(Refusal::InsideUsualRange { dial: dial.value() });
                }
                held.remove(&dial.value());
            }
        }
        Ok(self.show(card, at, dial, waiting, now, rng))
    }

    /// Hand the schedule `card` holds for `dial` to `write`, when it is the one the card
    /// showed (`schedule`, its [`Schedule::id`]), the card is bound to `at`, `waiting` are
    /// the sends it was drawn for and it has not run out by `now`. Once
    /// written, the card's schedules are all dropped (the plan's sends have new windows, so
    /// none still fits); the card stays open. A refusal or a writer's error leaves
    /// everything held, so the next ask replaces a schedule that ran out and says why.
    #[allow(clippy::too_many_arguments)] // the card, what it is bound to, the schedule named, the clock and the writer
    pub fn apply<T, E>(
        &mut self,
        card: &str,
        at: Binding,
        dial: Dial,
        schedule: u64,
        waiting: &[WaitingSend],
        now: u64,
        write: impl FnOnce(&DrawForSends) -> Result<T, E>,
    ) -> Result<T, ApplyError<E>> {
        let refused = |r| Err(ApplyError::Refused(r));
        let Some(idx) = self.position(card) else {
            self.prune(at);
            return refused(Refusal::UnknownCard);
        };
        let b = self.cards[idx].binding;
        let mismatch = if b.generation != at.generation {
            Some(Refusal::SessionChanged)
        } else if b.plan_id != at.plan_id {
            Some(Refusal::PlanChanged)
        } else if b.plan_created_at != at.plan_created_at {
            Some(Refusal::PlanRemade)
        } else {
            None
        };
        self.prune(at);
        if let Some(r) = mismatch {
            return refused(r);
        }
        let idx = self.position(card).expect("a card bound to `at` survives the prune");
        let c = &mut self.cards[idx];
        let Some(held) = c.held.get(&dial.value()) else {
            return refused(Refusal::NoSchedule { dial: dial.value() });
        };
        if held.id != schedule {
            return refused(Refusal::NotShown { dial: dial.value() });
        }
        match held.stale(waiting, now) {
            None => {}
            Some(Replaced::SendsChanged) => return refused(Refusal::SendsChanged { plan_id: at.plan_id }),
            Some(Replaced::Expired) => return refused(Refusal::Expired),
            Some(Replaced::FirstSendSoon) => return refused(Refusal::FirstSendSoon),
        }
        let out = write(&held.for_sends()).map_err(ApplyError::Write)?;
        c.held.clear();
        Ok(out)
    }

    fn position(&self, id: &str) -> Option<usize> {
        self.cards.iter().position(|c| c.id == id)
    }

    fn open<R: Rng>(&mut self, at: Binding, rng: &mut R) -> usize {
        while self.cards.len() >= MAX_CARDS {
            self.cards.pop_front();
        }
        let id = format!("{:032x}", rng.gen::<u128>());
        self.cards.push_back(Card { id, binding: at, held: BTreeMap::new() });
        self.cards.len() - 1
    }

    /// Drop every card bound to another session or plan.
    fn prune(&mut self, at: Binding) {
        self.cards.retain(|c| c.binding == at);
    }
}

/// A new schedule for `waiting` at `dial`, anchored at `now`, in the order those sends keep
/// ([`Draw::in_order`]) and placed against the usual
/// range for its size and pace. A draw whose first send opens less than
/// [`FIRST_SEND_MARGIN_SECS`] from now is drawn again until it clears (Leo, 2026-12-04:
/// about 1 draw in 300 at pace 1), so the card never shows a schedule that cannot be
/// applied.
fn draw<R: Rng>(id: u64, dial: Dial, waiting: &[WaitingSend], now: u64, rng: &mut R) -> Schedule {
    let usual = usual_send_range(waiting.len(), dial);
    let places: Vec<Place> = waiting.iter().map(|s| s.place).collect();
    loop {
        let draw = Draw::pace_with(waiting.len(), dial, now, rng).in_order(&places);
        let position = draw.position(now, &usual);
        let s = Schedule { id, dial, drawn_at: now, position, sends: waiting.to_vec(), draw };
        if s.stale(waiting, now).is_none() {
            return s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    const NOW: u64 = 1_800_000_000;
    const AT: Binding = Binding { generation: 3, plan_id: 7, plan_created_at: 1_799_000_000 };
    const SENDS: [WaitingSend; 3] = [send(11), send(12), send(13)];

    /// A waiting send whose place in the order is free.
    const fn send(id: i64) -> WaitingSend {
        WaitingSend { id, place: Place { goes_first: false, part_of: None } }
    }

    fn pace(v: u8) -> Dial {
        Dial::new(v).unwrap()
    }

    fn rng() -> StdRng {
        StdRng::seed_from_u64(42)
    }

    /// Apply through a writer that records what it was given.
    fn apply(cards: &mut PaceCards, card: &str, at: Binding, dial: u8, schedule: u64, waiting: &[WaitingSend], now: u64) -> Result<DrawForSends, Refusal> {
        cards.apply(card, at, pace(dial), schedule, waiting, now, |d| Ok::<_, ()>(d.clone())).map_err(|e| match e {
            ApplyError::Refused(r) => r,
            ApplyError::Write(()) => unreachable!(),
        })
    }

    #[test]
    fn a_shown_schedule_is_a_draw_for_the_waiting_sends_from_now() {
        let mut cards = PaceCards::new();
        let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut rng());
        assert_eq!(shown.replaced, None);
        assert_eq!(shown.schedule.dial, pace(6));
        assert_eq!(shown.schedule.drawn_at, NOW);
        assert_eq!(shown.schedule.draw().len(), 3);
        // Every window opens at least one minimum gap (17 s) after it was drawn.
        assert!(shown.schedule.draw().windows().iter().all(|&(nb, na)| nb >= 1_800_000_017 && na > nb), "{shown:?}");
        let by_opening = shown.schedule.windows_by_opening();
        assert!(by_opening.windows(2).all(|w| w[0].1 <= w[1].1), "{by_opening:?}");
    }

    /// key-exposure 08: the schedule shown, and one drawn again, keeps the sends that go first
    /// on the earliest windows, names the send each window goes to, and is what Apply writes.
    #[test]
    fn a_shown_schedule_and_one_drawn_again_keep_the_sends_that_go_first() {
        let first = |id| WaitingSend { id, place: Place { goes_first: true, part_of: None } };
        let waiting = [send(11), first(12), send(13), first(14)];
        let (mut leaders, mut again) = (std::collections::BTreeSet::new(), 0);
        for seed in 0..60 {
            let mut cards = PaceCards::new();
            let mut g = StdRng::seed_from_u64(seed);
            let mut shown = cards.show(None, AT, pace(6), &waiting, NOW, &mut g);
            if shown.schedule.can_draw_again() {
                shown = cards.draw_again(Some(&shown.card), AT, pace(6), &waiting, NOW, &mut g).unwrap();
                again += 1;
            }
            let listed = shown.schedule.windows_by_opening();
            let mut lead = [listed[0].0, listed[1].0];
            leaders.insert(lead[0]);
            lead.sort_unstable();
            assert_eq!(lead, [12, 14], "seed {seed}: {listed:?}");
            let written = apply(&mut cards, &shown.card, AT, 6, shown.schedule.id, &waiting, NOW).unwrap();
            assert_eq!(written.sends, [11, 12, 13, 14]);
            for (id, nb, na) in listed {
                let at = written.sends.iter().position(|&s| s == id).unwrap();
                assert_eq!(written.windows[at], (nb, na), "seed {seed}, send {id}");
            }
        }
        assert_eq!(leaders.into_iter().collect::<Vec<_>>(), [12, 14], "shuffled inside the part");
        assert!(again > 0, "Draw again was seen");
    }

    #[test]
    fn the_same_card_and_pace_give_the_same_schedule_even_after_another_pace() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let first = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        let other = cards.show(Some(&first.card), AT, pace(5), &SENDS, NOW + 5, &mut g);
        let again = cards.show(Some(&first.card), AT, pace(6), &SENDS, NOW + 10, &mut g);
        assert_eq!(other.card, first.card);
        assert_eq!(again, first, "moving the dial away and back shows the same schedule");
        assert_ne!(other.schedule.draw(), first.schedule.draw());
    }

    #[test]
    fn a_new_card_gives_a_new_schedule() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let one = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        let two = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        assert_ne!(two.card, one.card);
        assert_ne!(two.schedule.draw(), one.schedule.draw());
    }

    #[test]
    fn an_ask_with_an_unknown_card_or_one_bound_elsewhere_opens_a_card() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let unknown = cards.show(Some("not-a-card"), AT, pace(6), &SENDS, NOW, &mut g);
        assert_ne!(unknown.card, "not-a-card");
        assert_eq!(unknown.replaced, None);
        let next_session = Binding { generation: 4, ..AT };
        let moved = cards.show(Some(&unknown.card), next_session, pace(6), &SENDS, NOW, &mut g);
        assert_ne!(moved.card, unknown.card, "a card of another session is not reused");
        assert_eq!(moved.replaced, None);
    }

    #[test]
    fn changed_waiting_sends_replace_the_schedule_and_say_so() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let first = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        // Send 11 went out.
        let after = cards.show(Some(&first.card), AT, pace(6), &[send(12), send(13)], NOW + 60, &mut g);
        assert_eq!(after.card, first.card);
        assert_eq!(after.replaced, Some(Replaced::SendsChanged));
        assert_eq!(after.schedule.drawn_at, 1_800_000_060);
        // Asked again with the same sends, it is simply held.
        let again = cards.show(Some(&first.card), AT, pace(6), &[send(12), send(13)], NOW + 90, &mut g);
        assert_eq!((again.replaced, &again.schedule), (None, &after.schedule));
        assert_eq!(apply(&mut cards, &first.card, AT, 6, after.schedule.id, &[send(12), send(13)], NOW + 90).unwrap().sends, vec![12, 13], "drawn for the sends waiting now");
    }

    #[test]
    fn apply_hands_over_exactly_the_shown_schedule_once() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        let other = cards.show(Some(&shown.card), AT, pace(4), &SENDS, NOW, &mut g);
        let given = apply(&mut cards, &shown.card, AT, 6, shown.schedule.id, &SENDS, NOW).unwrap();
        assert_eq!(given.sends, vec![11, 12, 13]);
        assert_eq!(given.windows, shown.schedule.draw().windows());
        // Single use: it is gone, and so is every other schedule on the card (the
        // written windows reorder the waiting sends, so none of them fits any more).
        assert_eq!(apply(&mut cards, &shown.card, AT, 6, shown.schedule.id, &SENDS, NOW), Err(Refusal::NoSchedule { dial: 6 }));
        assert_eq!(apply(&mut cards, &shown.card, AT, 4, other.schedule.id, &SENDS, NOW), Err(Refusal::NoSchedule { dial: 4 }));
        let fresh = cards.show(Some(&shown.card), AT, pace(4), &SENDS, NOW + 5, &mut g);
        assert_eq!(fresh.card, shown.card, "the card stays open");
        assert_eq!(fresh.replaced, None);
        assert_ne!(fresh.schedule, other.schedule);
    }

    #[test]
    fn apply_refuses_a_schedule_other_than_the_one_shown_and_writes_nothing() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let shown = cards.show(None, AT, pace(10), &SENDS, NOW, &mut g);
        assert_eq!(shown.schedule.id, 1);
        // While the confirmation dialog is open the schedule runs out and the card's
        // timer asks again: the card now holds another schedule for the pace.
        let held = cards.show(Some(&shown.card), AT, pace(10), &SENDS, NOW + 900, &mut g);
        assert_eq!((held.schedule.id, held.replaced), (2, Some(Replaced::Expired)));
        // Apply of the one the dialog showed is refused; the writer is never reached.
        let got = cards.apply(&shown.card, AT, pace(10), 1, &SENDS, NOW + 910, |_| Err::<(), _>("writer reached"));
        assert!(matches!(got, Err(ApplyError::Refused(Refusal::NotShown { dial: 10 }))), "{got:?}");
        assert_eq!(
            Refusal::NotShown { dial: 10 }.to_string(),
            "the schedule shown is no longer the one held for pace 10 — nothing was moved; the card now shows a new schedule"
        );
        // The held one stays held and applies under its own identity.
        assert_eq!(apply(&mut cards, &shown.card, AT, 10, 2, &SENDS, NOW + 910).unwrap().windows, held.schedule.draw().windows());
    }

    #[test]
    fn a_writer_refusal_leaves_the_schedule_held() {
        let mut cards = PaceCards::new();
        let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut rng());
        let out: Result<(), _> = cards.apply(&shown.card, AT, pace(6), shown.schedule.id, &SENDS, NOW, |_| Err("a send is going out"));
        assert!(matches!(out, Err(ApplyError::Write("a send is going out"))), "{out:?}");
        assert_eq!(apply(&mut cards, &shown.card, AT, 6, shown.schedule.id, &SENDS, NOW).unwrap().windows, shown.schedule.draw().windows());
    }

    #[test]
    fn apply_refuses_each_reason_with_its_own_words() {
        let mut g = rng();
        let opened = |g: &mut StdRng| {
            let mut cards = PaceCards::new();
            let card = cards.show(None, AT, pace(6), &SENDS, NOW, g).card;
            (cards, card)
        };
        // (name, binding asked with, pace, waiting sends, refusal, its words)
        type Case<'a> = (&'a str, Binding, u8, &'a [WaitingSend], Refusal, &'a str);
        let cases: [Case; 6] = [
            ("unknown card", AT, 6, &SENDS, Refusal::UnknownCard,
             "the server no longer holds this card's schedules (it restarted, or the card was closed) — nothing was moved; the card now shows a new schedule"),
            ("generation", Binding { generation: 4, ..AT }, 6, &SENDS, Refusal::SessionChanged,
             "the vault was locked or reopened since this schedule was drawn — nothing was moved; the card now shows a new schedule"),
            ("plan id", Binding { plan_id: 8, ..AT }, 6, &SENDS, Refusal::PlanChanged,
             "the current plan is not the one this schedule was drawn for — nothing was moved; the card now shows a new schedule"),
            ("creation time", Binding { plan_created_at: 1_799_000_500, ..AT }, 6, &SENDS, Refusal::PlanRemade,
             "the plan was reset and made again since this schedule was drawn — nothing was moved; the card now shows a new schedule"),
            ("no schedule for the pace", AT, 5, &SENDS, Refusal::NoSchedule { dial: 5 },
             "this card shows no schedule for pace 5 — move the dial to it to see one; nothing was moved"),
            ("sends changed", AT, 6, &[send(12), send(13)], Refusal::SendsChanged { plan_id: 7 },
             "the waiting sends changed since this schedule was drawn — nothing was moved"),
        ];
        for (name, at, dial, waiting, want, words) in cases {
            let (mut cards, card) = opened(&mut g);
            let card = if want == Refusal::UnknownCard { "not-a-card".to_string() } else { card };
            // A fresh card's first schedule is schedule 1.
            let got = apply(&mut cards, &card, at, dial, 1, waiting, NOW);
            assert_eq!(got, Err(want), "{name}");
            assert_eq!(want.to_string(), words, "{name}");
        }
    }

    // Three sends at pace 6 usually send their last one 32847..156062 s after the change.
    // On these seeds the card's first schedule sends its last one (s after `NOW`):
    // seed 1 → 44817 (usual), seed 11 → 19101 (early), seed 18 → 162942 (late).

    #[test]
    fn a_shown_schedule_says_where_it_lands_against_the_usual_range() {
        for (seed, last_send_secs, want, can_draw_again) in [
            (1u64, 44817i64, Position::Usual, false),
            (11, 19101, Position::Early, true),
            (18, 162942, Position::Late, true),
        ] {
            let mut cards = PaceCards::new();
            let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut StdRng::seed_from_u64(seed));
            assert_eq!(shown.schedule.draw().last_opens_at(), Some(1_800_000_000 + last_send_secs), "seed {seed}");
            assert_eq!(shown.schedule.position, want, "seed {seed}");
            assert_eq!(shown.schedule.can_draw_again(), can_draw_again, "seed {seed}");
        }
    }

    #[test]
    fn draw_again_inside_the_usual_range_is_refused_and_changes_nothing() {
        let mut cards = PaceCards::new();
        let mut g = StdRng::seed_from_u64(1);
        let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        let refused = cards.draw_again(Some(&shown.card), AT, pace(6), &SENDS, NOW + 30, &mut g);
        assert_eq!(refused, Err(Refusal::InsideUsualRange { dial: 6 }));
        assert_eq!(
            Refusal::InsideUsualRange { dial: 6 }.to_string(),
            "this schedule at pace 6 is inside the usual range — Draw again is only for a schedule earlier or later than usual; nothing was changed"
        );
        let again = cards.show(Some(&shown.card), AT, pace(6), &SENDS, NOW + 60, &mut g);
        assert_eq!(again, shown, "the schedule is unchanged");
    }

    #[test]
    fn draw_again_outside_the_usual_range_replaces_the_schedule_for_that_pace() {
        for seed in [11u64, 18] {
            let mut cards = PaceCards::new();
            let mut g = StdRng::seed_from_u64(seed);
            let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
            let other = cards.show(Some(&shown.card), AT, pace(4), &SENDS, NOW, &mut g);
            let new = cards.draw_again(Some(&shown.card), AT, pace(6), &SENDS, NOW + 30, &mut g).unwrap();
            assert_eq!(new.card, shown.card, "seed {seed}");
            assert_eq!(new.replaced, None, "asked for, so no reason line (seed {seed})");
            assert_eq!(new.schedule.drawn_at, 1_800_000_030, "seed {seed}");
            assert_ne!(new.schedule.draw(), shown.schedule.draw(), "seed {seed}");
            // Returning to the pace shows the new one; the other pace is untouched.
            assert_eq!(cards.show(Some(&shown.card), AT, pace(4), &SENDS, NOW + 40, &mut g), other, "seed {seed}");
            assert_eq!(cards.show(Some(&shown.card), AT, pace(6), &SENDS, NOW + 50, &mut g), new, "seed {seed}");
            assert_eq!(apply(&mut cards, &shown.card, AT, 6, new.schedule.id, &SENDS, NOW + 60).unwrap().windows, new.schedule.draw().windows(), "seed {seed}");
        }
    }

    #[test]
    fn draw_again_on_an_unknown_card_opens_one_like_an_ask() {
        let mut cards = PaceCards::new();
        let shown = cards.draw_again(Some("not-a-card"), AT, pace(6), &SENDS, NOW, &mut StdRng::seed_from_u64(1)).unwrap();
        assert_ne!(shown.card, "not-a-card");
        assert_eq!(shown.replaced, None);
    }

    #[test]
    fn draw_again_on_a_usual_schedule_that_ran_out_answers_a_new_one_and_says_why() {
        let mut cards = PaceCards::new();
        let mut g = StdRng::seed_from_u64(1);
        let shown = cards.show(None, AT, pace(6), &SENDS, NOW, &mut g);
        assert_eq!(shown.schedule.position, Position::Usual);
        // 15 minutes later it ran out: not refused, replaced like any ask, with the reason.
        let new = cards.draw_again(Some(&shown.card), AT, pace(6), &SENDS, NOW + 900, &mut g).unwrap();
        assert_eq!((new.card.as_str(), new.replaced), (shown.card.as_str(), Some(Replaced::Expired)));
        assert_eq!(new.schedule.drawn_at, 1_800_000_900);
    }

    #[test]
    fn the_card_bound_drops_the_oldest_first() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        let shown: Vec<Shown> = (0..=MAX_CARDS).map(|_| cards.show(None, AT, pace(6), &SENDS, NOW, &mut g)).collect();
        assert_eq!(apply(&mut cards, &shown[0].card, AT, 6, shown[0].schedule.id, &SENDS, NOW), Err(Refusal::UnknownCard), "the oldest was dropped");
        for s in &shown[1..] {
            assert!(apply(&mut cards, &s.card, AT, 6, s.schedule.id, &SENDS, NOW).is_ok(), "card {} is still held", s.card);
        }
    }

    #[test]
    fn a_schedule_is_held_for_15_minutes_then_replaced_as_expired() {
        let mut cards = PaceCards::new();
        let mut g = rng();
        // Pace 10: the first send is far away, so only the 15 minutes count here.
        let first = cards.show(None, AT, pace(10), &SENDS, NOW, &mut g);
        let held = cards.show(Some(&first.card), AT, pace(10), &SENDS, NOW + 899, &mut g);
        assert_eq!((held.replaced, &held.schedule), (None, &first.schedule), "held just before 15 minutes");
        let after = cards.show(Some(&first.card), AT, pace(10), &SENDS, NOW + 900, &mut g);
        assert_eq!(after.replaced, Some(Replaced::Expired));
        assert_eq!(after.schedule.drawn_at, 1_800_000_900);
        assert_eq!(Replaced::Expired.as_str(), "expired");
    }

    #[test]
    fn a_schedule_whose_first_send_is_under_2_minutes_away_is_replaced() {
        let mut cards = PaceCards::new();
        let mut g = StdRng::seed_from_u64(8);
        // Seed 8 at pace 1: the first send opens 496 s after it was drawn, so the schedule
        // runs out 2 minutes before that, before its 15 minutes.
        let first = cards.show(None, AT, pace(1), &SENDS, NOW, &mut g);
        assert_eq!(first.schedule.draw().first_opens_at(), Some(1_800_000_496));
        assert_eq!(first.schedule.expires_at(), 1_800_000_376);
        let held = cards.show(Some(&first.card), AT, pace(1), &SENDS, NOW + 375, &mut g);
        assert_eq!((held.replaced, &held.schedule), (None, &first.schedule), "held just before");
        let after = cards.show(Some(&first.card), AT, pace(1), &SENDS, NOW + 376, &mut g);
        assert_eq!(after.replaced, Some(Replaced::FirstSendSoon));
        assert_eq!(after.schedule.drawn_at, 1_800_000_376);
        assert_eq!(Replaced::FirstSendSoon.as_str(), "first_send_soon");
    }

    #[test]
    fn a_draw_whose_first_send_opens_under_2_minutes_away_is_drawn_again() {
        let mut cards = PaceCards::new();
        // Seed 120 at pace 1: the first draw's first send opens 62 s after it was drawn,
        // too soon to show; the card shows the next draw instead.
        let shown = cards.show(None, AT, pace(1), &SENDS, NOW, &mut StdRng::seed_from_u64(120));
        assert_eq!(shown.schedule.drawn_at, NOW);
        assert_eq!(shown.schedule.draw().first_opens_at(), Some(1_800_003_284), "the second draw, not the one at +62 s");
    }

    #[test]
    fn apply_refuses_a_schedule_that_ran_out_for_each_reason_and_leaves_it_to_be_replaced() {
        // (name, pace, seed, when Apply is pressed, refusal, its words, the reason the next ask gives)
        type Case<'a> = (&'a str, u8, u64, u64, Refusal, &'a str, Replaced);
        let cases: [Case; 2] = [
            ("15 minutes", 10, 42, NOW + 900, Refusal::Expired,
             "this schedule ran out: a schedule is held for 15 minutes — nothing was moved; the card now shows a new schedule",
             Replaced::Expired),
            // Seed 8 at pace 1: the first send opens at +496 s, so the schedule runs out at +376 s.
            ("first send soon", 1, 8, NOW + 376, Refusal::FirstSendSoon,
             "this schedule's first send is less than 2 minutes away — nothing was moved; the card now shows a new schedule",
             Replaced::FirstSendSoon),
        ];
        for (name, dial, seed, at_press, want, words, then) in cases {
            let mut cards = PaceCards::new();
            let mut g = StdRng::seed_from_u64(seed);
            let shown = cards.show(None, AT, pace(dial), &SENDS, NOW, &mut g);
            let just_before = cards.apply(&shown.card, AT, pace(dial), shown.schedule.id, &SENDS, at_press - 1, |_| Err::<(), _>("writer reached"));
            assert!(matches!(just_before, Err(ApplyError::Write("writer reached"))), "{name}: held just before");
            let got = apply(&mut cards, &shown.card, AT, dial, shown.schedule.id, &SENDS, at_press);
            assert_eq!(got, Err(want), "{name}");
            assert_eq!(want.to_string(), words, "{name}");
            let next = cards.show(Some(&shown.card), AT, pace(dial), &SENDS, at_press, &mut g);
            assert_eq!(next.replaced, Some(then), "{name}: the card says why it shows a new one");
        }
    }

    #[test]
    fn a_schedule_expires_15_minutes_after_it_was_drawn_when_its_first_send_is_later() {
        let mut cards = PaceCards::new();
        let shown = cards.show(None, AT, pace(10), &SENDS, NOW, &mut rng());
        assert_eq!(shown.schedule.expires_at(), 1_800_000_900);
    }
}
