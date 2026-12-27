//! Address groups (ADR 0001, key-exposure decisions 6 to 8): the unit the planner plans.
//!
//! All the coins a plan moves from one source address leave in one send, because the address
//! already links them and the first of them to leave shows the key of the rest. Coins of
//! different addresses never share a send. This module is the one place that decides which
//! coins those are; the planner sees groups only.
//!
//! The one exception is size (decision 9): a group whose transaction the network would not
//! relay leaves in several sends, its [parts](AddressGroup::parts), next to each other in the
//! order. The planner orders whole groups and only then takes them apart.

use crate::plan::{exceeds_coin_fee_limit, input_vbytes, LARGEST_INPUTS_VB};
use crate::types::{InputUtxo, KeyExposure, SkippedCoin, SkipReason};

/// The coins a plan moves from one source address: one coin, or several. One send spends them,
/// or one per part when they are too many for one transaction.
#[derive(Debug, Clone)]
pub(crate) struct AddressGroup {
    /// Largest first, then by outpoint.
    coins: Vec<InputUtxo>,
}

/// Whether a plan sends the coins of one address in more sends than they need, as a plan made
/// before ADR 0001 can. `sends` are the coins of each send. Parts of a group split for its size
/// are not apart, and coins whose address is not known are not counted.
pub fn sends_an_address_apart(sends: &[Vec<InputUtxo>]) -> bool {
    let mut by_address: std::collections::HashMap<&str, (usize, AddressGroup)> = std::collections::HashMap::new();
    for send in sends {
        let mut here = std::collections::HashSet::new();
        for coin in send {
            let Some(address) = coin.address.as_deref() else { continue };
            let (count, all) = by_address.entry(address).or_insert_with(|| (0, AddressGroup { coins: Vec::new() }));
            *count += usize::from(here.insert(address));
            all.coins.push(coin.clone());
        }
    }
    by_address.values().any(|(count, all)| *count > all.parts().len())
}

impl AddressGroup {
    /// The groups `coins` form when a transaction pays `sat_per_vb`, and the coins that stay
    /// behind because they are not worth the input they would add to a group.
    ///
    /// A coin whose address is not known is a group of its own. So is a coin that is alone on
    /// its address, whatever its size: the planner then judges it as it judges every group,
    /// as a whole. Since each joined coin pays for its own input, joining never makes a group
    /// less worth moving, so a group refused as a whole has no part that could have gone.
    ///
    /// Groups come largest first, then by outpoint: a stable order for one set of coins, for
    /// the planner to shuffle.
    pub(crate) fn form(coins: &[InputUtxo], sat_per_vb: f64) -> (Vec<Self>, Vec<SkippedCoin>) {
        let mut groups: Vec<Self> = Vec::new();
        let mut at: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for coin in coins {
            match coin.address.as_deref().and_then(|a| at.get(a)) {
                Some(&i) => groups[i].coins.push(coin.clone()),
                None => {
                    if let Some(a) = coin.address.as_deref() {
                        at.insert(a, groups.len());
                    }
                    groups.push(Self { coins: vec![coin.clone()] });
                }
            }
        }
        let mut left_behind = Vec::new();
        for group in groups.iter_mut().filter(|g| g.coins.len() > 1) {
            group.coins.retain(|c| {
                let own_input = (input_vbytes(c.script_type) as f64 * sat_per_vb).ceil() as u64;
                let joins = !exceeds_coin_fee_limit(c.amount_sats, own_input);
                if !joins {
                    left_behind.push(SkippedCoin {
                        outpoint: c.outpoint.clone(),
                        amount_sats: c.amount_sats,
                        reason: SkipReason::Uneconomical,
                    });
                }
                joins
            });
        }
        groups.retain(|g| !g.coins.is_empty());
        for g in &mut groups {
            // The coins share one key: one coin that shows it speaks for all; short of that,
            // one that is not known leaves them all not known.
            let any = |e| g.coins.iter().any(|c| c.key_exposure == e);
            let shared = [KeyExposure::Visible, KeyExposure::NotKnown].into_iter().find(|e| any(*e)).unwrap_or(KeyExposure::Hidden);
            g.coins.iter_mut().for_each(|c| c.key_exposure = shared);
            g.coins.sort_by(|a, b| b.amount_sats.cmp(&a.amount_sats).then_with(|| a.outpoint.cmp(&b.outpoint)));
        }
        groups.sort_by(|a, b| b.amount_sats().cmp(&a.amount_sats()).then_with(|| a.name().cmp(b.name())));
        (groups, left_behind)
    }

    /// The coins, largest first.
    pub(crate) fn coins(&self) -> &[InputUtxo] {
        &self.coins
    }

    /// The outpoint that stands for the group: its largest coin's.
    pub(crate) fn name(&self) -> &str {
        &self.coins[0].outpoint
    }

    /// The key exposure of the group's address: [`Self::form`] gave every coin the same one.
    pub(crate) fn key_exposure(&self) -> KeyExposure {
        self.coins[0].key_exposure
    }

    /// What the group is worth, sats.
    pub(crate) fn amount_sats(&self) -> u64 {
        self.coins.iter().map(|c| c.amount_sats).sum()
    }

    /// What its inputs add to a transaction, vbytes.
    pub(crate) fn input_vbytes(&self) -> u64 {
        self.coins.iter().map(|c| input_vbytes(c.script_type)).sum()
    }

    /// The group as the sends that move it: itself, or, only where one transaction would pass
    /// the network's standard size limit, the fewest parts that each stay under it. The coins
    /// are dealt out in turn, so the parts have about the same number of coins and are worth
    /// about the same. Together they hold every coin.
    pub(crate) fn parts(&self) -> Vec<Self> {
        let widest = self.coins.iter().map(|c| input_vbytes(c.script_type)).max().unwrap_or(1);
        let n = if self.input_vbytes() <= LARGEST_INPUTS_VB {
            1
        } else {
            self.coins.len().div_ceil((LARGEST_INPUTS_VB / widest) as usize)
        };
        (0..n).map(|k| Self { coins: self.coins.iter().skip(k).step_by(n).cloned().collect() }).collect()
    }

    /// Takes the part named `name` out of the group and returns its coins; `None` when no part
    /// has that name. The group may be empty afterwards.
    pub(crate) fn take_part(&mut self, name: &str) -> Option<Vec<InputUtxo>> {
        let part = self.parts().into_iter().find(|p| p.name() == name)?;
        self.coins.retain(|c| part.coins.iter().all(|p| p.outpoint != c.outpoint));
        Some(part.coins)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.coins.is_empty()
    }
}
