//! The diagnostic log (D113): an activity-log export that can be shared to find out what
//! went wrong, without the migration in it.
//!
//! The full export (`GET /events/export`, D92) ties the old wallet to the new one — txids,
//! addresses, amounts, timing, the servers used. This file keeps what diagnosing needs (the
//! errors and warnings, connection health, the heartbeat, the failures and holds) and leaves
//! out what finds the transactions:
//!
//! - **Event kinds are an allowlist** ([`KEEP`]). Successes that describe the migration (a
//!   transaction built, signed, sent, confirmed; a plan made; a wallet imported or synced)
//!   are left out, and a kind nobody classified is left out too — a new kind fails closed.
//! - **Every kept detail is scrubbed** ([`Scrubber`]): `key=value` fields whose key names a
//!   txid, an amount, a fee, a height, a time or a window lose their value; in the remaining
//!   text, hex runs, addresses, extended keys, derivation paths, dates and clock times, and
//!   every number of three digits or more are replaced. Servers become pseudonyms that stay
//!   the same within the file (`node`, `onion-03`): the set of servers a vault chose is its
//!   own, and a server that received a transaction could match "my server, that minute".
//! - **No wall-clock time anywhere.** Times are offsets from the vault's first event, to the
//!   minute. A failed send attempt sits seconds before the send that worked; with a date on
//!   it, anyone holding the network's first-seen times could match it to a transaction.
//! - **No number of transactions** (D192). Lines that speak about the migration ([`counts_sends`])
//!   lose their counts, a list of row numbers loses its members, and a broadcast server its
//!   number of connections: one send is one connection.
//! - **A last check on the whole document** ([`leaks`]) refuses the download if a txid-length
//!   hex run, an onion address, an address, an extended key or the vault's name survived.

use std::collections::BTreeMap;

/// The event kinds the diagnostic log keeps. Everything else is left out.
pub(crate) const KEEP: &[&str] = &[
    // The app's own errors and warnings, what it refused or failed, what the page hit.
    "log.error", "log.warn", "api.refused", "api.failed", "ui.error", "ui.error_shown",
    // Sessions and the heartbeat.
    "app.stopped", "vault.opened", "vault.locked", "vault.log_exported", "vault.backup_downloaded", "app.digest",
    // D122: the screen locked while the plan sends in the background, and opened again.
    "vault.screen_locked", "vault.screen_unlocked",
    // D123: the key saved on the box so the plan keeps sending after a restart, and the
    // vault opening by itself after one.
    "vault.resume_key_saved", "vault.resume_key_removed", "vault.resumed_after_restart",
    "engine.paused", "engine.resumed", "engine.pause_restored", "engine.tick_refused",
    "engine.recovered_building",
    "scheduler.backend_unreachable", "scheduler.backend_restored", "scheduler.downtime",
    "scheduler.catch_up", "scheduler.backlog", "scheduler.broadcast_paced",
    "scheduler.broadcast_failures", "scheduler.expired_signed",
    // Connections: the node, Tor, the broadcast pool, the server directory.
    "chain.probe", "chain.node_changed", "chain.header_check_failed", "chain.header_note",
    "chain.headers_unreachable", "chain.rotation_failed", "chain.rotation_restored",
    "chain.broadcast_server_skipped", "chain.broadcast_server_relay_floor",
    "chain.scan_suspicious", "chain.clearnet_ack", "chain.electrum_local", "chain.tor_enabled",
    "chain.node_private_broadcast",
    // D122: a send held because its server was still catching up after a restart.
    "chain.send_server_catching_up", "chain.send_server_caught_up",
    "pool.discovery_started", "pool.discovered",
    // Failures and holds — what went wrong with a transaction, not which one it was.
    "tx.broadcast_attempt_failed", "tx.broadcast_failed", "tx.broadcast_unknown",
    "tx.rebroadcast_failed", "tx.resend_unreachable", "tx.send_aborted", "tx.sign_failed",
    "tx.sign_verification_failed", "tx.build_failed", "tx.stuck", "tx.resend_blocked", "tx.fee_below_market",
    "tx.conflicted", "tx.contested", "tx.conflict_lost", "tx.conflict_released",
    "tx.failed_but_mined", "tx.failed_input_spent_elsewhere", "tx.reorged", "tx.reorg_suspected",
    "tx.exposed_archived",
    // D122: a send refused because the node was not ready — not a strike.
    "tx.send_node_not_ready",
    // D124: a send stopped because a new address it pays was already used, and what the
    // user chose; the check before a send unable to run, and running again. No address,
    // no txid in any of them.
    "tx.send_stopped_address_used", "tx.sent_anyway_address_used", "tx.not_sent_address_used",
    "chain.address_check_unavailable", "chain.address_check_restored", "chain.address_check_skipped",
    "plan.fee_fallback", "plan.fee_warning", "plan.fee_clamped", "plan.fee_floored",
    "plan.freshness_unchecked", "plan.verification_failed", "plan.reset", "plan.redraw",
    "wallet.sync_failed",
    // paste-key-account 06: a source scan's first try got no answer or lost its connection
    // and a second try began: the script type and the reason, no address.
    "wallet.sync_second_try",
    // D155: a scan's list was not recorded because the coin list had changed while it
    // read. Who scanned (the user or the beat), nothing else.
    "wallet.scan_not_recorded",
    // Decision #20 (D118): a multisig source was imported — the policy shape (`threshold`,
    // `n`) only. Its per-transaction signatures (`tx.partially_signed`) are left out.
    "wallet.imported_multisig_source",
    // First-run onboarding completion (non-sensitive boolean, never carries URLs).
    "onboarding.completed",
];

/// Kinds deliberately left out (and the settings keys that share the dotted naming), so a
/// test can tell a kind someone decided about from one nobody did.
#[cfg(test)]
const LEFT_OUT: &[&str] = &[
    // The migration itself. A successful request is too: one `submit-signed` per transaction
    // counts them, and a build's duration grows with the plan.
    "api.done",
    "tx.built", "tx.build_all", "tx.held", "tx.signed", "tx.signed_trezor", "tx.submit_batch",
    // One row per multisig transaction per signature added (decision #20): kept, the file
    // would count the plan's transactions and time each signing session to the minute. A
    // paste that is refused is still kept (`api.refused`, `tx.sign_verification_failed`).
    "tx.partially_signed",
    "tx.broadcast", "tx.rebroadcast", "tx.broadcast_recovered", "tx.mempool_check",
    // D133: written in the same minute as the late send it follows — kept, it would time a send.
    "scheduler.late_send_gap_kept",
    "tx.confirming", "tx.confirmed", "tx.reconfirmed", "tx.conflict_won", "tx.retried",
    "plan.generated", "plan.reviewed", "plan.started", "plan.rescheduled", "plan.repaced", "plan.selection",
    "plan.whole_coins", "plan.dust_skipped", "plan.stale_addresses_skipped",
    "plan.unconfirmed_skipped", "plan.address_split", "plan.verified", "plan.complete", "plan.completed",
    // One row per send made by hand.
    "engine.tick",
    "scheduler.broadcast", "scheduler.confirmed", "engine.spent_inputs_pruned",
    "wallet.imported", "wallet.imported_trezor", "wallet.replaced", "wallet.discover",
    "wallet.synced", "wallet.utxos_pruned", "wallet.same_fingerprint", "wallet.multisig_verified",
    "device.passphrase_protection", "chain.pool_last_server",
    // Written once per send when Tor rotation is on: it would mark when each send left.
    "chain.identity_rotated",
    // Settings and preferences: the price, the explorer — nothing to diagnose.
    "ui.price_changed", "ui.price_manual", "ui.price_mode", "ui.price_source",
    "ui.explorer_base", "ui.explorer_changed",
    // Setting key, never an event: remembers which plan's landfall scene was shown.
    "ui.landfall_shown_plan",
    // Settings keys, not event kinds.
    "chain.electrum_url", "chain.broadcast_pool", "chain.broadcast_electrum_url",
    "chain.discovered_pool", "chain.pool_health", "chain.tor_auth_kind", "chain.tor_control_addr",
    "vault.network", "vault.uuid", "vault.db",
    // Field names inside a `log.*` detail.
    "log.file", "log.line", "log.module_path", "log.target",
];

pub(crate) fn keeps(kind: &str) -> bool {
    KEEP.contains(&kind)
}

/// The kinds whose text can say how many transactions there are: what the page and the app
/// answered about them, and what happened to them. The lines about connections and the
/// heartbeat are not here; their numbers are what diagnosing needs.
fn counts_sends(kind: &str) -> bool {
    ["ui.", "api.", "tx.", "plan.", "engine."].iter().any(|p| kind.starts_with(p))
        || ["scheduler.catch_up", "scheduler.backlog", "scheduler.broadcast_paced",
            "scheduler.broadcast_failures", "scheduler.expired_signed"].contains(&kind)
}

/// Fields of those kinds that hold such a count.
const SEND_COUNT_KEYS: &[&str] = &["due", "deferred", "strikes", "coins"];

/// Fields whose value is kept as written: counts, durations, statuses and the app's own
/// source locations — nothing a user's wallet or timing can be read from.
const VERBATIM_KEYS: &[&str] = &[
    "status", "ms", "connect_ms", "took_secs", "beats", "beats_failed", "ok", "failed", "count", "deferred", "skipped", "pool", "seeds", "asked", "answered", "heard_of",
    "verified", "within_tip", "new", "found_total", "bundled", "rounds", "strike", "holds",
    "unauthorized_requests", "log_rows_suppressed", "mean_gap_secs", "min_gap_secs",
    "failed_opens_before", "trigger", "log.target", "log.module_path", "log.file", "log.line",
];

/// Whether a field's value goes: it names a transaction, an amount, a fee, a block, a time,
/// a window, a key or a label. Matched on parts of the key so a new `*_sats` field is
/// covered without anyone listing it.
fn drops_value(key: &str) -> bool {
    const EXACT: &[&str] = &["contacts", "id", "tx", "plan_id", "seq", "vout", "raw_hex", "build", "shape", "dial", "txs", "scope", "role", "other", "accounts", "path"];
    const PARTS: &[&str] = &[
        "txid", "sat", "fee", "rate", "amount", "value", "price", "usd", "btc", "height", "tip",
        "depth", "confirm", "addr", "label", "xpub", "fingerprint", "descriptor", "window",
        "circuit_tag", "outpoint", "utxo", "total", "input", "output", "since", "until", "_at",
        "started", "delta", "gap", "secs", "selected", "built", "events",
    ];
    if VERBATIM_KEYS.contains(&key) {
        return false;
    }
    EXACT.contains(&key) || PARTS.iter().any(|p| key.contains(p))
}

/// Server → pseudonym, stable within one file. The servers balances are read from are
/// `node` (then `node-2`, …); onion servers `onion-NN`, LAN addresses `lan-NN`, any other
/// host `host-NN`. `check.torproject.org` keeps its name: it is the same for every user.
#[derive(Default)]
pub(crate) struct Scrubber {
    names: BTreeMap<String, String>,
    counts: BTreeMap<&'static str, usize>,
    /// The vault's uuid and the names of the vaults ([`distinctive`] ones): an error message
    /// may carry any of them.
    secrets: Vec<String>,
    /// Every vault name, plain words too: replaced only where it stands as a name — quoted,
    /// or as a vault file (`<name>.db`) — so the app's own words are never touched.
    names_quoted: Vec<String>,
}

impl Scrubber {
    /// `secrets`: the vault's uuid and the vault names (the open one AND the others: an
    /// erase refusal names another vault). A [`distinctive`] one is replaced wherever it
    /// appears; an ordinary word (`longship`, the command line's default, or `node`) only
    /// where it stands as a name — `'name'`, `"name"`, `name.db` — since replacing it
    /// everywhere would mangle the app's own text.
    pub(crate) fn new(read_servers: &[String], secrets: Vec<String>) -> Self {
        let mut names_quoted: Vec<String> = secrets.iter().filter(|x| !x.trim().is_empty()).cloned().collect();
        // Longest first, so "calm-oak-2" is not cut by "calm-oak".
        names_quoted.sort_by_key(|n| std::cmp::Reverse(n.len()));
        let mut distinct: Vec<String> = secrets.into_iter().filter(|x| distinctive(x)).collect();
        distinct.sort_by_key(|n| std::cmp::Reverse(n.len()));
        let mut s = Scrubber { secrets: distinct, names_quoted, ..Default::default() };
        for server in read_servers {
            s.name_node(server);
        }
        s
    }

    /// Mark a server as one balances are read from (it is `node` in the file).
    pub(crate) fn name_node(&mut self, server: &str) {
        let Some((key, _)) = host_of(server) else { return };
        if self.names.contains_key(&key) {
            return;
        }
        let n = self.counts.entry("node").or_insert(0);
        *n += 1;
        let name = if *n == 1 { "node".to_string() } else { format!("node-{n}") };
        self.names.insert(key, name);
    }

    /// The pseudonym of a server label (`host:port`, with or without a scheme), or `None`
    /// when the text is not a server.
    pub(crate) fn server(&mut self, text: &str) -> Option<String> {
        let (key, kind) = host_of(text)?;
        if key.starts_with("check.torproject.org") {
            return Some(key);
        }
        if let Some(name) = self.names.get(&key) {
            return Some(name.clone());
        }
        let n = self.counts.entry(kind).or_insert(0);
        *n += 1;
        let name = format!("{kind}-{n:02}");
        self.names.insert(key, name.clone());
        Some(name)
    }

    /// The detail of an event of this kind, scrubbed, with what counts the migration's
    /// transactions left out.
    pub(crate) fn event(&mut self, kind: &str, detail: &str) -> String {
        if kind == "app.digest" {
            return self.digest(detail);
        }
        if counts_sends(kind) {
            let counts = |field: &str| field.is_empty() || field == "error" || SEND_COUNT_KEYS.contains(&field);
            return self.text(&without_counts(&without_number_lists(detail), counts));
        }
        if kind.starts_with("log.") {
            // The app's own warnings count in fields (`skipped=12`) and name rows in them;
            // the text's own numbers stay ("seen 3 times").
            return self.text(&without_counts(&without_number_lists(detail), |field| !field.is_empty()));
        }
        self.text(detail)
    }

    /// An hourly digest: the servers that failed ([`digest_failures_only`]). Only a server
    /// balances are read from keeps its successes; on any other they can be the hour's sends.
    fn digest(&mut self, detail: &str) -> String {
        digest_failures_only(detail).split(" | ").enumerate().map(|(i, segment)| {
            let segment = self.text(segment);
            if i == 0 || segment.starts_with("node ") || segment.starts_with("node-") {
                return segment;
            }
            segment.split(' ').filter(|t| !t.starts_with("ok=")).collect::<Vec<_>>().join(" ")
        }).collect::<Vec<_>>().join(" | ")
    }

    /// Any free text, scrubbed.
    pub(crate) fn text(&mut self, text: &str) -> String {
        let mut text = without_number_lists(text);
        for name in &self.names_quoted {
            for (from, to) in [
                (format!("'{name}'"), "'<vault>'"),
                (format!("\"{name}\""), "\"<vault>\""),
                (format!("{name}.db"), "<vault>.db"),
                (format!("{name}.salt"), "<vault>.salt"),
                (format!("{name}.meta"), "<vault>.meta"),
            ] {
                text = text.replace(&from, to);
            }
        }
        for secret in &self.secrets {
            text = text.replace(secret.as_str(), "<vault>");
        }
        // `[` and `]` split words below, so an IPv6 server (`[fd12::5]:50001`, maybe after a
        // scheme) is named first, whole.
        text = self.ipv6_servers(&text);
        // A name the vault directory no longer lists (erased) or never did (a typo) still
        // reads as one after "vault" or "named": `vault 'x' is not the open vault`.
        for lead in ["vault '", "named '", "vault \"", "named \""] {
            text = replace_quoted_after(&text, lead);
        }
        let mut out = String::with_capacity(text.len());
        let mut word = String::new();
        for c in text.chars() {
            if c.is_whitespace() || ",;()[]{}\"'|<>".contains(c) {
                self.flush_word(&mut word, &mut out);
                out.push(c);
            } else {
                word.push(c);
            }
        }
        self.flush_word(&mut word, &mut out);
        out
    }

    fn ipv6_servers(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(open) = rest.find('[') {
            let Some(close) = rest[open..].find(']').map(|c| open + c) else { break };
            let inner = &rest[open + 1..close];
            let v6 = inner.matches(':').count() >= 2 && inner.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%');
            if !v6 {
                out.push_str(&rest[..=open]);
                rest = &rest[open + 1..];
                continue;
            }
            let port_len = rest[close + 1..].strip_prefix(':')
                .map(|p| 1 + p.chars().take_while(|c| c.is_ascii_digit()).count()).unwrap_or(0);
            let end = close + 1 + port_len;
            // A scheme right before the bracket belongs to the same server.
            let start = ["tcp://", "ssl://"].iter()
                .find(|sch| rest[..open].ends_with(**sch)).map(|sch| open - sch.len()).unwrap_or(open);
            out.push_str(&rest[..start]);
            out.push_str(&self.server(&rest[start..end]).unwrap_or_else(|| "<ip>".into()));
            rest = &rest[end..];
        }
        out.push_str(rest);
        out
    }

    fn flush_word(&mut self, word: &mut String, out: &mut String) {
        if word.is_empty() {
            return;
        }
        // Sentence punctuation stays outside the word it ends.
        let trimmed = word.trim_end_matches(['.', ':', '!', '?']);
        let tail = &word[trimmed.len()..];
        let scrubbed = match trimmed.split_once('=') {
            Some((key, value)) if !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.') => {
                if VERBATIM_KEYS.contains(&key) && value.chars().all(|c| c.is_ascii_alphanumeric() || "._-:/".contains(c)) && host_of(value).is_none() {
                    format!("{key}={value}")
                } else if drops_value(key) && !value.is_empty() {
                    format!("{key}=<removed>")
                } else {
                    format!("{key}={}", self.word(value))
                }
            }
            _ => self.word(trimmed),
        };
        out.push_str(&scrubbed);
        out.push_str(tail);
        word.clear();
    }

    fn word(&mut self, w: &str) -> String {
        if w.is_empty() {
            return String::new();
        }
        if let Some(name) = self.server(w) {
            return name;
        }
        if crate::scheduler::looks_like_bech32_address(w) || crate::scheduler::looks_like_base58_address(w) {
            return "<address>".into();
        }
        if is_extended_key(w) {
            return "<key>".into();
        }
        if w.starts_with("m/") || w.starts_with("M/") {
            return "<path>".into();
        }
        // A request path: an id segment (`/api/txs/13/retry`) says which transaction.
        if w.starts_with("/api/") {
            return w.split('/').map(|seg| if !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()) { "<n>".to_string() } else { self.word(seg) })
                .collect::<Vec<_>>().join("/");
        }
        if is_date_or_clock(w) {
            return "<time>".into();
        }
        if is_decimal(w) {
            return "<n>".into();
        }
        // Inside the word: long hex runs, long tokens, numbers of three digits or more.
        let mut out = String::with_capacity(w.len());
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut String| {
            if run.is_empty() {
                return;
            }
            let hex = run.chars().all(|c| c.is_ascii_hexdigit());
            if hex && run.len() >= 8 && (run.chars().any(|c| c.is_ascii_digit()) || run.len() >= 16) {
                out.push_str("<hex>");
            } else if run.len() >= 25 {
                out.push_str("<id>");
            } else {
                // Digit runs of three or more: heights, unix times, sats, ports.
                let mut digits = String::new();
                for c in run.chars() {
                    if c.is_ascii_digit() {
                        digits.push(c);
                    } else {
                        push_digits(&mut digits, out);
                        out.push(c);
                    }
                }
                push_digits(&mut digits, out);
            }
            run.clear();
        };
        for c in w.chars() {
            if c.is_ascii_alphanumeric() {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
                out.push(c);
            }
        }
        flush(&mut run, &mut out);
        out
    }
}

/// Replace the quoted text right after each `lead` (which ends with its opening quote) by
/// `<vault>`, up to the matching closing quote.
fn replace_quoted_after(text: &str, lead: &str) -> String {
    let quote = lead.chars().last().unwrap_or('\'');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(lead) {
        let after = &rest[at + lead.len()..];
        match after.find(quote) {
            Some(end) if end > 0 => {
                out.push_str(&rest[..at + lead.len()]);
                out.push_str("<vault>");
                rest = &after[end..];
            }
            _ => {
                out.push_str(&rest[..at + lead.len()]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn push_digits(digits: &mut String, out: &mut String) {
    if digits.len() >= 3 {
        out.push_str("<n>");
    } else {
        out.push_str(digits);
    }
    digits.clear();
}

/// Long enough and odd enough to be replaced as a substring without hitting the app's own
/// words: six characters or more with a `-`, `_`, `.`, a space or a digit in them
/// (`calm-oak`, `alice_savings`, `Smith family`, a uuid).
pub(crate) fn distinctive(name: &str) -> bool {
    name.len() >= 6 && name.chars().any(|c| "-_. ".contains(c) || c.is_ascii_digit())
}

/// `(host:port lowercased, kind)` when the text names a server: anything with a scheme, an
/// onion address, an IPv4 address, or a `domain:port`.
fn host_of(text: &str) -> Option<(String, &'static str)> {
    let lower = text.trim().to_ascii_lowercase();
    let (rest, scheme) = match lower.split_once("://") {
        Some((s, rest)) if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+') => (rest, true),
        _ => (lower.as_str(), false),
    };
    let hostport = rest.split('/').next().unwrap_or("");
    let hostport = hostport.rsplit_once('@').map(|(_, h)| h).unwrap_or(hostport);
    if hostport.is_empty() {
        return None;
    }
    let key = hostport.to_string();
    // An IPv6 literal, `[fd12:3456::5]:50001` (a local node can be one, chain/backend.rs):
    // its site prefix names the user's network.
    if let Some(inner) = hostport.strip_prefix('[') {
        let host = inner.split(']').next().unwrap_or("");
        if host.contains(':') && host.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%') {
            let private = host.starts_with("fc") || host.starts_with("fd") || host.starts_with("fe8")
                || host.starts_with("fe9") || host.starts_with("fea") || host.starts_with("feb") || host == "::1";
            return Some((key, if private { "lan" } else { "host" }));
        }
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (hostport, None),
    };
    if host.ends_with(".onion") {
        return Some((key, "onion"));
    }
    let octets: Vec<&str> = host.split('.').collect();
    if octets.len() == 4 && octets.iter().all(|o| !o.is_empty() && o.len() <= 3 && o.chars().all(|c| c.is_ascii_digit())) {
        let private = host.starts_with("10.") || host.starts_with("127.") || host.starts_with("192.168.")
            || octets[0] == "172" && octets[1].parse::<u8>().is_ok_and(|b| (16..=31).contains(&b));
        return Some((key, if private { "lan" } else { "host" }));
    }
    if host == "localhost" && (scheme || port.is_some()) {
        return Some((key, "lan"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    let domain = labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels.last().is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()));
    if domain && (scheme || port.is_some()) {
        let lan = host.ends_with(".local") || host.ends_with(".lan") || host.ends_with(".internal");
        return Some((key, if lan { "lan" } else { "host" }));
    }
    None
}

/// An IPv4 `a.b.c.d:port` (a bare dotted quad can be a version, Tor's `0.4.8.12`), or a
/// bracketed IPv6 literal, anywhere in the text.
fn has_ip_literal(body: &str) -> bool {
    let quad = body.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')).any(|w| {
        let Some((host, port)) = w.split_once(':') else { return false };
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3)
            && port.chars().next().is_some_and(|c| c.is_ascii_digit())
    });
    let v6 = body.split('[').skip(1).any(|rest| {
        let inner = rest.split(']').next().unwrap_or("");
        inner.matches(':').count() >= 2 && inner.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
            && inner.chars().any(|c| c.is_ascii_hexdigit())
    });
    quad || v6
}

fn is_extended_key(w: &str) -> bool {
    let lower = w.to_ascii_lowercase();
    lower.len() >= 20
        && ["xpub", "ypub", "zpub", "tpub", "upub", "vpub", "xprv", "tprv"].iter().any(|p| lower.starts_with(p))
}

/// `2026-10-13`, `12:34`, `12:34:56`, `2026-10-13T12:34:56Z`: a date or a clock reading.
fn is_date_or_clock(w: &str) -> bool {
    let digits = w.chars().filter(|c| c.is_ascii_digit()).count();
    digits >= 4
        && w.chars().all(|c| c.is_ascii_digit() || "-:TZ.".contains(c))
        && (w.contains(':') || w.matches('-').count() >= 2)
}

/// `0.366`, `1.5` — a fee rate, an amount in BTC. Version strings (`0.12.0`) have two dots.
fn is_decimal(w: &str) -> bool {
    let w = w.strip_prefix('-').unwrap_or(w);
    match w.split_once('.') {
        Some((a, b)) => !a.is_empty() && !b.is_empty() && a.chars().all(|c| c.is_ascii_digit()) && b.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `[3, 4, 5]` → `[<n>]`: a list of row numbers says which transactions, and how many.
fn without_number_lists(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..=open]);
        rest = &rest[open + 1..];
        let after = rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == ',' || c == ' ');
        let list = rest[..rest.len() - after.len()].contains(|c: char| c.is_ascii_digit());
        // A list cut by a length limit has no end: how long it was must not show either.
        let cut = after.strip_prefix('…').or(after.is_empty().then_some(after));
        if list && (after.starts_with(']') || cut.is_some()) {
            out.push_str("<n>]");
            rest = cut.unwrap_or_else(|| &after[1..]);
        }
    }
    out.push_str(rest);
    out
}

/// Every whole number standing as a word (`53 signed`, `tx #12`, `3/53`) or as the value of a
/// field → `<n>`, where `counts` says so of the field's name (empty for a word of the text).
/// An error's own number stays (`os error 11`).
fn without_counts(text: &str, counts: impl Fn(&str) -> bool) -> String {
    let mut after_error = false;
    text.split(' ').map(|word| {
        let keep = std::mem::replace(&mut after_error, word.trim_start_matches('(').eq_ignore_ascii_case("error"));
        // `error=53 transactions …`: the field's text starts with the number.
        let (field, value) = word.split_once('=').map_or(("", word), |(k, v)| (k, v));
        if !counts(field) {
            return word.to_string();
        }
        let start = value.len() - value.trim_start_matches(['(', '#', '\'', '"']).len();
        let end = value.trim_end_matches([')', ',', ';', ':', '.', '!', '?', '%', '\'', '"']).len();
        let number = start < end && value[start..end].split('/').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        if keep || !number {
            return word.to_string();
        }
        let equals = if field.is_empty() { "" } else { "=" };
        format!("{field}{equals}{}<n>{}", &value[..start], &value[end..])
    }).collect::<Vec<_>>().join(" ")
}

/// An hourly digest without the servers that answered every time: each send and each
/// mempool look is one more Tor connection to a pool server, so the full list would show in
/// which hours the migration was active. A server that failed stays — that is the
/// diagnosis — and the whole run's totals are in `network_contacts`, without times.
pub(crate) fn digest_failures_only(detail: &str) -> String {
    let mut parts = detail.split(" | ");
    let head = parts.next().unwrap_or("").to_string();
    let failing: Vec<&str> = parts
        .filter(|segment| segment.split_whitespace().find_map(|t| t.strip_prefix("failed="))
            .and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n > 0))
        .collect();
    std::iter::once(head.as_str()).chain(failing).collect::<Vec<_>>().join(" | ")
}

/// `+2d 03:17` — minutes since the vault's first event; no date, no time of day.
pub(crate) fn offset(at: i64, origin: i64) -> String {
    let minutes = (at - origin).max(0) / 60;
    format!("+{}d {:02}:{:02}", minutes / 1440, minutes % 1440 / 60, minutes % 60)
}

/// What a shareable file must not hold, found anywhere in the serialized document: a hex
/// run of 64 (a txid, a raw transaction), an onion address, an address, an extended key,
/// the vault's uuid (`secrets` — never a plain-word name, which the app's own text can
/// contain). Returns the first kind of leak found.
pub(crate) fn leaks(body: &str, secrets: &[String]) -> Option<&'static str> {
    if secrets.iter().filter(|s| distinctive(s)).any(|s| body.contains(s.as_str())) {
        return Some("the vault's id");
    }
    if secrets.iter().filter(|s| !s.trim().is_empty())
        .any(|s| [format!("'{s}'"), format!("\\\"{s}\\\""), format!("{s}.db")].iter().any(|f| body.contains(f.as_str())))
    {
        return Some("a vault's name");
    }
    if has_ip_literal(body) {
        return Some("an IP address");
    }
    if body.to_ascii_lowercase().contains(".onion") {
        return Some("an onion address");
    }
    let mut run = String::new();
    for c in body.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() {
            run.push(c);
            continue;
        }
        if run.len() >= 64 && run.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("a transaction id");
        }
        if crate::scheduler::looks_like_bech32_address(&run) || crate::scheduler::looks_like_base58_address(&run) {
            return Some("an address");
        }
        if is_extended_key(&run) {
            return Some("an extended key");
        }
        run.clear();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubber() -> Scrubber {
        Scrubber::new(&["10.0.3.1:49517".to_string()], vec!["calm-oak".into(), "ea4ef9be-1111-2222-3333-444455556666".into()])
    }
    fn scrub(text: &str) -> String {
        scrubber().text(text)
    }

    /// Every shape found in a real mainnet export (2026-10-13) leaves; the error text stays.
    #[test]
    fn scrubbing_removes_what_finds_a_transaction_and_keeps_the_error() {
        let txid = "9f".repeat(32);
        let cases = [
            format!("id=1 txid={txid} via=explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion:110 via_kind=pool pool=33 tor=yes own_circuit=yes circuit_tag=53ca3d8e connect_ms=6572 sent_at=1791326123"),
            "reads=ok — electrs/0.12.0 responding · tip 970203 · local node: (tcp://10.0.3.1:49517)".to_string(),
            "utxos=25 total_sats=2275423 pruned=0".to_string(),
            "electrum fee estimate 0.366 sat/vB is below the 1 sat/vB floor".to_string(),
            "since=1791305572 until=1791309235 beats=60 | 10.0.3.1:49517 direct ok=68 failed=0 | 3twpjancagx7faz3rr5fwhfx5zkdlqr4atipxfvwhzxcikzcqoxpfead.onion:50001 tor ok=2 failed=1".to_string(),
            "[log] call failed · seen 3 times, last at 2026-10-13 12:34:56 UTC".to_string(),
            "could not open calm-oak (ea4ef9be-1111-2222-3333-444455556666): pay bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq 0.00050000 BTC".to_string(),
            "accounts=wpkh@1(m/84'/0'/1') xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz".to_string(),
            "min relay fee not met, 141 < 142 tx_rate=0.62 relay_floor=1.0".to_string(),
        ];
        let mut s = scrubber();
        let out: Vec<String> = cases.iter().map(|c| s.text(c)).collect();
        let all = out.join("\n");
        for gone in [txid.as_str(), ".onion", "53ca3d8e", "1791326123", "970203", "2275423", "0.366", "2026-10-13",
                     "12:34:56", "calm-oak", "ea4ef9be", "bc1q", "0.00050000", "xpub", "84'", "141", "0.62", "10.0.3.1"] {
            assert!(!all.contains(gone), "{gone} survived:\n{all}");
        }
        assert!(leaks(&all, &["calm-oak".into()]).is_none(), "{all}");
        // What diagnosing needs stays.
        assert!(out[0].contains("via=onion-01") && out[0].contains("pool=33") && out[0].contains("connect_ms=6572"), "{}", out[0]);
        assert!(out[0].contains("txid=<removed>") && out[0].contains("sent_at=<removed>"), "{}", out[0]);
        assert!(out[1].contains("electrs/0.12.0") && out[1].contains("(node)") && out[1].contains("tip <n>"), "{}", out[1]);
        assert!(out[4].contains("| node direct ok=68 failed=0 | onion-02 tor ok=2 failed=1"), "{}", out[4]);
        assert!(out[5].contains("seen 3 times, last at <time> <time> UTC"), "{}", out[5]);
        assert!(out[6].starts_with("could not open <vault> (<vault>): pay <address> <n> BTC"), "{}", out[6]);
        assert!(out[8].starts_with("min relay fee not met, <n> < <n>"), "{}", out[8]);
        assert_eq!(scrub("Resource temporarily unavailable (os error 11), retry: 1/1"),
            "Resource temporarily unavailable (os error 11), retry: 1/1");
        assert_eq!(scrub("POST /api/vault/create status=200 ms=636"), "POST /api/vault/create status=200 ms=636");
        assert_eq!(scrub("POST /api/txs/13/submit-signed status=409"), "POST /api/txs/<n>/submit-signed status=409");
        assert_eq!(scrub("log.file=/usr/local/cargo/registry/src/raw_client.rs log.line=1234"),
            "log.file=/usr/local/cargo/registry/src/raw_client.rs log.line=1234");
    }

    /// Decision #20 (D118): the multisig import is kept with the policy's shape only; the
    /// per-transaction signature events are left out — one row per transaction and per
    /// signature would count the plan's transactions and time the signing sessions.
    #[test]
    fn multisig_events_keep_the_policy_shape_only() {
        assert!(keeps("wallet.imported_multisig_source"));
        assert_eq!(scrub("threshold=2 n=3"), "threshold=2 n=3");
        assert!(!keeps("tx.partially_signed") && LEFT_OUT.contains(&"tx.partially_signed"));
    }

    #[test]
    fn a_server_keeps_one_pseudonym_within_a_file() {
        let mut s = Scrubber::new(&["10.0.3.1:49517".to_string()], vec![]);
        assert_eq!(s.server("aaaa.onion:50001").as_deref(), Some("onion-01"));
        assert_eq!(s.server("tcp://bbbb.onion:50002").as_deref(), Some("onion-02"));
        assert_eq!(s.server("ssl://AAAA.onion:50001").as_deref(), Some("onion-01"));
        assert_eq!(s.server("tcp://10.0.3.1:49517").as_deref(), Some("node"));
        assert_eq!(s.server("api.kraken.com:443").as_deref(), Some("host-01"));
        assert_eq!(s.server("192.168.1.50:8080").as_deref(), Some("lan-01"));
        assert_eq!(s.server("check.torproject.org:443").as_deref(), Some("check.torproject.org:443"));
        assert_eq!(s.server("raw_client.rs:123"), None, "a source location is not a server");
        assert_eq!(s.server("headers.subscribe"), None);
    }

    #[test]
    fn a_digest_keeps_only_the_servers_that_failed() {
        assert_eq!(
            digest_failures_only("beats=60 contacts=3 | n:1 direct ok=68 failed=0 | a.onion:1 tor+own_circuit ok=1 failed=0 | b.onion:2 tor ok=2 failed=2"),
            "beats=60 contacts=3 | b.onion:2 tor ok=2 failed=2");
        // How many servers an hour saw is how busy the migration was that hour.
        assert_eq!(Scrubber::new(&[], vec![]).text("beats=60 contacts=38"), "beats=60 contacts=<removed>");
        assert_eq!(digest_failures_only("beats=60"), "beats=60");
    }

    /// D192: how many transactions there are leaves; what went wrong stays.
    #[test]
    fn a_line_about_the_migration_loses_its_counts() {
        let mut s = Scrubber::new(&["10.0.3.1:1".to_string()], vec![]);
        for (kind, detail, shared) in [
            ("ui.error_shown", "Trezor batch: 19 signed & held, 1 failed", "Trezor batch: <n> signed & held, <n> failed"),
            ("ui.error_shown", "stopped after tx #12 (3/53).", "stopped after tx #<n> (<n>)."),
            ("ui.error_shown", "This app is 2.5.1, it needs 2.6.0", "This app is 2.5.1, it needs 2.6.0"),
            ("api.failed", "POST /api/x status=502 ms=15 error=53 sends (os error 11)", "POST /api/x status=502 ms=15 error=<n> sends (os error 11)"),
            ("scheduler.broadcast_paced", "due=7 — nothing sent", "due=<n> — nothing sent"),
            ("scheduler.broadcast_failures", "marked_failed=[3, 4] strikes=2", "marked_failed=[<n>] strikes=<n>"),
            ("log.warn", "[server::scheduler] past their window ids=[3, 4] · seen 3 times", "[server::scheduler] past their window ids=[<n>] · seen 3 times"),
            ("log.warn", "[server::scheduler] past their window ids=[1, 2, 3…", "[server::scheduler] past their window ids=[<n>]"),
            ("log.warn", "[server::scheduler] held skipped=12 note=os error 11", "[server::scheduler] held skipped=<n> note=os error 11"),
            ("scheduler.backend_restored", "answers again after 2 failed beat(s)", "answers again after 2 failed beat(s)"),
            ("app.digest", "beats=60 | 10.0.3.1:1 direct ok=5 failed=2 | a.onion:1 tor ok=7 failed=1", "beats=60 | node direct ok=5 failed=2 | onion-01 tor failed=1"),
        ] {
            assert_eq!(s.event(kind, detail), shared, "{kind}");
        }
    }

    #[test]
    fn offsets_carry_no_date() {
        assert_eq!(offset(1_000, 1_000), "+0d 00:00");
        assert_eq!(offset(1_000 + 2 * 86_400 + 3 * 3600 + 17 * 60 + 59, 1_000), "+2d 03:17");
    }

    #[test]
    fn the_last_check_catches_each_leak() {
        assert_eq!(leaks(&"ab".repeat(32), &[]), Some("a transaction id"));
        assert_eq!(leaks("x abc.onion:1", &[]), Some("an onion address"));
        assert_eq!(leaks("to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.", &[]), Some("an address"));
        let uuid = "ea4ef9be-1111-2222-3333-444455556666".to_string();
        assert_eq!(leaks(&format!("vault {uuid}"), std::slice::from_ref(&uuid)), Some("the vault's id"));
        assert_eq!(leaks("onion-01 node <hex> <n>", std::slice::from_ref(&uuid)), None);
        // A plain-word vault name is not a leak to look for: the app's own text has it.
        assert_eq!(leaks("longship-diagnostic-log", &["longship".into()]), None);
    }

    /// A vault called `longship` (the command line's default), `vault` or `node` leaves the
    /// app's text alone; a distinctive name is replaced.
    /// Review 2026-10-30, PR #3: every vault name leaves — another vault's, a plain word
    /// where it stands as a name, an erased or mistyped one after "vault" — and so do an
    /// IPv6 node address and a transaction row number; the last check refuses any of them.
    #[test]
    fn other_vault_names_ipv6_nodes_and_tx_numbers_leave() {
        let mut s = Scrubber::new(&["[fd12:3456:789a::5]:50001".to_string()],
            vec!["ea4ef9be-1111-2222-3333-444455556666".into(), "alice".into(), "Smith family".into(), "alice_savings".into()]);
        assert_eq!(s.text("vault 'alice' is not the open vault, so the tool cannot check"),
            "vault '<vault>' is not the open vault, so the tool cannot check");
        assert_eq!(s.text("no vault named 'typo-vault'"), "no vault named '<vault>'");
        assert_eq!(s.text("open Smith family and alice_savings"), "open <vault> and <vault>");
        let warned = s.text("could not write the vault hint error=denied file=/data/vaults/alice.db.meta");
        assert!(!warned.contains("alice") && warned.contains("<vault>.db.meta"), "{warned}");
        assert_eq!(s.text("the alice in the text stays"), "the alice in the text stays", "a plain word mangles nothing");
        assert_eq!(s.text("read_via=[fd12:3456:789a::5]:50001"), "read_via=node");
        assert_eq!(s.server("[2a02:8070:a1b2::5]:50001").as_deref(), Some("host-01"));
        assert_eq!(s.server("tcp://[fe80::1]:50001").as_deref(), Some("lan-01"));
        assert_eq!(s.text("re-broadcast attempt failed tx=7 error=refused"), "re-broadcast attempt failed tx=<removed> error=refused");

        let names = vec!["alice".to_string()];
        assert_eq!(leaks("vault 'alice' is", &names), Some("a vault's name"));
        assert_eq!(leaks("x [fd12:3456:789a::5]:50001", &[]), Some("an IP address"));
        assert_eq!(leaks("x 10.0.3.1:49517", &[]), Some("an IP address"));
        assert_eq!(leaks("electrs/0.12.0 · Tor 0.4.8.12 · the alice", &names), None);
    }

    #[test]
    fn a_plain_word_vault_name_mangles_nothing() {
        for name in ["longship", "vault", "node", "main"] {
            let mut s = Scrubber::new(&["10.0.3.1:1".into()], vec![name.into()]);
            assert_eq!(s.text("POST /api/vault/create status=200 · local node: tcp://10.0.3.1:1 longship"),
                "POST /api/vault/create status=200 · local node: node longship", "{name}");
        }
        let mut s = Scrubber::new(&[], vec!["calm-oak".into(), "savings2".into()]);
        assert_eq!(s.text("open calm-oak and savings2"), "open <vault> and <vault>");
    }

    /// A kind is either kept or left out on purpose; one nobody decided about is a failure
    /// here, not a silent drop (or worse, a silent keep).
    #[test]
    fn every_event_kind_is_classified() {
        let sources = [
            include_str!("routes.rs"), include_str!("scheduler.rs"), include_str!("trail.rs"),
            include_str!("state.rs"), include_str!("vault.rs"), include_str!("lib.rs"),
        ];
        const PREFIXES: &[&str] = &["api", "app", "chain", "device", "engine", "log", "onboarding", "plan", "pool", "scheduler", "tx", "ui", "vault", "wallet"];
        let mut unclassified = std::collections::BTreeSet::new();
        for source in sources {
            for literal in source.split('"').skip(1).step_by(2) {
                let Some((prefix, rest)) = literal.split_once('.') else { continue };
                if PREFIXES.contains(&prefix) && !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    && !KEEP.contains(&literal) && !LEFT_OUT.contains(&literal)
                {
                    unclassified.insert(literal.to_string());
                }
            }
        }
        assert!(unclassified.is_empty(), "classify these kinds in diagnostics.rs (KEEP or LEFT_OUT): {unclassified:?}");
        for kind in KEEP {
            assert!(!LEFT_OUT.contains(kind), "{kind} is in both lists");
        }
    }
}
