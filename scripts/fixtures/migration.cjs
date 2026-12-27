// Deterministic fixtures for the UI state matrix (scripts/ui-states.cjs).
//
// `scenario(name, opts)` returns every route payload the SPA (crates/server/src/ui.rs)
// reads, built from ONE set of transactions/events so the payloads agree with each other:
// /api/txs rows, /api/plan/detail, /api/plan/journey (lifecycle + sends + checks),
// /api/engine/status, /api/setup/status, /api/events (annotated, filtered by the query),
// /api/events/sends (sends, checks, attention report, contacted servers), /api/chain/*,
// /api/wallets, /api/wallets/old/utxos, /api/wallets/new/addresses, /api/plan/preview,
// /api/txs/awaiting, /api/txs/build-all, /api/settings/explorer, /api/settings/price, /api/price, /api/vault/*,
// /health.
// The shapes follow routes.rs (`plan_journey` doc comment, `TxJson`, `EngineStatus`,
// `setup_status`, `send_report`, `chain_status`) and the mocks in scripts/ui-smoke.cjs.
//
// Alongside `routes` each scenario carries `expect`: the numbers the runner checks on
// screen (counts per state, value split, journey steps per transaction, sends, events),
// derived from the same rows — never typed twice.
//
// Options: { now: unix seconds (default: the wall clock, floored to the minute — the page
// mixes payload times with Date.now(), so a fixed `now` far from the clock turns every
// countdown into "overdue"); hostile: true puts markup and long hex into every free-text
// field; fail: '/api/<route>' answers 503 for that route (see ROUTE_FAILURE_TARGETS) }.
'use strict';

const HOSTILE = '<img src=x onerror="window.__xss=1">';
const LONGHEX = 'deadbeef'.repeat(40); // 320 characters, no break opportunity
const hex64 = c => String(c).repeat(64).slice(0, 64);
const onion = c => 'tcp://' + String(c).repeat(56) + '.onion:50002';
const addr = n => 'tb1q' + ('dest' + n).padEnd(38, String(n % 10)).slice(0, 38);
const oldAddr = n => 'tb1q' + ('src' + n).padEnd(38, 's').slice(0, 38);
const PUB = 'tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs';
const H = 3600, D = 86400;

const SENT = ['broadcasting', 'confirming', 'confirmed', 'conflicted'];
const UNSIGNED = ['queued', 'building', 'awaiting_signature'];
const SIGNED_LIKE = t => !['queued', 'building', 'awaiting_signature', 'failed'].includes(t.state);

// The attention table of routes.rs (the kinds the fixtures use).
const ATTENTION = {
  'log.error': ['problem', 'the app logged an internal error'],
  'tx.broadcast_failed': ['problem', 'a transaction was given up on after repeated failed sends'],
  'tx.conflicted': ['problem', 'an input of a broadcast transaction was spent by another transaction'],
  'tx.reorg_suspected': ['problem', "a confirmed transaction's block left the chain and it is in no block now"],
  'log.warn': ['note', 'the app logged a warning'],
  'tx.rebroadcast': ['note', 'a transaction left the mempool and was sent again'],
  'tx.retried': ['note', 'a transaction was put back in the queue by hand'],
  'chain.broadcast_server_skipped': ['note', 'broadcast servers did not answer and were skipped'],
  'scheduler.catch_up': ['note', 'the schedule fell behind and was moved forward'],
  'plan.fee_floored': ['note', 'the fee estimate was below the floor — the plan used the floor'],
};

// ---------------------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------------------
function text(s, hostile, long) { return hostile ? (long ? `${HOSTILE} ${LONGHEX}` : `${HOSTILE} ${s}`) : s; }

/** One planned transaction with its lifecycle; `o` overrides. */
function makeTx(i, state, o = {}) {
  const amount = o.amount ?? 1000000 + i * 10000, fee = o.fee ?? 200 + i;
  const outs = o.outputs ?? (i % 3 === 0 ? 1 : 2);
  const outputs = Array.from({ length: outs }, (_, k) => ({ to_address: addr(i * 10 + k), amount_sats: Math.floor((amount - fee) / outs) + (k === 0 ? (amount - fee) % outs : 0) }));
  return {
    id: i, seq: i, state, txid: UNSIGNED.includes(state) ? null : hex64(i % 10),
    not_before: o.open, not_after: o.close, amount, fee, unknown: !!o.unknown,
    inputs: [{ outpoint: hex64((i + 3) % 10) + ':' + (i % 4), amount_sats: amount, address: oldAddr(i) }], outputs,
    band: [1.0 + (i % 3) * 0.5, 2.0 + (i % 3) * 0.5],
    built_at: null, signed_at: null, sent_at: null, sent_via: null, sent_via_kind: null, sent_over_tor: null, own_circuit: null, circuit_tag: null,
    mempool_checked_at: null, mempool_check: null, block: null, confirmed_at: null, confirmations: null, watched: null,
    attempts_failed: 0, failed_at: null, last_error: null, resends: 0, last_resent_at: null, reorgs: 0, reorg_suspected_at: null, conflict: null, retries: 0,
    exposed_at: null, updated_at: o.updated_at ?? null,
    ...o.lifecycle,
  };
}

/** The `/txs` row (routes::TxJson). */
function txRow(t) {
  return { id: t.id, seq: t.seq, state: t.state, txid: t.txid, not_before: t.not_before, not_after: t.not_after,
    confirmations: t.confirmations ?? 0, confirmed_height: t.block ? t.block.height : null, exposed_at: t.exposed_at, updated_at: t.updated_at ?? t.not_before };
}
/** The `/plan/detail` transaction. */
function detailTx(t, hostile) {
  return { id: t.id, seq: t.seq, state: t.state, txid: t.txid,
    inputs: t.inputs.map(x => hostile ? { ...x, address: x.address + HOSTILE } : x),
    outputs: t.outputs.map(x => hostile ? { ...x, to_address: x.to_address + HOSTILE } : x),
    input_sats: t.unknown ? null : t.amount, fee_sats: t.unknown ? null : t.fee,
    amounts_known: !t.unknown, amounts_source: t.unknown ? null : 'row', fee_band_sat_per_vb: t.band,
    not_before: t.not_before, not_after: t.not_after };
}
/** The `/plan/journey` transaction: detail + window + lifecycle. */
function journeyTx(t, depth, hostile) {
  return { ...detailTx(t, hostile), window: { open: t.not_before, close: t.not_after },
    built_at: t.built_at, signed_at: t.signed_at, sent_at: t.sent_at, sent_via: t.sent_via ? text(t.sent_via, hostile, true) : t.sent_via,
    sent_via_kind: t.sent_via_kind, sent_over_tor: t.sent_over_tor, own_circuit: t.own_circuit, circuit_tag: t.circuit_tag ? text(t.circuit_tag, hostile) : t.circuit_tag,
    mempool_at: t.sent_at, mempool_checked_at: t.mempool_checked_at, mempool_check: t.mempool_check,
    block: t.block, confirmed_at: t.state === 'confirmed' ? t.confirmed_at : null,
    confirmations: ['confirming', 'confirmed'].includes(t.state) ? (t.confirmations ?? 0) : null, depth,
    watched: t.state === 'confirmed' ? { done: (t.confirmations ?? 0) >= 6, blocks_seen: t.confirmations ?? 0, blocks: 6 } : null,
    attempts_failed: t.attempts_failed, failed_at: t.failed_at, last_error: t.last_error ? text(t.last_error, hostile) : t.last_error,
    resends: t.resends, last_resent_at: t.last_resent_at, reorgs: t.reorgs, reorg_suspected_at: t.reorg_suspected_at,
    conflict: t.conflict, retries: t.retries };
}

/** The eight journey steps the Timeline draws for a transaction, by state (vizJourney). */
function journeySteps(t) {
  const st = t.state, done = ['Planned'], now = [], fail = [];
  const signed = !!t.signed_at || ['signed', ...SENT, 'failed'].includes(st), sent = !!t.sent_at || SENT.includes(st);
  if (signed) done.push('Signed'); else if (st === 'awaiting_signature' || st === 'building') now.push('Signed');
  if (st === 'signed') now.push('Held'); else if (signed && (sent || st === 'failed')) done.push('Held');
  if (st === 'failed') fail.push('Sent'); else if (sent) done.push('Sent');
  if (sent) done.push('Mempool');
  if (t.block) (st === 'confirming' ? now : done).push('In a block');
  else if (st === 'confirmed') done.push('In a block');
  else if (st === 'broadcasting') now.push('In a block');
  else if (st === 'conflicted') fail.push('In a block');
  if (st === 'confirmed') done.push('Confirmed');
  if (t.reorg_suspected_at) fail.push('Watched');
  else if (st === 'confirmed') ((t.confirmations ?? 0) >= 6 ? done : now).push('Watched');
  return { done, now, fail };
}

/** The Start & track journey (wbJourney): which of its seven steps read done / now, by state. */
function trackJourney(plan, txs, c) {
  if (!plan) return { journeyNow: [], journeyDone: [] };
  const signed = Math.max(c.confirmed, txs.filter(SIGNED_LIKE).length), sent = Math.max(c.confirmed, txs.filter(t => SENT.includes(t.state)).length);
  const watched = txs.filter(t => t.state === 'confirmed' && (t.confirmations ?? 0) >= 6).length, done = c.history || (c.total > 0 && c.confirmed >= c.total);
  const stuck = !c.history && c.total > 0 && c.total - c.confirmed - c.conflicted - c.failed === 0 && c.conflicted + c.failed > 0;
  const settling = txs.filter(t => t.state === 'confirmed' && (t.confirmations ?? 0) < 6).length;
  const stillSettling = c.started && c.total > 0 && c.confirmed >= c.total && settling > 0;
  const cls = {
    Planned: 'done',
    Signed: (c.total > 0 && signed >= c.total) || c.history ? 'done' : 'now',
    Start: c.started ? 'done' : c.canStart ? 'now' : 'pend',
    Sending: !c.started ? 'pend' : (done || sent >= c.total) ? 'done' : stuck ? 'fail' : 'now',
    Confirmed: !c.started ? 'pend' : c.confirmed >= c.total ? 'done' : c.confirming ? 'now' : 'pend',
    Watched: !c.started ? 'pend' : (c.total && watched >= c.total && !stillSettling) ? 'done' : stillSettling ? 'now' : 'pend',
    Complete: stillSettling ? 'pend' : c.history ? (c.verification && c.verification.status === 'failed' ? 'fail' : 'done') : done ? 'now' : 'pend',
  };
  const labels = { Start: c.started ? 'Started' : 'Start' };
  const pick = k => Object.entries(cls).filter(([, v]) => v === k).map(([l]) => labels[l] || l);
  return { journeyNow: pick('now'), journeyDone: pick('done') };
}
/** A `/events/sends` row for one send event (routes::send_report). */
function sendRow(ev, t, prev, hostile) {
  const server = ev.server ? text(ev.server, hostile, true) : null;
  return { event_id: ev.id, at: ev.at, at_utc: new Date(ev.at * 1000).toISOString().replace(/\.\d+Z$/, 'Z'), what: ev.what, tx: t.id, txid: t.txid,
    route_recorded: !!ev.server, server, server_kind: ev.server ? 'pool' : null, pool_size: ev.server ? 3 : null,
    over_tor: ev.server ? ev.tor !== false : null, own_circuit: ev.server ? ev.own !== false : null,
    circuit_tag: ev.server ? text(ev.tag, hostile) : null, newnym: ev.server ? 'off' : null,
    same_server_as_previous_send: ev.server && prev ? prev === ev.server : null,
    servers_skipped_first: ev.skipped ?? 0, connect_ms: ev.server ? 800 : null,
    seconds_since_previous_send: ev.since ?? null,
    window_opens: t.not_before, window_closes: t.not_after,
    sent_inside_window: ev.what === 'send' ? (ev.at >= t.not_before && ev.at <= t.not_after) : null,
    trigger: 'scheduler', failed_attempts_before: 0 };
}

function checksOf(sends) {
  const net = sends.filter(s => s.what !== 'recovered'), rec = net.filter(s => s.route_recorded);
  const servers = new Set(rec.map(s => s.server)), repeats = rec.filter(s => s.server_kind !== 'node' && s.same_server_as_previous_send === true).length;
  const tor = rec.filter(s => s.over_tor).length, own = rec.filter(s => s.own_circuit).length;
  const inside = net.filter(s => s.sent_inside_window === true).length, outside = net.filter(s => s.sent_inside_window === false).length;
  const summary = !net.length ? 'No transaction has been sent from this vault yet.'
    : !rec.length ? `${net.length} send(s), all recorded before routes were logged — nothing to check.`
    : [`${rec.length} send${rec.length === 1 ? '' : 's'} over ${servers.size} different server${servers.size === 1 ? '' : 's'}`,
      repeats ? `the same broadcast server twice in a row ${repeats} time(s)` : 'never the same broadcast server twice in a row',
      tor === rec.length && own === rec.length ? 'every send over Tor, each asking for its own circuit' : `${tor} of ${rec.length} over Tor, ${own} of ${rec.length} asking for their own circuit`,
      ...(inside + outside ? [outside ? `${outside} first send(s) OUTSIDE the window` : 'every first send inside its window'] : [])].join(' · ');
  return { sends: net.length, sends_with_route_recorded: rec.length, different_servers_used: servers.size, same_server_twice_in_a_row: repeats,
    sends_through_the_node: 0, sends_over_tor: tor, sends_on_own_circuit_request: own, different_circuit_tags: new Set(rec.map(s => s.circuit_tag)).size,
    first_sends_inside_window: inside, first_sends_outside_window: outside, shortest_gap_between_sends_secs: null,
    all_good: net.length > 0 && rec.length === net.length && repeats === 0 && tor === rec.length && own === rec.length && outside === 0,
    needs_attention: repeats > 0 || outside > 0 || tor < rec.length || own < rec.length, summary };
}

// ---------------------------------------------------------------------------------------
// The scenario catalogue. Each entry turns (now, hostile) into a "world": wallets, coins,
// the plan (or none), its transactions, the send events, the log, and the connection.
// ---------------------------------------------------------------------------------------
const SERVERS = ['a', 'b', 'c'].map(onion);

function baseWorld(now) {
  return { now, network: 'Signet', wallets: [], coins: [], plan: null, txs: [], sendEvents: [], extraEvents: [], paused: false,
    chain: 'ok', scheduler_live: true, depth: 3, vaultName: 'design-preview', explorer: null, awaiting: [] };
}
function bothWallets() {
  return ['old', 'new'].map((role, i) => ({ id: i + 1, role, active: true, script_type: 'wpkh', account: 0, source: i ? 'trezor-browser' : 'key', path: "m/84'/1'/0'",
    descriptor: `wpkh([a1b2c3d4/84'/1'/0']${PUB}/<0;1>/*)`, label: null }));
}
function coinsFor(n, planned = 0, now = 0) {
  return Array.from({ length: n }, (_, i) => ({ outpoint: hex64((i + 1) % 10).slice(0, 60) + String(i).padStart(4, '0') + ':' + (i % 3), amount_sats: 100000 * (n - i) + 12345,
    address: oldAddr(i), confirmations: i === n - 1 && n > 3 ? 0 : 6 + i, confirmed_at_ts: i === n - 1 && n > 3 ? null : now - (i + 1) * D,
    is_change: i % 4 === 3, coins_on_address: i === 2 ? 2 : 1, address_history_count: i === 1 ? 3 : i === 5 ? null : 1, key_visible: false,
    wallet_id: 1, account: 0, script_type: 'wpkh', planned: i < planned }));
}

/** A started plan with N transactions laid out one every `gap` seconds from `start`. */
function schedule(txs, start, gap, win = 1800) { txs.forEach((t, i) => { t.not_before = start + i * gap; t.not_after = t.not_before + win; }); return txs; }

const CATALOGUE = {
  'empty-vault': w => w,
  'wallets-only': w => { w.wallets = bothWallets(); w.coins = coinsFor(5, 0, w.now); return w; },
  'plan-draft-not-started': w => {
    w.wallets = bothWallets(); w.coins = coinsFor(6, 4, w.now);
    w.plan = { id: 1, status: 'draft', dial: 4, created_at: w.now - 2 * H, started_at: null };
    w.txs = schedule([1, 2, 3, 4].map(i => makeTx(i, 'queued')), w.plan.created_at + 20 * 60, 2 * H);
    return w;
  },
  'signing-in-progress': w => {
    w.wallets = bothWallets(); w.coins = coinsFor(8, 6, w.now);
    w.plan = { id: 2, status: 'approved', dial: 6, created_at: w.now - 3 * H, started_at: null };
    const st = ['signed', 'signed', 'awaiting_signature', 'awaiting_signature', 'queued', 'queued'];
    w.txs = schedule(st.map((s, i) => makeTx(i + 1, s, { updated_at: w.now - H + i * 60, lifecycle: s === 'signed' ? { built_at: w.now - 2 * H, signed_at: w.now - H + i * 60 } : s === 'awaiting_signature' ? { built_at: w.now - 2 * H } : {} })), w.plan.created_at + 30 * 60, 3 * H);
    w.awaiting = w.txs.filter(t => t.state === 'awaiting_signature').map(t => ({ id: t.id, psbt: 'cHNidP8BAA-fixture-' + t.id }));
    w.extraEvents = [{ kind: 'tx.built', detail: 'id=1 vsize=141', at: w.now - 2 * H }, { kind: 'tx.signed', detail: 'id=1 expected_txid=' + hex64(1), at: w.now - H }];
    return w;
  },
  'running-clean': w => {
    // A started plan sending cleanly: confirmed, broadcasting, and signed (held) sends,
    // with nothing failed, conflicted, stopped, or awaiting a signature.
    w.wallets = bothWallets(); w.coins = coinsFor(6, 5, w.now);
    const S = SERVERS, t = w.now, start = t - D - 4 * H;
    w.plan = { id: 10, status: 'approved', dial: 6, created_at: start - 3 * H, started_at: start };
    const lc = (sentAt, srv, tag, more = {}) => ({ built_at: start - 2 * H, signed_at: start - H, sent_at: sentAt, sent_via: srv, sent_via_kind: 'pool', sent_over_tor: true, own_circuit: true, circuit_tag: tag, exposed_at: sentAt, ...more });
    const win = (open, len = 2 * H) => ({ open, close: open + len });
    w.txs = [
      makeTx(1, 'confirmed', { ...win(start), lifecycle: lc(start + 15 * 60, S[0], '10a0b0c0', { block: { height: 900001, at: start + 45 * 60 }, confirmed_at: start + 2 * H, confirmations: 8 }) }),
      makeTx(2, 'confirmed', { ...win(start + 6 * H), lifecycle: lc(start + 6 * H + 200, S[1], '11a0b0c0', { block: { height: 900015, at: start + 6 * H + 1200 }, confirmed_at: start + 8 * H, confirmations: 5 }) }),
      makeTx(3, 'broadcasting', { ...win(t - 2 * H), lifecycle: lc(t - 90 * 60, S[2], '12a0b0c0', { mempool_checked_at: t - 30 * 60, mempool_check: 'still_known' }) }),
      makeTx(4, 'signed', { ...win(t + 3 * H), lifecycle: { built_at: start - 2 * H, signed_at: start - H } }),
      makeTx(5, 'signed', { ...win(t + 9 * H), lifecycle: { built_at: start - 2 * H, signed_at: start - H } }),
    ];
    w.sendEvents = [
      { id: 601, what: 'send', tx: 1, at: start + 15 * 60, server: S[0], tag: '10a0b0c0' },
      { id: 602, what: 'send', tx: 2, at: start + 6 * H + 200, server: S[1], tag: '11a0b0c0' },
      { id: 603, what: 'send', tx: 3, at: t - 90 * 60, server: S[2], tag: '12a0b0c0' },
    ];
    return w;
  },
  'running-mixed': w => {
    // Day 3 of a ten-transaction plan: every row state at once — confirmed (watched, one
    // settled, one whose block left the chain), confirming, broadcasting (one re-sent),
    // failed, conflicted, signed (window ahead), awaiting a signature (retried by hand).
    w.wallets = bothWallets(); w.coins = coinsFor(12, 10, w.now);
    const S = SERVERS, t = w.now, start = t - 2 * D - 3 * H;
    w.plan = { id: 3, status: 'approved', dial: 7, created_at: start - 5 * H, started_at: start };
    const lc = (sentAt, srv, tag, more = {}) => ({ built_at: start - 4 * H, signed_at: start - 3 * H, sent_at: sentAt, sent_via: srv, sent_via_kind: 'pool', sent_over_tor: true, own_circuit: true, circuit_tag: tag, exposed_at: sentAt, ...more });
    const win = (open, len = 2 * H) => ({ open, close: open + len });
    w.txs = [
      makeTx(1, 'confirmed', { ...win(start), lifecycle: lc(start + 10 * 60, S[0], '0a0b0c0d', { block: { height: 900001, at: start + 40 * 60 }, confirmed_at: start + 2 * H, confirmations: 9 }) }),
      makeTx(2, 'confirmed', { ...win(start + 5 * H), lifecycle: lc(start + 5 * H + 300, S[1], '1a1b1c1d', { block: { height: 900012, at: start + 5 * H + 1800 }, confirmed_at: start + 7 * H, confirmations: 4 }) }),
      makeTx(3, 'confirmed', { ...win(start + 10 * H), lifecycle: lc(start + 10 * H + 100, S[1], '2a2b2c2d', { block: { height: 900020, at: start + 10 * H + 1500 }, confirmed_at: start + 12 * H, confirmations: 2, reorgs: 1, reorg_suspected_at: t - 3 * H }) }),
      makeTx(4, 'confirming', { ...win(t - 5 * H - 20 * 60), lifecycle: lc(t - 5 * H, S[2], '3a3b3c3d', { mempool_checked_at: t - 4 * H, mempool_check: 'still_known', block: { height: 900031, at: t - 50 * 60 }, confirmations: 1 }) }),
      makeTx(5, 'broadcasting', { ...win(t - 2 * H + 10 * 60, 110 * 60), lifecycle: lc(t - 2 * H, S[0], '4a4b4c4d', { mempool_checked_at: t - H, mempool_check: 'still_known' }) }), // sent 10 minutes before its window
      makeTx(6, 'broadcasting', { ...win(t - 9 * H - 15 * 60), lifecycle: lc(t - 9 * H, S[2], '5a5b5c5d', { mempool_checked_at: t - 40 * 60, mempool_check: 'still_known', resends: 1, last_resent_at: t - 70 * 60 }) }),
      makeTx(7, 'failed', { ...win(t - 6 * H - 1800, H), lifecycle: { built_at: start - 4 * H, signed_at: start - 3 * H, attempts_failed: 3, failed_at: t - 6 * H, last_error: 'server said: <b>connection refused</b>' } }),
      makeTx(8, 'conflicted', { ...win(t - 8 * H - 30 * 60), lifecycle: lc(t - 8 * H, S[1], '6a6b6c6d', { conflict: { kind: 'tx.conflicted', at: t - 7 * H } }) }),
      makeTx(9, 'signed', { ...win(t + 2 * H + 15 * 60), lifecycle: { built_at: start - 4 * H, signed_at: start - 3 * H } }),
      makeTx(10, 'awaiting_signature', { ...win(t + 8 * H), lifecycle: { built_at: t - 30 * 60, retries: 1 } }),
    ];
    w.sendEvents = [
      { id: 101, what: 'send', tx: 1, at: start + 10 * 60, server: S[0], tag: '0a0b0c0d' },
      { id: 102, what: 'send', tx: 2, at: start + 5 * H + 300, server: S[1], tag: '1a1b1c1d', skipped: 1 },
      { id: 103, what: 'send', tx: 3, at: start + 10 * H + 100, server: S[1], tag: '2a2b2c2d' }, // the same server twice in a row
      { id: 104, what: 'send', tx: 6, at: t - 9 * H, server: S[2], tag: '5a5b5c5d' },
      { id: 105, what: 'send', tx: 8, at: t - 8 * H, server: S[1], tag: '6a6b6c6d' },
      { id: 106, what: 'send', tx: 4, at: t - 5 * H, server: S[2], tag: '3a3b3c3d' },
      { id: 107, what: 'send', tx: 5, at: t - 2 * H, server: S[0], tag: '4a4b4c4d' },
      { id: 108, what: 're-send', tx: 6, at: t - 70 * 60, server: S[1], tag: '7a7b7c7d' },
    ];
    w.extraEvents = [
      { kind: 'tx.broadcast_failed', detail: 'id=7 attempts=3 last_error=connection refused', at: t - 6 * H },
      { kind: 'tx.conflicted', detail: 'id=8 our=' + hex64(8) + ' competitor=' + hex64(9), at: t - 7 * H },
      { kind: 'tx.reorg_suspected', detail: 'id=3 txid=' + hex64(3) + ' height=900020', at: t - 3 * H },
      { kind: 'tx.retried', detail: 'id=10 from=failed', at: t - 30 * 60 },
      { kind: 'log.warn', detail: "[log] call 'ping' failed with Resource temporarily unavailable (os error 11), retry: 1/1 log.target=electrum_client::client log.module_path=electrum_client::client log.file=/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/elec", at: t - 4 * H },
      { kind: 'chain.broadcast_server_skipped', detail: 'count=1', at: start + 5 * H + 200 },
      { kind: 'scheduler.catch_up', detail: 'behind_by=1860 re-anchored=2', at: t - 10 * H },
      { kind: 'log.error', detail: '[server::scheduler] beat PANICKED at the mempool check', at: t - 20 * 60 },
    ];
    return w;
  },
  'paused': w => { CATALOGUE['running-mixed'](w); w.paused = true; return w; },
  'all-confirmed-verifying': w => {
    w.wallets = bothWallets(); w.coins = coinsFor(5, 5, w.now);
    const start = w.now - 3 * D;
    w.plan = { id: 4, status: 'approved', dial: 5, created_at: start - 2 * H, started_at: start, verification: null };
    w.txs = schedule([1, 2, 3, 4, 5].map(i => makeTx(i, 'confirmed', { lifecycle: { built_at: start - 90 * 60, signed_at: start - H, sent_at: start + i * 8 * H + 120, sent_via: SERVERS[i % 3], sent_via_kind: 'pool', sent_over_tor: true, own_circuit: true, circuit_tag: `${i}a${i}b${i}c${i}d`, block: { height: 900000 + i * 5, at: start + i * 8 * H + 1500 }, confirmed_at: start + i * 8 * H + 2 * H, confirmations: 12 - i, exposed_at: start + i * 8 * H + 120 } })), start + 60, 8 * H);
    w.sendEvents = w.txs.map((t, k) => ({ id: 200 + k, what: 'send', tx: t.id, at: t.sent_at, server: t.sent_via, tag: t.circuit_tag }));
    return w;
  },
  'completed-verified': w => {
    CATALOGUE['all-confirmed-verifying'](w);
    w.plan = { ...w.plan, status: 'completed', verification: { status: 'verified', outputs_checked: w.txs.reduce((a, t) => a + t.outputs.length, 0), depth: 3, source_residual_sats: 100 } };
    return w;
  },
  'completed-partial': w => {
    w.wallets = bothWallets(); w.coins = coinsFor(5, 3, w.now);
    const start = w.now - 4 * D;
    w.plan = { id: 5, status: 'completed', dial: 3, created_at: start - H, started_at: start, verification: { status: 'archived', confirmed: 3, failed: 2, conflicts_released: 0 } };
    w.txs = schedule([
      ...[1, 2, 3].map(i => makeTx(i, 'confirmed', { lifecycle: { built_at: start - 50 * 60, signed_at: start - 40 * 60, sent_at: start + i * 6 * H + 90, sent_via: SERVERS[i % 3], sent_via_kind: 'pool', sent_over_tor: true, own_circuit: true, circuit_tag: `${i}c${i}c${i}c${i}c`, block: { height: 900100 + i, at: start + i * 6 * H + 900 }, confirmed_at: start + i * 6 * H + 3 * H, confirmations: 20, exposed_at: start + i * 6 * H + 90 } })),
      ...[4, 5].map(i => makeTx(i, 'failed', { lifecycle: { built_at: start - 50 * 60, signed_at: start - 40 * 60, attempts_failed: 3, failed_at: start + i * 6 * H + 3000, last_error: 'Tor circuit timed out', exposed_at: i === 5 ? start + i * 6 * H + 100 : null } })),
    ], start + 60, 6 * H);
    w.sendEvents = w.txs.filter(t => t.sent_at).map((t, k) => ({ id: 300 + k, what: 'send', tx: t.id, at: t.sent_at, server: t.sent_via, tag: t.circuit_tag }));
    w.extraEvents = [4, 5].map(i => ({ kind: 'tx.broadcast_failed', detail: `id=${i} attempts=3 last_error=Tor circuit timed out`, at: start + i * 6 * H + 3000 }));
    return w;
  },
  'previous-migration-plus-draft': w => {
    // The latest plan is a draft; the vault's log still holds the previous migration's
    // sends (transaction ids this plan does not have), so /events/sends lists them and
    // /plan/journey does not.
    CATALOGUE['plan-draft-not-started'](w);
    w.plan = { ...w.plan, id: 7 };
    const old = w.now - 20 * D;
    w.foreignSends = [101, 102, 103].map((id, k) => ({ event_id: 400 + k, at: old + k * 7 * H, at_utc: new Date((old + k * 7 * H) * 1000).toISOString().replace(/\.\d+Z$/, 'Z'), what: 'send', tx: id, txid: hex64(k + 4), route_recorded: true,
      server: SERVERS[k % 2], server_kind: 'pool', pool_size: 3, over_tor: true, own_circuit: true, circuit_tag: `${k}f${k}f${k}f${k}f`, newnym: 'off', same_server_as_previous_send: k ? false : null,
      servers_skipped_first: 0, connect_ms: 700, seconds_since_previous_send: k ? 7 * H : null, window_opens: old + k * 7 * H - 600, window_closes: old + k * 7 * H + 1200, sent_inside_window: true, trigger: 'scheduler', failed_attempts_before: 0 }));
    w.extraEvents = [{ kind: 'plan.completed', detail: 'id=6 verified=yes', at: old + 2 * D }];
    return w;
  },
  'node-down': w => { CATALOGUE['running-mixed'](w); w.chain = 'node-down'; return w; },
  'tor-not-verified': w => { CATALOGUE['running-mixed'](w); w.chain = 'tor-unverified'; return w; },
  'amounts-partly-unknown': w => { CATALOGUE['running-mixed'](w); for (const t of w.txs) if (t.id === 2 || t.id === 9) t.unknown = true; return w; },
  'ready-to-start': w => {
    w.wallets = bothWallets(); w.coins = coinsFor(5, 3, w.now);
    w.plan = { id: 9, status: 'approved', dial: 5, created_at: w.now - H, started_at: null };
    w.txs = schedule([1, 2, 3].map(i => makeTx(i, 'signed', { updated_at: w.now - 30 * 60 + i * 60, lifecycle: { built_at: w.now - 50 * 60, signed_at: w.now - 30 * 60 + i * 60 } })), w.plan.created_at + 15 * 60, 4 * H);
    return w;
  },
  'large-plan-120': w => {
    // 120 transactions, one every four hours over twenty days; day 8. Windows before now
    // are sent (confirmed, confirming, broadcasting, one failed); the rest are held.
    w.wallets = bothWallets(); w.coins = coinsFor(120, 120, w.now);
    const start = w.now - 187 * H;
    w.plan = { id: 8, status: 'approved', dial: 9, created_at: start - 3 * H, started_at: start };
    const states = i => i <= 36 ? 'confirmed' : i <= 40 ? 'confirming' : i <= 46 ? 'broadcasting' : i === 47 ? 'failed' : 'signed';
    w.txs = schedule(Array.from({ length: 120 }, (_, k) => { const i = k + 1, st = states(i); const sentAt = start + (i - 1) * 4 * H + 60;
      return makeTx(i, st, { amount: 500000 + i * 3000, fee: 150 + (i % 7), lifecycle: { built_at: start - 2 * H, signed_at: start - H,
        ...(SENT.includes(st) ? { sent_at: sentAt, sent_via: SERVERS[i % 3], sent_via_kind: 'pool', sent_over_tor: true, own_circuit: true, circuit_tag: ('0000000' + i.toString(16)).slice(-8), exposed_at: sentAt } : {}),
        ...(st === 'confirmed' ? { block: { height: 900000 + i, at: sentAt + 900 }, confirmed_at: sentAt + 2 * H, confirmations: 6 + (36 - i) } : {}),
        ...(st === 'confirming' ? { block: { height: 900050 + i, at: sentAt + 600 }, confirmations: 1 + (i % 2) } : {}),
        ...(st === 'failed' ? { attempts_failed: 3, failed_at: sentAt + 1800, last_error: 'no server answered' } : {}) } }); }), start, 4 * H);
    w.sendEvents = w.txs.filter(t => t.sent_at).map((t, k) => ({ id: 500 + k, what: 'send', tx: t.id, at: t.sent_at, server: t.sent_via, tag: t.circuit_tag }));
    w.extraEvents = [{ kind: 'tx.broadcast_failed', detail: 'id=47 attempts=3 last_error=no server answered', at: start + 46 * 4 * H + 1800 }];
    return w;
  },
  'old-plan-no-events': w => {
    // A plan written before the trail recorded tx.* events: created_at 0, no lifecycle,
    // no sends on record. The rows alone say what happened.
    w.wallets = bothWallets(); w.coins = coinsFor(4, 4, w.now);
    const start = w.now - 30 * D;
    w.plan = { id: 1, status: 'approved', dial: 2, created_at: 0, started_at: start };
    w.txs = schedule([
      makeTx(1, 'confirmed', { lifecycle: { block: { height: 850001, at: null }, confirmations: 400, exposed_at: start + 100 } }),
      makeTx(2, 'confirmed', { lifecycle: { block: { height: 850044, at: null }, confirmations: 357, exposed_at: start + D + 100 } }),
      makeTx(3, 'broadcasting', { lifecycle: { exposed_at: start + 2 * D + 100 } }),
      makeTx(4, 'signed', {}),
    ], start + 60, D);
    w.txs[3].not_before = w.now + 3 * H; w.txs[3].not_after = w.now + 5 * H;
    w.noTxEvents = true;
    return w;
  },
};

const ROUTE_FAILURE_TARGETS = ['/api/engine/status', '/api/setup/status', '/api/txs', '/api/plan/journey', '/api/plan/detail', '/api/plan',
  '/api/events', '/api/events/sends', '/api/chain/status', '/api/wallets', '/api/wallets/old/utxos', '/api/plan/preview', '/api/txs/awaiting'];

// What the server lists as tried. With `--startos` (first-box-run 02) that is the saved node and
// the StartOS Mempool the wrapper named, and none of the fixed targets.
function defaultDetectTried(chainObj, cands, onStartos) {
  const list = [];
  const startos = chainObj.electrum_local && /^tcp:\/\/10\.0\.3\.1:\d+/.test(chainObj.electrum_url || '');
  if (onStartos) {
    const addr = (chainObj.electrum_url || 'tcp://10.0.3.1:50001').replace(/^tcp:\/\//i, '').replace(/\/+$/, '');
    list.push({ kind: 'electrum', preset: 'startos', label: 'StartOS', address: addr, answered: cands.some(c => c.kind === 'electrum' && c.preset === 'startos') });
    if (cands.some(c => c.kind === 'explorer' && c.preset === 'startos')) list.push({ kind: 'explorer', preset: 'startos', label: 'StartOS mempool', address: '10.0.3.1:49613', answered: true });
    return list;
  }
  const localPort = chainObj.network === 'Signet' ? 60601 : chainObj.network === 'Regtest' ? 60401 : 50001;
  const has = (kind, preset, address) => cands.some(c =>
    c.kind === kind && (
      (preset && c.preset === preset) ||
      (c.url || '').replace(/^(?:tcp|ssl|https?):\/\//i, '').replace(/\/+$/, '').toLowerCase() === address.toLowerCase()
    )
  );
  if (startos) {
    const addr = (chainObj.electrum_url || 'tcp://10.0.3.1:50001').replace(/^tcp:\/\//i, '').replace(/\/+$/, '');
    list.push({ kind: 'electrum', preset: 'startos', label: 'StartOS', address: addr, answered: has('electrum', 'startos', addr) });
  }
  list.push({ kind: 'electrum', preset: 'localhost', label: 'This machine', address: `127.0.0.1:${localPort}`, answered: has('electrum', 'localhost', `127.0.0.1:${localPort}`) });
  list.push({ kind: 'electrum', preset: 'umbrel', label: 'Umbrel', address: 'umbrel.local:50001', answered: has('electrum', 'umbrel', 'umbrel.local:50001') });
  list.push({ kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', address: 'umbrel.local:3006', answered: has('explorer', 'umbrel', 'umbrel.local:3006') });
  list.push({ kind: 'explorer', preset: 'localhost', label: 'Local mempool', address: '127.0.0.1:3006', answered: has('explorer', 'localhost', '127.0.0.1:3006') });
  list.push({ kind: 'explorer', preset: 'localhost', label: 'Local mempool', address: '127.0.0.1:4080', answered: has('explorer', 'localhost', '127.0.0.1:4080') });
  return list;
}

// ---------------------------------------------------------------------------------------
// Assembly: world → routes + expectations
// ---------------------------------------------------------------------------------------
function assemble(w, name, opts) {
  const hostile = !!opts.hostile, now = w.now, depth = w.depth;
  const txs = w.txs, total = txs.length, plan = w.plan;
  const by = s => txs.filter(t => t.state === s).length;
  const known = txs.filter(t => !t.unknown);
  const started = !!(plan && plan.started_at), history = !!(plan && plan.status === 'completed');
  const confirmed = by('confirmed'), confirming = by('confirming'), broadcasting = by('broadcasting'), failed = by('failed'), conflicted = by('conflicted'), signedHeld = by('signed');
  const unsigned = txs.filter(t => UNSIGNED.includes(t.state)).length;
  const canStart = !!plan && plan.status === 'approved' && !started && total > 0 && unsigned === 0 && failed === 0;
  const unsignedCount = started ? 0 : unsigned;
  const vaultName = hostile ? `${HOSTILE}-vault` : w.vaultName;
  const privacyNotes = text('One source coin per transaction. Timing variation does not make the funding graph untraceable.', hostile, true);

  // ---- the plan and its transactions ----
  const opens = txs.map(t => t.not_before).filter(x => x > 0);
  const startUnix = opens.length ? Math.min(...opens) : now, endUnix = Math.max(0, ...txs.map(t => t.not_after));
  const totalInput = known.reduce((a, t) => a + t.amount, 0), totalFee = known.reduce((a, t) => a + t.fee, 0);
  const detail = plan ? { plan_id: plan.id, plan_status: plan.status, output_shape: 'split', min_output_sats: 50000, is_current: !history, tx_count: total,
    total_fee_sats: totalFee, total_input_sats: totalInput, amounts_complete: known.length === total, unknown_amount_txs: total - known.length,
    fee_limit_pct: 10, start_unix: startUnix, end_unix: endUnix, duration_secs: Math.max(0, endUnix - startUnix), now_unix: now,
    plan_created_at: plan.created_at, started_at: plan.started_at,
    // D125: before Start, this draw against the range of its size and pace — inside it by
    // default; `w.paceDraw` = 'longer' | 'shorter' places the draw outside, `w.paceRedraw`
    // = 'manual_fee' marks a plan made with a manual fee range.
    pace_spread: plan && !started && !history && total ? (() => { const from = Math.max(0, endUnix - plan.created_at);
      const k = w.paceDraw === 'longer' ? [0.3, 0.42, 0.6] : w.paceDraw === 'shorter' ? [1.6, 2.1, 2.7] : [0.7, 0.95, 1.4];
      return { dial: plan.dial, tx_count: total, from_start_secs: from, completion_secs: k.map(f => Math.round(from * f)), first_window_secs: [600, 1800, 5400], redraw: w.paceRedraw || 'available' }; })() : null,
    txs: txs.map(t => detailTx(t, hostile)) } : null;
  const txById = new Map(txs.map(t => [t.id, t]));
  // Sends, oldest first; the previous server chain as send_report walks it.
  let prev = null, prevAt = null; const sends = [];
  for (const ev of [...w.sendEvents].sort((a, b) => a.at - b.at)) {
    const t = txById.get(ev.tx); if (!t) throw new Error(`send event ${ev.id} names tx ${ev.tx}, which the plan does not have`);
    sends.push(sendRow({ since: prevAt == null ? null : ev.at - prevAt, ...ev }, t, prev, hostile));
    if (ev.what !== 'recovered') { prev = ev.server || null; prevAt = ev.at; }
  }
  const allSends = [...(w.foreignSends || []), ...sends];
  const checks = checksOf(allSends);
  const journey = detail ? { ...detail, confirmation_depth: depth, watch_blocks: 6, txs: txs.map(t => journeyTx(t, depth, hostile)), sends, checks } : null;
  const nextSigned = txs.filter(t => t.state === 'signed' && t.not_before > now).sort((a, b) => a.not_before - b.not_before)[0];
  const nextWindow = started && !history && nextSigned ? nextSigned.not_before : null;
  const lastCloses = started && !history && total ? Math.max(...txs.map(t => t.not_after)) : null;
  const expiredSigned = started ? txs.filter(t => t.state === 'signed' && t.not_after < now).length : 0;
  const verification = plan && plan.verification !== undefined ? plan.verification : null;
  const startPreview = plan && !started && total ? { first_window_offset_secs: Math.max(0, startUnix - plan.created_at), last_window_closes_offset_secs: Math.max(0, endUnix - plan.created_at) } : null;

  const settling = txs.filter(t => t.state === 'confirmed' && (t.confirmations ?? 0) < 6).length;
  const torMode = w.chain === 'tor-unverified';
  const engine = { paused: w.paused, confirmed, confirming, confirmation_depth: depth, total, expired_signed: expiredSigned, conflicted, contested: 0, failed,
    drivable: Math.max(0, total - confirmed - conflicted - failed), plan_id: plan ? plan.id : 0, started_at: plan ? plan.started_at : null,
    can_start: canStart, unsigned_count: unsignedCount, signed_held: signedHeld, broadcasting, next_window_opens_at: nextWindow, last_window_closes_at: lastCloses,
    address_check: { on: !torMode, why: !torMode ? 'your own node checks each address before its send' : 'the read connection is not your own node' },
    scheduler_live: w.scheduler_live, scheduler_last_beat_age_secs: w.scheduler_live ? 7 : null, plan_status: plan ? plan.status : '' };
  const setup = { source_wallet: w.wallets.some(x => x.role === 'old'), destination_wallet: w.wallets.some(x => x.role === 'new'),
    utxo_count: w.coins.filter(c => !c.planned).length, utxo_total_sats: w.coins.filter(c => !c.planned).reduce((a, c) => a + c.amount_sats, 0),
    plan: plan ? { id: plan.id, status: plan.status, dial: plan.dial, created_at: plan.created_at, is_current: !history, tx_count: total, confirmed, confirming,
      verification, started_at: plan.started_at, can_start: canStart, unsigned_count: unsignedCount, start_preview: startPreview,
      pace: { dial: plan.dial, original_dial: plan.dial, changed_at: null },
      // D153: the gap limit the destination wallet's software needs, as the engine answers it:
      // null when the usual 20 covers the plan (every plan here pays fewer than 20 addresses),
      // `gapLimit` for a plan that reaches further.
      destination_gap_limit: w.gapLimit ?? null } : null,
    awaiting_signature: by('awaiting_signature'), signed_held: signedHeld,
    engine: { paused: w.paused, confirmed, confirming, confirmation_depth: depth, total, expired_signed: expiredSigned, conflicted, failed, drivable: engine.drivable, settling, settled_depth: 6 },
    scheduler_live: w.scheduler_live, scheduler_last_beat_age_secs: engine.scheduler_last_beat_age_secs, network: w.network,
    started_at: plan ? plan.started_at : null, can_start: canStart, unsigned_count: unsignedCount, next_window_opens_at: nextWindow, last_window_closes_at: lastCloses };
  const planResp = plan ? { plan_id: plan.id, is_current: !history, status: plan.status, tx_count: total, total_input_sats: totalInput, total_fee_sats: totalFee,
    amounts_complete: known.length === total, unknown_amount_txs: total - known.length, completion_unix: endUnix, privacy_score: 0.67,
    privacy_notes: `${privacyNotes} (progress: ${confirmed}/${total} confirmed)`, fee_source: 'unknown', fee_sat_per_vb: 0, output_shape: 'split', min_output_sats: 50000 } : null;

  // ---- the log: the migration's own events, derived from the rows, plus the extras ----
  let id = 1; const events = [];
  const push = (kind, detail, at) => events.push({ id: id++, created_at: at, kind, detail });
  push('vault.opened', `name=${vaultName}`, now - 40 * D);
  for (const x of w.wallets) push('wallet.imported', `role=${x.role} source=${x.source} fingerprint=a1b2c3d4 ${text('key imported', hostile)}`, now - 39 * D + x.id * H);
  if (w.coins.length) push('wallet.synced', `utxos=${w.coins.length} total_sats=${w.coins.reduce((a, c) => a + c.amount_sats, 0)}`, now - 38 * D);
  if (plan) { push('plan.generated', `id=${plan.id} dial=${plan.dial} txs=${total}`, plan.created_at || now - 37 * D); push('plan.reviewed', `id=${plan.id}`, (plan.created_at || now - 37 * D) + 120); }
  if (plan && !w.noTxEvents) for (const t of txs) {
    if (t.built_at) push('tx.built', `id=${t.id} vsize=141`, t.built_at);
    if (t.signed_at) push('tx.signed', `id=${t.id} expected_txid=${t.txid || ''}`, t.signed_at);
    if (t.confirmed_at) push('tx.confirmed', `id=${t.id} txid=${t.txid} height=${t.block ? t.block.height : 0}`, t.confirmed_at);
  }
  if (!w.noTxEvents) for (const ev of w.sendEvents) { const t = txById.get(ev.tx); events.push({ id: ev.id, created_at: ev.at, kind: ev.what === 're-send' ? 'tx.rebroadcast' : 'tx.broadcast', detail: `id=${t.id} txid=${t.txid} via=${text(ev.server, hostile, true)} via_kind=pool tor=yes own_circuit=yes circuit_tag=${ev.tag} sent_at=${ev.at} window=${t.not_before}..${t.not_after}` }); }
  if (started && plan) push('plan.started', `id=${plan.id} started_at=${plan.started_at}`, plan.started_at);
  for (const e of w.extraEvents) events.push({ id: id++, created_at: e.at, kind: e.kind, detail: text(e.detail, hostile) });
  push('app.digest', `contacts=3 reads=58 sends=${sends.length} ${text('hourly digest', hostile)}`, now - 25 * 60);
  events.sort((a, b) => a.created_at - b.created_at || a.id - b.id);
  events.forEach((e, i) => { e.id = i + 1; });
  const annotate = e => { const a = ATTENTION[e.kind]; return { ...e, level: a ? a[0] : null, why: a ? text(a[1], hostile) : null }; };
  const annotated = events.map(annotate).reverse(); // the route answers newest first
  const problems = annotated.filter(e => e.level === 'problem').length, notes = annotated.filter(e => e.level === 'note').length;
  const unplaced = [{ level: 'problem', event_id: 0, at: 0, kind: 'app.digest', why: text('connected to 203.0.113.9:50001 without Tor (1 time(s)) and it is not the server balances are read from', hostile), detail: '' }];
  const attentionItems = annotated.filter(e => e.level).slice(0, 6).map(e => ({ level: e.level, event_id: e.id, at: e.created_at, kind: e.kind, why: e.why, detail: e.detail }));
  const attention = { problems: problems + 1, notes, summary: `${problems + 1} problem(s) need a look · ${notes} note(s) to skim.`, items: attentionItems };
  const contacts = [
    { server: '10.0.3.1:50001', role: 'reads', transport: 'direct', over_tor: false, connections_ok: 58, connections_failed: 0 },
    { server: text(SERVERS[1].replace('tcp://', ''), hostile, true), role: 'broadcast pool', transport: 'tor+own_circuit', over_tor: true, connections_ok: 2, connections_failed: 1 },
    { server: '203.0.113.9:50001', role: 'other', transport: 'direct', over_tor: false, connections_ok: 1, connections_failed: 0 }];

  // ---- the connection ----
  const pool = SERVERS.map(s => text(s, hostile, true));
  const nodeOk = w.chain !== 'node-down', tor = w.chain === 'tor-unverified', isRegtest = w.network === 'Regtest';
  // `startos`: the wrapper's boot default sends through the same server (first-box-run 08).
  const splitBroadcast = !tor && !isRegtest && !w.startos;
  const chain = { network: w.network, startos: !!w.startos, docker: !!w.docker, server_chosen: true, electrum_url: isRegtest ? 'tcp://127.0.0.1:60401' : tor ? 'tcp://' + 'r'.repeat(56) + '.onion:50001' : 'tcp://10.0.3.1:50001',
    broadcast: { split: splitBroadcast, electrum_url: splitBroadcast ? pool[0] : null, pool: splitBroadcast ? pool : [], last_server: splitBroadcast ? pool[1] : null, servers: [],
      health: {}, transport: splitBroadcast ? 'tor' : isRegtest ? 'direct' : 'tor', transport_label: splitBroadcast ? 'tor (verified)' : isRegtest ? 'direct' : 'tor (unverified)', isolated: !isRegtest,
      electrum: splitBroadcast ? { ok: nodeOk, detail: nodeOk ? 'Fulcrum responding · tip 900031' : text('no server responding', hostile) } : null },
    tor_enabled: tor, electrum_local: !tor, transport: tor ? 'tor' : 'local node', transport_label: tor ? 'tor (unverified)' : 'local node',
    transport_verified: !tor && !isRegtest && nodeOk, proof_at: now - 600, ack_set: false,
    proof: isRegtest ? { state: 'green', detail: 'regtest local' } : tor ? { state: 'amber', detail: text('Tor route not proven yet', hostile) } : nodeOk ? { state: 'green', detail: 'exit 185.220.101.5', exit_ip: '185.220.101.5' } : { state: 'red', detail: text('the proxy refused the connection', hostile) },
    electrum: { ok: nodeOk, ...(w.startos ? { server_version: 'electrs/0.12.1' } : {}), detail: nodeOk ? 'tip 900031' : text('refused by the host', hostile) },
    rotation: { configured: false, control_addr: null, auth: null, policy: 'proceed-unrotated', held: false, last: null, socks_owned_by_control: null } };
  // The box's node at a new port, for a vault that saved the old one (first-box-run follow-ups 08).
  chain.offered_node = w.offeredNode ? { electrum_url: w.offeredNode, electrum_local: true } : null;
  // The Docker version before a server is saved (its ticket 15): nothing to read from, nothing tested.
  if (w.chain === 'no-server') Object.assign(chain, { server_chosen: false, electrum_url: null, electrum: null, proof: null, proof_at: null,
    tor_enabled: true, electrum_local: false, transport: 'tor', transport_label: 'tor (unverified)', transport_verified: false,
    broadcast: { ...chain.broadcast, split: false, electrum_url: null, pool: [], last_server: null, transport_label: 'tor (unverified)', electrum: null } });
  const poolDefaults = { network: w.network, urls: pool, source_commit: 'a'.repeat(40), empty_reason: 'No bundled onion servers for this network.',
    checked_at: null, checked_by: null, usable_count: 0, bundled_count: pool.length, found: [], max: 64, servers: [] };

  // ---- previews for the Pace step: both shapes, pace 1…10 ----
  const avail = w.coins.filter(c => !c.planned), availSats = avail.reduce((a, c) => a + c.amount_sats, 0);
  const preview = whole => ({ output_shape: whole ? 'whole' : 'split', min_output_sats: 50000, utxo_count: avail.length, fee_source: 'provided', fee_sat_per_vb: 2, fee_limit_pct: 10, coin_fee_limit_pct: 20,
    total_input_sats: availSats, smallest_utxo_sats: avail.length ? Math.min(...avail.map(c => c.amount_sats)) : 0, extra_output_cost_sats: 62,
    dials: Array.from({ length: 10 }, (_, i) => ({ dial: i + 1, tx_count: avail.length, total_outputs: whole ? avail.length : avail.length * 2, total_fee_sats: avail.length * (w.feePerCoin || (whole ? 180 : 220)),
      fee_pct: availSats ? +((avail.length * (w.feePerCoin || (whole ? 180 : 220))) / availSats * 100).toFixed(3) : 0, total_input_sats: availSats, completion_offset_secs: (i + 1) * 5 * H, first_window_offset_secs: 600 + i * 300,
      completion_typical_secs: (i + 1) * 6 * H, completion_range_secs: [(i + 1) * 4 * H, (i + 1) * 9 * H], first_window_typical_secs: 900 + i * 300, first_window_range_secs: [300, 2400 + i * 600], privacy_score: +(0.3 + i * 0.06).toFixed(2),
      skipped_coins: { count: 0, sats: 0, uneconomical: { count: 0, sats: 0 }, unconfirmed: { count: avail.filter(c => c.confirmations < 1).length, sats: avail.filter(c => c.confirmations < 1).reduce((a, c) => a + c.amount_sats, 0) } } })) });

  const wallets = w.wallets.map(x => hostile ? { ...x, label: text('my label', hostile, true), path: x.path } : x);
  const coins = w.coins.map(c => hostile ? { ...c, address: c.address + HOSTILE } : c);

  // ---- the route table ----
  const calls = { regenerate: 0, pacePosts: [], detectPosts: [], nodePosts: [], onboardingPosts: [], landfallGets: 0, landfallPosts: [], explorerPosts: [], pricePosts: [], vaultCreates: [] };
  let explorerBase = w.explorer;
  let onboardingCompleted = w.onboardingCompleted !== undefined ? !!w.onboardingCompleted : true;
  let landfallShownPlanId = w.landfallShownPlanId !== undefined ? w.landfallShownPlanId : null;
  let priceSetting = { mode: 'off', manual_usd: null, manual_at: null, source: 'kraken', source_label: 'Kraken', mainnet: w.network === 'Bitcoin' };
  if (w.priceUsd) priceSetting = { ...priceSetting, mode: 'manual', manual_usd: w.priceUsd, manual_at: now };
  if (w.priceSource) priceSetting = { ...priceSetting, mode: 'fetch', source: w.priceSource, source_label: w.priceSource === 'startos-mempool' ? 'StartOS mempool' : w.priceSource };
  const json = v => v, routes = {
    '/health': { network: w.network, docker: !!w.docker },
    '/api/vault/status': { unlocked: false, keep_sending_after_restart: !!w.automaticContinue, network: w.network, boot_network: w.bootNetwork || w.network || 'Signet', create_networks: w.createNetworks || ['Bitcoin', 'Signet', 'Testnet', ...(w.network === 'Regtest' ? ['Regtest'] : [])], vault_path: `vaults/${vaultName}.db` },
    '/api/vault/list': { vaults: [{ name: vaultName, network: w.network, unstamped: false, last_opened_at: now - 2 * D }, { name: 'older-vault', network: null, unstamped: true, last_opened_at: now - 90 * D }] },
    '/api/vault/create': (_url, body) => {
      calls.vaultCreates.push(body || {});
      return { ok: true, network: w.network, backup_note: 'Back up the vault file and its .salt sidecar.' };
    },
    '/api/vault/open': (_url, _body) => ({ ok: true, network: w.network }),
    '/api/vault/lock': (_url, _body) => ({
      unlocked: false,
      screen_locked: !!(started && !w.paused && !history && w.scheduler_live !== false),
      name: vaultName,
      network: w.network,
    }),
    '/api/settings/onboarding': (_url, body) => {
      if (body && typeof body.completed === 'boolean') {
        calls.onboardingPosts.push(body);
        if (!body.completed) return { status: 400, body: { error: 'onboarding completion can only be set to true' } };
        onboardingCompleted = true;
      }
      return { completed: onboardingCompleted };
    },
    '/api/settings/landfall': (_url, body) => {
      if (body && typeof body === 'object' && 'plan_id' in body) {
        calls.landfallPosts.push(body);
        const id = Number(body.plan_id);
        if (!Number.isInteger(id) || id <= 0 || !w.plan || id !== w.plan.id) {
          return { status: 400, body: { error: `plan ${body.plan_id} does not exist in this vault` } };
        }
        landfallShownPlanId = landfallShownPlanId == null ? id : Math.max(landfallShownPlanId, id);
        return { shown_plan_id: landfallShownPlanId };
      }
      calls.landfallGets++;
      return { shown_plan_id: landfallShownPlanId };
    },
    '/api/settings/explorer': (_url, body) => {
      if (body && typeof body.explorer_base === 'string') {
        calls.explorerPosts.push(body);
        const raw = body.explorer_base.trim();
        if (raw) {
          const m = /^https?:\/\/(\[[^\]]+\]|[^/:?#]+)(?::\d+)?\/?$/i.exec(raw);
          if (!m) {
            return { status: 400, body: { error: 'explorer URL must start with http:// or https:// (e.g. https://192.168.1.10:4080/)' } };
          }
          const host = m[1].replace(/^\[|\]$/g, '').toLowerCase();
          const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
          const privIp = ipv4
            ? [1, 2, 3, 4].map(i => +ipv4[i]).every(n => n <= 255) && (+ipv4[1] === 127 || +ipv4[1] === 10 || (+ipv4[1] === 172 && +ipv4[2] >= 16 && +ipv4[2] <= 31) || (+ipv4[1] === 192 && +ipv4[2] === 168))
            : (host === '::1' || /^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host));
          const own = host === 'localhost' || host.endsWith('.local') || host.endsWith('.onion') || privIp;
          if (!own) {
            return {
              status: 400,
              body: { error: `'${host}' is not your own explorer: use a private IP (10/8, 172.16/12, 192.168/16), localhost, a .local LAN name or a .onion — a public explorer learns every address and transaction you click` },
            };
          }
        }
        explorerBase = raw ? (raw.endsWith('/') ? raw : raw + '/') : null;
      }
      return { explorer_base: explorerBase };
    },
    // D110: dollar values are off by default, so the page never asks /api/price.
    '/api/settings/price': (_url, body) => {
      if (body && typeof body.mode === 'string') {
        calls.pricePosts.push(body);
        priceSetting = {
          mode: body.mode,
          manual_usd: body.mode === 'manual' ? Number(body.manual_usd) || null : null,
          manual_at: body.mode === 'manual' ? now : null,
          source: body.source || priceSetting.source || 'kraken',
          source_label: body.source === 'coinbase' ? 'Coinbase' : body.source === 'kraken' || !body.source ? 'Kraken' : body.source,
          mainnet: w.network === 'Bitcoin',
        };
      }
      return priceSetting;
    },
    '/api/price': () => ({ usd: priceSetting.mode === 'manual' && priceSetting.mainnet ? priceSetting.manual_usd : null, mode: priceSetting.mode, source: priceSetting.source_label, at: now, over_tor: priceSetting.mode === 'fetch' }),
    '/api/setup/status': setup,
    '/api/engine/status': engine,
    '/api/txs': txs.map(txRow),
    '/api/txs/awaiting': { count: w.awaiting.length, items: w.awaiting },
    // D121: no Prepare batch has run in these states (the Sign step asks on every load).
    '/api/txs/build-all': { batch: null },
    '/api/plan': planResp ? planResp : { status: 404, body: { error: 'no plan yet' } },
    '/api/plan/detail': detail ? detail : { status: 404, body: { error: 'no plan' } },
    // D125: a new draw of the saved plan answers as Create does (counted for the checks).
    '/api/plan/regenerate': () => { calls.regenerate++;
      // D130: all or nothing — 'refused' (the plan gate) and 'failed' (the new plan could
      // not be made) both leave the current plan exactly as it was.
      if (w.regenerateFails === 'refused') return { status: 409, body: { error: 'the plan has started — its schedule is running; a new draw is only possible before Start' } };
      if (w.regenerateFails === 'failed') return { status: 503, body: { error: 'the fee estimate is unavailable (fixture)' } };
      return planResp ? { ...planResp, fee_source: 'live', fee_sat_per_vb: 2, completion_unix: endUnix,
      skipped_coins: { count: 0, sats: 0, uneconomical: { count: 0, sats: 0, outpoints: [] }, unconfirmed: { count: 0, sats: 0, outpoints: [] } } } : { status: 404, body: { error: 'no plan' } }; },
    // D126: the Change pace preview — the facts, and for a dial the usual range (offsets).
    // D127: and for another pace the card and its schedule, inside the usual range by
    // default; `w.pacePosition` = 'early' | 'late' places it outside, where `draw_again=1`
    // answers a new (usual) schedule; inside, `draw_again=1` is the server's 409.
    // `w.paceReplaced` = 'expired': the first schedule runs out a second after it is shown;
    // the card's re-ask (with its card id) answers schedule 3, `replaced: "expired"`.
    '/api/plan/pace': plan ? ((url, body) => {
      const waiting = started && !history ? txs.filter(t => t.state === 'signed').length : 0, d = +url.searchParams.get('dial') || null;
      const why = history ? 'the plan is completed' : !started ? 'the migration has not been started — the pace is set on the Pace step until Start' : !waiting ? 'no signed send is waiting — nothing to move' : null;
      if (body && typeof body === 'object') {
        calls.pacePosts.push(body);
        const fromDial = plan.dial, toDial = +body.dial || fromDial;
        const firstOpen = now + toDial * 600, lastOpen = firstOpen + Math.max(0, waiting - 1) * toDial * 2900;
        plan.dial = toDial;
        if (setup.plan && setup.plan.pace) { setup.plan.pace.dial = toDial; setup.plan.pace.changed_at = now; }
        return { from_dial: fromDial, dial: toDial, moved: waiting, first_window_opens_at: firstOpen, last_window_opens_at: lastOpen, paused: w.paused };
      }
      const again = url.searchParams.get('draw_again') === '1';
      // The words of the server's Refusal::InsideUsualRange (pace_card.rs), copied for the mock.
      if (again && d && waiting && !why && (w.pacePosition || 'usual') === 'usual') return { status: 409, body: { error: `this schedule at pace ${d} is inside the usual range — Draw again is only for a schedule earlier or later than usual; nothing was changed` } };
      return { plan_id: plan.id, now, dial: plan.dial, original_dial: plan.dial, changed_at: null, waiting, order: 'shuffled', in_flight: 0,
        keep_times: { need_signature: unsignedCount, failed }, paused: w.paused, can_change: !why, why_not: why,
        spread: d && waiting ? { dial: d, first_send_secs: [d * 300, d * 900, d * 2400], last_send_secs: [waiting * d * 1800, waiting * d * 3000, waiting * d * 4800], mean_gap_secs: d * 3200 } : null,
        // D127: for another pace, the card id and the real schedule it holds (sorted by opening).
        ...(d && waiting && !why && d !== plan.dial ? (() => {
          const position = again ? 'usual' : (w.pacePosition || 'usual');
          // `id` names the schedule (Apply sends it back as `draw_id`). Draw again answers
          // schedule 2, a slightly different schedule (other gaps, a later first
          // send) so the page can tell it is new.
          const replaced = w.paceReplaced && url.searchParams.get('card') ? w.paceReplaced : null;
          const gap = d * (again ? 3100 : replaced ? 3300 : 2900), first = now + d * (again ? 700 : replaced ? 800 : 600);
          const sends = txs.filter(t => t.state === 'signed').map((t, i) => ({ id: t.id, opens_at: first + i * gap, closes_at: first + i * gap + 7200 }));
          const expires = w.paceReplaced && !replaced ? now + 1 : Math.min(now + 900, sends[0].opens_at - 120);
          return { card: url.searchParams.get('card') || 'fixture-card', draw: { id: again ? 2 : replaced ? 3 : 1, dial: d, drawn_at: now, expires_at: expires, first_send_at: sends[0].opens_at, last_send_at: sends[waiting - 1].opens_at,
            last_window_closes_at: sends[waiting - 1].closes_at, sends, position, can_draw_again: position !== 'usual', replaced } };
        })() : { card: url.searchParams.get('card'), draw: null }) };
    }) : { status: 404, body: { error: 'no plan' } },
    '/api/plan/journey': journey ? journey : { status: 404, body: { error: 'no plan' } },
    // The log answers its query: newest first, the level and kind asked for, the newest N.
    '/api/events': url => {
      const level = url.searchParams.get('level') || '', kind = url.searchParams.get('kind') || '', limit = Math.min(5000, +(url.searchParams.get('limit') || 100));
      const rows = annotated.filter(e => e.kind.startsWith(kind)).filter(e => !level || (level === 'problem' ? e.level === 'problem' : !!e.level)).slice(0, limit);
      return url.searchParams.get('annotate') === 'true' || level ? { events: rows, total: annotated.length, problems: problems + 1, notes, unplaced } : { events: rows };
    },
    '/api/events/sends': { sends: allSends, checks, attention, network_contacts: contacts },
    '/api/events/client': {},
    '/api/plan/review': {},
    '/api/chain/status': () => chain,
    // No connection test on record; a job that shows one in flight answers its own.
    '/api/chain/status/progress': { running: false, read: null, tor: null, servers: [] },
    '/api/chain/node': (_url, body) => {
      calls.nodePosts.push(body || {});
      if (body && typeof body.electrum_url === 'string') {
        if (body.local) {
          const hm = /^(?:tcp|ssl):\/\/(\[[^\]]+\]|[^/:]+):\d+\/?$/i.exec(body.electrum_url.trim());
          const host = hm ? hm[1].replace(/^\[|\]$/g, '') : '';
          const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
          const privIp = ipv4
            ? [1, 2, 3, 4].map(i => +ipv4[i]).every(n => n <= 255) && (+ipv4[1] === 127 || +ipv4[1] === 10 || (+ipv4[1] === 172 && +ipv4[2] >= 16 && +ipv4[2] <= 31) || (+ipv4[1] === 192 && +ipv4[2] === 168))
            : (host === '::1' || /^f[cd][0-9a-f]{2}:/i.test(host) || /^fe[89ab][0-9a-f]:/i.test(host) || (!!w.docker && host === 'host.docker.internal'));
          if (!privIp) {
            return { status: 400, body: { error: `a local node must be given as a private IP literal (loopback, 10/8, 172.16/12, 192.168/16, link-local, or an IPv6 ULA) — '${host}' is a hostname, which cannot be verified as local` } };
          }
        }
        chain.electrum_url = body.electrum_url;
        chain.server_chosen = true;
        if (body.electrum_url === w.offeredNode) chain.offered_node = null;
        chain.electrum_local = !!body.local;
        chain.tor_enabled = !!body.tor_enabled;
        chain.transport = body.local ? 'local node' : body.tor_enabled ? 'tor' : 'clearnet';
        if (Array.isArray(body.broadcast_electrum_urls)) {
          chain.broadcast.pool = body.broadcast_electrum_urls;
          chain.broadcast.split = body.broadcast_electrum_urls.length > 0;
        }
        chain.broadcast.private_broadcast = !!body.node_private_broadcast;
        if (w.recoverOnSave) {
          chain.electrum = { ok: true, detail: 'tip 900031' };
          chain.proof = { state: 'green', detail: 'exit 185.220.101.5', exit_ip: '185.220.101.5' };
          chain.transport_verified = true;
          if (chain.broadcast.split) {
            chain.broadcast.electrum = { ok: true, detail: 'Fulcrum responding · tip 900031' };
            chain.broadcast.transport_label = 'tor (verified)';
          }
        }
      }
      return { ok: true };
    },
    '/api/chain/detect': (_url, body) => {
      calls.detectPosts.push(body || {});
      // As the server answers: an explorer carries `link_url`, equal to `url` except for the
      // StartOS Mempool (its `url` is the bridge; the fixture names the link, or null).
      const candidates = (w.detectCandidates || []).map(c => ({ ...c, link_url: c.kind !== 'explorer' ? null : 'link_url' in c ? c.link_url : c.url }));
      const tried = w.detectTried || defaultDetectTried(chain, candidates, !!w.startos);
      return { candidates, tried, probed_ms: 42, startos: !!w.startos };
    },
    '/api/chain/fee': { fee_sat_per_vb: 2, fee_source: 'live' },
    '/api/chain/pool-defaults': poolDefaults,
    '/api/chain/pool-discover': { running: null, last: null },
    '/api/wallets': wallets,
    '/api/wallets/old/utxos': coins,
    // first-box-run 04: no scan running. A state that holds a scan open overrides it.
    '/api/wallets/old/sync/progress': { running: false, checked: 0, started_at: null },
    '/api/wallets/new/addresses': { script_type: 'wpkh', start: 0, addresses: [text('tb1qfirst' + 'r'.repeat(32), hostile, true)] },
    '/api/plan/preview': (url, body) => preview(!!(body && body.whole_coins)),
    '/api/txs/:id/psbt': { id: 1, psbt: 'cHNidP8BAA-fixture-1', inputs: [], outputs: [], fee_sats: 149, input_sats: 100000,
      signing_view: { matches_plan: true, input_sats: 100000, output_sats: 99851, fee_sats: 149, inputs: [{ outpoint: hex64(7) + ':1', amount_sats: 100000, address: oldAddr(1) }], outputs: [{ to_address: addr(1), amount_sats: 99851 }] } },
  };
  void json;

  // ---- what the runner checks, from the same rows ----
  const vconf = known.filter(t => t.state === 'confirmed').reduce((a, t) => a + t.amount - t.fee, 0);
  const vnet = known.filter(t => ['broadcasting', 'confirming', 'conflicted'].includes(t.state)).reduce((a, t) => a + t.amount - t.fee, 0);
  const vfee = known.filter(t => SENT.includes(t.state)).reduce((a, t) => a + t.fee, 0);
  const btc8 = s => (s / 1e8).toFixed(8), sats = n => Number(n).toLocaleString('en-US');
  const needTx = history ? 0 : failed + unsigned;
  const overviewHeadline = !total ? 'Create a plan' : history ? 'Previous migration' : w.paused ? 'Paused' : needTx ? String(needTx) : !started ? 'Not started'
    : confirmed >= total ? String(confirmed) : expiredSigned ? String(expiredSigned) : nextWindow ? 'Nothing to do' : (broadcasting + confirming) ? String(broadcasting + confirming) : 'Nothing to do';
  const vizFilters = { all: total, waiting: txs.filter(t => ['queued', 'building', 'awaiting_signature', 'signed'].includes(t.state)).length,
    network: broadcasting + confirming, confirmed, failed: failed + conflicted };
  const netSends = sends.filter(s => s.what !== 'recovered');
  const expect = {
    total, confirmed, confirming, broadcasting, failed, conflicted, signedHeld, unsigned, started, history, paused: w.paused, canStart, depth,
    totalInput, totalFee, amountsComplete: known.length === total, unknownAmounts: total - known.length,
    overview: { headline: overviewHeadline, needTx, retries: history ? 0 : Math.min(4, failed), unsignedRow: !history && unsigned > 0,
      pace: { rects: total, conf: confirmed, net: broadcasting + confirming, fail: failed + conflicted, sign: unsigned },
      value: totalInput ? { total: btc8(totalInput), conf: btc8(vconf), net: btc8(vnet), old: btc8(Math.max(0, totalInput - vconf - vnet - vfee)), fee: sats(vfee), pct: Math.round(100 * vconf / totalInput) } : null,
      nextSends: history ? 0 : Math.min(1, signedHeld), looks: Math.min(5, attentionItems.length), looksSub: `${attention.problems} problem${attention.problems === 1 ? '' : 's'} · ${notes} note${notes === 1 ? '' : 's'}`,
      nodeRow: !history && total > 0 && !nodeOk, catchUp: opts.fail !== '/api/events' && w.extraEvents.some(e => e.kind === 'scheduler.catch_up' && now - e.at < 48 * H) },
    timeline: { headlineN: started ? confirmed : total, filters: vizFilters, sends: netSends.length, servers: new Set(netSends.map(s => s.route_recorded ? s.server : '')).size,
      repeats: netSends.filter(s => s.same_server_as_previous_send === true).length, live: netSends.filter(s => ['broadcasting', 'confirming'].includes((txById.get(s.tx) || {}).state)).length,
      value: known.length ? { total: btc8(known.reduce((a, t) => a + t.amount, 0)), conf: btc8(vconf), net: btc8(vnet), fee: sats(vfee) } : null,
      journeys: Object.fromEntries(txs.map(t => [t.id, journeySteps(t)])), txids: txs.filter(t => t.txid).length,
      chart: { rows: total, sent: txs.filter(t => t.sent_at).length, conf: txs.filter(t => t.state === 'confirmed' && (t.confirmed_at || (t.block && t.block.at))).length, failCrosses: 2 * (failed + conflicted), now: started ? 1 : 0 } },
    activity: { lines: Math.min(200, annotated.length) + unplaced.length, problems: problems + 1, notes, total: annotated.length,
      attentionLines: Math.min(200, annotated.filter(e => e.level).length) + unplaced.length, problemLines: Math.min(200, problems) + 1,
      sends: allSends.length, servers: contacts.length, sendsFlag: checks.needs_attention, sendsAllTor: allSends.filter(s => s.route_recorded).every(s => s.over_tor) },
    source: { stored: setup.source_wallet, coins: w.coins.length, btc: btc8(w.coins.reduce((a, c) => a + c.amount_sats, 0)) },
    destination: { stored: setup.destination_wallet },
    coins: { n: w.coins.length, bars: Math.min(60, w.coins.length), listed: Math.min(10, w.coins.length), avail: avail.length, planned: w.coins.length - avail.length, flagged: w.coins.filter(c => c.coins_on_address > 1 || (c.address_history_count != null && c.address_history_count > 1)).length },
    pace: { preview: avail.length > 0, coins: avail.length },
    review: { txs: total, hasPlan: !!plan, pace: plan && !started && !history && total ? (w.paceDraw || 'usual') : null, redraw: w.paceRedraw || 'available', redrawFails: w.regenerateFails || null },
    sign: { total, signed: txs.filter(SIGNED_LIKE).length, awaiting: by('awaiting_signature'), queued: by('queued') + by('building'), psbts: w.awaiting.length, left: txs.filter(t => !SIGNED_LIKE(t)).length },
    track: { hasPlan: !!plan, n: !plan ? '—' : history || started || (!started && !canStart) ? String(history || started ? confirmed : txs.filter(SIGNED_LIKE).length) : String(total),
      ...trackJourney(plan, txs, { total, confirmed, confirming, failed, conflicted, started, history, canStart, verification }),
      verified: !!verification && verification.status === 'verified', archived: !!verification && verification.status === 'archived', settling, monitor: started && !history && confirmed < total,
      paceReplaced: w.paceReplaced || null },
    connect: { state: nodeOk ? 'ok' : 'bad', badge: !nodeOk ? 'bad' : tor ? 'warn' : 'ok' },
  };
  if (opts.fail) { const f = routes[opts.fail]; if (f === undefined) throw new Error(`no such route to fail: ${opts.fail}`); routes[opts.fail] = { status: 503, body: { error: `${opts.fail} temporarily unavailable (fixture)` } }; }
  return { name, variant: opts.fail ? `fail:${opts.fail}` : hostile ? 'hostile' : '', now, hostile, fail: opts.fail || null, routes, expect, network: w.network, priced: w.network === 'Bitcoin' && !!w.priceUsd, vaultName, calls };
}

function scenario(name, opts = {}) {
  const build = CATALOGUE[name]; if (!build) throw new Error(`unknown scenario ${name}; have ${Object.keys(CATALOGUE).join(', ')}`);
  const now = opts.now ?? Math.floor(Date.now() / 60000) * 60;
  const w = build(baseWorld(now));
  if (opts.coins) w.coins = coinsFor(opts.coins, 0, now);
  if (opts.largestCoinSats) w.coins[0].amount_sats = opts.largestCoinSats;
  // Coins of given sizes: plain confirmed receive coins, each on its own address; `planned` lists the
  // positions (from 0) of the ones already in the plan.
  if (opts.coinSats) w.coins = opts.coinSats.map((sats, i) => ({ outpoint: 'c'.repeat(62) + String(i + 1).padStart(2, '0') + ':0', amount_sats: sats, address: oldAddr(i),
    confirmations: 20 + i, confirmed_at_ts: now - (i + 1) * D, is_change: false, coins_on_address: 1, address_history_count: 1, key_visible: false, wallet_id: 1, account: 0, script_type: 'wpkh', planned: (opts.planned || []).includes(i) }));
  if (opts.feePerCoin) w.feePerCoin = opts.feePerCoin;
  if (opts.gapLimit) w.gapLimit = opts.gapLimit;
  if (opts.paceDraw) w.paceDraw = opts.paceDraw;
  if (opts.paceRedraw) w.paceRedraw = opts.paceRedraw;
  if (opts.pacePosition) w.pacePosition = opts.pacePosition;
  if (opts.paceReplaced) w.paceReplaced = opts.paceReplaced;
  if (opts.regenerateFails) w.regenerateFails = opts.regenerateFails;
  if (opts.network) w.network = opts.network;
  if (opts.chain) w.chain = opts.chain;
  if (opts.onboardingCompleted !== undefined) w.onboardingCompleted = opts.onboardingCompleted;
  if (opts.landfallShownPlanId !== undefined) w.landfallShownPlanId = opts.landfallShownPlanId;
  if (opts.detectCandidates) w.detectCandidates = opts.detectCandidates;
  if (opts.detectTried) w.detectTried = opts.detectTried;
  if (opts.recoverOnSave) w.recoverOnSave = true;
  if (opts.startos) w.startos = true;
  if (opts.docker) w.docker = true;
  if (opts.automaticContinue) w.automaticContinue = true;
  if (opts.priceSource) w.priceSource = opts.priceSource;
  if (opts.priceUsd) w.priceUsd = opts.priceUsd; // a price the user typed; mainnet only, as the server answers it
  if (opts.offeredNode) w.offeredNode = opts.offeredNode;
  // first-box-run 20: a signing queue of N transactions before Start. The first fifth is signed
  // and held, the last fifth is still to prepare, the rest are prepared.
  if (opts.queueOf) {
    const n = opts.queueOf, fifth = Math.floor(n / 5);
    // first-box-run 21: with `prepared`, every transaction is prepared, and the ones listed in
    // `held` are signed and held. Their PSBTs are real base64 that begins with the PSBT magic
    // bytes, because the page turns them into files.
    const held = new Set(opts.held || []);
    // hover-dollar-values 01: `txAmounts` gives a transaction its amount and fee, by id: { 1: { amount, fee } }.
    // Follow-ups 09: with `toPrepare`, nothing is prepared yet.
    const stateOf = i => opts.toPrepare ? 'queued' : opts.prepared ? (held.has(i) ? 'signed' : 'awaiting_signature') : i <= fifth ? 'signed' : i > n - fifth ? 'queued' : 'awaiting_signature';
    w.coins = coinsFor(n + 2, n, now);
    w.txs = schedule(Array.from({ length: n }, (_, k) => {
      const i = k + 1, s = stateOf(i);
      // `seq` counts from 0 as the server's does, so transaction id 30 reads "30" on the page.
      return { ...makeTx(i, s, { ...(opts.txAmounts && opts.txAmounts[i]), updated_at: now - H + i * 60, lifecycle: s === 'signed' ? { built_at: now - 2 * H, signed_at: now - H + i * 60 } : s === 'awaiting_signature' ? { built_at: now - 2 * H } : {} }), seq: k };
    }), w.plan.created_at + 30 * 60, 3 * H);
    w.awaiting = w.txs.filter(t => t.state === 'awaiting_signature').map(t => ({ id: t.id, psbt: opts.prepared ? Buffer.concat([Buffer.from('70736274ff', 'hex'), Buffer.from('unsigned fixture transaction ' + t.id)]).toString('base64') : 'cHNidP8BAA-fixture-' + t.id }));
  }
  // D125: Start pressed this long before the first window (a high pace's first gap): the
  // plan's created_at and started_at move back, its windows stay.
  if (opts.startedBefore && w.plan && w.plan.started_at) { w.plan.started_at -= opts.startedBefore; w.plan.created_at -= opts.startedBefore; }
  // Follow-ups 10: the last send is in a block and not yet confirmed; its window closed before it was sent.
  if (opts.lastStillConfirming) { const last = w.txs.length - 1; w.txs[last] = { ...w.txs[last], state: 'confirming', confirmed_at: null, confirmations: 1 }; }
  if (opts.settling && w.txs.length) {
    let left = opts.settling;
    for (let i = w.txs.length - 1; i >= 0 && left > 0; i--) {
      if (w.txs[i].state === 'confirmed') { w.txs[i] = { ...w.txs[i], confirmations: 3 }; left--; }
    }
  }
  return assemble(w, name, opts);
}

/** Answer one request from a scenario's route table (what the runner installs on the page). */
function respond(fx, url, request) {
  const path = url.pathname.replace(/^\/api\/txs\/\d+\/psbt$/, '/api/txs/:id/psbt');
  let v = fx.routes[path];
  if (v === undefined) return null;
  if (typeof v === 'function') { let body = null; try { body = request.postData() ? JSON.parse(request.postData()) : null; } catch (_) { body = null; } v = v(url, body); }
  if (v && typeof v === 'object' && 'status' in v && 'body' in v && Object.keys(v).length === 2) return { status: v.status, body: v.body };
  return { status: 200, body: v };
}

module.exports = { scenario, respond, SCENARIOS: Object.keys(CATALOGUE), ROUTE_FAILURE_TARGETS, HOSTILE, LONGHEX, journeySteps };
