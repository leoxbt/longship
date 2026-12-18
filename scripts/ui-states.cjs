// The UI state matrix: every screen of the SPA in every state the app can be in, on mocked
// routes (scripts/fixtures/migration.cjs), at a desktop and a phone width.
//
// Run:  NODE_PATH=<directory containing playwright> node scripts/ui-states.cjs
// Needs: Playwright 1.6x with its Chromium (the same as scripts/ui-smoke.cjs). No vault,
// device, node or network is touched: every request is answered from the fixture.
// Env:  UI_STATES_ONLY=running-mixed,route-failures:/api/txs   run a subset (substring match)
//       UI_STATES_NOW=1800000000     fix the fixtures' clock (reproducible screenshots)
//       UI_STATES_WORKERS=4          parallel pages (default 4)
//       UI_STATES_NO_SHOTS=1         skip screenshots
//       UI_STATES_NO_RETRY=1         no second run: a job's fixture remembers its first run's
//                                    requests, so the second run can fail earlier and hide the first
// A job that fails beside the others is run once more alone; a pass there counts as ok and
// the table says so (the timing checks read the wall clock, which a busy machine stretches).
// Output: target/ui-states/<job>/<screen>-<width>.png, target/ui-states/report.json, and a
// table on stdout (scenario × screen → ok / failed, with the first failure). Exit 1 on any.
//
// Per scenario × screen × width it asserts: no page errors, no console errors, no
// horizontal overflow, every visible control named, the headline's numbers agree with the
// fixture (Overview "N need you", Timeline "K of N confirmed", value strips, punch card
// columns = sends, journey steps per transaction state, chips/filters change the row
// count), rows (`tr.c-row`) open and close and survive the screen's re-render, copy
// buttons exist for txids/addresses, chart tooltips appear on hover, hostile strings never
// become markup (<img> count 0), and a failing route leaves the screen in its
// "unavailable" state with no stale numbers.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { chromium } = require('playwright');
const HW_STANDIN = require('./fixtures/hw-standin.cjs');
const { scenario, respond, SCENARIOS, ROUTE_FAILURE_TARGETS } = require('./fixtures/migration.cjs');

const source = fs.readFileSync(path.join(__dirname, '../crates/server/src/ui.rs'), 'utf8');
const html = source.split('const SPA: &str = r##"')[1].split('"##;')[0];
const origin = 'http://longship.test', token = 'abcdef0123456789';
const OUT = path.join(__dirname, '../target/ui-states');
const WORKERS = +process.env.UI_STATES_WORKERS || 4;
const NOW = process.env.UI_STATES_NOW ? +process.env.UI_STATES_NOW : undefined;
const SHOTS = !process.env.UI_STATES_NO_SHOTS;
const ONLY = (process.env.UI_STATES_ONLY || '').split(',').map(s => s.trim()).filter(Boolean);
const WIDTHS = [1440, 390];
const JOB_TIMEOUT_MS = 150000;

// Scenarios that also run with markup and long hex in every free-text field.
const HOSTILE_SET = ['running-mixed', 'wallets-only', 'signing-in-progress', 'completed-partial', 'previous-migration-plus-draft', 'node-down', 'old-plan-no-events'];
// What a failing route must leave on screen: [selector, pattern] per screen (the other
// screens are held to the generic invariants only). `stale` names a known gap (recorded).
const FAILURE_MARKS = {
  '/api/engine/status': { overview: ['#dash-headline-n', /Update unavailable/] },
  '/api/setup/status': { plan: { review: ['#review-status', /Could not load the saved plan/] }, sign: ['#sign-list', /temporarily unavailable/], start: ['#track-status', /Could not refresh status/] },
  '/api/txs': { overview: ['#dash-headline-n', /Update unavailable/], sign: ['#sign-list', /could not be read/] },
  '/api/plan/journey': { timeline: ['#viz-empty', /could not be loaded/] },
  '/api/plan/detail': { overview: ['#dash-kv-plan', /none yet/], plan: { review: ['#review-status', /Could not load the saved plan/] }, sign: ['#sign-list', /could not be read/] },
  '/api/plan': { plan: { review: ['#review-status', /Could not load the saved plan/] } },
  '/api/events': { activity: ['#activity-status', /could not load the log/] },
  '/api/events/sends': { overview: ['#dash-looks-sub', /unavailable/], activity: ['#sends-verdict', /Could not load the sends/] },
  '/api/chain/status': { connection: ['#connect-status-detail', /Could not read the saved connection/], wallets: { connect: ['#wallets-conn-detail', /Could not read the saved connection/] }, overview: ['#dash-todo .c-st.node', /Node/] },
  '/api/wallets': { wallets: { source: ['#old-headline', /unavailable|could not/i], destination: ['#new-headline', /unavailable|could not/i] } },
  '/api/wallets/old/utxos': { wallets: { source: ['#old-facts', /could not be read/] }, plan: { coins: ['#coins-headline', /Coins unavailable/] } },
  '/api/plan/preview': { plan: { pace: ['#dial-preview', /Estimate unavailable/] } },
  '/api/txs/awaiting': { sign: ['#batch-msg', /Could not refresh prepared transactions/] },
};
const SCREEN_IDS = ['welcome', 'overview', 'timeline', 'activity', 'connection', 'tools', 'settings', 'help', 'wallets', 'plan', 'sign', 'start'];
// Real bugs the matrix found that are not fixed yet (see CONTRIBUTING.md): a
// failure that matches is reported as KNOWN and does not fail the run; once it stops
// reproducing the run fails so the entry gets removed.
// Gaps the app is known to have, by job id → screen → the failure message to expect. An
// entry turns the failure into "known" in the table; when the gap is fixed the job FAILS
// with "known gap no longer reproduces" so the entry gets removed. Empty: every gap the
// matrix found so far was fixed (Timeline table width, server-name tails, the Connect
// strip on a phone, /wallets failing, the phone chart).
const KNOWN_GAPS = {};

// ---------------------------------------------------------------------------------------
// Decision #20 / D118: multisig sources. The fixture catalogue is single-sig; these states
// overlay a scenario's routes without changing any transaction's state, so every number the
// other screens check still holds: a 2-of-3 wsh source row next to the single-sig one (its
// largest coin moved onto it), `signing` / `signatures` on the /txs rows (and the prepared
// PSBTs), and the import route answering or refusing. `expect.multisig` says what w2, w4
// and w7 check on top of their usual checks.
// ---------------------------------------------------------------------------------------
const MS_DESCRIPTOR = 'wsh(sortedmulti(2,' + ['aaaaaaaa', 'bbbbbbbb', 'cccccccc'].map((fp, i) => `[${fp}/48'/1'/0'/2']tpubD6NzVbkrYhZ4${String(i + 1).repeat(95)}/<0;1>/*`).join(',') + '))#msfixtr';
const MS_REFUSAL = 'this is a Taproot multisig (tr(… multi_a / sortedmulti_a …)) — only native P2WSH sortedmulti (wsh(sortedmulti(…))) is supported for now';
const MULTISIG_STATES = {
  // The source imported in this session: policy, cosigners, receive and change addresses.
  'ms-source-imported': { base: 'wallets-only', source: true, import: 'ok', screens: ['welcome', 'overview', 'wallets', 'plan'] },
  // A pasted descriptor the server refuses: its reason, verbatim; nothing stored.
  'ms-import-refused': { base: 'wallets-only', import: 'refused', screens: ['welcome', 'overview', 'wallets'] },
  // One multisig transaction at 0, 1 and 2 of 2 signatures; the rest of the plan single-sig.
  'ms-tx-0of2': { base: 'signing-in-progress', source: true, sigs: { 3: [0, 2] } },
  'ms-tx-1of2': { base: 'signing-in-progress', source: true, sigs: { 3: [1, 2] } },
  'ms-tx-2of2': { base: 'signing-in-progress', source: true, sigs: { 1: [2, 2] } },
  // A mixed plan: a signed multisig tx, a partly signed one, one still to prepare, and single-sig ones.
  'ms-mixed-plan': { base: 'signing-in-progress', source: true, sigs: { 1: [2, 2], 3: [1, 2], 5: [0, 2] } },
};
function multisigScenario(name) {
  const def = MULTISIG_STATES[name], fx = scenario(def.base, { now: NOW }), r = fx.routes;
  const coins = r['/api/wallets/old/utxos'];
  if (def.source || def.import === 'ok') {
    r['/api/wallets'] = [...r['/api/wallets'], { id: 3, role: 'old', active: true, script_type: 'wsh', account: 0, source: 'descriptor', path: '2-of-3 P2WSH (BIP48)', descriptor: MS_DESCRIPTOR, label: null }];
    const big = [...coins].sort((a, b) => b.amount_sats - a.amount_sats)[0]; if (big) { big.script_type = 'wsh'; big.wallet_id = 3; }
  }
  const receive = [0, 1, 2].map(i => 'tb1qmsrecv' + String(i).repeat(52)), change = [0, 1, 2].map(i => 'tb1qmschng' + String(i).repeat(52));
  r['/api/wallets/old/import-multisig'] = def.import === 'refused' ? { status: 400, body: { error: MS_REFUSAL } }
    : { wallet_id: 3, label: null, threshold: 2, n: 3, cosigners: ['aaaaaaaa', 'bbbbbbbb', 'cccccccc'].map((fingerprint, i) => ({ fingerprint, path: "m/48'/1'/0'/2'", xpub: 'tpubD6NzVbkrYhZ4' + String(i + 1).repeat(95) })), first_receive: receive, first_change: change, warnings: [] };
  r['/api/wallets/old/sync'] = { utxos: coins.length, total_sats: coins.reduce((a, c) => a + c.amount_sats, 0), pruned: 0, suspicious: false, checked: 110 };
  const sigs = def.sigs || {};
  r['/api/txs'] = r['/api/txs'].map(t => ({ ...t, signing: sigs[t.id] ? 'coordinator' : 'device', signatures: sigs[t.id] ? { have: sigs[t.id][0], need: sigs[t.id][1] } : null }));
  r['/api/txs/awaiting'] = { ...r['/api/txs/awaiting'], items: r['/api/txs/awaiting'].items.map(it => ({ ...it, signing: sigs[it.id] ? 'coordinator' : 'device', signatures: sigs[it.id] ? { have: sigs[it.id][0], need: sigs[it.id][1] } : null })) };
  const rows = r['/api/txs'], byState = id => rows.find(t => t.id === +id).state;
  fx.expect.multisig = { source: !!(def.source || def.import === 'ok'), import: def.import || null, receive, change,
    txs: Object.entries(sigs).map(([id, [have, need]]) => ({ id: +id, have, need, state: byState(id) })),
    awaitingCoord: Object.keys(sigs).filter(id => byState(id) === 'awaiting_signature').length };
  return { id: name, fx, screens: def.screens };
}

// ---------------------------------------------------------------------------------------
// D124: a signed transaction stopped before its first send because a new address it pays
// was already used. Overlays running-mixed without changing any state: one signed row gains
// `address_used`, the engine status counts it. The Overview must count it as one more
// "need you", show one Stopped row with Send anyway and Don't send, and leave it out of the
// next sends; the Timeline labels it.
// ---------------------------------------------------------------------------------------
function addressUsedScenario(opts = {}) {
  const fx = scenario('running-mixed', { now: NOW }), r = fx.routes;
  const target = r['/api/txs'].find(t => t.state === 'signed');
  if (!target) throw new Error('running-mixed has no signed row to stop');
  const jt = r['/api/plan/journey']?.txs?.find(t => t.id === target.id);
  const addr = (jt && jt.outputs && jt.outputs[0]?.to_address) || ('tb1qreused' + '7'.repeat(52));
  target.address_used = { addresses: [addr], found_at: (NOW || Math.floor(Date.now() / 1000)) - 600 };
  r['/api/engine/status'] = { ...r['/api/engine/status'], address_used_stopped: 1, address_check: { on: true, why: "asks this box's own node before each send" } };
  if (jt) jt.address_used = target.address_used;
  if (opts.explorerBase) r['/api/settings/explorer'] = { explorer_base: opts.explorerBase };
  const e = fx.expect.overview;
  e.needTx += 1; e.headline = String(e.needTx);
  e.nextSends = Math.min(1, fx.expect.signedHeld - 1);
  // Glossary: Waiting excludes D124 stopped sends; Stopped gets its own filter pill.
  fx.expect.timeline.filters = {
    all: fx.expect.timeline.filters.all,
    waiting: Math.max(0, fx.expect.timeline.filters.waiting - 1),
    stopped: 1,
    network: fx.expect.timeline.filters.network,
    confirmed: fx.expect.timeline.filters.confirmed,
    failed: fx.expect.timeline.filters.failed,
  };
  fx.expect.addressUsed = { id: target.id, addr };
  return { id: opts.id || 'address-used-stopped', fx, glowExpect: { mood: 'failed', color: 'rgb(221, 216, 206)', wordRe: /stopped/i }, screens: ['welcome', 'overview', 'timeline'], ...opts.extra };
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------
// first-box-run 14: the coins of the size-filter jobs, largest first, in sats. Coin 5 is planned.
const COIN_FILTER_SATS = [900000000, 57000000, 40000000, 33456789, 33294400, 20000000, 12345678, 7000000, 6999999, 5000000, 3000000, 2000000, 1000000, 500000, 250000, 100000, 50000];
const coinFilterOutpoint = n => 'c'.repeat(62) + String(n).padStart(2, '0') + ':0';
class Failure extends Error {}
const check = (ok, msg) => { if (!ok) throw new Failure(msg); };
const eq = (a, b, what) => check(a === b, `${what}: got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`);
// Ends a job that collected its failures. The table cuts a message at 260 characters, so each
// failure also goes to stderr in full.
const checkAll = (ctx, fails) => {
  for (const f of fails) console.error(`[${ctx.job.id}] ${f}`);
  check(!fails.length, `${fails.length} failed, the first: ${fails[0]}`);
};
const same = (a, b, what) => eq(JSON.stringify(a), JSON.stringify(b), what);
// Read a .zip as an unzip tool does: from the end record, through the central directory, to
// each file's own header. Every file must be stored (not compressed), agree with the directory
// on its name and size, and match its CRC-32. `bad(msg)` is called for anything else.
// The CRC-32 is Node's own (zlib), not a copy of the page's.
const crc32 = buf => zlib.crc32(buf);
function unzipStored(zip, bad) {
  const end = zip.length - 22;
  if (end < 0 || zip.readUInt32LE(end) !== 0x06054b50) { bad('no end record in the last 22 bytes'); return []; }
  const n = zip.readUInt16LE(end + 10), dirSize = zip.readUInt32LE(end + 12), dirAt = zip.readUInt32LE(end + 16);
  if (zip.readUInt16LE(end + 8) !== n) bad('the two entry counts differ');
  if (dirAt + dirSize !== end) bad(`the directory (${dirAt}+${dirSize}) does not end at the end record (${end})`);
  const files = [];
  let at = dirAt, expectLocal = 0;
  for (let i = 0; i < n; i++) {
    if (zip.readUInt32LE(at) !== 0x02014b50) { bad(`directory entry ${i} has no signature`); break; }
    const method = zip.readUInt16LE(at + 10), date = zip.readUInt16LE(at + 14), crc = zip.readUInt32LE(at + 16), packed = zip.readUInt32LE(at + 20), size = zip.readUInt32LE(at + 24);
    const nameLen = zip.readUInt16LE(at + 28), extraLen = zip.readUInt16LE(at + 30), commentLen = zip.readUInt16LE(at + 32), local = zip.readUInt32LE(at + 42);
    const name = zip.subarray(at + 46, at + 46 + nameLen).toString('utf8');
    if (method !== 0 || packed !== size) bad(`${name} is not stored as it is (method ${method}, ${packed} of ${size} bytes)`);
    if (((date >> 5) & 15) < 1 || (date & 31) < 1) bad(`${name} has no valid date (${date})`);
    if (local !== expectLocal) bad(`${name} starts at ${local}, expected ${expectLocal}`);
    if (zip.readUInt32LE(local) !== 0x04034b50) bad(`${name} has no file header`);
    const lNameLen = zip.readUInt16LE(local + 26), lExtraLen = zip.readUInt16LE(local + 28);
    if (zip.subarray(local + 30, local + 30 + lNameLen).toString('utf8') !== name) bad(`${name}: the file header names it differently`);
    if (zip.readUInt16LE(local + 8) !== 0 || zip.readUInt32LE(local + 14) !== crc || zip.readUInt32LE(local + 18) !== size || zip.readUInt32LE(local + 22) !== size) bad(`${name}: the file header and the directory disagree`);
    const bytes = zip.subarray(local + 30 + lNameLen + lExtraLen, local + 30 + lNameLen + lExtraLen + size);
    if (bytes.length !== size || crc32(bytes) !== crc) bad(`${name}: CRC-32 or length does not match its bytes`);
    files.push({ name, bytes });
    expectLocal = local + 30 + lNameLen + lExtraLen + size;
    at += 46 + nameLen + extraLen + commentLen;
  }
  if (expectLocal !== dirAt) bad(`the files end at ${expectLocal}, the directory starts at ${dirAt}`);
  return files;
}
const text = async (page, sel) => (await page.locator(sel).first().textContent() || '').replace(/\s+/g, ' ').trim();
const count = (page, sel) => page.locator(sel).count();
const visible = (page, sel) => page.locator(sel).first().isVisible();
const plural = (n, one, many) => n === 1 ? one : many;

async function layoutInvariants(page, where) {
  const r = await page.evaluate(() => {
    const unnamed = [...document.querySelectorAll('input,select,textarea,button')]
      .filter(el => el.getClientRects().length && !el.closest('[inert]'))
      .filter(el => !(el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') || el.labels?.length || (el.tagName === 'BUTTON' && el.textContent.trim())))
      .map(el => el.id || el.outerHTML.slice(0, 80));
    // A table that needs a horizontal scroll on a desktop is a layout bug; on a phone the wraps scroll by design.
    const tables = innerWidth >= 1000 ? [...document.querySelectorAll('.c-table-wrap')].filter(el => el.getClientRects().length && el.scrollWidth > el.clientWidth + 1).map(el => `${el.closest('[id]')?.id || 'table'} ${el.scrollWidth}>${el.clientWidth}`) : [];
    return { scrollWidth: document.documentElement.scrollWidth, bodyWidth: document.body.scrollWidth, inner: innerWidth, unnamed, imgs: document.querySelectorAll('img').length, xss: window.__xss, tables };
  });
  check(r.scrollWidth <= r.inner && r.bodyWidth <= r.inner, `${where}: horizontal overflow (page ${r.scrollWidth}/${r.bodyWidth} > viewport ${r.inner})`);
  check(r.tables.length === 0, `${where}: a table is wider than its column on a desktop (${r.tables.join('; ')})`);
  check(r.unnamed.length === 0, `${where}: controls without an accessible name: ${r.unnamed.join(', ')}`);
  check(r.imgs === 0, `${where}: ${r.imgs} <img> element(s) in the DOM — a route value became markup`);
  check(r.xss === undefined, `${where}: injected script ran (window.__xss set)`);
  await buttonMargins(page, where);
}
// first-box-run 15: a button in a row that centres its children sits on the row's centre line.
// Every visible button whose parent is a flex row with `align-items:center`: its vertical
// centre is within 1 px of the centre of the row's content box (of its own line, margins
// included, when the row has wrapped onto several). A margin left on the button is what
// pushes it off: the base `button.btn` rule had a 12 px top margin until this ticket.
const CENTRED_SCREENS = ['overview', 'connection', 'settings', 'wallets', 'plan', 'sign', 'start'];
async function buttonsOffCentre(page) {
  return page.evaluate(() => {
    const px = v => parseFloat(v) || 0, off = [];
    const marginBox = el => { const r = el.getBoundingClientRect(), s = getComputedStyle(el); return { t: r.top - px(s.marginTop), b: r.bottom + px(s.marginBottom) }; };
    for (const b of document.querySelectorAll('button')) {
      if (!b.getClientRects().length || b.closest('[inert]')) continue;
      const bs = getComputedStyle(b), row = b.parentElement, rs = getComputedStyle(row);
      if (bs.visibility !== 'visible' || bs.position === 'absolute' || bs.position === 'fixed') continue;
      if (!/flex$/.test(rs.display) || !rs.flexDirection.startsWith('row') || rs.alignItems !== 'center') continue;
      if (bs.alignSelf !== 'auto' && bs.alignSelf !== 'center') continue;
      const items = [...row.children].filter(el => el.getClientRects().length && !['absolute', 'fixed'].includes(getComputedStyle(el).position));
      const mine = marginBox(b), line = items.map(marginBox).filter(m => m.t < mine.b && m.b > mine.t);
      const rr = row.getBoundingClientRect();
      const rowCentre = line.length === items.length
        ? (rr.top + px(rs.borderTopWidth) + px(rs.paddingTop) + rr.bottom - px(rs.borderBottomWidth) - px(rs.paddingBottom)) / 2
        : (Math.min(...line.map(m => m.t)) + Math.max(...line.map(m => m.b))) / 2;
      const br = b.getBoundingClientRect(), delta = (br.top + br.bottom) / 2 - rowCentre;
      if (Math.abs(delta) > 1) off.push(`"${(b.getAttribute('aria-label') || b.textContent).replace(/\s+/g, ' ').trim().slice(0, 28)}" in ${row.id ? '#' + row.id : '.' + [...row.classList].join('.')} ${delta > 0 ? '+' : ''}${delta.toFixed(1)}px`);
    }
    return off;
  });
}
// The four bars on the Plan step ("Plan saved and locked." in Configure and in Saved review,
// "Draft plan saved.", "Previous migration completed."): the button sits on the centre line of
// the bar and of the text beside it, and the bar is as tall as the taller of the two plus its
// 12 px padding and 1 px border on each side, no more. `expectId` is the bar a scenario must
// show: at 1440 px a one-line bar is 58 px (32 px button + 26); at 390 px the text has wrapped.
const PLAN_BARS = {
  'signing-in-progress': { cfg: 'plan-cfg-lockbar', rev: 'plan-lockbar' },
  'plan-draft-not-started': { rev: 'plan-draftbar' },
  'completed-verified': { rev: 'plan-history-note' },
};
// The page's text colours as the browser reports them, per theme.
const TONES = {
  dark: { ink: 'rgba(255, 255, 255, 0.92)', stone: 'rgba(255, 255, 255, 0.64)', confirmed: 'rgb(156, 218, 180)', needsYou: 'rgb(239, 195, 124)', failed: 'rgb(255, 155, 152)' },
  light: { ink: 'rgb(14, 13, 12)', stone: 'rgba(14, 13, 12, 0.68)', confirmed: 'rgb(31, 122, 77)', needsYou: 'rgb(138, 90, 0)', failed: 'rgb(179, 38, 30)' },
};
// What a plan endpoint answers about how the plan was made (the server's PlanNotesResp).
const PLAN_NOTES = (() => {
  const group = (sats, ...outpoints) => ({ count: outpoints.length, sats, outpoints });
  const left = (uneconomical, unconfirmed) => ({ skipped_coins: { count: uneconomical.count + unconfirmed.count, sats: uneconomical.sats + unconfirmed.sats, uneconomical, unconfirmed } });
  const coin = (c, n) => c.repeat(64) + ':' + n;
  const plain = { fee_source: 'live', fee_sat_per_vb: 2, address_freshness: 'checked', ...left(group(0), group(0)) };
  return {
    none: { fee_source: 'unknown', fee_sat_per_vb: 0, address_freshness: 'unknown' }, // made before the vault kept them
    plain,
    staleAddresses: { ...plain, fee_sat_per_vb: 0.168, stale_addresses_skipped: [1, 2, 3, 4, 5].map(i => 'tb1qused' + String(i).repeat(34)) },
    fallback: { fee_source: 'fallback', fee_sat_per_vb: 5, fee_note: 'electrum fee estimate unavailable (connection refused)', address_freshness: 'unchecked',
      skipped_dust: [coin('b', 0), coin('c', 1)], ...left(group(2600, coin('b', 0), coin('c', 1)), group(300000, coin('d', 0))) },
    capped: { ...plain, fee_source: 'live-clamped', fee_sat_per_vb: 500 },
    manual: { ...plain, fee_source: 'override', fee_sat_per_vb: 235, skipped_dust: [coin('b', 0)], ...left(group(50000, coin('b', 0)), group(410000, coin('d', 0), coin('e', 0))),
      fee_warning: 'fees of 152000 sats are 14.5% of the 1050000 sats this plan moves — above the 10% guard (fee rate 235 sat/vB, source: override); planned anyway because the fee range was set by hand' },
  };
})();
// first-box-run 16: what Configure draws as a failure: words in the theme's failure colour, or an alert with text.
const configureFailures = (page, theme) => page.evaluate(failed => {
  const out = [];
  for (const el of document.querySelectorAll('#plan-configure-view *')) {
    if (!el.getClientRects().length) continue;
    const words = [...el.childNodes].filter(n => n.nodeType === 3 && n.textContent.trim()).map(n => n.textContent.trim()).join(' ');
    if (el.getAttribute('role') === 'alert' && el.textContent.trim()) out.push('alert: ' + el.textContent.trim().slice(0, 80));
    else if (words && getComputedStyle(el).color === failed) out.push('failure colour: ' + words.slice(0, 80));
  }
  return out;
}, TONES[theme].failed);
async function planBarsCentred(page, where, width, expectId) {
  const bars = await page.evaluate(() => [...document.querySelectorAll('.plan-state-bar')].filter(el => el.getClientRects().length).map(el => {
    const mid = r => (r.top + r.bottom) / 2, bar = el.getBoundingClientRect(), s = getComputedStyle(el), px = v => parseFloat(v) || 0;
    const btn = el.querySelector('button').getBoundingClientRect(), copy = el.querySelector('.plan-bar-copy').getBoundingClientRect();
    const boxMid = (bar.top + px(s.borderTopWidth) + px(s.paddingTop) + bar.bottom - px(s.borderBottomWidth) - px(s.paddingBottom)) / 2;
    return { id: el.id, barH: bar.height, btnH: btn.height, copyH: copy.height, fromBar: mid(btn) - boxMid, fromCopy: mid(btn) - mid(copy) };
  }));
  if (expectId !== undefined) same(bars.map(b => b.id), expectId ? [expectId] : [], `${where}: the bar on show`);
  for (const b of bars) {
    check(Math.abs(b.fromBar) <= 1, `${where}: the button in #${b.id} is ${b.fromBar.toFixed(1)} px off the bar's centre`);
    check(Math.abs(b.fromCopy) <= 1, `${where}: the button in #${b.id} is ${b.fromCopy.toFixed(1)} px off the centre of its text`);
    check(b.barH <= Math.max(b.btnH, b.copyH) + 26.5, `${where}: #${b.id} is ${b.barH} px tall around a ${b.btnH} px button and ${b.copyH} px of text`);
    if (expectId && width === 1440 && b.id !== 'plan-cfg-lockbar') eq(b.barH, 58, `${where}: #${b.id} height on one line`);
    if (expectId && width === 390) check(b.copyH >= 57, `${where}: the text of #${b.id} wraps on a phone (${b.copyH} px)`);
  }
}
// Follow-ups 10: a button has no margin of its own, on any side, on any screen. These are the
// places that do space one, with the margin a user sees there (top right bottom left); the
// first match counts. A margin anywhere else, or a lost one here, fails.
const BUTTON_MARGINS = [
  ['.ov-controls .c-actions > *, .wza-actions > *, .wza-more > *, #wz-labels', '0px 0px 0px 0px'],
  ['.done-erase-btn', '12px 0px 0px 32px', '12px 0px 0px 0px'], // the second is under 720 px
  ['.vault-pause-close', '0px 0px 0px 34px'],
  ['#conn-read-other', '4px 0px 0px 0px'],
  ['#browse-read-servers', '10px 0px 0px 0px'],
  ['.search-result *', '12px 0px 0px 0px'],
  ['.c-actions > *, .done-foot-row > *, .done-next > *, #tool-results-card .ch > *, #plan-empty .sub > *, .plan-priv-more > *, #plan-estimate-rail > *, #dash-pace-foot > *, .viz-empty > *, .viz-empty-copy > *, #resched-card > *, #complete-card > *', '12px 0px 0px 0px'],
];
async function buttonMargins(page, where) {
  const off = await page.evaluate(places => [...document.querySelectorAll('button.btn')].filter(b => b.getClientRects().length).flatMap(b => {
    const s = getComputedStyle(b), got = [s.marginTop, s.marginRight, s.marginBottom, s.marginLeft].join(' ');
    const place = places.find(([sel]) => b.matches(sel)), want = !place ? '0px 0px 0px 0px' : innerWidth <= 720 && place[2] ? place[2] : place[1];
    const row = b.parentElement;
    return got === want ? [] : [`"${(b.getAttribute('aria-label') || b.textContent).replace(/\s+/g, ' ').trim().slice(0, 28)}" in ${row.id ? '#' + row.id : '.' + [...row.classList].join('.')} has ${got}, ${want} expected`];
  }), BUTTON_MARGINS);
  check(off.length === 0, `${where}: ${off.length} ${plural(off.length, 'button', 'buttons')} with a margin nobody asked for: ${off.slice(0, 4).join('; ')}`);
}
async function buttonsCentred(page, where) {
  await buttonMargins(page, where);
  const off = await buttonsOffCentre(page);
  check(off.length === 0, `${where}: ${off.length} ${plural(off.length, 'button', 'buttons')} off the centre of a centred row: ${off.slice(0, 4).join('; ')}`);
}
// Follow-ups 10: a highlighted table row as first-box-run 19 drew it for the signing queue: the
// text stays 10 px inside both ends of the highlight, the ends are rounded, no row divider
// cuts them, and every column still starts (the last one ends) where its header does.
// `rowSel` is the highlighted row; `o.focus` expects the keyboard ring to follow the same shape.
async function rowHighlight(page, rowSel, where, o = {}) {
  const r = await page.locator(rowSel).first().evaluate(tr => {
    const content = cell => { const g = document.createRange(); g.selectNodeContents(cell); const b = g.getBoundingClientRect(); return { left: b.left, right: b.right }; };
    const shown = row => [...row.cells].filter(c => c.getClientRects().length);
    const line = row => row ? shown(row).some(c => { const s = getComputedStyle(c); return s.backgroundImage !== 'none' || parseFloat(s.borderTopWidth) > 0; }) : false;
    const cells = shown(tr), first = getComputedStyle(cells[0]), last = getComputedStyle(cells[cells.length - 1]), row = tr.getBoundingClientRect();
    return {
      row: { left: row.left, right: row.right }, cells: cells.map(content), head: shown(tr.closest('table').tHead.rows[0]).map(content),
      fill: cells.map(c => getComputedStyle(c).backgroundColor), behind: getComputedStyle(tr).backgroundColor, plain: getComputedStyle(tr.closest('table')).backgroundColor,
      radii: [first.borderTopLeftRadius, first.borderBottomLeftRadius, last.borderTopRightRadius, last.borderBottomRightRadius], collapse: getComputedStyle(tr.closest('table')).borderCollapse,
      bottom: cells.some(c => parseFloat(getComputedStyle(c).borderBottomWidth) > 0), lineBelow: line(tr.nextElementSibling),
      ring: cells.every(c => /inset/.test(getComputedStyle(c).boxShadow)), outline: getComputedStyle(tr).outlineColor,
    };
  });
  const n = r.cells.length - 1, left = r.cells[0].left - r.row.left, right = r.row.right - r.cells[n].right;
  check(left >= 10, `${where}: the first cell starts ${left.toFixed(1)} px inside the highlight's left end, under 10 px`);
  check(right >= 10, `${where}: the last cell ends ${right.toFixed(1)} px inside the highlight's right end, under 10 px`);
  // A radius does nothing in a table whose borders are collapsed.
  same([r.collapse, ...r.radii], ['separate', '10px', '10px', '10px', '10px'], `${where}: the highlight has rounded ends`);
  check(!r.bottom && !r.lineBelow, `${where}: a row divider cuts the highlight's lower corners`);
  if (!o.focus) check(r.fill.every(c => c !== r.plain && c === r.fill[0]), `${where}: the row is not filled end to end (${r.fill.join(', ')})`);
  eq(r.behind, 'rgba(0, 0, 0, 0)', `${where}: no square fill behind the rounded one`);
  if (o.focus) check(r.ring && /, 0\)$/.test(r.outline), `${where}: the focus ring is drawn on the cells, not as a square outline (${r.outline})`);
  for (let i = 0; i < n; i++) check(Math.abs(r.cells[i].left - r.head[i].left) <= 0.5, `${where}: column ${i + 1} starts at ${r.cells[i].left.toFixed(1)} px, its header at ${r.head[i].left.toFixed(1)} px`);
  check(Math.abs(r.cells[n].right - r.head[n].right) <= 0.5, `${where}: the last column ends at ${r.cells[n].right.toFixed(1)} px, its header at ${r.head[n].right.toFixed(1)} px`);
}
// The server list on a phone: each server is a block, so the highlight is the block's own.
async function serverBlockHighlight(page, rowSel, where) {
  const r = await page.locator(rowSel).evaluate(tr => {
    const row = tr.getBoundingClientRect(), s = getComputedStyle(tr), prev = tr.previousElementSibling;
    const parts = [...tr.querySelectorAll('.server-address, .c-st, button')].map(el => el.getBoundingClientRect());
    return { left: Math.min(...parts.map(b => b.left)) - row.left, right: row.right - Math.max(...parts.map(b => b.right)), radius: s.borderRadius, fill: s.backgroundColor, cells: [...tr.cells].map(c => getComputedStyle(c).backgroundColor),
      images: [...tr.cells].some(c => getComputedStyle(c).backgroundImage !== 'none'), lines: [s.borderBottomColor, prev ? getComputedStyle(prev).borderBottomColor : 'rgba(0, 0, 0, 0)'] };
  });
  check(r.left >= 10 && r.right >= 10, `${where}: the text is ${r.left.toFixed(1)} and ${r.right.toFixed(1)} px inside the block's ends, under 10 px`);
  eq(r.radius, '10px', `${where}: the block has rounded corners`);
  check(r.fill !== 'rgba(0, 0, 0, 0)' && !r.images && r.cells.every(c => c === 'rgba(0, 0, 0, 0)'), `${where}: one fill for the whole block, none on its parts (${r.fill}; ${r.cells.join(', ')})`);
  same(r.lines, ['rgba(0, 0, 0, 0)', 'rgba(0, 0, 0, 0)'], `${where}: no divider along the block's corners`);
}
// first-box-run 18: Saved review is rows that line up. The cards are found by the names a user
// reads, and measured as the browser laid them out.
const REVIEW_CARDS = ['Saved plan', 'Schedule', 'Usual range', 'Notes on this plan', 'Privacy estimate and limits', 'Transactions'];
async function reviewCards(page) {
  const out = [];
  for (const name of REVIEW_CARDS) {
    // "Usual range" is a live status, so that is its role; the others are plain regions.
    const card = page.getByRole(name === 'Usual range' ? 'status' : 'region', { name, exact: true }).filter({ visible: true });
    if (await card.count()) { const b = await card.first().boundingBox(); out.push({ name, left: b.x, right: b.x + b.width, top: b.y, bottom: b.y + b.height }); }
  }
  return out.sort((a, b) => a.top - b.top || a.left - b.left);
}
// `o.usual`: the plan has a usual range to show. `o.notes`: it has notes from its creation.
async function reviewRowsLineUp(page, where, o) {
  const near = (a, b) => Math.abs(a - b) <= 1, px = v => Math.round(v * 10) / 10;
  const expected = ['Saved plan', 'Schedule', ...(o.usual ? ['Usual range'] : []), ...(o.notes ? ['Notes on this plan'] : []), 'Privacy estimate and limits', 'Transactions'];
  const bar = await page.locator('#wz-6 .plan-state-bar').filter({ visible: true }).first().boundingBox();
  const edge = { left: bar.x, right: bar.x + bar.width };
  const cards = await reviewCards(page);
  same(cards.map(c => c.name), expected, `${where}: the cards, top to bottom`);
  const by = Object.fromEntries(cards.map(c => [c.name, c]));
  if (expected.some(n => !by[n])) return;
  const full = expected.filter(n => n !== 'Usual range' && !(n === 'Schedule' && o.usual));
  for (const n of full) check(near(by[n].left, edge.left) && near(by[n].right, edge.right), `${where}: "${n}" spans the full width (${px(by[n].left)}–${px(by[n].right)}, the bar above ${px(edge.left)}–${px(edge.right)})`);
  const rows = [];
  for (const c of cards) { const r = rows.find(r => near(r.top, c.top)); if (r) r.bottom = Math.max(r.bottom, c.bottom); else rows.push({ top: c.top, bottom: c.bottom }); }
  const gaps = rows.slice(1).map((r, i) => px(r.top - rows[i].bottom));
  if (o.usual) {
    const s = by.Schedule, u = by['Usual range'];
    check(near(s.top, u.top) && near(s.bottom, u.bottom), `${where}: Schedule and Usual range share top and bottom (${px(s.top)}–${px(s.bottom)} and ${px(u.top)}–${px(u.bottom)})`);
    check(near(s.left, edge.left) && near(u.right, edge.right) && u.left > s.right, `${where}: Schedule starts at the left edge and Usual range ends at the right edge (${px(s.left)}–${px(s.right)}, ${px(u.left)}–${px(u.right)})`);
    gaps.push(px(u.left - s.right));
  }
  check(gaps.length >= 3 && gaps.every(g => g > 0 && near(g, gaps[0])), `${where}: the gaps between rows and columns are one value (${gaps.join(', ')})`);
}
// Under 1024 px: one column, the same order, the four figures two by two, no sideways scroll.
async function reviewOneColumn(page, where, o) {
  const near = (a, b) => Math.abs(a - b) <= 1, px = v => Math.round(v * 10) / 10;
  const expected = ['Saved plan', 'Schedule', ...(o.usual ? ['Usual range'] : []), ...(o.notes ? ['Notes on this plan'] : []), 'Privacy estimate and limits', 'Transactions'];
  const bar = await page.locator('#wz-6 .plan-state-bar').filter({ visible: true }).first().boundingBox();
  const cards = await reviewCards(page);
  same(cards.map(c => c.name), expected, `${where}: the cards, top to bottom`);
  for (const c of cards) check(near(c.left, bar.x) && near(c.right, bar.x + bar.width), `${where}: "${c.name}" is full width (${px(c.left)}–${px(c.right)}, the bar above ${px(bar.x)}–${px(bar.x + bar.width)})`);
  for (let i = 1; i < cards.length; i++) check(cards[i].top > cards[i - 1].bottom, `${where}: "${cards[i].name}" starts above the end of "${cards[i - 1].name}"`);
  const figs = await page.getByRole('region', { name: 'Saved plan', exact: true }).locator('dl > div').evaluateAll(els => els.map(el => { const b = el.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top)]; }));
  check(figs.length === 4 && near(figs[0][1], figs[1][1]) && near(figs[2][1], figs[3][1]) && figs[2][1] > figs[0][1] && near(figs[0][0], figs[2][0]) && near(figs[1][0], figs[3][0]) && figs[1][0] > figs[0][0], `${where}: the four figures stand two by two (${JSON.stringify(figs)})`);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  check(overflow <= 1, `${where}: the page scrolls sideways (${overflow}px)`);
}
// What the Saved plan card says: the four figures, the sentence under them, its two buttons on
// one line with the quiet "refreshed" text; and the score in the Privacy card's heading.
async function reviewSummary(page, where, o) {
  const flat = t => t.replace(/\s+/g, ' ').trim();
  const card = page.getByRole('region', { name: 'Saved plan', exact: true });
  same((await card.locator('dl > div').allInnerTexts()).map(flat), o.figures, `${where}: the four figures`);
  if (o.sentence) eq(await card.getByText(o.sentence, { exact: true }).count(), 1, `${where}: the sentence under the figures ("${flat(await card.locator('p').last().innerText())}")`);
  const mid = async l => { const b = await l.boundingBox(); return b.y + b.height / 2; };
  const said = await mid(card.getByText(/^Saved plan refreshed · /)), refresh = await mid(card.getByRole('button', { name: 'Refresh review', exact: true })), full = await mid(card.getByRole('button', { name: 'Full timeline →', exact: true }));
  // On a phone the text may take its own line above the buttons; the buttons still share one.
  check(Math.abs(refresh - full) <= 1 && (o.phone || Math.abs(refresh - said) <= 1), `${where}: "Refresh review" and "Full timeline →" sit on the line of "Saved plan refreshed" (centres ${said}, ${refresh}, ${full})`);
  const privacy = page.getByRole('region', { name: 'Privacy estimate and limits', exact: true });
  eq(flat(await privacy.locator('.ch').innerText()), 'Privacy estimate and limits 0.67 / 1.0 heuristic score · not a measure of anonymity', `${where}: the score is in the Privacy card's heading`);
  same(await privacy.getByRole('heading', { level: 3 }).allInnerTexts(), ['What this plan does', 'What it does not do'], `${where}: the Privacy card's two parts`);
  eq(await privacy.getByRole('button', { name: 'How the privacy model works →', exact: true }).count(), 1, `${where}: the link to the privacy guide`);
  eq(await card.getByText('heuristic score').count(), 0, `${where}: the score is not in the summary`);
}
// The Schedule chart, from its first axis line (Start) to the end of its last window, against
// the room inside its card; and whether it scrolls sideways.
async function reviewChartFills(page, where) {
  const c = await page.evaluate(() => {
    const wrap = document.getElementById('p-timeline'), card = wrap.closest('section'), cs = getComputedStyle(card);
    const lefts = [...wrap.querySelectorAll('line.tick, rect.win')].map(el => el.getBoundingClientRect().left);
    const rights = [...wrap.querySelectorAll('rect.win')].map(el => el.getBoundingClientRect().right);
    return { inner: card.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight), drawn: Math.max(...rights) - Math.min(...lefts), scroll: wrap.scrollWidth, client: wrap.clientWidth };
  });
  check(c.scroll <= c.client, `${where}: the Schedule chart scrolls sideways (${c.scroll} > ${c.client})`);
  check(c.drawn >= 0.9 * c.inner, `${where}: the Schedule chart is drawn ${Math.round(c.drawn)} px wide in a card with ${Math.round(c.inner)} px of room (${Math.round(100 * c.drawn / c.inner)} %, at least 90 % expected)`);
}
// A plan whose last send is still confirming after its last window closed. The review's axis
// ends where that window ends (not at now), and the send's dot stays inside the chart.
async function reviewLateSend(page, where, rowName) {
  const chart = await page.getByRole('img', { name: 'Schedule: planned windows, sends and confirmations', exact: true }).filter({ visible: true }).boundingBox();
  const row = page.getByRole('region', { name: 'Schedule', exact: true }).getByRole('button', { name: rowName, exact: true });
  const win = await row.locator('rect.win').boundingBox(), dot = await row.locator('circle').boundingBox();
  const end = chart.x + chart.width, room = end - win.x - win.width, px = v => Math.round(v * 10) / 10;
  // 4 px of margin; on a phone the bar's smallest width takes part of it.
  check(room >= 0 && room <= 5, `${where}: the last window ends ${px(room)} px before the chart's right end, 0 to 5 px expected`);
  check(dot.x + dot.width > win.x && dot.x + dot.width <= end, `${where}: the dot of the send still confirming is inside the chart (${px(dot.x)}–${px(dot.x + dot.width)}, the chart ends at ${px(end)})`);
}
// The schedule chart's axis: no date label prints over another, and none runs past the
// chart's edge (measured with the rendered font, in the SVG's own units).
async function axisLabelsApart(page, sel, where) {
  const r = await page.evaluate(sel => {
    const svg = document.querySelector(sel); if (!svg) return null;
    const w = svg.viewBox.baseVal.width;
    const boxes = [...svg.querySelectorAll('text.day')].map(t => { const b = t.getBBox(); return { label: t.textContent, x0: b.x, x1: b.x + b.width }; }).sort((a, b) => a.x0 - b.x0);
    const over = [];
    boxes.forEach((b, i) => { if (i && b.x0 < boxes[i - 1].x1 + 2) over.push(`"${boxes[i - 1].label}" / "${b.label}"`); if (b.x0 < 0 || b.x1 > w) over.push(`"${b.label}" past the edge`); });
    return { n: boxes.length, over };
  }, sel);
  check(r, `${where}: no chart`);
  check(r.n >= 2, `${where}: the axis has ${r.n} label(s)`);
  check(r.over.length === 0, `${where}: axis labels overlap: ${r.over.slice(0, 3).join(', ')}${r.over.length > 3 ? ` (+${r.over.length - 3})` : ''}`);
}
// The axis at every plan length a user can make: 2 days to a year, started just after
// midnight, in the morning (Leo's 22-day plan started 07:03 printed every day over the
// next) and just before midnight, across both clock changes. Rendered with the app's own
// vizChartSvg into the live page, measured with getBBox: no label over another, none past
// the edge, no day printed twice, and the axis is never left (nearly) bare.
async function axisSweep(page, where) {
  const r = await page.evaluate(() => {
    const host = document.createElement('div'); host.style.cssText = 'position:absolute;left:0;top:0;width:1400px;visibility:hidden';
    document.body.appendChild(host);
    const bad = [], at = (y, mo, d, h, mi) => new Date(y, mo - 1, d, h, mi).getTime() / 1000;
    let runs = 0;
    for (const [y, mo, d] of [[2026, 11, 19], [2026, 10, 25], [2026, 3, 1]]) for (const [h, mi] of [[0, 5], [7, 3], [23, 50]]) for (const days of [2.1, 3, 5, 8, 11, 12, 15, 22, 30, 45, 60, 90, 180, 365]) {
      const start = at(y, mo, d, h, mi), end = start + Math.round(days * 86400), n = 6;
      const txs = Array.from({ length: n }, (_, i) => ({ id: i + 1, seq: i, state: 'signed', open: start + Math.round(i * (end - start - 3600) / (n - 1)), close: start + Math.round(i * (end - start - 3600) / (n - 1)) + 3600 }));
      host.innerHTML = vizChartSvg({ txs, start, end, started: true, now: start + Math.round((end - start) / 3), anchor: start });
      const svg = host.querySelector('svg'), w = svg.viewBox.baseVal.width;
      const boxes = [...svg.querySelectorAll('text.day')].map(t => { const b = t.getBBox(); return { label: t.textContent, x0: b.x, x1: b.x + b.width }; }).sort((a, b) => a.x0 - b.x0);
      const tag = `${days}d from ${y}-${mo}-${d} ${h}:${String(mi).padStart(2, '0')}`;
      boxes.forEach((b, i) => { if (i && b.x0 < boxes[i - 1].x1 + 2) bad.push(`${tag}: "${boxes[i - 1].label}" / "${b.label}"`); if (b.x0 < 0 || b.x1 > w) bad.push(`${tag}: "${b.label}" past the edge`); });
      const labels = boxes.map(b => b.label);
      if (new Set(labels).size !== labels.length) bad.push(`${tag}: a day printed twice (${labels.join(' | ')})`);
      if (labels.length < Math.min(4, Math.floor(days))) bad.push(`${tag}: only ${labels.length} label(s)`);
      runs++;
    }
    host.remove();
    return { runs, bad };
  });
  check(r.runs === 126, `${where}: ${r.runs} sweep runs, expected 126`);
  check(r.bad.length === 0, `${where}: ${r.bad.length} bad axis/axes — ${r.bad.slice(0, 3).join('; ')}`);
}
// "2d 3h" / "6h 50m" / "45m 10s" → seconds.
const spanSecs = t => [...String(t).matchAll(/(\d+)\s*([dhms])\b/g)].reduce((a, m) => a + (+m[1]) * { d: 86400, h: 3600, m: 60, s: 1 }[m[2]], 0);
// D125: one measure on every screen — a plan's length is Start (or the press of Start) →
// the last window's close. Before Start: the Overview card and Pace line, the Timeline
// headline and subtitle all say the same span, and the chart begins at "Start". Started
// (Leo's plan: Start pressed days before the first window): the Overview card and the
// Timeline agree on the day, and the chart's first date is the day of Start.
async function oneMeasure(page, where) {
  const r = await page.evaluate(async () => {
    const d = await api('/plan/detail'), t = id => (document.getElementById(id)?.textContent || '').replace(/\s+/g, ' ').trim();
    const labels = [...document.querySelectorAll('#viz-chart text.day')].map(x => x.textContent);
    return { started: !!d.started_at, fromStart: planFromStart(d), startDay: d.started_at ? cDayFull(d.started_at) : null,
      card: t('dash-pace'), plan: t('dash-kv-plan'), head: t('viz-bar-note') + ' ' + t('viz-headline'), sub: t('viz-sched-sub'), labels };
  });
  if (!r.started) {
    const spans = { 'Overview card': (r.card.match(/≈ ([^·]+?) once started/) || [])[1], 'Overview Pace line': (r.plan.match(/Pace\s*([0-9dhms ]+?) once started/) || [])[1],
      'Timeline headline': (r.head.match(/≈ ([^·]+?) from Start/) || [])[1], 'Timeline subtitle': (r.sub.match(/≈ ([^·]+?) after Start/) || [])[1] };
    for (const [k, v] of Object.entries(spans)) check(v && Math.abs(spanSecs(v) - r.fromStart) < 120, `${where}: ${k} says "${v}", Start → last window is ${r.fromStart}s`);
    eq(r.labels[0], 'Start', `${where}: the chart begins at Start`);
  } else {
    const a = r.card.match(/Day (\d+) of (\d+)/), b = r.head.match(/Day (\d+) of (\d+)/);
    check(a && b && a[1] === b[1] && a[2] === b[2], `${where}: Overview "${a && a[0]}" and Timeline "${b && b[0]}" count the same days`);
    check(r.labels[0] && r.labels[0].startsWith(r.startDay), `${where}: the chart's first date is the day of Start (${r.startDay}): "${r.labels[0]}"`);
    check(r.sub.startsWith(r.startDay), `${where}: the subtitle starts at the day of Start: "${r.sub}"`);
    check(r.plan.includes(r.startDay), `${where}: the Overview's Pace line starts at the day of Start: "${r.plan.slice(0, 120)}"`);
  }
}
async function hoverTip(page, sel, where) {
  const el = page.locator(sel).first();
  if (!(await el.count())) throw new Failure(`${where}: nothing to hover (${sel})`);
  await el.hover({ force: true });
  await page.waitForFunction(() => { const t = document.querySelector('.c-tip'); return t && !t.hidden && t.textContent.trim().length > 0; }, null, { timeout: 2000 })
    .catch(() => { throw new Failure(`${where}: no tooltip after hovering ${sel}`); });
  await page.mouse.move(2, 2);
}
/** Open a `tr.c-row` by its status cell (where the dot turns into the chevron), check its detail, close it. */
async function toggleRow(page, rowSel, where) {
  const row = page.locator(rowSel).first(); check(await row.count() > 0, `${where}: no row ${rowSel}`);
  const detailOf = () => row.locator('xpath=following-sibling::tr[1]');
  await row.locator('td').first().click();
  eq(await row.getAttribute('aria-expanded'), 'true', `${where}: row aria-expanded after opening`);
  check(await detailOf().isVisible(), `${where}: detail row not visible after opening`);
  check((await detailOf().textContent()).trim().length > 0, `${where}: opened detail is empty`);
  await row.locator('td').first().click();
  eq(await row.getAttribute('aria-expanded'), 'false', `${where}: row aria-expanded after closing`);
  check(!(await detailOf().isVisible()), `${where}: detail still visible after closing`);
  await row.locator('td').first().click(); // leave it open for the re-render check
}

/** Land on wizard step n (1..4) the way a resume does, with the wizard's own status refresh settled first. */
async function toStep(page, n) {
  await page.evaluate(async n => { if (currentScreen() !== 'wizard') { show('wizard'); } await refreshWiz(); connState = 'ok'; wiz.maxDone = 3; wizGo(n, { resume: true }); }, n);
}
// ---------------------------------------------------------------------------------------
// The screens: how to drive each into its state, and what must hold there
// ---------------------------------------------------------------------------------------
const SCREENS = {
  async welcome(page, fx) {
    await page.goto(origin + '/#token=' + token);
    await page.waitForSelector('#welcome:not(.hidden)');
    await page.waitForFunction(() => document.querySelectorAll('.vault-item').length === 2);
    eq(await count(page, '#vault-list img'), 0, 'welcome: vault names are text');
    check((await text(page, '.vault-item .vault-name, .vault-item')).includes(fx.vaultName.replace(/<[^>]*>/g, '')) || fx.hostile, 'welcome: the vault is listed');
  },
  async overview(page, fx, ctx) {
    await page.evaluate(() => show('dash'));
    await page.evaluate(() => loadTxs());
    await page.evaluate(() => loadCatchUp('dash-catchup')); // loadTxs fires it without awaiting
    await page.waitForFunction(() => !document.querySelector('#s-dash [data-counting="1"]'), null, { timeout: 3000 });
    const e = fx.expect.overview, x = fx.expect, mark = ctx.mark;
    const headline = await text(page, '#dash-headline-n');
    check(headline !== 'Reading', 'overview: still "Reading your migration…"');
    if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `overview: expected ${mark[1]} in ${mark[0]}, got "${await text(page, mark[0])}"`);
      if (/Update unavailable/.test(headline)) { eq(await text(page, '#dash-facts'), '', 'overview: no stale facts'); eq(await visible(page, '#dash-pace'), false, 'overview: no stale pace chart'); eq(await visible(page, '#dash-sends-sec'), false, 'overview: no stale sends'); eq(await count(page, '#dash-todo .btn'), 0, 'overview: no stale actions'); }
      return; }
    eq(headline, e.headline, 'overview headline');
    if (x.total) { check((await text(page, '#dash-facts')).startsWith(`${x.confirmed} of ${x.total} confirmed`), `overview facts: "${await text(page, '#dash-facts')}"`); }
    else eq(await text(page, '#dash-facts'), '', 'overview facts without a plan');
    eq(await count(page, '[data-retry]'), e.retries, 'overview: retry buttons = failed rows (max 4)');
    eq(await count(page, '#dash-todo .c-st.awaiting_signature'), e.unsignedRow ? 1 : 0, 'overview: needs-signature row');
    eq(await count(page, '#dash-todo .c-st.node'), e.nodeRow ? 1 : 0, 'overview: node row');
    eq(await count(page, '#dash-todo .skeleton'), 0, 'overview: no skeletons left');
    if (x.total && !x.history) {
      eq(await count(page, '#dash-pace svg rect.sq'), e.pace.rects, 'overview pace: one square per transaction');
      eq(await count(page, '#dash-pace svg rect.conf'), e.pace.conf, 'overview pace: confirmed squares');
      eq(await count(page, '#dash-pace svg rect.net'), e.pace.net, 'overview pace: on-the-network squares');
      eq(await count(page, '#dash-pace svg rect.fail'), e.pace.fail, 'overview pace: failed squares');
      eq(await count(page, '#dash-pace svg rect.sign'), e.pace.sign, 'overview pace: needs-signature squares');
      await hoverTip(page, '#dash-pace svg rect.sq', 'overview pace');
    }
    if (e.value) {
      eq(await count(page, '#dash-value .c-strip i'), 4, 'overview value: four bands');
      const legend = await text(page, '#dash-value .c-strip-legend'), head = await text(page, '#dash-value .ov-value-h');
      for (const [v, l] of [[e.value.conf + ' BTC', 'confirmed in the new wallet'], [e.value.net + ' BTC', 'on the network'], [e.value.old + ' BTC', 'still in the old wallet'], [e.value.fee + ' sats', 'paid in fees so far']])
        check(legend.includes(`${v} ${l}`), `overview value legend: expected "${v} ${l}" in "${legend}"`);
      check(head.includes(`${e.value.total} BTC${ctx.job.planDollars || ''} planned · ${e.value.pct}% of the value has arrived`), `overview value header: "${head}"`);
      if (!x.amountsComplete) check(head.includes(`amounts partly unknown (${x.unknownAmounts}`), `overview value: partial amounts flagged: "${head}"`);
    } else eq(await visible(page, '#dash-value'), false, 'overview: value strip hidden without amounts');
    if (x.total) eq(await count(page, '#dash-sends .ov-send'), e.nextSends, 'overview: next sends listed');
    else eq(await visible(page, '#dash-sends-sec'), false, 'overview: no sends section without a plan');
    eq(await count(page, '#dash-looks .ov-look'), e.looks, 'overview: needs-a-look items');
    eq(await text(page, '#dash-looks-sub'), e.looksSub, 'overview: needs-a-look counts');
    eq(await page.locator('#dash-catchup').evaluate(el => !el.classList.contains('hidden')), e.catchUp, 'overview: catch-up notice (inside the Controls fold)');
    if (!x.started) eq(await visible(page, '#dash-pause'), false, 'overview: Pause migration hidden before Start');
    if (e.retries) check(await count(page, '#dash-todo .entity-copy') >= 1, 'overview: a failed row with a txid has a copy button');
    if (x.addressUsed) {
      eq(await count(page, '#dash-todo .c-st.stopped'), 1, 'overview: one Stopped row');
      eq(await count(page, '#dash-pace svg rect.sq.stop'), 1, 'overview pace: one D124 stopped square');
      await page.locator('#dash-pace svg rect.sq.stop').first().hover({ force: true });
      await page.waitForFunction(() => { const t = document.querySelector('.c-tip'); return t && !t.hidden && t.textContent.trim().length > 0; }, null, { timeout: 2000 });
      const stopTip = await text(page, '.c-tip');
      check(/Stopped: address used/.test(stopTip), `overview pace: stopped square tooltip reads "Stopped: address used" (got "${stopTip}")`);
      await page.mouse.move(2, 2);
      eq(await count(page, `[data-send-anyway="${x.addressUsed.id}"]`), 1, 'overview: Send anyway on the stopped row');
      eq(await count(page, `[data-dont-send="${x.addressUsed.id}"]`), 1, "overview: Don't send on the stopped row");
      const btnCls = await page.evaluate(id => ({
        dontSend: [...(document.querySelector(`[data-dont-send="${id}"]`)?.classList || [])],
        sendAnyway: [...(document.querySelector(`[data-send-anyway="${id}"]`)?.classList || [])],
      }), x.addressUsed.id);
      check(btnCls.dontSend.includes('gh') || btnCls.dontSend.includes('ghost'), `overview: Don't send uses neutral safe ghost style (${btnCls.dontSend.join(' ')})`);
      check(btnCls.sendAnyway.includes('wn-out') || btnCls.sendAnyway.includes('dg'), `overview: Send anyway uses caution/warning outline, never solid primary blue (${btnCls.sendAnyway.join(' ')})`);
      check((await text(page, '#dash-todo')).includes(x.addressUsed.addr), 'overview: the used address is named');
      check((await text(page, '#dash-facts')).includes('1 stopped: address used'), `overview facts: "${await text(page, '#dash-facts')}"`);
      check(/Address check\s*on\s*asks this box's own node/.test(await text(page, '#dash-kv-run')), `overview: the Address check line: "${await text(page, '#dash-kv-run')}"`);
    } else eq(await count(page, '[data-send-anyway]'), 0, 'overview: no Send anyway without a stopped transaction');
    await page.evaluate(() => loadTxs());
    eq(await text(page, '#dash-headline-n'), e.headline, 'overview headline after a re-render');
  },
  async timeline(page, fx, ctx) {
    await page.evaluate(() => show('viz'));
    await page.evaluate(() => loadViz());
    await page.waitForFunction(() => !document.querySelector('#s-viz [data-counting="1"]'), null, { timeout: 3000 });
    const e = fx.expect.timeline, x = fx.expect, mark = ctx.mark;
    if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `timeline: expected ${mark[1]} in ${mark[0]}`); eq(await visible(page, '#viz-body'), false, 'timeline: body hidden when the schedule failed'); return; }
    if (!x.total) { check(await visible(page, '#viz-empty') && /No plan yet/.test(await text(page, '#viz-empty')), 'timeline: empty state without a plan'); return; }
    check(await visible(page, '#viz-body'), 'timeline: body visible');
    eq(await count(page, '#viz-value'), 0, 'timeline: duplicate Where the bitcoin is block removed');
    eq(await text(page, '#viz-headline b'), String(e.headlineN), 'timeline headline number');
    const chips = await page.locator('#viz-chips .c-chip').allTextContents();
    const expectChips = [`All ${e.filters.all}`, `Waiting ${e.filters.waiting}`];
    if (e.filters.stopped != null) expectChips.push(`Stopped ${e.filters.stopped}`);
    expectChips.push(`On the network ${e.filters.network}`, `Confirmed ${e.filters.confirmed}`, `Failed ${e.filters.failed}`);
    same(chips, expectChips, 'timeline chips');
    eq(await count(page, '#viz-rows tr.c-row'), x.total, 'timeline rows');
    eq(await count(page, '#viz-rows tr.c-detail'), 0, 'timeline: no inline accordion detail rows');
    if (x.addressUsed) {
      const label = await page.locator(`#viz-rows tr.c-row[data-tx="${x.addressUsed.id}"] .c-st`).first().textContent();
      check(/Stopped: address used/.test(label || ''), `timeline: the stopped transaction is labelled (got "${label}")`);
      const factsTxt = await text(page, '#viz-facts');
      check(/1 stopped: address used/.test(factsTxt), `timeline: stopped tx shown in facts (got "${factsTxt}")`);
      check(!/1 signed and held/.test(factsTxt), `timeline: stopped tx never counted as signed and held (got "${factsTxt}")`);
    }
    eq(await count(page, '#viz-chart .viz-row'), e.chart.rows, 'timeline chart rows');
    await axisLabelsApart(page, '#viz-chart svg', 'timeline chart');
    if (ctx.job.axisSweep) await axisSweep(page, 'timeline axis sweep');
    if (ctx.job.oneMeasure) await oneMeasure(page, 'one measure');
    eq(await count(page, '#viz-chart .sent'), e.chart.sent, 'timeline chart: sent ticks');
    eq(await count(page, '#viz-chart .conf'), e.chart.conf, 'timeline chart: confirmed dots');
    eq(await count(page, '#viz-chart line.fail'), e.chart.failCrosses, 'timeline chart: failed crosses');
    eq(await count(page, '#viz-chart line.now'), e.chart.now, 'timeline chart: now line');
    eq(await count(page, '#viz-punch .c-punch .cell i'), e.sends, 'timeline punch card: one dot per send');
    if (e.sends) { eq(await count(page, '#viz-punch .c-punch .srv'), e.servers, 'timeline punch card: one row per server'); eq(await count(page, '#viz-punch i.repeat'), e.repeats, 'timeline punch card: repeats marked'); eq(await count(page, '#viz-punch i.live'), e.live, 'timeline punch card: live sends'); await hoverTip(page, '#viz-punch .cell i', 'timeline punch'); }
    else check(/Sends appear here|No transaction has been sent/.test(await text(page, '#viz-punch')), 'timeline punch card: empty wording');
    if (e.value) {
      const noteTxt = await text(page, '#viz-bar-note');
      check(noteTxt.includes(`fees so far ${e.value.fee} of`), `timeline unified fee note: expected "fees so far ${e.value.fee} of" in "${noteTxt}"`);
      if (!x.amountsComplete) check(/amounts partly unknown/.test(noteTxt), 'timeline note: partial amounts flagged');
    }
    // Critical warnings (reorg / confirmation depth) must never clip with ellipsis in the table.
    const clipCheck = await page.evaluate(() => {
      const bad = [];
      for (const td of document.querySelectorAll('#viz-rows td:nth-child(4), #viz-rows td:nth-child(5)')) {
        const cs = getComputedStyle(td);
        if (cs.textOverflow === 'ellipsis' || cs.overflowX === 'hidden' || td.scrollWidth > td.clientWidth + 1) {
          bad.push(`${td.textContent.trim().slice(0, 40)} (ov=${cs.overflowX}, to=${cs.textOverflow}, sw=${td.scrollWidth}/${td.clientWidth})`);
        }
      }
      return bad;
    });
    check(clipCheck.length === 0, `timeline table clipped Sent/Confirmed cells: ${clipCheck.join('; ')}`);
    for (const [f, n] of Object.entries(e.filters)) { await page.locator(`#viz-chips [data-filter="${f}"]`).click(); eq(await count(page, '#viz-rows tr.c-row'), n, `timeline filter ${f}`); eq(await text(page, '#viz-count'), f === 'all' ? String(n) : `${n} of ${x.total}`, `timeline count for ${f}`); }
    await page.locator('#viz-chips [data-filter="all"]').click();
    // Transaction Inspector drawer: open a sample of rows (every row when small, one per state when large).
    const ids = Object.keys(e.journeys).map(Number), rowsJson = fx.routes['/api/plan/journey'].txs, sample = ids.length <= 12 ? ids : [...new Map(rowsJson.map(t => [t.state, t.id])).values()];
    for (const id of sample) {
      const rowData = rowsJson.find(t => t.id === id);
      const row = page.locator(`#viz-rows tr.c-row[data-tx="${id}"]`);
      await row.locator('td').first().click();
      await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
      eq(await count(page, `#viz-rows tr.c-row.sel[data-tx="${id}"]`), 1, `timeline: row ${id} selected`);
      eq(await count(page, `#viz-chart .viz-row.hot[data-tx="${id}"]`), 1, `timeline: chart row ${id} hot`);
      eq(await text(page, '#tx-inspector-title'), `Transaction ${rowData.seq + 1}`, `timeline inspector title for ${id}`);
      eq(await count(page, '#tx-inspector .c-io'), 0, `timeline inspector ${id}: no duplicate I/O table`);
      check(await count(page, '#tx-inspector-flow button.fn') >= 2, `timeline inspector ${id}: interactive flow boxes rendered`);
      check(await count(page, '#tx-flow-detail [data-copy]') >= 1, `timeline inspector ${id}: selected flow detail copyable`);
      if (rowData.txid) eq(await count(page, '#tx-inspector-meta [data-copy]'), 1, `timeline inspector ${id}: txid copyable`);
      await buttonMargins(page, `timeline inspector ${id}`);
      if (rowData.address_used) {
        const metaTxt = await text(page, '#tx-inspector-meta');
        check(!/window open — sent at the next beat/i.test(metaTxt), `timeline inspector ${id}: D124 stopped never described as "window open — sent at the next beat"`);
        check(/stopped right before sending/i.test(metaTxt), `timeline inspector ${id}: D124 stopped explains why in metadata`);
        eq(await count(page, `#tx-inspector-banner [data-dont-send="${id}"]`), 1, `timeline inspector ${id}: inline Don't send button`);
        eq(await count(page, `#tx-inspector-banner [data-send-anyway="${id}"]`), 1, `timeline inspector ${id}: inline Send anyway button`);
      }
      if (rowData.state === 'failed' && !x.history && !rowData.address_used_given_up) {
        eq(await count(page, `#tx-inspector-banner [data-retry="${id}"]`), 1, `timeline inspector ${id}: inline Retry button`);
        check(!/Retry it from the Overview/i.test(await text(page, '#tx-inspector')), `timeline inspector ${id}: never tells user to retry from Overview`);
      }
      await page.keyboard.press('Escape');
      eq(await visible(page, '#tx-inspector'), false, `timeline: Esc closed inspector for row ${id}`);
    }
    // Open Inspector survives a refresh and closes cleanly on Esc.
    await page.locator('#viz-rows tr.c-row').first().locator('td').first().click();
    await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
    await page.evaluate(() => loadViz());
    eq(await visible(page, '#tx-inspector'), true, 'timeline: open Inspector survives a refresh');
    eq(await count(page, '#viz-rows tr.c-row.sel'), 1, 'timeline: selected row survives a refresh');
    eq(await count(page, '#viz-chart .viz-row.hot'), 1, 'timeline: hot chart row survives a refresh');
    await page.keyboard.press('Escape');
    eq(await visible(page, '#tx-inspector'), false, 'timeline: Esc closes Inspector');
    await hoverTip(page, '#viz-chart .viz-row', 'timeline chart');
  },
  async activity(page, fx, ctx) {
    await page.evaluate(() => show('activity'));
    await page.evaluate(async () => { await loadActivity(); await loadSends(); });
    await page.waitForFunction(() => !document.querySelector('#s-activity [data-counting="1"]'), null, { timeout: 3000 });
    const e = fx.expect.activity, mark = ctx.mark;
    const lines = () => count(page, '#activity-list details.term-line');
    if (mark && mark[0] === '#activity-status') { check(new RegExp(mark[1]).test(await text(page, '#activity-status')), 'activity: log failure is said'); eq(await lines(), 0, 'activity: no stale lines'); return; }
    eq(await lines(), e.lines, 'activity: lines = events + unplaced');
    eq(await text(page, '#term-count-problem'), `${e.problems} ${plural(e.problems, 'error', 'errors')}`, 'activity: error count');
    eq(await text(page, '#term-count-attention'), `${e.notes} ${plural(e.notes, 'warning', 'warnings')}`, 'activity: warning count');
    eq(await text(page, '#term-count-total'), `${e.total} ${plural(e.total, 'event', 'events')}`, 'activity: total');
    eq(await count(page, '#activity-list .term-line.lvl-error'), Math.min(200, e.problems - 1) + 1, 'activity: error lines coloured');
    await page.locator('[data-activity-level="note"]').click(); await page.waitForFunction(n => { const ls = [...document.querySelectorAll('#activity-list .term-lvl')]; return ls.length === n && ls.every(el => el.textContent === 'WARN'); }, e.notes, { timeout: 3000 }).catch(async () => { throw new Failure(`activity level Warnings: ${await lines()} lines, expected ${e.notes}`); });
    await page.locator('[data-activity-level="problem"]').click(); await page.waitForFunction(n => { const ls = [...document.querySelectorAll('#activity-list .term-lvl')]; return ls.length === n && ls.every(el => el.textContent === 'ERROR'); }, e.problemLines, { timeout: 3000 }).catch(async () => { throw new Failure(`activity level Errors: ${await lines()} lines, expected ${e.problemLines}`); });
    await page.locator('[data-activity-level="all"]').click(); await page.waitForFunction(n => document.querySelectorAll('#activity-list details.term-line').length === n, e.lines, { timeout: 3000 });
    await page.locator('#ev-search').fill('hourly digest'); eq(await lines(), 1, 'activity filter narrows to the one line'); eq(await count(page, '#activity-list mark'), 1, 'activity filter marks the match');
    await page.locator('#ev-search').fill(''); eq(await lines(), e.lines, 'activity filter cleared');
    const last = page.locator('#activity-list details.term-line').nth(Math.max(0, e.lines - 2)); await last.locator('summary').click();
    await last.locator('.term-more').waitFor({ timeout: 2000 }).catch(() => { throw new Failure('activity: a line did not open to its record'); });
    await page.evaluate(() => loadActivity());
    eq(await count(page, '#activity-list details[open]'), 1, 'activity: an open line survives a refresh');
    await page.locator('[data-term-tab="sends"]').click();
    if (mark && mark[0] === '#sends-verdict') { check(new RegExp(mark[1]).test(await text(page, '#sends-verdict')), 'activity: sends failure is said'); eq(await count(page, '#sends-list tbody tr'), 0, 'activity: no stale sends'); }
    else { eq(await count(page, '#sends-list tbody tr'), e.sends, 'activity sends rows'); eq(await text(page, '#term-sends-count'), e.sends ? String(e.sends) : '', 'activity sends tab count');
      eq(await page.locator('#term-sends-count').evaluate(el => el.classList.contains('flag')), e.sends > 0 && e.sendsFlag, 'activity sends tab flag');
      if (e.sends) check(await count(page, '#sends-list tbody [title]') >= 1, 'activity sends: the full txid is one hover away');
      await page.locator('[data-term-tab="servers"]').click(); eq(await count(page, '#contacts-list tbody tr'), e.servers, 'activity servers rows');
      // D107: Tor is required on mainnet only — off mainnet no connection is flagged for going without it.
      if (!(await page.evaluate(() => torRequired()))) { eq(await count(page, '#contacts-list .send-flag'), 0, 'activity servers: off mainnet nothing is flagged for Tor');
        eq(await page.locator('#term-servers-count').evaluate(el => el.classList.contains('flag')), false, 'activity servers tab: no Tor flag off mainnet'); } }
    await page.locator('[data-term-tab="log"]').click();
  },
  async onboarding(page, fx, ctx) {
    const cfg = ctx.job.checkOnboarding || {};
    if (cfg.mode === 'existing') {
      // Open an existing vault with wallets via the Welcome UI — must never interrupt with onboarding.
      await page.locator(`.vault-item[data-name="${fx.vaultName}"]`).click();
      await page.locator('#open-pass').fill('existing-vault-pass-123!');
      await page.locator('#open-vault-btn').click();
      await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
      await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#s-onboarding'), false, 'existing vault: onboarding is never shown');
      eq(fx.calls.onboardingPosts.length, 0, 'existing vault: never posts onboarding completion');
      eq(await page.locator('#nav button.nv[data-step="1"]').isDisabled(), false, 'existing vault: move steps unlocked immediately');
      return;
    }

    // Create a fresh vault through the Welcome UI (zero private JS globals).
    await page.getByRole('tab', { name: 'Create vault', exact: true }).click();
    await page.locator('#create-name').fill(fx.vaultName);
    const netVal = String(fx.network || 'Signet').toLowerCase() === 'bitcoin' ? 'bitcoin' : String(fx.network || 'Signet').toLowerCase();
    await page.locator(`input[name="create-net"][value="${netVal}"]`).check();
    await page.locator('#create-pass').fill('onboarding-test-pass-123!');
    await page.locator('#create-pass2').fill('onboarding-test-pass-123!');
    await page.locator('#create-vault-btn').click();
    await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
    // The first test of the saved connection has ended: the read side is the found row or the open controls.
    const firstTestDone = () => page.waitForFunction(() => {
      const vis = el => !!el && el.getClientRects().length > 0;
      return document.getElementById('connect-apply')?.dataset.state !== 'testing' && (vis(document.querySelector('#conn-read-found .nd-row')) || vis(document.getElementById('wz-node-url')));
    }, null, { timeout: 5000 });
    await firstTestDone();
    const sendRadio = name => page.getByRole('radio', { name, exact: true });
    const nextIs = label => page.waitForFunction(l => { const b = document.getElementById('ob-next-btn'); return b.textContent === l && !b.disabled; }, label, { timeout: 5000 });
    // first-box-run 08: step 1 has no fold, and no send route is chosen for the user.
    eq(await page.getByRole('button', { name: 'Edit connection' }).count(), 0, 'onboarding: step 1 has no Edit connection fold');
    eq(await visible(page, '#conn-editor'), true, 'onboarding: read and send choices are in view');
    eq(await page.locator('input[name="wz-send"]:checked').count(), 0, 'onboarding: no send route is selected on a new vault');
    eq(await text(page, '#ob-next-btn'), 'Save & test →', 'onboarding: the one button saves and tests');
    eq(await page.locator('#ob-next-btn').isDisabled(), true, 'onboarding: the button waits for a send route');
    eq(await text(page, '#ob-step-1-hint'), 'Pick how to send first.', 'onboarding: the line under the panel says what is missing');
    eq(await visible(page, '#connect-save'), false, 'onboarding: no second Save & test inside the panel');
    // Left sidebar stays visible while move steps are gated.
    eq(await visible(page, '#nav'), true, 'onboarding: left sidebar stays visible');
    eq(await visible(page, '#sidebar-theme'), true, 'onboarding: theme toggle stays reachable');
    eq(await visible(page, '#sidebar-health'), true, 'onboarding: health footer stays reachable');
    eq(await visible(page, '#lock-btn'), true, 'onboarding: Lock button stays reachable');
    eq(await page.locator('#nav button.nv[data-s="help"]').isDisabled(), false, 'onboarding: Help & privacy stays reachable');
    for (const step of [1, 2, 3, 4]) {
      eq(await page.locator(`#nav button.nv[data-step="${step}"]`).isDisabled(), true, `onboarding: move step ${step} gated during onboarding`);
    }
    eq(await text(page, '#page-title'), 'Set up this vault', 'onboarding: header shows Set up this vault');
    eq(await visible(page, '#ob-conn-host #conn-panel'), true, 'onboarding: mounts shared #conn-panel');
    eq(await page.locator('#conn-panel').getAttribute('data-mode'), 'onboarding', 'onboarding: panel runs in onboarding mode');

    if (cfg.mode === 'startos-mempool') {
      // first-box-run 10 (E3): detect found the StartOS Mempool, so step 2 offers it pre-filled.
      // Links use the address a browser opens, dollar values the source named startos-mempool;
      // the bridge address (its port is assigned by StartOS) is in neither. Nothing is saved
      // before "Save & continue", and "Skip" saves neither.
      const { flow, link } = cfg, where = `onboarding startos-mempool/${flow}`, fails = [];
      const seq = (a, b, what) => { if (JSON.stringify(a) !== JSON.stringify(b)) fails.push(`${where}: ${what}: got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`); };
      const fields = () => page.evaluate(() => ({
        explorer: document.getElementById('ob-explorer-base').value,
        mode: document.querySelector('input[name="ob-price-mode"]:checked')?.value,
        source: document.getElementById('ob-price-custom').value,
      }));
      const filled = { explorer: link || '', mode: 'mempool', source: 'startos-mempool' };
      const toStep2 = async () => { await page.locator('#ob-next-btn').click(); await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 }); };
      const backAndContinue = async () => {
        await page.getByRole('button', { name: /Back/ }).click();
        await page.waitForSelector('#ob-step-1:not(.hidden)', { timeout: 5000 });
        await toStep2();
      };
      const detectInStep2 = async () => {
        const asked = fx.calls.detectPosts.length;
        await page.getByRole('button', { name: 'Detect local mempool', exact: true }).click();
        await page.waitForFunction(() => !document.getElementById('ob-detect-mempool-btn').classList.contains('busy') && !document.getElementById('ob-detect-mempool-status').classList.contains('hidden'), null, { timeout: 5000 });
        seq(fx.calls.detectPosts.length, asked + 1, 'one check for the press');
      };
      await sendRadio('My own node').check();
      await page.locator('#ob-next-btn').click();
      await nextIs('Continue →');
      if (flow === 'none') {
        // The box has no Mempool: the line names the box, not places only another computer has.
        await toStep2();
        await detectInStep2();
        seq(await text(page, '#ob-detect-mempool-status'), 'No Mempool answered on this StartOS box.', 'no Mempool found');
        seq(await fields(), { explorer: '', mode: 'off', source: '' }, 'nothing is filled');
      } else if (flow === 'emptied') {
        // first-box-run follow-ups 05: an explorer address the user took out stays out, whether it
        // came from the check or from the vault.
        await page.locator('#conn-detect-btn').click();
        await page.waitForSelector('#conn-detect[data-state="done"] .nd-row[data-detect-kind="explorer"]', { timeout: 5000 });
        await toStep2();
        seq((await fields()).explorer, link, 'pre-filled from the check');
        await page.locator('#ob-explorer-base').fill('');
        await backAndContinue();
        seq((await fields()).explorer, '', 'stays empty after Back and Continue');
        await detectInStep2();
        seq((await fields()).explorer, '', 'stays empty after another check');
        // "Use for links" in step 1 is a later choice: it saves the address and shows it again.
        await page.getByRole('button', { name: /Back/ }).click();
        await page.getByRole('button', { name: 'Use for links: StartOS mempool', exact: true }).click();
        await page.waitForSelector('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag', { timeout: 5000 });
        await toStep2();
        seq((await fields()).explorer, link, 'Use for links fills it again');
        await page.locator('#ob-explorer-base').fill('');
        await backAndContinue();
        seq((await fields()).explorer, '', 'a saved address that was emptied stays empty');
        await page.getByRole('button', { name: 'Save & continue to Wallets →', exact: true }).click();
        await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
        seq(fx.calls.explorerPosts, [{ explorer_base: link }, { explorer_base: '' }], 'the empty field clears the saved address');
      } else if (flow === 'step2' || flow === 'touched') {
        await toStep2();
        seq(await fields(), { explorer: '', mode: 'off', source: '' }, 'nothing is filled before a check found the Mempool');
        if (flow === 'touched') {
          await page.locator('#ob-explorer-base').fill('http://192.168.1.9:3006/');
          await page.getByRole('radio', { name: /^A price I type/ }).check();
        }
        await page.getByRole('button', { name: 'Detect local mempool', exact: true }).click();
        await page.waitForSelector('#ob-detect-mempool-status:not(.hidden)', { timeout: 5000 });
        seq(await fields(), flow === 'touched' ? { explorer: 'http://192.168.1.9:3006/', mode: 'manual', source: '' } : filled,
          flow === 'touched' ? 'what the user typed and chose is left alone' : 'the check in step 2 fills both');
      } else {
        await page.locator('#conn-detect-btn').click();
        await page.waitForSelector('#conn-detect[data-state="done"] .nd-row[data-detect-kind="explorer"]', { timeout: 5000 });
        await toStep2();
        seq(await fields(), filled, 'both fields are pre-filled');
        seq(await visible(page, '#ob-price-custom'), true, 'the dollar-values source is in view');
        seq(await page.locator('#ob-price-card').getByText('startos-mempool is the Mempool on this box. Longship looks up its address each time it asks for the price.', { exact: true }).count(), 1, 'one line says what the name stands for');
      }
      if (flow === 'emptied' || flow === 'none') {
        checkAll(ctx, fails);
        return;
      }
      if (flow !== 'touched') {
        seq(/10\.0\.3\.1/.test(JSON.stringify(await fields())), false, 'the bridge address is in no field');
        seq(await page.locator('#ob-step-2 .ob-mempool-chip').evaluateAll(els => els.filter(el => /10\.0\.3\.1/.test(el.outerHTML)).length), 0, 'the bridge address is on no chip');
        if (link) seq(await page.getByRole('button', { name: `Use StartOS mempool (${link})`, exact: true }).count(), 1, 'the explorer chip names the browser address');
      }
      for (const width of [1440, 390]) {
        await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
        seq(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth) <= 1, true, `step 2 at ${width} px: nothing pushed sideways`);
        if (SHOTS) { fs.mkdirSync(path.join(OUT, ctx.job.id), { recursive: true }); await page.screenshot({ path: path.join(OUT, ctx.job.id, `step2-${width}.png`), fullPage: true, animations: 'disabled' }); }
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      seq([fx.calls.explorerPosts.length, fx.calls.pricePosts.length], [0, 0], 'nothing is saved before the click');
      if (flow === 'skip') await page.getByRole('button', { name: 'Skip for now', exact: true }).click();
      else if (flow !== 'touched') await page.getByRole('button', { name: 'Save & continue to Wallets →', exact: true }).click();
      if (flow !== 'touched') {
        await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
        seq(fx.calls.explorerPosts, flow === 'skip' || !link ? [] : [{ explorer_base: link }], flow === 'skip' ? 'Skip does not save the explorer' : 'the explorer saved is the browser address');
        seq(fx.calls.pricePosts, flow === 'skip' ? [] : [{ mode: 'fetch', source: 'startos-mempool' }], flow === 'skip' ? 'Skip does not save dollar values' : 'dollar values are saved by the name startos-mempool');
        seq(fx.calls.onboardingPosts.length, 1, 'setup is finished');
      }
      checkAll(ctx, fails);
      return;
    }
    if (cfg.mode === 'regtest') {
      eq(await visible(page, '#ob-step-ind-1'), true, 'onboarding regtest: step 1 indicator visible');
      eq(await visible(page, '#ob-step-ind-2'), false, 'onboarding regtest: step 2 indicator hidden on regtest');
      eq(await text(page, '#connect-status-title'), 'Connect to Bitcoin', 'onboarding regtest: the strip names the step before a route is chosen');
      eq(await text(page, '#conn-read-found .nd-name'), 'Your node', 'onboarding regtest: the answering own node is one row');
      eq(await text(page, '#conn-read-found .nd-url'), 'tcp://127.0.0.1:60401', 'onboarding regtest: found row address');
      eq(await visible(page, '#conn-detect #conn-detect-btn'), true, 'onboarding regtest: Detect my node sits in the readout');
      eq(await count(page, '#conn-detect-btn'), 1, 'onboarding regtest: only one #conn-detect-btn exists');
      await sendRadio('My own node').check();
      eq(await text(page, '#ob-step-1-hint'), 'Nothing is saved until you press the button.', 'onboarding regtest: picked, not saved yet');
      eq(fx.calls.nodePosts.length, 0, 'onboarding regtest: picking a route saves nothing');
      await page.locator('#ob-next-btn').click();
      await nextIs('Continue to Wallets →');
      eq(JSON.stringify(fx.calls.nodePosts), JSON.stringify([{ electrum_url: 'tcp://127.0.0.1:60401', tor_enabled: false, clearnet_ack: false, local: true, broadcast_electrum_urls: [], node_private_broadcast: false }]), 'onboarding regtest: the press posts the route once');
      eq(await text(page, '#connect-status-title'), 'Connection works', 'onboarding regtest: verified after the press');
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#wz-step-1'), true, 'onboarding regtest: transitions straight to pure Wallets');
      eq(await visible(page, '#s-onboarding'), false, 'onboarding regtest: onboarding hidden after completion');
      eq(fx.calls.onboardingPosts.length, 1, 'onboarding regtest: POST /api/settings/onboarding called once');
      eq(fx.calls.onboardingPosts[0].completed, true, 'onboarding regtest: persisted completed=true');
      eq(await page.locator('#nav button.nv[data-step="1"]').isDisabled(), false, 'onboarding regtest: wallets nav unlocked after completion');
      return;
    }

    // Mainnet / Signet / Testnet show the 2-step indicator.
    eq(await visible(page, '#ob-step-ind-1'), true, 'onboarding: step 1 indicator visible');
    eq(await visible(page, '#ob-step-ind-2'), true, 'onboarding: step 2 indicator visible');

    if (cfg.mode === 'mainnet-custom-skip') {
      // A failing saved connection is said plainly, with the read controls open (no found row).
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'bad', 'onboarding custom: failing defaults report bad');
      eq(await visible(page, '#wz-node-url'), true, 'onboarding custom: read controls open when the saved node does not answer');
      eq(await visible(page, '#conn-read-found'), false, 'onboarding custom: no found row for a node that did not answer');
      eq(await visible(page, '#conn-detect'), true, 'onboarding custom: detect readout visible');
      eq(await page.getAttribute('#conn-detect', 'data-state'), 'idle', 'onboarding custom: readout starts idle');
      eq(await visible(page, '#conn-detect #conn-detect-btn'), true, 'onboarding custom: Detect my node button sits in readout');
      eq(await visible(page, '#connect-head-startos'), false, 'onboarding custom: no StartOS badge when the server does not say startos');
      // Refresh mid-onboarding returns cleanly to onboarding until completed.
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
      await firstTestDone();
      eq(await visible(page, '#s-onboarding'), true, 'onboarding custom: refresh mid-onboarding returns to onboarding');
      eq(await page.locator('#nav button.nv[data-step="1"]').isDisabled(), true, 'onboarding custom: move steps remain gated after refresh');
      // Detect my node -> 1 node answered -> Use for reads only fills the draft: in setup nothing is saved before the press.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 1, 'onboarding custom: Detect my node calls POST /api/chain/detect on click');
      eq(await text(page, '#conn-detect .nd-say'), '1 node answered', 'onboarding custom: single non-active node summary');
      await page.locator('#conn-detect [data-detect-apply="electrum"]').first().click();
      await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'draft', null, { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 0, 'onboarding custom: Use for reads saves nothing during setup');
      eq(await page.locator('#wz-node-url').inputValue(), 'tcp://192.168.1.50:50001', 'onboarding custom: Use for reads fills the read draft');
      eq(await page.locator('#ob-next-btn').isDisabled(), true, 'onboarding custom: a read draft alone does not enable the button');
      await sendRadio('Public Tor servers').check();
      eq(await text(page, '#pool-selection-count'), '3 servers chosen', 'onboarding custom: the pool box shows the count chosen');
      await page.locator('#ob-next-btn').click();
      await nextIs('Continue →');
      eq(JSON.stringify(fx.calls.nodePosts), JSON.stringify([{
        electrum_url: 'tcp://192.168.1.50:50001',
        tor_enabled: false,
        clearnet_ack: false,
        local: true,
        broadcast_electrum_urls: [
          'tcp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50002',
          'tcp://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:50002',
          'tcp://cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion:50002',
        ],
        node_private_broadcast: false,
      }]), 'onboarding custom: the press posts the read draft and the pool, once');
      eq(await sendRadio('Public Tor servers').isChecked(), true, 'onboarding custom: the saved route stays selected after the test');
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 });
      // An explorer found off StartOS is offered by a chip and fills nothing by itself.
      eq(await visible(page, '#ob-explorer-startos-note'), false, 'onboarding custom step 2: no StartOS note when the server does not say startos');
      eq(await page.locator('#ob-explorer-base').inputValue(), '', 'onboarding custom step 2: nothing is pre-filled');
      eq(await page.locator('input[name="ob-price-mode"]:checked').inputValue(), 'off', 'onboarding custom step 2: Dollar values defaults to Off');
      await page.getByRole('button', { name: 'Use Umbrel mempool (http://umbrel.local:3006)', exact: true }).click();
      eq(await page.locator('#ob-explorer-base').inputValue(), 'http://umbrel.local:3006', 'onboarding custom step 2: Mempool chip fills Explorer URL');
      await page.getByRole('radio', { name: /^My own mempool instance/ }).check();
      eq(await page.locator('#ob-price-custom').inputValue(), 'http://umbrel.local:3006', 'onboarding custom step 2: My own mempool auto-suggests the detected URL');
      // Skip for now completes onboarding without modifying explorer or price.
      await page.locator('#ob-skip-btn').click();
      await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
      eq(fx.calls.explorerPosts.length, 0, 'onboarding skip: does not save explorer');
      eq(fx.calls.pricePosts.length, 0, 'onboarding skip: does not save price');
      eq(fx.calls.onboardingPosts.length, 1, 'onboarding skip: posts onboarding completed');
      eq(await visible(page, '#wz-step-1'), true, 'onboarding skip: lands on pure Wallets');
      return;
    }

    if (cfg.mode === 'mainnet-startos') {
      const BOX_LINK = 'https://recent-cleat.local:49720/';
      eq(await visible(page, '#conn-offered'), false, 'onboarding startos: the offered address belongs to the Connection page, not to setup');
      eq(await text(page, '#connect-status-title'), 'Connect to Bitcoin', 'onboarding startos: the strip names the step, not a verdict');
      eq(await text(page, '#connect-status-detail'), 'Step 1 of 2 · where balances are read and how signed transactions reach the network.', 'onboarding startos: step line');
      eq(await visible(page, '#connect-head-startos'), true, 'onboarding startos: StartOS badge shown');
      eq(await text(page, '#conn-read-found .nd-name'), 'StartOS', 'onboarding startos: found row name');
      eq(await text(page, '#conn-read-found .nd-url'), 'tcp://10.0.3.1:50001', 'onboarding startos: found row address');
      eq(await text(page, '#conn-read-found .nd-note'), 'electrs/0.12.1', 'onboarding startos: found row banner');
      eq(await text(page, '#conn-read-found .nd-tag'), 'your node · in use', 'onboarding startos: found row tag');
      eq(await visible(page, '#wz-node-url'), false, 'onboarding startos: read controls wait behind Use a different server');
      eq(await text(page, '#send-pool-say'), "Separate Tor circuits per send, each to a public server. Your node's IP is not involved.", 'onboarding startos: Public Tor servers words');
      eq(await text(page, '#wz-send-same-note'), "Transactions leave from your node's IP, and peers can group them by origin, unless Bitcoin Core private broadcast is on (Core 31.1 or later).", 'onboarding startos: My own node words');
      eq(await sendRadio('Public Tor servers').isChecked(), false, 'onboarding startos: Public Tor servers not pre-selected');
      eq(await sendRadio('My own node').isChecked(), false, 'onboarding startos: My own node not pre-selected');
      const pbTick = page.getByRole('checkbox', { name: 'My node sends privately (Bitcoin Core private broadcast)', exact: true });
      eq(await pbTick.isDisabled(), true, 'onboarding startos: the private-broadcast tick is disabled until its box is selected');
      eq(await count(page, '#conn-detect-btn'), 1, 'onboarding startos: only one #conn-detect-btn exists');
      // On a new vault the bundled servers are the draft before anything is picked; that is not a choice.
      await page.waitForFunction(() => document.getElementById('pool-selection-count').textContent === '3 servers chosen', null, { timeout: 5000 });
      eq(await page.locator('#ob-next-btn').isDisabled(), true, 'onboarding startos: the bundled draft does not enable the button');
      // Both themes at 1440, 768 and 390 px: no overflow, the two boxes side by side on a desktop and stacked on a phone, touch heights.
      for (const [label, w, h] of [['desktop', 1440, 1000], ['tablet', 768, 1024], ['phone', 390, 844]]) {
        await page.setViewportSize({ width: w, height: h });
        const r1 = await page.evaluate(() => {
          const rect = id => { const r = document.getElementById(id).getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right), h: Math.round(r.height) }; };
          const targets = [...document.querySelectorAll('#ob-step-1 button, #ob-step-1 .send-box > input[type=radio], #ob-step-1 #wz-pb-row label')]
            .filter(el => el.getClientRects().length).map(el => ({ t: (el.id || el.textContent.trim()).slice(0, 24), h: Math.round(el.getBoundingClientRect().height) }));
          return { overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, pool: rect('send-box-pool'), same: rect('send-box-same'), targets };
        });
        check(r1.overflow <= 1, `onboarding startos ${label}: zero horizontal overflow (${r1.overflow}px)`);
        if (w === 1440) check(r1.pool.top === r1.same.top && r1.same.left >= r1.pool.right && r1.pool.h === r1.same.h, `onboarding startos ${label}: the two send boxes sit side by side, equal height (${JSON.stringify([r1.pool, r1.same])})`);
        if (w === 390) check(r1.same.top >= r1.pool.bottom && r1.same.left === r1.pool.left, `onboarding startos ${label}: the two send boxes stack (${JSON.stringify([r1.pool, r1.same])})`);
        if (w < 1024) check(r1.targets.length >= 6 && r1.targets.every(t => t.h >= 44), `onboarding startos ${label}: every control in step 1 is at least 44px tall (${JSON.stringify(r1.targets.filter(t => t.h < 44))})`);
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      // My own node with the tick, then the one button. A click on the still-disabled tick's words selects its box.
      const tickBox = await page.locator('#wz-pb-row label').boundingBox();
      await page.mouse.click(tickBox.x + tickBox.width / 2, tickBox.y + tickBox.height / 2);
      eq(await sendRadio('My own node').isChecked(), true, 'onboarding startos: a click on the disabled tick selects My own node');
      eq(await pbTick.isChecked(), false, 'onboarding startos: that click does not tick it');
      eq(await pbTick.isDisabled(), false, 'onboarding startos: the tick is enabled once My own node is selected');
      await pbTick.check();
      eq(fx.calls.nodePosts.length, 0, 'onboarding startos: nothing is saved before the press');
      // The step's own button is the primary one before the save as well as after it.
      const quiet = id => page.locator(id).evaluate(el => el.classList.contains('ghost') || el.classList.contains('gh') || el.classList.contains('qt'));
      eq(await quiet('#ob-next-btn'), false, 'onboarding startos: Save & test is the primary button');
      await page.locator('#ob-next-btn').click();
      await nextIs('Continue →');
      eq(await quiet('#ob-next-btn'), false, 'onboarding startos: Continue is the primary button');
      eq(await quiet('#connect-retest'), true, 'onboarding startos: Test again stays a quiet button beside it');
      await buttonMargins(page, 'onboarding startos: the connection panel');
      eq(JSON.stringify(fx.calls.nodePosts), JSON.stringify([{ electrum_url: 'tcp://10.0.3.1:50001', tor_enabled: false, clearnet_ack: false, local: true, broadcast_electrum_urls: [], node_private_broadcast: true }]), 'onboarding startos: My own node with the tick posts private_broadcast true');
      eq(await text(page, '#connect-status-title'), 'Connection works', 'onboarding startos: verified after the press');
      // "Use a different server" opens the read controls.
      await page.getByRole('button', { name: 'Use a different server', exact: true }).click();
      eq(await visible(page, '#wz-node-url'), true, 'onboarding startos: Use a different server opens the read controls');
      eq(await visible(page, '#conn-read-found'), false, 'onboarding startos: the found row gives way to the controls');
      // Sidebar remains functional: user can visit Help & privacy and return cleanly to onboarding.
      await page.locator('#nav button.nv[data-s="help"]').click();
      await page.waitForSelector('#s-help:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#onboarding-return-banner'), true, 'onboarding: Return to setup banner shown when visiting Help');
      await buttonMargins(page, 'onboarding: Help with the return banner');
      await page.locator('#onboarding-return-btn').click();
      await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#onboarding-return-banner'), false, 'onboarding: Return to setup banner hidden on onboarding screen');
      // Run Detect my node in Step 1 so the detected Mempool candidate carries forward into Step 2.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] .nd-row[data-detect-kind="explorer"]', { timeout: 5000 });
      eq(await visible(page, '#conn-detect-again'), true, 'onboarding startos: Check again visible in readout');
      eq(fx.calls.detectPosts.length, 1, 'onboarding startos: Detect my node called once on click');
      if (cfg.checkResponsive) {
        for (const [label, w, h] of [['tablet-step1-done', 768, 1024], ['phone-step1-done', 390, 844]]) {
          await page.setViewportSize({ width: w, height: h });
          const r2 = await page.evaluate(() => {
            const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
            const btns = [...document.querySelectorAll('#conn-detect button')].filter(el => el.getClientRects().length).map(el => ({ t: el.textContent.trim(), h: Math.round(el.getBoundingClientRect().height) }));
            return { overflow, btns };
          });
          check(r2.overflow <= 1, `onboarding ${label}: zero horizontal overflow (${r2.overflow}px)`);
          check(r2.btns.length > 0 && r2.btns.every(b => b.h >= 44), `onboarding ${label}: all readout buttons >=44px (${JSON.stringify(r2.btns)})`);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 });
      // Step 2: equal-height c6 + c6 Explorer & Dollar values cards.
      eq(await visible(page, '#ob-explorer-card'), true, 'onboarding mainnet step 2: Explorer card visible');
      eq(await visible(page, '#ob-price-card'), true, 'onboarding mainnet step 2: Dollar values card visible');
      eq(await visible(page, '#ob-price-nonmainnet'), false, 'onboarding mainnet step 2: non-mainnet note hidden');
      const grid = await page.evaluate(() => {
        const a = document.getElementById('ob-explorer-card')?.getBoundingClientRect();
        const b = document.getElementById('ob-price-card')?.getBoundingClientRect();
        return a && b ? { topDiff: Math.abs(a.top - b.top), hDiff: Math.abs(a.height - b.height), sideBySide: a.right <= b.left + 2 } : null;
      });
      check(grid && grid.sideBySide && grid.topDiff <= 2 && grid.hDiff <= 2, `onboarding mainnet step 2: equal-height c6+c6 cards (${JSON.stringify(grid)})`);
      // first-box-run follow-ups 05: step 2 names no bridge address and no place this box does not have.
      eq(await text(page, '#ob-explorer-startos-note'), 'StartOS note: links open in your browser, so they need an address it can reach: the .local or .onion address StartOS gives Mempool, or its LAN IP.', 'onboarding startos step 2: the note says which address links need');
      eq(await page.locator('#ob-explorer-base').getAttribute('placeholder'), 'https://192.168.1.10:4080/', 'onboarding startos step 2: explorer example');
      eq(await page.locator('#ob-price-custom').getAttribute('placeholder'), 'http://192.168.1.10:4080/', 'onboarding startos step 2: dollar-values example');
      eq(/10\.0\.3\.1|startos\.internal|umbrel/i.test(await page.locator('#ob-step-2').evaluate(el => el.outerHTML)), false, 'onboarding startos step 2: no bridge address and no Umbrel anywhere');
      eq(await page.locator('#ob-explorer-base').inputValue(), BOX_LINK, 'onboarding startos step 2: the found Mempool is pre-filled');
      // Detected Mempool candidate from Step 1 appears as one-click fill chip.
      eq(await visible(page, '#ob-mempool-chips [data-ob-fill-explorer]'), true, 'onboarding mainnet step 2: detected Mempool suggestion chip shown');
      // Reject public explorer URL via server POST /api/settings/explorer BEFORE completing onboarding.
      await page.locator('#ob-explorer-base').fill('https://mempool.space/');
      await page.locator('#ob-finish-btn').click();
      await page.waitForFunction(() => /not your own explorer/i.test(document.getElementById('ob-explorer-msg')?.textContent || ''), null, { timeout: 5000 });
      check(/not your own explorer|private IP/i.test(await text(page, '#ob-explorer-msg')), 'onboarding mainnet step 2: server rejects public explorer URL');
      eq(await visible(page, '#s-onboarding'), true, 'onboarding mainnet step 2: server rejection keeps user on Step 2');
      eq(fx.calls.onboardingPosts.length, 0, 'onboarding mainnet step 2: failed explorer save does not complete onboarding');
      // Click detected Mempool chip to fill Explorer URL (verify chip styling kept).
      const chipStyle = await page.locator('#ob-mempool-chips [data-ob-fill-explorer]').first().evaluate(el => {
        const cs = getComputedStyle(el);
        return { minW: parseFloat(cs.minWidth), minH: parseFloat(cs.minHeight), borderW: parseFloat(cs.borderTopWidth) };
      });
      check(chipStyle.minW >= 92 && chipStyle.minH >= 32 && chipStyle.borderW >= 1, `onboarding mainnet step 2: mempool chip retains styled dimensions (${JSON.stringify(chipStyle)})`);
      await page.locator('#ob-mempool-chips [data-ob-fill-explorer]').first().click();
      eq(await page.locator('#ob-explorer-base').inputValue(), BOX_LINK, 'onboarding mainnet step 2: Mempool chip fills Explorer URL');
      // Dollar values radio cards: the found Mempool pre-selects My own mempool instance.
      eq(await page.locator('input[name="ob-price-mode"]:checked').inputValue(), 'mempool', 'onboarding mainnet step 2: Dollar values offers the found Mempool');
      eq(await visible(page, '#ob-price-mempool-row'), true, 'onboarding mainnet step 2: My own mempool URL input visible');
      eq(await page.locator('#ob-price-custom').inputValue(), 'startos-mempool', 'onboarding mainnet step 2: My own mempool names the StartOS Mempool');
      // M12: failing "Detect local mempool" in Step 2 keeps the earlier mempool chip visible while Step 1's readout enters error state.
      if (cfg.step2DetectFail) {
        cfg.step2DetectFail.on = true;
        await page.locator('#ob-detect-mempool-btn').click();
        await page.waitForFunction(() => /Could not detect local mempool/i.test(document.getElementById('ob-detect-mempool-status')?.textContent || ''), null, { timeout: 5000 });
        eq(fx.calls.detectPosts.length, 2, 'onboarding step 2 detect failure: Detect local mempool posts POST /api/chain/detect');
        eq(await visible(page, '#ob-mempool-chips [data-ob-fill-explorer="https://recent-cleat.local:49720/"]'), true, 'onboarding step 2 detect failure: earlier mempool chip stays visible');
      }
      // Back returns cleanly to Step 1, and Continue returns to Step 2 with draft preserved.
      await page.locator('#ob-back-btn').click();
      await page.waitForSelector('#ob-step-1:not(.hidden)', { timeout: 5000 });
      if (cfg.step2DetectFail) {
        eq(await visible(page, '#conn-detect'), true, 'onboarding step 2 detect failure: step 1 readout visible in error state');
        eq(await page.getAttribute('#conn-detect', 'data-state'), 'error', 'onboarding step 2 detect failure: step 1 readout has data-state="error"');
        eq(await text(page, '#conn-detect .nd-say'), 'Could not check. Longship did not answer the request.', 'onboarding step 2 detect failure: step 1 readout shows fixed error text');
        eq(await visible(page, '#conn-detect-again'), true, 'onboarding step 2 detect failure: step 1 readout shows Try again button');
        eq(await text(page, '#conn-detect-again'), 'Try again', 'onboarding step 2 detect failure: step 1 error button reads Try again');
        eq(await count(page, '#conn-detect .nd-row'), 0, 'onboarding step 2 detect failure: step 1 readout does not show earlier report rows');
        cfg.step2DetectFail.on = false;
      }
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 });
      eq(await page.locator('#ob-explorer-base').inputValue(), BOX_LINK, 'onboarding mainnet step 2: draft preserved across Back/Continue');
      if (cfg.step2DetectFail) {
        eq(await visible(page, '#ob-mempool-chips [data-ob-fill-explorer="https://recent-cleat.local:49720/"]'), true, 'onboarding step 2 detect failure: earlier mempool chip still visible after returning from Step 1');
      }
      // Check phone & tablet responsive tap targets and phone #tab-move onboarding gate before completing.
      if (cfg.checkResponsive) {
        for (const [label, w, h] of [['tablet', 768, 1024], ['phone', 390, 844]]) {
          await page.setViewportSize({ width: w, height: h });
          const resp = await page.evaluate(() => {
            const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
            const targets = [...document.querySelectorAll('#s-onboarding button, #s-onboarding input.in, #s-onboarding select.in')]
              .filter(el => el.getClientRects().length)
              .map(el => ({ id: el.id || el.textContent.trim(), h: Math.round(el.getBoundingClientRect().height) }));
            return { overflow, targets };
          });
          check(resp.overflow <= 1, `onboarding ${label} (${w}px): zero horizontal overflow (${resp.overflow}px)`);
          check(resp.targets.every(t => t.h >= 44), `onboarding ${label} (${w}px): all interactive targets >=44px (${JSON.stringify(resp.targets.filter(t => t.h < 44))})`);
          if (label === 'phone') {
            eq(await visible(page, '#tab-move'), true, 'onboarding phone (390px): #tab-move visible in bottom bar');
            eq(await page.locator('#tab-move').isDisabled(), true, 'onboarding phone (390px): #tab-move disabled during onboarding');
            eq(await page.getAttribute('#tab-move', 'aria-disabled'), 'true', 'onboarding phone (390px): #tab-move sets aria-disabled="true"');
            // Visiting Overview on phone keeps #tab-move gated and blocks continueMigration() from bypassing onboarding.
            await page.locator('#tab-overview').click();
            await page.waitForSelector('#s-dash:not(.hidden)', { timeout: 5000 });
            await page.waitForSelector('#dash-todo button', { timeout: 5000 });
            eq(await page.locator('#tab-move').isDisabled(), true, 'onboarding phone (390px): #tab-move stays disabled off-screen');
            eq(await visible(page, '#onboarding-return-banner'), true, 'onboarding phone (390px): return banner visible on Overview');
            await page.locator('#dash-todo button').first().click();
            await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
            eq(await visible(page, '#s-wizard'), false, 'onboarding phone (390px): continueMigration() redirects to onboarding, never bypasses to wizard');
            eq(await visible(page, '#ob-step-2'), true, 'onboarding phone (390px): returns cleanly to onboarding Step 2');
          }
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // Save & continue to Wallets → saves Explorer & Price, completes onboarding, lands on pure Wallets.
      await page.locator('#ob-finish-btn').click();
      await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
      eq(fx.calls.explorerPosts.length, 2, 'onboarding save: POST /api/settings/explorer called for rejected then valid URL');
      eq(fx.calls.explorerPosts[0].explorer_base, 'https://mempool.space/', 'onboarding save: rejected public URL reached server validation');
      eq(fx.calls.explorerPosts[1].explorer_base, BOX_LINK, 'onboarding save: valid explorer URL persisted');
      eq(fx.calls.pricePosts.length, 1, 'onboarding save: POST /api/settings/price called');
      eq(fx.calls.pricePosts[0].mode, 'fetch', 'onboarding save: mempool price mode posts mode=fetch');
      eq(fx.calls.pricePosts[0].source, 'startos-mempool', 'onboarding save: mempool price source persisted');
      eq(fx.calls.onboardingPosts.length, 1, 'onboarding save: POST /api/settings/onboarding called');
      eq(await visible(page, '#wz-step-1'), true, 'onboarding save: lands on pure Wallets');
      eq(await page.locator('#tab-move').isDisabled(), false, 'onboarding save: #tab-move unlocked after onboarding completes');
      eq(await page.getAttribute('#tab-move', 'aria-disabled'), null, 'onboarding save: #tab-move clears aria-disabled');
      return;
    }

    if (cfg.mode === 'signet') {
      eq(await text(page, '#conn-read-found .nd-name'), 'Your node', 'onboarding signet: the answering own node is one row');
      await sendRadio('My own node').check();
      await page.locator('#ob-next-btn').click();
      await nextIs('Continue →');
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#ob-explorer-card'), true, 'onboarding signet step 2: Explorer card visible');
      eq(await visible(page, '#ob-price-card'), false, 'onboarding signet step 2: Mainnet Dollar values card hidden');
      eq(await visible(page, '#ob-price-nonmainnet'), true, 'onboarding signet step 2: mainnet-only Dollar values note visible');
      check(/mainnet-only/i.test(await text(page, '#ob-price-testnet-note')), 'onboarding signet step 2: note states Dollar values are mainnet-only');
      // Quick Detect local mempool button calls POST /api/chain/detect and surfaces chip.
      await page.locator('#ob-detect-mempool-btn').click();
      await page.waitForSelector('#ob-mempool-chips [data-ob-fill-explorer]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 1, 'onboarding signet step 2: Detect local mempool calls POST /api/chain/detect');
      await page.locator('#ob-mempool-chips [data-ob-fill-explorer]').first().click();
      await page.locator('#ob-finish-btn').click();
      await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 5000 });
      eq(JSON.stringify(fx.calls.explorerPosts), JSON.stringify([{ explorer_base: 'http://umbrel.local:3006' }]), 'onboarding signet save: saves Explorer URL');
      eq(fx.calls.pricePosts.length, 0, 'onboarding signet save: does not post price on Signet');
      eq(fx.calls.onboardingPosts.length, 1, 'onboarding signet save: completes onboarding');
      eq(await visible(page, '#wz-step-1'), true, 'onboarding signet save: lands on pure Wallets');
    }
  },
  async connection(page, fx, ctx) {
    await page.locator('#nav button.nv[data-s="connection"]').click();
    await page.waitForSelector('#s-connection:not(.hidden)', { timeout: 5000 });
    await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state !== 'testing', null, { timeout: 5000 });
    const e = fx.expect.connect, mark = ctx.mark;
    eq(await visible(page, '#s-connection'), true, 'connection: #s-connection visible');
    eq(await visible(page, '#conn-panel'), true, 'connection: reusable connection panel mounted');
    eq(await visible(page, '#conn-editor'), true, 'connection: Read/Send editor directly visible without extra Edit toggle');
    eq(await page.getByRole('button', { name: 'Edit connection' }).count(), 0, 'connection: no Edit connection fold');
    // first-box-run 08: the send route is the same two radio boxes as in vault setup.
    eq(await count(page, '#s-connection .send-box > input[type=radio][name="wz-send"]'), 2, 'connection: the send route is two radio boxes');
    eq(await page.getByRole('radio', { name: 'Public Tor servers', exact: true }).count(), 1, 'connection: the first box is Public Tor servers');
    // Where the saved connection could not be read the form is empty and no route is assumed.
    if (ctx.job.id === 'route-failures:/api/chain/status') eq(await page.locator('#s-connection input[name="wz-send"]:checked').count(), 0, 'connection: no send route is assumed when the saved connection could not be read');
    else eq(await page.locator('#s-connection input[name="wz-send"]:checked').count(), 1, 'connection: a finished vault shows its saved send route selected');
    check(!/Same server|Tor server pool/.test(await text(page, '#conn-editor')), 'connection: the old Same server | Tor server pool segment is gone');
    eq(await visible(page, '#conn-detect'), true, 'connection: detect readout visible');
    eq(await page.getAttribute('#conn-detect', 'data-state'), 'idle', 'connection: detect readout starts idle');
    eq(await page.getAttribute('#conn-detect', 'aria-label'), 'Detect my node', 'connection: detect readout labelled Detect my node');
    eq(await visible(page, '#conn-detect #conn-detect-btn'), true, 'connection: Detect my node button sits in idle readout');
    eq(await count(page, '#conn-detect-btn'), 1, 'connection: only one #conn-detect-btn exists');
    eq(await count(page, '#page-actions #connect-retest'), 1, 'connection: live Test again action sits in .ph header actions');
    eq(fx.calls.detectPosts.length, 0, 'connection: POST /api/chain/detect is never called automatically');
    if (mark) {
      check(new RegExp(mark[1]).test(await text(page, mark[0])), `connection: expected ${mark[1]} in ${mark[0]}`);
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'bad', 'connection: failed status read is bad');
    } else {
      eq(await page.getAttribute('#connect-apply', 'data-state'), e.state, 'connection: live status matches fixture');
      check((await page.getAttribute('#tor-badge', 'class')).split(/\s+/).includes(e.badge), `connection: header badge class includes ${e.badge}`);
      check((await text(page, '#wz-node-current')).length > 10, 'connection: diagnostics details rendered');
    }
    if (ctx.job.checkConnectionDetect) {
      // first-box-run 10: the badge follows the server's `startos`, not the look of the address.
      eq(await visible(page, '#connect-head-startos'), false, 'connection detect: no StartOS badge for a 10.0.3.1 node when the server does not say startos');
      // Idle sentence (with StartOS), status region role, and idle height <= 56 px at 1440 px.
      eq(await page.getAttribute('#conn-detect .nd-say', 'role'), 'status', 'connection detect: head sentence is a status region');
      eq(await text(page, '#conn-detect .nd-say'), 'Running your own node? Longship can check this machine and umbrel.local for it. Private addresses only, and no wallet data is sent.', 'connection detect: idle sentence exact (not on StartOS)');
      const idleH = await page.locator('#conn-detect').evaluate(el => Math.round(el.getBoundingClientRect().height));
      check(idleH <= 56, `connection detect: idle readout height <= 56px at 1440px (got ${idleH}px)`);
      const savedUrlBefore = await page.locator('#wz-node-url').inputValue();
      // Clicking Detect my node calls POST /api/chain/detect once and renders the 3-result readout.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 1, 'connection detect: POST /api/chain/detect called once on click');
      eq(fx.calls.nodePosts.length, 0, 'connection detect: detection never silently saves node settings');
      eq(await page.locator('#wz-node-url').inputValue(), savedUrlBefore, 'connection detect: saved read URL not overwritten by detection');
      eq(await count(page, '#conn-detect-btn'), 0, 'connection detect: idle trigger removed after check');
      eq(await text(page, '#conn-detect-again'), 'Check again', 'connection detect: Check again button rendered');
      eq(await text(page, '#conn-detect .nd-say'), '2 nodes answered', 'connection detect: 2-node summary');
      check(/^checked \d{1,2}:\d{2}/.test(await text(page, '#conn-detect .nd-meta')), 'connection detect: checked HH:MM timestamp shown');
      eq(await count(page, '#conn-detect .nd-row'), 3, 'connection detect: 3 answering rows rendered');
      // Row 1 (saved StartOS node): reads "in use" with no button.
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] .nd-name'), 'StartOS', 'connection detect: StartOS row name');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] .nd-note'), 'electrs 0.10.5', 'connection detect: StartOS row note');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] .nd-tag'), 'in use', 'connection detect: saved server reads in use');
      eq(await count(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] button'), 0, 'connection detect: saved server row has no button');
      // Row 2 (Umbrel): offers "Use for reads" with accessible name naming server.
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-name'), 'Umbrel', 'connection detect: Umbrel row name');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-note'), 'electrs 0.10.5 · umbrel.local', 'connection detect: Umbrel row note');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]'), 'Use for reads', 'connection detect: Umbrel button text');
      eq(await page.getAttribute('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]', 'aria-label'), 'Use for reads: Umbrel', 'connection detect: Umbrel accessible name');
      // Row 3 (Umbrel mempool): separated by hairline (.sep), offers "Use for links" with accessible name.
      eq(await page.locator('#conn-detect .nd-row[data-detect-kind="explorer"]').evaluate(el => el.classList.contains('sep')), true, 'connection detect: first explorer row sits under hairline');
      eq(await text(page, '#conn-detect .nd-row[data-detect-kind="explorer"] .nd-name'), 'Umbrel mempool', 'connection detect: explorer row name');
      eq(await text(page, '#conn-detect .nd-row[data-detect-kind="explorer"] .nd-note'), 'block 890,000', 'connection detect: explorer row note');
      eq(await text(page, '#conn-detect .nd-row[data-detect-kind="explorer"] [data-detect-apply="explorer"]'), 'Use for links', 'connection detect: explorer button text');
      eq(await page.getAttribute('#conn-detect .nd-row[data-detect-kind="explorer"] [data-detect-apply="explorer"]', 'aria-label'), 'Use for links: Umbrel mempool', 'connection detect: explorer accessible name');
      // Places that did not answer on one mono line.
      eq(await text(page, '#conn-detect details summary'), '3 other places did not answer', 'connection detect: the places that did not answer are one folded line');
      eq(await visible(page, '#conn-detect .nd-also'), false, 'connection detect: their addresses are folded away');
      eq(await page.locator('#conn-detect .nd-also').evaluate(el => el.textContent.trim()), '127.0.0.1:60601 · 127.0.0.1:3006 · 127.0.0.1:4080', 'connection detect: missed places literal');
      eq(await count(page, '#conn-detect .nd-foot'), 0, 'connection detect: no empty footer when nodes answered');
      // 3-result readout height <= 230 px at 1440 px.
      const doneH = await page.locator('#conn-detect').evaluate(el => Math.round(el.getBoundingClientRect().height));
      check(doneH <= 230, `connection detect: 3-result readout height <= 230px at 1440px (got ${doneH}px)`);
      // Unsaved changes (M2): edit the pool first, then click "Use for reads" -> joins draft, no /api/chain/node, Discard restores saved address and pool.
      await page.locator('#pool-editor > summary').click();
      const savedPoolBefore = await page.locator('#wz-pool').inputValue();
      await page.locator('#wz-pool').fill('tcp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50002');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'draft', 'connection detect (dirty): editing pool marks draft');
      await page.evaluate(() => document.getElementById('toasts').replaceChildren());
      await page.locator('#conn-detect [data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      eq(fx.calls.nodePosts.length, 0, 'connection detect (dirty): Use for reads sends no POST /api/chain/node');
      eq(await page.locator('#wz-node-url').inputValue(), 'tcp://192.168.1.50:50001', 'connection detect (dirty): Use for reads fills row URL into draft');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag'), 'in draft', 'connection detect (dirty): chosen row reads in draft');
      eq(await visible(page, '#connect-head-startos'), false, 'connection detect (dirty): still no StartOS badge in draft state');
      eq(await count(page, '#toasts > *'), 0, 'connection detect (dirty): no success toast');
      await page.locator('#connect-discard').click();
      eq(await page.locator('#wz-node-url').inputValue(), savedUrlBefore, 'connection detect (dirty): Discard restores saved read URL');
      eq(await page.locator('#wz-pool').inputValue(), savedPoolBefore, 'connection detect (dirty): Discard restores saved pool');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]'), 'Use for reads', 'connection detect (dirty): Discard restores Use for reads button');
      // Saved Send is the Tor pool and nothing is unsaved: "Use for reads" saves and tests at once, naming the saved pool in order, with no success toast.
      await page.evaluate(() => document.getElementById('toasts').replaceChildren());
      await page.locator('#conn-detect [data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForFunction(() => document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag')?.textContent.trim() === 'in use', null, { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 1, 'connection detect: Use for reads posts once to /api/chain/node');
      eq(JSON.stringify(fx.calls.nodePosts[0]), JSON.stringify({
        electrum_url: 'tcp://192.168.1.50:50001',
        tor_enabled: false,
        clearnet_ack: false,
        local: true,
        broadcast_electrum_urls: [
          'tcp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50002',
          'tcp://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:50002',
          'tcp://cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion:50002',
        ],
        node_private_broadcast: false,
      }), 'connection detect: POST /api/chain/node sends exact row URL, flags, and saved pool in order');
      eq(await page.locator('#wz-node-url').inputValue(), 'tcp://192.168.1.50:50001', 'connection detect: form read URL updated to saved row');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag'), 'in use', 'connection detect: clicked row ends as in use');
      eq(await count(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] button'), 0, 'connection detect: in-use row has no button');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] [data-detect-apply="electrum"]'), 'Use for reads', 'connection detect: previously in-use row now offers Use for reads');
      check((await text(page, '#connect-status-title')) !== 'Unsaved changes', 'connection detect: strip does not read Unsaved changes');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'ok', 'connection detect: strip settles to ok');
      eq(await count(page, '#toasts > *'), 0, 'connection detect: Use for reads shows no success toast');
      // "Use for links" posts once to /api/settings/explorer, row reads "in use for links", no success toast.
      await page.evaluate(() => document.getElementById('toasts').replaceChildren());
      await page.locator('#conn-detect [data-detect-apply="explorer"]').click();
      await page.waitForSelector('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag', { timeout: 5000 });
      eq(fx.calls.explorerPosts.length, 1, 'connection detect: Use for links posts once to /api/settings/explorer');
      eq(fx.calls.explorerPosts[0].explorer_base, 'http://umbrel.local:3006', 'connection detect: Use for links sends row URL');
      eq(await text(page, '#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag'), 'in use for links', 'connection detect: explorer row reads in use for links');
      eq(await count(page, '#conn-detect .nd-row[data-detect-kind="explorer"] button'), 0, 'connection detect: saved explorer row has no button');
      eq(await count(page, '#toasts > *'), 0, 'connection detect: Use for links shows no success toast');
    }
    if (ctx.job.checkDetectStates) {
      // Covers the remaining readout states & summaries: non-StartOS idle/busy, error + Try again, only-in-use summary, none-answered hollow rows + foot.
      eq(await visible(page, '#connect-head-startos'), false, 'detect states: StartOS badge hidden when not on StartOS local node');
      eq(await text(page, '#conn-detect .nd-say'), 'Running your own node? Longship can check this machine and umbrel.local for it. Private addresses only, and no wallet data is sent.', 'detect states: non-StartOS idle sentence exact');
      // 1. Error state: fixed words (never raw server error) + Try again button.
      ctx.job.detectPhase.current = 'error';
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="error"]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 1, 'detect states: error click calls POST /api/chain/detect once');
      eq(await text(page, '#conn-detect .nd-say'), 'Could not check. Longship did not answer the request.', 'detect states: error state has fixed words');
      eq(await text(page, '#conn-detect-again'), 'Try again', 'detect states: error state offers Try again');
      // 2. Try again -> No node answered: hollow rows, last line, no "no answer from" line.
      ctx.job.detectPhase.current = 'none';
      await page.locator('#conn-detect-again').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 2, 'detect states: Try again calls POST /api/chain/detect again');
      eq(await text(page, '#conn-detect .nd-say'), 'No node answered', 'detect states: none-answered summary');
      eq(await count(page, '#conn-detect .nd-row.miss'), 2, 'detect states: 2 hollow rows for tried electrum places');
      eq(await text(page, '#conn-detect .nd-row.miss:nth-child(1) .nd-name'), 'This machine', 'detect states: first hollow row name');
      eq(await text(page, '#conn-detect .nd-row.miss:nth-child(1) .nd-url'), 'tcp://127.0.0.1:60601', 'detect states: first hollow row url');
      eq(await text(page, '#conn-detect .nd-row.miss:nth-child(1) .nd-note'), 'no answer', 'detect states: first hollow row note');
      eq(await text(page, '#conn-detect .nd-row.miss:nth-child(2) .nd-name'), 'Umbrel', 'detect states: second hollow row name');
      eq(await text(page, '#conn-detect .nd-row.miss:nth-child(2) .nd-url'), 'tcp://umbrel.local:50001', 'detect states: second hollow row url');
      eq(await count(page, '#conn-detect .nd-row.miss button'), 0, 'detect states: hollow rows have no buttons');
      eq(await count(page, '#conn-detect .nd-also'), 0, 'detect states: no .nd-also line when nothing answered');
      eq(await text(page, '#conn-detect .nd-foot'), 'Running one somewhere else? Type its private address under Read server address, for example tcp://192.168.1.50:50001.', 'detect states: empty footer exact');
    }
    if (ctx.job.checkDetectSaving) {
      // Hold back the loud connection test (/api/chain/status?pool=true) to observe the saving state.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      ctx.job.holdStatus.on = true;
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForSelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag.wait', { timeout: 5000 });
      const during = await page.evaluate(() => {
        const stone = getComputedStyle(document.documentElement).getPropertyValue('--stone').trim();
        const probe = document.createElement('span');
        probe.style.color = stone;
        document.body.appendChild(probe);
        const stoneRgb = getComputedStyle(probe).color;
        probe.remove();
        const savingTag = document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag');
        const prevTag = document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] .nd-tag');
        const btns = [...document.querySelectorAll('#conn-detect button')].map(b => ({ id: b.id || b.dataset.url || b.textContent.trim(), disabled: b.disabled }));
        return {
          savingText: savingTag?.textContent.trim() || '',
          savingHasWait: !!savingTag?.querySelector('.ls-wait'),
          prevText: prevTag?.textContent.trim() || '',
          prevColor: prevTag ? getComputedStyle(prevTag).color : '',
          stoneRgb,
          btns,
        };
      });
      eq(during.savingText, 'saving and testing', 'detect saving: clicked row reads saving and testing');
      eq(during.savingHasWait, true, 'detect saving: clicked row shows wait line');
      eq(during.prevText, 'in use', 'detect saving: previously in-use row keeps in use tag');
      eq(during.prevColor, during.stoneRgb, 'detect saving: previously in-use tag is in --stone');
      check(during.btns.length >= 3 && during.btns.every(b => b.disabled), `detect saving: every other button in readout is disabled (${JSON.stringify(during.btns)})`);
      // Wait for the held loud test to finish: clicked row becomes "in use", previous row offers "Use for reads", buttons re-enable.
      await page.waitForFunction(() => document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag')?.textContent.trim() === 'in use', null, { timeout: 5000 });
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] [data-detect-apply="electrum"]'), 'Use for reads', 'detect saving: previous row offers Use for reads after test finishes');
      const allEnabled = await page.evaluate(() => [...document.querySelectorAll('#conn-detect button')].every(b => !b.disabled));
      eq(allEnabled, true, 'detect saving: readout buttons enabled again after test finishes');
      // Even when the post-save connection test reports the saved node down, the row still ends as "in use".
      ctx.job.holdStatus.on = false;
      const ch = fx.routes['/api/chain/status']();
      ch.electrum = { ok: false, detail: 'refused by test' };
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://127.0.0.1:60601"] [data-detect-apply="electrum"]').click();
      await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'bad', null, { timeout: 5000 });
      await page.waitForFunction(() => document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://127.0.0.1:60601"] .nd-tag')?.textContent.trim() === 'in use', null, { timeout: 5000 });
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://127.0.0.1:60601"] .nd-tag'), 'in use', 'detect saving: row ends as in use even when connection test fails');
      eq(await text(page, '#connect-status-title'), 'Connection is not working', 'detect saving: strip reports failed connection test');
    }
    if (ctx.job.checkDetectSameServer) {
      // Saved Send is "Same server" (Regtest fixture): Use for reads goes to draft, sends no POST /api/chain/node.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForSelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag', { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 0, 'detect same-server: Use for reads sends no POST /api/chain/node');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag'), 'in draft', 'detect same-server: row reads in draft');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'draft', 'detect same-server: strip reads draft');
      eq(await page.locator('#wz-node-url').inputValue(), 'tcp://192.168.1.50:50001', 'detect same-server: read URL filled into draft');
    }
    if (ctx.job.checkDetectStalePage) {
      // Page loaded with Tor pool saved, then saved connection flips to "Same server" on server without the page reading it.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
      const ch = fx.routes['/api/chain/status']();
      ch.broadcast.split = false;
      ch.broadcast.pool = [];
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForSelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag', { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 0, 'detect stale-page: Use for reads reads live status and sends no POST /api/chain/node');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag'), 'in draft', 'detect stale-page: row reads in draft');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'draft', 'detect stale-page: strip reads draft');
      // Also verify a failed GET /api/chain/status?probe=false falls back to draft with no POST /api/chain/node.
      await page.locator('#connect-discard').click();
      fx.routes['/api/chain/status'] = () => ({ status: 503, body: { error: 'status unavailable' } });
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForSelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag', { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 0, 'detect stale-page (failed status read): sends no POST /api/chain/node');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag'), 'in draft', 'detect stale-page (failed status read): row reads in draft');
    }
    if (ctx.job.checkDetectSaveFailure) {
      // POST /api/chain/node returns an error: row reverts to "Use for reads", form unchanged, error toast shown.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
      await page.evaluate(() => document.getElementById('toasts').replaceChildren());
      await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').click();
      await page.waitForSelector('#toasts .toast.err', { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 1, 'detect save-failure: attempted POST /api/chain/node once');
      eq(await text(page, '#toasts .toast.err span'), 'Could not save the connection: node rejected by test', 'detect save-failure: error toast text exact');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]'), 'Use for reads', 'detect save-failure: row offers Use for reads again');
      eq(await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] [data-detect-apply="electrum"]').isDisabled(), false, 'detect save-failure: Use for reads button is enabled');
      eq(await text(page, '#conn-detect .nd-row[data-detect-url="tcp://10.0.3.1:50001"] .nd-tag'), 'in use', 'detect save-failure: saved row stays in use');
      eq(await page.locator('#wz-node-url').inputValue(), 'tcp://10.0.3.1:50001', 'detect save-failure: form read URL unchanged');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'ok', 'detect save-failure: strip stays ok (no draft)');
    }
    if (ctx.job.checkOfferedNode) {
      // first-box-run follow-ups 08: the box's node has a new port. One line and one button, inside the
      // page at every width; the button is the primary one only while the saved address fails.
      const { down } = ctx.job.checkOfferedNode, where = `offered node (${down ? 'saved address down' : 'saved address answers'})`;
      eq(await visible(page, '#conn-offered'), true, `${where}: the line is shown`);
      eq(await text(page, '#conn-offered p'), 'This box now offers its node at tcp://10.0.3.1:50011. This vault still reads from tcp://10.0.3.1:50001.', `${where}: words`);
      eq(await count(page, '#conn-offered button'), 1, `${where}: one button`);
      const filled = sel => page.locator(sel).evaluate(el => getComputedStyle(el).backgroundColor !== 'rgba(0, 0, 0, 0)');
      await page.waitForFunction(d => (getComputedStyle(document.querySelector('#conn-offered button')).backgroundColor !== 'rgba(0, 0, 0, 0)') === d, down, { timeout: 2000 }).catch(() => {});
      eq(await filled('#conn-offered button'), down, `${where}: the offer is the primary button only when the saved address fails`);
      // The two looks fade into each other, so wait for the one it settles on.
      await page.waitForFunction(() => getComputedStyle(document.getElementById('connect-retest')).backgroundColor === 'rgba(0, 0, 0, 0)', null, { timeout: 2000 }).catch(() => {});
      eq(await filled('#connect-retest'), false, `${where}: Test again is the quiet one beside it`);
      for (const width of [390, 768, 1024, 1440]) {
        await page.setViewportSize({ width, height: 1000 });
        const m = await page.evaluate(() => {
          const box = document.getElementById('conn-offered').getBoundingClientRect();
          const inside = q => { const r = document.querySelector(q).getBoundingClientRect(); return r.width > 0 && r.left >= box.left - 1 && r.right <= box.right + 1; };
          return { say: inside('#conn-offered p'), btn: inside('#conn-offered button'), btnH: document.querySelector('#conn-offered button').getBoundingClientRect().height, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        check(m.say && m.btn && m.overflow <= 1 && (width > 390 || m.btnH >= 44), `${where}: at ${width} px the line and its button fit (${JSON.stringify(m)})`);
      }
      eq(fx.calls.nodePosts.length, 0, `${where}: nothing is saved before the press`);
      if (ctx.job.checkOfferedNode.refused) {
        await page.evaluate(() => document.getElementById('toasts').replaceChildren());
        await page.getByRole('button', { name: 'Use the new address', exact: true }).click();
        await page.waitForSelector('#toasts .toast.err', { timeout: 5000 });
        eq(await text(page, '#toasts .toast.err span'), 'Could not save the connection: node rejected by test', `${where}: a refused save is said`);
        eq(await visible(page, '#conn-offered'), true, `${where}: the offer stays after a refused save`);
        eq(await page.locator('#wz-node-url').inputValue(), 'tcp://10.0.3.1:50001', `${where}: the form keeps the saved address`);
      }
    } else eq(await visible(page, '#conn-offered'), false, 'connection: no offered-node line without an offer');
    if (ctx.job.checkStartosTorReads) {
      // The badge is about the box's own node: on StartOS with reads over Tor there is none.
      eq(await text(page, '#conn-detect .nd-say'), 'Running your own node? Longship can check this StartOS box for your node and Mempool. Private addresses only, and no wallet data is sent.', 'startos tor reads: the page knows it runs on StartOS');
      eq(await page.getByRole('radio', { name: /^Tor server/ }).first().isChecked(), true, 'startos tor reads: balances are read from a Tor server');
      eq(await visible(page, '#connect-head-startos'), false, 'startos tor reads: no StartOS local node badge');
    }
    if (ctx.job.checkDetectE) {
      // first-box-run 10 (board tab E): the readout on StartOS, the fold elsewhere, and the list
      // when nothing answered. Every check is collected, so one run names all that fail.
      const { kind, link } = ctx.job.checkDetectE, where = `detect ${kind}`, onStartos = kind.startsWith('startos');
      const fails = [];
      const seq = (a, b, what) => { if (JSON.stringify(a) !== JSON.stringify(b)) fails.push(`${where}: ${what}: got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`); };
      const rows = () => page.locator('#conn-detect .nd-row').evaluateAll(els => els.map(el => ['.nd-name', '.nd-url', '.nd-note', '.nd-act'].map(q => (el.querySelector(q)?.textContent || '').trim())));
      const said = async words => { const l = page.locator('#conn-detect').getByText(words, { exact: true }); return (await l.count()) === 1 && await l.isVisible(); };
      seq(await visible(page, '#connect-head-startos'), onStartos, 'the StartOS local node badge follows the server\'s startos');
      seq(await text(page, '#conn-detect .nd-say'), onStartos
        ? 'Running your own node? Longship can check this StartOS box for your node and Mempool. Private addresses only, and no wallet data is sent.'
        : 'Running your own node? Longship can check this machine and umbrel.local for it. Private addresses only, and no wallet data is sent.', 'idle words');
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="busy"]', { timeout: 5000 });
      seq(await text(page, '#conn-detect .nd-say'), onStartos ? 'Checking this StartOS box…' : 'Checking this machine and umbrel.local…', 'busy words');
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      const node = ['StartOS', 'tcp://10.0.3.1:50001', 'electrs/0.12.1', 'in use'];
      if (kind === 'startos-found') {
        seq(await text(page, '#conn-detect .nd-say'), 'Your node answered. It is the one in use.', 'summary');
        seq(await rows(), [node, ['StartOS mempool', link, 'block 927,114', 'Use for links']], 'two rows, the Mempool by the address a browser opens');
        seq(/no answer|did not answer/.test(await text(page, '#conn-detect')), false, 'no "no answer" words anywhere in the readout');
        seq(await count(page, '#conn-detect details'), 0, 'nothing folded');
        seq(/10\.0\.3\.1:49613/.test(await page.locator('#conn-detect').innerHTML()), false, 'the bridge address of Mempool is not in the readout');
        seq(await page.getByRole('button', { name: 'Use for links: StartOS mempool', exact: true }).count(), 1, 'the button names the row');
        await page.locator('#conn-detect [data-detect-apply="explorer"]').click();
        await page.waitForSelector('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag', { timeout: 5000 }).catch(() => {});
        seq(fx.calls.explorerPosts, [{ explorer_base: link }], 'Use for links posts the link address to /settings/explorer');
        seq((await rows())[1], ['StartOS mempool', link, 'block 927,114', 'in use for links'], 'the row reads in use for links afterwards');
        // At 390 px the long .local address wraps inside the readout and pushes nothing out.
        await page.setViewportSize({ width: 390, height: 844 });
        const m = await page.evaluate(() => {
          const box = document.getElementById('conn-detect').getBoundingClientRect();
          const url = document.querySelector('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-url'), r = url.getBoundingClientRect();
          return { inside: r.left >= box.left - 1 && r.right <= box.right + 1, lines: Math.round(r.height / parseFloat(getComputedStyle(url).lineHeight)), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        seq([m.inside, m.lines >= 2, m.overflow <= 1], [true, true, true], `at 390 px the address wraps inside the readout (${JSON.stringify(m)})`);
        // Between the phone layout and the full desk (close-out, found in the 768 px screenshots): the same
        // long address stays inside the readout, the page does not scroll sideways, and the note beside it
        // keeps whole words (it is not squeezed into a column of single letters).
        for (const width of [768, 1024]) {
          await page.setViewportSize({ width, height: 1000 });
          const w = await page.evaluate(() => {
            const box = document.getElementById('conn-detect').getBoundingClientRect();
            const row = document.querySelector('#conn-detect .nd-row[data-detect-kind="explorer"]');
            const inside = q => { const r = row.querySelector(q).getBoundingClientRect(); return r.left >= box.left - 1 && r.right <= box.right + 1; };
            const note = row.querySelector('.nd-note');
            return { url: inside('.nd-url'), act: inside('.nd-act'), noteLines: Math.round(note.getBoundingClientRect().height / parseFloat(getComputedStyle(note).lineHeight)), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
          });
          seq([w.url, w.act, w.noteLines <= 2, w.overflow <= 1], [true, true, true, true], `at ${width} px the address, its note and its tag stay inside the readout (${JSON.stringify(w)})`);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (kind === 'startos-nolink') {
        seq(await rows(), [node, ['StartOS mempool', 'found, no address your browser can open', 'block 927,114', '']], 'the Mempool row says it has no address a browser can open');
        seq(await count(page, '#conn-detect .nd-row[data-detect-kind="explorer"] button'), 0, 'that row has no button');
        seq(await said('Give Mempool a LAN address in StartOS to use it for links.'), true, 'one line says how to get an address');
        seq(/10\.0\.3\.1:49613/.test(await page.locator('#conn-detect').innerHTML()), false, 'the bridge address of Mempool is not in the readout');
        seq(/no answer|did not answer/.test(await text(page, '#conn-detect')), false, 'no "no answer" words anywhere in the readout');
      }
      if (kind === 'startos-mempool-down') {
        seq(await rows(), [node], 'one row: the node');
        seq(/no answer|did not answer/.test(await text(page, '#conn-detect')), false, 'a Mempool that did not answer is not listed on StartOS');
        seq(await count(page, '#conn-detect details'), 0, 'nothing folded');
        seq(await said('Give Mempool a LAN address in StartOS to use it for links.'), false, 'no LAN-address line without a found Mempool');
      }
      if (kind === 'elsewhere-fold') {
        const places = '127.0.0.1:50001 · umbrel.local:3006 · 127.0.0.1:3006 · 127.0.0.1:4080 · 192.168.1.20:50001';
        const fold = page.locator('#conn-detect details'), list = fold.locator(':scope > :not(summary)');
        seq(await text(page, '#conn-detect .nd-say'), '1 node answered', 'summary');
        seq(await rows(), [['Umbrel', 'tcp://192.168.1.50:50001', 'electrs 0.10.5 · umbrel.local', 'Use for reads']], 'one row: the node that answered');
        seq(await fold.count(), 1, 'one fold');
        seq(await fold.count() ? (await fold.locator('summary').textContent()).trim() : null, '5 other places did not answer', 'the folded line counts the places');
        seq(await fold.count() ? await list.isVisible() : null, false, 'the places are folded away');
        seq(/no answer from/.test(await text(page, '#conn-detect')), false, 'the old "no answer from" line is gone');
        if (await fold.count()) {
          await fold.locator('summary').click();
          seq(await list.isVisible(), true, 'a click on the line unfolds it');
          seq((await list.textContent()).trim(), places, 'unfolded: the five addresses');
          // The readout is drawn again when a row changes; the fold must stay as the user left it.
          await page.locator('#conn-detect [data-detect-apply="electrum"]').click();
          await page.waitForSelector('#conn-detect .nd-row .nd-tag', { timeout: 5000 });
          seq((await rows())[0][3], 'in draft', 'Use for reads fills the draft');
          seq(await list.isVisible(), true, 'the fold stays open when the readout is drawn again');
        }
      }
      if (kind === 'elsewhere-fold-one') {
        seq((await page.locator('#conn-detect details summary').allTextContents()).map(t => t.trim()), ['1 other place did not answer'], 'one place: singular');
      }
      if (kind === 'none' || kind === 'startos-none') {
        const foot = 'Running one somewhere else? Type its private address under Read server address, for example tcp://192.168.1.50:50001.';
        seq(await text(page, '#conn-detect .nd-say'), 'No node answered', 'summary');
        seq(await rows(), kind === 'none'
          ? [['This machine', 'tcp://127.0.0.1:50001', 'no answer', ''], ['Umbrel', 'tcp://umbrel.local:50001', 'no answer', '']]
          : [['StartOS', 'tcp://10.0.3.1:50001', 'no answer', '']], 'the places tried are listed');
        seq(await page.locator('#conn-detect .nd-row.miss').evaluateAll(els => els.every(el => el.getClientRects().length > 0 && !el.closest('details'))), true, 'the list is in view without a click');
        seq(await count(page, '#conn-detect details'), 0, 'nothing folded');
        seq(await said(foot), true, 'the manual-entry example');
        seq(await said('Is electrs installed and running on this box?'), kind === 'startos-none', 'the electrs line is said on StartOS only');
      }
      checkAll(ctx, fails);
    }
    if (ctx.job.checkDetectOnlyInUse) {
      // Single answering node that is already the saved node -> "Your node answered. It is the one in use."
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      eq(await text(page, '#conn-detect .nd-say'), 'Your node answered. It is the one in use.', 'detect only-in-use: summary exact');
      eq(await count(page, '#conn-detect .nd-row'), 1, 'detect only-in-use: 1 row rendered');
      eq(await text(page, '#conn-detect .nd-row .nd-tag'), 'in use', 'detect only-in-use: row reads in use');
      eq(await count(page, '#conn-detect .nd-row button'), 0, 'detect only-in-use: no button on saved row');
      eq(await text(page, '#conn-detect details summary'), '2 other places did not answer', 'detect only-in-use: folded line counts the missed places');
      eq(await page.locator('#conn-detect .nd-also').evaluate(el => el.textContent.trim()), '127.0.0.1:60601 · umbrel.local:50001', 'detect only-in-use: missed places exact');
    }
    if (ctx.job.checkConnectionPhone) {
      await page.setViewportSize({ width: 390, height: 844 });
      const phoneIdle = await page.evaluate(() => {
        const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
        const targets = [...document.querySelectorAll('#conn-detect button, .conn-seg-opt')]
          .filter(el => el.getClientRects().length)
          .map(el => ({ text: el.textContent.trim(), h: Math.round(el.getBoundingClientRect().height) }));
        return { overflow, targets };
      });
      check(phoneIdle.overflow <= 1, `connection phone (idle): no horizontal overflow at 390px (${phoneIdle.overflow}px)`);
      check(phoneIdle.targets.length > 0 && phoneIdle.targets.every(t => t.h >= 44), `connection phone (idle): all readout/radio controls >=44px (${JSON.stringify(phoneIdle.targets.filter(t => t.h < 44))})`);
      // Run detection at 390px: no overflow, every button in readout >= 44px, row action sits to the right of its name.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      const phoneDone = await page.evaluate(() => {
        const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
        const buttons = [...document.querySelectorAll('#conn-detect button')]
          .filter(el => el.getClientRects().length)
          .map(el => ({ text: el.textContent.trim(), h: Math.round(el.getBoundingClientRect().height) }));
        const row = document.querySelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"]');
        const nameR = row?.querySelector('.nd-name')?.getBoundingClientRect();
        const actR = row?.querySelector('.nd-act')?.getBoundingClientRect();
        const metaVis = !!document.querySelector('#conn-detect .nd-meta')?.getClientRects().length;
        return { overflow, buttons, actionRightOfName: !!(nameR && actR && actR.left >= nameR.right - 1), metaVis };
      });
      check(phoneDone.overflow <= 1, `connection phone (done): no horizontal overflow at 390px (${phoneDone.overflow}px)`);
      check(phoneDone.buttons.length >= 3 && phoneDone.buttons.every(b => b.h >= 44), `connection phone (done): all readout buttons >=44px (${JSON.stringify(phoneDone.buttons)})`);
      eq(phoneDone.actionRightOfName, true, 'connection phone (done): row action sits to the right of its name at 390px');
      eq(phoneDone.metaVis, false, 'connection phone (done): checked timestamp hidden at 390px');
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
  },
  async tools(page) {
    await page.evaluate(() => show('tools'));
    check(await visible(page, '#tool-scan-btn') && await visible(page, '#tool-tz-scan-btn'), 'tools: both forms visible');
    eq(await count(page, '#tool-result table'), 0, 'tools: no result before a scan');
    eq(await visible(page, '#tool-clear'), false, 'tools: Clear results hidden when empty');
    eq(await visible(page, '#tool-results-card'), false, 'tools: results card hidden when empty');
    const grid = await page.evaluate(() => {
      const cards = [...document.querySelectorAll('#s-tools .g12 > section.card.c6')].map(c => {
        const r = c.getBoundingClientRect();
        return { title: c.querySelector('h2')?.textContent.trim() || '', top: Math.round(r.top), left: Math.round(r.left), right: Math.round(r.right), w: Math.round(r.width), h: Math.round(r.height) };
      });
      return { cards, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
    });
    same(grid.cards.map(c => c.title), ['Explore wallet addresses', 'Scan from a hardware wallet'], 'tools: two peer c6 cards on .g12 grid');
    check(grid.cards[0].top === grid.cards[1].top && grid.cards[0].right <= grid.cards[1].left && Math.abs(grid.cards[0].w - grid.cards[1].w) <= 2 && Math.abs(grid.cards[0].h - grid.cards[1].h) <= 2, `tools: equal peer side-by-side cards on desktop (${JSON.stringify(grid.cards)})`);
    check(grid.overflow <= 1, `tools: zero desktop horizontal overflow (${grid.overflow}px)`);
  },
  async settings(page, fx, ctx) {
    await page.evaluate(() => show('settings'));
    check(await visible(page, '#s-settings'), 'settings: screen visible');
    check(await visible(page, '#explorer-base'), 'settings: explorer URL input visible');
    check(await visible(page, '#settings-vault-name'), 'settings: vault card visible');
    check(await visible(page, '#s-settings [data-theme-choice="system"]'), 'settings: theme segmented control visible');
    check(await visible(page, '#s-settings [data-sidebar-choice="full"]'), 'settings: sidebar segmented control visible');
    eq(await count(page, '#s-settings input[name="price-mode"]'), 3, 'settings: three dollar value options');
    const grid = await page.evaluate(() => {
      const cards = [...document.querySelectorAll('#s-settings .g12 > section.card')];
      return cards.map(c => {
        const r = c.getBoundingClientRect();
        return {
          title: c.querySelector('h2')?.textContent.trim() || '',
          left: Math.round(r.left), right: Math.round(r.right),
          top: Math.round(r.top), bottom: Math.round(r.bottom),
          w: Math.round(r.width), h: Math.round(r.height),
        };
      });
    });
    same(grid.map(c => c.title), ['Transaction explorer', 'Appearance', 'Dollar values', 'This vault'], 'settings: four cards in 8+4 / 8+4 order');
    check(grid[0].top === grid[1].top && grid[0].right <= grid[1].left && grid[0].w > grid[1].w, `settings: row 1 is 8+4 (${JSON.stringify(grid.slice(0, 2))})`);
    check(grid[2].top === grid[3].top && grid[2].right <= grid[3].left && grid[2].w > grid[3].w, `settings: row 2 is 8+4 (${JSON.stringify(grid.slice(2, 4))})`);
    check(Math.abs(grid[0].h - grid[1].h) <= 2 && Math.abs(grid[2].h - grid[3].h) <= 2, 'settings: paired cards in each row stretch to equal height');
    check((await text(page, '#settings-vault-name')).includes(fx.vaultName.replace(/<[^>]*>/g, '')) || fx.hostile, 'settings: This vault shows active vault name');
    check((await text(page, '#settings-vault-net')).trim().length > 0 && (await text(page, '#settings-vault-net')).trim() !== '—', 'settings: This vault shows network');
    check((await text(page, '#settings-vault-opened')).trim().length > 0 && (await text(page, '#settings-vault-opened')).trim() !== '—', 'settings: This vault shows opened date');
    if (ctx.job.checkSettingsStartosPrice) {
      // A saved StartOS Mempool is shown by the name it is saved by, and saves back as that name.
      eq(await page.locator('#s-settings input[name="price-mode"]:checked').inputValue(), 'fetch', 'settings startos price: Fetch is selected');
      eq(await page.getByLabel('Price source', { exact: true }).inputValue(), 'custom', 'settings startos price: the source is My own mempool instance');
      const own = page.locator('#price-custom');
      check(await own.isVisible(), 'settings startos price: its field is shown');
      eq(await own.inputValue(), 'startos-mempool', 'settings startos price: the field shows the name');
      await page.locator('#settings-price').getByRole('button', { name: 'Save', exact: true }).click();
      await page.locator('#price-msg').getByText('Saved for this vault.', { exact: true }).waitFor({ timeout: 5000 });
      eq(JSON.stringify(fx.calls.pricePosts), JSON.stringify([{ mode: 'fetch', source: 'startos-mempool' }]), 'settings startos price: it saves back unchanged');
      eq(await own.inputValue(), 'startos-mempool', 'settings startos price: and still shows the name');
    }
    if (ctx.job.checkSettings) {
      // Explorer persistence (save + clear)
      await page.locator('#explorer-base').fill('https://192.168.1.10:4080');
      await page.locator('#settings-explorer button:has-text("Save explorer")').click();
      await page.waitForFunction(() => document.getElementById('explorer-msg').textContent.includes('saved'));
      check((await text(page, '#explorer-status')).includes('192.168.1.10:4080'), 'settings: explorer status reflects saved URL');
      await page.locator('#settings-explorer button:has-text("Clear")').click();
      await page.waitForFunction(() => document.getElementById('explorer-msg').textContent.includes('cleared'));
      // Dollar values persistence
      await page.locator('#s-settings input[name="price-mode"][value="manual"]').check();
      await page.locator('#price-manual').fill('95000');
      await page.locator('#settings-price button:has-text("Save")').click();
      await page.waitForFunction(() => document.getElementById('price-msg').textContent.includes('Saved'));
      await page.locator('#s-settings input[name="price-mode"][value="off"]').check();
      await page.locator('#settings-price button:has-text("Save")').click();
      await page.waitForFunction(() => document.getElementById('price-msg').textContent.includes('off'));
      // Sidebar mode persistence
      await page.locator('#s-settings [data-sidebar-choice="icons"]').click();
      eq(await page.evaluate(() => localStorage.getItem('longship_sidebar')), 'icons', 'settings: sidebar Icons persisted');
      eq(await page.evaluate(() => document.documentElement.dataset.sidebar), 'icons', 'settings: sidebar dataset set to icons');
      await page.locator('#s-settings [data-sidebar-choice="full"]').click();
      eq(await page.evaluate(() => localStorage.getItem('longship_sidebar')), 'full', 'settings: sidebar Full persisted');
      // Theme switch persistence
      await page.locator('#s-settings [data-theme-choice="light"]').click();
      eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'light', 'settings: theme light persisted');
      await page.locator('#s-settings [data-theme-choice="dark"]').click();
      eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'dark', 'settings: theme dark persisted');
      await page.locator('#s-settings [data-theme-choice="system"]').click();
      eq(await page.evaluate(() => localStorage.getItem('longship_theme')), null, 'settings: theme system clears stored override');
      // Tablet stacks cleanly at 768px
      await page.setViewportSize({ width: 768, height: 1024 });
      const tablet = await page.evaluate(() => {
        const cards = [...document.querySelectorAll('#s-settings .g12 > section.card')].map(c => Math.round(c.getBoundingClientRect().top));
        return { cards, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
      });
      check(tablet.cards[0] < tablet.cards[1] && tablet.cards[1] < tablet.cards[2] && tablet.cards[2] < tablet.cards[3], `settings: stacks vertically at 768px (${JSON.stringify(tablet.cards)})`);
      check(tablet.overflow <= 1, `settings: no overflow at 768px (${tablet.overflow}px)`);
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
  },
  async help(page) {
    await page.evaluate(() => show('help'));
    check(await count(page, '.help-toc [data-help-target]') >= 3, 'help: a contents list');
    eq(await count(page, '.help-toc [data-help-target="help-stuck"]') + await count(page, '#help-stuck'), 2, 'help: the stuck-transaction section and its link (D108)');
    eq(await count(page, '#s-help #explorer-base'), 0, 'help: explorer form moved to Settings');
    eq(await count(page, '#s-help #help-price'), 0, 'help: price form moved to Settings');
    check(await visible(page, '#help-settings-link'), 'help: cross-link to Settings visible');
    const layout = await page.evaluate(() => {
      const toc = document.querySelector('#s-help nav.help-toc').getBoundingClientRect();
      const art = document.querySelector('#s-help .help-article').getBoundingClientRect();
      return { tocLeft: Math.round(toc.left), artRight: Math.round(art.right), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
    });
    check(layout.tocLeft >= layout.artRight - 1, `help: TOC sits in right column on desktop (${JSON.stringify(layout)})`);
    check(layout.overflow <= 1, `help: zero desktop horizontal overflow (${layout.overflow}px)`);
  },
  async wallets(page, fx, ctx) {
    await toStep(page, 1);
    if (await visible(page, '#old-import-cancel')) await page.locator('#old-import-cancel').click();
    else if (await visible(page, '#old-import-multi-cancel')) await page.locator('#old-import-multi-cancel').click();
    if (await visible(page, '#new-import-cancel')) await page.locator('#new-import-cancel').click();
    else if (await visible(page, '#new-import-multi-cancel')) await page.locator('#new-import-multi-cancel').click();
    await page.evaluate(async () => { await loadChainStatus(false); await loadWallets(); });
    await page.waitForFunction(() => connState !== 'testing' && !torRetryTimer, null, { timeout: 5000 });
    const marks = ctx.mark || {};
    eq(await count(page, '#page-actions #wz-next'), 1, 'wallets: Continue to plan sits in .ph header actions');
    eq(await count(page, '#old-found'), 0, 'wallets: redundant Coins found list removed');
    eq(await count(page, '#new-kind-single'), 0, 'wallets: stacked destination segmented control removed');
    eq(await count(page, '#wz-step-1 #wz-1'), 0, 'wallets: inline connection card removed from Wallets');
    eq(await count(page, '#wz-step-1 #conn-panel'), 0, 'wallets: connection panel lives on dedicated Connection screen, not Wallets');
    // Section 1: Pure Wallets connection banner (hidden when healthy; compact amber banner when broken/dirty)
    {
      const e = fx.expect.connect, mark = marks.connect;
      if (mark) {
        eq(await visible(page, '#wallets-conn-banner'), true, 'wallets: compact amber banner visible when status read fails');
        check(new RegExp(mark[1]).test(await text(page, mark[0])), `wallets/connect: expected ${mark[1]} in ${mark[0]}`);
        eq(await visible(page, '#wallets-conn-retest'), true, 'wallets: banner shows Test again');
        eq(await visible(page, '#wallets-conn-open'), true, 'wallets: banner shows Open Connection');
        eq(await page.locator('#wz-next').isDisabled(), true, 'wallets/connect: Continue stays disabled');
      } else {
        check((await page.getAttribute('#tor-badge', 'class')).split(/\s+/).includes(e.badge), `wallets/connect header badge class (${await page.getAttribute('#tor-badge', 'class')}) should include ${e.badge}`);
        eq(await visible(page, '#wallets-conn-banner'), e.state !== 'ok', 'wallets: pure Wallets hides banner when healthy, shows compact amber banner when broken');
        if (e.state !== 'ok') {
          eq(await visible(page, '#wallets-conn-retest'), true, 'wallets: broken banner has Test again button');
          eq(await visible(page, '#wallets-conn-open'), true, 'wallets: broken banner has Open Connection button');
        }
        const ready = e.state === 'ok' && fx.expect.source.stored && fx.expect.destination.stored;
        eq(await page.locator('#wz-next').isDisabled(), !ready, 'wallets/connect: Continue unlocks only when connection, source, and destination are ready');
      }
      if (ctx.job.checkWalletsBrokenLink && e.state !== 'ok') {
        await page.locator('#wallets-conn-open').click();
        await page.waitForSelector('#s-connection:not(.hidden)', { timeout: 5000 });
        eq(await visible(page, '#s-connection'), true, 'wallets broken banner: Open Connection navigates to #s-connection');
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.waitForSelector('#wz-step-1:not(.hidden)', { timeout: 5000 });
      }
    }
    // Section 2: Source
    {
      const e = fx.expect.source, mark = marks.source, hl = await text(page, '#old-headline');
      if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `wallets/source: expected ${mark[1]} in ${mark[0]}, got "${await text(page, mark[0])}"`); }
      else {
        check(!/Loading/.test(hl), `wallets/source: still loading: "${hl}"`);
        if (!e.stored) {
          check(/No source wallet yet/.test(hl), `wallets/source headline without a source: "${hl}"`);
          eq(await visible(page, '#old-stored'), false, 'wallets/source: no stored section');
          eq(await visible(page, '#old-import'), true, 'wallets/source: empty card shows import form inline');
        } else {
          check(e.coins ? new RegExp(`^${e.btc}\\s*BTC$`).test(hl) : /No coins found yet/.test(hl), `wallets/source headline: "${hl}"`);
          if (e.coins) check(new RegExp(`${e.coins} ${plural(e.coins, 'coin', 'coins')}`).test(await text(page, '#old-facts')), `wallets/source facts name coin count: "${await text(page, '#old-facts')}"`);
          check(await visible(page, '#old-stored'), 'wallets/source: stored section');
          eq(await visible(page, '#old-import'), false, 'wallets/source: stored source hides import form by default');
          check(await count(page, '#old-stored [data-copy]') >= 1, 'wallets/source: the account key is copyable');
        }
        const m = fx.expect.multisig;
        if (m) {
          if (m.source) {
            check(/1 single-sig account \+ 2-of-3 multisig/.test(await text(page, '#old-facts')), `wallets/source ms: facts name both kinds: "${await text(page, '#old-facts')}"`);
            for (const fp of ['aaaaaaaa', 'bbbbbbbb', 'cccccccc']) check((await text(page, '#old-captured')).includes(fp), `wallets/source ms: cosigner ${fp} listed`);
            check(/the first receive and change addresses are shown right after an import/.test(await text(page, '#old-ms-verify')), 'wallets/source ms: before an import, says where the addresses come from');
          }
          if (m.import) {
            if (await visible(page, '#old-add-multisig-btn')) await page.locator('#old-add-multisig-btn').click();
            else { await page.locator('#old-replace-btn').click(); await page.locator('#old-method-multi').click(); }
            check(await visible(page, '#old-multi') && !(await visible(page, '#old-single')), 'wallets/source ms: the multisig panel replaces the single-sig fields');
            await page.locator('#old-ms-desc').fill(m.import === 'refused' ? 'tr(' + MS_DESCRIPTOR.slice(4) : MS_DESCRIPTOR);
            await page.locator('#old-import-multi').click();
            if (m.import === 'refused') {
              await page.waitForFunction(() => /Taproot multisig/.test(document.getElementById('old-msg').textContent), null, { timeout: 3000 }).catch(() => { throw new Failure('wallets/source ms: the refusal was not shown'); });
              eq(await text(page, '#old-msg'), MS_REFUSAL, 'wallets/source ms: the server refusal, verbatim');
              eq(await count(page, '#old-ms-verify .wza-addr'), 0, 'wallets/source ms: nothing to compare after a refusal');
              await page.locator('#old-import-multi-cancel').click();
            } else {
              await page.waitForFunction(() => document.querySelectorAll('#old-ms-verify .wza-addr').length === 6, null, { timeout: 3000 }).catch(() => { throw new Failure('wallets/source ms: receive and change addresses not shown after the import'); });
              const v = await text(page, '#old-ms-verify');
              for (const a of [...m.receive, ...m.change]) check(v.includes(a), `wallets/source ms: address ${a.slice(0, 14)}… shown in full`);
              check(/Compare these with Sparrow before going on/.test(v), 'wallets/source ms: the compare instruction');
              await page.waitForFunction(() => /^Found /.test(document.getElementById('old-msg').textContent), null, { timeout: 3000 }).catch(() => { throw new Failure('wallets/source ms: the scan result was not shown'); });
              eq(await text(page, '#old-msg'), 'Found 5 coins on 5 addresses after checking 110 addresses.', 'wallets/source ms: the scan result, one line');
              eq(await visible(page, '#old-import'), false, 'wallets/source ms: import panel closes on success');
            }
          }
        }
      }
    }
    // Section 3: Destination
    {
      const e = fx.expect.destination, mark = marks.destination, hl = await text(page, '#new-headline');
      if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `wallets/destination: expected ${mark[1]} in ${mark[0]}, got "${await text(page, mark[0])}"`); }
      else {
        check(!/Loading/.test(hl), `wallets/destination: still loading: "${hl}"`);
        if (!e.stored) {
          check(/No destination yet/.test(hl), `wallets/destination headline: "${hl}"`);
          eq(await visible(page, '#new-import'), true, 'wallets/destination: empty card shows unified 3-tab import form');
          eq(await visible(page, '#new-verify-note'), false, 'wallets/destination: verify warning hidden when empty');
        } else {
          check(/stored in this vault/.test(await text(page, '#new-status-pill')), `wallets/destination status pill: "${await text(page, '#new-status-pill')}"`);
          eq(await visible(page, '#new-import'), false, 'wallets/destination: stored destination hides import form by default');
          eq(await visible(page, '#new-verify-note'), true, 'wallets/destination: amber verification warning visible below pair');
          const a = fx.routes['/api/wallets/new/addresses'].addresses[0];
          await page.waitForFunction(a => (document.getElementById('new-first-addr') || document.querySelector('#new-ms-verify .wza-addr code'))?.textContent === a, a, { timeout: 3000 }).catch(() => { throw new Failure('wallets/destination: the first receive address was not derived'); });
          check(await count(page, '#wz-3 [data-copy]') >= 2, 'wallets/destination: key and first address are copyable');
        }
      }
    }
    // Paired c6 + c6 equal-height geometry check on desktop when both cards are stored.
    if (fx.expect.source.stored && fx.expect.destination.stored && !marks.source && !marks.destination) {
      const pair = await page.evaluate(() => {
        if (innerWidth < 1024) return null;
        const s = document.getElementById('wz-2').getBoundingClientRect();
        const d = document.getElementById('wz-3').getBoundingClientRect();
        const lnk = document.querySelector('#wz-wallet-pair .lnk').getBoundingClientRect();
        return { sTop: Math.round(s.top), dTop: Math.round(d.top), sH: Math.round(s.height), dH: Math.round(d.height), sRight: Math.round(s.right), dLeft: Math.round(d.left), lnkW: Math.round(lnk.width) };
      });
      if (pair) {
        check(Math.abs(pair.sTop - pair.dTop) <= 1 && Math.abs(pair.sH - pair.dH) <= 2 && pair.dLeft > pair.sRight && pair.lnkW >= 30,
          `wallets: paired equal-height Source → Destination cards on desktop (${JSON.stringify(pair)})`);
      }
    }
  },
  async plan(page, fx, ctx) {
    await toStep(page, 2);
    await page.evaluate(async () => { await loadUtxos(); await renderPlanScope(); await loadDialPreview(true); await loadPlanSummary(); });
    await page.waitForFunction(() => document.querySelectorAll('#dial-chart polyline.ln.off').length === 2 || /Estimate unavailable/.test(document.getElementById('dial-preview').textContent) || document.getElementById('plan-estimate-rail').dataset.saved === 'true', null, { timeout: 5000 }).catch(() => {});
    await page.waitForFunction(() => reviewReady || /Could not load/.test(document.getElementById('review-status').textContent) || !document.getElementById('plan-empty').classList.contains('hidden'), null, { timeout: 5000 }).catch(() => {});
    const marks = ctx.mark || {};
    const statusPlan = fx.routes['/api/setup/status'] && fx.routes['/api/setup/status'].plan;
    const hasCurrentPlan = !!statusPlan && statusPlan.status !== 'completed' && statusPlan.is_current !== false;
    eq(await visible(page, '#plan-mode-switch'), true, 'plan: header mode switch visible');
    eq(await page.locator(hasCurrentPlan ? '#plan-mode-rev' : '#plan-mode-cfg').getAttribute('aria-pressed'), 'true',
      hasCurrentPlan ? 'plan: opens in Saved review with a current plan' : 'plan: opens in Configure without a current plan');
    // Switch to Configure to verify Coins and Pace & fees
    await page.locator('#plan-mode-cfg').click();
    eq(await text(page, '#pace-subtitle'), '1 = shortest schedule · 10 = longest timing cover', 'plan/pace: D106 subtitle (no false splitting claim)');
    // Section 1: Coins
    {
      const e = fx.expect.coins, mark = marks.coins, hl = await text(page, '#coins-headline');
      if (mark) { check(new RegExp(mark[1]).test(hl), `plan/coins: expected ${mark[1]} in #coins-headline, got "${hl}"`); eq(await count(page, 'input.pick'), 0, 'plan/coins: no stale coins'); }
      else {
        check(!/Loading/.test(hl), `plan/coins: still loading: "${hl}"`);
        if (!e.n) { check(/No coins yet|No source wallet/.test(hl), `plan/coins headline: "${hl}"`); eq(await count(page, '#coin-chart g.coin'), 0, 'plan/coins: no bars'); }
        else {
          // first-box-run 16: a locked plan's headline counts the plan's coins; nothing is selected.
          if (statusPlan && statusPlan.status === 'approved') check(new RegExp(`^${fx.expect.review.txs} ${plural(fx.expect.review.txs, 'coin', 'coins')} in the saved plan`).test(hl), `plan/coins headline (locked): "${hl}"`);
          else check(new RegExp(`^${e.avail}\\s*of ${e.avail} available ${plural(e.avail, 'coin', 'coins')} selected`).test(hl), `plan/coins headline: "${hl}"`);
          eq(await count(page, '#coin-preview-bars .cb'), Math.min(5, e.n), 'plan/coins: compact top-5 preview bars');
          if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
          eq(await count(page, '#coin-chart g.coin'), e.bars, 'plan/coins: one bar per coin (60 at most)');
          eq(await count(page, 'input.pick'), e.listed, 'plan/coins: the ten largest listed');
          eq(await count(page, '#coin-chart g.coin.planned'), Math.min(60, e.planned), 'plan/coins: planned coins marked');
          if (e.planned && !(statusPlan && statusPlan.status === 'approved')) check((await text(page, '#coins-facts')).includes(`${e.planned} already in the plan`), 'plan/coins facts: planned count');
          same(await page.locator('#coin-chips .c-chip').allTextContents(), [`All${e.n}`, `Available${e.avail}`, `Planned${e.planned}`, `Reused address${e.flagged}`], 'plan/coins chips');
          await page.locator('[data-coin-filter="flag"]').click(); eq(await count(page, 'input.pick'), Math.min(10, e.flagged), 'plan/coins reused-address filter');
          await page.locator('[data-coin-filter="all"]').click(); eq(await count(page, 'input.pick'), e.listed, 'plan/coins filter back to all');
          check(await count(page, '#utxo-list [data-copy]') >= 2 * e.listed, 'plan/coins: outpoint and address copyable per row');
          await hoverTip(page, '#coin-chart g.coin', 'plan/coins chart');
          if (fx.expect.multisig && fx.expect.multisig.source) {
            eq((await page.locator('#utxo-list .pill').allTextContents()).filter(t => t === 'multisig').length, 1, 'plan/coins ms: the multisig coin is marked');
            check(/1 multisig · signed in Sparrow/.test(await text(page, '#coins-facts')), `plan/coins ms facts: "${await text(page, '#coins-facts')}"`);
          }
          await page.locator('#coins-disclosure > summary').click();
        }
      }
    }
    // Section 2: Pace & fees
    {
      const e = fx.expect.pace, mark = marks.pace;
      if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `plan/pace: expected ${mark[1]} in ${mark[0]}`); eq(await count(page, '#dial-chart svg'), 0, 'plan/pace: no stale chart'); }
      else if (statusPlan && statusPlan.status === 'approved') {
        // first-box-run 16: a locked plan has no live estimate: no chart, no guidance, and the
        // rail shows the saved plan's transaction count.
        const wantDial = String((statusPlan.pace && statusPlan.pace.dial) || statusPlan.dial);
        eq(await visible(page, '#dial-chart-fold'), false, 'plan/pace: no trade-off chart with the plan locked');
        eq(await visible(page, '#dial-preview'), false, 'plan/pace: no estimate with the plan locked');
        eq(await text(page, '#dial-guide'), '', 'plan/pace: no estimate guidance with the plan locked');
        eq(await text(page, '#plan-saved-figures dd'), String(fx.expect.review.txs), 'plan/pace: the rail counts the saved plan\'s transactions');
        eq(await page.locator('#dial').isDisabled(), true, 'plan/pace: locked plan disables pace slider');
        eq(await page.locator('#split-coins').isDisabled(), true, 'plan/pace: locked plan disables output shape radio');
        eq(await page.locator('#whole-coins').isDisabled(), true, 'plan/pace: locked plan disables whole-coin radio');
        eq(await page.locator('#min-output').isDisabled(), true, 'plan/pace: locked plan disables smallest output');
        eq(await page.locator('#fee-lo').isDisabled(), true, 'plan/pace: locked plan disables lower fee input');
        eq(await page.locator('#fee-hi').isDisabled(), true, 'plan/pace: locked plan disables upper fee input');
        eq(await page.locator('#dial').inputValue(), wantDial, 'plan/pace: locked plan syncs pace slider');
        eq(await text(page, '#dial-v'), wantDial, 'plan/pace: locked plan syncs pace readout');
      } else {
        eq(await count(page, '#dial-chart .wb-panel > svg'), 3, 'plan/pace: the trade-off chart, three panels');
        eq(await count(page, '#dial-chart .wb-mark-pt'), 3, 'plan/pace: one marker per panel');
        eq(await count(page, '#dial-chart polyline.ln.off'), 2, 'plan/pace: the other shape as a fainter line');
        check(new RegExp(`${e.coins}\\s*${plural(e.coins, 'transaction', 'transactions')}`).test(await text(page, '#dial-preview')), `plan/pace preview counts the coins: "${(await text(page, '#dial-preview')).slice(0, 120)}"`);
        // D125: the typical length and the range, never the one dry run alone; the band behind it.
        check(/to finish · usually \S/.test(await text(page, '#dial-preview')), `plan/pace: the preview names the usual range: "${(await text(page, '#dial-preview')).slice(0, 120)}"`);
        eq(await count(page, '#dial-chart polygon.band'), 1, 'plan/pace: the 8-in-10 band on the duration panel');
        check(/usually finishes/.test(await text(page, '#dial-guide')), 'plan/pace: the guidance speaks of the usual length');
        await page.locator('#dial').fill('9'); eq(await text(page, '#dial-v'), '9', 'plan/pace: dial moves');
        await page.locator('#dial').fill('5');
      }
    }
    // Section 3: Review
    await page.locator('#plan-mode-rev').click();
    {
      const e = fx.expect.review, mark = marks.review;
      if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `plan/review: expected ${mark[1]} in ${mark[0]}`); eq(await text(page, '#p-txs'), '—', 'plan/review: no stale count'); eq(await count(page, '#p-timeline svg'), 0, 'plan/review: no stale chart'); }
      else if (!e.hasPlan) { check(await visible(page, '#plan-empty'), 'plan/review: empty state without a plan'); }
      else {
        await page.waitForFunction(() => !document.querySelector('#p-txs[data-counting="1"]'), null, { timeout: 3000 });
        eq(await text(page, '#p-txs'), String(e.txs), 'plan/review: transaction count');
        eq(await count(page, '#p-timeline svg'), 1, 'plan/review: the schedule preview');
        await axisLabelsApart(page, '#p-timeline svg', 'plan/review schedule preview');
        eq(await count(page, '#p-flows tr.c-row'), e.txs, 'plan/review: one row per transaction');
        eq(await count(page, '#plan-continue-btn'), 0, 'plan/review: no duplicate #plan-continue-btn');
        // D125: this draw against the usual range (before Start only); outside it, one action.
        if (e.pace) {
          check(await visible(page, '#p-pace'), 'plan/review: the draw is compared with the usual range');
          eq(await count(page, '#p-pace .gz .tr'), 1, 'plan/review: usual range gauge track');
          eq(await count(page, '#p-pace .gz .rg'), 1, 'plan/review: usual range gauge band');
          eq(await count(page, '#p-pace .gz .mk2'), 1, 'plan/review: usual range gauge marker');
          const say = await text(page, '#p-pace');
          check(new RegExp({ usual: 'Inside the usual range\\.', longer: 'Later than usual\\.', shorter: 'Shorter than usual\\.' }[e.pace]).test(say) && /8 of 10 draws/.test(say), `plan/review: pace note for "${e.pace}": "${say.slice(0, 160)}"`);
          eq(await count(page, '#p-pace [data-redraw]'), e.pace !== 'usual' && e.redraw === 'available' ? 1 : 0, 'plan/review: a new draw is offered only outside the range');
          if (e.pace !== 'usual' && e.redraw === 'manual_fee') check(/manual fee range/.test(say), 'plan/review: a manual-fee plan says how to draw again');
          // Review's headline is the same measure: Start → the last window's close.
          const dur = spanSecs(await text(page, '#p-dur')), from = await page.evaluate(() => api('/plan/detail').then(d => d.pace_spread.from_start_secs));
          check(Math.abs(dur - from) < 120, `plan/review: the headline counts from Start (${dur}s vs ${from}s)`);
          if (await count(page, '#p-pace [data-redraw]')) {
            await page.locator('#p-pace [data-redraw]').click();
            eq(await text(page, '#dlg-yes'), 'Redraw plan', 'plan/review: Redraw confirmation button says Redraw plan');
            await page.locator('#dlg-yes').click();
            if (e.redrawFails) {
              // D130: refused or failed, nothing changed — the plan stays on Review, and a
              // failure says so.
              await page.waitForFunction(() => !document.querySelector('#p-pace [data-redraw][aria-busy="true"]'), null, { timeout: 5000 }).catch(() => {});
              await page.waitForFunction(() => wiz.step === 2 && reviewReady, null, { timeout: 5000 });
              eq(await text(page, '#p-txs'), String(e.txs), `plan/review: a ${e.redrawFails} new draw leaves the plan on Review`);
              if (e.redrawFails === 'failed') {
                const said = await text(page, '#toasts');
                check(/No new plan: the fee estimate is unavailable/.test(said) && /nothing changed, your plan is kept/.test(said), `plan/review: a failed new draw says the plan is kept: "${said}"`);
              }
            } else await page.waitForFunction(() => wiz.step === 2 && reviewReady, null, { timeout: 5000 });
            eq(fx.calls.regenerate, 1, 'plan/review: Redraw asks the server once');
          }
        } else eq(await visible(page, '#p-pace'), false, 'plan/review: no pace comparison once started or finished');
        await toggleRow(page, '#p-flows tr.c-row', 'plan/review');
        check(await count(page, '#p-flows tr.c-detail:not(.hidden) [data-copy]') >= 2, 'plan/review: inputs and outputs copyable');
        eq(await count(page, '#p-flows tr.c-detail:not(.hidden) .c-io'), 0, 'plan/review: no duplicated .c-io table beneath flow');
        await page.evaluate(() => loadPlanSummary()); eq(await count(page, '#p-flows tr.c-row.open'), 1, 'plan/review: an open row survives a refresh');
      }
    }
    if (!hasCurrentPlan) await page.locator('#plan-mode-cfg').click();
  },
  async sign(page, fx, ctx) {
    await toStep(page, 3); await page.evaluate(async () => { await loadSign(); await loadAwaitingIntoBatch(); });
    await page.waitForFunction(() => !document.querySelector('#sign-done-n[data-counting="1"]'), null, { timeout: 3000 });
    const e = fx.expect.sign, mark = ctx.mark;
    eq(await count(page, '#wz-step-3 #tick-btn'), 0, 'sign: no Manual scheduler control in Step 3');
    if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `sign: expected ${mark[1]} in ${mark[0]}, got "${await text(page, mark[0])}"`); if (mark[0] === '#sign-list') eq(await count(page, '#sign-list tr.c-row'), 0, 'sign: no stale rows'); return; }
    if (!e.total) { eq(await text(page, '#sign-done-n'), '—', 'sign: no number without a plan'); eq(await count(page, '#sign-list tr.c-row'), 0, 'sign: no rows'); return; }
    eq(await text(page, '#sign-done-n'), String(e.signed), 'sign: signed count'); check((await text(page, '#sign-progress')).includes(`of ${e.total}`), `sign progress: "${await text(page, '#sign-progress')}"`);
    eq(await count(page, '#sign-list tr.c-row'), e.total, 'sign: one row per transaction');
    same(await page.locator('#sign-chips .pl').allTextContents(), [`All ${e.total}`, `Still to sign ${e.left}`, `Signed, held ${e.signed}`], 'sign chips');
    await page.locator('[data-sign-filter="left"]').click(); eq(await count(page, '#sign-list tr.c-row'), e.left, 'sign filter: still to sign');
    await page.locator('[data-sign-filter="all"]').click(); eq(await count(page, '#sign-list tr.c-row'), e.total, 'sign filter: all');
    // first-box-run 20: a transaction's details open under its own row. On arrival the first
    // prepared transaction is open and nothing else is.
    eq(await count(page, '#sign-selected-card'), 0, 'sign: no separate selected-transaction card');
    eq(await count(page, '#sign-list tr.c-row[aria-expanded="true"]'), e.awaiting > 0 ? 1 : 0, 'sign: rows open on arrival');
    const closedRow = page.locator('#sign-list tr.c-row[aria-expanded="false"]').first();
    if (await closedRow.count()) await closedRow.click();
    const openDetails = '#sign-list tr.c-row.sel[aria-expanded="true"] + tr.c-detail';
    eq(await count(page, openDetails), 1, 'sign: the clicked row opens its details under itself');
    eq(await visible(page, `${openDetails} #sign-open`), true, 'sign: the open row shows the transaction details');
    check(await count(page, `${openDetails} [data-copy]`) >= 2, 'sign: inputs and outputs copyable in the open row');
    const selectedId = await page.locator('#sign-list tr.c-row.sel').getAttribute('data-tx');
    await page.evaluate(() => loadSign());
    eq(await page.locator('#sign-list tr.c-row.sel').getAttribute('data-tx'), selectedId, 'sign: selected row survives a refresh');
    eq(await visible(page, `${openDetails} #sign-open`), true, 'sign: the open row stays open over a refresh');
    eq(await count(page, '#sign-dock .psbt-row'), 0, 'sign: no box per transaction in the dock');
    // The External tab's download counts the prepared transactions (the panel may be hidden).
    const zipLabel = await text(page, '#psbt-zip'), zipHidden = await page.locator('#psbt-zip').evaluate(el => el.classList.contains('hidden'));
    if (e.psbts >= 2) { eq(zipLabel, `Download all ${e.psbts} (.zip)`, 'sign: one download for every prepared transaction'); eq(zipHidden, false, 'sign: the download is offered'); }
    else if (e.psbts === 1) check(/^Download transaction #\d+ \(\.psbt\)$/.test(zipLabel) && !zipHidden, `sign: one prepared transaction is one file: "${zipLabel}"`);
    else eq(zipHidden, true, 'sign: no download with nothing prepared');
    if (e.left > 0) {
      eq(await page.locator('#wz-next').evaluate(el => el.classList.contains('ghost')), true, 'sign: Continue to start stays ghost while unsigned txs remain');
    }
    const m = fx.expect.multisig; if (!m || !m.txs.length) return;
    // D118: each multisig row carries its k-of-n count until it is signed; clicking a
    // prepared multisig row selects it in place and opens the External tab in the Signing dock.
    for (const t of m.txs) {
      const row = await text(page, `#sign-list tr.c-row[data-tx="${t.id}"]`);
      if (t.state === 'signed') check(/Signed, held/.test(row) && !/signatures/.test(row), `sign ms: tx ${t.id} at ${t.have}/${t.need} reads as signed: "${row}"`);
      else check(row.includes(`${t.have} of ${t.need} signatures`) && /in Sparrow/.test(row), `sign ms: tx ${t.id} shows ${t.have} of ${t.need}: "${row}"`);
      if (t.state === 'awaiting_signature' && t.have > 0) check(/Partly signed/.test(row), `sign ms: tx ${t.id} reads as partly signed`);
    }
    const left = m.txs.filter(t => t.state !== 'signed').length, facts = await text(page, '#sign-facts');
    check(left ? facts.includes(`${left} multisig ${left === 1 ? 'needs' : 'need'} Sparrow`) : !/Sparrow/.test(facts), `sign ms facts: "${facts}"`);
    eq(await text(page, '#external-title'), 'Sign in Sparrow · external signer', 'sign ms: External tab is named for Sparrow');
    if (m.awaitingCoord) {
      const t = m.txs.find(x => x.state === 'awaiting_signature');
      await page.locator(`#sign-list tr.c-row[data-tx="${t.id}"]`).click();
      eq(await page.locator('#sign-tab-ext').getAttribute('aria-selected'), 'true', 'sign ms: clicking multisig row selects External tab in Signing dock');
      // The count and the next step are in the queue (the Status cell and the open row), not in the dock.
      const details = `#sign-list tr.c-row[data-tx="${t.id}"] + tr.c-detail`;
      eq(await text(page, `#sign-list tr.c-row[data-tx="${t.id}"] td:first-child .sig-badge`), `${t.have} of ${t.need} signatures`, 'sign ms: the Status cell carries the count');
      eq(await text(page, `${details} .sign-sel-ms .sig-badge`), `${t.have} of ${t.need} signatures`, 'sign ms: the open row carries the count');
      check(await visible(page, `${details} [data-psbt-download="${t.id}"]`) && await visible(page, `${details} [data-psbt-copy="${t.id}"]`), 'sign ms: Download .psbt and Copy visible in the open row');
      const help = await text(page, `${details} .sign-sel-ms .ms-next`);
      check((t.have ? /^Sign with your second cosigner in Sparrow, then drop the signed \.psbt file in the External tab, or paste the result there\.$/ : /Sign it in Sparrow — one cosigner or all 2/).test(help), `sign ms guidance: "${help}"`);
      eq(await count(page, '#sign-panel-ext .sig-badge'), 0, 'sign ms: no signature count in the External tab');
    }
  },
  async start(page, fx, ctx) {
    await toStep(page, 4); await page.evaluate(() => refreshWiz8());
    await page.waitForFunction(() => !document.querySelector('#track-n[data-counting="1"]'), null, { timeout: 3000 });
    const e = fx.expect.track, mark = ctx.mark;
    if (mark) { check(new RegExp(mark[1]).test(await text(page, mark[0])), `start: expected ${mark[1]} in ${mark[0]}`); eq(await text(page, '#track-n'), '—', 'start: no stale number'); eq(await count(page, '#track-journey .c-step'), 0, 'start: no stale journey'); return; }
    eq(await text(page, '#track-n'), e.n, 'start headline number');
    if (!e.hasPlan) { eq(await count(page, '#track-journey .c-step'), 0, 'start: no journey without a plan'); return; }
    eq(await count(page, '#track-journey .c-step'), 7, 'start: seven journey steps');
    same(await page.locator('#track-journey .c-step.now .lbl').allTextContents(), e.journeyNow, 'start journey: the steps marked as current');
    same(await page.locator('#track-journey .c-step.done .lbl').allTextContents(), e.journeyDone, 'start journey: the steps marked done');
    eq(await visible(page, '#monitor-card'), e.monitor, 'start: the tracker shows while running');
    // D126: Change pace opens at the current pace with Apply off; another pace shows its
    // usual range and turns Apply on; Close hides the card again.
    if (e.monitor && fx.routes['/api/plan/pace']) {
      const facts = fx.routes['/api/plan/pace'](new URL(origin + '/api/plan/pace'));
      await page.click('#wz-pace-btn');
      await page.waitForFunction(() => document.getElementById('pace-v').textContent !== '—', null, { timeout: 3000 });
      eq(await visible(page, '#pace-card'), true, 'start pace: the card opens');
      eq(+(await text(page, '#pace-v')), facts.dial, 'start pace: the dial opens at the current pace');
      eq(await page.locator('#pace-apply').isDisabled(), true, 'start pace: Apply is off at the current pace');
      if (facts.can_change) {
        const other = facts.dial === 1 ? 3 : facts.dial - 1;
        await page.evaluate(v => { const d = document.getElementById('pace-dial'); d.value = v; d.dispatchEvent(new Event('input')); }, other);
        await page.waitForFunction(() => /This schedule/.test(document.getElementById('pace-preview').textContent), null, { timeout: 3000 });
        const say = await text(page, '#pace-preview');
        check(new RegExp(facts.waiting === 1 ? 'This schedule: the send goes out \\S.*\\(its window closes \\S' : 'This schedule: first send \\S.*, last send \\S.*\\(its window closes \\S').test(say), `start pace: the schedule leads: "${say.slice(0, 160)}"`);
        eq(await count(page, '#pace-preview .pace-sends li'), facts.waiting, 'start pace: one listed time per waiting send');
        check(/Held for 15 minutes, or until its first send is 2 minutes away \(until \d\d:\d\d\)/.test(say), 'start pace: the card says the schedule is held for 15 minutes');
        check(new RegExp(`Usual range at pace ${other}, ${facts.waiting} sends?: the (last )?send between`).test(say), 'start pace: the usual range follows as context');
        // D127: the verdict line, and Draw again only outside the usual range; it shows the
        // new schedule the server drew.
        const shownDraw = fx.routes['/api/plan/pace'](new URL(`${origin}/api/plan/pace?dial=${other}`)).draw;
        if (shownDraw.position === 'usual') {
          check(/Inside the usual range\./.test(say), `start pace: the verdict says the schedule is inside the usual range: "${say.slice(0, 200)}"`);
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 0, 'start pace: no Draw again inside the usual range');
        } else {
          check(new RegExp(shownDraw.position === 'early' ? 'Earlier than usual' : 'Later than usual').test(say), `start pace: the verdict says where it lands: "${say.slice(0, 200)}"`);
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 1, 'start pace: Draw again outside the usual range');
          const before = await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join());
          await page.click('#pace-preview [data-pace-draw-again]');
          await page.waitForFunction(() => /Inside the usual range/.test(document.getElementById('pace-preview').textContent), null, { timeout: 3000 });
          check(before !== await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join()), 'start pace: Draw again shows a new schedule');
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 0, 'start pace: the new schedule is inside the range, so no Draw again');
        }
        // D127: a schedule that runs out with the card open is replaced: the card asks again,
        // shows the new one and says why in one line.
        if (e.paceReplaced) {
          const before = await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join());
          await page.waitForSelector(`#pace-preview [data-replaced="${e.paceReplaced}"]`, { timeout: 5000 });
          const now = await text(page, '#pace-preview');
          check(/The schedule shown before ran out after 15 minutes: this is a new one\./.test(now), `start pace: the card says the schedule ran out: "${now.slice(0, 160)}"`);
          eq(await count(page, '#pace-preview [data-replaced]'), 1, 'start pace: one line says why');
          eq((await text(page, '#pace-msg')).trim(), '', 'start pace: no other message beside the replaced line');
          check(before !== await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join()), 'start pace: the new schedule is shown');
          check(/This schedule: first send \S|This schedule: the send goes out \S/.test(now), 'start pace: the new schedule leads');
        }
        eq(await page.locator('#pace-apply').isDisabled(), false, 'start pace: Apply is on at another pace');
        await page.click('#pace-apply');
        await page.waitForSelector('#dlg-title');
        check(/First send \S.*, last send \S.*; its window closes \S|The send goes out \S.*; its window closes \S/.test(await text(page, '#dlg-body')), 'start pace: the confirmation repeats the exact times');
        await page.click('#dlg-no');
      } else {
        check(/cannot change now/.test(await text(page, '#pace-preview')), 'start pace: says why it cannot change');
      }
      await page.click('#pace-card button:has-text("Close")');
      eq(await visible(page, '#pace-card'), false, 'start pace: Close hides the card');
    }
    eq(await count(page, '#start-card-8 button.wb-start'), fx.expect.canStart ? 1 : 0, 'start: the Start button only when ready');
    eq(await visible(page, '#wz-done'), e.verified || e.archived || (fx.expect.started && fx.expect.confirmed >= fx.expect.total), 'start: the completion card');
    if (e.verified) eq(await text(page, '#wz-done-title'), 'Migration complete', 'start verified title');
    if (e.archived) eq(await text(page, '#wz-done-title'), 'Plan archived', 'start archived title');
    eq(await page.locator('#completion-erase').isDisabled(), !e.verified || e.settling > 0, 'start: erase only after verification and 6-block watch');
  },
};

// ---------------------------------------------------------------------------------------
// One job: a scenario (or a variant) through every screen at every width
// ---------------------------------------------------------------------------------------
async function runJob(browser, job) {
  const fx = job.fx, results = {}, started = Date.now();
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, ...(job.context || {}) });
  if (job.initScript) await context.addInitScript(job.initScript);
  const page = await context.newPage();
  const pageErrors = [], consoleErrors = [], unmocked = [];
  page.on('pageerror', e => pageErrors.push(e.message));
  // What the page itself reports to the vault's log as a script error (an ERROR line in
  // Activity) counts as a page error here, also when the browser raises no exception for it.
  page.on('request', q => { if (new URL(q.url()).pathname !== '/api/events/client') return; const b = JSON.parse(q.postData() || '{}'); if (b.kind === 'error') pageErrors.push(`reported to the log as a script error: ${b.text}`); });
  page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) consoleErrors.push(m.text()); });
  let unlocked = false;
  const fontResponses = [];
  const attachRoutes = async (targetContext, state) => {
    const activeFx = state.fx || fx;
    const delays = state.delays !== undefined ? state.delays : (job.delays || null);
    await targetContext.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url());
      if (url.origin !== origin) { unmocked.push('third-party ' + url.href); return route.abort(); }
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: html });
      if (url.pathname.startsWith('/fonts/')) {
        const fp = path.join(__dirname, '../crates/server/assets/fonts', path.basename(url.pathname));
        if (fs.existsSync(fp)) {
          if (state.trackFonts) fontResponses.push({ path: url.pathname, origin: url.origin, cacheControl: 'no-store' });
          return route.fulfill({ contentType: 'font/woff2', headers: { 'cache-control': 'no-store' }, body: fs.readFileSync(fp) });
        }
        unmocked.push('GET ' + url.pathname);
        return route.fulfill({ status: 404, body: 'font not found' });
      }
      if (url.pathname.startsWith('/brand/') || url.pathname === '/favicon.svg') {
        const name = url.pathname === '/favicon.svg' ? 'favicon.svg' : path.basename(url.pathname);
        const fp = path.join(__dirname, '../crates/server/assets/brand', name);
        if (fs.existsSync(fp)) {
          return route.fulfill({ contentType: name.endsWith('.svg') ? 'image/svg+xml' : 'image/png', headers: { 'cache-control': 'no-store' }, body: fs.readFileSync(fp) });
        }
        unmocked.push('GET ' + url.pathname);
        return route.fulfill({ status: 404, body: 'brand asset not found' });
      }
      // The hardware wallet module is never loaded, except in a job that brings a stand-in.
      if (url.pathname.startsWith('/hw/')) return job.hwJs && url.pathname === '/hw/bhwi_wasm.js' ? route.fulfill({ contentType: 'application/javascript', body: job.hwJs }) : route.abort();
      if (url.pathname === '/api/vault/status') return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...activeFx.routes['/api/vault/status'], unlocked: state.getUnlocked() }) });
      const r = respond(activeFx, url, req);
      if (!r) { unmocked.push(req.method() + ' ' + url.pathname + url.search); return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'not mocked: ' + url.pathname }) }); }
      if ((url.pathname === '/api/vault/create' || url.pathname === '/api/vault/open') && r.status === 200) state.setUnlocked(true);
      if (url.pathname === '/api/vault/lock' && r.status === 200) state.setUnlocked(false);
      const rawDelay = delays && (typeof delays === 'function' ? delays(url, req) : delays[url.pathname]);
      const delayMs = typeof rawDelay === 'function' ? rawDelay(url, req) : rawDelay;
      // A delay is a number of milliseconds, or a promise the job settles when it lets go.
      if (delayMs > 0 || (delayMs && typeof delayMs.then === 'function')) {
        await (typeof delayMs === 'number' ? new Promise(resolve => setTimeout(resolve, delayMs)) : delayMs);
        try {
          return await route.fulfill({ status: r.status, contentType: 'application/json', body: JSON.stringify(r.body) });
        } catch (_) {
          return;
        }
      }
      return route.fulfill({ status: r.status, contentType: 'application/json', body: JSON.stringify(r.body) });
    });
  };
  await attachRoutes(context, { getUnlocked: () => unlocked, setUnlocked: v => { unlocked = v; }, trackFonts: true });
  // Loop continuity (living mark 09, first-box-run 17): hold on to an element and the looping
  // animations under it, then, after something redrew the page, read whether it is still the same
  // element with the same Animation objects, still running, with a currentTime that only grew.
  const holdLoops = ({ rootSel }) => {
    const root = document.querySelector(rootSel);
    const anims = root ? root.getAnimations({ subtree: true }).filter(a => a.playState === 'running' && a.effect && a.effect.getTiming().iterations === Infinity) : [];
    window.__heldLoops = { root, anims: anims.map(a => ({ anim: a, time: Number(a.currentTime) || 0, name: a.animationName || '' })) };
    return {
      found: !!root,
      count: anims.length,
      names: window.__heldLoops.anims.map(x => x.name).sort(),
      minTime: anims.length ? Math.min(...window.__heldLoops.anims.map(x => x.time)) : 0,
    };
  };
  const readHeldLoops = ({ rootSel }) => {
    const held = window.__heldLoops || { root: null, anims: [] };
    const root = document.querySelector(rootSel);
    const nowAnims = root ? root.getAnimations({ subtree: true }) : [];
    return {
      sameElement: !!root && root === held.root,
      checks: held.anims.map(x => ({
        name: x.name,
        sameObj: nowAnims.includes(x.anim),
        running: x.anim.playState === 'running',
        beforeTime: Math.round(x.time),
        afterTime: Math.round(Number(x.anim.currentTime) || 0),
        monotonic: (Number(x.anim.currentTime) || 0) > x.time,
      })),
    };
  };
  // first-box-run 17: where the wait line's wave sits against its 28-unit box. Reads the path in the
  // SVG's own units (geometry without the stroke; the round cap adds 0.75) and the slide of its group.
  // With `times`, the looping `ls-wait` animation is paused and stepped to each time (ms into the cycle).
  const measureWaitLine = ({ sel, times }) => {
    const svg = document.querySelector(sel);
    if (!svg) return null;
    const g = svg.querySelector('g'), path = svg.querySelector('path');
    const box = path.getBBox();
    const a = path.getPointAtLength(0), b = path.getPointAtLength(path.getTotalLength());
    const slideOf = () => { const t = getComputedStyle(g).transform; return t && t !== 'none' ? new DOMMatrixReadOnly(t).m41 : 0; };
    const r2 = n => Math.round(n * 100) / 100;
    const at = t => { const dx = slideOf(); return { t, slide: r2(dx), left: r2(box.x + dx), right: r2(box.x + box.width + dx), endA: r2(Math.min(a.x, b.x) + dx), endB: r2(Math.max(a.x, b.x) + dx) }; };
    const loop = g.getAnimations().find(x => x.animationName === 'ls-wait') || null;
    const out = {
      viewBox: svg.getAttribute('viewBox'),
      w: svg.getBoundingClientRect().width, h: svg.getBoundingClientRect().height,
      strokeWidth: getComputedStyle(path).strokeWidth, cap: getComputedStyle(path).strokeLinecap,
      hasLoop: !!loop, duration: loop ? loop.effect.getTiming().duration : null,
      running: svg.getAnimations({ subtree: true }).filter(x => x.playState === 'running').length,
      samples: [],
    };
    if (times && loop) { loop.pause(); for (const t of times) { loop.currentTime = t; out.samples.push(at(t)); } }
    else out.samples.push(at(null));
    return out;
  };
  const inspectMovingMark = sel => {
    const svg = document.querySelector(sel);
    if (!svg) return null;
    const uses = [...svg.querySelectorAll('use')];
    const hrefs = uses.map(u => u.getAttribute('href'));
    const rects = uses.map(u => u.getBoundingClientRect()).filter(r => r.width > 0 || r.height > 0);
    const svgRect = svg.getBoundingClientRect();
    const union = rects.length === 3 ? {
      left: Math.min(...rects.map(r => r.left)),
      top: Math.min(...rects.map(r => r.top)),
      right: Math.max(...rects.map(r => r.right)),
      bottom: Math.max(...rects.map(r => r.bottom)),
    } : null;
    return {
      hasLsMark: svg.classList.contains('ls-mark'),
      viewBox: svg.getAttribute('viewBox'),
      hrefs,
      svgW: +svgRect.width.toFixed(2),
      svgH: +svgRect.height.toFixed(2),
      color: getComputedStyle(svg).color,
      box: union && svgRect.width > 0 && svgRect.height > 0 ? {
        topGap: +(union.top - svgRect.top).toFixed(2),
        leftGap: +(union.left - svgRect.left).toFixed(2),
        rightGap: +(svgRect.right - union.right).toFixed(2),
        bottomGap: +(svgRect.bottom - union.bottom).toFixed(2),
        w: +(union.right - union.left).toFixed(2),
        h: +(union.bottom - union.top).toFixed(2),
      } : null,
    };
  };
  const openSubPage = async ({
    label,
    scenarioName = 'running-mixed',
    scenarioOpts = {},
    viewport = { width: 1440, height: 1000 },
    colorScheme = 'dark',
    reducedMotion,
    fail = null,
    delays = null,
    mutateFx = null,
    autoUnlock = false,
    passphrase = 'sub-page-pass-123!',
    beforeUnlock = null,
  }) => {
    const subFx = scenario(scenarioName, { now: NOW, ...scenarioOpts, ...(fail ? { fail } : {}) });
    if (mutateFx) mutateFx(subFx);
    const subCtx = await browser.newContext({ viewport, colorScheme, ...(reducedMotion ? { reducedMotion } : {}) });
    let subUnlocked = false;
    await attachRoutes(subCtx, { fx: subFx, delays, getUnlocked: () => subUnlocked, setUnlocked: v => { subUnlocked = v; }, trackFonts: false });
    const subPage = await subCtx.newPage();
    const errLabel = label || scenarioName;
    subPage.on('pageerror', e => pageErrors.push(`${errLabel}: ${e.message}`));
    subPage.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) consoleErrors.push(`${errLabel}: ${m.text()}`); });
    await subPage.goto(origin + '/#token=' + token);
    await subPage.waitForSelector('#welcome:not(.hidden)');
    await subPage.waitForFunction(() => document.querySelectorAll('.vault-item').length >= 1);
    const storageBefore = await subPage.evaluate(() => ({
      ls: Object.keys(localStorage).sort(),
      ss: Object.keys(sessionStorage).sort(),
    }));
    if (beforeUnlock) await beforeUnlock(subPage);
    const unlock = async () => {
      await subPage.locator('.vault-item').first().click();
      await subPage.locator('#open-pass').fill(passphrase);
      await subPage.locator('#open-vault-btn').click();
      await subPage.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
    };
    if (autoUnlock) await unlock();
    return { subCtx, subPage, subFx, storageBefore, unlock, setUnlocked: v => { subUnlocked = v; } };
  };
  const dir = path.join(OUT, job.id.replace(/[^A-Za-z0-9._+-]+/g, '_'));
  if (SHOTS) fs.mkdirSync(dir, { recursive: true });
  const shot = async (screen, width) => { if (!SHOTS) return; await page.evaluate(() => document.getElementById('toasts').replaceChildren()); await page.evaluate(() => window.scrollTo(0, 0)); await page.screenshot({ path: path.join(dir, `${screen}-${width}.png`), fullPage: true, animations: 'disabled' }); };
  const smokeDir = path.join(__dirname, '../target/ui-smoke');
  const smokeSweep = async (name, theme, opts = {}) => {
    if (!SHOTS) return;
    fs.mkdirSync(smokeDir, { recursive: true });
    await page.evaluate(() => { const t = document.getElementById('toasts'); if (t) t.replaceChildren(); window.scrollTo(0, 0); });
    await page.screenshot({ path: path.join(smokeDir, `redesign-${name}-${theme}-desktop.png`), fullPage: !opts.viewportOnly, animations: 'disabled' });
    for (const [label, w, h] of [['tablet', 768, 1024], ['phone', 390, 844]]) {
      await page.setViewportSize({ width: w, height: h });
      const ov = await page.evaluate(() => { window.scrollTo(0, 0); return document.documentElement.scrollWidth - document.documentElement.clientWidth; });
      check(ov <= 1, `redesign ${name} (${theme} ${label} ${w}px): zero horizontal overflow (${ov}px)`);
      await page.screenshot({ path: path.join(smokeDir, `redesign-${name}-${theme}-${label}.png`), fullPage: !opts.viewportOnly, animations: 'disabled' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
  };
  // first-box-run 15: the screen as it stands, and the Plan step in both of its views (a
  // locked plan shows a bar in each; a draft and a finished migration in Saved review).
  const centredAt = async (screen, width) => {
    if (screen !== 'plan') return buttonsCentred(page, `${screen}@${width}`);
    const was = await page.locator('#plan-mode-rev').getAttribute('aria-pressed') === 'true' ? 'rev' : 'cfg';
    for (const view of [was === 'rev' ? 'cfg' : 'rev', was]) {
      await page.locator(`#plan-mode-${view}`).click();
      const where = `plan/${view === 'rev' ? 'saved review' : 'configure'}@${width}`;
      await planBarsCentred(page, where, width, PLAN_BARS[job.id] ? PLAN_BARS[job.id][view] || null : undefined);
      await buttonsCentred(page, where);
    }
  };
  const screens = job.screens || SCREEN_IDS;
  const ctx = { mark: null, job };
  const errorsSince = (pe, ce) => { const a = pageErrors.slice(pe), b = consoleErrors.slice(ce); return a.length ? `page error: ${a[0]}` : b.length ? `console error: ${b[0]}` : null; };
  for (const screen of screens) {
    const pe = pageErrors.length, ce = consoleErrors.length;
    ctx.mark = job.fx.fail && FAILURE_MARKS[job.fx.fail] ? FAILURE_MARKS[job.fx.fail][screen] || null : null;
    try {
      if (screen === 'overview' && !unlocked) {
        unlocked = true;
        await page.evaluate(() => init(true));
        await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 10000 });
        await page.waitForFunction(() => {
          const h = document.getElementById('dash-headline-n');
          const bento = document.getElementById('dash-bento');
          return h && h.textContent !== 'Reading' && bento && !bento.classList.contains('hidden');
        }, null, { timeout: 10000 });
        await page.waitForFunction(() => connState !== 'testing' && !torRetryTimer, null, { timeout: 10000 }).catch(() => {});
        await page.evaluate(() => stopLiveUpdates());
      }
      await SCREENS[screen](page, fx, ctx);
      for (const width of WIDTHS) {
        if (width !== 1440) await page.setViewportSize({ width, height: 844 });
        await layoutInvariants(page, `${screen}@${width}`);
        await shot(screen, width);
        if (CENTRED_SCREENS.includes(screen)) await centredAt(screen, width);
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      if (job.themeExpect === 'light') {
        const { bg, fg } = await page.evaluate(() => { const s = getComputedStyle(document.body); return { bg: s.backgroundColor, fg: s.color }; });
        eq(bg, 'rgb(242, 240, 235)', 'light theme: body ground');
        eq(fg, 'rgb(14, 13, 12)', 'light theme: body ink');
      }
      if (job.themeExpect === 'dark') {
        const { bg, fg } = await page.evaluate(() => { const s = getComputedStyle(document.body); return { bg: s.backgroundColor, fg: s.color }; });
        eq(bg, 'rgb(11, 10, 9)', 'dark theme: body ground');
        eq(fg, 'rgba(255, 255, 255, 0.92)', 'dark theme: body ink');
      }
      if (job.storedTheme && screen === 'welcome') {
        // Under system dark scheme, set stored choice to light, verify it overrides system,
        // reload the page, and verify it survives reload; then reset to system.
        await page.evaluate(() => setTheme('light'));
        const beforeReload = await page.evaluate(() => ({
          stored: localStorage.getItem('longship_theme'),
          attr: document.documentElement.dataset.theme,
          bg: getComputedStyle(document.body).backgroundColor,
        }));
        eq(beforeReload.stored, 'light', 'stored theme: localStorage value');
        eq(beforeReload.attr, 'light', 'stored theme: data-theme attribute');
        eq(beforeReload.bg, 'rgb(242, 240, 235)', 'stored theme: light ground applied');
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.waitForSelector('#welcome');
        const afterReload = await page.evaluate(() => ({
          stored: localStorage.getItem('longship_theme'),
          attr: document.documentElement.dataset.theme,
          bg: getComputedStyle(document.body).backgroundColor,
        }));
        eq(afterReload.stored, 'light', 'stored theme after reload: localStorage preserved');
        eq(afterReload.attr, 'light', 'stored theme after reload: data-theme preserved');
        eq(afterReload.bg, 'rgb(242, 240, 235)', 'stored theme after reload: light ground preserved');
        await page.evaluate(() => setTheme('system'));
        const backToSystem = await page.evaluate(() => ({
          attr: document.documentElement.dataset.theme || null,
          bg: getComputedStyle(document.body).backgroundColor,
        }));
        eq(backToSystem.attr, null, 'stored theme reset: data-theme cleared');
        eq(backToSystem.bg, 'rgb(11, 10, 9)', 'stored theme reset: dark system ground restored');
      }
      if (job.checkFonts && screen === 'overview') {
        const fontInfo = await page.evaluate(async () => {
          await document.fonts.ready;
          const loaded = [...document.fonts].filter(f => f.status === 'loaded').map(f => f.family.replace(/^"|"$/g, ''));
          const bodyFont = getComputedStyle(document.body).fontFamily;
          const h1 = document.querySelector('#s-dash .page-heading h1, h1');
          const h1Font = h1 ? getComputedStyle(h1).fontFamily : '';
          const mono = document.querySelector('#s-dash .num, .mono');
          const monoFont = mono ? getComputedStyle(mono).fontFamily : '';
          return { loaded: [...new Set(loaded)], bodyFont, h1Font, monoFont };
        });
        check(fontResponses.length >= 3, `fonts: expected >=3 font fetches from this origin, got ${fontResponses.length}`);
        check(fontResponses.every(r => r.origin === origin && r.cacheControl === 'no-store'), 'fonts: all served from this origin with no-store');
        check(fontInfo.loaded.includes('Space Grotesk'), `fonts: Space Grotesk not loaded (${fontInfo.loaded.join(', ')})`);
        check(fontInfo.loaded.includes('DM Sans'), `fonts: DM Sans not loaded (${fontInfo.loaded.join(', ')})`);
        check(fontInfo.loaded.includes('IBM Plex Mono'), `fonts: IBM Plex Mono not loaded (${fontInfo.loaded.join(', ')})`);
        check(/^"?Space Grotesk"?\s*,\s*"?DM Sans"?/i.test(fontInfo.h1Font), `fonts: heading should use Space Grotesk with DM Sans fallback, got ${fontInfo.h1Font}`);
        check(/^"?DM Sans"?/i.test(fontInfo.bodyFont), `fonts: body should use DM Sans, got ${fontInfo.bodyFont}`);
        check(/^"?IBM Plex Mono"?/i.test(fontInfo.monoFont), `fonts: mono should use IBM Plex Mono, got ${fontInfo.monoFont}`);
      }
      if (job.checkShell && screen === 'overview') {
        const shellInfo = await page.evaluate(() => {
          const side = document.getElementById('nav');
          const sideRect = side ? side.getBoundingClientRect() : null;
          const sideCs = side ? getComputedStyle(side) : null;
          const navBtns = [...document.querySelectorAll('#nav button.nv')];
          const grpLabels = [...document.querySelectorAll('#nav .grp')].map(g => g.textContent.trim());
          const bodyInk = getComputedStyle(document.body).color;
          const favicon = document.querySelector('link[rel="icon"]');
          const lockBtn = document.getElementById('lock-btn');
          const switchBtn = document.getElementById('switch-vault-btn');
          const collapseBtn = document.getElementById('sidebar-collapse-btn');
          const healthEl = document.getElementById('sidebar-health');
          const healthCs = healthEl ? getComputedStyle(healthEl) : null;
          const healthRect = healthEl ? healthEl.getBoundingClientRect() : null;
          const themeEl = document.getElementById('sidebar-theme');
          const themeRect = themeEl ? themeEl.getBoundingClientRect() : null;
          const themeBtns = themeEl ? [...themeEl.querySelectorAll('[data-theme-choice]')].map(b => {
            const r = b.getBoundingClientRect();
            return {
              choice: b.dataset.themeChoice,
              text: b.textContent.trim(),
              pressed: b.getAttribute('aria-pressed'),
              w: Math.round(r.width),
              h: Math.round(r.height),
              right: Math.round(r.right),
              clipped: b.scrollWidth > b.clientWidth + 1,
            };
          }) : [];
          const sideNavRect = document.getElementById('sidebar-nav')?.getBoundingClientRect() || null;
          const connHealth = document.getElementById('connection-health');
          const connName = document.getElementById('connection-name');
          const schedVal = document.getElementById('health-sched-val');
          const vaultName = document.getElementById('workspace-vault');
          return {
            sideWidth: sideRect ? Math.round(sideRect.width) : 0,
            sideRight: sideRect ? Math.round(sideRect.right) : 0,
            sideOverflow: sideCs ? sideCs.overflow : '',
            healthOverflow: healthCs ? healthCs.overflow : '',
            themeVisible: !!themeRect && themeRect.width > 0 && themeRect.height > 0,
            themeAboveHealth: !!themeRect && !!healthRect && themeRect.bottom <= healthRect.top + 1,
            themeBelowNav: !!themeRect && !!sideNavRect && themeRect.top >= sideNavRect.bottom - 1,
            themeBtns,
            groups: grpLabels,
            labels: navBtns.map(b => b.querySelector('.nv-lbl')?.textContent.trim() || ''),
            tags: navBtns.map(b => b.tagName),
            current: navBtns.filter(b => b.getAttribute('aria-current') === 'page').map(b => b.dataset.s),
            bodyInk,
            faviconHref: favicon ? favicon.getAttribute('href') : null,
            hasIds: ['net', 'tor-badge', 'mig-chip', 'workspace-vault', 'lock-btn'].every(id => !!document.getElementById(id)),
            vaultVisible: !!vaultName && vaultName.getBoundingClientRect().width > 0 && vaultName.textContent.trim().length > 0,
            lockVisible: !!lockBtn && !lockBtn.classList.contains('hidden') && lockBtn.getBoundingClientRect().height >= 32,
            switchVisible: !!switchBtn && !switchBtn.classList.contains('hidden') && switchBtn.getBoundingClientRect().height >= 32,
            collapseVisible: !!collapseBtn && collapseBtn.getBoundingClientRect().width > 0,
            nodeVisible: !!connName && connName.getBoundingClientRect().width > 0,
            torVisible: !!connHealth && connHealth.getBoundingClientRect().width > 0 && getComputedStyle(connHealth).display !== 'none',
            schedVisible: !!schedVal && schedVal.getBoundingClientRect().width > 0,
            overviewBadge: document.querySelector('[data-nav-badge="dash"]')?.textContent.trim() || '',
            activityBadge: document.querySelector('[data-nav-badge="activity"]')?.textContent.trim() || '',
            signBadge: document.querySelector('[data-nav-badge="step-3"]')?.textContent.trim() || '',
            visibleRailOnly: [...document.querySelectorAll('.rb.rl-only, .dot.rl-dot')].filter(el => el.getClientRects().length > 0).length,
          };
        });
        shellInfo.sidebarMark = await page.evaluate(inspectMovingMark, '#app-brand .brand-mark-svg');
        shellInfo.phoneMark = await page.evaluate(inspectMovingMark, '#phone-top .brand-mark-svg');
        eq(shellInfo.sideWidth, 248, 'shell: desktop left sidebar width is 248px');
        eq(shellInfo.visibleRailOnly, 0, 'shell: rail-only controls/dots hidden in full desktop sidebar');
        check(shellInfo.sideOverflow !== 'hidden' && shellInfo.healthOverflow !== 'hidden', `shell: sidebar must not clip focus rings with overflow:hidden (${shellInfo.sideOverflow}/${shellInfo.healthOverflow})`);
        same(shellInfo.groups, ['move', 'watch', 'more'], 'shell: three nav groups');
        same(shellInfo.labels, ['wallets', 'plan', 'sign', 'start', 'overview', 'timeline', 'activity', 'connection', 'wallet tools', 'settings', 'help & privacy'], 'shell: all 11 nav items in order with connection first under more');
        check(shellInfo.tags.every(t => t === 'BUTTON' || t === 'A'), 'shell: nav items are real buttons or links');
        same(shellInfo.current, ['dash'], 'shell: overview marked with aria-current="page"');
        const EXPECTED_MARK_HREFS = ['#ls-hull', '#ls-mast', '#ls-sail'];
        check(
          !!shellInfo.sidebarMark
            && shellInfo.sidebarMark.hasLsMark
            && shellInfo.sidebarMark.viewBox === '40 43 488 582'
            && JSON.stringify(shellInfo.sidebarMark.hrefs) === JSON.stringify(EXPECTED_MARK_HREFS)
            && shellInfo.sidebarMark.svgW >= 20 && shellInfo.sidebarMark.svgH >= 20,
          `shell: inline 26px ship mark rendered in sidebar from three shapes (${JSON.stringify(shellInfo.sidebarMark)})`,
        );
        check(
          !!shellInfo.sidebarMark?.box
            && shellInfo.sidebarMark.box.w > 0 && shellInfo.sidebarMark.box.h > 0
            && shellInfo.sidebarMark.box.topGap >= -0.5
            && shellInfo.sidebarMark.box.leftGap >= -0.5
            && Math.abs(shellInfo.sidebarMark.box.leftGap - shellInfo.sidebarMark.box.rightGap) <= 1,
          `shell: ship mark drawing fits and is centred inside its svg box (${JSON.stringify(shellInfo.sidebarMark?.box)})`,
        );
        eq(shellInfo.sidebarMark?.color, shellInfo.bodyInk, 'shell: inline mark inherits ink color');
        check(
          !!shellInfo.phoneMark
            && shellInfo.phoneMark.hasLsMark
            && shellInfo.phoneMark.viewBox === '40 43 488 582'
            && JSON.stringify(shellInfo.phoneMark.hrefs) === JSON.stringify(EXPECTED_MARK_HREFS),
          `shell: phone top-bar ship mark uses ls-mark and three shapes (${JSON.stringify(shellInfo.phoneMark)})`,
        );
        eq(shellInfo.phoneMark?.color, shellInfo.bodyInk, 'shell: phone top-bar mark inherits ink color');
        eq(shellInfo.faviconHref, '/brand/favicon.svg', 'shell: favicon linked');
        check(shellInfo.hasIds, 'shell: key vault & status DOM IDs preserved');
        check(shellInfo.vaultVisible, 'shell: active vault name visibly rendered');
        check(shellInfo.lockVisible && shellInfo.switchVisible, 'shell: Lock and Switch vault buttons visible');
        check(shellInfo.collapseVisible, 'shell: collapse-to-icons button visible');
        check(shellInfo.nodeVisible && shellInfo.torVisible && shellInfo.schedVisible, 'shell: Node, Tor, and Scheduler health text visibly rendered');
        check(shellInfo.themeVisible, 'shell: sidebar 3-way theme toggle visible');
        check(shellInfo.themeAboveHealth && shellInfo.themeBelowNav, 'shell: sidebar theme toggle sits below nav and directly above .health divider');
        same(shellInfo.themeBtns.map(b => b.choice), ['system', 'dark', 'light'], 'shell: sidebar theme toggle has System, Dark, Light');
        same(shellInfo.themeBtns.map(b => b.text), ['System', 'Dark', 'Light'], 'shell: sidebar theme toggle labels');
        check(shellInfo.themeBtns.every(b => !b.clipped && b.right <= shellInfo.sideRight), `shell: sidebar theme buttons fit inside 248px (${JSON.stringify(shellInfo.themeBtns)})`);
        // Sidebar theme toggle persists across reload and stays synced with Settings -> Appearance.
        await page.locator('#sidebar-theme [data-theme-choice="light"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'shell theme: sidebar Light sets data-theme');
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'light', 'shell theme: sidebar Light persists in localStorage');
        eq(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(242, 240, 235)', 'shell theme: sidebar Light ground applied');
        eq(await page.locator('#sidebar-theme [data-theme-choice="light"]').getAttribute('aria-pressed'), 'true', 'shell theme: sidebar Light marked pressed');
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 10000 });
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'shell theme: Light persists across reload');
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'light', 'shell theme: localStorage persists across reload');
        eq(await page.locator('#sidebar-theme [data-theme-choice="light"]').getAttribute('aria-pressed'), 'true', 'shell theme: sidebar Light stays pressed after reload');
        await page.locator('#nav button.nv[data-s="settings"]').click();
        eq(await page.locator('#s-settings [data-theme-choice="light"]').getAttribute('aria-pressed'), 'true', 'shell theme: Settings Appearance synced with sidebar Light');
        await page.locator('#s-settings [data-theme-choice="dark"]').click();
        eq(await page.locator('#sidebar-theme [data-theme-choice="dark"]').getAttribute('aria-pressed'), 'true', 'shell theme: sidebar synced with Settings Dark');
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'dark', 'shell theme: Settings Dark sets data-theme');
        await page.locator('#sidebar-theme [data-theme-choice="system"]').click();
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), null, 'shell theme: sidebar System clears localStorage');
        eq(await page.evaluate(() => document.documentElement.dataset.theme || null), null, 'shell theme: sidebar System clears data-theme');
        eq(await page.locator('#s-settings [data-theme-choice="system"]').getAttribute('aria-pressed'), 'true', 'shell theme: Settings synced with sidebar System');
        await page.locator('#nav button.nv[data-s="dash"]').click();
        eq(await page.locator('#s-dash').isVisible(), true, 'shell theme: returned to overview');
        check(/need you/.test(shellInfo.overviewBadge), `shell: overview live badge shows need you (${JSON.stringify(shellInfo.overviewBadge)})`);
        check(/error/.test(shellInfo.activityBadge), `shell: activity live badge shows errors (${JSON.stringify(shellInfo.activityBadge)})`);
        check(/\d+ of \d+/.test(shellInfo.signBadge), `shell: sign live badge shows K of N (${JSON.stringify(shellInfo.signBadge)})`);
        // Collapse sidebar to 68px icon rail, verify persistence across reload, rail theme button, then restore.
        await page.locator('#sidebar-collapse-btn').click();
        eq(await page.evaluate(() => localStorage.getItem('longship_sidebar')), 'icons', 'shell: sidebar collapse saved in localStorage');
        eq(Math.round((await page.locator('#nav').boundingBox()).width), 68, 'shell: collapsed desktop rail width is 68px');
        eq(await page.locator('#sidebar-theme').isVisible(), false, 'shell rail: full 3-way theme toggle hidden in 68px rail');
        const railTheme = await page.evaluate(() => {
          const btn = document.getElementById('rail-theme-btn');
          const node = document.getElementById('rail-node-btn');
          const r = btn ? btn.getBoundingClientRect() : null;
          const nr = node ? node.getBoundingClientRect() : null;
          const icon = btn?.querySelector('use')?.getAttribute('href') || '';
          return {
            vis: !!r && r.width > 0 && r.height > 0,
            w: r ? Math.round(r.width) : 0,
            h: r ? Math.round(r.height) : 0,
            aboveNode: !!r && !!nr && r.bottom <= nr.top + 1,
            label: btn?.getAttribute('aria-label') || '',
            title: btn?.getAttribute('title') || '',
            icon,
          };
        });
        check(railTheme.vis && railTheme.w >= 44 && railTheme.h >= 44, `shell rail: theme button visible >=44x44px (${JSON.stringify(railTheme)})`);
        check(railTheme.aboveNode, 'shell rail: theme button sits directly above Health icons');
        eq(railTheme.label, 'Theme: System — switch theme', 'shell rail: initial theme aria-label');
        eq(railTheme.title, 'Theme: System — switch theme', 'shell rail: initial theme title');
        eq(railTheme.icon, '#ic-theme-system', 'shell rail: initial system theme icon');
        await page.locator('#rail-theme-btn').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'dark', 'shell rail: 1st click cycles system -> dark');
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: Dark — switch theme', 'shell rail: dark aria-label');
        eq(await page.locator('#rail-theme-btn').getAttribute('title'), 'Theme: Dark — switch theme', 'shell rail: dark title');
        eq(await page.locator('#rail-theme-btn use').getAttribute('href'), '#ic-theme-dark', 'shell rail: dark icon');
        await page.locator('#rail-theme-btn').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'shell rail: 2nd click cycles dark -> light');
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'light', 'shell rail: light persisted');
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: Light — switch theme', 'shell rail: light aria-label');
        eq(await page.locator('#rail-theme-btn').getAttribute('title'), 'Theme: Light — switch theme', 'shell rail: light title');
        eq(await page.locator('#rail-theme-btn use').getAttribute('href'), '#ic-theme-light', 'shell rail: light icon');
        await page.locator('#rail-theme-btn').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme || null), null, 'shell rail: 3rd click cycles light -> system');
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), null, 'shell rail: system clears localStorage');
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: System — switch theme', 'shell rail: back to system aria-label');
        eq(await page.locator('#rail-theme-btn use').getAttribute('href'), '#ic-theme-system', 'shell rail: back to system icon');
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 10000 });
        eq(await page.evaluate(() => document.documentElement.dataset.sidebar), 'icons', 'shell: collapsed sidebar persists across reload');
        eq(Math.round((await page.locator('#nav').boundingBox()).width), 68, 'shell: 68px icon rail persists across reload');
        await page.locator('#rail-expand-btn').click();
        eq(await page.evaluate(() => localStorage.getItem('longship_sidebar')), 'full', 'shell: sidebar expand saved in localStorage');
        eq(Math.round((await page.locator('#nav').boundingBox()).width), 248, 'shell: expanded desktop sidebar restored to 248px');
        // Keyboard navigation across sidebar items
        await page.locator('#nav button.nv[data-s="viz"]').focus();
        await page.keyboard.press('Enter');
        eq(await page.locator('#s-viz').isVisible(), true, 'shell: keyboard Enter opens timeline');
        eq(await page.locator('#nav button.nv[data-s="viz"]').getAttribute('aria-current'), 'page', 'shell: timeline gets aria-current');
        await page.locator('#nav button.nv[data-s="dash"]').focus();
        await page.keyboard.press('Space');
        eq(await page.locator('#s-dash').isVisible(), true, 'shell: keyboard Space returns to overview');
        await page.evaluate(() => stopLiveUpdates());
      }
      if (job.checkTabletShell && screen === 'overview') {
        await page.setViewportSize({ width: 768, height: 1024 });
        const tablet = await page.evaluate(() => {
          const nav = document.getElementById('nav').getBoundingClientRect();
          const btns = [...document.querySelectorAll('#nav button.nv, #rail-vault-btn, #rail-theme-btn, #rail-node-btn, #rail-tor-btn, #rail-lock-btn')]
            .filter(el => el.getClientRects().length)
            .map(el => {
              const r = el.getBoundingClientRect();
              return { id: el.id || el.dataset.s || '', w: Math.round(r.width), h: Math.round(r.height), label: el.getAttribute('aria-label') || '' };
            });
          const themeBtn = document.getElementById('rail-theme-btn');
          const nodeBtn = document.getElementById('rail-node-btn');
          const tr = themeBtn ? themeBtn.getBoundingClientRect() : null;
          const nr = nodeBtn ? nodeBtn.getBoundingClientRect() : null;
          const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
          return {
            width: Math.round(nav.width),
            btns,
            overflow,
            themeAboveNode: !!tr && !!nr && tr.width >= 44 && tr.height >= 44 && tr.bottom <= nr.top + 1,
          };
        });
        eq(tablet.width, 68, 'tablet shell: automatic 68px icon rail at 768px');
        check(tablet.btns.length >= 16, `tablet shell: expected >=16 rail controls incl. connection & theme buttons, got ${tablet.btns.length}`);
        check(tablet.btns.some(b => b.id === 'connection' && b.label === 'Connection' && b.w >= 44 && b.h >= 44), 'tablet shell: 44x44px Connection icon button with aria-label="Connection"');
        check(tablet.btns.every(b => b.w >= 44 && b.h >= 44), `tablet shell: every rail button >=44x44px (${JSON.stringify(tablet.btns.filter(b => b.w < 44 || b.h < 44))})`);
        check(tablet.btns.every(b => b.label.length > 0), 'tablet shell: every rail button has an aria-label');
        check(tablet.themeAboveNode, 'tablet shell: 44x44px rail theme button sits above Health icons');
        check(tablet.overflow <= 1, `tablet shell: no horizontal overflow at 768px (${tablet.overflow}px)`);
        // Cycle theme on tablet 68px rail: system -> dark -> light -> system
        await page.locator('#rail-theme-btn').click();
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: Dark — switch theme', 'tablet rail: cycles to Dark');
        await page.locator('#rail-theme-btn').click();
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: Light — switch theme', 'tablet rail: cycles to Light');
        await page.locator('#rail-theme-btn').click();
        eq(await page.locator('#rail-theme-btn').getAttribute('aria-label'), 'Theme: System — switch theme', 'tablet rail: cycles back to System');
        await shot('shell-tablet', 768);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkPhoneShell && screen === 'overview') {
        await page.setViewportSize({ width: 390, height: 844 });
        const phone = await page.evaluate(() => {
          const top = document.getElementById('phone-top').getBoundingClientRect();
          const tabbar = document.getElementById('phone-tabbar').getBoundingClientRect();
          const lock = document.getElementById('phone-lock-btn').getBoundingClientRect();
          const health = document.getElementById('phone-health-btn').getBoundingClientRect();
          const tabs = [...document.querySelectorAll('#phone-tabbar .tb')].map(b => {
            const r = b.getBoundingClientRect();
            return { text: b.textContent.trim(), w: Math.round(r.width), h: Math.round(r.height) };
          });
          const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
          return {
            topH: Math.round(top.height),
            tabbar: { top: Math.round(tabbar.top), bottom: Math.round(tabbar.bottom), h: Math.round(tabbar.height) },
            lock: { top: Math.round(lock.top), w: Math.round(lock.width), h: Math.round(lock.height) },
            health: { w: Math.round(health.width), h: Math.round(health.height) },
            tabs,
            overflow,
            bodyInk: getComputedStyle(document.body).color,
          };
        });
        phone.phoneMark = await page.evaluate(inspectMovingMark, '#phone-top .brand-mark-svg');
        eq(phone.topH, 56, 'phone shell: top bar height is 56px');
        check(
          !!phone.phoneMark
            && phone.phoneMark.hasLsMark
            && phone.phoneMark.viewBox === '40 43 488 582'
            && JSON.stringify(phone.phoneMark.hrefs) === JSON.stringify(['#ls-hull', '#ls-mast', '#ls-sail'])
            && phone.phoneMark.svgW >= 20 && phone.phoneMark.svgH >= 20,
          `phone shell: inline 26px ship mark rendered in phone top bar from three shapes (${JSON.stringify(phone.phoneMark)})`,
        );
        check(
          !!phone.phoneMark?.box
            && phone.phoneMark.box.w > 0 && phone.phoneMark.box.h > 0
            && phone.phoneMark.box.topGap >= -0.5
            && phone.phoneMark.box.leftGap >= -0.5
            && Math.abs(phone.phoneMark.box.leftGap - phone.phoneMark.box.rightGap) <= 1,
          `phone shell: ship mark drawing fits and is centred inside its svg box (${JSON.stringify(phone.phoneMark?.box)})`,
        );
        eq(phone.phoneMark?.color, phone.bodyInk, 'phone shell: phone top-bar mark inherits ink color');
        check(phone.tabbar.top > 700 && phone.tabbar.bottom >= 840 && phone.tabbar.h === 68, `phone shell: 68px tabbar along bottom (${JSON.stringify(phone.tabbar)})`);
        same(phone.tabs.map(b => b.text), ['move', 'overview', 'timeline', 'activity', 'more'], 'phone shell: five tabs in bottom bar');
        check(phone.tabs.every(b => b.w >= 44 && b.h >= 44), `phone shell: bottom tab targets >=44px (${JSON.stringify(phone.tabs)})`);
        check(phone.lock.top < 56 && phone.lock.w >= 44 && phone.lock.h >= 44, `phone shell: lock >=44x44px in top bar (${JSON.stringify(phone.lock)})`);
        check(phone.health.w >= 44 && phone.health.h >= 44, `phone shell: health button >=44x44px in top bar (${JSON.stringify(phone.health)})`);
        check(phone.overflow <= 1, `phone shell: no horizontal overflow at 390px (${phone.overflow}px)`);
        await shot('shell-phone', 390);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkPhoneDrawer && screen === 'overview') {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.locator('#tab-more').click();
        eq(await page.locator('#tab-more').getAttribute('aria-expanded'), 'true', 'phone drawer: aria-expanded true when open');
        eq(await page.locator('#nav').isVisible(), true, 'phone drawer: sidebar drawer visible');
        eq(await page.locator('#phone-scrim').isVisible(), true, 'phone drawer: scrim visible');
        const drawer = await page.evaluate(() => {
          const r = document.getElementById('nav').getBoundingClientRect();
          const ctrls = [...document.querySelectorAll('#nav button')]
            .filter(el => el.getClientRects().length)
            .map(el => {
              const b = el.getBoundingClientRect();
              return { id: el.id || el.dataset.s || '', w: Math.round(b.width), h: Math.round(b.height) };
            });
          const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
          const themeEl = document.getElementById('sidebar-theme');
          const healthEl = document.getElementById('sidebar-health');
          const themeRect = themeEl ? themeEl.getBoundingClientRect() : null;
          const healthRect = healthEl ? healthEl.getBoundingClientRect() : null;
          const themeBtns = themeEl ? [...themeEl.querySelectorAll('[data-theme-choice]')].map(b => {
            const br = b.getBoundingClientRect();
            return { choice: b.dataset.themeChoice, w: Math.round(br.width), h: Math.round(br.height) };
          }) : [];
          return {
            width: Math.round(r.width),
            ctrls,
            overflow,
            themeVisible: !!themeRect && themeRect.width > 0 && themeRect.height > 0,
            themeAboveHealth: !!themeRect && !!healthRect && themeRect.bottom <= healthRect.top + 1,
            themeBtns,
          };
        });
        eq(drawer.width, 312, 'phone drawer: width is 312px');
        check(drawer.ctrls.every(c => c.h >= 44 && c.w >= 44), `phone drawer: every button >=44px (${JSON.stringify(drawer.ctrls.filter(c => c.h < 44 || c.w < 44))})`);
        check(drawer.themeVisible && drawer.themeAboveHealth, 'phone drawer: 3-way theme toggle visible directly above .health divider');
        same(drawer.themeBtns.map(b => b.choice), ['system', 'dark', 'light'], 'phone drawer: theme toggle has System, Dark, Light');
        check(drawer.themeBtns.every(b => b.w >= 44 && b.h >= 44), `phone drawer: theme buttons >=44x44px (${JSON.stringify(drawer.themeBtns)})`);
        check(drawer.overflow <= 1, `phone drawer: no horizontal overflow at 390px (${drawer.overflow}px)`);
        // Toggle theme directly inside the phone drawer
        await page.locator('#sidebar-theme [data-theme-choice="light"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'phone drawer: Light sets data-theme');
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), 'light', 'phone drawer: Light persisted');
        await page.locator('#sidebar-theme [data-theme-choice="dark"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'dark', 'phone drawer: Dark sets data-theme');
        await page.locator('#sidebar-theme [data-theme-choice="system"]').click();
        eq(await page.evaluate(() => localStorage.getItem('longship_theme')), null, 'phone drawer: System clears override');
        await shot('shell-phone-drawer', 390);
        // Escape closes drawer
        await page.keyboard.press('Escape');
        eq(await page.locator('#nav').isVisible(), false, 'phone drawer: Escape closes drawer');
        eq(await page.locator('#tab-more').getAttribute('aria-expanded'), 'false', 'phone drawer: aria-expanded false after Escape');
        // Open drawer and navigate to settings, verify Theme & Sidebar switches
        await page.locator('#tab-more').click();
        await page.locator('#nav button.nv[data-s="settings"]').click();
        eq(await page.locator('#s-settings').isVisible(), true, 'phone drawer: settings opens #s-settings');
        eq(await page.locator('#nav').isVisible(), false, 'phone drawer: closes after navigation');
        for (const mode of ['system', 'dark', 'light']) {
          eq(await page.locator(`#s-settings [data-theme-choice="${mode}"]`).isVisible(), true, `settings: theme ${mode} button visible`);
        }
        await page.locator('#s-settings [data-theme-choice="light"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'settings: clicking light sets data-theme="light"');
        eq(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(242, 240, 235)', 'settings: light ground applied');
        await page.locator('#s-settings [data-theme-choice="dark"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), 'dark', 'settings: clicking dark sets data-theme="dark"');
        await page.locator('#s-settings [data-theme-choice="system"]').click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme || null), null, 'settings: clicking system clears data-theme');
        // Navigate to Connection, Wallet tools and Help & privacy from drawer
        await page.locator('#tab-more').click();
        await page.locator('#nav button.nv[data-s="connection"]').click();
        eq(await page.locator('#s-connection').isVisible(), true, 'phone drawer: connection opens #s-connection');
        eq(await page.locator('#nav').isVisible(), false, 'phone drawer: closes after connection navigation');
        await page.locator('#tab-more').click();
        await page.locator('#nav button.nv[data-s="tools"]').click();
        eq(await page.locator('#s-tools').isVisible(), true, 'phone drawer: wallet tools opens #s-tools');
        await page.locator('#tab-more').click();
        await page.locator('#nav button.nv[data-s="help"]').click();
        eq(await page.locator('#s-help').isVisible(), true, 'phone drawer: help & privacy opens #s-help');
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkHealthLabels && screen === 'overview') {
        const exp = job.checkHealthLabels;
        const measureHealth = async (where) => {
          const info = await page.evaluate(() => {
            const nav = document.getElementById('nav')?.getBoundingClientRect();
            const vals = [
              ['node', document.getElementById('connection-name')],
              ['tor', document.getElementById('connection-health')],
              ['sched', document.getElementById('health-sched-val')],
            ].map(([k, el]) => {
              const r = el ? el.getBoundingClientRect() : null;
              const cs = el ? getComputedStyle(el) : null;
              return {
                k,
                text: el ? el.textContent.trim() : '',
                vis: !!r && r.width > 0 && r.height > 0 && cs?.display !== 'none',
                w: r ? Math.round(r.width) : 0,
                h: r ? Math.round(r.height) : 0,
                right: r ? Math.round(r.right) : 0,
                scrollW: el ? el.scrollWidth : 0,
                clientW: el ? el.clientWidth : 0,
                clipped: el ? el.scrollWidth > el.clientWidth + 1 : true,
              };
            });
            return { navW: nav ? Math.round(nav.width) : 0, navRight: nav ? Math.round(nav.right) : 0, vals };
          });
          for (const v of info.vals) {
            check(v.vis, `${where} health ${v.k}: visibly rendered (${JSON.stringify(v)})`);
            check(!v.clipped, `${where} health ${v.k}: no horizontal clipping ("${v.text}", scrollW=${v.scrollW} clientW=${v.clientW})`);
            check(v.h <= 24, `${where} health ${v.k}: single-line height <=24px ("${v.text}", h=${v.h})`);
            check(v.right <= info.navRight + 1, `${where} health ${v.k}: fits within sidebar (${v.right} <= ${info.navRight})`);
          }
          const byKey = Object.fromEntries(info.vals.map(v => [v.k, v.text]));
          if (exp.node) eq(byKey.node, exp.node, `${where} health node label`);
          if (exp.tor) eq(byKey.tor, exp.tor, `${where} health tor label`);
          if (exp.sched) eq(byKey.sched, exp.sched, `${where} health scheduler label`);
          if (exp.schedRe) check(exp.schedRe.test(byKey.sched), `${where} health scheduler label matches ${exp.schedRe} (got ${JSON.stringify(byKey.sched)})`);
        };
        await measureHealth('desktop 248px');
        // Click Node/Tor trigger to verify full diagnostic detail & Manage connection → link in #connection-popover
        await page.locator('#tor-badge').click();
        eq(await page.locator('#connection-popover').isVisible(), true, 'health popover: opens on click');
        const popDetail = (await page.locator('#connection-detail').textContent()).trim();
        if (exp.popoverRe) check(exp.popoverRe.test(popDetail), `health popover: preserves full detail (got ${JSON.stringify(popDetail)})`);
        eq(await page.locator('#connection-popover-manage').isVisible(), true, 'health popover: Manage connection button visible');
        eq((await page.locator('#connection-popover-manage').textContent()).trim(), 'Manage connection →', 'health popover: Manage connection button label');
        await page.keyboard.press('Escape');
        eq(await page.locator('#connection-popover').isVisible(), false, 'health popover: closes on Escape');
        await page.locator('#tor-badge').click();
        await page.locator('#connection-popover-manage').click();
        eq(await page.locator('#s-connection').isVisible(), true, 'health popover: Manage connection navigates to #s-connection');
        eq(await page.locator('#connection-popover').isVisible(), false, 'health popover: closes after navigating to connection');
        await page.locator('#nav button.nv[data-s="dash"]').click();
        eq(await page.locator('#s-dash').isVisible(), true, 'health popover: returned to overview');
        // Verify non-clipping health labels inside 312px phone drawer too
        await page.setViewportSize({ width: 390, height: 844 });
        await page.locator('#tab-more').click();
        eq(await page.locator('#nav').isVisible(), true, 'health phone drawer: opens');
        await measureHealth('phone 312px drawer');
        await page.keyboard.press('Escape');
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkTextPass) {
        eq(await count(page, '#limits-banner'), 0, `${screen}: no limits banner in DOM`);
        eq(await count(page, '.eyebrow'), 0, `${screen}: no eyebrow elements in DOM`);
        eq(await page.evaluate(() => typeof dismissLimits), 'undefined', `${screen}: dismissLimits removed`);
        if (screen === 'welcome') {
          const h1 = (await text(page, '#welcome h1')).trim();
          check(h1.length > 0 && h1 === h1.toLowerCase(), `welcome: lowercase h1 (${JSON.stringify(h1)})`);
          eq(await count(page, '#welcome .gate-tagline'), 0, 'welcome: tagline removed');
          const lead = (await text(page, '#welcome .gate-lead')).trim();
          check(lead.length > 0 && !/\.\s+[A-Z]/.test(lead), `welcome: one sentence under heading (${JSON.stringify(lead)})`);
        } else {
          const title = (await text(page, '#page-title')).trim();
          check(title.length > 0 && title === title.toLowerCase(), `${screen}: lowercase page heading (${JSON.stringify(title)})`);
          check(!/step \d/i.test(title), `${screen}: heading does not name a step number (${JSON.stringify(title)})`);
          eq(await count(page, '.page-heading p'), 1, `${screen}: exactly one paragraph under heading`);
          const desc = (await text(page, '#page-description')).trim();
          check(desc.length > 0 && !/\.\s+[A-Z]/.test(desc), `${screen}: one sentence under heading (${JSON.stringify(desc)})`);
        }
      }
      if (job.checkLimitsDecision) {
        const expectedLimits = [
          'Every transaction is public on-chain.',
          'not CoinJoin and does not hide the transaction graph',
          'Total outputs plus fees still equal the migrated inputs',
          'resourced chain-analysis adversary can still cluster',
          'Tor hides your IP from servers without changing what the chain shows',
          'Combining outputs from different old coins later',
        ];
        if (screen === 'plan') {
          eq(await page.locator('#plan-limits').isVisible(), true, 'plan review: #plan-limits visible');
          const t = await text(page, '#plan-limits');
          for (const phrase of expectedLimits) {
            check(t.includes(phrase), `plan review limits missing: ${phrase}`);
          }
        }
        if (screen === 'start') {
          await page.locator('#start-card-8 button.wb-start').click();
          await page.waitForSelector('#dlg-body', { state: 'visible' });
          eq(await text(page, '#dlg-title'), 'Start the migration?', 'start dialog: title');
          const t = await text(page, '#dlg-body');
          for (const phrase of expectedLimits) {
            check(t.includes(phrase), `start dialog limits missing: ${phrase}`);
          }
          await page.locator('#dlg-no').click();
        }
        if (screen === 'help') {
          eq(await page.locator('#help-limits').isVisible(), true, 'help: #help-limits visible');
          const t = await text(page, '#help-limits');
          for (const phrase of expectedLimits) {
            check(t.includes(phrase), `help limits missing: ${phrase}`);
          }
        }
      }
      if (job.checkWhyKeyboard && (screen === 'wallets' || screen === 'tools')) {
        const sel = screen === 'wallets' ? '#wz-step-1 details.why' : '#s-tools details.why';
        const n = await count(page, sel);
        check(n >= 1, `${screen}: has at least one details.why toggle (found ${n})`);
        const allClosed = await page.locator(sel).evaluateAll(els => els.every(el => !el.open));
        check(allClosed, `${screen}: all details.why toggles closed by default`);
        let openedReplace = false;
        if (screen === 'wallets' && (await page.locator(`${sel}:visible`).count()) === 0) {
          await page.locator('#old-replace-btn').click();
          openedReplace = true;
        }
        const first = page.locator(`${sel}:visible`).first();
        const summary = first.locator('> summary');
        eq((await summary.textContent()).trim(), 'why', `${screen}: summary text is "why"`);
        await summary.focus();
        await page.keyboard.press('Enter');
        eq(await first.evaluate(el => el.open), true, `${screen}: Enter opens details.why`);
        await page.keyboard.press('Space');
        eq(await first.evaluate(el => el.open), false, `${screen}: Space closes details.why`);
        await page.keyboard.press('Space');
        eq(await first.evaluate(el => el.open), true, `${screen}: Space opens details.why`);
        await page.keyboard.press('Enter');
        eq(await first.evaluate(el => el.open), false, `${screen}: Enter closes details.why`);
        if (openedReplace) await page.locator('#old-import-cancel').click();
      }
      if (job.glowExpect) {
        const g = job.glowExpect;
        const isWelcome = screen === 'welcome';
        const expectedMood = isWelcome ? 'schedule' : g.mood;
        const expectedColor = isWelcome ? (g.welcomeColor || (g.opacity === '0.18' ? 'rgb(183, 180, 232)' : g.opacity === '0.12' ? 'rgb(23, 21, 58)' : null)) : g.color;
        const glow = await page.evaluate(() => {
          const el = document.getElementById('state-glow');
          if (!el) return null;
          const cs = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          const bare = [];
          const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          let n;
          while ((n = w.nextNode())) {
            if (!n.nodeValue || !n.nodeValue.trim()) continue;
            const p = n.parentElement;
            if (!p || p.closest('.hidden, .sr-only, script, style, svg, option, [hidden]')) continue;
            const pcs = getComputedStyle(p);
            if (pcs.display === 'none' || pcs.visibility === 'hidden' || parseFloat(pcs.opacity) === 0) continue;
            const range = document.createRange();
            range.selectNodeContents(n);
            const tr = range.getBoundingClientRect();
            if (tr.width <= 0 || tr.height <= 0) continue;
            if (tr.bottom <= r.top || tr.top >= r.bottom || tr.bottom <= 0 || tr.top >= innerHeight) continue;
            let cur = p, hasSurface = false;
            while (cur && cur !== document.body && cur !== document.documentElement) {
              const bg = getComputedStyle(cur).backgroundColor;
              if (bg && bg !== 'transparent' && bg !== 'rgba(0, 0, 0, 0)') { hasSurface = true; break; }
              cur = cur.parentElement;
            }
            if (!hasSurface) bare.push(`${p.tagName.toLowerCase()}${p.id ? '#' + p.id : p.className ? '.' + String(p.className).trim().split(/\s+/)[0] : ''}:${n.nodeValue.trim().slice(0, 32)}`);
          }
          const chip = document.getElementById('mig-chip');
          return {
            mood: el.dataset.mood || null,
            ariaHidden: el.getAttribute('aria-hidden'),
            position: cs.position,
            pointerEvents: cs.pointerEvents,
            bgImage: cs.backgroundImage,
            opacity: cs.opacity,
            height: Math.round(r.height),
            bottom: Math.round(r.bottom),
            vh: innerHeight,
            chipText: chip ? chip.textContent.replace(/\s+/g, ' ').trim() : '',
            bare: bare.slice(0, 5),
          };
        });
        check(glow, `${screen}: #state-glow element missing`);
        eq(glow.ariaHidden, 'true', `${screen}: #state-glow aria-hidden`);
        eq(glow.position, 'fixed', `${screen}: #state-glow position`);
        eq(glow.pointerEvents, 'none', `${screen}: #state-glow pointer-events`);
        check(Math.abs(glow.height - Math.round(glow.vh * 0.4)) <= 2, `${screen}: #state-glow height ${glow.height}px vs 40vh (${Math.round(glow.vh * 0.4)}px)`);
        check(Math.abs(glow.bottom - glow.vh) <= 2, `${screen}: #state-glow anchored to bottom (${glow.bottom} vs ${glow.vh})`);
        eq(glow.mood, expectedMood, `${screen}: #state-glow data-mood`);
        if (expectedColor) check(glow.bgImage.includes('linear-gradient') && glow.bgImage.includes(expectedColor), `${screen}: #state-glow gradient includes ${expectedColor} (got ${glow.bgImage})`);
        if (g.opacity) eq(glow.opacity, g.opacity, `${screen}: #state-glow opacity`);
        if (!isWelcome && g.wordRe) {
          check(g.wordRe.test(glow.chipText), `${screen}: state stated in words in #mig-chip (${JSON.stringify(glow.chipText)})`);
        }
        check(glow.bare.length === 0, `${screen}: text overlapping glow without a surface: ${glow.bare.join(', ')}`);
      }
      if (job.checkWelcomeTwoCol && screen === 'welcome') {
        await page.setViewportSize({ width: 1440, height: 900 });
        const openCheck = await page.evaluate(() => {
          const story = document.querySelector('#welcome .wg-story').getBoundingClientRect();
          const card = document.querySelector('#welcome .wg-card').getBoundingClientRect();
          const btn = document.getElementById('open-vault-btn').getBoundingClientRect();
          const steps = document.querySelectorAll('#welcome .wstep').length;
          const themeBtns = [...document.querySelectorAll('#welcome [data-theme-choice]')].map(b => b.dataset.themeChoice);
          return {
            storyRight: Math.round(story.right),
            cardLeft: Math.round(card.left),
            cardW: Math.round(card.width),
            cardBottom: Math.round(card.bottom),
            btnBottom: Math.round(btn.bottom),
            steps,
            themeBtns,
          };
        });
        check(openCheck.cardLeft >= openCheck.storyRight, `welcome: two columns side by side on desktop (${JSON.stringify(openCheck)})`);
        check(openCheck.cardW >= 440 && openCheck.cardW <= 472, `welcome: right vault card ~456px wide (got ${openCheck.cardW}px)`);
        eq(openCheck.steps, 3, 'welcome: three numbered steps on left column');
        same(openCheck.themeBtns, ['system', 'dark', 'light'], 'welcome: pre-unlock theme switch offers System/Dark/Light');
        check(openCheck.cardBottom <= 900 && openCheck.btnBottom <= 900, `welcome Open tab fits above fold at 1440x900 (cardBottom=${openCheck.cardBottom}, btnBottom=${openCheck.btnBottom})`);
        await shot('welcome-open', 1440);
        // Test pre-unlock theme switch
        const opposite = job.themeExpect === 'light' ? 'dark' : 'light';
        await page.locator(`#welcome [data-theme-choice="${opposite}"]`).click();
        eq(await page.evaluate(() => document.documentElement.dataset.theme), opposite, `welcome: pre-unlock theme switch applies ${opposite}`);
        await page.locator('#welcome [data-theme-choice="system"]').click();
        // Switch to Create tab and verify above-the-fold fit + equal-height 3-column network cards + mainnet tint
        await page.locator('#vault-tab-create').click();
        const createCheck = await page.evaluate(() => {
          const card = document.querySelector('#welcome .wg-card').getBoundingClientRect();
          const btn = document.getElementById('create-vault-btn').getBoundingClientRect();
          const nets = [...document.querySelectorAll('#create-network-choice .opt:not(.hidden)')].map(el => {
            const r = el.getBoundingClientRect();
            return { top: Math.round(r.top), h: Math.round(r.height), left: Math.round(r.left) };
          });
          return { cardBottom: Math.round(card.bottom), btnBottom: Math.round(btn.bottom), nets };
        });
        eq(createCheck.nets.length, 3, 'welcome Create: three visible network cards by default');
        check(createCheck.nets[0].top === createCheck.nets[1].top && createCheck.nets[1].top === createCheck.nets[2].top, `welcome Create: 3-column network cards on one row (${JSON.stringify(createCheck.nets)})`);
        check(Math.abs(createCheck.nets[0].h - createCheck.nets[1].h) <= 2 && Math.abs(createCheck.nets[1].h - createCheck.nets[2].h) <= 2, `welcome Create: equal-height network cards (${JSON.stringify(createCheck.nets)})`);
        check(createCheck.cardBottom <= 900 && createCheck.btnBottom <= 900, `welcome Create tab fits above fold at 1440x900 (cardBottom=${createCheck.cardBottom}, btnBottom=${createCheck.btnBottom})`);
        // Verify mainnet selection tints cleanly and strength meter updates live
        await page.locator('#create-network-choice input[value="bitcoin"]').check();
        const mainTint = await page.evaluate(() => {
          const card = document.querySelector('#create-network-choice .opt:has(input[value="bitcoin"])');
          return { bg: getComputedStyle(card).backgroundColor, border: getComputedStyle(card).borderTopColor };
        });
        check(mainTint.bg !== 'rgba(0, 0, 0, 0)' && mainTint.bg !== 'transparent', `welcome Create: mainnet card applies amber tint (${JSON.stringify(mainTint)})`);
        await page.locator('#create-pass').fill('correct horse battery staple');
        check(await count(page, '#pw-meter .meter i.f') >= 3, 'welcome Create: live password strength meter fills segments');
        await shot('welcome-create', 1440);
        // Phone stacks cleanly
        await page.setViewportSize({ width: 390, height: 844 });
        const phoneWelcome = await page.evaluate(() => {
          const story = document.querySelector('#welcome .wg-story').getBoundingClientRect();
          const card = document.querySelector('#welcome .wg-card').getBoundingClientRect();
          return { storyBottom: Math.round(story.bottom), cardTop: Math.round(card.top), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        check(phoneWelcome.cardTop >= phoneWelcome.storyBottom - 1, `welcome: stacks vertically on phone (${JSON.stringify(phoneWelcome)})`);
        check(phoneWelcome.overflow <= 1, `welcome: no overflow on phone (${phoneWelcome.overflow}px)`);
        await shot('welcome-create', 390);
        await page.locator('#vault-tab-open').click();
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkWelcomeLockedSending && screen === 'welcome') {
        const twoCol = await page.evaluate(() => {
          const story = document.querySelector('#welcome .wg-story').getBoundingClientRect();
          const card = document.querySelector('#welcome .wg-card').getBoundingClientRect();
          return { storyRight: Math.round(story.right), cardLeft: Math.round(card.left) };
        });
        check(twoCol.cardLeft >= twoCol.storyRight, `welcome locked sending: two-column desktop layout (${JSON.stringify(twoCol)})`);
        const sendingRow = page.locator('.vault-row').first();
        const rowTxt = await sendingRow.textContent();
        check(/sending in the background — locked/.test(rowTxt), `welcome locked sending: row says sending in the background — locked (got "${rowTxt}")`);
        check(/needs you — /.test(rowTxt), `welcome locked sending: row shows needs you reason (got "${rowTxt}")`);
        eq(await sendingRow.locator('[data-pause-close]').count(), 1, 'welcome locked sending: offers Pause and close');
        eq(await sendingRow.locator('[data-erase]').count(), 0, 'welcome locked sending: hides Erase on sending vault');
        // D122 zero-leak check: no confirmed counts, percentages, or send times leaked on the locked list
        check(!/\d+\s+of\s+\d+\s+confirmed/i.test(rowTxt) && !/\bnext send\b/i.test(rowTxt) && !/\d{1,2}:\d{2}/.test(rowTxt), `welcome locked sending: zero counts or send times leaked (got "${rowTxt}")`);
        check(/still open in the server/.test(await text(page, '#vault-list-help')), 'welcome locked sending: vault-list-help updated');
        check(/pause and close/i.test(await text(page, '#vault-one-help')), 'welcome locked sending: vault-one-help updated');
        await shot('welcome-locked-sending', 1440);
      }
      // first-box-run 13: the charts on the Plan step fit their column. Measured, not counted:
      // no chart box scrolls sideways, every panel and its marker label stay inside the card,
      // and no label is drawn smaller than 11 px.
      if (job.checkChartsFit && screen === 'plan') {
        const theme = job.checkChartsFit;
        await page.locator('#plan-mode-cfg').click();
        if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
        if (!(await page.locator('#dial-chart-fold').evaluate(el => el.open))) await page.locator('#dial-chart-fold > summary').click();
        for (const width of [1440, 1280, 1024, 768, 390]) {
          await page.setViewportSize({ width, height: 1000 });
          const where = `charts fit (${theme} ${width}px)`;
          const wraps = await page.evaluate(() => [...document.querySelectorAll('#wz-step-2 .c-chart-wrap')].filter(el => el.getClientRects().length)
            .map(el => ({ id: el.id, scroll: el.scrollWidth, client: el.clientWidth })));
          // The phone layout (720 px and under) leaves the charts out of Configure: the Pace
          // folds are hidden and Coins opens from the list. Nothing may be left to scroll.
          if (width === 390) {
            same(wraps, [], `${where}: no chart box on the phone layout`);
            const page390 = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: innerWidth }));
            check(page390.scroll <= page390.inner, `${where}: the page scrolls sideways (${page390.scroll} > ${page390.inner})`);
            await shot(`charts-fit-${theme}`, width);
            continue;
          }
          const dialWrap = wraps.find(w => w.id === 'dial-chart'), coinWrap = wraps.find(w => w.id === 'coin-chart');
          check(dialWrap && dialWrap.client > 0, `${where}: the trade-off chart is open (${JSON.stringify(wraps)})`);
          check(coinWrap && coinWrap.client > 0, `${where}: the coin chart is open (${JSON.stringify(wraps)})`);
          check(dialWrap.scroll <= dialWrap.client, `${where}: #dial-chart scrolls sideways (${dialWrap.scroll} > ${dialWrap.client})`);
          if (width >= 1024) check(coinWrap.scroll <= coinWrap.client, `${where}: #coin-chart scrolls sideways (${coinWrap.scroll} > ${coinWrap.client})`);
          if (width === 1440) {
            eq(wraps.length, 2, `${where}: chart boxes visible on the Plan step`);
            for (const w of wraps) check(w.scroll <= w.client, `${where}: #${w.id} scrolls sideways (${w.scroll} > ${w.client})`);
          }
          eq(await count(page, '#dial-chart .wb-panel'), 3, `${where}: three panels`);
          // Smallest label on screen: its font size times the scale the browser draws the SVG at.
          const small = sel => page.evaluate(sel => Math.min(...[...document.querySelectorAll(sel)].filter(t => t.textContent.trim())
            .map(t => parseFloat(getComputedStyle(t).fontSize) * t.getScreenCTM().a)), sel);
          const dialText = await small('#dial-chart svg text');
          check(dialText >= 11, `${where}: trade-off chart text is drawn at ${dialText.toFixed(2)} px, under 11 px`);
          if (width >= 1024) { const coinText = await small('#coin-chart svg text'); check(coinText >= 11, `${where}: coin chart text is drawn at ${coinText.toFixed(2)} px, under 11 px`); }
          if (width >= 1024) {
            const cut = await page.evaluate(() => { const w = document.getElementById('coin-chart').getBoundingClientRect();
              return [...document.querySelectorAll('#coin-chart svg text')].filter(t => t.getClientRects().length)
                .filter(t => { const r = t.getBoundingClientRect(); return r.left < w.left - 0.5 || r.right > w.right + 0.5; }).map(t => t.textContent).slice(0, 3); });
            same(cut, [], `${where}: coin chart labels cut off at the box's edge`);
          }
          if (job.feeLabel) eq((await page.locator('#dial-chart .wb-panel:nth-child(2) .wb-mark-pt text').textContent()), job.feeLabel, `${where}: the fee marker label`);
          const boxes = () => page.evaluate(() => {
            const box = el => { const r = el.getBoundingClientRect(); return { l: r.left, r: r.right, t: r.top, b: r.bottom }; };
            const panels = [...document.querySelectorAll('#dial-chart .wb-panel')];
            return { card: box(document.querySelector('#wz-5 .plan-pace-card')), panels: panels.map(box),
              tick10: box(panels[2].querySelectorAll('text.tk')[9]), tick10Text: panels[2].querySelectorAll('text.tk')[9].textContent,
              labels: panels.map(p => box(p.querySelector('.wb-mark-pt text'))), labelText: panels.map(p => p.querySelector('.wb-mark-pt text').textContent) };
          });
          const inside = (a, b) => a.l >= b.l - 0.5 && a.r <= b.r + 0.5 && a.t >= b.t - 0.5 && a.b <= b.b + 0.5;
          const g = await boxes();
          g.panels.forEach((p, i) => check(inside(p, g.card), `${where}: panel ${i + 1} runs outside the Pace card (${JSON.stringify({ panel: p, card: g.card })})`));
          eq(g.tick10Text, '10', `${where}: the last tick of the third panel`);
          check(inside(g.tick10, g.panels[2]), `${where}: the pace-10 tick of the Privacy score panel is cut off (${JSON.stringify({ tick: g.tick10, panel: g.panels[2] })})`);
          for (const pace of ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10']) {
            await page.locator('#dial').fill(pace);
            const m = await boxes();
            check(m.labelText.every(t => t.length > 0), `${where} pace ${pace}: every marker is labelled (${JSON.stringify(m.labelText)})`);
            m.labels.forEach((l, i) => check(inside(l, m.panels[i]), `${where} pace ${pace}: the marker label "${m.labelText[i]}" runs outside panel ${i + 1} (${JSON.stringify({ label: l, panel: m.panels[i] })})`));
          }
          await page.locator('#dial').fill('5');
          await shot(`charts-fit-${theme}`, width);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
        await page.locator('#dial-chart-fold > summary').click();
        await page.locator('#coins-disclosure > summary').click();
      }
      if (job.checkPlanConfigure && screen === 'plan') {
        await page.locator('#plan-mode-cfg').click();
        const geom = await page.evaluate(() => {
          const left = document.getElementById('wz-4').getBoundingClientRect();
          const rail = document.getElementById('plan-estimate-rail').getBoundingClientRect();
          const rcs = getComputedStyle(document.getElementById('plan-estimate-rail'));
          return {
            leftRight: Math.round(left.right),
            railLeft: Math.round(rail.left),
            railPos: rcs.position,
            railTop: rcs.top,
            pageH: Math.round(document.documentElement.scrollHeight),
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(geom.railLeft > geom.leftRight, `plan configure (${job.checkPlanConfigure}): 8+4 rail sits right of Coins (${JSON.stringify(geom)})`);
        eq(geom.railPos, 'sticky', `plan configure (${job.checkPlanConfigure}): Live Estimate rail is sticky`);
        eq(geom.railTop, '24px', `plan configure (${job.checkPlanConfigure}): Live Estimate rail top is 24px`);
        check(geom.pageH < 1800, `plan configure (${job.checkPlanConfigure}): compact vertical height without 5000px scroll (${geom.pageH}px)`);
        check(geom.overflow <= 1, `plan configure (${job.checkPlanConfigure}): no horizontal overflow (${geom.overflow}px)`);
        eq(await text(page, '#pace-subtitle'), '1 = shortest schedule · 10 = longest timing cover', 'plan configure: D106 Pace subtitle');
        check(!/most splitting/i.test(await text(page, '#wz-step-2')), 'plan configure: no false splitting claim in Pace');
        // Open Coin disclosure and verify Status column + footer never clip with local mempool links active.
        await page.locator('#coins-disclosure > summary').click();
        const tblCheck = await page.evaluate(() => {
          const wrap = document.querySelector('#utxo-list .c-table-wrap');
          const tbl = document.querySelector('#utxo-list table.wza-table');
          const wr = wrap.getBoundingClientRect();
          const statusRight = Math.max(...[...tbl.querySelectorAll('tbody tr td:last-child')].map(td => td.getBoundingClientRect().right));
          const footRight = tbl.querySelector('tfoot td:last-child').getBoundingClientRect().right;
          return { scrollW: tbl.scrollWidth, clientW: wrap.clientWidth, wrapRight: Math.round(wr.right), statusRight: Math.round(statusRight), footRight: Math.round(footRight), mempoolLinks: tbl.querySelectorAll('a.wza-copy').length };
        });
        check(tblCheck.mempoolLinks >= 10, `plan configure: local mempool links rendered (${tblCheck.mempoolLinks})`);
        check(tblCheck.scrollW <= tblCheck.clientW + 1, `plan configure: coin table fits without horizontal overflow (${JSON.stringify(tblCheck)})`);
        check(tblCheck.statusRight <= tblCheck.wrapRight + 1, `plan configure: Status column never clipped (${JSON.stringify(tblCheck)})`);
        check(tblCheck.footRight <= tblCheck.wrapRight + 1, `plan configure: footer total never clipped (${JSON.stringify(tblCheck)})`);
        await page.locator('#coins-disclosure > summary').click();
        await shot(`plan-configure-${job.checkPlanConfigure}`, 1440);
        await smokeSweep('plan-configure', job.checkPlanConfigure);
      }
      if (job.checkPlanPhone && screen === 'plan') {
        await page.locator('#plan-mode-cfg').click();
        await page.setViewportSize({ width: 390, height: 844 });
        const phonePlan = await page.evaluate(() => {
          const steps = [...document.querySelectorAll('#stepper .st')].map(b => {
            const r = b.getBoundingClientRect();
            return { text: b.textContent.trim(), w: Math.round(r.width), h: Math.round(r.height) };
          });
          const dock = document.getElementById('plan-phone-dock').getBoundingClientRect();
          const tab = document.getElementById('phone-tabbar').getBoundingClientRect();
          const dockBtns = [...document.querySelectorAll('#plan-phone-dock button')].filter(b => b.getClientRects().length).map(b => { // the buttons in view: Create, or with a locked plan the one to the review
            const r = b.getBoundingClientRect();
            return { id: b.id, w: Math.round(r.width), h: Math.round(r.height) };
          });
          const listRows = [...document.querySelectorAll('#plan-phone-summary .lr')].map(b => {
            const r = b.getBoundingClientRect();
            return { id: b.id, w: Math.round(r.width), h: Math.round(r.height) };
          });
          const slider = document.getElementById('dial').getBoundingClientRect();
          const railHidden = getComputedStyle(document.getElementById('plan-estimate-rail')).display === 'none';
          return {
            steps,
            dock: { top: Math.round(dock.top), bottom: Math.round(dock.bottom), h: Math.round(dock.height) },
            tab: { top: Math.round(tab.top), bottom: Math.round(tab.bottom), h: Math.round(tab.height) },
            dockBtns,
            listRows,
            sliderH: Math.round(slider.height),
            railHidden,
            dockText: document.getElementById('plan-phone-dock').textContent.trim(),
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        same(phonePlan.steps.map(s => s.text), ['wallets', 'plan', 'sign', 'start'], 'plan phone: .steps4 has 4 move steps');
        check(phonePlan.steps.every(s => s.w >= 44 && s.h >= 44), `plan phone: .steps4 targets >=44px (${JSON.stringify(phonePlan.steps)})`);
        check(phonePlan.railHidden, 'plan phone: desktop sticky rail hidden on phone');
        check(phonePlan.dock.h > 80 && phonePlan.dock.bottom <= phonePlan.tab.top + 1 && phonePlan.dock.bottom >= phonePlan.tab.top - 2,
          `plan phone: .dockbar sits directly above 68px tabbar (${JSON.stringify({ dock: phonePlan.dock, tab: phonePlan.tab })})`);
        same(phonePlan.dockBtns.map(b => b.id), ['dock-est-toggle', 'dock-generate-plan'], 'plan phone: the bar shows the estimate toggle and Create');
        check(phonePlan.dockBtns.every(b => b.w >= 44 && b.h >= 44), `plan phone: .dockbar buttons >=44px (${JSON.stringify(phonePlan.dockBtns)})`);
        check(phonePlan.listRows.length === 3 && phonePlan.listRows.every(r => r.h >= 44), `plan phone: 3 compact option rows >=44px (${JSON.stringify(phonePlan.listRows)})`);
        check(phonePlan.sliderH >= 44, `plan phone: pace range slider >=44px (${phonePlan.sliderH}px)`);
        check(/transaction/.test(phonePlan.dockText) && /Create plan & review/.test(phonePlan.dockText), `plan phone: dockbar copy (${phonePlan.dockText})`);
        check(phonePlan.overflow <= 1, `plan phone: no horizontal overflow at 390px (${phonePlan.overflow}px)`);
        // Expand Estimate detail inside dockbar
        await page.locator('#dock-est-toggle').click();
        eq(await page.locator('#dock-est-toggle').getAttribute('aria-expanded'), 'true', 'plan phone: Estimate toggle expands detail');
        eq(await visible(page, '#plan-dock-detail'), true, 'plan phone: expandable Estimate detail visible');
        await shot('plan-configure-phone', 390);
        await page.locator('#dock-est-toggle').click();
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkPlanReview && screen === 'plan') {
        const cfg = job.checkPlanReview;
        await page.locator('#plan-mode-rev').click();
        const rev = await page.evaluate(() => {
          const left = document.querySelector('#plan-body > section[aria-label="Schedule"]').getBoundingClientRect();
          const right = document.getElementById('p-pace').getBoundingClientRect();
          const rg = document.querySelector('#p-pace .gz .rg').getBoundingClientRect();
          const mk = document.querySelector('#p-pace .gz .mk2').getBoundingClientRect();
          const cta = document.querySelector('#page-actions #wz-next');
          return {
            leftRight: Math.round(left.right),
            rightLeft: Math.round(right.left),
            rgLeft: rg.left,
            rgRight: rg.right,
            mkMid: (mk.left + mk.right) / 2,
            ctaVisible: !!cta && !cta.classList.contains('hidden') && !cta.closest('.hidden'),
            ctaText: cta ? cta.textContent.trim() : '',
            ctaGhost: cta ? cta.classList.contains('ghost') : true,
            dupContinue: document.querySelectorAll('#plan-continue-btn').length,
            redrawCount: document.querySelectorAll('#p-pace [data-redraw]').length,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(rev.rightLeft > rev.leftRight, `plan review (${cfg.theme}/${cfg.pace}): Usual range sits right of Schedule (${JSON.stringify(rev)})`);
        eq(rev.ctaVisible, true, `plan review (${cfg.theme}/${cfg.pace}): single header Continue to sign CTA visible`);
        check(/Continue to sign/.test(rev.ctaText), `plan review (${cfg.theme}/${cfg.pace}): CTA label (${rev.ctaText})`);
        eq(rev.ctaGhost, false, `plan review (${cfg.theme}/${cfg.pace}): header Continue to sign is solid primary`);
        eq(rev.dupContinue, 0, `plan review (${cfg.theme}/${cfg.pace}): zero duplicate #plan-continue-btn`);
        eq(rev.redrawCount, cfg.redraw ? 1 : 0, `plan review (${cfg.theme}/${cfg.pace}): Redraw button presence`);
        if (cfg.pace === 'usual') {
          check(rev.mkMid >= rev.rgLeft - 2 && rev.mkMid <= rev.rgRight + 2, `plan review (${cfg.theme}/usual): gauge marker lies inside band (${JSON.stringify(rev)})`);
        } else {
          check(rev.mkMid > rev.rgRight, `plan review (${cfg.theme}/outside): gauge marker lies outside right of band (${JSON.stringify(rev)})`);
          await page.locator('#p-pace [data-redraw]').click();
          eq(await text(page, '#dlg-yes'), 'Redraw plan', `plan review (${cfg.theme}/outside): Redraw confirm button says Redraw plan`);
          await page.locator('#dlg-no').click();
        }
        check(rev.overflow <= 1, `plan review (${cfg.theme}/${cfg.pace}): no horizontal overflow (${rev.overflow}px)`);
        await shot(`plan-review-${cfg.pace === 'usual' ? 'usual' : 'outside'}-${cfg.theme}`, 1440);
        if (cfg.pace === 'longer') await smokeSweep('plan-review', cfg.theme);
      }
      if (job.checkRowHighlight && ['timeline', 'connection'].includes(screen)) {
        const theme = job.checkRowHighlight, sizes = [[1440, 1000], [1024, 1000], [390, 844]];
        for (const [width, height] of sizes) {
          await page.setViewportSize({ width, height });
          if (screen === 'timeline') {
            const at = `Timeline transactions (${theme}, ${width}px)`, rows = page.locator('#viz-rows tr.c-row');
            await rows.nth(2).hover();
            await rowHighlight(page, '#viz-rows tr.c-row:hover', `${at}: the hovered row`);
            // The row whose details are open keeps the highlight.
            await rows.nth(1).click();
            await page.getByRole('dialog', { name: 'Transaction 3', exact: false }).waitFor();
            await page.mouse.move(0, 0);
            await rowHighlight(page, '#viz-rows tr.c-row.sel', `${at}: the selected row`);
            await shot(`table-highlight-${theme}`, width);
            await page.getByRole('button', { name: 'Close inspector', exact: true }).click();
            // Closing gives the focus back to the row; one key press makes it a keyboard focus.
            await rows.nth(1).focus();
            await page.keyboard.press('Shift');
            await rowHighlight(page, '#viz-rows tr.c-row:focus-visible', `${at}: the focused row`, { focus: true });
            await page.evaluate(() => document.activeElement.blur());
          } else {
            const at = `server list (${theme}, ${width}px)`;
            if (width === 1440) {
              await page.getByRole('button', { name: 'Change the sending servers', exact: true }).click();
              // Every bundled server is in the pool; taking the middle one out leaves a plain row between two highlighted ones.
              await page.locator('[data-directory-send]').nth(1).click();
              await buttonMargins(page, at);
              same(await page.locator('[data-directory-send]').allInnerTexts(), ['✓ In your pool', 'Add', '✓ In your pool'], `${at}: the first and last servers are selected`);
            }
            const highlighted = width === 390 ? serverBlockHighlight : rowHighlight;
            await highlighted(page, '#directory-results tbody tr:nth-child(1)', `${at}: a selected server`);
            await highlighted(page, '#directory-results tbody tr:nth-child(3)', `${at}: the last selected server`);
            await shot(`table-highlight-servers-${theme}`, width);
          }
          const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
          check(over <= 1, `${screen} (${theme}, ${width}px): the page scrolls sideways (${over}px)`);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkReviewRows && screen === 'plan') {
        const cfg = job.checkReviewRows, at = w => `saved review rows (${cfg.kind}, ${cfg.theme}) @ ${w}px`;
        await page.getByRole('button', { name: 'Saved review', exact: true }).click();
        await page.getByText(/^Saved plan refreshed/).waitFor({ timeout: 5000 });
        const frames = () => page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
        for (const width of [1440, 1280, 1024, 768, 390]) {
          await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
          await frames();
          if (width >= 1024) await reviewRowsLineUp(page, at(width), cfg);
          else await reviewOneColumn(page, at(width), cfg);
          if (cfg.lateDot) await reviewLateSend(page, at(width), cfg.lateDot);
          await reviewChartFills(page, at(width));
          await reviewSummary(page, at(width), { ...cfg, phone: width === 390 });
          await shot(`review-rows-${cfg.kind}-${cfg.theme}`, width);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkSignWorkstation && screen === 'sign') {
        const theme = job.checkSignWorkstation;
        const geom = await page.evaluate(() => {
          const left = document.querySelector('#sign-grid .sign-left').getBoundingClientRect();
          const dock = document.getElementById('sign-dock').getBoundingClientRect();
          const dcs = getComputedStyle(document.getElementById('sign-dock'));
          const tabs = [...document.querySelectorAll('#sign-dock-tabs button[role="tab"]')].map(b => b.textContent.trim());
          const next = document.getElementById('wz-next');
          const edit = document.getElementById('sign-edit-plan');
          const build = document.getElementById('build-all-btn');
          const buildRect = build && !build.classList.contains('hidden') && !build.closest('.hidden') ? build.getBoundingClientRect() : null;
          return {
            leftRight: Math.round(left.right),
            dockLeft: Math.round(dock.left),
            dockTop: Math.round(dock.top),
            dockPos: dcs.position,
            dockStickyTop: dcs.top,
            tabs,
            nextInHeader: next && next.parentElement && next.parentElement.id === 'page-actions',
            nextGhost: next ? next.classList.contains('ghost') : false,
            editVisible: !!edit && !edit.classList.contains('hidden'),
            buildBottom: buildRect ? Math.round(buildRect.bottom) : null,
            manualCount: document.querySelectorAll('#wz-step-3 #tick-btn').length,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(geom.dockLeft > geom.leftRight, `sign workstation (${theme}): 8+4 Signing dock sits right of queue (${JSON.stringify(geom)})`);
        eq(geom.dockPos, 'sticky', `sign workstation (${theme}): Signing dock is sticky`);
        eq(geom.dockStickyTop, '24px', `sign workstation (${theme}): Signing dock top is 24px`);
        same(geom.tabs, ['Prepare', 'USB device', 'External'], `sign workstation (${theme}): 3 dock tabs`);
        eq(geom.nextInHeader, true, `sign workstation (${theme}): Continue to start in header`);
        eq(geom.nextGhost, true, `sign workstation (${theme}): Continue to start stays ghost while unsigned`);
        eq(geom.editVisible, true, `sign workstation (${theme}): Edit plan visible in header before Start`);
        if (geom.buildBottom !== null) check(geom.buildBottom < 900, `sign workstation (${theme}): Prepare transactions above the fold (${geom.buildBottom}px)`);
        eq(geom.manualCount, 0, `sign workstation (${theme}): zero Manual scheduler control in Step 3`);
        check(geom.overflow <= 1, `sign workstation (${theme}): no horizontal overflow (${geom.overflow}px)`);
        // Ticket 19: the selected row's bar stays clear of the status dot, the row has room at
        // both ends, and header and body columns line up. `.sel` comes from a click. The row
        // on the device needs a signing device, which this layer has none of: ui-smoke.cjs
        // measures that row where a user reaches it.
        for (const width of [1440, 1024]) {
          await page.setViewportSize({ width, height: 1000 });
          // The selected row is the open one; a second click would close it.
          const second = page.locator('#sign-list tr.c-row').nth(1);
          if (await second.getAttribute('aria-expanded') !== 'true') await second.click();
          const where = `sign queue rows (${theme}, ${width}px)`;
          const measure = () => page.evaluate(() => {
            const box = r => ({ left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height });
            const content = cell => { const g = document.createRange(); g.selectNodeContents(cell); return box(g.getBoundingClientRect()); };
            // The bar is drawn either as the first cell's inset shadow or as its ::before box.
            const barOf = td => {
              const r = td.getBoundingClientRect(), pb = getComputedStyle(td, '::before');
              if (pb.content !== 'none' && pb.position === 'absolute' && parseFloat(pb.width) > 0) {
                const left = r.left + parseFloat(pb.left);
                return { left, right: left + parseFloat(pb.width) };
              }
              const m = /(-?[\d.]+)px (-?[\d.]+)px (-?[\d.]+)px (-?[\d.]+)px inset/.exec(getComputedStyle(td).boxShadow);
              return m && parseFloat(m[1]) > 0 ? { left: r.left, right: r.left + parseFloat(m[1]) } : null;
            };
            const rowOf = tr => {
              const first = tr.cells[0], last = tr.cells[tr.cells.length - 1], cf = getComputedStyle(first), cl = getComputedStyle(last);
              return {
                cls: tr.className, row: box(tr.getBoundingClientRect()), bar: barOf(first), dot: box(first.querySelector('.c-st i').getBoundingClientRect()),
                cells: [...tr.cells].map(content),
                radii: [cf.borderTopLeftRadius, cf.borderBottomLeftRadius, cl.borderTopRightRadius, cl.borderBottomRightRadius],
              };
            };
            const table = document.querySelector('#sign-list table');
            const rows = [...table.querySelectorAll('tbody tr.c-row')];
            const sel = rows.find(tr => tr.classList.contains('sel')), plain = rows.filter(tr => tr !== sel);
            const out = { head: [...table.querySelectorAll('thead th')].map(content), tableClass: table.className };
            out.plain = rowOf(plain[1]);
            out.sel = rowOf(sel);
            return out;
          });
          const g = await measure();
          eq(g.tableClass, 'c-table row-table sign-table', `${where}: the table carries its classes`);
          for (const state of ['sel']) {
            const r = g[state];
            check(!!r.bar, `${where}: the ${state} row draws no bar (${r.cls})`);
            if (!r.bar) continue;
            check(r.dot.left - r.bar.right >= 8, `${where}: the ${state} row's bar ends ${(r.dot.left - r.bar.right).toFixed(1)} px from its status dot, under 8 px (bar ${r.bar.left.toFixed(1)}–${r.bar.right.toFixed(1)}, dot ${r.dot.left.toFixed(1)}–${r.dot.right.toFixed(1)})`);
          }
          for (const state of ['plain', 'sel']) {
            const r = g[state], n = r.cells.length - 1;
            check(r.cells[0].left - r.row.left >= 10, `${where}: the ${state} row's first cell starts ${(r.cells[0].left - r.row.left).toFixed(1)} px inside the row's left edge, under 10 px`);
            check(r.row.right - r.cells[n].right >= 10, `${where}: the ${state} row's last cell ends ${(r.row.right - r.cells[n].right).toFixed(1)} px inside the row's right edge, under 10 px`);
            for (let i = 0; i < n; i++) check(Math.abs(r.cells[i].left - g.head[i].left) <= 0.5, `${where}: column ${i + 1} of the ${state} row starts at ${r.cells[i].left.toFixed(1)} px, its header at ${g.head[i].left.toFixed(1)} px`);
            check(Math.abs(r.cells[n].right - g.head[n].right) <= 0.5, `${where}: the last column of the ${state} row ends at ${r.cells[n].right.toFixed(1)} px, its header at ${g.head[n].right.toFixed(1)} px`);
          }
          same(g.sel.radii, ['10px', '10px', '10px', '10px'], `${where}: the selected row's highlight has rounded ends`);
          // Hovering the selected row leaves its dot as it was, still clear of the bar.
          await page.locator('#sign-list tr.c-row.sel').hover();
          const h = await measure();
          await page.mouse.move(0, 0);
          eq(h.sel.dot.width, 8, `${where}: the hovered selected row's dot keeps its width`);
          eq(h.sel.dot.left, g.sel.dot.left, `${where}: the hovered selected row's dot keeps its place`);
          check(!!h.sel.bar && h.sel.dot.left - h.sel.bar.right >= 8, `${where}: the hovered selected row's bar is under 8 px from its dot`);
          same(h.sel.radii, ['10px', '10px', '10px', '10px'], `${where}: the hovered selected row keeps its rounded ends`);
          await shot(`sign-queue-selected-${theme}`, width);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
        // Switch through all 3 dock tabs cleanly and check dropzone in External tab.
        await page.locator('#sign-tab-ext').click();
        eq(await visible(page, '#psbt-dropzone'), true, `sign workstation (${theme}): .psbt dropzone visible in External tab`);
        eq(await visible(page, '#batch-signed'), false, `sign workstation (${theme}): the paste box waits behind its link`);
        await page.locator('#ext-paste-toggle').click();
        eq(await visible(page, '#batch-signed'), true, `sign workstation (${theme}): "Paste signed text instead" shows the paste box`);
        await page.locator('#ext-paste-toggle').click();
        eq(await visible(page, '#batch-signed'), false, `sign workstation (${theme}): the link folds the paste box away again`);
        await page.locator('#sign-tab-usb').click();
        eq(await visible(page, '#usb-device-card'), true, `sign workstation (${theme}): USB Trezor card visible in USB tab`);
        await page.locator('#sign-tab-prep').click();
        await shot(`sign-workstation-${theme}`, 1440);
      }
      // first-box-run 06: the hardware wallet picker is a row of boxes in six places. Large form
      // (mark, name, transport word) in the two import forms, the multisig cosigner form and
      // Tools; compact form (mark and name) in the verify row and the sign dock. Each place is
      // measured at 1440, 768 and 390 px: no box clipped, none outside its group or the page.
      if (job.checkDevicePicker && ['wallets', 'tools', 'sign'].includes(screen)) {
        const theme = job.checkDevicePicker;
        const TOK = {
          dark: { ink: 'rgba(255, 255, 255, 0.92)', surface2: 'rgb(38, 35, 32)', border: 'rgba(255, 255, 255, 0.13)', field: 'rgb(16, 15, 13)' },
          light: { ink: 'rgb(14, 13, 12)', surface2: 'rgb(247, 245, 241)', border: 'rgba(14, 13, 12, 0.14)', field: 'rgb(255, 255, 255)' },
        }[theme];
        const fits = async (sel, form, width) => {
          const where = `device picker ${sel} (${theme} @ ${width}px)`;
          await page.locator(sel).scrollIntoViewIfNeeded();
          eq(await page.locator(sel).isVisible(), true, `${where}: on screen`);
          await page.mouse.move(0, 0);
          const m = await page.evaluate(sel => {
            const g = document.querySelector(sel), gr = g.getBoundingClientRect();
            const within = (a, b) => a.left >= b.left - 0.5 && a.right <= b.right + 0.5 && a.top >= b.top - 0.5 && a.bottom <= b.bottom + 0.5;
            const boxes = [...g.querySelectorAll('label')].map(l => {
              const r = l.getBoundingClientRect(), cs = getComputedStyle(l), input = l.querySelector('input');
              const parts = [...l.querySelectorAll('svg, b, small')];
              return {
                name: input.getAttribute('aria-label'), checked: input.checked, text: l.innerText.replace(/\s+/g, ' ').trim(),
                top: Math.round(r.top), h: Math.round(r.height), w: Math.round(r.width),
                inGroup: within(r, gr), inPage: r.left >= 0 && r.right <= innerWidth,
                clipped: l.scrollWidth > l.clientWidth + 1 || l.scrollHeight > l.clientHeight + 1,
                partsInside: parts.every(c => { const cr = c.getBoundingClientRect(); return cr.width > 0 && within(cr, r); }),
                marks: l.querySelectorAll('svg').length, border: cs.borderTopColor, bg: cs.backgroundColor,
              };
            });
            return { role: g.getAttribute('role'), boxes, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
          }, sel);
          const brief = JSON.stringify(m.boxes.map(b => [b.name, b.top, b.w, b.h]));
          eq(m.role, 'radiogroup', `${where}: a radio group`);
          same(m.boxes.map(b => b.name), ['Trezor', 'Ledger', 'BitBox02', 'Coldcard', 'Jade'], `${where}: one box per device`);
          same(m.boxes.map(b => b.text), form === 'large' ? ['Trezor WebUSB', 'Ledger WebHID', 'BitBox02 WebHID', 'Coldcard USB', 'Jade WebSerial'] : ['Trezor', 'Ledger', 'BitBox02', 'Coldcard', 'Jade'], `${where}: what each box shows`);
          check(m.boxes.every(b => b.marks === 1), `${where}: every box has one mark`);
          check(m.boxes.every(b => !b.clipped && b.partsInside), `${where}: a box clips its mark or text (${JSON.stringify(m.boxes.filter(b => b.clipped || !b.partsInside).map(b => b.name))})`);
          check(m.boxes.every(b => b.inGroup && b.inPage), `${where}: a box leaves its group or the page (${brief})`);
          check(m.overflow <= 1, `${where}: the page scrolls sideways (${m.overflow}px)`);
          const rows = [...new Set(m.boxes.map(b => b.top))].map(t => m.boxes.filter(b => b.top === t).length);
          if (form === 'large') {
            check(m.boxes.every(b => b.h >= 44), `${where}: large boxes are at least 44px tall (${brief})`);
            if (width === 1440) same(rows, [5], `${where}: five boxes in one row`);
            if (width === 390) same(rows, [3, 2], `${where}: three boxes per row`);
          } else {
            same(m.boxes.map(b => b.h), width >= 1024 ? [36, 36, 36, 36, 36] : [44, 44, 44, 44, 44], `${where}: compact box height`);
          }
          same(m.boxes.filter(b => b.checked).map(b => [b.name, b.border, b.bg]), [['Ledger', TOK.ink, TOK.surface2]], `${where}: the picked box has the ink edge on surface2`);
          same(m.boxes.filter(b => !b.checked).map(b => [b.border, b.bg]), Array(4).fill([TOK.border, TOK.field]), `${where}: the other boxes have the border on the field`);
        };
        const sweep = async (sel, form, shown, extra = []) => {
          for (const [w, h] of [[1440, 1000], ...extra, [768, 1024], [390, 844]]) {
            await page.setViewportSize({ width: w, height: h });
            if (shown) await shown();
            await fits(sel, form, w);
            await buttonMargins(page, `device picker ${sel} (${theme}, ${w}px)`);
            await shot(`device-picker-${sel.slice(1)}-${theme}`, w);
          }
          await page.setViewportSize({ width: 1440, height: 1000 });
        };
        if (screen === 'wallets' && !(await visible(page, '#old-replace-btn'))) {
          // A vault with no wallets yet: the two import forms sit side by side, each half as
          // wide as the replace form. 1100 px is the narrowest desktop pair.
          await page.locator('#old-method-device').click();
          await page.locator('#new-method-device').click();
          await page.locator('#new-hw-device').getByRole('radio', { name: 'Ledger', exact: true }).check();
          await sweep('#old-hw-device', 'large', null, [[1100, 1000]]);
          await sweep('#new-hw-device', 'large', null, [[1100, 1000]]);
        } else if (screen === 'wallets') {
          await page.getByRole('button', { name: 'use another device', exact: true }).click();
          await page.locator('#verify-hw-device').getByRole('radio', { name: 'Ledger', exact: true }).check();
          await sweep('#verify-hw-device', 'compact');
          await page.locator('#old-replace-btn').click();
          await page.locator('#old-method-device').click();
          await sweep('#old-hw-device', 'large');
          await page.locator('#old-import-cancel').click();
          await page.locator('#new-replace-btn').click();
          await page.locator('#new-method-device').click();
          await sweep('#new-hw-device', 'large');
          await page.locator('#new-method-multi').click();
          await page.locator('input[name="ms-mode"][value="form"]').check();
          await sweep('#ms-hw-device', 'large');
          await page.locator('#new-import-multi-cancel').click();
        }
        if (screen === 'tools') await sweep('#tool-hw-device', 'large');
        if (screen === 'sign') {
          await page.locator('#sign-tab-usb').click();
          await page.locator('#sign-hw-device').getByRole('radio', { name: 'Ledger', exact: true }).check();
          // On a phone the dock is a bottom sheet: the picker shows once the sheet is opened.
          await sweep('#sign-hw-device', 'compact', async () => {
            if (!(await visible(page, '#sign-hw-device')) && await visible(page, '#sign-sheet-toggle')) await page.locator('#sign-sheet-toggle').click();
          });
        }
      }
      // first-box-run 14: a size filter in view above the coin list, and buttons that select
      // exactly the available coins it shows. The filter alone never changes the selection.
      if (job.checkCoinFilter && screen === 'plan') {
        const { theme, previews, scans } = job.checkCoinFilter, where = `coin size filter (${theme})`;
        const from = page.getByLabel('Size from', { exact: true }), to = page.getByLabel('to', { exact: true });
        const amounts = () => page.locator('#utxo-list tbody .coin-amt-main .num').allTextContents();
        const ticked = () => page.locator('#utxo-list tbody input.pick:checked').evaluateAll(els => els.map(el => el.closest('tr').querySelector('.coin-amt-main .num').textContent));
        const headline = () => text(page, '#coins-headline');
        const settle = () => page.waitForTimeout(700); // past the 350 ms the page waits before it asks for an estimate
        await page.locator('#plan-mode-cfg').click();
        if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
        eq(await from.isVisible(), false, `${where}: no size fields while everything moves`);
        await page.getByRole('button', { name: 'Choose coins', exact: true }).click();
        eq(await from.isVisible(), true, `${where}: "Size from" is in view in Choose coins mode`);
        eq(await to.isVisible(), true, `${where}: "to" is in view in Choose coins mode`);
        await page.getByRole('checkbox', { name: `Select coin ${coinFilterOutpoint(3)}`, exact: true }).uncheck();
        eq(await headline(), '15 of 16 available coins selected · 10.48702466 BTC', `${where}: one coin unticked by hand`);
        await settle();
        const asked = previews.length;
        await from.fill('0.07');
        await to.fill('0.57');
        same(await amounts(), ['0.57000000', '0.40000000', '0.33456789', '0.33294400', '0.20000000', '0.12345678', '0.07000000'], `${where}: the range lists the coins inside it, both bounds included`);
        same(await ticked(), ['0.57000000', '0.33456789', '0.20000000', '0.12345678', '0.07000000'], `${where}: typing ticks and unticks nothing in the list`);
        eq(await headline(), '15 of 16 available coins selected · 10.48702466 BTC', `${where}: typing leaves the selection as it was`);
        await settle();
        eq(previews.length, asked, `${where}: typing asks for no new estimate`);
        // What the filter found, and the one button that selects exactly that.
        const matchLine = () => text(page, '#coin-match-say');
        const only = page.getByRole('button', { name: /^Select only th/ }), add = page.getByRole('button', { name: 'Add to selection', exact: true }), remove = page.getByRole('button', { name: 'Remove from selection', exact: true });
        const selBar = () => text(page, '#utxo-sel-bar');
        eq(await matchLine(), '6 coins match · 1.69802467 BTC · 5 of them selected now', `${where}: the match line counts available coins only`);
        eq(await only.innerText(), 'Select only these 6', `${where}: the button names how many`);
        eq(await text(page, '#coins-count'), '7 of 17', `${where}: the list's count says it is narrowed`);
        await only.click();
        eq(await headline(), '6 of 16 available coins selected · 1.69802467 BTC', `${where}: "Select only these" leaves exactly the matching available coins`);
        same(await ticked(), ['0.57000000', '0.40000000', '0.33456789', '0.20000000', '0.12345678', '0.07000000'], `${where}: every listed available coin is ticked, the planned one is not`);
        eq(await page.getByRole('checkbox', { name: `Select coin ${coinFilterOutpoint(5)}`, exact: true }).isDisabled(), true, `${where}: the planned coin in the range cannot be ticked`);
        eq(await matchLine(), '6 coins match · 1.69802467 BTC · 6 of them selected now', `${where}: the match line after the button`);
        eq(await selBar(), 'Selected by size, 0.07 to 0.57 BTC. The other 10 coins stay on the source wallet.', `${where}: the summary says how the selection was made`);
        await settle();
        // One estimate is two requests: the chosen output shape and the other one, for comparison.
        same(previews.slice(asked).map(b => b.whole_coins), [false, true], `${where}: the button asks for one new estimate`);
        for (const b of previews.slice(asked)) same([...b.selected_outpoints].sort(), [2, 3, 4, 6, 7, 8].map(coinFilterOutpoint), `${where}: the estimate is asked for exactly those coins`);
        // The filter row and the match line at both widths: on the page, inside the card, no sideways scroll.
        for (const [w, h] of [[1440, 1000], [390, 844]]) {
          await page.setViewportSize({ width: w, height: h });
          if (!(await from.isVisible())) await page.locator('#phone-row-coins').click();
          await from.scrollIntoViewIfNeeded();
          const at = `${where} @ ${w}px`;
          const g = await page.evaluate(() => {
            const box = el => { const r = el.getBoundingClientRect(); return { l: Math.round(r.left), r: Math.round(r.right), t: Math.round(r.top), h: Math.round(r.height), shown: el.getClientRects().length > 0 }; };
            const ids = ['cf-from', 'cf-to', 'cf-clear', 'coin-match-say', 'coin-match-only', 'coin-match-add', 'coin-match-remove', 'coin-filter-note'];
            return { card: box(document.getElementById('wz-4')), parts: Object.fromEntries(ids.map(id => [id, box(document.getElementById(id))])),
              overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
          });
          for (const [id, b] of Object.entries(g.parts)) {
            check(b.shown, `${at}: #${id} is not in view`);
            check(b.l >= g.card.l && b.r <= g.card.r, `${at}: #${id} runs outside the Coins card (${JSON.stringify([b, g.card])})`);
          }
          check(g.overflow <= 1, `${at}: the page scrolls sideways (${g.overflow}px)`);
          same([g.parts['cf-to'].t, g.parts['cf-to'].h], [g.parts['cf-from'].t, g.parts['cf-from'].h], `${at}: the two size fields share a top and a height`);
          eq(g.parts['cf-from'].h, w >= 1024 ? 32 : 44, `${at}: the size fields are as tall as the buttons`);
          same([g.parts['coin-match-only'].h, g.parts['coin-match-add'].h, g.parts['coin-match-remove'].h, g.parts['cf-clear'].h], Array(4).fill(w >= 1024 ? 32 : 44), `${at}: button heights`);
          await buttonsCentred(page, at);
          await shot(`coin-size-filter-${theme}`, w);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
        // More matches than the ten rows the list shows: the button takes them all.
        await from.fill('');
        await to.fill('0.2');
        eq(await matchLine(), '12 coins match · 0.58245677 BTC · 3 of them selected now', `${where}: one-sided range`);
        eq((await amounts()).length, 10, `${where}: the list shows its top ten`);
        await only.click();
        eq(await headline(), '12 of 16 available coins selected · 0.58245677 BTC', `${where}: coins past the top ten are selected too`);
        eq(await selBar(), 'Selected by size, up to 0.2 BTC. The other 4 coins stay on the source wallet.', `${where}: the summary for a range with no lower bound`);
        // A tick by hand afterwards: the summary is back to the custom selection words.
        await page.getByRole('checkbox', { name: `Select coin ${coinFilterOutpoint(6)}`, exact: true }).uncheck();
        eq(await headline(), '11 of 16 available coins selected · 0.38245677 BTC', `${where}: one coin unticked after the filter action`);
        eq(await selBar(), 'Custom selection. Hidden or filtered-out coins keep their selection state.', `${where}: a manual tick returns the summary to the custom words`);
        // "Add" and "Remove" change the matching coins and no other.
        await from.fill('5');
        await to.fill('');
        eq(await matchLine(), '1 coin matches · 9.00000000 BTC · not selected now', `${where}: one match`);
        eq(await only.innerText(), 'Select only this coin', `${where}: the button for one match`);
        await add.click();
        eq(await headline(), '12 of 16 available coins selected · 9.38245677 BTC', `${where}: "Add to selection" adds the match and keeps the rest`);
        eq(await matchLine(), '1 coin matches · 9.00000000 BTC · selected now', `${where}: the match line after "Add"`);
        eq(await selBar(), 'Custom selection. Hidden or filtered-out coins keep their selection state.', `${where}: "Add" is a custom selection`);
        await from.fill('0.004');
        await to.fill('0.03');
        eq(await matchLine(), '4 coins match · 0.06500000 BTC · 4 of them selected now', `${where}: the range to remove`);
        await settle();
        const beforeRemove = previews.length;
        await remove.click();
        eq(await headline(), '8 of 16 available coins selected · 9.31745677 BTC', `${where}: "Remove from selection" takes out the matches and keeps the rest`);
        same(await ticked(), [], `${where}: no listed coin is ticked after "Remove"`);
        eq(await matchLine(), '4 coins match · 0.06500000 BTC · 0 of them selected now', `${where}: the match line after "Remove"`);
        await settle();
        same(previews.slice(beforeRemove).map(b => [...b.selected_outpoints].sort()), Array(2).fill([1, 7, 8, 9, 10, 15, 16, 17].map(coinFilterOutpoint)), `${where}: the estimate after "Remove" is for the coins left`);
        // The box in the header follows the filter: it ticks and unticks the coins shown.
        const header = page.locator('#utxo-list thead input[type=checkbox]'), note = () => text(page, '#coin-filter-note');
        eq(await header.getAttribute('aria-label'), 'Select the 4 coins shown', `${where}: the header box says what it ticks`);
        eq(await note(), 'The filter changes what is listed. Your selection changes only when you press a button or tick a box. The box in the header ticks the 4 coins shown, not all 16.', `${where}: the line under the list`);
        eq(await header.isChecked(), false, `${where}: the header box with none of the shown coins selected`);
        await header.check();
        eq(await headline(), '12 of 16 available coins selected · 9.38245677 BTC', `${where}: the header box ticks the coins shown and no other`);
        eq(await header.isChecked(), true, `${where}: the header box with every shown coin selected`);
        await page.getByRole('checkbox', { name: `Select coin ${coinFilterOutpoint(13)}`, exact: true }).uncheck();
        eq(await header.evaluate(el => el.indeterminate), true, `${where}: the header box is mixed when some of the shown coins are selected`);
        await header.check();
        eq(await headline(), '12 of 16 available coins selected · 9.38245677 BTC', `${where}: the mixed header box ticks the rest of the shown coins`);
        await header.uncheck();
        eq(await headline(), '8 of 16 available coins selected · 9.31745677 BTC', `${where}: the header box unticks the coins shown and no other`);
        // "Clear filter" brings the whole list back and keeps the selection.
        await page.getByRole('button', { name: 'Clear filter', exact: true }).click();
        same([await from.inputValue(), await to.inputValue()], ['', ''], `${where}: "Clear filter" empties both fields`);
        eq(await text(page, '#coins-count'), '17', `${where}: the whole list is back`);
        eq(await page.locator('#coin-match-say').isVisible(), false, `${where}: no match line without a filter`);
        eq(await headline(), '8 of 16 available coins selected · 9.31745677 BTC', `${where}: "Clear filter" keeps the selection`);
        eq(await note(), 'The filter changes what is listed. Your selection changes only when you press a button or tick a box.', `${where}: the line under the list without a filter`);
        eq(await header.getAttribute('aria-label'), 'Select all available coins', `${where}: the header box without a filter`);
        // Something that is no range: the field is marked, nothing matches, nothing changes.
        const marks = async () => [await from.getAttribute('aria-invalid'), await to.getAttribute('aria-invalid')];
        const pressable = async () => [await only.isDisabled(), await add.isDisabled(), await remove.isDisabled(), await header.count() ? await header.isDisabled() : 'no box'];
        await from.fill('abc');
        same(await marks(), ['true', 'false'], `${where}: a non-number marks its field`);
        eq(await matchLine(), 'No coins match.', `${where}: a non-number matches nothing`);
        same(await pressable(), [true, true, true, 'no box'], `${where}: nothing to press with no match`);
        await from.fill('0.123456789');
        same(await marks(), ['true', 'false'], `${where}: nine decimal places are no amount`);
        await from.fill('0.6');
        await to.fill('0.3');
        same(await marks(), ['true', 'true'], `${where}: a "from" above its "to" marks both fields`);
        eq(await matchLine(), 'No coins match.', `${where}: a crossed range matches nothing`);
        eq(await headline(), '8 of 16 available coins selected · 9.31745677 BTC', `${where}: bad input changes no selection`);
        await from.fill('0,07');
        await to.fill('0,57');
        same(await marks(), ['false', 'false'], `${where}: a good range clears the marks`);
        eq(await matchLine(), '6 coins match · 1.69802467 BTC · 2 of them selected now', `${where}: a decimal comma reads as a point`);
        // The folded filters and the chips narrow the list too, and the match line follows them.
        await page.getByRole('button', { name: 'Clear filter', exact: true }).click();
        await page.locator('#coin-chips').getByRole('button', { name: /^Planned/ }).click();
        same(await amounts(), ['0.33294400'], `${where}: the Planned chip lists the planned coin`);
        eq(await matchLine(), 'No coins match.', `${where}: a planned coin is never a match`);
        same(await pressable(), [true, true, true, true], `${where}: nothing to press on planned coins`);
        await page.locator('#coin-chips').getByRole('button', { name: /^All/ }).click();
        await page.locator('#coin-filter-panel > summary').click();
        await page.getByLabel('Min. confirmations', { exact: true }).fill('30');
        eq(await matchLine(), '7 coins match · 0.06900000 BTC · 3 of them selected now', `${where}: a folded filter narrows the list`);
        await only.click();
        eq(await headline(), '7 of 16 available coins selected · 0.06900000 BTC', `${where}: "Select only these" with a folded filter`);
        eq(await selBar(), 'Selected by the list filters. The other 9 coins stay on the source wallet.', `${where}: the summary for a selection not made by size`);
        // A size and a folded filter together: the summary names both.
        await from.fill('0.01');
        await only.click();
        eq(await headline(), '3 of 16 available coins selected · 0.06000000 BTC', `${where}: "Select only these" with a size and a folded filter`);
        eq(await selBar(), 'Selected by size, from 0.01 BTC, and the other list filters. The other 13 coins stay on the source wallet.', `${where}: the summary for a size and a folded filter`);
        await from.fill('');
        await page.getByLabel('Min. confirmations', { exact: true }).fill('');
        // Without a filter the header box takes every available coin, as before.
        await header.check();
        eq(await headline(), '16 of 16 available coins selected · 10.88702466 BTC', `${where}: the header box without a filter selects every available coin`);
        // "Move everything" empties the size fields.
        await page.getByRole('button', { name: 'Choose coins', exact: true }).click();
        await from.fill('0.07');
        eq(await text(page, '#coins-count'), '8 of 17', `${where}: a lower bound alone`);
        await page.getByRole('button', { name: 'Move everything', exact: true }).click();
        eq(await text(page, '#coins-count'), '17', `${where}: "Move everything" shows the whole list again`);
        await page.getByRole('button', { name: 'Choose coins', exact: true }).click();
        eq(await from.inputValue(), '', `${where}: "Move everything" emptied the size field`);
        // A range that takes in every available coin: the summary says none is left out.
        await from.fill('0.0005');
        await only.click();
        eq(await headline(), '16 of 16 available coins selected · 10.88702466 BTC', `${where}: a range that holds every available coin`);
        eq(await selBar(), 'Selected by size, from 0.0005 BTC. No available coin is left out.', `${where}: the summary when no available coin is left out`);
        // A scan after "Select only these". The words stay while the selection is still every
        // available coin in the range: the same coins again, or a selected coin spent. They go
        // when the scan brings a coin in the range that is not selected.
        const rescan = async () => {
          const asked = scans.asked;
          await page.getByRole('button', { name: 'Sync source wallet', exact: true }).click();
          for (let i = 0; i < 100 && scans.asked === asked; i++) await page.waitForTimeout(50);
          check(scans.asked > asked, `${where}: the scan read the coin list again`);
          await page.locator('#coins-sync:not([disabled])').waitFor();
          await settle();
        };
        await from.fill('0.07');
        await to.fill('0.57');
        await only.click();
        eq(await selBar(), 'Selected by size, 0.07 to 0.57 BTC. The other 10 coins stay on the source wallet.', `${where}: selected by size again`);
        await rescan();
        eq(await selBar(), 'Selected by size, 0.07 to 0.57 BTC. The other 10 coins stay on the source wallet.', `${where}: a scan that finds the same coins keeps the words`);
        const all = scans.coins;
        scans.coins = all.filter(c => c.outpoint !== coinFilterOutpoint(2));
        await rescan();
        eq(await headline(), '5 of 15 available coins selected · 1.12802467 BTC', `${where}: the spent coin left the selection`);
        eq(await selBar(), 'Selected by size, 0.07 to 0.57 BTC. The other 10 coins stay on the source wallet.', `${where}: a selected coin spent: still every available coin in the range`);
        scans.coins = [...scans.coins, { ...all[1], outpoint: 'd'.repeat(64) + ':0', amount_sats: 30000000 }];
        await rescan();
        eq(await headline(), '5 of 16 available coins selected · 1.12802467 BTC', `${where}: the new coin is available and not selected`);
        eq(await matchLine(), '6 coins match · 1.42802467 BTC · 5 of them selected now', `${where}: the new coin is in the range`);
        eq(await selBar(), 'Custom selection. Hidden or filtered-out coins keep their selection state.', `${where}: a new coin in the range ends the "Selected by size" words`);
        // The vault is locked from another tab and opened again with no reload: the coin
        // choice and the typed sizes belonged to the vault that closed.
        if (theme === 'dark') {
          let lockedByOtherTab = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'coin-filter-vault-switch', scenarioName: 'wallets-only', scenarioOpts: { coinSats: COIN_FILTER_SATS, planned: [4] }, autoUnlock: true,
            mutateFx: f => { const status = f.routes['/api/setup/status']; f.routes['/api/setup/status'] = (u, b) => lockedByOtherTab ? { status: 423, body: { error: 'vault locked' } } : (typeof status === 'function' ? status(u, b) : status); },
          });
          try {
            const at = `${where}: next vault`;
            const subFrom = subPage.getByLabel('Size from', { exact: true }), subTo = subPage.getByLabel('to', { exact: true });
            const toCoins = async () => {
              await subPage.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
              await subPage.locator('#plan-mode-cfg').click();
              if (!(await subPage.locator('#coins-disclosure').evaluate(el => el.open))) await subPage.locator('#coins-disclosure > summary').click();
            };
            await toCoins();
            await subPage.getByRole('button', { name: 'Choose coins', exact: true }).click();
            await subFrom.fill('0.07');
            await subTo.fill('0.57');
            await subPage.getByRole('button', { name: 'Select only these 6', exact: true }).click();
            eq(await text(subPage, '#coins-headline'), '6 of 16 available coins selected · 1.69802467 BTC', `${at}: six coins chosen in the first vault`);
            lockedByOtherTab = true;
            await subPage.locator('#nav button.nv[data-s="dash"]').click();
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 5000 });
            lockedByOtherTab = false;
            await unlock();
            await toCoins();
            await subPage.locator('#coins-headline').getByText('16').first().waitFor();
            eq(await subPage.getByRole('button', { name: 'Move everything', exact: true }).getAttribute('aria-pressed'), 'true', `${at}: every coin moves again`);
            eq(await subFrom.isVisible(), false, `${at}: no size fields while everything moves`);
            await subPage.getByRole('button', { name: 'Choose coins', exact: true }).click();
            eq(await text(subPage, '#coins-headline'), '16 of 16 available coins selected · 10.88702466 BTC', `${at}: nothing is left out`);
            same([await subFrom.inputValue(), await subTo.inputValue()], ['', ''], `${at}: no size is typed`);
            eq(await text(subPage, '#coins-count'), '17', `${at}: the whole list is shown`);
          } finally {
            await subCtx.close();
          }
        }
      }
      // first-box-run 14, with the plan saved and locked: the filter's fields and buttons are disabled,
      // as the coin checkboxes are. The chips still narrow the view.
      if (job.checkCoinFilterLocked && screen === 'plan') {
        const where = 'coin size filter (locked plan)';
        await page.locator('#plan-mode-cfg').click();
        if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
        const off = name => page.getByRole('button', { name, exact: true, includeHidden: true }).isDisabled();
        same([await page.getByLabel('Size from', { exact: true }).isDisabled(), await page.getByLabel('to', { exact: true }).isDisabled(), await off('Clear filter')], [true, true, true], `${where}: the size fields and "Clear filter" are disabled`);
        await page.locator('#coin-chips').getByRole('button', { name: /^Available/ }).click();
        eq(await text(page, '#coin-match-say'), '16 coins match · 10.88702466 BTC · 16 of them selected now', `${where}: the chip still narrows the view`);
        same([await off('Select only these 16'), await off('Add to selection'), await off('Remove from selection')], [true, true, true], `${where}: the three filter buttons are disabled`);
        eq(await page.getByRole('checkbox', { name: 'Select the 16 coins shown', exact: true }).isDisabled(), true, `${where}: the header box is disabled`);
        eq(await page.locator('#utxo-list tbody input.pick:not(:disabled)').count(), 0, `${where}: no coin can be ticked`);
      }
      // first-box-run 16: with a plan saved and locked, Configure shows the saved plan. It asks for
      // no estimate, shows nothing as a failure, and offers one button to the review.
      if (job.checkLockedConfigure && screen === 'plan') {
        const { theme, seen } = job.checkLockedConfigure, where = `locked configure (${theme})`;
        const settle = () => page.waitForTimeout(700); // past the 350 ms the page waits before it asks for an estimate
        const shown = name => page.getByRole('button', { name, exact: true }).filter({ visible: true });
        const rail = page.getByRole('complementary', { name: 'Saved plan', exact: true });
        const failures = () => configureFailures(page, theme);
        await page.locator('#plan-mode-cfg').click();
        await settle();
        await shown('Create plan & review').click();
        await page.locator('#plan-mode-rev[aria-pressed="true"]').waitFor();
        eq(seen.generates, 1, `${where}: one plan was created`);
        // The notes from creating the plan: one line each, at its own level, on Saved review.
        const notes = page.getByRole('region', { name: 'Notes on this plan', exact: true });
        const noteLines = () => notes.locator('.plan-note').evaluateAll((els, levels) => els.map(el => [levels[getComputedStyle(el).color] || getComputedStyle(el).color, el.querySelector('b').textContent, el.textContent.replace(/\s+/g, ' ').trim(), el.getAttribute('role')]),
          { [TONES[theme].needsYou]: 'amber', [TONES[theme].stone]: 'grey', [TONES[theme].failed]: 'red' });
        const NOTES = [
          ['amber', '5 destination addresses were skipped.', '5 destination addresses were skipped. They already had history on the chain, so the plan started at the next unused address. Is the destination wallet in use somewhere else?', null],
          ['grey', 'Fees were low when this plan was made (0.168 sat/vB).', 'Fees were low when this plan was made (0.168 sat/vB). Each transaction pays that estimate or up to 25% more. No fee is raised after signing, so a send may take longer to confirm if fees climb.', null],
        ];
        await notes.waitFor({ timeout: 3000 });
        same(await noteLines(), NOTES, `${where}: two notes on Saved review, a warning and an information line`);
        eq(await page.getByText(/from when this plan was created/).count(), 0, `${where}: the notes belong to the plan, not to the session that made it`);
        await page.getByRole('button', { name: 'Refresh review', exact: true }).click();
        await page.getByText(/^Saved plan refreshed/).waitFor();
        same(await noteLines(), NOTES, `${where}: the notes stay after "Refresh review"`);
        await page.getByRole('button', { name: 'Configure', exact: true }).click();
        await rail.locator('dt').first().waitFor({ timeout: 3000 });
        await settle();
        eq(seen.previews - seen.atLock, 0, `${where}: no estimate is asked for once the plan is locked`);
        same(await failures(), [], `${where}: nothing in Configure is drawn as a failure`);
        eq(await rail.getByRole('heading').innerText(), 'Saved plan', `${where}: the rail's title`);
        same(await rail.locator('dt').allTextContents(), ['Transactions', 'Pace', 'Usually finishes in', 'Total fee'], `${where}: the rail's four rows`);
        same((await rail.locator('dd').allTextContents()).map(t => t.replace(/\s+/g, ' ').trim()), ['51', '6 of 10 · split outputs', '≈ 5d 23h', '11,526 sats'], `${where}: the four figures of the saved plan`);
        eq((await rail.innerText()).replace(/\s+/g, ' ').trim(), 'Saved plan locked Transactions 51 Pace 6 of 10 · split outputs Usually finishes in ≈ 5d 23h Total fee 11,526 sats Open saved review → To change coins, pace or fees, use Edit plan…', `${where}: the rail shows the saved plan and nothing of the estimate`);
        eq(await text(page, '#coins-headline'), '51 coins in the saved plan · 0.64260000 BTC', `${where}: the Coins headline counts the saved plan's coins`);
        eq(await page.getByText('All 51 coins on the source wallet are in the plan. None are left to plan.', { exact: true }).isVisible(), true, `${where}: the line saying no coin is left to plan`);
        eq(await shown('Open saved review →').count(), 1, `${where}: one button to the review`);
        eq(await shown('Create plan & review').count(), 0, `${where}: no Create button`);
        eq(await rail.getByText('To change coins, pace or fees, use Edit plan…', { exact: true }).isVisible(), true, `${where}: the line under the button`);
        await shot(`locked-configure-${theme}`, 1440);
        await shown('Open saved review →').click();
        same(await noteLines(), NOTES, `${where}: "Open saved review →" shows the review, with its notes`);
        await reviewRowsLineUp(page, `${where}, saved review with notes`, { usual: true, notes: true });
        await shot(`plan-notes-${theme}`, 1440);
        // The phone: the bar at the bottom carries the saved figures and the one button.
        await page.setViewportSize({ width: 390, height: 844 });
        same(await noteLines(), NOTES, `${where} @ 390px: the notes`);
        await shot(`plan-notes-${theme}`, 390);
        await page.getByRole('button', { name: 'Configure', exact: true }).click();
        const dock = page.getByLabel('Saved plan summary', { exact: true });
        eq((await dock.innerText()).replace(/\s+/g, ' ').trim(), '51 transactions · ≈ 5d 23h Figures Open saved review →', `${where} @ 390px: the bar shows the saved plan`);
        eq(await shown('Open saved review →').count(), 1, `${where} @ 390px: one button to the review`);
        eq(await shown('Create plan & review').count(), 0, `${where} @ 390px: no Create button`);
        same(await failures(), [], `${where} @ 390px: nothing is drawn as a failure`);
        await shot(`locked-configure-${theme}`, 390);
        await dock.getByRole('button', { name: "Show the saved plan's figures", exact: true }).click();
        same((await dock.locator('dd').allTextContents()).map(t => t.replace(/\s+/g, ' ').trim()), ['51', '6 of 10 · split outputs', '≈ 5d 23h', '11,526 sats'], `${where} @ 390px: the four figures open in the bar`);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        check(overflow <= 1, `${where} @ 390px: the page scrolls sideways (${overflow}px)`);
        await page.setViewportSize({ width: 1440, height: 1000 });
        eq(seen.previews - seen.atLock, 0, `${where}: still no estimate asked for`);
        // "Edit plan…" discards the plan: the live estimate and the Create button are back.
        const asked = seen.previews;
        await shown('Edit plan…').click();
        await page.getByRole('button', { name: 'Discard & edit', exact: true }).click();
        const live = page.getByRole('complementary', { name: 'Live estimate', exact: true });
        await live.getByText('Heuristic score', { exact: true }).waitFor({ timeout: 5000 });
        eq(await live.getByRole('heading').innerText(), 'Estimate', `${where}: the rail is the live estimate again after "Edit plan…"`);
        eq(await shown('Create plan & review').count(), 1, `${where}: the Create button is back`);
        eq(await shown('Open saved review →').count(), 0, `${where}: no button to a review that is gone`);
        eq(await text(page, '#coins-headline'), '51 of 51 available coins selected · 1.33229595 BTC', `${where}: the Coins headline counts the selection again`);
        await settle();
        eq(seen.previews - asked, 2, `${where}: one new estimate (both output shapes) after the plan is discarded`);
        await page.getByRole('button', { name: 'Saved review', exact: true }).click();
        eq(await notes.isVisible(), false, `${where}: the discarded plan's notes are gone`);
      }
      // first-box-run 16: a refused Create is the one thing shown under the button, in red. A plan
      // with nothing to note has no notes section. Made in Choose coins mode, so the size fields
      // are on screen under the lock (the check first-box-run 14 could not reach).
      if (job.checkCreateRefused && screen === 'plan') {
        const where = 'create refused, then plain', theme = job.checkCreateRefused;
        const shown = name => page.getByRole('button', { name, exact: true }).filter({ visible: true });
        const live = page.getByRole('complementary', { name: 'Live estimate', exact: true });
        await page.getByRole('button', { name: 'Configure', exact: true }).click();
        if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
        await page.getByRole('button', { name: 'Choose coins', exact: true }).click();
        await page.waitForTimeout(700);
        await shown('Create plan & review').click();
        const alert = live.getByRole('alert');
        await alert.waitFor({ timeout: 3000 });
        same(await configureFailures(page, theme), ['alert: refusing to plan: fees are 12.4% of the amount, above the 10% guard. Set a fee r'], `${where}: one failure in Configure, the refusal`);
        eq(await alert.innerText(), 'refusing to plan: fees are 12.4% of the amount, above the 10% guard. Set a fee range on purpose, or wait for lower fees.', `${where}: the refusal under the Create button, in the server's words`);
        const tones = await alert.evaluate(el => [getComputedStyle(el).color, el.previousElementSibling.textContent]);
        same(tones, [TONES[theme].failed, 'Creating a plan does not sign or send it.'], `${where}: the refusal is red and sits under the button's line`);
        eq(await page.locator('#plan-mode-cfg').getAttribute('aria-pressed'), 'true', `${where}: a refused Create stays on Configure`);
        await shot('create-refused', 1440);
        await shown('Create plan & review').click();
        await page.locator('#plan-mode-rev[aria-pressed="true"]').waitFor();
        await page.getByText(/^Saved plan refreshed/).waitFor();
        eq(await page.getByRole('region', { name: 'Notes on this plan', exact: true }).isVisible(), false, `${where}: no notes section for a plan with nothing to note`);
        await page.getByRole('button', { name: 'Configure', exact: true }).click();
        await page.getByRole('complementary', { name: 'Saved plan', exact: true }).locator('dt').first().waitFor({ timeout: 3000 });
        same(await configureFailures(page, theme), [], `${where}: the refusal is gone once a plan is saved`);
        // Choose coins mode under the lock: the size fields are in view and disabled.
        const from = page.getByLabel('Size from', { exact: true }), to = page.getByLabel('to', { exact: true });
        same([await from.isVisible(), await to.isVisible(), await shown('Clear filter').count()], [true, true, 1], `${where}: the size fields are on screen in Choose coins mode`);
        same([await from.isDisabled(), await to.isDisabled(), await shown('Clear filter').isDisabled()], [true, true, true], `${where}: the size fields and "Clear filter" are locked`);
        await page.locator('#coin-chips').getByRole('button', { name: /^Available/ }).click();
        eq(await text(page, '#coin-match-say'), '2 coins match · 0.00324690 BTC · 0 of them selected now', `${where}: the chip still narrows the view`);
        same([await shown('Select only these 2').isDisabled(), await shown('Add to selection').isDisabled(), await shown('Remove from selection').isDisabled()], [true, true, true], `${where}: the three filter buttons are locked`);
      }
      // first-box-run 16, a vault opened with its plan already locked and two coins outside it: the
      // Coins line names the coins left, no estimate is asked for at any point, and a plan made
      // before the vault kept a plan's notes has none to show.
      if (job.checkLockedPartly && screen === 'plan') {
        const where = 'locked configure (two coins left)';
        await page.getByRole('button', { name: 'Configure', exact: true }).click();
        await page.getByRole('complementary', { name: 'Saved plan', exact: true }).locator('dt').first().waitFor({ timeout: 3000 });
        eq(await text(page, '#coins-headline'), '51 coins in the saved plan · 0.64260000 BTC', `${where}: the Coins headline`);
        eq(await page.getByText('2 coins, 0.00324690 BTC, are not in the plan.', { exact: true }).isVisible(), true, `${where}: the line naming the coins left`);
        await page.waitForTimeout(700);
        eq(job.checkLockedPartly.seen.previews, 0, `${where}: no estimate was asked for since the vault opened`);
        await page.getByRole('button', { name: 'Open saved review →', exact: true }).filter({ visible: true }).click();
        eq(await page.getByRole('region', { name: 'Notes on this plan', exact: true }).isVisible(), false, `${where}: no notes section for a plan the vault kept no notes for`);
      }
      // First-box-run follow-ups 04: the notes come from the saved plan. No plan is created in this
      // job: the vault is opened with one, reloaded, and the plan is replaced by a Redraw.
      if (job.checkPlanNotes && screen === 'plan') {
        const where = 'plan notes', { saved } = job.checkPlanNotes;
        const lines = p => p.getByRole('region', { name: 'Notes on this plan', exact: true }).filter({ visible: true }).locator('.plan-note').evaluateAll(els => els.map(el => {
          const c = el.cloneNode(true); c.querySelectorAll('details').forEach(d => d.remove());
          return [el.dataset.level, c.textContent.replace(/\s+/g, ' ').trim()];
        }));
        const toReview = async p => {
          await p.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
          const tab = p.getByRole('button', { name: 'Saved review', exact: true });
          if (await tab.getAttribute('aria-pressed') !== 'true') await tab.click();
          await p.getByText(/^Saved plan refreshed/).waitFor({ timeout: 5000 });
        };
        const reload = async () => {
          await page.reload({ waitUntil: 'domcontentloaded' });
          await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
          await toReview(page);
        };
        const FALLBACK = [
          ['warn', '2 coins were left out as uneconomical. At 5 sat/vB each would lose too much to fees, so 2,600 sats were left on the source wallet.'],
          ['warn', '1 unconfirmed coin was set aside. 300,000 sats. A coin is planned only once a block includes it. After that, sync the source wallet and it can go into a later plan.'],
          ['warn', 'No fee estimate: planned at the 5 sat/vB default. electrum fee estimate unavailable (connection refused). On mainnet a fee this far off can leave a send stuck in its send window. Until Start, Edit plan… can set a fee range.'],
          ['warn', 'Destination addresses were not checked against the chain. The node could not be reached, so the plan uses the next addresses by this vault\'s own count. Mainnet refuses a plan in this case.'],
        ];
        saved.notes = PLAN_NOTES.fallback; // the checks above this one redrew the plan
        await reload();
        same(await lines(page), FALLBACK, `${where}: after a reload, a plan made without a node`);
        const left = page.getByRole('region', { name: 'Notes on this plan', exact: true }).getByText('Show the 2 coins', { exact: true });
        await left.click();
        same(await page.locator('#plan-notes details[open] .entity-value').evaluateAll(els => els.map(el => el.title)), ['b'.repeat(64) + ':0', 'c'.repeat(64) + ':1'], `${where}: the coins left out are named`);
        await shot('plan-notes-saved', 1440);
        // A Redraw at a capped live estimate: its one note, and none of the old plan's.
        await page.getByRole('button', { name: 'Redraw', exact: true }).click();
        await page.getByRole('button', { name: 'Redraw plan', exact: true }).click();
        const CAPPED = [['warn', "The node's fee estimate was capped. It was above the safety ceiling, so every fee band was capped there. A hostile or broken server can report inflated rates: check your node before you sign."]];
        await page.getByText("The node's fee estimate was capped.", { exact: true }).waitFor({ timeout: 5000 });
        await page.getByText(/^Saved plan refreshed/).waitFor({ timeout: 5000 });
        same(await lines(page), CAPPED, `${where}: a Redraw replaces the notes`);
        await reload();
        same(await lines(page), CAPPED, `${where}: the new plan's notes after a reload`);
        // The same vault with a plan made at a manual fee range above the guard, and one coin left out.
        saved.notes = PLAN_NOTES.manual;
        await reload();
        same(await lines(page), [
          ['warn', '1 coin was left out as uneconomical. At 235 sat/vB it would lose too much to fees, so 50,000 sats were left on the source wallet.'],
          ['warn', '2 unconfirmed coins were set aside. 410,000 sats. A coin is planned only once a block includes it. After that, sync the source wallet and they can go into a later plan.'],
          ['warn', 'The fees in this plan are above the guard. fees of 152000 sats are 14.5% of the 1050000 sats this plan moves — above the 10% guard (fee rate 235 sat/vB, source: override); planned anyway because the fee range was set by hand.'],
        ], `${where}: a plan with a manual fee range above the guard`);
        // Another vault whose plan has the same id, opened with no reload: the first vault's notes
        // are not shown while its plan loads, when it has loaded, or when it fails to load.
        const other = { notes: PLAN_NOTES.fallback, lockedByOtherTab: false, hold: null };
        const { subCtx, subPage, subFx, unlock } = await openSubPage({
          label: 'plan-notes-other-vault', scenarioName: 'signing-in-progress', autoUnlock: true,
          delays: url => (url.pathname === '/api/plan' ? other.hold : null),
          mutateFx: f => {
            const r = f.routes, plan = r['/api/plan'], status = r['/api/setup/status'];
            r['/api/plan'] = () => (other.fails ? { status: 503, body: { error: 'the plan could not be read (fixture)' } } : { ...plan, ...other.notes });
            r['/api/setup/status'] = (u, b) => (other.lockedByOtherTab ? { status: 423, body: { error: 'vault locked' } } : typeof status === 'function' ? status(u, b) : status);
          },
        });
        try {
          const at = `${where}, another vault`, card = subPage.getByRole('region', { name: 'Notes on this plan', exact: true });
          const switchVault = async () => {
            other.lockedByOtherTab = true;
            await subPage.locator('#nav button.nv[data-s="dash"]').click();
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 5000 });
            other.lockedByOtherTab = false;
            await unlock();
          };
          await toReview(subPage);
          same(await lines(subPage), FALLBACK, `${at}: the first vault's notes`);
          let letGo; other.hold = new Promise(done => { letGo = done; });
          other.notes = PLAN_NOTES.none;
          await switchVault();
          await subPage.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
          await subPage.getByText('Refreshing the saved plan…', { exact: true }).waitFor({ timeout: 5000 });
          eq(await card.isVisible(), false, `${at}: no notes while the second vault's plan loads`);
          letGo(); other.hold = null;
          await subPage.getByText(/^Saved plan refreshed/).waitFor({ timeout: 5000 });
          eq(await card.isVisible(), false, `${at}: no notes for a plan with the same id and none kept`);
          other.notes = PLAN_NOTES.fallback;
          await subPage.getByRole('button', { name: 'Refresh review', exact: true }).click();
          await card.waitFor({ timeout: 5000 });
          other.fails = true;
          await subPage.getByRole('button', { name: 'Refresh review', exact: true }).click();
          await subPage.getByText(/^Could not load the saved plan\./).waitFor({ timeout: 5000 });
          eq(await card.isVisible(), false, `${at}: no notes beside a plan that could not be loaded`);
        } finally { await subCtx.close(); }
      }
      // first-box-run 12: the address check on a device is offered only where a device is
      // involved. A pasted key folds it behind one explained line; a device import offers one
      // button naming the device. The controls line up at both widths.
      if (job.checkVerifyRow && screen === 'wallets') {
        const { theme, source } = job.checkVerifyRow, where = w => `verify row (${source}, ${theme} @ ${w}px)`;
        const group = page.getByRole('radiogroup', { name: 'Hardware wallet for address verification', exact: true });
        const show = page.getByRole('button', { name: /^Show the address on my / });
        const other = page.getByRole('button', { name: 'use another device', exact: true });
        const fold = page.locator('#wz-3 summary', { hasText: 'This key is from a hardware wallet? Check the address on its screen' });
        const explain = page.getByText('Connect the device that holds this key. It shows the first receive address on its own screen, and Longship compares it with the one above. Optional.', { exact: true });
        const box = async loc => { const b = await loc.boundingBox(); return { left: Math.round(b.x), top: Math.round(b.y), h: Math.round(b.height), right: Math.round(b.x + b.width) }; };
        const H = w => (w >= 1024 ? 36 : 44);
        const opened = async w => {
          const g = await box(group), b = await box(show);
          const boxes = await page.locator('#verify-hw-device label').evaluateAll(ls => ls.map(l => Math.round(l.getBoundingClientRect().height)));
          same(boxes, Array(5).fill(H(w)), `${where(w)}: every device box is as tall as the button`);
          eq(b.h, H(w), `${where(w)}: the button's height`);
          eq(b.left, g.left, `${where(w)}: the picker and the button start at the same edge`);
          check(b.top >= g.top + g.h, `${where(w)}: the button sits under the picker (${JSON.stringify([g, b])})`);
          check(g.right <= w && b.right <= w, `${where(w)}: the controls stay on the page (${JSON.stringify([g, b])})`);
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
          check(overflow <= 1, `${where(w)}: the page scrolls sideways (${overflow}px)`);
        };
        eq(await page.getByRole('button', { name: 'Verify on device', exact: true }).count(), 0, `${where(1440)}: no button is called "Verify on device"`);
        // Only a device import may say the destination was verified on a device.
        eq(await page.locator('#wz-3 .wz-card-top .sub').innerText(), { device: 'a fresh wallet, verified on your device', ledger: 'a fresh wallet, verified on your device', pasted: 'a fresh wallet, from a pasted key', multisig: 'a fresh multisig wallet' }[source], `${where(1440)}: the card's sub-line`);
        if (source === 'multisig') {
          // One button for the first address and one per listed address, all in the same words.
          await group.getByRole('radio', { name: 'Jade', exact: true }).check();
          for (const [w, h] of [[1440, 1000], [390, 844]]) {
            await page.setViewportSize({ width: w, height: h });
            same(await show.allInnerTexts(), Array(4).fill('Show the address on my Jade'), `${where(w)}: the buttons name the picked device`);
            const rights = await show.evaluateAll(bs => bs.map(b => Math.round(b.getBoundingClientRect().right)));
            check(rights.every(x => x <= w), `${where(w)}: every button stays on the page (${rights})`);
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            check(overflow <= 1, `${where(w)}: the page scrolls sideways (${overflow}px)`);
            await show.last().scrollIntoViewIfNeeded();
            await shot(`verify-row-multisig-${theme}`, w);
          }
          await page.setViewportSize({ width: 1440, height: 1000 });
        } else if (source === 'ledger') {
          // A freshly loaded page has Trezor picked; the stored row knows it was a Ledger.
          eq(await show.innerText(), 'Show the address on my Ledger', `${where(1440)}: the button names the device the wallet was imported from`);
          eq(await text(page, '#new-facts'), "First receive address. Check it on your Ledger's own screen: a compromised computer cannot draw there.", `${where(1440)}: the words under the address`);
          eq(await group.isVisible(), false, `${where(1440)}: no picker until "use another device"`);
          await other.click();
          await group.getByRole('radio', { name: 'Jade', exact: true }).check();
          eq(await show.innerText(), 'Show the address on my Jade', `${where(1440)}: after "use another device" the button names the picked device`);
        } else if (source === 'device') {
          eq(await text(page, '#new-facts'), "First receive address. Check it on your Trezor's own screen: a compromised computer cannot draw there.", `${where(1440)}: the words under the address`);
          eq(await fold.isVisible(), false, `${where(1440)}: no folded line for a device import`);
          for (const [w, h] of [[1440, 1000], [390, 844]]) {
            await page.setViewportSize({ width: w, height: h });
            await show.scrollIntoViewIfNeeded();
            eq(await show.innerText(), 'Show the address on my Trezor', `${where(w)}: one button naming the device`);
            eq(await group.isVisible(), false, `${where(w)}: no picker until "use another device"`);
            const b = await box(show), o = await box(other);
            same([b.top, b.h, o.top, o.h], [b.top, H(w), b.top, H(w)], `${where(w)}: the button and "use another device" share a top and a height`);
            check(o.left >= b.right && o.right <= w, `${where(w)}: "use another device" sits beside the button, on the page (${JSON.stringify([b, o])})`);
            await shot(`verify-row-device-${theme}`, w);
          }
          await page.setViewportSize({ width: 1440, height: 1000 });
          await other.click();
          eq(await group.isVisible(), true, `${where(1440)}: "use another device" opens the picker`);
          eq(await other.count(), 0, `${where(1440)}: "use another device" is gone once the picker is open`);
          await group.getByRole('radio', { name: 'Ledger', exact: true }).check();
          eq(await show.innerText(), 'Show the address on my Ledger', `${where(1440)}: the button names the picked device`);
          eq(await text(page, '#new-facts'), "First receive address. Check it on your Ledger's own screen: a compromised computer cannot draw there.", `${where(1440)}: the words under the address name the picked device`);
        } else {
          eq(await text(page, '#new-facts'), 'First receive address. Compare it with the one your wallet shows for this seed.', `${where(1440)}: the words under the address`);
          const kv = await page.locator('#new-captured').innerText();
          check(/not in the descriptor · imported from a pasted key/.test(kv.replace(/\s+/g, ' ')), `${where(1440)}: the Fingerprint line: "${kv}"`);
          check(!/signing/.test(kv), `${where(1440)}: a destination never signs, and its key list says nothing about signing: "${kv}"`);
          for (const [w, h] of [[1440, 1000], [390, 844]]) {
            await page.setViewportSize({ width: w, height: h });
            await fold.scrollIntoViewIfNeeded();
            eq(await fold.isVisible(), true, `${where(w)}: the folded line is in view`);
            eq(await group.isVisible(), false, `${where(w)}: no picker while folded`);
            eq(await show.isVisible(), false, `${where(w)}: no "Show the address" button while folded`);
            eq(await explain.isVisible(), false, `${where(w)}: the explanation is folded too`);
            await shot(`verify-row-pasted-${theme}`, w);
          }
          await page.setViewportSize({ width: 1440, height: 1000 });
          await fold.click();
          eq(await explain.isVisible(), true, `${where(1440)}: opened, one sentence says what happens`);
          eq(await group.isVisible(), true, `${where(1440)}: opened, the picker shows`);
          eq(await show.innerText(), 'Show the address on my Trezor', `${where(1440)}: opened, one button naming the device`);
          eq(await other.count(), 0, `${where(1440)}: no "use another device" beside an open picker`);
          // The check itself, pressed inside the fold: the stand-in Trezor shows the same address.
          await show.click();
          const result = page.locator('#new-verify-fold [role="status"]');
          await result.getByText('device matches', { exact: true }).waitFor({ timeout: 5000 }).catch(() => { throw new Failure(`${where(1440)}: pressing the button in the fold gave no result`); });
          eq((await result.innerText()).replace(/\s+/g, ' ').trim(), "device matches Trezor confirmed m/84'/1'/0'/0/0", `${where(1440)}: the result line, inside the fold`);
          eq(await show.innerText(), 'Show the address on my Trezor', `${where(1440)}: the button reads the same after the check`);
        }
        if (source !== 'multisig') for (const [w, h] of [[1440, 1000], [390, 844]]) {
          await page.setViewportSize({ width: w, height: h });
          await show.scrollIntoViewIfNeeded();
          await opened(w);
          await shot(`verify-row-${source}-open-${theme}`, w);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // first-box-run 07: a hardware wallet import says what it is doing. Before the click, the
      // list of what the device will ask; a failed key read leaves a red step and the form open;
      // with the scan held open, the card already shows the key and the list has the scan as
      // its current step; when the scan answers, the pill and one line say what was found.
      if (job.checkImportReadout && screen === 'wallets') {
        const { theme, gate } = job.checkImportReadout;
        const TONE = TONES[theme];
        const read = () => page.evaluate(() => {
          const card = document.getElementById('wz-2').getBoundingClientRect(), host = document.getElementById('old-msg');
          const tone = el => (el ? getComputedStyle(el).color : null);
          const steps = [...host.querySelectorAll('.hw-steps li')].map(li => {
            const r = li.getBoundingClientRect(), tail = li.querySelector('.hw-step-tail'), q = n => li.querySelector('.hw-step-' + n);
            return {
              state: li.dataset.state, label: q('label').textContent, tail: tail.textContent, words: q('words').textContent, note: q('note').textContent,
              waits: li.querySelectorAll('.ls-wait').length, labelTone: tone(q('label')), markTone: tone(q('mark')), tailTone: tone(tail), wordsTone: tone(q('words')),
              inCard: r.left >= card.left - 0.5 && r.right <= card.right + 0.5, tailCut: tail.scrollWidth > tail.clientWidth + 1,
              tailRightOfLabel: !tail.textContent || tail.getBoundingClientRect().left >= q('label').getBoundingClientRect().left,
            };
          });
          const pill = document.querySelector('#old-status-pill .s'), pr = pill.getBoundingClientRect();
          return {
            steps, line: host.querySelector('.hw-steps') ? null : host.textContent, lineTone: tone(host), role: host.getAttribute('role'),
            lineInStoredCard: !!host.closest('#old-stored'),
            pill: pill.textContent.trim(), pillTone: tone(pill), pillWaits: pill.querySelectorAll('.ls-wait').length, pillInCard: pr.left >= card.left - 0.5 && pr.right <= card.right + 0.5,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        const box = sel => page.evaluate(sel => { const r = document.querySelector(sel).getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(n => Math.round(n * 10) / 10); }, sel);
        const at = async (w, h) => { await page.setViewportSize({ width: w, height: h }); await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))); };

        eq(await text(page, '#old-headline'), 'No source wallet yet', `import readout (${theme}): the vault starts with no source wallet`);
        eq(await visible(page, '#old-replace-btn'), false, `import readout (${theme}): a first import, nothing to replace`);
        await page.locator('#old-method-device').click();
        for (const [w, h] of [[1440, 1000], [390, 844]]) {
          await at(w, h);
          const where = `import readout, before the click (${theme} @ ${w}px)`;
          const asks = await page.evaluate(() => {
            const ol = document.querySelector('#hw-note-old ol.hw-asks'), btn = document.getElementById('old-import-device').getBoundingClientRect(), form = document.getElementById('old-import').getBoundingClientRect();
            const items = [...ol.querySelectorAll('li')].map(li => { const r = li.getBoundingClientRect(); return { text: li.textContent, in: r.left >= form.left - 0.5 && r.right <= form.right + 0.5, top: r.top }; });
            return { items, under: items[0].top >= btn.bottom, link: [...document.querySelectorAll('#hw-note-old .linkbtn')].map(b => b.textContent), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
          });
          same(asks.items.map(i => i.text), [
            "Pick your Trezor in the browser's device window.",
            'Unlock it on the device. A Safe 7 also shows a pairing code the first time: type it here.',
            'If you use a passphrase (hidden wallet), the device asks for it on its own screen. Use the same one later for signing.',
            "Longship reads the account's public key. Never a seed.",
          ], `${where}: what the Trezor will ask`);
          check(asks.under && asks.items.every(i => i.in), `${where}: the list sits under the connect button, inside the form`);
          same(asks.link, ['Check or change passphrase protection on the device'], `${where}: the passphrase link stays`);
          check(asks.overflow <= 1, `${where}: the page scrolls sideways (${asks.overflow}px)`);
          await shot(`import-before-${theme}`, w);
        }
        await at(1440, 1000);

        // The first key read fails: the list appears under the button, which stays where it was.
        const btnBefore = await box('#old-import-device');
        await page.locator('#old-import-device').click();
        await page.waitForSelector('#old-msg .hw-steps li[data-state="failed"]', { timeout: 5000 }).catch(() => { throw new Failure(`import readout (${theme}): a failed key read left no red step`); });
        let m = await read();
        const whereFail = `import readout, key read failed (${theme})`;
        same(m.steps.map(s => [s.state, s.label]), [['done', 'Connected'], ['done', 'Unlocked on the device'], ['done', 'Passphrase entered on the device'], ['failed', 'Reading the account key']], `${whereFail}: the steps, ending at the red one`);
        eq(m.steps[3].words, 'Failed to get public key: Device(0x6a82)', `${whereFail}: the red step carries the device's words`);
        same([m.steps[3].labelTone, m.steps[3].wordsTone, m.steps[3].markTone], [TONE.failed, TONE.failed, TONE.failed], `${whereFail}: the failed step is red`);
        eq(m.steps.reduce((n, s) => n + s.waits, 0), 0, `${whereFail}: nothing is waiting`);
        eq(m.role, 'alert', `${whereFail}: the failure is announced`);
        eq(await visible(page, '#old-import'), true, `${whereFail}: the form is still open`);
        same(await box('#old-import-device'), btnBefore, `${whereFail}: the connect button did not move when the list appeared`);
        await shot(`import-failed-${theme}`, 1440);

        // The second try reads the key; the scan is held open.
        let release; gate.hold = new Promise(r => { release = r; });
        await page.locator('#old-import-device').click();
        await page.waitForSelector('#old-status-pill .ls-wait', { timeout: 5000 }).catch(() => { throw new Failure(`import readout (${theme}): the card never said it was scanning`); });
        await page.waitForFunction(() => document.querySelector('#old-msg .hw-step-count')?.textContent === '140 checked', null, { timeout: 5000 }).catch(() => { throw new Failure(`import readout (${theme}): the scan step never showed the count`); });
        for (const [w, h] of [[1440, 1000], [390, 844]]) {
          await at(w, h);
          const where = `import readout, scanning (${theme} @ ${w}px)`;
          m = await read();
          same(m.steps.map(s => [s.state, s.label]), [['done', 'Connected'], ['done', 'Unlocked on the device'], ['done', 'Passphrase entered on the device'], ['done', 'Account key read'], ['done', 'Saved as the source wallet'], ['now', 'Scanning addresses for coins']],
            `${where}: five ticked steps and the scan as the current one`);
          same(m.steps.slice(0, 5).map(s => s.tail), ['Trezor (Safe 5)', '', '', '98b6f203', ''], `${where}: the model and the fingerprint beside their steps`);
          check(/^140 checked\d+:\d\d$/.test(m.steps[5].tail), `${where}: the scan step shows the count, then the time ("${m.steps[5].tail}")`);
          eq(m.steps[5].note, 'Over Tor this can take a few minutes. You can unplug the device.', `${where}: the line under the scan step`);
          same(m.steps.map(s => s.waits), [0, 0, 0, 0, 0, 1], `${where}: only the current step carries the wait line`);
          check(m.steps.slice(0, 5).every(s => s.markTone === TONE.confirmed && s.labelTone === TONE.ink), `${where}: finished steps have a green tick and plain words (${JSON.stringify(m.steps.slice(0, 5).map(s => [s.markTone, s.labelTone]))})`);
          same([m.steps[5].labelTone, m.steps[5].tailTone, m.steps[5].markTone], [TONE.ink, TONE.stone, TONE.stone], `${where}: the step in flight is neutral, not green`);
          check(m.steps.every(s => s.inCard && !s.tailCut && s.tailRightOfLabel), `${where}: a step leaves the card or cuts its count (${JSON.stringify(m.steps.filter(s => !s.inCard || s.tailCut || !s.tailRightOfLabel).map(s => s.label))})`);
          eq(m.lineInStoredCard, true, `${where}: the list sits in the source card`);
          same([m.pill, m.pillWaits, m.pillTone, m.pillInCard], ['scanning for coins', 1, TONE.stone, true], `${where}: the card's pill`);
          eq(await visible(page, '#old-import'), false, `${where}: the form is closed`);
          check((await text(page, '#old-captured')).includes('98b6f203 · imported from hardware wallet'), `${where}: the card shows the key the device gave: "${await text(page, '#old-captured')}"`);
          eq(await text(page, '#old-headline'), 'Source stored', `${where}: the headline says stored, and nothing about coins`);
          check(!/No source wallet yet|No coins found yet|not imported yet/.test(await text(page, '#wz-2')), `${where}: the card claims nothing about coins while scanning: "${await text(page, '#old-headline')}"`);
          check(m.overflow <= 1, `${where}: the page scrolls sideways (${m.overflow}px)`);
          await shot(`import-scanning-${theme}`, w);
        }
        gate.hold = null; release();
        await page.waitForFunction(() => !document.querySelector('#old-status-pill .ls-wait'), null, { timeout: 5000 }).catch(() => { throw new Failure(`import readout (${theme}): the scan never ended on the card`); });
        for (const [w, h] of [[390, 844], [1440, 1000]]) {
          await at(w, h);
          const where = `import readout, done (${theme} @ ${w}px)`;
          m = await read();
          same([m.pill, m.pillWaits, m.pillTone, m.pillInCard], ['5 coins · 0.01561725 BTC', 0, TONE.confirmed, true], `${where}: the pill shows coins and total`);
          eq(m.line, 'Found 5 coins on 5 addresses after checking 180 addresses.', `${where}: one line says what was found`);
          eq(m.lineTone, TONE.confirmed, `${where}: the final result is green`);
          check(m.overflow <= 1, `${where}: the page scrolls sideways (${m.overflow}px)`);
          await shot(`import-done-${theme}`, w);
        }
      }
      // first-box-run follow-ups 06: Tor never carries traffic. Three retries, 5, 10 and 20 s apart on the
      // browser's fake clock, then the Tor route line says so in red. Last on its page: the clock stays fake.
      if (job.checkTorGaveUp && screen === 'connection') {
        const { refuse } = job.checkTorGaveUp, where = 'Tor retries run out';
        const tests = [], torLine = page.locator('#conn-checks li[data-check="tor"]');
        page.on('request', q => { const u = new URL(q.url()); if (u.pathname === '/api/chain/status' && u.searchParams.get('probe') !== 'false') tests.push(u.searchParams.get('test')); });
        const says = words => page.waitForFunction(t => document.querySelector('#conn-checks li[data-check="tor"] .hw-step-words')?.textContent === t, words, { timeout: 5000, polling: 50 })
          .catch(async () => { throw new Failure(`${where}: expected "${words}", the Tor route line says "${await torLine.locator('.hw-step-words').textContent().catch(() => '(no line)')}"`); });
        await page.clock.install();
        refuse.on = true;
        page.once('close', () => { refuse.on = false; }); // a failed job is run a second time, from the same fixture
        await page.locator('#connect-retest').click();
        let asked = 0;
        for (const [words, wait] of [
          ['Tor may still be starting — trying again in 5 s (attempt 1 of 3). Nothing is sent until it works.', 5000],
          ['Tor may still be starting — trying again in 10 s (attempt 2 of 3). Nothing is sent until it works.', 10000],
          ['Tor may still be starting — trying again in 20 s (attempt 3 of 3). Nothing is sent until it works.', 20000],
        ]) {
          await says(words);
          eq(tests.length, ++asked, `${where}: one test per try`);
          eq(await page.locator('#connect-apply').getAttribute('data-state'), 'testing', `${where}: still testing before try ${asked + 1}`);
          await page.clock.fastForward(wait);
        }
        await says('Still failing after 3 retries. Check that Tor is running and bootstrapped (its log says "Bootstrapped 100%"), then press Test again. proxy connect timed out');
        eq(await torLine.getAttribute('data-state'), 'failed', `${where}: the line is the failed check`);
        eq(await torLine.locator('.hw-step-mark').textContent(), '✕', `${where}: its mark`);
        eq(await text(page, '#connect-status-title'), 'Connection is not working', `${where}: the verdict`);
        eq(await visible(page, '#connect-retest'), true, `${where}: Test again is there to press`);
        await page.clock.fastForward(60000);
        await page.evaluate(() => new Promise(done => requestAnimationFrame(done)));
        eq(tests.length, 4, `${where}: the first try and three retries, then none`);
      }
      // first-box-run 09: Save & test as a list of checks: testing, works and failed.
      if (job.checkConnChecklist && screen === 'connection') {
        const { theme, gate } = job.checkConnChecklist;
        gate.reset(); // a failed job is run a second time, from the same fixture
        const TONE = TONES[theme];
        const read = () => page.evaluate(() => {
          const card = document.getElementById('conn-panel').getBoundingClientRect(), box = document.getElementById('conn-checks');
          const tone = el => getComputedStyle(el).color, seen = el => el.checkVisibility(); // false inside a folded <details> too
          const inCard = el => { const r = el.getBoundingClientRect(); return r.left >= card.left - 0.5 && r.right <= card.right + 0.5; };
          const rows = [...box.querySelectorAll('#conn-checks-list > li')].map(li => {
            const q = n => li.querySelector(':scope > .hw-step-' + n);
            return { key: li.dataset.check, state: li.dataset.state, seen: seen(li), mark: q('mark').textContent, label: q('label').textContent, tail: q('tail').textContent, words: q('words').textContent, note: q('note').textContent,
              waits: li.querySelectorAll('.ls-wait').length, labelTone: tone(q('label')), markTone: tone(q('mark')), wordsTone: tone(q('words')), inCard: inCard(li), tailCut: q('tail').scrollWidth > q('tail').clientWidth + 1,
              servers: [...li.querySelectorAll('.ct-srv li')].map(s => ({ state: s.dataset.state, text: [...s.children].map(c => c.textContent).filter(Boolean).join(' | '), markTone: tone(s.children[0]), inCard: inCard(s) })) };
          });
          const fold = box.querySelector('summary'), retest = document.getElementById('connect-retest'), rr = retest.getBoundingClientRect();
          return { rows, shown: seen(box), fold: seen(fold) ? fold.textContent : null, title: document.getElementById('connect-status-title').textContent, titleTone: tone(document.getElementById('connect-status-wrap')),
            detail: document.getElementById('connect-status-detail').textContent, stripWaits: document.querySelectorAll('#connect-status-wrap .ls-wait').length,
            retest: seen(retest) ? [Math.round(rr.left * 10) / 10, Math.round(rr.right * 10) / 10] : null, detailsOpen: document.getElementById('connection-diagnostics').open,
            top: Math.round(document.getElementById('connect-apply').getBoundingClientRect().top + scrollY),
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        const at = async (w, h) => { await page.setViewportSize({ width: w, height: h }); await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))); };
        const SIZES = [[1440, 1000], [390, 844]];
        const fits = (m, where) => {
          check(m.overflow <= 1, `${where}: the page scrolls sideways (${m.overflow}px)`);
          check(m.rows.every(r => r.inCard && !r.tailCut && r.servers.every(s => s.inCard)), `${where}: a line leaves the card or is cut (${JSON.stringify(m.rows.map(r => [r.key, r.inCard, r.tailCut]))})`);
        };
        const retestAt = {};
        for (const [w, h] of SIZES) { await at(w, h); retestAt[w] = (await read()).retest; }
        await at(1440, 1000);

        // Testing: the status request is held; the record is the board's.
        let release; gate.hold = new Promise(r => { release = r; });
        await page.locator('#connect-retest').click();
        await page.waitForFunction(() => document.querySelector('#conn-checks li[data-check="send"] .hw-step-tail')?.textContent === '5 of 8 asked · 4 answered', null, { timeout: 5000 }).catch(() => { throw new Failure(`connection checklist (${theme}): the list never showed the servers asked`); });
        let topTesting = null;
        for (const [w, h] of SIZES) {
          await at(w, h);
          const where = `connection checklist, testing (${theme} @ ${w}px)`, m = await read();
          eq(m.title, 'Testing the connection…', `${where}: title`);
          eq(m.detail, 'This can take up to two minutes.', `${where}: one line of expectation`);
          eq(m.fold, null, `${where}: nothing to unfold while testing`);
          same(m.rows.map(r => [r.state, r.mark, r.label, r.tail, r.words]), [
            ['done', '✓', 'Read server', 'electrs/0.12.1 · 0.2 s', 'tcp://10.0.3.1:50001 · your own node'],
            ['done', '✓', 'Tor route', 'verified · 3.1 s', ''],
            ['now', '', 'Sending servers', '5 of 8 asked · 4 answered', ''],
          ], `${where}: the three checks`);
          same(m.rows[2].servers.map(s => s.text), [
            '✓ | aaaaaaaaaaaa…aaaa.onion | block 927,114 · 4.0 s',
            '✓ | bbbbbbbbbbbb…bbbb.onion | block 927,114 · 5.2 s',
            '✕ | cccccccccccc…cccc.onion | no answer in 20 s',
            '✓ | dddddddddddd…dddd.onion | block 927,114 · 6.8 s',
            '✓ | eeeeeeeeeeee…eeee.onion | block 927,113 · 9.1 s',
            '· | 3 more, asking…',
          ], `${where}: one line per settled server, one for the rest`);
          same([m.rows[0].markTone, m.rows[0].labelTone, m.rows[0].wordsTone], [TONE.confirmed, TONE.ink, TONE.stone], `${where}: a passed check: green tick, ink name, stone detail`);
          same(m.rows[2].servers.map(s => s.markTone), [TONE.confirmed, TONE.confirmed, TONE.failed, TONE.confirmed, TONE.confirmed, TONE.stone], `${where}: server marks`);
          same([m.rows.reduce((n, r) => n + r.waits, 0), m.rows[2].waits, m.stripWaits], [1, 1, 0], `${where}: one wait mark, on the check in flight`);
          fits(m, where);
          if (w === 1440) topTesting = m.top;
          await shot(`conn-testing-${theme}`, w);
        }
        await at(1440, 1000);

        // Works: one summary line, the list folded.
        gate.progress = gate.done; release(); gate.hold = null;
        await page.waitForSelector('#connect-apply[data-state="ok"]', { timeout: 5000 }).catch(() => { throw new Failure(`connection checklist (${theme}): the test never ended`); });
        for (const [w, h] of SIZES) {
          await at(w, h);
          const where = `connection checklist, works (${theme} @ ${w}px)`, m = await read();
          eq(m.title, 'Connection works', `${where}: title`);
          check(/^Reads: your own node · Sends: 6 of 8 Tor servers answered, sends rotate through them · tested \d{1,2}:\d{2}/.test(m.detail), `${where}: the summary line (${m.detail})`);
          eq(m.fold, 'Show each check', `${where}: the list is one click away`);
          check(m.rows.every(r => !r.seen), `${where}: the list is folded`);
          same(m.retest, retestAt[w], `${where}: the button is where it was before the test`);
          eq(m.detailsOpen, false, `${where}: Test details stays folded`);
          fits(m, where);
          if (w === 1440) eq(m.top, topTesting, `${where}: the strip did not move up or down`);
          await shot(`conn-works-${theme}`, w);
        }
        await at(1440, 1000);
        await page.getByText('Show each check', { exact: true }).click();
        {
          const where = `connection checklist, works, unfolded (${theme})`, m = await read();
          same(m.rows.map(r => [r.state, r.label, r.tail]), [['done', 'Read server', 'electrs/0.12.1 · 0.2 s'], ['done', 'Tor route', 'verified · 3.1 s'], ['done', 'Sending servers', '8 of 8 asked · 6 answered']], `${where}: the list as it ended`);
          eq(m.rows[2].servers.length, 8, `${where}: every server has its line`);
          eq(m.rows.reduce((n, r) => n + r.waits, 0), 0, `${where}: nothing is waiting`);
          same(m.retest, retestAt[1440], `${where}: unfolding does not move the button sideways`);
          fits(m, where);
          await shot(`conn-works-open-${theme}`, 1440);
        }

        // Failed: the read server does not answer. The list stays open, its line in red.
        gate.fail();
        await page.locator('#connect-retest').click();
        await page.waitForSelector('#connect-apply[data-state="bad"]', { timeout: 5000 }).catch(() => { throw new Failure(`connection checklist (${theme}): a failed read server did not end the test as failed`); });
        for (const [w, h] of SIZES) {
          await at(w, h);
          const where = `connection checklist, failed (${theme} @ ${w}px)`, m = await read();
          eq(m.title, 'Connection is not working', `${where}: title`);
          eq(m.fold, null, `${where}: the list is open, nothing to unfold`);
          check(m.rows.every(r => r.seen), `${where}: every check is in view`);
          same([m.rows[0].state, m.rows[0].mark, m.rows[0].words, m.rows[0].note], ['failed', '✕', 'connect: Connection refused (os error 61)', 'tcp://10.0.3.1:50001 · your own node'], `${where}: the read line carries the reason`);
          same([m.rows[0].markTone, m.rows[0].labelTone, m.rows[0].wordsTone, m.titleTone], [TONE.failed, TONE.failed, TONE.failed, TONE.failed], `${where}: the failed check is red`);
          same([m.rows[1].state, m.rows[1].markTone, m.rows[1].labelTone], ['done', TONE.confirmed, TONE.ink], `${where}: a check that passed is not`);
          same(m.retest, retestAt[w], `${where}: the button is where it was`);
          eq(m.detailsOpen, false, `${where}: Test details is not a second copy`);
          fits(m, where);
          await shot(`conn-failed-${theme}`, w);
        }
        await at(1440, 1000);
      }
      if (job.checkSignPhone && screen === 'sign') {
        await page.setViewportSize({ width: 390, height: 844 });
        const phoneSign = await page.evaluate(() => {
          const steps = [...document.querySelectorAll('#stepper .st')].map(b => {
            const r = b.getBoundingClientRect();
            return { text: b.textContent.trim(), w: Math.round(r.width), h: Math.round(r.height) };
          });
          const dock = document.getElementById('sign-dock').getBoundingClientRect();
          const tab = document.getElementById('phone-tabbar').getBoundingClientRect();
          const dcs = getComputedStyle(document.getElementById('sign-dock'));
          const dockBtns = [...document.querySelectorAll('#sign-dock-tabs button, #sign-dock-phone-quick button')].map(b => {
            const r = b.getBoundingClientRect();
            return { text: b.textContent.trim(), w: Math.round(r.width), h: Math.round(r.height) };
          });
          const phoneRows = [...document.querySelectorAll('#sign-phone-list .sign-phone-row')].map(b => {
            const r = b.getBoundingClientRect();
            return { w: Math.round(r.width), h: Math.round(r.height) };
          });
          return {
            steps,
            dockPos: dcs.position,
            dock: { top: Math.round(dock.top), bottom: Math.round(dock.bottom), h: Math.round(dock.height) },
            tab: { top: Math.round(tab.top), bottom: Math.round(tab.bottom), h: Math.round(tab.height) },
            dockBtns,
            phoneRows,
            grabVisible: getComputedStyle(document.getElementById('sign-sheet-toggle')).display !== 'none',
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        same(phoneSign.steps.map(s => s.text), ['wallets', 'plan', 'sign', 'start'], 'sign phone: .steps4 has 4 move steps');
        check(phoneSign.steps.every(s => s.w >= 44 && s.h >= 44), `sign phone: .steps4 targets >=44px (${JSON.stringify(phoneSign.steps)})`);
        eq(phoneSign.dockPos, 'fixed', 'sign phone: Signing dock renders as fixed bottom sheet');
        eq(phoneSign.grabVisible, true, 'sign phone: grab handle visible on phone sheet');
        check(phoneSign.dock.h > 100 && phoneSign.dock.bottom <= phoneSign.tab.top + 1 && phoneSign.dock.bottom >= phoneSign.tab.top - 2,
          `sign phone: Signing dock sheet sits directly above 68px tabbar (${JSON.stringify({ dock: phoneSign.dock, tab: phoneSign.tab })})`);
        check(phoneSign.dockBtns.length >= 3 && phoneSign.dockBtns.every(b => b.w >= 44 && b.h >= 44), `sign phone: sheet controls >=44px (${JSON.stringify(phoneSign.dockBtns)})`);
        eq(await visible(page, '#sign-list table'), false, 'sign phone: the queue table stays hidden under 720px');
        check(phoneSign.phoneRows.length > 0 && phoneSign.phoneRows.every(r => r.h >= 44), `sign phone: queue rows >=44px (${JSON.stringify(phoneSign.phoneRows)})`);
        check(phoneSign.overflow <= 1, `sign phone: no horizontal overflow at 390px (${phoneSign.overflow}px)`);
        await shot('sign-workstation-phone', 390);
        // Expand bottom sheet via grab handle, verify full dropzone/textarea reachable, then collapse.
        await page.locator('#sign-sheet-toggle').click();
        eq(await page.locator('#sign-sheet-toggle').getAttribute('aria-expanded'), 'true', 'sign phone: grab handle expands sheet');
        await page.locator('#sign-tab-ext').click();
        eq(await visible(page, '#psbt-dropzone'), true, 'sign phone: expanded sheet shows .psbt dropzone');
        await page.locator('#sign-sheet-toggle').click();
        eq(await page.locator('#sign-sheet-toggle').getAttribute('aria-expanded'), 'false', 'sign phone: grab handle collapses sheet');
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // First-box-run follow-ups 02: the queue table fits its box beside the dock, with a row
      // open and with none, so no column needs a sideways scroll. At 1280 and 1024 px it
      // leaves out two columns, whose values the open row shows.
      if (job.checkQueueFits && screen === 'sign') {
        const wrong = [];
        for (const width of [1440, 1280, 1024]) {
          await page.setViewportSize({ width, height: 1000 });
          await page.waitForFunction(() => !document.querySelector('#sign-phone-list #sign-open'), null, { timeout: 3000 });
          for (const open of [false, true]) {
            const opened = page.locator('#sign-list tr.c-row[aria-expanded="true"]');
            if (await opened.count()) await opened.locator('td').first().click();
            if (open) await page.locator('#sign-list tr.c-row').nth(1).locator('td').first().click();
            eq(await opened.count(), open ? 1 : 0, `queue fits @ ${width}px: rows open`);
            const g = await page.evaluate(() => {
              const wrap = document.querySelector('#sign-list .c-table-wrap'), box = wrap.getBoundingClientRect();
              const amounts = [...wrap.querySelectorAll('tr.c-row')].map(tr => tr.cells[tr.cells.length - 1].getBoundingClientRect().right);
              return { scroll: wrap.scrollWidth, client: wrap.clientWidth, left: wrap.scrollLeft, amount: Math.max(...amounts) - box.left - wrap.clientLeft,
                cols: [...wrap.querySelectorAll('thead th')].filter(th => th.getClientRects().length).map(th => th.textContent) };
            });
            const at = `${width}px, ${open ? 'a row open' : 'no row open'}`;
            if (g.scroll > g.client) wrong.push(`${at}: the table is ${g.scroll} px wide in a ${g.client} px box`);
            if (g.left !== 0 || g.amount > g.client + 0.5) wrong.push(`${at}: Amount ends at ${g.amount.toFixed(1)} px of ${g.client} (scrolled ${g.left})`);
            same(g.cols, width === 1440 ? ['Status', '#', 'In → out', 'Fee', 'Signed', 'Amount'] : ['Status', '#', 'Signed', 'Amount'], `queue fits @ ${at}: the columns on screen`);
            if (open) {
              const row = '#sign-list tr.c-row[aria-expanded="true"] + tr.c-detail';
              check(/Fee [\d,]+ sats/.test(await text(page, `${row} #sign-sel-meta`)), `queue fits @ ${at}: the open row says the fee`);
              check(await visible(page, `${row} .c-flow .fn.in`) && await visible(page, `${row} .c-flow .fn.out`), `queue fits @ ${at}: the open row shows the inputs and outputs`);
            }
          }
          await shot('sign-queue-fits', width);
        }
        check(!wrong.length, `queue fits: ${wrong.join('; ')}`);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // first-box-run 20: a transaction in the signing queue opens under its own row. 51
      // transactions: 1-10 signed and held, 11-41 prepared, 42-51 still to prepare.
      if (job.checkSignOpenRow && screen === 'sign') {
        const theme = job.checkSignOpenRow, where = `sign open row (${theme})`;
        const rowSel = n => `#sign-list tr.c-row[data-tx="${n}"]`;
        // What the user sees of row n and of whatever sits directly under it.
        const look = n => page.evaluate(n => {
          const box = el => { const r = el.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height }; };
          const shown = el => !!el && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
          const tr = document.querySelector(`#sign-list tr.c-row[data-tx="${n}"]`), next = tr && tr.nextElementSibling;
          const detail = next && next.classList.contains('c-detail') && shown(next) ? next : null;
          return {
            row: tr ? box(tr) : null, expanded: tr ? tr.getAttribute('aria-expanded') : null, sel: !!tr && tr.classList.contains('sel'),
            detail: detail ? box(detail) : null, title: detail ? (detail.querySelector('h2') || {}).textContent : null,
            openDetails: [...document.querySelectorAll('#sign-list tr.c-detail')].filter(shown).length,
            expandedRows: [...document.querySelectorAll('#sign-list tr.c-row[aria-expanded="true"]')].map(r => +r.dataset.tx),
            focused: document.activeElement && document.activeElement.matches('#sign-list tr.c-row') ? +document.activeElement.dataset.tx : null,
            viewport: window.innerHeight,
          };
        }, n);
        const place = (n, block) => page.locator(rowSel(n)).evaluate((el, block) => el.scrollIntoView({ block, behavior: 'instant' }), block);
        // Click the row's status cell where it is now (a locator click would first scroll it).
        const clickRow = async n => { const b = (await look(n)).row; await page.mouse.click(b.left + 40, (b.top + b.bottom) / 2); };
        const isOpen = (s, n, what) => {
          eq(s.expanded, 'true', `${where}: ${what}: row ${n} aria-expanded`);
          eq(s.sel, true, `${where}: ${what}: row ${n} is the selected row`);
          check(!!s.detail, `${where}: ${what}: no details row directly after row ${n}`);
          check(Math.abs(s.detail.top - s.row.bottom) < 2, `${where}: ${what}: details start ${(s.detail.top - s.row.bottom).toFixed(1)} px from row ${n}'s bottom`);
          eq(s.title, `Transaction ${n}`, `${where}: ${what}: the details' heading`);
          same(s.expandedRows, [n], `${where}: ${what}: one row open`);
          eq(s.openDetails, 1, `${where}: ${what}: one details row`);
        };
        const isClosed = (s, n, what) => {
          eq(s.expanded, 'false', `${where}: ${what}: row ${n} aria-expanded`);
          eq(s.sel, false, `${where}: ${what}: row ${n} is not selected`);
          eq(s.detail, null, `${where}: ${what}: no details under row ${n}`);
        };
        eq(await count(page, '#sign-selected-card'), 0, `${where}: no separate selected-transaction card`);
        // The screen was at 390 px a moment ago; the details move back under the table row when
        // the browser reports the new width.
        await page.waitForFunction(() => !document.querySelector('#sign-phone-list #sign-open'), null, { timeout: 3000 });

        // Open in place: row 30 keeps its place and its details are in view.
        await place(30, 'center');
        const before30 = await look(30);
        await clickRow(30);
        const open30 = await look(30);
        isOpen(open30, 30, 'click row 30');
        check(Math.abs(open30.row.top - before30.row.top) < 2, `${where}: row 30 moved ${(open30.row.top - before30.row.top).toFixed(1)} px on the click`);
        check(open30.detail.top >= 0 && open30.detail.bottom <= open30.viewport, `${where}: row 30's details are outside the viewport (${JSON.stringify(open30.detail)} in ${open30.viewport})`);
        check(await visible(page, `${rowSel(30)} + tr.c-detail #sign-copy-all`), `${where}: Copy all details sits in the open row`);
        eq(await count(page, `${rowSel(30)} + tr.c-detail .c-flow .nd`), 3, `${where}: the diagram shows transaction 30's input, its one output and the fee`);
        check(/Window opens/.test(await text(page, `${rowSel(30)} + tr.c-detail`)), `${where}: the window line is in the open row`);

        // One open at a time: 31 opens, 30 closes, and 31 does not move although 30's details
        // above it are gone.
        await place(30, 'start'); // so that row 31, under 30's details, has room for its own
        const before31 = await look(31);
        await clickRow(31);
        const open31 = await look(31);
        isOpen(open31, 31, 'click row 31');
        isClosed(await look(30), 30, 'click row 31');
        check(Math.abs(open31.row.top - before31.row.top) < 2, `${where}: row 31 moved ${(open31.row.top - before31.row.top).toFixed(1)} px on the click`);
        await clickRow(31);
        const shut31 = await look(31);
        isClosed(shut31, 31, 'click the open row');
        eq(shut31.openDetails, 0, `${where}: click the open row: nothing is open`);
        check(Math.abs(shut31.row.top - open31.row.top) < 2, `${where}: row 31 moved ${(shut31.row.top - open31.row.top).toFixed(1)} px on closing`);
        await clickRow(31);
        isOpen(await look(31), 31, 'open row 31 again');
        await page.keyboard.press('Escape');
        isClosed(await look(31), 31, 'Escape on the open row');

        // At the bottom edge the details cannot fit without scrolling: the page scrolls just
        // enough, and the row stays on screen.
        await place(36, 'end');
        const before36 = await look(36);
        await clickRow(36);
        const open36 = await look(36);
        isOpen(open36, 36, 'click row 36 at the bottom edge');
        check(open36.detail.bottom <= open36.viewport + 1, `${where}: row 36's details end ${(open36.detail.bottom - open36.viewport).toFixed(1)} px below the viewport`);
        check(open36.detail.bottom >= open36.viewport - 40, `${where}: the page scrolled further than the details need (${(open36.viewport - open36.detail.bottom).toFixed(1)} px spare)`);
        check(open36.row.top >= 0 && open36.row.top < before36.row.top, `${where}: row 36 at ${open36.row.top.toFixed(1)} px after the click (was ${before36.row.top.toFixed(1)})`);
        await clickRow(36);
        isClosed(await look(36), 36, 'close row 36');

        // Keyboard: the click left the focus on row 36. Enter and Space open and close; the
        // arrows move between rows and take the open row with them.
        await page.keyboard.press('Enter');
        isOpen(await look(36), 36, 'Enter on row 36');
        await page.keyboard.press('Space');
        isClosed(await look(36), 36, 'Space on the open row');
        await page.keyboard.press('ArrowDown');
        const down = await look(37);
        eq(down.focused, 37, `${where}: arrow down moves the focus to row 37`);
        eq(down.openDetails, 0, `${where}: arrow down opens nothing while no row is open`);
        await place(37, 'center');
        await page.keyboard.press('Enter');
        isOpen(await look(37), 37, 'Enter on row 37');
        await place(37, 'start'); // room for row 38's details under it
        const before38 = await look(38);
        await page.keyboard.press('ArrowDown');
        const open38 = await look(38);
        isOpen(open38, 38, 'arrow down from the open row');
        eq(open38.focused, 38, `${where}: arrow down from the open row moves the focus to row 38`);
        check(Math.abs(open38.row.top - before38.row.top) < 2, `${where}: row 38 moved ${(open38.row.top - before38.row.top).toFixed(1)} px on arrow down`);
        await page.keyboard.press('ArrowUp');
        const back37 = await look(37);
        isOpen(back37, 37, 'arrow up from the open row');
        eq(back37.focused, 37, `${where}: arrow up moves the focus back to row 37`);
        await page.keyboard.press('Tab');
        eq(await page.evaluate(() => !!document.activeElement.closest('#sign-open')), true, `${where}: Tab from the open row goes into its details`);
        await page.keyboard.press('Escape');
        const esc37 = await look(37);
        isClosed(esc37, 37, 'Escape inside the details');
        eq(esc37.focused, 37, `${where}: Escape hands the focus back to row 37`);

        // A redraw keeps the row open and leaves its details alone: the same diagram element,
        // the same text selection. The filter button redraws the table; a signed file brought
        // to the dock makes the page read the queue again, as every signature does. The
        // fixture holds the file and answers the same queue, so only the redraw is seen.
        // The file goes where a user brings it: the External tab, opened before the row is.
        const tabBefore = await page.locator('#sign-tab-prep, #sign-tab-usb, #sign-tab-ext').evaluateAll(tabs => (tabs.find(t => t.getAttribute('aria-selected') === 'true') || {}).id);
        await page.locator('#sign-tab-ext').click();
        eq(await visible(page, '#psbt-dropzone'), true, `${where}: the place for signed files is on screen`);
        await place(30, 'center');
        await clickRow(30);
        const diagram = await page.locator('#sign-open .c-flow').elementHandle();
        await page.locator('#sign-open .c-flow .fn.in .mono').first().dblclick();
        const picked = await page.evaluate(() => String(getSelection()));
        check(picked.length > 0, `${where}: double-clicking the input selected nothing`);
        const top30 = (await look(30)).row.top;
        const readsBefore = job.queueReads.n;
        await page.locator('#batch-file').setInputFiles({ name: 'tx-11-signed.psbt', mimeType: 'application/octet-stream', buffer: Buffer.concat([Buffer.from([0x70, 0x73, 0x62, 0x74, 0xff]), Buffer.from('signed fixture transaction 11')]) });
        await page.getByText('1 signed & held', { exact: true }).first().waitFor({ timeout: 5000 });
        check(job.queueReads.n > readsBefore, `${where}: the signed file did not make the page read the queue again`);
        await page.waitForFunction(() => !document.querySelector('#sign-done-n[data-counting="1"]'), null, { timeout: 3000 });
        const redrawn = await look(30);
        isOpen(redrawn, 30, 'after a redraw');
        eq(await diagram.evaluate(el => el.isConnected && !!el.closest('#sign-list tr.c-detail')), true, `${where}: the redraw rebuilt the diagram`);
        eq(await page.evaluate(() => String(getSelection())), picked, `${where}: the redraw dropped the text selection`);
        check(Math.abs(redrawn.row.top - top30) < 2, `${where}: row 30 moved ${(redrawn.row.top - top30).toFixed(1)} px on a redraw`);
        check(!!tabBefore, `${where}: no dock tab was selected before the file was brought`);
        await page.locator('#' + tabBefore).click();
        isOpen(await look(30), 30, 'back on the first dock tab');

        // Filters: the open row stays open while it is listed, and closes when it is not.
        await page.locator('[data-sign-filter="left"]').click();
        isOpen(await look(30), 30, 'under Still to sign');
        eq(await diagram.evaluate(el => el.isConnected), true, `${where}: the filter rebuilt the diagram`);
        await page.locator('[data-sign-filter="signed"]').click();
        eq(await count(page, rowSel(30)), 0, `${where}: Signed, held does not list row 30`);
        eq((await look(1)).openDetails, 0, `${where}: the open row closes when the filter drops it`);
        await page.locator('[data-sign-filter="all"]').click();
        isClosed(await look(30), 30, 'back under All');

        // The details fit the queue's box at every width, in both themes: nothing to scroll
        // sideways, nothing lying over them.
        const fits = () => page.evaluate(() => {
          const box = el => { const r = el.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right }; };
          const open = document.getElementById('sign-open'), flow = open.querySelector('.c-flow'), o = box(open), f = box(flow);
          const frame = box(open.closest('.c-table-wrap, #sign-phone-list'));
          const at = document.elementFromPoint((f.left + f.right) / 2, f.top + 12);
          return { open: o, frame, nodes: [...flow.querySelectorAll('.fn')].map(box),
            flowScroll: flow.scrollWidth - flow.clientWidth, openScroll: open.scrollWidth - open.clientWidth,
            page: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            onTop: !!at && !!at.closest('#sign-open') };
        });
        const fitsIn = (g, what) => {
          check(g.open.left >= g.frame.left - 1 && g.open.right <= g.frame.right + 1, `${where}: ${what}: the details (${g.open.left.toFixed(0)}–${g.open.right.toFixed(0)}) leave the queue's box (${g.frame.left.toFixed(0)}–${g.frame.right.toFixed(0)})`);
          check(g.nodes.length >= 3 && g.nodes.every(n => n.left >= g.open.left - 1 && n.right <= g.open.right + 1), `${where}: ${what}: a diagram box leaves the details (${JSON.stringify(g.nodes.map(n => [Math.round(n.left), Math.round(n.right)]))} in ${g.open.left.toFixed(0)}–${g.open.right.toFixed(0)})`);
          check(g.flowScroll <= 1 && g.openScroll <= 1, `${where}: ${what}: the details scroll sideways (diagram ${g.flowScroll}px, box ${g.openScroll}px)`);
          check(g.page <= 1, `${where}: ${what}: the page scrolls sideways (${g.page}px)`);
          eq(g.onTop, true, `${where}: ${what}: something lies over the diagram`);
        };
        for (const width of [1440, 1024]) {
          await page.setViewportSize({ width, height: 1000 });
          await place(30, 'center');
          if ((await look(30)).expanded === 'true') await clickRow(30);
          await clickRow(30);
          isOpen(await look(30), 30, `at ${width}px`);
          fitsIn(await fits(), `at ${width}px`);
          await shot(`sign-open-row-${theme}`, width);
        }

        // Phone: the queue is a list of cards, and the details open under the tapped card,
        // between the top bar and the signing sheet.
        await page.setViewportSize({ width: 390, height: 844 });
        const card = n => page.evaluate(n => {
          const box = el => { const r = el.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right }; };
          const b = document.querySelector(`#sign-phone-list [data-phone-tx="${n}"]`), next = b.nextElementSibling;
          const open = next && next.id === 'sign-open' && next.getClientRects().length ? next : null;
          return { card: box(b), expanded: b.getAttribute('aria-expanded'), open: open ? box(open) : null, title: open ? open.querySelector('h2').textContent : null,
            openCards: [...document.querySelectorAll('#sign-phone-list [aria-expanded="true"]')].map(x => +x.dataset.phoneTx),
            bar: document.getElementById('phone-top').getBoundingClientRect().bottom, sheet: document.getElementById('sign-dock').getBoundingClientRect().top };
        }, n);
        const tap = async n => { const b = (await card(n)).card; await page.mouse.click((b.left + b.right) / 2, (b.top + b.bottom) / 2); };
        await page.waitForSelector('#sign-phone-list #sign-open', { state: 'visible', timeout: 3000 });
        const carried = await card(30);
        check(!!carried.open && carried.title === 'Transaction 30', `${where}: phone: the row open on the desktop is not open under its card (${JSON.stringify(carried)})`);
        await page.locator('#sign-phone-list [data-phone-tx="31"]').evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
        const beforeTap = await card(31);
        await tap(31);
        const tapped = await card(31);
        eq(tapped.expanded, 'true', `${where}: phone: the tapped card is marked open`);
        same(tapped.openCards, [31], `${where}: phone: one card open`);
        check(!!tapped.open && tapped.title === 'Transaction 31', `${where}: phone: no details directly under the tapped card (${JSON.stringify(tapped)})`);
        check(Math.abs(tapped.open.top - tapped.card.bottom) < 2, `${where}: phone: the details start ${(tapped.open.top - tapped.card.bottom).toFixed(1)} px from the card's bottom`);
        check(tapped.card.top >= tapped.bar - 1, `${where}: phone: the tapped card went under the top bar (${tapped.card.top.toFixed(1)} < ${tapped.bar.toFixed(1)})`);
        check(tapped.open.bottom <= tapped.sheet + 1 || tapped.card.top <= tapped.bar + 10, `${where}: phone: the details end under the signing sheet though the card could move up (card ${tapped.card.top.toFixed(1)}, details end ${tapped.open.bottom.toFixed(1)}, sheet ${tapped.sheet.toFixed(1)}, was ${beforeTap.card.top.toFixed(1)})`);
        fitsIn(await fits(), 'at 390px');
        await shot(`sign-open-row-${theme}`, 390);
        await page.locator('#sign-phone-list [data-phone-tx="31"]').evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
        await tap(31);
        eq((await card(31)).expanded, 'false', `${where}: phone: tapping the open card closes it`);
        eq(await visible(page, '#sign-open'), false, `${where}: phone: the details are gone after closing`);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // Follow-ups 09: with a hardware wallet usable in this browser the dock starts on USB
      // device; the open row offers its PSBT there too, and under the other two tabs.
      if (job.checkRowPsbtWithDevice && screen === 'sign') {
        const where = 'open row with a device', details = '#sign-list tr.c-row[data-tx="1"] + tr.c-detail #sign-sel-actions';
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
        await page.setViewportSize({ width: 1440, height: 1000 });
        await page.locator('#nav button.nv[data-step="3"]').click();
        await page.locator('#sign-tab-usb[aria-selected="true"]').waitFor({ timeout: 5000 });
        await page.locator('#sign-list tr.c-row[data-tx="1"][aria-expanded="true"]').waitFor({ timeout: 5000 });
        await page.locator('#ext-one-n').filter({ hasText: '#1' }).waitFor({ state: 'attached', timeout: 5000 }); // the prepared PSBTs have arrived
        for (const tab of ['usb', 'prep', 'ext', 'usb']) {
          await page.locator(`#sign-tab-${tab}`).click();
          eq(await page.locator(`#sign-tab-${tab}`).getAttribute('aria-selected'), 'true', `${where}: the ${tab} tab is chosen`);
          same(await page.locator(`${details} button`).filter({ visible: true }).allTextContents(), ['Copy PSBT', 'Download .psbt'], `${where}: what the open row offers under the ${tab} tab`);
        }
        const [dl] = await Promise.all([page.waitForEvent('download'), page.locator(`${details} [data-psbt-download="1"]`).click()]);
        eq(dl.suggestedFilename(), 'longship-tx-01.psbt', `${where}: the file's name`);
        eq(fs.readFileSync(await dl.path()).toString('base64'), 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDE=', `${where}: the file is transaction 1's PSBT, binary`);
        eq(await page.locator('#sign-tab-usb').getAttribute('aria-selected'), 'true', `${where}: taking the file leaves the dock on USB device`);
        await shot('sign-row-psbt-with-device', 1440);
      }
      // Follow-ups 09: Prepare, then scroll away while it runs. The first prepared transaction
      // opens by itself, above what the user is looking at, and what they look at stays put.
      if (job.checkPrepareScrolled && screen === 'sign') {
        const { width, height, batch } = job.checkPrepareScrolled, where = `prepare, scrolled down @ ${width}x${height}`;
        const row = n => (width === 390 ? `#sign-phone-list [data-phone-tx="${n}"]` : `#sign-list tr.c-row[data-tx="${n}"]`);
        // A fresh page: the checks above opened a row by hand, and then nothing opens by itself.
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
        await page.locator('#nav button.nv[data-step="3"]').click();
        await page.setViewportSize({ width, height });
        await page.locator(row(51)).waitFor({ state: 'visible', timeout: 3000 });
        eq(await count(page, '#sign-list tr.c-row[aria-expanded="true"]'), 0, `${where}: nothing is prepared, so no row is open`);
        await page.locator('#build-all-btn, #sign-dock-phone-quick button').filter({ hasText: 'Prepare transactions', visible: true }).first().click();
        await page.getByText('Preparing · 0 of 51').filter({ visible: true }).first().waitFor({ timeout: 5000 });
        // At 900 px the dock sits under the queue, and the user looks at it: in a tall window at
        // the page's end with the last rows still in view, in a low one with none. Else the user
        // looks at row 40, the first one in view, 12 px from the top edge: rows under it may
        // still grow a line of their own as their status changes.
        const watched = width === 900 ? '#sign-dock .sign-dock-head h2' : row(40);
        await page.locator(watched).evaluate(el => window.scrollBy({ top: el.getBoundingClientRect().top - document.getElementById('phone-top').getBoundingClientRect().bottom - 12, behavior: 'instant' }));
        // Where the watched thing is in every frame from here on (a redraw replaces rows, so
        // it is looked up each time).
        await page.evaluate(sel => {
          const log = window.__watched = [];
          const look = () => { const el = document.querySelector(sel); if (el) log.push(el.getBoundingClientRect().top); requestAnimationFrame(look); };
          look();
        }, watched);
        batch.step = 1; // 20 of 51 are prepared: the queue is read again while the batch runs
        const details = width === 390 ? '#sign-phone-list [data-phone-tx="1"] + #sign-open' : '#sign-list tr.c-row[data-tx="1"] + tr.c-detail #sign-open';
        await page.locator(details).waitFor({ state: 'visible', timeout: 5000 });
        batch.step = 2; // all of them
        await page.waitForFunction(() => /All 51 prepared/.test(document.getElementById('sign-strip-t').textContent), null, { timeout: 8000 });
        await page.locator(`${details} [data-psbt-download="1"]`).waitFor({ state: 'visible', timeout: 5000 });
        await page.waitForTimeout(300);
        const seen = await page.evaluate(([details, watched]) => ({ detailsEnd: document.querySelector(details).getBoundingClientRect().bottom,
          top: document.querySelector(watched).getBoundingClientRect().top, frames: window.__watched, height: window.innerHeight }), [details, watched]);
        check(seen.detailsEnd < 0, `${where}: the row that opened by itself is not above the window (its details end at ${seen.detailsEnd.toFixed(1)} px)`);
        check(seen.top > 0 && seen.top < seen.height, `${where}: ${watched} left the window (${seen.top.toFixed(1)} px)`);
        const moved = Math.max(...seen.frames.map(t => Math.abs(t - seen.frames[0])));
        check(seen.frames.length > 10 && moved < 2, `${where}: ${watched} moved ${moved.toFixed(1)} px while a row above the window opened by itself (${seen.frames.length} frames)`);
        await shot(`sign-prepare-scrolled-${height}`, width);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // The last signed file arrives while the user has scrolled past the queue's top: the lines
      // saying that all is signed appear above what they look at, which stays put.
      if (job.checkLastSignedScrolled && screen === 'sign') {
        const { width, height, atTop } = job.checkLastSignedScrolled, where = `last signature, ${atTop ? 'at the top' : 'scrolled down'} @ ${width}x${height}`;
        const watched = width === 900 ? '#sign-dock .sign-dock-head h2' : width === 390 ? '#sign-phone-list [data-phone-tx="40"]' : '#sign-list tr.c-row[data-tx="40"]';
        await page.setViewportSize({ width, height });
        await page.locator(watched).waitFor({ state: 'visible', timeout: 3000 });
        const ready = page.getByText('All 51 signed and held · ready to start.', { exact: true });
        eq(await ready.isVisible(), false, `${where}: one signature is missing`);
        if (atTop) await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
        // The dock gets shorter with the last signature: it is watched from 240 px down, which
        // leaves the page room to scroll at its end.
        else await page.locator(watched).evaluate((el, gap) => window.scrollBy({ top: el.getBoundingClientRect().top - document.getElementById('phone-top').getBoundingClientRect().bottom - gap, behavior: 'instant' }), width === 900 ? 240 : 12);
        await page.evaluate(sel => {
          const log = window.__watched = [];
          const look = () => { const el = document.querySelector(sel); if (el) log.push(el.getBoundingClientRect().top); requestAnimationFrame(look); };
          look();
        }, watched);
        await page.locator('#batch-file').setInputFiles({ name: 'tx-51-signed.psbt', mimeType: 'application/octet-stream', buffer: Buffer.concat([Buffer.from([0x70, 0x73, 0x62, 0x74, 0xff]), Buffer.from('signed fixture transaction 51')]) });
        await ready.waitFor({ state: 'visible', timeout: 5000 });
        await page.getByText(/^All 51 transactions are signed and held\./).waitFor({ state: 'visible', timeout: 5000 });
        await page.waitForTimeout(300);
        const cardTop = (await ready.boundingBox()).y, frames = await page.evaluate(() => window.__watched);
        if (atTop) check(cardTop > 0 && cardTop < height, `${where}: the Start card is not in view (${cardTop.toFixed(1)} px)`);
        else check(cardTop < 0, `${where}: the Start card is not above the window (${cardTop.toFixed(1)} px)`);
        const moved = Math.max(...frames.map(t => Math.abs(t - frames[0])));
        check(atTop || (frames.length > 10 && moved < 2), `${where}: ${watched} moved ${moved.toFixed(1)} px when the Start card appeared above it (${frames.length} frames)`);
        await shot(`sign-last-signed-${atTop ? 'top' : 'scrolled'}-${height}`, width);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      // first-box-run 21: the External tab is two steps. 51 transactions, all prepared.
      if (job.checkExtDock && screen === 'sign') {
        const theme = job.checkExtDock, where = `external dock (${theme})`;
        const prepared = fx.routes['/api/txs/awaiting'].items;
        eq(prepared.length, 51, `${where}: the fixture has 51 prepared transactions`);
        await page.locator('#sign-tab-ext').click();
        await page.waitForSelector('#psbt-dropzone', { state: 'visible', timeout: 3000 });

        // Nothing inside the dock scrolls, up and down or sideways, and nothing leaves it.
        const sweep = () => page.evaluate(() => {
          const dock = document.getElementById('sign-dock'), d = dock.getBoundingClientRect();
          const name = el => el.id ? '#' + el.id : el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).join('.') : '');
          const tall = [], wide = [], outside = [];
          for (const el of dock.querySelectorAll('*')) {
            if (!el.getClientRects().length || el.closest('svg')) continue;
            if (el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 1) tall.push(`${name(el)} ${el.scrollHeight}>${el.clientHeight}`);
            if (el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1) wide.push(`${name(el)} ${el.scrollWidth}>${el.clientWidth}`);
            const r = el.getBoundingClientRect();
            if (r.width > 0 && (r.left < d.left - 1 || r.right > d.right + 1)) outside.push(`${name(el)} ${Math.round(r.left)}–${Math.round(r.right)} of ${Math.round(d.left)}–${Math.round(d.right)}`);
          }
          return { tall, wide, outside, page: document.documentElement.scrollWidth - document.documentElement.clientWidth, inView: d.left >= -1 && d.right <= window.innerWidth + 1 };
        });
        const fitsDock = (g, what) => {
          same(g.tall, [], `${where}: ${what}: scrolls up and down inside the dock`);
          same(g.wide, [], `${where}: ${what}: scrolls sideways inside the dock`);
          same(g.outside, [], `${where}: ${what}: leaves the dock sideways`);
          check(g.page <= 1 && g.inView, `${where}: ${what}: the page scrolls sideways (${g.page}px) or the dock leaves the window`);
        };
        fitsDock(await sweep(), 'at 1440px');

        // Step 1: no box per transaction, no PSBT text field; one download for all of them.
        eq(await count(page, '#sign-dock .psbt-row'), 0, `${where}: a box per transaction in the dock`);
        eq(await count(page, '#sign-dock input[readonly]'), 0, `${where}: a PSBT text field in the dock`);
        same(await page.locator('#sign-panel-ext .ext-step-h').allTextContents(), ['1Take the unsigned transactions to your signer', '2Bring the signed ones back'], `${where}: the two steps`);
        eq(await text(page, '#psbt-zip'), 'Download all 51 (.zip)', `${where}: the download button`);
        const [zipDl] = await Promise.all([page.waitForEvent('download'), page.locator('#psbt-zip').click()]);
        eq(zipDl.suggestedFilename(), 'longship-unsigned-psbts-signet.zip', `${where}: the zip's name`);
        const files = unzipStored(fs.readFileSync(await zipDl.path()), msg => check(false, `${where}: zip: ${msg}`));
        same(files.map(f => f.name), Array.from({ length: 51 }, (_, i) => `longship-tx-${String(i + 1).padStart(2, '0')}.psbt`), `${where}: the zip's file names, in signing order`);
        files.forEach((f, i) => {
          eq(f.bytes.subarray(0, 5).toString('hex'), '70736274ff', `${where}: ${f.name} begins with the PSBT magic bytes`);
          eq(f.bytes.toString('base64'), prepared[i].psbt, `${where}: ${f.name} is transaction ${i + 1}'s PSBT`);
        });
        // The same as one text file: one base64 PSBT per line.
        eq(await text(page, '#psbt-txt'), 'or as one text file', `${where}: the text file link`);
        const [txtDl] = await Promise.all([page.waitForEvent('download'), page.locator('#psbt-txt').click()]);
        eq(txtDl.suggestedFilename(), 'longship-unsigned-psbts-signet.txt', `${where}: the text file's name`);
        const lines = fs.readFileSync(await txtDl.path(), 'utf8').split('\n');
        eq(lines.length, 52, `${where}: the text file has 51 lines and ends with a line break`);
        eq(lines[51], '', `${where}: the text file ends with a line break`);
        same(lines.slice(0, 51), prepared.map(p => p.psbt), `${where}: the text file's lines are the PSBTs, in signing order`);

        // One transaction: the row open in the queue, else the next one to sign.
        const rowSel = n => `#sign-list tr.c-row[data-tx="${n}"]`;
        // This page is served over plain http, where a browser has no clipboard: stand one in.
        await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { window.__clipboard = t; } } }));
        const clipboard = () => page.evaluate(() => window.__clipboard);
        if (await count(page, '#sign-list tr.c-row[aria-expanded="true"]')) await page.locator('#sign-list tr.c-row[aria-expanded="true"] td').first().click();
        eq(await count(page, '#sign-list tr.c-row[aria-expanded="true"]'), 0, `${where}: no row is open`);
        eq(await text(page, '#ext-one'), 'Only transaction #1 Copy .psbt', `${where}: with no row open, the single row is the next transaction to sign`);
        eq(await text(page, '#ext-one-help'), 'Open a row in the queue to pick another transaction.', `${where}: how to pick another transaction`);
        await page.locator(rowSel(13) + ' td').first().click();
        eq(await page.locator(rowSel(13)).getAttribute('aria-expanded'), 'true', `${where}: row 13 is open`);
        eq(await page.locator('#sign-tab-ext').getAttribute('aria-selected'), 'true', `${where}: opening a row keeps the External tab`);
        eq(await text(page, '#ext-one'), 'Only transaction #13 Copy .psbt', `${where}: the single row follows the open queue row`);
        await page.locator('#ext-one [data-psbt-copy]').click();
        await page.waitForFunction(() => document.querySelector('#ext-one [data-psbt-copy]').textContent.includes('Copied'), null, { timeout: 3000 }).catch(async () => check(false, `${where}: Copy gave no feedback: "${await text(page, '#batch-msg')}"`));
        eq(await clipboard(), 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDEz', `${where}: Copy puts transaction 13's PSBT on the clipboard`);
        const [oneDl] = await Promise.all([page.waitForEvent('download'), page.locator('#ext-one [data-psbt-download]').click()]);
        eq(oneDl.suggestedFilename(), 'longship-tx-13.psbt', `${where}: the single file's name`);
        eq(fs.readFileSync(await oneDl.path()).toString('base64'), 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDEz', `${where}: the single file is transaction 13's PSBT, binary`);

        // The open row's details carry Copy and Download .psbt for that transaction.
        await page.locator(rowSel(20) + ' td').first().click();
        const inRow = `${rowSel(20)} + tr.c-detail #sign-sel-actions`;
        same(await page.locator(`${inRow} button`).allTextContents(), ['Copy PSBT', 'Download .psbt'], `${where}: the open row's own Copy and Download`);
        await page.locator(`${inRow} [data-psbt-copy="20"]`).click();
        await page.waitForFunction(() => window.__clipboard !== 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDEz', null, { timeout: 3000 });
        eq(await clipboard(), 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDIw', `${where}: Copy in the row's details puts transaction 20's PSBT on the clipboard`);
        const [rowDl] = await Promise.all([page.waitForEvent('download'), page.locator(`${inRow} [data-psbt-download="20"]`).click()]);
        eq(rowDl.suggestedFilename(), 'longship-tx-20.psbt', `${where}: the row's file name`);
        eq(fs.readFileSync(await rowDl.path()).toString('base64'), 'cHNidP91bnNpZ25lZCBmaXh0dXJlIHRyYW5zYWN0aW9uIDIw', `${where}: the row's file is transaction 20's PSBT, binary`);
        eq(await text(page, '#ext-one-n'), '#20', `${where}: the dock's single row moved to row 20`);

        // Step 2: chosen or dropped files are validated and held at once, one request per file.
        const signedFile = n => ({ name: `longship-tx-${String(n).padStart(2, '0')}-signed.psbt`, mimeType: 'application/octet-stream', buffer: Buffer.concat([Buffer.from('70736274ff', 'hex'), Buffer.from('signed fixture transaction ' + n)]) });
        const posts = job.extPosts;
        eq(await text(page, '#ext-progress'), '0 of 51 signed and held', `${where}: progress before anything came back`);
        eq(await page.locator('#ext-bar-wrap').getAttribute('aria-valuenow'), '0', `${where}: the bar before anything came back`);
        const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.locator('#psbt-dropzone').click()]);
        await chooser.setFiles([signedFile(1), signedFile(2)]);
        await page.waitForFunction(() => document.getElementById('ext-progress').textContent === '2 of 51 signed and held', null, { timeout: 5000 }).catch(async () => check(false, `${where}: two chosen files were not held without another press: "${await text(page, '#ext-progress')}" / "${await text(page, '#batch-msg')}"`));
        same(posts, [['cHNidP9zaWduZWQgZml4dHVyZSB0cmFuc2FjdGlvbiAx'], ['cHNidP9zaWduZWQgZml4dHVyZSB0cmFuc2FjdGlvbiAy']], `${where}: each file is sent by itself, as it is`);
        eq(await page.locator('#ext-bar-wrap').getAttribute('aria-valuenow'), '4', `${where}: the bar after two of 51`);
        eq(await text(page, '#batch-msg'), '2 signed & held', `${where}: the summary after two files`);
        eq(await count(page, '#batch-results > *'), 0, `${where}: nothing was refused, so nothing is listed`);
        check(/Signed, held/.test(await text(page, rowSel(1))) && /Signed, held/.test(await text(page, rowSel(2))), `${where}: rows 1 and 2 read as signed and held`);
        eq(await text(page, '#psbt-zip'), 'Download all 49 (.zip)', `${where}: the download counts what is still to sign`);

        // A drop: one file the server refuses, one it holds. The refusal names the file and the reason.
        const dropped = await page.evaluateHandle(files => {
          const dt = new DataTransfer();
          for (const f of files) dt.items.add(new File([Uint8Array.from(atob(f.b64), c => c.charCodeAt(0))], f.name, { type: 'application/octet-stream' }));
          return dt;
        }, [{ name: 'someone-elses.psbt', b64: 'cHNidP9ub3QgaW4gdGhpcyBwbGFu' }, { name: signedFile(3).name, b64: signedFile(3).buffer.toString('base64') }]);
        await page.dispatchEvent('#psbt-dropzone', 'drop', { dataTransfer: dropped });
        await page.waitForFunction(() => document.getElementById('ext-progress').textContent === '3 of 51 signed and held', null, { timeout: 5000 }).catch(async () => check(false, `${where}: a dropped file was not held without another press: "${await text(page, '#ext-progress')}" / "${await text(page, '#batch-msg')}"`));
        eq(posts.length, 4, `${where}: one request per dropped file`);
        same(await page.locator('#batch-results > *').allTextContents(), ['✗ someone-elses.psbt: this PSBT spends coins that are not in the plan'], `${where}: the refused file and its reason`);
        eq(await text(page, '#batch-msg'), '1 signed & held, 1 refused', `${where}: the summary after a refusal`);

        // Pasted text still needs its button, and waits behind "Paste signed text instead".
        eq(await visible(page, '#batch-signed'), false, `${where}: the paste box is folded away at first`);
        eq(await visible(page, '#ext-submit-btn'), false, `${where}: the paste box's button is folded away with it`);
        eq(await text(page, '#ext-paste-toggle'), 'Paste signed text instead', `${where}: the way to the paste box`);
        await page.locator('#ext-paste-toggle').click();
        eq(await page.locator('#ext-paste-toggle').getAttribute('aria-expanded'), 'true', `${where}: the paste box is marked open`);
        eq(await page.evaluate(() => document.activeElement.id), 'batch-signed', `${where}: opening the paste box puts the cursor in it`);
        await page.locator('#batch-signed').fill('cHNidP9zaWduZWQgZml4dHVyZSB0cmFuc2FjdGlvbiA0');
        await page.waitForTimeout(400);
        eq(posts.length, 4, `${where}: pasted text is not sent by itself`);
        eq(await text(page, '#ext-progress'), '3 of 51 signed and held', `${where}: pasted text is not held by itself`);
        eq(await text(page, '#ext-submit-btn'), 'Validate & hold signed results', `${where}: the paste box's button`);
        await page.locator('#ext-submit-btn').click();
        await page.waitForFunction(() => document.getElementById('ext-progress').textContent === '4 of 51 signed and held', null, { timeout: 5000 }).catch(async () => check(false, `${where}: the button did not hold the pasted text: "${await text(page, '#ext-progress')}" / "${await text(page, '#batch-msg')}"`));
        same(posts[4], ['cHNidP9zaWduZWQgZml4dHVyZSB0cmFuc2FjdGlvbiA0'], `${where}: the pasted line is sent as it is`);
        eq(await page.locator('#batch-signed').inputValue(), '', `${where}: the held line leaves the paste box`);

        // A transaction that is signed and held offers no unsigned PSBT in its row.
        await page.locator(rowSel(2) + ' td').first().click();
        eq(await text(page, `${rowSel(2)} + tr.c-detail #sign-sel-title`), 'Transaction 2', `${where}: row 2 is open`);
        eq(await count(page, '#sign-open [data-psbt-copy], #sign-open [data-psbt-download]'), 0, `${where}: a held transaction offers no unsigned PSBT`);
        eq(await text(page, '#ext-one-n'), '#5', `${where}: with a held row open, the single row is the next transaction to sign`);

        // Nothing clipped at any width, with the paste box open and a refusal listed.
        await page.locator('#batch-signed').fill('not a signed transaction');
        await page.locator('#ext-submit-btn').click();
        await page.waitForFunction(() => document.querySelectorAll('#batch-results > *').length === 1, null, { timeout: 5000 });
        // The dock stays beside the queue while the page scrolls, so all of it has to fit the
        // window: with the queue scrolled to its middle, its top and bottom are both in view.
        for (const [width, height] of [[1440, 1000], [1440, 800], [1024, 1000]]) {
          await page.setViewportSize({ width, height });
          fitsDock(await sweep(), `at ${width}x${height}, all open`);
          await page.locator(rowSel(30)).evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
          const d = await page.evaluate(() => { const r = document.getElementById('sign-dock').getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), window: window.innerHeight }; });
          check(d.top >= 0 && d.bottom <= d.window, `${where}: at ${width}x${height}: the dock (${d.top}–${d.bottom}) does not fit the window (${d.window}) beside the scrolled queue`);
          await page.locator('#batch-results').scrollIntoViewIfNeeded();
          const last = await page.evaluate(() => { const r = document.getElementById('batch-results').getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), window: window.innerHeight, row30: !!document.elementFromPoint(400, window.innerHeight / 2)?.closest('#sign-list') }; });
          check(last.top >= 0 && last.bottom <= last.window && last.row30, `${where}: at ${width}x${height}: the refusal at the dock's end cannot be read beside the scrolled queue (${JSON.stringify(last)})`);
          if (height === 1000) await shot(`sign-external-dock-${theme}`, width);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
        // Phone: the same two steps in the bottom sheet. The sheet itself scrolls; nothing in it does.
        await page.setViewportSize({ width: 390, height: 844 });
        await page.locator('#sign-sheet-toggle').click();
        eq(await page.locator('#sign-sheet-toggle').getAttribute('aria-expanded'), 'true', `${where}: phone: the sheet is open`);
        same(await page.locator('#sign-panel-ext .ext-step-h').allTextContents(), ['1Take the unsigned transactions to your signer', '2Bring the signed ones back'], `${where}: phone: the two steps`);
        fitsDock(await sweep(), 'at 390px, all open');
        const controls = await page.evaluate(() => [...document.querySelectorAll('#sign-panel-ext button, #psbt-dropzone')].filter(el => el.getClientRects().length).map(el => { const r = el.getBoundingClientRect(); return { id: el.id || el.textContent.trim(), w: Math.round(r.width), h: Math.round(r.height) }; }));
        check(controls.length >= 6 && controls.every(c => c.h >= 44), `${where}: phone: a control in the sheet is under 44 px high (${JSON.stringify(controls)})`);
        await shot(`sign-external-dock-${theme}`, 390);
        await page.locator('#sign-sheet-toggle').click();
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkStartPreflight && screen === 'start') {
        const theme = job.checkStartPreflight;
        const pf = await page.evaluate(() => {
          const ids = ['pf-card-signed', 'pf-card-route', 'pf-card-schedule', 'pf-card-keep'];
          const rects = ids.map(id => {
            const el = document.getElementById(id);
            const r = el ? el.getBoundingClientRect() : null;
            return r ? { id, left: Math.round(r.left), right: Math.round(r.right), top: Math.round(r.top), height: Math.round(r.height) } : null;
          });
          const readPlan = document.getElementById('pf-read-plan');
          const startBtn = document.querySelector('#start-card-8 button.wb-start');
          const primaryBtns = [...document.querySelectorAll('button.btn:not(.ghost):not(.gh):not(.qt):not(.dg):not(.off):not(.danger)')]
            .filter(b => !b.disabled && !b.closest('#modal-root') && !b.closest('.hidden') && b.getClientRects().length)
            .map(b => b.textContent.trim());
          return {
            rects,
            routeText: (document.getElementById('pf-card-route')?.textContent || '').replace(/\s+/g, ' ').trim(),
            schedText: (document.getElementById('pf-card-schedule')?.textContent || '').replace(/\s+/g, ' ').trim(),
            readPlanGhost: !!readPlan && (readPlan.classList.contains('gh') || readPlan.classList.contains('ghost')),
            startText: startBtn ? startBtn.textContent.trim() : '',
            startSolid: !!startBtn && !startBtn.classList.contains('ghost') && !startBtn.classList.contains('gh'),
            primaryBtns,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(pf.rects.every(Boolean), `start preflight (${theme}): all 4 preflight cards present (${JSON.stringify(pf.rects)})`);
        check(pf.rects[1].left > pf.rects[0].right && pf.rects[3].left > pf.rects[2].right, `start preflight (${theme}): 2×2 grid has 2 columns (${JSON.stringify(pf.rects)})`);
        check(Math.abs(pf.rects[0].top - pf.rects[1].top) <= 2 && Math.abs(pf.rects[2].top - pf.rects[3].top) <= 2, `start preflight (${theme}): rows align horizontally (${JSON.stringify(pf.rects)})`);
        check(Math.abs(pf.rects[0].height - pf.rects[1].height) <= 2 && Math.abs(pf.rects[2].height - pf.rects[3].height) <= 2, `start preflight (${theme}): equal-height rows (${JSON.stringify(pf.rects)})`);
        check(/Tor[\s\S]*verified/i.test(pf.routeText), `start preflight (${theme}): Route shows Tor verified before Start (${pf.routeText})`);
        check(/Reads[\s\S]*Local node.*responding/i.test(pf.routeText), `start preflight (${theme}): Route shows Read server health (${pf.routeText})`);
        check(/Sends[\s\S]*pool of 3 Tor servers/i.test(pf.routeText), `start preflight (${theme}): Route shows Sending pool (${pf.routeText})`);
        check(/Address check[\s\S]*on/i.test(pf.routeText), `start preflight (${theme}): Route shows D124 address check (${pf.routeText})`);
        check(!/broadcast window/i.test(pf.schedText), `start preflight (${theme}): Glossary wording in Schedule (${pf.schedText})`);
        eq(pf.readPlanGhost, true, `start preflight (${theme}): Read the plan again stays ghost`);
        eq(pf.startSolid, true, `start preflight (${theme}): Start migration is solid primary`);
        eq(pf.primaryBtns.length, 1, `start preflight (${theme}): exactly ONE solid primary button (${JSON.stringify(pf.primaryBtns)})`);
        check(/Start migration/.test(pf.startText), `start preflight (${theme}): primary button label (${pf.startText})`);
        check(pf.overflow <= 1, `start preflight (${theme}): no horizontal overflow (${pf.overflow}px)`);
        eq(await visible(page, '#pf-route-manage'), true, `start preflight (${theme}): Route card has Manage connection link`);
        eq((await text(page, '#pf-route-manage')).trim(), 'Manage connection →', `start preflight (${theme}): Manage connection link label`);
        await page.locator('#pf-route-manage').click();
        eq(await visible(page, '#s-connection'), true, `start preflight (${theme}): Manage connection navigates to #s-connection`);
        await page.locator('#nav button.nv[data-s="wizard"][data-step="4"]').click();
        await page.waitForSelector('#wz-step-4:not(.hidden)', { timeout: 5000 });
        await shot(`start-preflight-${theme}`, 1440);
        await smokeSweep('launch', theme);
        // Verify streamlined Start modal has launch summary + PRIVACY_LIMITS_TEXT, and Cancel returns focus.
        await page.locator('#start-card-8 button.wb-start').click();
        await page.waitForSelector('#modal-root[role="dialog"]', { state: 'visible' });
        await buttonMargins(page, `start preflight (${theme}): the Start dialog`);
        const dlgTxt = await text(page, '#dlg-body');
        check(/Waiting sends/.test(dlgTxt) && /Send windows/.test(dlgTxt) && /Route/.test(dlgTxt), `start preflight (${theme}): modal shows concise launch summary`);
        check(/Every transaction is public on-chain\./.test(dlgTxt) && /not CoinJoin/.test(dlgTxt), `start preflight (${theme}): modal shows PRIVACY_LIMITS_TEXT`);
        eq(await text(page, '#dlg-yes'), 'Start migration', `start preflight (${theme}): modal confirm button says Start migration`);
        await page.locator('#dlg-no').click();
        eq(await visible(page, '#modal-root'), false, `start preflight (${theme}): Cancel closes Start modal`);
      }
      if (job.checkStartComplete && screen === 'start') {
        const cfg = job.checkStartComplete;
        const doneState = await page.evaluate(() => {
          const main = document.querySelector('#wz-done .done-main')?.getBoundingClientRect();
          const side = document.querySelector('#wz-done .done-next')?.getBoundingClientRect();
          const seal = document.getElementById('done-seal');
          const stats = [...document.querySelectorAll('#done-stats .done-stat')].map(el => el.textContent.replace(/\s+/g, ' ').trim());
          const steps = [...document.querySelectorAll('#track-journey .c-step')].map(el => ({
            lbl: el.querySelector('.lbl')?.textContent.trim(),
            cls: [...el.classList].find(c => ['done', 'now', 'pend', 'fail'].includes(c)) || '',
          }));
          const primaryBtns = [...document.querySelectorAll('button.btn:not(.ghost):not(.gh):not(.qt):not(.dg):not(.off):not(.danger)')]
            .filter(b => !b.disabled && !b.closest('#modal-root') && !b.closest('.hidden') && b.getClientRects().length)
            .map(b => b.id || b.textContent.trim());
          const newPlan = document.getElementById('done-new-plan');
          const erase = document.getElementById('completion-erase');
          return {
            mainRight: main ? Math.round(main.right) : 0,
            sideLeft: side ? Math.round(side.left) : 0,
            sealVis: !!seal && seal.getClientRects().length > 0,
            stats,
            steps,
            primaryBtns,
            newPlanVis: !!newPlan && newPlan.getClientRects().length > 0,
            eraseDisabled: erase ? erase.disabled : true,
            cleanupText: document.getElementById('cleanup-help')?.textContent.trim() || '',
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(doneState.sideLeft > doneState.mainRight, `start complete (${cfg.kind}/${cfg.theme}): 8+4 Next steps sits right of main card (${JSON.stringify({ mainRight: doneState.mainRight, sideLeft: doneState.sideLeft })})`);
        eq(doneState.sealVis, true, `start complete (${cfg.kind}/${cfg.theme}): completion seal visible`);
        eq(doneState.stats.length, 4, `start complete (${cfg.kind}/${cfg.theme}): 4-stat summary grid`);
        eq(doneState.primaryBtns.length, 1, `start complete (${cfg.kind}/${cfg.theme}): exactly ONE solid primary button (${JSON.stringify(doneState.primaryBtns)})`);
        eq(doneState.primaryBtns[0], 'wz-labels', `start complete (${cfg.kind}/${cfg.theme}): BIP-329 export is the sole primary CTA`);
        eq(doneState.newPlanVis, true, `start complete (${cfg.kind}/${cfg.theme}): Move more coins button visible`);
        check(doneState.overflow <= 1, `start complete (${cfg.kind}/${cfg.theme}): no horizontal overflow (${doneState.overflow}px)`);
        if (cfg.kind === 'verified') {
          eq(doneState.eraseDisabled, false, `start complete (verified/${cfg.theme}): erase enabled once settled`);
          same(doneState.steps.map(s => s.cls), ['done', 'done', 'done', 'done', 'done', 'done', 'done'], `start complete (verified/${cfg.theme}): all 7 journey nodes done`);
        } else if (cfg.kind === 'settling') {
          eq(doneState.eraseDisabled, true, `start complete (settling/${cfg.theme}): erase disabled during 6-block watch`);
          check(/not yet 6 blocks deep/.test(doneState.cleanupText), `start complete (settling/${cfg.theme}): cleanup explains 6-block wait (${doneState.cleanupText})`);
          const watched = doneState.steps.find(s => s.lbl === 'Watched');
          const comp = doneState.steps.find(s => s.lbl === 'Complete');
          eq(watched && watched.cls, 'now', `start complete (settling/${cfg.theme}): Watched is active while settling`);
          check(comp && comp.cls !== 'done', `start complete (settling/${cfg.theme}): Complete never lights green while Watched is unfinished (${JSON.stringify(doneState.steps)})`);
        } else if (cfg.kind === 'archived') {
          eq(doneState.eraseDisabled, true, `start complete (archived/${cfg.theme}): erase disabled for partial archive`);
        }
        await shot(`start-complete-${cfg.kind}-${cfg.theme}`, 1440);
        if (cfg.kind === 'verified') await smokeSweep('complete', cfg.theme);
        // Verify direct action navigates to plan -> Configure.
        await page.locator('#done-new-plan').click();
        await page.waitForSelector('#wz-step-2:not(.hidden)');
        eq(await page.locator('#plan-mode-cfg').getAttribute('aria-pressed'), 'true', `start complete (${cfg.kind}/${cfg.theme}): Move more coins navigates directly to plan Configure`);
        await toStep(page, 4);
      }
      if (job.checkOverviewBento && screen === 'overview') {
        const theme = job.checkOverviewBento;
        const ov = await page.evaluate(() => {
          const ids = ['dash-summary', 'dash-progress-sec', 'dash-value', 'dash-sends-sec', 'dash-looks-sec', 'dash-migration-sec'];
          const rects = ids.map(id => {
            const el = document.getElementById(id);
            const r = el ? el.getBoundingClientRect() : null;
            return r ? { id, left: Math.round(r.left), right: Math.round(r.right), top: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) } : null;
          });
          const dashText = (document.getElementById('s-dash')?.textContent || '').replace(/\s+/g, ' ').trim();
          const valLegend = (document.querySelector('#dash-value .c-strip-legend')?.textContent || '').replace(/\s+/g, ' ').trim();
          const kvPlan = (document.getElementById('dash-kv-plan')?.textContent || '').replace(/\s+/g, ' ').trim();
          const paceBtn = document.getElementById('dash-pace-btn');
          const inspectBtn = document.querySelector('#dash-todo [data-inspect-tx]');
          return {
            rects,
            dashText,
            valLegend,
            kvPlan,
            paceBtnVis: !!paceBtn && paceBtn.getClientRects().length > 0,
            inspectBtnCount: inspectBtn ? 1 : 0,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(ov.rects.every(Boolean), `overview bento (${theme}): all 6 bento cards present (${JSON.stringify(ov.rects)})`);
        // 3 rows of 8+4: right card sits to the right of left card, aligned top, equal height, left wider than right.
        for (const [li, ri, rowName] of [[0, 1, 'Row 1'], [2, 3, 'Row 2'], [4, 5, 'Row 3']]) {
          const L = ov.rects[li], R = ov.rects[ri];
          check(R.left > L.right, `overview bento (${theme}): ${rowName} sits side-by-side (${JSON.stringify({ L, R })})`);
          check(L.width > R.width, `overview bento (${theme}): ${rowName} is 8+4 (${L.width} > ${R.width})`);
          check(Math.abs(L.top - R.top) <= 2, `overview bento (${theme}): ${rowName} tops align (${L.top} vs ${R.top})`);
          check(Math.abs(L.height - R.height) <= 2, `overview bento (${theme}): ${rowName} equal height (${L.height} vs ${R.height})`);
        }
        // Unified fee total across Where the bitcoin is and This migration.
        const valFee = (ov.valLegend.match(/([\d,]+)\s*sats\s*paid in fees so far/) || [])[1];
        const migFee = (ov.kvPlan.match(/Fees\s*([\d,]+)\s*sats\s*paid/) || [])[1];
        check(valFee && migFee && valFee === migFee, `overview bento (${theme}): unified fee totals match (${valFee} vs ${migFee})`);
        check(!/privacy dial/i.test(ov.dashText), `overview bento (${theme}): Glossary uses Pace, not "privacy dial"`);
        check(/fresh send window at the current pace/i.test(ov.dashText) && !/Retry re-sends/i.test(ov.dashText), `overview bento (${theme}): D128 accurate Retry wording`);
        check(ov.inspectBtnCount >= 1, `overview bento (${theme}): Conflicted row offers Inspect link`);
        eq(ov.paceBtnVis, true, `overview bento (${theme}): This migration shows Change pace… trigger`);
        check(ov.overflow <= 1, `overview bento (${theme}): no horizontal overflow (${ov.overflow}px)`);
        await shot(`overview-bento-${theme}`, 1440);
      }
      if (job.checkOverviewPhone && screen === 'overview') {
        await page.setViewportSize({ width: 390, height: 844 });
        const ph = await page.evaluate(() => {
          const ids = ['dash-summary', 'dash-progress-sec', 'dash-value', 'dash-sends-sec', 'dash-looks-sec', 'dash-migration-sec'];
          const rects = ids.map(id => {
            const el = document.getElementById(id);
            const r = el ? el.getBoundingClientRect() : null;
            return r ? { id, left: Math.round(r.left), top: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) } : null;
          });
          const pause = document.getElementById('dash-pause')?.getBoundingClientRect();
          return {
            rects,
            pauseW: pause ? Math.round(pause.width) : 0,
            pauseH: pause ? Math.round(pause.height) : 0,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        check(ph.rects.every(Boolean), `overview phone: all bento cards rendered`);
        for (let i = 1; i < ph.rects.length; i++) {
          check(ph.rects[i].top >= ph.rects[i - 1].top + ph.rects[i - 1].height - 2, `overview phone: cards stack vertically (${ph.rects[i - 1].id} above ${ph.rects[i].id})`);
        }
        check(ph.pauseW >= 44 && ph.pauseH >= 44, `overview phone: Pause header button >= 44×44 (${ph.pauseW}×${ph.pauseH})`);
        check(ph.overflow <= 1, `overview phone: no horizontal overflow (${ph.overflow}px)`);
        await shot('overview-bento-phone', 390);
        // Open Change pace drawer on phone: takes full 100% width cleanly.
        await page.locator('#dash-pace-btn').click();
        await page.waitForSelector('#pace-card:not(.hidden)', { state: 'visible' });
        const dr = await page.locator('#pace-card').boundingBox();
        check(dr && Math.round(dr.width) >= 388 && Math.round(dr.width) <= 390, `overview phone: Change pace drawer fills 100% width (${JSON.stringify(dr)})`);
        await page.locator('#pace-close-btn').click();
        eq(await visible(page, '#pace-card'), false, 'overview phone: Close hides Change pace drawer');
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkPaceDrawer && screen === 'overview') {
        const cfg = job.checkPaceDrawer;
        const facts = fx.routes['/api/plan/pace'](new URL(origin + '/api/plan/pace'));
        await page.locator('#dash-pace-btn').click();
        await page.waitForSelector('#pace-card:not(.hidden)', { state: 'visible' });
        await page.waitForFunction(() => document.getElementById('pace-v').textContent !== '—', null, { timeout: 3000 });
        // Stays directly on Overview (no yank to move Step 4).
        eq(await visible(page, '#s-dash'), true, `pace drawer (${cfg.mode}/${cfg.theme}): Overview stays active underneath`);
        eq(await visible(page, '#pace-scrim'), true, `pace drawer (${cfg.mode}/${cfg.theme}): scrim visible behind drawer`);
        const dr = await page.locator('#pace-card').boundingBox();
        check(dr && Math.round(dr.width) === 540, `pace drawer (${cfg.mode}/${cfg.theme}): 540px right slide-over (${JSON.stringify(dr)})`);
        // Esc closes cleanly, scrim click closes cleanly.
        await page.keyboard.press('Escape');
        eq(await visible(page, '#pace-card'), false, `pace drawer (${cfg.mode}/${cfg.theme}): Esc closes drawer`);
        await page.locator('#dash-pace-btn').click();
        await page.waitForSelector('#pace-card:not(.hidden)', { state: 'visible' });
        await page.locator('#pace-scrim').click({ position: { x: 40, y: 40 } });
        eq(await visible(page, '#pace-card'), false, `pace drawer (${cfg.mode}/${cfg.theme}): scrim click closes drawer`);
        // Reopen and exercise full D127 contract.
        await page.locator('#dash-pace-btn').click();
        await page.waitForSelector('#pace-card:not(.hidden)', { state: 'visible' });
        await page.waitForFunction(() => document.getElementById('pace-v').textContent !== '—', null, { timeout: 3000 });
        const keepTxt = await text(page, '#pace-keep');
        check(!/moves every waiting send later/i.test(keepTxt), `pace drawer (${cfg.mode}/${cfg.theme}): no stale pre-D128 warning (${keepTxt})`);
        eq(await page.locator('#pace-apply').isDisabled(), true, `pace drawer (${cfg.mode}/${cfg.theme}): Apply disabled at current pace`);
        const other = facts.dial === 1 ? 4 : Math.max(1, facts.dial - 3);
        await page.evaluate(v => { const d = document.getElementById('pace-dial'); d.value = v; d.dispatchEvent(new Event('input')); }, other);
        await page.waitForFunction(() => /This schedule/.test(document.getElementById('pace-preview').textContent), null, { timeout: 3000 });
        const say = await text(page, '#pace-preview');
        const hasMetrics = facts.waiting === 1
          ? (/Send time/.test(say) && /Window closes/.test(say))
          : (/First send/.test(say) && /Last send/.test(say) && /Last window closes/.test(say));
        check(hasMetrics, `pace drawer (${cfg.mode}/${cfg.theme}): Draw metrics rendered (${say.slice(0, 140)})`);
        eq(await count(page, '#pace-preview .pace-sends li[data-opens][data-closes]'), facts.waiting, `pace drawer (${cfg.mode}/${cfg.theme}): one row per waiting send`);
        check(/Held for 15 minutes, or until its first send is 2 minutes away \(until \d\d:\d\d\)/.test(say), `pace drawer (${cfg.mode}/${cfg.theme}): hold notice rendered`);
        if (cfg.mode === 'inside') {
          check(/Inside the usual range\./.test(say), `pace drawer (inside/${cfg.theme}): inside usual range verdict`);
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 0, `pace drawer (inside/${cfg.theme}): no Draw again inside range`);
          await shot(`pace-drawer-inside-${cfg.theme}`, 1440);
          await smokeSweep('pace-drawer', cfg.theme, { viewportOnly: true });
          // Apply sends {dial, card, draw_id} after confirmation dialog.
          const beforePosts = fx.calls.pacePosts.length;
          await page.locator('#pace-apply').click();
          await page.waitForSelector('#dlg-title', { state: 'visible' });
          const body = await text(page, '#dlg-body');
          check(/First send \S.*, last send \S.*; its window closes \S|The send goes out \S.*; its window closes \S/.test(body), `pace drawer (inside/${cfg.theme}): confirm dialog repeats exact times`);
          await page.locator('#dlg-yes').click();
          await page.waitForFunction(() => /Pace changed/.test(document.getElementById('pace-msg').textContent), null, { timeout: 3000 });
          eq(fx.calls.pacePosts.length, beforePosts + 1, `pace drawer (inside/${cfg.theme}): Apply posted /api/plan/pace`);
          const posted = fx.calls.pacePosts[fx.calls.pacePosts.length - 1];
          check(posted.dial === other && typeof posted.card === 'string' && posted.card.length > 0 && posted.draw_id === 1, `pace drawer (inside/${cfg.theme}): Apply sent {dial, card, draw_id} (${JSON.stringify(posted)})`);
        } else if (cfg.mode === 'draw-again') {
          check(/Earlier than usual/.test(say), `pace drawer (draw-again): outside range verdict`);
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 1, `pace drawer (draw-again): Draw again offered outside range`);
          await buttonMargins(page, 'pace drawer (draw-again)');
          await shot('pace-drawer-draw-again', 1440);
          const beforeOpens = await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join());
          await page.locator('#pace-preview [data-pace-draw-again]').click();
          await page.waitForFunction(() => /Inside the usual range/.test(document.getElementById('pace-preview').textContent), null, { timeout: 3000 });
          check(beforeOpens !== await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => li.dataset.opens).join()), `pace drawer (draw-again): Draw again replaced schedule`);
          eq(await count(page, '#pace-preview [data-pace-draw-again]'), 0, `pace drawer (draw-again): Draw again hidden once inside range`);
        } else if (cfg.mode === 'replaced') {
          await page.waitForSelector('#pace-preview [data-replaced="expired"]', { timeout: 5000 });
          check(/The schedule shown before ran out after 15 minutes: this is a new one\./.test(await text(page, '#pace-preview')), `pace drawer (replaced): auto-refresh shows expired reason`);
          await shot('pace-drawer-replaced', 1440);
        }
        await page.locator('#pace-close-btn').click();
        eq(await visible(page, '#pace-card'), false, `pace drawer (${cfg.mode}/${cfg.theme}): Close hides drawer`);
      }
      if (job.checkTimelineInspector && screen === 'timeline') {
        const cfg = job.checkTimelineInspector;
        const theme = cfg.theme;
        if (cfg.mode === 'failed') {
          // Verify reorg warning in table row 3 is unclipped and readable.
          const row3Conf = await text(page, '#viz-rows tr.c-row[data-tx="3"] td:nth-child(5)');
          check(/block 900,020 · block left the chain/.test(row3Conf), `timeline inspector (${theme}): full reorg warning visible (got "${row3Conf}")`);
          const scrollBefore = await page.evaluate(() => document.documentElement.scrollHeight);
          // Click Failed transaction (tx 7) in the table.
          await page.locator('#viz-rows tr.c-row[data-tx="7"]').click();
          await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
          const scrollAfter = await page.evaluate(() => document.documentElement.scrollHeight);
          eq(scrollAfter, scrollBefore, `timeline inspector (${theme}): opening drawer does not increase page scrollHeight`);
          const dr = await page.locator('#tx-inspector').boundingBox();
          check(dr && Math.round(dr.width) === 540, `timeline inspector (${theme}): 540px right drawer (${JSON.stringify(dr)})`);
          eq(await text(page, '#tx-inspector-title'), 'Transaction 8', `timeline inspector (${theme}): Failed tx title`);
          eq(await text(page, '#tx-inspector-chip'), 'Failed', `timeline inspector (${theme}): Failed chip`);
          eq(await count(page, '#tx-inspector-banner button.btn[data-retry="7"]'), 1, `timeline inspector (${theme}): inline Retry CTA`);
          check(!/Retry it from the Overview/i.test(await text(page, '#tx-inspector')), `timeline inspector (${theme}): no stale Overview redirect`);
          eq(await count(page, '#tx-inspector .c-io'), 0, `timeline inspector (${theme}): no duplicate I/O table`);
          // Interactive UTXO flow box switching: Output 1 -> Output 2 -> Input 1 -> Fee -> Output 1.
          check(/Output 1 of 2/.test(await text(page, '#tx-flow-detail')), `timeline inspector (${theme}): defaults to Output 1`);
          check(await count(page, '#tx-flow-detail .explorer-link') === 1, `timeline inspector (${theme}): Local mempool link present on output`);
          await page.locator('#tx-inspector-flow [data-flow-node="out-1"]').click();
          check(/Output 2 of 2/.test(await text(page, '#tx-flow-detail')), `timeline inspector (${theme}): switching to Output 2 updates detail card`);
          await page.locator('#tx-inspector-flow [data-flow-node="in-0"]').click();
          check(/Input 1 of 1/.test(await text(page, '#tx-flow-detail')), `timeline inspector (${theme}): switching to Input 1 reveals full outpoint`);
          check(await count(page, '#tx-flow-detail .explorer-link') === 1, `timeline inspector (${theme}): Local mempool link present on input`);
          await page.locator('#tx-inspector-flow [data-flow-node="fee"]').click();
          check(/Fee · to the miners/.test(await text(page, '#tx-flow-detail')), `timeline inspector (${theme}): switching to Fee reveals sat/vB band`);
          await page.locator('#tx-inspector-flow [data-flow-node="out-0"]').click();
          await shot(`timeline-inspector-${theme}`, 1440);
          await smokeSweep('inspector-failed', theme, { viewportOnly: true });
          // Keyboard prev/next navigation (ArrowUp/ArrowDown) and Esc close.
          await page.keyboard.press('ArrowDown');
          eq(await text(page, '#tx-inspector-title'), 'Transaction 9', `timeline inspector (${theme}): ArrowDown steps to Transaction 9`);
          await page.keyboard.press('ArrowUp');
          eq(await text(page, '#tx-inspector-title'), 'Transaction 8', `timeline inspector (${theme}): ArrowUp steps back to Transaction 8`);
          await page.keyboard.press('Escape');
          eq(await visible(page, '#tx-inspector'), false, `timeline inspector (${theme}): Esc closes drawer`);
          // Overview Inspect link opens Timeline directly with Transaction Inspector open on Conflicted tx 8 (Transaction 9).
          await page.evaluate(() => { show('dash'); return loadTxs(); });
          await page.waitForSelector('#dash-todo [data-inspect-tx="8"]', { state: 'visible' });
          await page.locator('#dash-todo [data-inspect-tx="8"]').click();
          await page.waitForSelector('#s-viz:not(.hidden)', { state: 'visible' });
          await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
          eq(await text(page, '#tx-inspector-title'), 'Transaction 9', `timeline inspector (${theme}): Overview Inspect opens Transaction 9 directly`);
          await page.locator('#tx-inspector-scrim').click({ position: { x: 40, y: 40 } });
          eq(await visible(page, '#tx-inspector'), false, `timeline inspector (${theme}): scrim click closes drawer`);
        } else if (cfg.mode === 'stopped') {
          const stoppedId = fx.expect.addressUsed.id;
          // Click Gantt bar directly to open Inspector for the D124 stopped transaction.
          eq(await count(page, `#viz-chart .viz-row[data-tx="${stoppedId}"] .win.st-stopped`), 1, `d124 inspector (${theme}): Gantt marks stopped bar in amber`);
          await page.locator(`#viz-chart .viz-row[data-tx="${stoppedId}"]`).click();
          await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
          const dr = await page.locator('#tx-inspector').boundingBox();
          check(dr && Math.round(dr.width) === 540, `d124 inspector (${theme}): 540px right drawer`);
          eq(await text(page, '#tx-inspector-chip'), 'Stopped: address used', `d124 inspector (${theme}): Stopped chip`);
          // Reconciliation #3: conservative buttons — Don't send… (.btn.gh) + Send anyway… (.btn.wn-out), ZERO solid blue .btn.
          eq(await count(page, `#tx-inspector-banner button.btn.gh[data-dont-send="${stoppedId}"]`), 1, `d124 inspector (${theme}): Don't send… styled as safe .btn.gh`);
          eq(await count(page, `#tx-inspector-banner button.btn.wn-out[data-send-anyway="${stoppedId}"]`), 1, `d124 inspector (${theme}): Send anyway… styled as caution .btn.wn-out`);
          eq(await count(page, '#tx-inspector button.btn:not(.ghost):not(.gh):not(.qt):not(.dg):not(.wn-out)'), 0, `d124 inspector (${theme}): zero solid primary blue button for address reuse`);
          // Amber .fn.flag on the reused output box + two-row <dl> + warning footer.
          eq(await count(page, '#tx-inspector-flow button.fn.flag'), 1, `d124 inspector (${theme}): reused destination address box has amber .flag`);
          check(/new wallet · used/.test(await text(page, '#tx-inspector-flow button.fn.flag')), `d124 inspector (${theme}): flagged box labelled "new wallet · used"`);
          check(/Checked on your own node right before the send/.test(await text(page, '#tx-flow-detail')), `d124 inspector (${theme}): reused detail card explains local node check`);
          check(/Don't send/.test(await text(page, '#tx-inspector-banner')) && /Send anyway/.test(await text(page, '#tx-inspector-banner')), `d124 inspector (${theme}): two-row choice explanation present`);
          check(/do not hand out receive addresses from the new wallet/i.test(await text(page, '#tx-inspector-foot')), `d124 inspector (${theme}): warning footer present`);
          check(!/window open — sent at the next beat/i.test(await text(page, '#tx-inspector-meta')), `d124 inspector (${theme}): never misreported as "window open — sent at the next beat"`);
          await shot(`timeline-stopped-d124-${theme}`, 1440);
          await smokeSweep('inspector-stopped', theme, { viewportOnly: true });
          await page.keyboard.press('Escape');
          eq(await visible(page, '#tx-inspector'), false, `d124 inspector (${theme}): Esc closes drawer`);
        }
      }
      if (job.checkTimelinePhone && screen === 'timeline') {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.locator('#viz-rows tr.c-row[data-tx="7"]').click();
        await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
        const dr = await page.locator('#tx-inspector').boundingBox();
        check(dr && Math.round(dr.width) >= 388 && Math.round(dr.width) <= 390, `timeline phone: Inspector fills 100% width (${JSON.stringify(dr)})`);
        const ph = await page.evaluate(() => {
          const closeR = document.getElementById('tx-inspector-close').getBoundingClientRect();
          const retryR = document.querySelector('#tx-inspector-banner [data-retry]').getBoundingClientRect();
          return { closeH: Math.round(closeR.height), retryH: Math.round(retryR.height), overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        check(ph.closeH >= 44 && ph.retryH >= 44, `timeline phone: drawer buttons >= 44px (${JSON.stringify(ph)})`);
        check(ph.overflow <= 1, `timeline phone: zero horizontal overflow (${ph.overflow}px)`);
        await shot('timeline-inspector-phone', 390);
        await page.locator('#tx-inspector-close').click();
        eq(await visible(page, '#tx-inspector'), false, 'timeline phone: Close hides Inspector');
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkActivityRedesign && screen === 'activity') {
        const theme = job.checkActivityRedesign.theme;
        // 1. Header actions in .ph, 3 cards, zero $ tail CLI bar.
        eq(await visible(page, '#activity-ph-actions'), true, `activity (${theme}): header actions visible`);
        eq(await count(page, '#s-activity > .card'), 3, `activity (${theme}): 3 cards (summary, ledger, blind spots)`);
        eq(await count(page, '#s-activity .term-cmd'), 0, `activity (${theme}): fake $ tail CLI bar removed`);
        check(/unencrypted/i.test(await page.locator('#activity-export').getAttribute('title') || ''), `activity (${theme}): Export log clearly titled unencrypted`);
        check(/redacted|D113|safe to share/i.test(await page.locator('#activity-export-diagnostic').getAttribute('title') || ''), `activity (${theme}): Export diagnostic log clearly titled redacted`);
        // 2. Level pills (All / Errors / Warnings / Info) + Kind pills (incl. expandable secondary picker).
        eq(await count(page, '#activity-filter-bar [data-activity-level]'), 4, `activity (${theme}): 4 level pills`);
        await page.locator('[data-activity-level="info"]').click();
        await page.waitForFunction(() => [...document.querySelectorAll('#activity-list .term-lvl')].every(el => el.textContent === 'INFO'), null, { timeout: 3000 });
        await page.locator('[data-activity-level="all"]').click();
        await page.waitForFunction(n => document.querySelectorAll('#activity-list details.term-line').length === n, fx.expect.activity.lines, { timeout: 3000 });
        await page.locator('[data-activity-kind="tx."]').click();
        await page.waitForFunction(() => [...document.querySelectorAll('#activity-list .term-kind')].every(el => el.textContent.startsWith('tx.')), null, { timeout: 3000 });
        // 3. Expand a tx event row and verify copy line + Inspect transaction N -> jumps to Timeline Inspector.
        const txLine = page.locator('#activity-list details.term-line').filter({ hasText: 'tx.broadcast_failed' }).first();
        await txLine.locator('summary').click();
        await txLine.locator('.term-more').waitFor({ state: 'visible', timeout: 2000 });
        check(/copy line/.test(await txLine.locator('.term-more').textContent()), `activity (${theme}): nested detail card has copy line`);
        const inspectBtn = txLine.locator('.term-more [data-inspect-tx="7"]');
        eq(await inspectBtn.count(), 1, `activity (${theme}): tx event detail card has Inspect transaction link`);
        await shot(`activity-ledger-${theme}`, 1440);
        await inspectBtn.click();
        await page.waitForSelector('#s-viz:not(.hidden)', { state: 'visible' });
        await page.waitForSelector('#tx-inspector:not(.hidden)', { state: 'visible' });
        eq(await text(page, '#tx-inspector-title'), 'Transaction 8', `activity (${theme}): Inspect transaction link opens Timeline Inspector on tx 7 (Transaction 8)`);
        await page.keyboard.press('Escape');
        await page.evaluate(() => show('activity'));
        await page.evaluate(async () => { await loadActivity(); await loadSends(); });
        // 4. Secondary kind picker expands remaining prefixes.
        await page.locator('#activity-kind-more').click();
        eq(await visible(page, '#activity-kind-more-list'), true, `activity (${theme}): more kinds picker expands`);
        await page.locator('[data-activity-kind="chain."]').click();
        await page.waitForFunction(() => [...document.querySelectorAll('#activity-list .term-kind')].every(el => el.textContent.startsWith('chain.')), null, { timeout: 3000 });
        await page.locator('[data-activity-kind=""]').click();
        await page.waitForFunction(n => document.querySelectorAll('#activity-list details.term-line').length === n, fx.expect.activity.lines, { timeout: 3000 });
        // 5. Sends tab fits with zero horizontal clipping at BOTH 1440px and 1280px.
        await page.locator('[data-term-tab="sends"]').click();
        for (const w of [1440, 1280]) {
          await page.setViewportSize({ width: w, height: 1000 });
          const fit = await page.evaluate(() => {
            const wrap = document.querySelector('#sends-list .c-table-wrap');
            const th = document.querySelector('#sends-list thead th:last-child');
            const td = document.querySelector('#sends-list tbody tr:first-child td:last-child');
            const wr = wrap.getBoundingClientRect(), hr = th.getBoundingClientRect(), dr = td.getBoundingClientRect();
            return { sw: wrap.scrollWidth, cw: wrap.clientWidth, hrR: Math.round(hr.right), drR: Math.round(dr.right), wrR: Math.round(wr.right), ov: document.documentElement.scrollWidth - document.documentElement.clientWidth };
          });
          check(fit.sw <= fit.cw + 1 && fit.hrR <= fit.wrR + 1 && fit.drR <= fit.wrR + 1, `activity sends (${theme} @ ${w}px): Check column must not clip (${JSON.stringify(fit)})`);
          check(fit.ov <= 1, `activity sends (${theme} @ ${w}px): zero page overflow (${fit.ov}px)`);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
        await shot(`activity-sends-${theme}`, 1440);
        await page.locator('[data-term-tab="log"]').click();
      }
      if (job.checkActivityPhone && screen === 'activity') {
        await page.setViewportSize({ width: 390, height: 844 });
        const ph = await page.evaluate(() => {
          const pills = [...document.querySelectorAll('#activity-filter-bar button.pl')].filter(el => el.getClientRects().length);
          const tabs = [...document.querySelectorAll('#activity-console .sg button')];
          const minPillH = Math.min(...pills.map(el => Math.round(el.getBoundingClientRect().height)));
          const minTabH = Math.min(...tabs.map(el => Math.round(el.getBoundingClientRect().height)));
          return { minPillH, minTabH, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
        });
        check(ph.minPillH >= 44 && ph.minTabH >= 44, `activity phone: pills and tabs >= 44px (${JSON.stringify(ph)})`);
        check(ph.overflow <= 1, `activity phone: zero horizontal overflow (${ph.overflow}px)`);
        await shot('activity-phone', 390);
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      if (job.checkSurfaces) {
        const theme = job.checkSurfaces;
        fs.mkdirSync(smokeDir, { recursive: true });
        const snapName = screen === 'plan' ? 'move' : ['welcome', 'overview', 'timeline', 'activity', 'tools', 'settings', 'help'].includes(screen) ? screen : null;
        if (snapName) {
          await page.screenshot({ path: path.join(smokeDir, `surfaces-${snapName}-${theme}.png`), fullPage: true });
          await page.setViewportSize({ width: 390, height: 844 });
          await page.screenshot({ path: path.join(smokeDir, `surfaces-${snapName}-${theme}-phone.png`), fullPage: true });
          await page.setViewportSize({ width: 1440, height: 1000 });
        }
        if ((job.id === 'surfaces-dark' || job.id === 'surfaces-light') && ['welcome', 'settings', 'wallets', 'sign', 'overview', 'timeline', 'activity', 'tools', 'help'].includes(screen)) {
          await smokeSweep(screen, theme);
        }
        const surf = await page.evaluate(async ({ scr, expected }) => {
          // Buttons fade to a new border colour over .2s (Continue turns ghost as Sign opens). The
          // colours below are the settled ones, so let every running transition end first.
          const fading = () => document.getAnimations().filter(a => a instanceof CSSTransition && a.playState === 'running');
          for (let f = fading(); f.length; f = fading()) await Promise.all(f.map(a => a.finished.catch(() => {})));
          const isVis = el => {
            if (!el || el.closest('.hidden, [hidden]')) return false;
            const cs = getComputedStyle(el);
            if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          };
          const probe = document.createElement('span');
          probe.style.cssText = 'position:absolute;visibility:hidden;pointer-events:none;';
          document.body.appendChild(probe);
          const resolveColor = tok => { probe.style.color = `var(${tok})`; return getComputedStyle(probe).color; };
          const accentColor = resolveColor('--accent');
          const accentTextColor = resolveColor('--accent-text');
          const stoneColor = resolveColor('--stone');
          probe.remove();

          // 1. Cards & panels: opaque surface (no backdrop blur), 1px solid --border, no box-shadow.
          const cardSel = '.card, .vault, .c-summary, .c-sec, .gate, .wz-nav, .wb-status, .ov-controls, .viz-foot, #viz-empty, nav.help-toc, .term, .connection-popover';
          const badCards = [];
          for (const el of document.querySelectorAll(cardSel)) {
            if (!isVis(el)) continue;
            const cs = getComputedStyle(el);
            const has1pxBorder = ['borderTopWidth', 'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth'].every(p => cs[p] === '1px')
              && ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor'].every(p => cs[p] === expected.border);
            const hasBlur = cs.backdropFilter && cs.backdropFilter !== 'none';
            const hasShadow = cs.boxShadow && cs.boxShadow !== 'none';
            const needsSolidSurface = !el.classList.contains('term');
            const wrongBg = needsSolidSurface && cs.backgroundColor !== expected.surface;
            if (!has1pxBorder || hasBlur || hasShadow || wrongBg) {
              badCards.push(`${el.tagName.toLowerCase()}${el.id ? '#' + el.id : '.' + String(el.className).trim().split(/\s+/)[0]}(bg=${cs.backgroundColor},b=${cs.borderTopWidth} ${cs.borderTopColor},blur=${cs.backdropFilter},s=${cs.boxShadow})`);
            }
          }

          // 1b. Inputs, selects, textareas, and ghost buttons: 1px solid --edge boundary (>= 3.0:1).
          const ctrlSel = 'input:not([type=checkbox]):not([type=radio]):not([type=range]), select, textarea, button.btn.ghost, button.ghost, .btn.gh';
          const badCtrls = [];
          for (const el of document.querySelectorAll(ctrlSel)) {
            if (!isVis(el) || el.disabled) continue;
            const cs = getComputedStyle(el);
            const has1pxEdge = ['borderTopWidth', 'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth'].every(p => cs[p] === '1px')
              && ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor'].every(p => cs[p] === expected.edge);
            if (!has1pxEdge) {
              badCtrls.push(`${el.tagName.toLowerCase()}${el.id ? '#' + el.id : '.' + String(el.className).trim().split(/\s+/)[0]}(b=${cs.borderTopWidth} ${cs.borderTopColor})`);
            }
          }

          // 2. Primary accent buttons: at most 1 visible per view; no non-pressable blue elements.
          const primaryBtns = [...document.querySelectorAll('button.btn:not(.ghost):not(.gh):not(.qt):not(.dg):not(.wn-out):not(.off):not(.danger)')]
            .filter(b => !b.disabled && !b.closest('#modal-root') && isVis(b))
            .map(b => b.id || b.textContent.trim().slice(0, 24));
          const nonPressableBlue = [];
          const interactive = 'BUTTON, A, INPUT, SELECT, TEXTAREA, SUMMARY, LABEL';
          for (const el of document.querySelectorAll('main *, #welcome *')) {
            if (!isVis(el) || el.closest(interactive) || el.matches(interactive)) continue;
            const cs = getComputedStyle(el);
            if (cs.backgroundColor === accentColor || cs.color === accentColor || cs.color === accentTextColor) {
              nonPressableBlue.push(`${el.tagName.toLowerCase()}${el.id ? '#' + el.id : '.' + String(el.className).trim().split(/\s+/)[0]}`);
            }
          }

          // 3. Tables: wrapped in scrollable box, 13px, IBM Plex Mono tabular-nums, 8-decimal BTC + stone unit.
          const badTables = [];
          for (const tbl of document.querySelectorAll('table')) {
            if (!isVis(tbl)) continue;
            const wrap = tbl.closest('.c-table-wrap');
            if (!wrap) { badTables.push('table missing .c-table-wrap'); continue; }
            const wcs = getComputedStyle(wrap);
            if (wcs.overflowX !== 'auto' && wcs.overflowX !== 'scroll') badTables.push(`table wrap overflowX=${wcs.overflowX}`);
            const tcs = getComputedStyle(tbl);
            if (tcs.fontSize !== '13px') badTables.push(`table fontSize=${tcs.fontSize}`);
            for (const num of tbl.querySelectorAll('.num')) {
              if (!isVis(num)) continue;
              const ncs = getComputedStyle(num);
              if (!/IBM Plex Mono/i.test(ncs.fontFamily)) { badTables.push(`table .num font=${ncs.fontFamily}`); break; }
              if (!/tabular-nums/i.test(ncs.fontVariantNumeric)) { badTables.push(`table .num variant=${ncs.fontVariantNumeric}`); break; }
            }
            for (const td of tbl.querySelectorAll('td')) {
              if (!isVis(td)) continue;
              const txt = td.textContent.trim();
              if (/\bBTC\b/.test(txt) && !/\d+\.\d{8}\s+BTC/.test(txt)) {
                badTables.push(`non-8-decimal BTC cell: ${txt.slice(0, 32)}`);
                break;
              }
              const unit = td.querySelector('.unit');
              if (unit && getComputedStyle(unit).color !== stoneColor) {
                badTables.push(`table .unit color=${getComputedStyle(unit).color} vs stone=${stoneColor}`);
                break;
              }
            }
          }

          // 4. Key figure: largest type on screen (<= 56px, strictly > h1), at most 1 hero figure, unit < half size in stone.
          const h1 = scr === 'welcome' ? document.querySelector('#welcome h1') : document.getElementById('page-title');
          const h1Size = h1 && isVis(h1) ? parseFloat(getComputedStyle(h1).fontSize) : 0;
          const figures = [...document.querySelectorAll('.c-headline:not(.wza-say) > b, .activity-errors > b')]
            .filter(el => isVis(el) && !el.closest('#wz-step-2.has-plan #coins-headline'))
            .map(el => {
              const cs = getComputedStyle(el);
              const unitEl = el.parentElement.classList.contains('activity-errors')
                ? el.parentElement
                : el.parentElement.querySelector(':scope > span');
              const ucs = unitEl ? getComputedStyle(unitEl) : null;
              return {
                text: el.textContent.trim(),
                size: parseFloat(cs.fontSize),
                unitSize: ucs ? parseFloat(ucs.fontSize) : 0,
                unitColor: ucs ? ucs.color : '',
              };
            });

          return { badCards, badCtrls, primaryBtns, nonPressableBlue: nonPressableBlue.slice(0, 5), badTables, h1Size, figures, stoneColor };
        }, {
          scr: screen,
          expected: theme === 'light'
            ? { surface: 'rgb(255, 255, 255)', border: 'rgba(14, 13, 12, 0.14)', edge: 'rgba(14, 13, 12, 0.52)' }
            : { surface: 'rgb(28, 26, 23)', border: 'rgba(255, 255, 255, 0.13)', edge: 'rgba(255, 255, 255, 0.38)' },
        });

        check(surf.badCards.length === 0, `${screen}(${theme}): card/panel surface/border issue: ${surf.badCards.slice(0, 3).join(', ')}`);
        check(surf.badCtrls.length === 0, `${screen}(${theme}): control missing 1px --edge border: ${surf.badCtrls.slice(0, 3).join(', ')}`);
        check(surf.primaryBtns.length <= 1, `${screen}(${theme}): expected <=1 primary accent button, found ${surf.primaryBtns.length} (${surf.primaryBtns.join(', ')})`);
        check(surf.nonPressableBlue.length === 0, `${screen}(${theme}): non-pressable blue element(s): ${surf.nonPressableBlue.join(', ')}`);
        check(surf.badTables.length === 0, `${screen}(${theme}): table issue(s): ${surf.badTables.join('; ')}`);
        check(surf.figures.length <= 1, `${screen}(${theme}): expected <=1 hero figure, found ${surf.figures.length} (${surf.figures.map(f => f.text).join(', ')})`);
        for (const f of surf.figures) {
          check(f.size <= 56 && f.size > surf.h1Size, `${screen}(${theme}): hero figure "${f.text}" size ${f.size}px must be > h1 (${surf.h1Size}px) and <= 56px`);
          if (f.unitSize) {
            check(f.unitSize < f.size / 2, `${screen}(${theme}): unit size ${f.unitSize}px must be < half of figure ${f.size}px`);
            eq(f.unitColor, surf.stoneColor, `${screen}(${theme}): unit color should be stone`);
          }
        }
      }
      if (job.checkReducedMotion) {
        const rm = await page.evaluate(() => {
          const isVis = el => {
            if (!el || el.closest('.hidden, [hidden]')) return false;
            const cs = getComputedStyle(el);
            if (cs.display === 'none' || cs.visibility === 'hidden') return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          };
          const sels = [
            'h1', '#page-title', '.c-headline b', '.activity-errors b', 'button', '#nav button', '#lock-btn',
            '.brand-mark-svg', '#app-brand .brand-mark-svg', '.ls-mark', '.ls-mark *',
            '.ls-scene', '.ls-scene *', '.ls-wait', '.ls-wait-d', '.ls-sea', '.ls-sea i',
          ];
          const bad = [];
          const seen = new Set();
          for (const sel of sels) {
            for (const el of document.querySelectorAll(sel)) {
              if (seen.has(el) || !isVis(el)) continue;
              seen.add(el);
              const cs = getComputedStyle(el);
              if (cs.animationDuration !== '0s' || cs.transitionDuration !== '0s') {
                bad.push(`${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}(anim=${cs.animationDuration},trans=${cs.transitionDuration})`);
              }
            }
          }
          const counting = [...document.querySelectorAll('[data-counting="1"]')].length;
          const runningAnims = document.getAnimations().filter(a => a.playState === 'running').length;
          return { bad: bad.slice(0, 5), counting, runningAnims, checked: seen.size };
        });
        check(rm.checked > 0, `${screen}(reduced-motion): expected visible elements to check`);
        check(rm.bad.length === 0, `${screen}(reduced-motion): expected 0s animation/transition durations, found: ${rm.bad.join(', ')}`);
        eq(rm.counting, 0, `${screen}(reduced-motion): count-up must not run under reduced motion`);
        eq(rm.runningAnims, 0, `${screen}(reduced-motion): zero animations may run anywhere`);

        // Ticket 09: consolidate every living-mark still under prefers-reduced-motion: reduce in one place.
        if (screen === 'overview') {
          const assertAllZeroDur = async (subPage, selectors, label) => {
            const audit = await subPage.evaluate(sels => {
              const bad = [];
              let count = 0;
              for (const sel of sels) {
                for (const el of document.querySelectorAll(sel)) {
                  count++;
                  const cs = getComputedStyle(el);
                  if (cs.animationDuration !== '0s') bad.push(`${sel}(${cs.animationDuration})`);
                }
              }
              const running = document.getAnimations().filter(a => a.playState === 'running').length;
              return { count, bad: bad.slice(0, 6), running };
            }, selectors);
            check(audit.count > 0, `reduced-motion (${label}): expected elements matching ${selectors.join(', ')}`);
            check(audit.bad.length === 0, `reduced-motion (${label}): computed animation durations must stay 0s (got ${audit.bad.join(', ')})`);
            eq(audit.running, 0, `reduced-motion (${label}): zero animations running anywhere`);
          };

          // 1. Unlock loader still scene.
          {
            const { subCtx, subPage, unlock } = await openSubPage({
              label: 'rm-loader',
              scenarioName: 'running-mixed',
              reducedMotion: 'reduce',
              delays: { '/api/txs': 750 },
            });
            try {
              await unlock();
              await subPage.waitForSelector('#s-dash .ls-loader svg.ls-scene', { timeout: 2500 });
              const words = await subPage.locator('#s-dash .ls-loader [role="status"]').textContent();
              eq(words.trim(), 'Vault open — loading…', 'reduced-motion (loader): status text present');
              await assertAllZeroDur(subPage, ['#s-dash .ls-loader', '#s-dash .ls-loader .ls-scene', '#s-dash .ls-loader .ls-heave', '#s-dash .ls-loader .ls-pitch', '#s-dash .ls-loader .ls-d1', '#s-dash .ls-loader .ls-w1'], 'loader');
              await subPage.waitForSelector('#dash-bento:not(.hidden)', { timeout: 4000 });
              eq(await subPage.locator('#s-dash .ls-loader').count(), 0, 'reduced-motion (loader): leaves once load finishes');
            } finally {
              await subCtx.close();
            }
          }

          // 2. Marks (setting sail, under way, crest) stay still.
          {
            let statusCalls = 0;
            const { subCtx, subPage, unlock } = await openSubPage({
              label: 'rm-marks',
              scenarioName: 'running-clean',
              reducedMotion: 'reduce',
              mutateFx: f => {
                const base = f.routes['/api/engine/status'];
                f.routes['/api/engine/status'] = () => {
                  statusCalls++;
                  if (statusCalls <= 1) return base;
                  return { ...base, broadcasting: (base.broadcasting || 0) + 1 };
                };
              },
            });
            try {
              await unlock();
              await subPage.waitForSelector('#s-dash:not(.hidden) #dash-bento:not(.hidden)', { timeout: 5000 });
              await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
              const deadline = Date.now() + 3000;
              while (statusCalls < 2 && Date.now() < deadline) await subPage.waitForTimeout(40);
              await subPage.waitForTimeout(100);
              const mk = await subPage.evaluate(() => {
                const sb = document.querySelector('#app-brand .brand-mark-svg');
                return { hasUnlock: sb.classList.contains('ls-unlock-focus'), hasCrest: sb.classList.contains('is-crest') };
              });
              eq(mk.hasUnlock, false, 'reduced-motion (marks): no ls-unlock-focus');
              eq(mk.hasCrest, false, 'reduced-motion (marks): no is-crest');
              await assertAllZeroDur(subPage, ['#app-brand .brand-mark-svg', '#app-brand .brand-mark-svg .ls-furl'], 'marks');
            } finally {
              await subCtx.close();
            }
          }

          // 3. At anchor (4 dots visible at once) + Open water (30 tildes still at 0.34) + Wait line (visible at once).
          {
            const { subCtx, subPage, unlock } = await openSubPage({
              label: 'rm-anchor-sea-wait',
              scenarioName: 'empty-vault',
              reducedMotion: 'reduce',
              delays: { '/api/vault/open': 550, '/api/wallets': 550 },
              mutateFx: f => {
                f.routes['/api/events'] = () => ({ events: [], total: 0, problems: 0, notes: 0, unplaced: [] });
              },
            });
            try {
              // Wait line in working button before 400 ms.
              await subPage.locator('.vault-item').first().click();
              await subPage.locator('#open-pass').fill('reduced-motion-stills-123!');
              await subPage.locator('#open-vault-btn').click();
              await subPage.waitForFunction(() => document.getElementById('open-vault-btn')?.getAttribute('aria-busy') === 'true', null, { timeout: 1000 });
              const btnWaitOp = await subPage.evaluate(() => getComputedStyle(document.querySelector('#open-vault-btn .ls-wait')).opacity);
              eq(btnWaitOp, '1', 'reduced-motion (wait line button): visible at once (opacity 1)');
              await assertAllZeroDur(subPage, ['#open-vault-btn .ls-wait', '#open-vault-btn .ls-wait-d'], 'wait-line-button');
              // first-box-run 17: the still line is not slid, and it covers the whole box with no end in view.
              const still = await subPage.evaluate(measureWaitLine, { sel: '#open-vault-btn > .ls-wait' });
              eq(still.running, 0, 'reduced-motion (wait line button): the wave is still');
              eq(still.samples[0].slide, 0, 'reduced-motion (wait line button): the still wave is not slid');
              eq(still.w, 28, 'reduced-motion (wait line button): the slot is 28px wide');
              check(still.samples[0].left <= -0.75 && still.samples[0].endA <= -0.75, `reduced-motion (wait line button): the still wave starts left of the box, cap to spare (${still.samples[0].left})`);
              check(still.samples[0].right >= 28.75 && still.samples[0].endB >= 28.75, `reduced-motion (wait line button): the still wave ends right of the box, cap to spare (${still.samples[0].right})`);

              // Wait line in waiting pill on Wallets before 400 ms.
              await subPage.waitForSelector('#s-wizard:not(.hidden) #old-status-pill .ls-wait', { timeout: 3000 });
              const pillWaitOp = await subPage.evaluate(() => getComputedStyle(document.querySelector('#old-status-pill .ls-wait')).opacity);
              eq(pillWaitOp, '1', 'reduced-motion (wait line pill): visible at once (opacity 1)');
              await assertAllZeroDur(subPage, ['#old-status-pill .ls-wait', '#old-status-pill .ls-wait-d'], 'wait-line-pill');

              // At anchor on empty Timeline: all 4 dots visible at once.
              await subPage.locator('#nav .nv[data-s="viz"]').click();
              await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty .ls-scene.is-anchored', { timeout: 3000 });
              const dots = await subPage.evaluate(() => [...document.querySelectorAll('#viz-empty .ls-scene .ls-dot')].map(d => getComputedStyle(d).opacity));
              same(dots, ['1', '1', '1', '1'], 'reduced-motion (at anchor): all 4 dots visible at once');
              await assertAllZeroDur(subPage, ['#viz-empty .ls-scene', '#viz-empty .ls-heave', '#viz-empty .ls-pitch', '#viz-empty .ls-dot'], 'at-anchor');

              // Open water on empty Activity: 30 tildes still at 0.34.
              await subPage.locator('#nav .nv[data-s="activity"]').click();
              await subPage.waitForSelector('#s-activity:not(.hidden) #activity-list .term-empty .ls-sea', { timeout: 3000 });
              const sea = await subPage.evaluate(() => {
                const items = [...document.querySelectorAll('#activity-list .term-empty .ls-sea i')];
                return { count: items.length, allStill: items.every(i => Math.abs(parseFloat(getComputedStyle(i).opacity) - 0.34) < 0.01) };
              });
              eq(sea.count, 30, 'reduced-motion (open water): 30 tildes present');
              eq(sea.allStill, true, 'reduced-motion (open water): row of water is still at opacity 0.34');
              await assertAllZeroDur(subPage, ['#activity-list .term-empty .ls-sea', '#activity-list .term-empty .ls-sea i'], 'open-water');
            } finally {
              await subCtx.close();
            }
          }

          // 4. Landfall held still on verified completion card: line is --confirmed.
          {
            const { subCtx, subPage, unlock } = await openSubPage({
              label: 'rm-landfall',
              scenarioName: 'completed-verified',
              reducedMotion: 'reduce',
            });
            try {
              await unlock();
              await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
              const lf = await subPage.evaluate(() => {
                const sc = document.querySelector('#wz-done .ls-scene');
                return {
                  isLanded: sc.classList.contains('is-landed'),
                  w1Stroke: getComputedStyle(sc.querySelector('.ls-w1')).stroke,
                  w1Opacity: getComputedStyle(sc.querySelector('.ls-w1')).opacity,
                  l2Opacity: getComputedStyle(sc.querySelector('.ls-l2')).opacity,
                  l3Opacity: getComputedStyle(sc.querySelector('.ls-l3')).opacity,
                };
              });
              eq(lf.isLanded, true, 'reduced-motion (landfall): shows held still (.is-landed)');
              eq(lf.w1Stroke, 'rgb(156, 218, 180)', 'reduced-motion (landfall): line is --confirmed');
              eq(lf.w1Opacity, '1', 'reduced-motion (landfall): first water line opacity is 1');
              eq(lf.l2Opacity, '0', 'reduced-motion (landfall): second water line hidden');
              eq(lf.l3Opacity, '0', 'reduced-motion (landfall): third water line hidden');
              await assertAllZeroDur(subPage, ['#wz-done .ls-scene', '#wz-done .ls-calm', '#wz-done .ls-w1', '#wz-done .ls-heave', '#wz-done .ls-pitch'], 'landfall');
            } finally {
              await subCtx.close();
            }
          }
        }
      }
      if (job.checkMotionAndLogo && screen === 'welcome') {
        const welcomeMark = await page.evaluate(() => {
          const svg = document.querySelector('#welcome .brand-mark-svg');
          if (!svg) return null;
          return {
            viewBox: svg.getAttribute('viewBox'),
            hasLsMark: svg.classList.contains('ls-mark'),
            hasUnlockClass: svg.classList.contains('ls-unlock-focus'),
            hrefs: [...svg.querySelectorAll('use')].map(u => u.getAttribute('href')),
            runningAnims: svg.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length,
          };
        });
        check(!!welcomeMark, 'motion-and-logo: welcome ship mark exists');
        eq(welcomeMark.viewBox, '0 0 488 582', 'motion-and-logo: welcome mark keeps viewBox 0 0 488 582');
        same(welcomeMark.hrefs, ['#longship-mark'], 'motion-and-logo: welcome mark stays a still <use href="#longship-mark">');
        eq(welcomeMark.hasLsMark, false, 'motion-and-logo: welcome mark never gets ls-mark');
        eq(welcomeMark.hasUnlockClass, false, 'motion-and-logo: welcome mark never gets ls-unlock-focus');
        eq(welcomeMark.runningAnims, 0, 'motion-and-logo: welcome mark has no running animation');
      }
      if (job.checkMotionAndLogo && screen === 'overview') {
        // 1. Audit CSS @keyframes and transition rules: only the closed list of 19 living-mark
        // keyframes may move position or transform; every one of those 19 must exist.
        const ALLOWED_MOVING_KEYFRAMES = [
          'ls-drift1', 'ls-drift2', 'ls-drift3',
          'ls-heave', 'ls-pitch', 'ls-sway',
          'ls-rest', 'ls-rest-pitch',
          'ls-land-d1', 'ls-land-d2', 'ls-land-d3',
          'ls-land-heave', 'ls-land-pitch', 'ls-land-calm',
          'ls-furl', 'ls-m-heave', 'ls-m-pitch', 'ls-m-crest',
          'ls-wait',
        ];
        const cssAudit = await page.evaluate(allowedList => {
          const allowed = new Set(allowedList);
          const foundKeyframes = new Set();
          const badKeyframes = [];
          const badTransitions = [];
          const posRe = /\b(translate|rotate|scale|skew|matrix|background-position)\b|(^|[;\s])(top|left|right|bottom)\s*:/i;
          for (const sheet of document.styleSheets) {
            let rules;
            try { rules = sheet.cssRules; } catch (_) { continue; }
            for (const rule of rules) {
              if (rule.type === CSSRule.KEYFRAMES_RULE) {
                foundKeyframes.add(rule.name);
                if (allowed.has(rule.name)) continue;
                for (const kf of rule.cssRules) {
                  const css = kf.style.cssText || '';
                  const setsMoveProp = (kf.style.transform && kf.style.transform !== 'none') ||
                    (kf.style.translate && kf.style.translate !== 'none') ||
                    (kf.style.rotate && kf.style.rotate !== 'none') ||
                    (kf.style.scale && kf.style.scale !== 'none');
                  if (posRe.test(css) || setsMoveProp) {
                    badKeyframes.push(`@keyframes ${rule.name} (${kf.keyText}: ${css})`);
                  }
                }
              } else if (rule.type === CSSRule.STYLE_RULE) {
                const tp = rule.style.transitionProperty || rule.style.transition || '';
                if (/\b(transform|top|left|right|bottom|background-position)\b/i.test(tp)) {
                  badTransitions.push(`${rule.selectorText} (${tp})`);
                }
              }
            }
          }
          const missingKeyframes = allowedList.filter(name => !foundKeyframes.has(name));
          return { badKeyframes, missingKeyframes, badTransitions };
        }, ALLOWED_MOVING_KEYFRAMES);
        check(cssAudit.badKeyframes.length === 0, `motion-and-logo: position-moving @keyframes found: ${cssAudit.badKeyframes.slice(0, 5).join('; ')}`);
        check(cssAudit.missingKeyframes.length === 0, `motion-and-logo: expected living-mark @keyframes missing: ${cssAudit.missingKeyframes.join(', ')}`);
        check(cssAudit.badTransitions.length === 0, `motion-and-logo: position-moving transition found: ${cssAudit.badTransitions.slice(0, 5).join('; ')}`);

        // 1b. Split mark at boot: #ls-hull (4), #ls-mast (1) and #ls-sail (1) sit beside #longship-mark,
        // which keeps the single supplied path with 6 subpaths.
        const markSplit = await page.evaluate(() => {
          const countSubs = el => {
            if (!el) return null;
            const d = el.getAttribute('d') || '';
            return (d.match(/M/g) || []).length;
          };
          const symPaths = [...document.querySelectorAll('#longship-mark path')];
          const defs = document.querySelector('#longship-mark')?.closest('defs');
          const hull = document.getElementById('ls-hull');
          const mast = document.getElementById('ls-mast');
          const sail = document.getElementById('ls-sail');
          return {
            symPathCount: symPaths.length,
            symSubs: symPaths.length === 1 ? countSubs(symPaths[0]) : null,
            hullSubs: countSubs(hull),
            mastSubs: countSubs(mast),
            sailSubs: countSubs(sail),
            inSameDefs: !!(defs && hull && mast && sail && hull.parentElement === defs && mast.parentElement === defs && sail.parentElement === defs),
          };
        });
        eq(markSplit.symPathCount, 1, 'motion-and-logo: #longship-mark must hold exactly one path');
        eq(markSplit.symSubs, 6, 'motion-and-logo: #longship-mark path must still have 6 subpaths');
        eq(markSplit.hullSubs, 4, 'motion-and-logo: #ls-hull must have 4 subpaths after boot');
        eq(markSplit.mastSubs, 1, 'motion-and-logo: #ls-mast must have 1 subpath after boot');
        eq(markSplit.sailSubs, 1, 'motion-and-logo: #ls-sail must have 1 subpath after boot');
        check(markSplit.inSameDefs, 'motion-and-logo: #ls-hull, #ls-mast and #ls-sail must live in the same <defs> as #longship-mark');

        // 2. Old three loading marks are gone (replaced by the unlock loader in Ticket 04).
        const oldMarks = await page.evaluate(() => ({
          container: !!document.getElementById('loading-marks'),
          items: document.querySelectorAll('.loading-mark').length,
        }));
        eq(oldMarks.container, false, 'motion-and-logo: #loading-marks must not be in the page');
        eq(oldMarks.items, 0, 'motion-and-logo: no .loading-mark element may exist');

        // 4. Setting sail on vault open & create: on-screen mark plays focus-in (0.3-0.5s, no transform)
        // plus sail drop (ls-furl, 1.1s); hidden mark never carries ls-unlock-focus; reduced motion adds no class.
        const runSettingSailCheck = async ({ label, viewport, reducedMotion, mode }) => {
          const subCtx = await browser.newContext({ viewport, colorScheme: 'dark', ...(reducedMotion ? { reducedMotion } : {}) });
          let subUnlocked = false;
          await attachRoutes(subCtx, { getUnlocked: () => subUnlocked, setUnlocked: v => { subUnlocked = v; }, trackFonts: false });
          const subPage = await subCtx.newPage();
          subPage.on('pageerror', e => pageErrors.push(`${label}: ${e.message}`));
          subPage.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) consoleErrors.push(`${label}: ${m.text()}`); });
          try {
            await subPage.goto(origin + '/#token=' + token);
            await subPage.waitForSelector('#welcome:not(.hidden)');
            if (mode === 'open') {
              await subPage.waitForFunction(() => document.querySelectorAll('.vault-item').length >= 1);
              await subPage.locator('.vault-item').first().click();
              await subPage.locator('#open-pass').fill('setting-sail-pass-123!');
              await subPage.locator('#open-vault-btn').click();
            } else {
              await subPage.getByRole('tab', { name: 'Create vault', exact: true }).click();
              await subPage.locator('input[name="create-net"][value="signet"]').check();
              await subPage.locator('#create-name').fill('setting-sail-new');
              await subPage.locator('#create-pass').fill('setting-sail-pass-123!');
              await subPage.locator('#create-pass2').fill('setting-sail-pass-123!');
              await subPage.locator('#create-vault-btn').click();
            }
            await subPage.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 5000 });
            const readMarks = () => subPage.evaluate(() => {
              const inspect = sel => {
                const svg = document.querySelector(sel);
                if (!svg) return null;
                const cs = getComputedStyle(svg);
                const anims = svg.getAnimations({ subtree: true }).map(a => ({ name: a.animationName || '', state: a.playState }));
                return {
                  onScreen: svg.getClientRects().length > 0,
                  hasClass: svg.classList.contains('ls-unlock-focus'),
                  animDur: parseFloat(cs.animationDuration) || 0,
                  transform: cs.transform,
                  furlRunning: anims.some(a => a.name === 'ls-furl' && a.state === 'running'),
                  runningCount: anims.filter(a => a.state === 'running').length,
                };
              };
              return {
                sidebar: inspect('#app-brand .brand-mark-svg'),
                phone: inspect('#phone-top .brand-mark-svg'),
              };
            });
            const t0 = await readMarks();
            if (reducedMotion === 'reduce') {
              check(!t0.sidebar.hasClass && !t0.phone.hasClass, `motion-and-logo (${label}): under reduce motion no mark gets ls-unlock-focus (${JSON.stringify(t0)})`);
              eq(t0.sidebar.runningCount + t0.phone.runningCount, 0, `motion-and-logo (${label}): under reduce motion no mark animation runs`);
              return;
            }
            const activeKey = viewport.width <= 720 ? 'phone' : 'sidebar';
            const hiddenKey = activeKey === 'phone' ? 'sidebar' : 'phone';
            const active0 = t0[activeKey], hidden0 = t0[hiddenKey];
            check(active0.onScreen && active0.hasClass, `motion-and-logo (${label}): on-screen ${activeKey} mark gets ls-unlock-focus (${JSON.stringify(t0)})`);
            check(active0.animDur >= 0.3 && active0.animDur <= 0.5, `motion-and-logo (${label}): ${activeKey} mark focus duration must be 0.3s-0.5s (got ${active0.animDur}s)`);
            eq(active0.transform, 'none', `motion-and-logo (${label}): ${activeKey} mark itself must not transform`);
            check(!hidden0.onScreen && !hidden0.hasClass, `motion-and-logo (${label}): hidden ${hiddenKey} mark must not carry ls-unlock-focus (${JSON.stringify(hidden0)})`);

            await subPage.waitForTimeout(600);
            const t600 = await readMarks();
            check(t600[activeKey].hasClass, `motion-and-logo (${label}): at 0.6s ${activeKey} mark still has ls-unlock-focus`);
            check(t600[activeKey].furlRunning, `motion-and-logo (${label}): at 0.6s ls-furl is still running inside ${activeKey} mark`);
            check(!t600[hiddenKey].hasClass, `motion-and-logo (${label}): at 0.6s hidden ${hiddenKey} mark still has no ls-unlock-focus`);

            await subPage.waitForTimeout(900);
            const t1500 = await readMarks();
            check(!t1500[activeKey].hasClass, `motion-and-logo (${label}): by 1.5s ls-unlock-focus is gone from ${activeKey} mark`);
            check(!t1500[hiddenKey].hasClass, `motion-and-logo (${label}): by 1.5s hidden ${hiddenKey} mark still has no ls-unlock-focus`);
          } finally {
            await subCtx.close();
          }
        };
        await runSettingSailCheck({ label: 'desktop-open', viewport: { width: 1440, height: 1000 }, mode: 'open' });
        await runSettingSailCheck({ label: 'desktop-create', viewport: { width: 1440, height: 1000 }, mode: 'create' });
        await runSettingSailCheck({ label: 'phone-390-open', viewport: { width: 390, height: 844 }, mode: 'open' });
        await runSettingSailCheck({ label: 'reduced-motion-open', viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', mode: 'open' });

        // 5. Screen-change focus-in & immediate true values (NO count-up from 0 on safety/status/error/confirmation counters).
        // Install a MutationObserver that records every text value ever painted on the 6 counters.
        await page.evaluate(() => {
          window.__counterHistory = {};
          const ids = ['dash-headline-n', 'viz-headline', 'term-count-problem', 'term-count-attention', 'p-txs', 'sign-done-n', 'track-n'];
          const record = id => {
            const el = document.getElementById(id);
            if (!el) return;
            const b = el.matches('b') ? el : (el.querySelector('b') || el);
            const val = b.textContent.trim();
            (window.__counterHistory[id] ||= []).push(val);
            if (b.dataset.counting === '1' || el.dataset.counting === '1') {
              (window.__countingSeen ||= []).push(id);
            }
          };
          window.__counterObs = new MutationObserver(() => {
            for (const id of ids) record(id);
          });
          window.__counterObs.observe(document.getElementById('main-content'), { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['data-counting'] });
        });
        await page.evaluate(() => show('viz'));
        await page.evaluate(() => loadViz());
        const focusInfo = await page.evaluate(() => {
          const h1 = document.getElementById('page-title');
          const cs = getComputedStyle(h1);
          return {
            hasClass: h1.classList.contains('ls-focus-in'),
            animName: cs.animationName,
            animDur: parseFloat(cs.animationDuration) || 0,
          };
        });
        check(focusInfo.hasClass || focusInfo.animName === 'ls-focus-in', 'motion-and-logo: screen heading must focus in on screen change');
        eq(focusInfo.animDur, 0.3, 'motion-and-logo: screen heading focus-in duration must be 0.3s');
        // Visit overview, activity, plan, sign, and start — verifying every non-zero counter paints immediately without flashing 0.
        await page.evaluate(() => { show('dash'); return loadTxs(); });
        await page.evaluate(() => { show('activity'); return loadActivity(); });
        await toStep(page, 2);
        await page.evaluate(() => loadPlanSummary());
        await toStep(page, 3);
        await page.evaluate(() => loadSign());
        await toStep(page, 4);
        await page.evaluate(() => refreshWiz8());
        const counterAudit = await page.evaluate(() => {
          if (window.__counterObs) window.__counterObs.disconnect();
          const final = {};
          for (const id of ['dash-headline-n', 'viz-headline', 'term-count-problem', 'term-count-attention', 'p-txs', 'sign-done-n', 'track-n']) {
            const el = document.getElementById(id);
            const b = el ? (el.matches('b') ? el : (el.querySelector('b') || el)) : null;
            final[id] = b ? b.textContent.trim() : null;
          }
          return {
            history: window.__counterHistory || {},
            countingSeen: window.__countingSeen || [],
            anyCountingNow: document.querySelectorAll('[data-counting="1"]').length,
            final,
          };
        });
        eq(counterAudit.anyCountingNow, 0, 'motion-and-logo: zero elements with data-counting="1"');
        eq(counterAudit.countingSeen.length, 0, `motion-and-logo: no counter ever set data-counting="1" (${counterAudit.countingSeen.join(',')})`);
        for (const [id, expectedVal] of [['dash-headline-n', '2'], ['viz-headline', '3'], ['term-count-problem', '5'], ['term-count-attention', '5'], ['p-txs', '10'], ['sign-done-n', '8'], ['track-n', '3']]) {
          eq(counterAudit.final[id], expectedVal, `motion-and-logo: ${id} painted true value immediately`);
          const flashedZero = (counterAudit.history[id] || []).includes('0');
          eq(flashedZero, false, `motion-and-logo: ${id} must never flash "0" before "${expectedVal}" (saw: ${JSON.stringify(counterAudit.history[id])})`);
        }
        // Return to overview so subsequent checks in runJob stay on overview
        await page.evaluate(() => { show('dash'); return loadTxs(); });
      }
      if (job.checkUnderwayAndCrest && screen === 'overview') {
        // Living mark ticket 03: under way while sending with nothing wrong, one crest per send
        // without restarting under way, and cleared on lock. (Reduced-motion stills live in
        // running-mixed+reduced-motion.)
        const readMarks = subPage => subPage.evaluate(() => {
          const inspect = sel => {
            const svg = document.querySelector(sel);
            if (!svg) return null;
            const anims = svg.getAnimations({ subtree: true }).filter(a => a.playState === 'running');
            const times = {};
            for (const a of anims) times[a.animationName || ''] = a.currentTime;
            return {
              onScreen: svg.getClientRects().length > 0,
              underway: svg.classList.contains('is-underway'),
              crest: svg.classList.contains('is-crest'),
              runningCount: anims.length,
              times,
            };
          };
          return {
            sidebar: inspect('#app-brand .brand-mark-svg'),
            phone: inspect('#phone-top .brand-mark-svg'),
          };
        });
        const waitForStatusSettle = async (subPage, getCalls) => {
          const deadline = Date.now() + 5000;
          while (Date.now() < deadline) {
            const ready = await subPage.evaluate(() => {
              const chip = document.getElementById('mig-chip');
              const empty = document.getElementById('vault-empty-status');
              return (chip && !chip.classList.contains('hidden')) || (empty && !empty.classList.contains('hidden'));
            });
            if (ready && getCalls() >= 2) break;
            await subPage.waitForTimeout(30);
          }
          // Let all initial parallel fetches finish so the poll baseline is recorded.
          let prev = getCalls();
          for (let i = 0; i < 6; i++) {
            await subPage.waitForTimeout(50);
            const cur = getCalls();
            if (cur === prev) break;
            prev = cur;
          }
        };
        const openStatusPage = async ({ scenarioName, viewport, statusProvider }) => {
          let statusCalls = 0;
          const res = await openSubPage({
            scenarioName,
            viewport,
            autoUnlock: true,
            mutateFx: f => {
              const baseStatus = f.routes['/api/engine/status'];
              f.routes['/api/engine/status'] = (url, body) => {
                statusCalls++;
                return statusProvider ? statusProvider(baseStatus, statusCalls, url, body) : baseStatus;
              };
            },
          });
          await waitForStatusSettle(res.subPage, () => statusCalls);
          return { ...res, getStatusCalls: () => statusCalls };
        };

        // 1. running-clean on desktop: under way on both marks, running on sidebar mark,
        // no crest on first status, one crest on second poll without restarting under way,
        // cleared on 423 lock (baseline reset on re-unlock) and cleared on UI Lock.
        {
          let phase = 'base';
          const { subCtx, subPage, unlock, getStatusCalls, setUnlocked } = await openStatusPage({
            scenarioName: 'running-clean',
            viewport: { width: 1440, height: 1000 },
            statusProvider: base => {
              if (phase === 'locked') return { status: 423, body: { error: 'vault is locked' } };
              if (phase === 'bump1') return { ...base, broadcasting: base.broadcasting + 1, signed_held: Math.max(0, base.signed_held - 1) };
              if (phase === 'bump2') return { ...base, broadcasting: base.broadcasting + 2, signed_held: Math.max(0, base.signed_held - 2) };
              return base;
            },
          });
          try {
            const initial = await readMarks(subPage);
            eq(initial.sidebar.underway, true, 'underway: running-clean desktop sidebar mark has is-underway');
            eq(initial.phone.underway, true, 'underway: running-clean desktop phone mark also has is-underway');
            check(initial.sidebar.onScreen && initial.sidebar.times['ls-m-heave'] != null && initial.sidebar.times['ls-m-pitch'] != null,
              `underway: desktop sidebar mark runs ls-m-heave and ls-m-pitch (${JSON.stringify(initial.sidebar)})`);
            eq(initial.sidebar.crest, false, 'crest: no is-crest on sidebar mark after first status');
            eq(initial.phone.crest, false, 'crest: no is-crest on phone mark after first status');

            await subPage.waitForTimeout(250);
            const before = await readMarks(subPage);
            const heaveBefore = before.sidebar.times['ls-m-heave'];
            const pitchBefore = before.sidebar.times['ls-m-pitch'];
            check(heaveBefore > 150 && pitchBefore > 150, `crest: under-way animations advancing before poll (heave=${heaveBefore}, pitch=${pitchBefore})`);

            const callsBefore = getStatusCalls();
            phase = 'bump1';
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await subPage.waitForFunction(() => document.querySelector('#app-brand .brand-mark-svg').classList.contains('is-crest'), null, { timeout: 2000 });
            check(getStatusCalls() > callsBefore, 'crest: visibilitychange triggered a status poll');

            const during = await readMarks(subPage);
            eq(during.sidebar.crest, true, 'crest: on-screen sidebar mark gets is-crest after second poll');
            eq(during.phone.crest, false, 'crest: hidden phone mark must not get is-crest');
            check(during.sidebar.times['ls-m-crest'] != null, `crest: ls-m-crest running on sidebar mark (${JSON.stringify(during.sidebar.times)})`);
            check(during.sidebar.times['ls-m-heave'] >= heaveBefore, `crest: ls-m-heave kept running during crest (${during.sidebar.times['ls-m-heave']} < ${heaveBefore})`);
            check(during.sidebar.times['ls-m-pitch'] >= pitchBefore, `crest: ls-m-pitch kept running during crest (${during.sidebar.times['ls-m-pitch']} < ${pitchBefore})`);

            const crestStart = Date.now();
            await subPage.waitForFunction(() => !document.querySelector('#app-brand .brand-mark-svg').classList.contains('is-crest'), null, { timeout: 2500 });
            const crestMs = Date.now() - crestStart;
            check(crestMs <= 2500, `crest: is-crest cleared within 2.5s (${crestMs}ms)`);
            const after = await readMarks(subPage);
            eq(after.sidebar.crest, false, 'crest: sidebar mark cleared is-crest after animation');
            eq(after.sidebar.underway, true, 'crest: sidebar mark remains is-underway after crest');
            check(after.sidebar.times['ls-m-heave'] > during.sidebar.times['ls-m-heave'] + 800,
              `crest: ls-m-heave kept growing through crest (${during.sidebar.times['ls-m-heave']} -> ${after.sidebar.times['ls-m-heave']})`);
            check(after.sidebar.times['ls-m-pitch'] > during.sidebar.times['ls-m-pitch'] + 800,
              `crest: ls-m-pitch kept growing through crest (${during.sidebar.times['ls-m-pitch']} -> ${after.sidebar.times['ls-m-pitch']})`);

            // In-page lock (423 without reload): clears is-underway and resets crest baseline.
            phase = 'locked';
            setUnlocked(false);
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 3000 });
            const after423 = await readMarks(subPage);
            eq(after423.sidebar.underway, false, 'lock (423): sidebar mark clears is-underway');
            eq(after423.phone.underway, false, 'lock (423): phone mark clears is-underway');
            eq(after423.sidebar.crest, false, 'lock (423): sidebar mark has no is-crest');

            // Re-unlock with an even higher sent count: first status after unlock only sets baseline (no crest).
            phase = 'bump2';
            await unlock();
            await waitForStatusSettle(subPage, getStatusCalls);
            const afterReopen = await readMarks(subPage);
            eq(afterReopen.sidebar.underway, true, 're-unlock: sidebar mark regains is-underway');
            eq(afterReopen.sidebar.crest, false, 're-unlock: first status after re-unlock does not play crest');

            // UI Lock button: lockVault() uses the sending helper (background-sending copy) and clears marks.
            await subPage.locator('#lock-btn').click();
            await subPage.waitForSelector('#modal-root', { state: 'visible', timeout: 3000 });
            const dlgText = await subPage.locator('#modal-root').innerText();
            check(/keeps sending in the background/i.test(dlgText), `lockVault: sending helper shows background-sending dialog (got: ${dlgText.slice(0, 120)})`);
            await subPage.locator('#modal-root button:has-text("Lock vault")').click();
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 5000 });
            const afterLock = await readMarks(subPage);
            eq(afterLock.sidebar.underway, false, 'lock (UI): sidebar mark has no is-underway after locking');
            eq(afterLock.phone.underway, false, 'lock (UI): phone mark has no is-underway after locking');
          } finally {
            await subCtx.close();
          }
        }

        // 2. running-clean on phone 390px: phone mark is on-screen, runs under way and plays crest.
        {
          let bump = false;
          const { subCtx, subPage, getStatusCalls } = await openStatusPage({
            scenarioName: 'running-clean',
            viewport: { width: 390, height: 844 },
            statusProvider: base => bump ? { ...base, broadcasting: base.broadcasting + 1, signed_held: Math.max(0, base.signed_held - 1) } : base,
          });
          try {
            const initial = await readMarks(subPage);
            eq(initial.sidebar.underway, true, 'underway (phone): sidebar mark has is-underway');
            eq(initial.phone.underway, true, 'underway (phone): phone mark has is-underway');
            check(initial.phone.onScreen && initial.phone.times['ls-m-heave'] != null && initial.phone.times['ls-m-pitch'] != null,
              `underway (phone): phone mark runs ls-m-heave and ls-m-pitch (${JSON.stringify(initial.phone)})`);
            eq(initial.phone.crest, false, 'crest (phone): no is-crest after first status');

            await subPage.waitForTimeout(200);
            const before = await readMarks(subPage);
            const callsBefore = getStatusCalls();
            bump = true;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await subPage.waitForFunction(() => document.querySelector('#phone-top .brand-mark-svg').classList.contains('is-crest'), null, { timeout: 2000 });
            check(getStatusCalls() > callsBefore, 'crest (phone): visibilitychange triggered a status poll');
            const during = await readMarks(subPage);
            eq(during.phone.crest, true, 'crest (phone): on-screen phone mark gets is-crest');
            eq(during.sidebar.crest, false, 'crest (phone): hidden sidebar mark does not get is-crest');
            check(during.phone.times['ls-m-heave'] >= before.phone.times['ls-m-heave'], 'crest (phone): ls-m-heave did not restart');
            check(during.phone.times['ls-m-pitch'] >= before.phone.times['ls-m-pitch'], 'crest (phone): ls-m-pitch did not restart');
            await subPage.waitForFunction(() => !document.querySelector('#phone-top .brand-mark-svg').classList.contains('is-crest'), null, { timeout: 2500 });
          } finally {
            await subCtx.close();
          }
        }

        // 3. Scenarios where nothing should sway: running-mixed (also verifies no crest when something is wrong),
        // paused, ready-to-start, completed-verified, empty-vault.
        for (const name of ['running-mixed', 'paused', 'ready-to-start', 'completed-verified', 'empty-vault']) {
          let bump = false;
          const { subCtx, subPage, getStatusCalls } = await openStatusPage({
            scenarioName: name,
            statusProvider: base => bump ? { ...base, broadcasting: base.broadcasting + 1, signed_held: Math.max(0, base.signed_held - 1) } : base,
          });
          try {
            const m = await readMarks(subPage);
            eq(m.sidebar.underway, false, `underway (${name}): sidebar mark must not have is-underway`);
            eq(m.phone.underway, false, `underway (${name}): phone mark must not have is-underway`);
            eq(m.sidebar.crest, false, `crest (${name}): sidebar mark must not have is-crest`);
            eq(m.phone.crest, false, `crest (${name}): phone mark must not have is-crest`);
            if (name === 'running-mixed') {
              const callsBefore = getStatusCalls();
              bump = true;
              await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
              const deadline = Date.now() + 2000;
              while (getStatusCalls() <= callsBefore && Date.now() < deadline) await subPage.waitForTimeout(30);
              check(getStatusCalls() > callsBefore, 'crest (running-mixed): second poll ran');
              await subPage.waitForTimeout(200);
              const afterBump = await readMarks(subPage);
              eq(afterBump.sidebar.crest, false, 'crest (running-mixed): no crest when something is wrong');
              eq(afterBump.phone.crest, false, 'crest (running-mixed): phone mark also has no crest when something is wrong');
              eq(afterBump.sidebar.underway, false, 'underway (running-mixed): still no is-underway after second poll');
            }
          } finally {
            await subCtx.close();
          }
        }
      }
      if (job.checkUnlockLoader && screen === 'overview') {
        // Living mark Ticket 04: unlock loader replaces the three loading marks.
        const installLoaderObserver = subPage => subPage.evaluate(() => {
          window.__ul = {
            gateOpenedAt: 0,
            loaderAppearedAt: 0,
            leavingAt: 0,
            loaderGoneAt: 0,
            loaderEverSeen: false,
            leavingSeen: false,
            gridVisibleDuringLoad: false,
            skeletonVisibleDuringLoad: false,
            readingVisibleDuringLoad: false,
          };
          const sample = () => {
            const now = performance.now();
            const gated = document.body.classList.contains('vault-gated');
            if (!gated && !window.__ul.gateOpenedAt) window.__ul.gateOpenedAt = now;
            const loader = document.querySelector('#s-dash .ls-loader');
            if (loader) {
              window.__ul.loaderEverSeen = true;
              if (!window.__ul.loaderAppearedAt) window.__ul.loaderAppearedAt = now;
              if (loader.classList.contains('is-leaving')) {
                window.__ul.leavingSeen = true;
                if (!window.__ul.leavingAt) window.__ul.leavingAt = now;
              }
            } else if (window.__ul.loaderAppearedAt && !window.__ul.loaderGoneAt) {
              window.__ul.loaderGoneAt = now;
            }
            const dash = document.getElementById('s-dash');
            const onDash = dash && !dash.classList.contains('hidden');
            if (window.__ul.gateOpenedAt && onDash && !window.__ul.loaderGoneAt) {
              const bento = document.getElementById('dash-bento');
              const bentoVis = bento && !bento.classList.contains('hidden') && getComputedStyle(bento).display !== 'none';
              if (loader && bentoVis) window.__ul.gridVisibleDuringLoad = true;
              const skels = [...document.querySelectorAll('#s-dash .skeleton')].filter(el => el.getClientRects().length > 0);
              if (loader && skels.length > 0) window.__ul.skeletonVisibleDuringLoad = true;
              const hl = document.getElementById('dash-headline');
              if (hl && hl.getClientRects().length > 0 && /Reading\s*your migration/i.test(hl.textContent || '')) {
                window.__ul.readingVisibleDuringLoad = true;
              }
            }
          };
          window.__ulObs = new MutationObserver(sample);
          window.__ulObs.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'style'] });
          sample();
        });

        // 1. No delay: loader never appears at any time after unlock, and overview shows content.
        {
          const { subCtx, subPage, unlock } = await openSubPage({ label: 'loader-fast', scenarioName: 'running-mixed', delays: null, beforeUnlock: installLoaderObserver });
          try {
            await unlock();
            await subPage.waitForFunction(() => {
              const h = document.getElementById('dash-headline-n');
              const bento = document.getElementById('dash-bento');
              return h && h.textContent.trim() === '2' && bento && !bento.classList.contains('hidden');
            }, null, { timeout: 5000 });
            await subPage.waitForTimeout(600);
            const st = await subPage.evaluate(() => ({
              ul: window.__ul,
              loaderNow: document.querySelectorAll('.ls-loader').length,
              headline: document.getElementById('dash-headline-n')?.textContent.trim(),
              bentoHidden: document.getElementById('dash-bento')?.classList.contains('hidden'),
            }));
            eq(st.ul.loaderEverSeen, false, 'unlock-loader (no delay): loader never appears at any time after unlock');
            eq(st.ul.readingVisibleDuringLoad, false, 'unlock-loader (no delay): "Reading your migration…" never seen during unlock load');
            eq(st.loaderNow, 0, 'unlock-loader (no delay): no .ls-loader in DOM');
            eq(st.bentoHidden, false, 'unlock-loader (no delay): overview grid is visible');
            eq(st.headline, '2', 'unlock-loader (no delay): overview shows its content');
          } finally {
            await subCtx.close();
          }
        }

        // 2. Slow load: appears after ~400ms with aria-hidden scene (440x220) and role="status" words,
        // grid hidden, no visible skeleton or "Reading your migration...", overlaps no interactive control,
        // stays >= 600ms, blurs out via is-leaving, then grid shows content.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'loader-slow',
            scenarioName: 'running-mixed',
            delays: { '/api/txs': 550 },
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            const whileShown = await subPage.evaluate(() => {
              const loader = document.querySelector('#s-dash .ls-loader');
              const scene = loader?.querySelector('svg.ls-scene.is-underway');
              const status = loader?.querySelector('[role="status"]');
              const wait = loader?.querySelector('.ls-wait');
              const lr = loader.getBoundingClientRect();
              const sr = scene ? scene.getBoundingClientRect() : null;
              const overlaps = [];
              for (const ctrl of document.querySelectorAll('button, a, input, select, textarea, summary')) {
                if (ctrl.closest('.hidden, [hidden], #welcome, #modal-root')) continue;
                const cs = getComputedStyle(ctrl);
                if (cs.display === 'none' || cs.visibility === 'hidden') continue;
                const cr = ctrl.getBoundingClientRect();
                if (cr.width <= 0 || cr.height <= 0) continue;
                if (lr.left < cr.right && lr.right > cr.left && lr.top < cr.bottom && lr.bottom > cr.top) {
                  overlaps.push(ctrl.tagName.toLowerCase() + (ctrl.id ? '#' + ctrl.id : ''));
                }
              }
              const bento = document.getElementById('dash-bento');
              const visibleSkels = [...document.querySelectorAll('#s-dash .skeleton')].filter(el => el.getClientRects().length > 0).length;
              return {
                hasScene: !!scene,
                sceneAriaHidden: scene?.getAttribute('aria-hidden'),
                sceneW: sr ? Math.round(sr.width) : 0,
                sceneH: sr ? Math.round(sr.height) : 0,
                statusText: status ? status.textContent.trim() : null,
                statusFont: status ? getComputedStyle(status).fontFamily : '',
                hasWaitLine: !!wait,
                bentoHidden: !!(bento && (bento.classList.contains('hidden') || getComputedStyle(bento).display === 'none')),
                visibleSkels,
                overlaps,
              };
            });
            eq(whileShown.hasScene, true, 'unlock-loader (slow): renders underway ls-scene');
            eq(whileShown.sceneAriaHidden, 'true', 'unlock-loader (slow): scene has aria-hidden="true"');
            eq(whileShown.sceneW, 440, 'unlock-loader (slow): scene width is 440px');
            eq(whileShown.sceneH, 220, 'unlock-loader (slow): scene height is 220px');
            eq(whileShown.statusText, 'Vault open — loading…', 'unlock-loader (slow): role="status" words match');
            check(/mono/i.test(whileShown.statusFont), `unlock-loader (slow): words use mono font (${whileShown.statusFont})`);
            eq(whileShown.hasWaitLine, false, 'unlock-loader (slow): no wait line beside loader words');
            eq(whileShown.bentoHidden, true, 'unlock-loader (slow): overview grid is hidden while loader shows');
            eq(whileShown.visibleSkels, 0, 'unlock-loader (slow): no .skeleton is visible while loader shows');
            check(whileShown.overlaps.length === 0, `unlock-loader (slow): loader overlaps no interactive control (${whileShown.overlaps.join(', ')})`);

            await subPage.waitForFunction(() => !document.querySelector('#s-dash .ls-loader') && !document.getElementById('dash-bento').classList.contains('hidden'), null, { timeout: 5000 });
            const afterDone = await subPage.evaluate(() => ({
              ul: window.__ul,
              headline: document.getElementById('dash-headline-n')?.textContent.trim(),
            }));
            const appearDelay = afterDone.ul.loaderAppearedAt - afterDone.ul.gateOpenedAt;
            const shownBeforeLeave = afterDone.ul.leavingAt - afterDone.ul.loaderAppearedAt;
            check(appearDelay >= 340, `unlock-loader (slow): appeared after ~400ms delay (got ${Math.round(appearDelay)}ms)`);
            eq(afterDone.ul.leavingSeen, true, 'unlock-loader (slow): left with is-leaving');
            check(shownBeforeLeave >= 550, `unlock-loader (slow): stayed at least 600ms before leaving (got ${Math.round(shownBeforeLeave)}ms)`);
            eq(afterDone.ul.gridVisibleDuringLoad, false, 'unlock-loader (slow): grid never showed while loader was on screen');
            eq(afterDone.ul.skeletonVisibleDuringLoad, false, 'unlock-loader (slow): no skeleton visible while loader was on screen');
            eq(afterDone.ul.readingVisibleDuringLoad, false, 'unlock-loader (slow): "Reading your migration…" never seen during unlock load');
            eq(afterDone.headline, '2', 'unlock-loader (slow): overview content shows after loader leaves');
          } finally {
            await subCtx.close();
          }
        }

        // 3. Slow load that fails: loader shows, leaves, and overview error shows.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'loader-fail',
            scenarioName: 'running-mixed',
            fail: '/api/txs',
            delays: { '/api/txs': 650 },
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            await subPage.waitForFunction(() => !document.querySelector('#s-dash .ls-loader') && !document.getElementById('dash-bento').classList.contains('hidden'), null, { timeout: 5000 });
            const headline = await text(subPage, '#dash-headline-n');
            eq(headline, 'Update unavailable', 'unlock-loader (slow fail): overview error shows after loader leaves');
          } finally {
            await subCtx.close();
          }
        }

        // 4. Vault landing on Wallets or onboarding with slow /api/txs: no loader on landing;
        // going to overview while first load is still pending shows no loader, visible grid, and skeleton.
        for (const landing of [
          { name: 'wallets', mutateFx: null, screenSel: '#s-wizard:not(.hidden)' },
          { name: 'onboarding', mutateFx: f => { f.routes['/api/settings/onboarding'] = { completed: false }; }, screenSel: '#s-onboarding:not(.hidden)' },
        ]) {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: `loader-${landing.name}`,
            scenarioName: 'empty-vault',
            delays: { '/api/txs': 1800 },
            mutateFx: landing.mutateFx,
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector(landing.screenSel, { timeout: 3000 });
            await subPage.waitForTimeout(550);
            const onLanding = await subPage.evaluate(() => ({
              everSeen: window.__ul.loaderEverSeen,
              loaderNow: document.querySelectorAll('.ls-loader').length,
            }));
            eq(onLanding.everSeen, false, `unlock-loader (${landing.name}): no loader while landing on ${landing.name}`);
            eq(onLanding.loaderNow, 0, `unlock-loader (${landing.name}): no .ls-loader on ${landing.name}`);

            await subPage.locator('nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            const onDashPending = await subPage.evaluate(() => ({
              everSeen: window.__ul.loaderEverSeen,
              loaderNow: document.querySelectorAll('.ls-loader').length,
              bentoVisible: !document.getElementById('dash-bento').classList.contains('hidden'),
              visibleSkels: [...document.querySelectorAll('#dash-bento .skeleton')].filter(el => el.getClientRects().length > 0).length,
            }));
            eq(onDashPending.everSeen, false, `unlock-loader (${landing.name} -> overview): still no loader`);
            eq(onDashPending.loaderNow, 0, `unlock-loader (${landing.name} -> overview): no .ls-loader in DOM`);
            eq(onDashPending.bentoVisible, true, `unlock-loader (${landing.name} -> overview): grid is visible`);
            check(onDashPending.visibleSkels >= 1, `unlock-loader (${landing.name} -> overview): shows skeleton while pending (got ${onDashPending.visibleSkels})`);
          } finally {
            await subCtx.close();
          }
        }

        // 5. Lock while loader shows: gone at once without blur-out.
        {
          let lockedNow = false;
          const { subCtx, subPage, unlock, setUnlocked } = await openSubPage({
            label: 'loader-lock',
            scenarioName: 'running-mixed',
            delays: { '/api/txs': 3000 },
            beforeUnlock: installLoaderObserver,
            mutateFx: f => {
              const baseStatus = f.routes['/api/engine/status'];
              f.routes['/api/engine/status'] = () => lockedNow ? { status: 423, body: { error: 'vault is locked' } } : baseStatus;
            },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            lockedNow = true;
            setUnlocked(false);
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 3000 });
            const afterLock = await subPage.evaluate(() => ({
              loaderNow: document.querySelectorAll('.ls-loader').length,
              leavingSeen: window.__ul.leavingSeen,
            }));
            eq(afterLock.loaderNow, 0, 'unlock-loader (lock): loader is gone at once on lock');
            eq(afterLock.leavingSeen, false, 'unlock-loader (lock): cancelled without is-leaving animation');
          } finally {
            await subCtx.close();
          }
        }

        // 6. Leave the overview while loader shows: gone at once without blur-out; come back -> no loader.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'loader-leave',
            scenarioName: 'running-mixed',
            delays: { '/api/txs': 3000 },
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            await subPage.locator('nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden)', { timeout: 3000 });
            const afterLeave = await subPage.evaluate(() => ({
              loaderNow: document.querySelectorAll('.ls-loader').length,
              leavingSeen: window.__ul.leavingSeen,
            }));
            eq(afterLeave.loaderNow, 0, 'unlock-loader (leave): loader is gone at once when leaving overview');
            eq(afterLeave.leavingSeen, false, 'unlock-loader (leave): cancelled without is-leaving animation');

            await subPage.locator('nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            await subPage.waitForTimeout(550);
            const afterReturn = await subPage.evaluate(() => ({
              loaderNow: document.querySelectorAll('.ls-loader').length,
              bentoVisible: !document.getElementById('dash-bento').classList.contains('hidden'),
              visibleSkels: [...document.querySelectorAll('#dash-bento .skeleton')].filter(el => el.getClientRects().length > 0).length,
            }));
            eq(afterReturn.loaderNow, 0, 'unlock-loader (return): coming back does not show loader again');
            eq(afterReturn.bentoVisible, true, 'unlock-loader (return): grid is visible on return');
            check(afterReturn.visibleSkels >= 1, `unlock-loader (return): shows skeleton while still loading (got ${afterReturn.visibleSkels})`);
          } finally {
            await subCtx.close();
          }
        }

        // 7. running-clean with slow load (M7): while loader shows, marks carry is-underway with no loop running;
        // after loader leaves, the loop runs on the on-screen mark.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'loader-m7',
            scenarioName: 'running-clean',
            delays: { '/api/txs': 1200 },
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            await subPage.waitForTimeout(150);
            const inspectMarks = () => subPage.evaluate(() => {
              const checkMark = sel => {
                const svg = document.querySelector(sel);
                const loopAnims = svg.getAnimations({ subtree: true }).filter(
                  a => a.playState === 'running' && (a.animationName === 'ls-m-heave' || a.animationName === 'ls-m-pitch')
                );
                return {
                  underway: svg.classList.contains('is-underway'),
                  loopNames: loopAnims.map(a => a.animationName).sort(),
                };
              };
              const sceneAnims = document.querySelector('#s-dash .ls-loader .ls-scene')
                ? document.querySelector('#s-dash .ls-loader .ls-scene').getAnimations({ subtree: true }).filter(a => a.playState === 'running').length
                : 0;
              return {
                sidebar: checkMark('#app-brand .brand-mark-svg'),
                phone: checkMark('#phone-top .brand-mark-svg'),
                sceneAnims,
              };
            });
            const during = await inspectMarks();
            eq(during.sidebar.underway, true, 'unlock-loader (M7): sidebar mark carries is-underway while loader shows');
            eq(during.phone.underway, true, 'unlock-loader (M7): phone mark carries is-underway while loader shows');
            eq(during.sidebar.loopNames.length, 0, `unlock-loader (M7): no loop runs on sidebar mark while loader shows (${during.sidebar.loopNames.join(',')})`);
            eq(during.phone.loopNames.length, 0, `unlock-loader (M7): no loop runs on phone mark while loader shows (${during.phone.loopNames.join(',')})`);
            check(during.sceneAnims > 0, `unlock-loader (M7): loader scene itself is running (${during.sceneAnims} animations)`);

            await subPage.waitForFunction(() => !document.querySelector('#s-dash .ls-loader') && !document.getElementById('dash-bento').classList.contains('hidden'), null, { timeout: 5000 });
            await subPage.waitForTimeout(100);
            const after = await inspectMarks();
            eq(after.sidebar.underway, true, 'unlock-loader (M7): sidebar mark still carries is-underway after loader leaves');
            same(after.sidebar.loopNames, ['ls-m-heave', 'ls-m-pitch'], 'unlock-loader (M7): sidebar mark loop runs after loader leaves');
          } finally {
            await subCtx.close();
          }
        }

        // 8. Under reduce motion: keeps 600ms minimum hold and leaves without ls-loader-out blur.
        // (Still scene and zero-running-animation assertions live in running-mixed+reduced-motion.)
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'loader-reduced',
            scenarioName: 'running-mixed',
            reducedMotion: 'reduce',
            delays: { '/api/txs': 650 },
            beforeUnlock: installLoaderObserver,
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash .ls-loader', { state: 'visible', timeout: 3000 });
            await subPage.waitForFunction(() => !document.querySelector('#s-dash .ls-loader') && !document.getElementById('dash-bento').classList.contains('hidden'), null, { timeout: 5000 });
            const rmAfter = await subPage.evaluate(() => ({
              ul: window.__ul,
              headline: document.getElementById('dash-headline-n')?.textContent.trim(),
            }));
            const heldMs = rmAfter.ul.loaderGoneAt - rmAfter.ul.loaderAppearedAt;
            check(heldMs >= 550, `unlock-loader (reduced-motion): keeps 600ms minimum hold (got ${Math.round(heldMs)}ms)`);
            eq(rmAfter.ul.leavingSeen, false, 'unlock-loader (reduced-motion): leaves without is-leaving / ls-loader-out');
            eq(rmAfter.headline, '2', 'unlock-loader (reduced-motion): overview shows content after loader leaves');
          } finally {
            await subCtx.close();
          }
        }
      }
      if (job.checkWaitLine && screen === 'overview') {
        // Living mark Ticket 05: wait line in status pills, status lines, Connection panel, and working buttons.
        // (Reduced-motion wait-line stills live in running-mixed+reduced-motion.)
        const measureWaitEl = (subPage, sel) => subPage.evaluate(selector => {
          const host = document.querySelector(selector);
          if (!host) return null;
          const wait = host.querySelector('.ls-wait');
          const dot = host.querySelector('i');
          const dotVis = !!(dot && dot.getClientRects().length > 0 && getComputedStyle(dot).display !== 'none');
          const walk = document.createTreeWalker(host, NodeFilter.SHOW_TEXT);
          let textLeft = null;
          for (let n = walk.nextNode(); n; n = walk.nextNode()) {
            if (!n.nodeValue || !n.nodeValue.trim()) continue;
            const r = document.createRange();
            r.selectNodeContents(n);
            const rect = r.getBoundingClientRect();
            if (rect.width > 0) { textLeft = Math.round(rect.left * 10) / 10; break; }
          }
          const wr = wait ? wait.getBoundingClientRect() : null;
          const runningAnims = wait ? wait.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : 0;
          return {
            hasWait: !!wait,
            waitW: wr ? Math.round(wr.width) : 0,
            waitOpacity: wait ? parseFloat(getComputedStyle(wait).opacity) : null,
            dotVis,
            text: host.textContent.trim(),
            textLeft,
            runningAnims,
          };
        }, sel);

        // 1. Waiting status pills (#old-status-pill, #new-status-pill): 28px slot from frame 1 at opacity 0,
        // opacity 1 by 700ms with unchanged words x, gone with normal dot when /api/wallets arrives.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-pills',
            scenarioName: 'empty-vault',
            delays: { '/api/wallets': 1100 },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #old-status-pill', { state: 'visible', timeout: 3000 });
            const old0 = await measureWaitEl(subPage, '#old-status-pill .s');
            const new0 = await measureWaitEl(subPage, '#new-status-pill .s');
            for (const [name, m] of [['#old-status-pill', old0], ['#new-status-pill', new0]]) {
              eq(m.hasWait, true, `wait-line (${name} t0): .ls-wait present from first frame`);
              eq(m.waitW, 28, `wait-line (${name} t0): .ls-wait slot is 28px wide`);
              check(m.waitOpacity < 0.05, `wait-line (${name} t0): .ls-wait opacity starts at 0 (got ${m.waitOpacity})`);
              eq(m.dotVis, false, `wait-line (${name} t0): hollow dot replaced by wait line`);
              eq(m.text, 'loading…', `wait-line (${name} t0): words stay "loading…"`);
              check(m.textLeft != null, `wait-line (${name} t0): words have measurable x`);
            }
            await subPage.waitForTimeout(700);
            const old1 = await measureWaitEl(subPage, '#old-status-pill .s');
            const new1 = await measureWaitEl(subPage, '#new-status-pill .s');
            for (const [name, m0, m1] of [['#old-status-pill', old0, old1], ['#new-status-pill', new0, new1]]) {
              eq(m1.hasWait, true, `wait-line (${name} t700): .ls-wait still present`);
              eq(m1.waitOpacity, 1, `wait-line (${name} t700): .ls-wait opacity is 1 after 700ms`);
              eq(m1.textLeft, m0.textLeft, `wait-line (${name} t700): words x position unchanged (${m0.textLeft} -> ${m1.textLeft})`);
            }
            await subPage.waitForFunction(() => !document.querySelector('#old-status-pill .ls-wait') && !document.querySelector('#new-status-pill .ls-wait'), null, { timeout: 3000 });
            const oldDone = await measureWaitEl(subPage, '#old-status-pill .s');
            const newDone = await measureWaitEl(subPage, '#new-status-pill .s');
            for (const [name, m] of [['#old-status-pill', oldDone], ['#new-status-pill', newDone]]) {
              eq(m.hasWait, false, `wait-line (${name} done): .ls-wait gone when answer arrives`);
              eq(m.dotVis, true, `wait-line (${name} done): normal dot restored`);
              eq(m.text, 'not imported yet', `wait-line (${name} done): resolved pill text shown`);
            }
          } finally {
            await subCtx.close();
          }
        }

        // 2. Pre-Flight Start Route pill (#pf-route-st) while checking: 28px slot opacity 0 -> 1, words unshifted, gone with dot.
        {
          let delayRoute = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-pf-route',
            scenarioName: 'ready-to-start',
            delays: { '/api/chain/status': () => (delayRoute ? 1050 : 0) },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #pf-route-st', { state: 'visible', timeout: 5000 });
            await subPage.waitForFunction(() => !document.querySelector('#pf-route-st .ls-wait') && /ready/i.test(document.getElementById('pf-route-st').textContent), null, { timeout: 3000 });
            delayRoute = true;
            await subPage.locator('#pf-route-test').click();
            await subPage.waitForFunction(() => !!document.querySelector('#pf-route-st .ls-wait'), null, { timeout: 1000 });
            const r0 = await measureWaitEl(subPage, '#pf-route-st');
            eq(r0.hasWait, true, 'wait-line (#pf-route-st t0): .ls-wait present from first frame');
            eq(r0.waitW, 28, 'wait-line (#pf-route-st t0): .ls-wait slot is 28px wide');
            check(r0.waitOpacity < 0.05, `wait-line (#pf-route-st t0): opacity starts at 0 (got ${r0.waitOpacity})`);
            eq(r0.dotVis, false, 'wait-line (#pf-route-st t0): dot replaced by wait line');
            eq(r0.text, 'checking…', 'wait-line (#pf-route-st t0): reads checking…');
            await subPage.waitForTimeout(700);
            const r1 = await measureWaitEl(subPage, '#pf-route-st');
            eq(r1.waitOpacity, 1, 'wait-line (#pf-route-st t700): opacity is 1 after 700ms');
            eq(r1.textLeft, r0.textLeft, `wait-line (#pf-route-st t700): words x position unchanged (${r0.textLeft} -> ${r1.textLeft})`);
            await subPage.waitForFunction(() => !document.querySelector('#pf-route-st .ls-wait'), null, { timeout: 3000 });
            const rDone = await measureWaitEl(subPage, '#pf-route-st');
            eq(rDone.hasWait, false, 'wait-line (#pf-route-st done): .ls-wait gone');
            eq(rDone.dotVis, true, 'wait-line (#pf-route-st done): normal dot restored');
          } finally {
            await subCtx.close();
          }
        }

        // 3. Connection panel: the check in flight on #s-connection, the read side in onboarding step 1.
        {
          let delayConn = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-conn-page',
            scenarioName: 'running-mixed',
            delays: { '/api/chain/status': () => (delayConn ? 1050 : 0) },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 5000 });
            await subPage.locator('#nav .nv[data-s="connection"]').click();
            await subPage.waitForSelector('#s-connection:not(.hidden)', { timeout: 3000 });
            await subPage.waitForSelector('#connect-retest:not(.hidden)', { state: 'visible', timeout: 3000 });
            delayConn = true;
            await subPage.locator('#connect-retest').click();
            await subPage.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'testing', null, { timeout: 2000 });
            // While testing, the mark is on the check in flight, not in the strip (first-box-run 09).
            const ROW = '#conn-checks li[data-check="read"]';
            const c0 = await measureWaitEl(subPage, ROW);
            eq(c0.hasWait, true, 'wait-line (connection check t0): .ls-wait present on the check in flight');
            eq(c0.waitW, 28, 'wait-line (connection check t0): 28px slot');
            check(c0.waitOpacity < 0.05, `wait-line (connection check t0): opacity 0 initially (got ${c0.waitOpacity})`);
            const s0 = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(s0.hasWait, false, 'wait-line (#connect-status-wrap t0): no second mark in the strip');
            eq(s0.dotVis, true, 'wait-line (#connect-status-wrap t0): the strip keeps its dot');
            await subPage.waitForTimeout(700);
            const c1 = await measureWaitEl(subPage, ROW);
            eq(c1.waitOpacity, 1, 'wait-line (connection check t700): opacity 1 after 700ms');
            eq(c1.textLeft, c0.textLeft, `wait-line (connection check t700): words x unchanged (${c0.textLeft} -> ${c1.textLeft})`);
            await subPage.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'ok', null, { timeout: 3000 });
            eq(await subPage.locator('#conn-checks .ls-wait').count(), 0, 'wait-line (connection check done): .ls-wait gone');
            const cDone = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(cDone.hasWait, false, 'wait-line (#connect-status-wrap done): no mark');
            eq(cDone.dotVis, true, 'wait-line (#connect-status-wrap done): status dot there');
          } finally {
            await subCtx.close();
          }
        }
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-conn-onboarding',
            scenarioName: 'empty-vault',
            delays: { '/api/chain/status': 1050 },
            mutateFx: f => { f.routes['/api/settings/onboarding'] = { completed: false }; },
          });
          try {
            await unlock();
            // In vault setup the first test of the saved connection waits on the read side, not in
            // the strip: the strip names the step until a send route is chosen (first-box-run 08).
            await subPage.waitForSelector('#s-onboarding:not(.hidden) #conn-read-found .nd-say .ls-wait', { timeout: 3000 });
            eq(await subPage.locator('#conn-read-found .nd-say').textContent(), 'Checking the saved connection…', 'wait-line (onboarding read side t0): says what it waits for');
            eq(await subPage.locator('#connect-status-wrap .ls-wait').count(), 0, 'wait-line (onboarding t0): no second wait mark in the strip');
            eq(await subPage.locator('#wz-node-url').isVisible(), false, 'wait-line (onboarding t0): read controls do not flash before the first test ends');
            await subPage.waitForSelector('#conn-read-found .nd-row', { timeout: 3000 });
            eq(await subPage.locator('#conn-read-found .ls-wait').count(), 0, 'wait-line (onboarding read side done): .ls-wait gone');
            eq(await subPage.locator('#conn-read-found .nd-tag').textContent(), 'your node · in use', 'wait-line (onboarding read side done): the found row replaces the wait line');
          } finally {
            await subCtx.close();
          }
        }

        // 4. Status lines while loading: #activity-status, Change pace card (#pace-preview), #track-sub, and #phone-coins-sub.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-status-lines',
            scenarioName: 'running-mixed',
            delays: {
              '/api/events': 1050,
              '/api/plan/pace': 1050,
            },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash:not(.hidden) #dash-pace-btn', { state: 'visible', timeout: 5000 });

            // Change pace card's Loading…
            await subPage.locator('#dash-pace-btn').click();
            await subPage.waitForSelector('#pace-card:not(.hidden)', { timeout: 2000 });
            const p0 = await measureWaitEl(subPage, '#pace-preview');
            eq(p0.hasWait, true, 'wait-line (#pace-preview t0): .ls-wait present');
            eq(p0.waitW, 28, 'wait-line (#pace-preview t0): 28px slot');
            check(p0.waitOpacity < 0.05, `wait-line (#pace-preview t0): opacity 0 initially (got ${p0.waitOpacity})`);
            eq(p0.text, 'Loading…', 'wait-line (#pace-preview t0): reads Loading…');
            await subPage.waitForTimeout(700);
            const p1 = await measureWaitEl(subPage, '#pace-preview');
            eq(p1.waitOpacity, 1, 'wait-line (#pace-preview t700): opacity 1 after 700ms');
            eq(p1.textLeft, p0.textLeft, `wait-line (#pace-preview t700): words x unchanged (${p0.textLeft} -> ${p1.textLeft})`);
            await subPage.waitForFunction(() => !document.querySelector('#pace-preview .ls-wait'), null, { timeout: 3000 });
            await subPage.locator('#pace-close-btn').click();

            // #activity-status while loading…
            await subPage.locator('#nav .nv[data-s="activity"]').click();
            await subPage.waitForSelector('#s-activity:not(.hidden)', { timeout: 2000 });
            const a0 = await measureWaitEl(subPage, '#activity-status');
            eq(a0.hasWait, true, 'wait-line (#activity-status t0): .ls-wait present');
            eq(a0.waitW, 28, 'wait-line (#activity-status t0): 28px slot');
            check(a0.waitOpacity < 0.05, `wait-line (#activity-status t0): opacity 0 initially (got ${a0.waitOpacity})`);
            eq(a0.text, 'loading…', 'wait-line (#activity-status t0): reads loading…');
            await subPage.waitForTimeout(700);
            const a1 = await measureWaitEl(subPage, '#activity-status');
            eq(a1.waitOpacity, 1, 'wait-line (#activity-status t700): opacity 1 after 700ms');
            eq(a1.textLeft, a0.textLeft, `wait-line (#activity-status t700): words x unchanged (${a0.textLeft} -> ${a1.textLeft})`);
            await subPage.waitForFunction(() => !document.querySelector('#activity-status .ls-wait'), null, { timeout: 3000 });
          } finally {
            await subCtx.close();
          }
        }
        {
          // #track-sub while loading… on Start step initial load.
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-track-sub',
            scenarioName: 'ready-to-start',
            delays: { '/api/plan/detail': 1050 },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #track-sub', { state: 'visible', timeout: 5000 });
            const t0 = await measureWaitEl(subPage, '#track-sub');
            eq(t0.hasWait, true, 'wait-line (#track-sub t0): .ls-wait present');
            eq(t0.waitW, 28, 'wait-line (#track-sub t0): 28px slot');
            check(t0.waitOpacity < 0.05, `wait-line (#track-sub t0): opacity 0 initially (got ${t0.waitOpacity})`);
            eq(t0.text, 'loading…', 'wait-line (#track-sub t0): reads loading…');
            await subPage.waitForTimeout(700);
            const t1 = await measureWaitEl(subPage, '#track-sub');
            eq(t1.waitOpacity, 1, 'wait-line (#track-sub t700): opacity 1 after 700ms');
            eq(t1.textLeft, t0.textLeft, `wait-line (#track-sub t700): words x unchanged (${t0.textLeft} -> ${t1.textLeft})`);
            await subPage.waitForFunction(() => !document.querySelector('#track-sub .ls-wait'), null, { timeout: 3000 });
          } finally {
            await subCtx.close();
          }
        }
        {
          // #phone-coins-sub at 390px phone width while loading…
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-phone-coins',
            scenarioName: 'wallets-only',
            viewport: { width: 390, height: 844 },
            delays: { '/api/wallets/old/utxos': 1050 },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #phone-coins-sub', { state: 'visible', timeout: 5000 });
            const ph0 = await measureWaitEl(subPage, '#phone-coins-sub');
            eq(ph0.hasWait, true, 'wait-line (#phone-coins-sub t0): .ls-wait present');
            eq(ph0.waitW, 28, 'wait-line (#phone-coins-sub t0): 28px slot');
            check(ph0.waitOpacity < 0.05, `wait-line (#phone-coins-sub t0): opacity 0 initially (got ${ph0.waitOpacity})`);
            eq(ph0.text, 'loading…', 'wait-line (#phone-coins-sub t0): reads loading…');
            await subPage.waitForTimeout(700);
            const ph1 = await measureWaitEl(subPage, '#phone-coins-sub');
            eq(ph1.waitOpacity, 1, 'wait-line (#phone-coins-sub t700): opacity 1 after 700ms');
            eq(ph1.textLeft, ph0.textLeft, `wait-line (#phone-coins-sub t700): words x unchanged (${ph0.textLeft} -> ${ph1.textLeft})`);
            await subPage.waitForFunction(() => !document.querySelector('#phone-coins-sub .ls-wait'), null, { timeout: 3000 });
          } finally {
            await subCtx.close();
          }
        }

        // 5. Fast wait (< 400ms): line stays hidden (opacity 0) and leaves before appearing.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-fast',
            scenarioName: 'empty-vault',
            delays: { '/api/wallets': 180 },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #old-status-pill', { state: 'visible', timeout: 3000 });
            const maxOp = await subPage.evaluate(() => new Promise(resolve => {
              let peak = 0;
              const tick = () => {
                const w = document.querySelector('#old-status-pill .ls-wait');
                if (!w) { resolve(peak); return; }
                const op = parseFloat(getComputedStyle(w).opacity) || 0;
                if (op > peak) peak = op;
                requestAnimationFrame(tick);
              };
              tick();
            }));
            check(maxOp < 0.05, `wait-line (fast <400ms): opacity stayed 0 before answer arrived (peak=${maxOp})`);
          } finally {
            await subCtx.close();
          }
        }

        // 6. Wait line in detect checking sentence (#conn-detect .nd-say) and working buttons through busy() (Save explorer):
        // holds .ls-wait (28px, opacity 0->1), words do not shift, line leaves when work ends.
        {
          let delayDetect = false, delayExplorer = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-buttons',
            scenarioName: 'running-mixed',
            delays: {
              '/api/chain/detect': () => (delayDetect ? 1050 : 0),
              '/api/settings/explorer': () => (delayExplorer ? 1050 : 0),
            },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 5000 });
            await subPage.locator('#nav .nv[data-s="connection"]').click();
            await subPage.waitForSelector('#s-connection:not(.hidden) #conn-detect-btn', { state: 'visible', timeout: 3000 });

            // 6a. Detect readout checking sentence: .ls-wait in #conn-detect .nd-say, trigger gone while busy.
            delayDetect = true;
            await subPage.locator('#conn-detect-btn').click();
            await subPage.waitForSelector('#conn-detect[data-state="busy"]', { timeout: 1000 });
            eq(await subPage.locator('#conn-detect-btn').count(), 0, 'wait-line (#conn-detect busy): trigger gone while checking');
            const d0 = await measureWaitEl(subPage, '#conn-detect .nd-say');
            eq(d0.hasWait, true, 'wait-line (#conn-detect .nd-say t0): .ls-wait present while checking');
            eq(d0.waitW, 28, 'wait-line (#conn-detect .nd-say t0): 28px slot');
            check(d0.waitOpacity < 0.05, `wait-line (#conn-detect .nd-say t0): opacity 0 initially (got ${d0.waitOpacity})`);
            eq(d0.text, 'Checking this machine and umbrel.local…', 'wait-line (#conn-detect .nd-say t0): checking sentence exact');
            await subPage.waitForTimeout(700);
            const d1 = await measureWaitEl(subPage, '#conn-detect .nd-say');
            eq(d1.waitOpacity, 1, 'wait-line (#conn-detect .nd-say t700): opacity 1 after 700ms');
            eq(d1.textLeft, d0.textLeft, `wait-line (#conn-detect .nd-say t700): words x unchanged (${d0.textLeft} -> ${d1.textLeft})`);
            await subPage.waitForSelector('#conn-detect[data-state="done"]', { timeout: 3000 });
            const dDone = await measureWaitEl(subPage, '#conn-detect .nd-say');
            eq(dDone.hasWait, false, 'wait-line (#conn-detect .nd-say done): .ls-wait gone when check finishes');
            eq(await subPage.locator('#conn-detect-again').isVisible(), true, 'wait-line (#conn-detect done): Check again shown after check');

            // 6b. Check again re-enters busy with wait line in #conn-detect .nd-say.
            await subPage.locator('#conn-detect-again').click();
            await subPage.waitForSelector('#conn-detect[data-state="busy"]', { timeout: 1000 });
            const dAgain = await measureWaitEl(subPage, '#conn-detect .nd-say');
            eq(dAgain.hasWait, true, 'wait-line (#conn-detect-again): .ls-wait present in checking sentence');
            await subPage.waitForSelector('#conn-detect[data-state="done"]', { timeout: 3000 });

            // 6c. Settings Explorer row: Clear button does not shift while Save explorer works.
            await subPage.locator('#nav .nv[data-s="settings"]').click();
            await subPage.waitForSelector('#s-settings:not(.hidden) #explorer-base', { state: 'visible', timeout: 3000 });
            const settingsRowBefore = await subPage.evaluate(() => {
              const saveBtn = document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this)"]');
              const clearBtn = document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this,true)"]');
              return {
                saveH: Math.round(saveBtn.getBoundingClientRect().height),
                clearLeft: Math.round(clearBtn.getBoundingClientRect().left),
              };
            });
            delayExplorer = true;
            await subPage.locator('#s-settings button[onclick*="saveExplorerSetting(this)"]').click();
            await subPage.waitForFunction(() => document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this)"]')?.getAttribute('aria-busy') === 'true', null, { timeout: 1000 });
            const settingsRowDuring = await subPage.evaluate(() => {
              const saveBtn = document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this)"]');
              const clearBtn = document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this,true)"]');
              return {
                hasWait: !!saveBtn.querySelector(':scope > .ls-wait'),
                text: saveBtn.textContent.trim(),
                saveH: Math.round(saveBtn.getBoundingClientRect().height),
                clearLeft: Math.round(clearBtn.getBoundingClientRect().left),
              };
            });
            eq(settingsRowDuring.hasWait, true, 'wait-line (Save explorer): .ls-wait present while busy');
            eq(settingsRowDuring.text, 'Save explorer', 'wait-line (Save explorer): label intact');
            check(Math.abs(settingsRowDuring.clearLeft - settingsRowBefore.clearLeft) <= 1,
              `wait-line (Settings Explorer row): Clear must not shift (${settingsRowBefore.clearLeft} -> ${settingsRowDuring.clearLeft})`);
            eq(settingsRowDuring.saveH, settingsRowBefore.saveH, 'wait-line (Save explorer): height stays single-line while busy');
            await subPage.waitForFunction(() => !document.querySelector('#s-settings button[onclick*="saveExplorerSetting(this)"]')?.hasAttribute('aria-busy'), null, { timeout: 3000 });
          } finally {
            await subCtx.close();
          }
        }

        // 6d. Pre-Flight Start Route card button row: Manage connection does not shift while Test again works.
        {
          let delayRoute = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-pf-row',
            scenarioName: 'ready-to-start',
            delays: { '/api/chain/status': () => (delayRoute ? 900 : 0) },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #pf-route-test', { state: 'visible', timeout: 5000 });
            const before = await subPage.evaluate(() => ({
              manageLeft: Math.round(document.getElementById('pf-route-manage').getBoundingClientRect().left),
              testH: Math.round(document.getElementById('pf-route-test').getBoundingClientRect().height),
            }));
            delayRoute = true;
            await subPage.locator('#pf-route-test').click();
            await subPage.waitForFunction(() => document.getElementById('pf-route-test')?.getAttribute('aria-busy') === 'true', null, { timeout: 1000 });
            const during = await subPage.evaluate(() => ({
              hasWait: !!document.querySelector('#pf-route-test > .ls-wait'),
              text: document.getElementById('pf-route-test').textContent.trim(),
              manageLeft: Math.round(document.getElementById('pf-route-manage').getBoundingClientRect().left),
              testH: Math.round(document.getElementById('pf-route-test').getBoundingClientRect().height),
            }));
            eq(during.hasWait, true, 'wait-line (#pf-route-test): .ls-wait present while busy');
            eq(during.text, 'Test again', 'wait-line (#pf-route-test): label intact (no " …")');
            check(Math.abs(during.manageLeft - before.manageLeft) <= 1,
              `wait-line (.pf-foot-actions): Manage connection must not shift (${before.manageLeft} -> ${during.manageLeft})`);
            eq(during.testH, before.testH, 'wait-line (#pf-route-test): height stays single-line while busy');
            await subPage.waitForFunction(() => !document.getElementById('pf-route-test')?.hasAttribute('aria-busy'), null, { timeout: 3000 });
          } finally {
            await subCtx.close();
          }
        }

        // 7. Never list: with waits in progress (connection test, activity loading, busy button, toast, table rows, dialog open),
        // zero .ls-wait inside #sidebar-health, #toasts, any table row (tr), or #modal-root.
        {
          let delayConn = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-never-list',
            scenarioName: 'running-mixed',
            delays: {
              '/api/chain/status': () => (delayConn ? 1500 : 0),
              '/api/events': 1500,
              '/api/chain/detect': 1500,
            },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 5000 });
            // Trigger waits: Activity loading + Connection test + Detect my node + open Lock dialog.
            await subPage.locator('#nav .nv[data-s="activity"]').click();
            await subPage.waitForSelector('#activity-status .ls-wait', { timeout: 2000 });
            await subPage.locator('#nav .nv[data-s="connection"]').click();
            await subPage.waitForSelector('#connect-retest:not(.hidden)', { state: 'visible', timeout: 3000 });
            delayConn = true;
            await subPage.locator('#connect-retest').click();
            await subPage.locator('#conn-detect-btn').click();
            await subPage.locator('#lock-btn').click();
            await subPage.waitForSelector('#modal-root', { state: 'visible', timeout: 3000 });
            const forbidden = await subPage.evaluate(() => ({
              activeWaits: document.querySelectorAll('.ls-wait').length,
              health: document.querySelectorAll('#sidebar-health .ls-wait, #connection-health .ls-wait').length,
              toasts: document.querySelectorAll('#toasts .ls-wait').length,
              tableRows: document.querySelectorAll('tr .ls-wait').length,
              modal: document.querySelectorAll('#modal-root .ls-wait').length,
            }));
            check(forbidden.activeWaits >= 2, `wait-line (never-list): waits are active (${forbidden.activeWaits})`);
            eq(forbidden.health, 0, 'wait-line (never-list): zero .ls-wait in sidebar Health footer');
            eq(forbidden.toasts, 0, 'wait-line (never-list): zero .ls-wait in toasts');
            eq(forbidden.tableRows, 0, 'wait-line (never-list): zero .ls-wait in table rows');
            eq(forbidden.modal, 0, 'wait-line (never-list): zero .ls-wait in confirmation dialogs');
          } finally {
            await subCtx.close();
          }
        }

        // 8. Welcome: pressing Open vault with a slow answer shows .ls-wait in the button;
        // Welcome's mark has zero running animations; line leaves when unlock finishes or fails.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'wait-welcome',
            scenarioName: 'running-mixed',
            delays: { '/api/vault/open': 1050 },
          });
          try {
            await subPage.locator('.vault-item').first().click();
            await subPage.locator('#open-pass').fill('welcome-wait-pass-123!');
            await subPage.locator('#open-vault-btn').click();
            await subPage.waitForFunction(() => document.getElementById('open-vault-btn')?.getAttribute('aria-busy') === 'true', null, { timeout: 1000 });
            const w0 = await measureWaitEl(subPage, '#open-vault-btn');
            const mark0 = await subPage.evaluate(() => {
              const svg = document.querySelector('#welcome .brand-mark-svg');
              return {
                running: svg.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length,
                hasUnlock: svg.classList.contains('ls-unlock-focus'),
              };
            });
            eq(w0.hasWait, true, 'wait-line (Welcome Open vault t0): .ls-wait present in button');
            eq(w0.waitW, 28, 'wait-line (Welcome Open vault t0): 28px slot');
            check(w0.waitOpacity < 0.05, `wait-line (Welcome Open vault t0): opacity 0 initially (got ${w0.waitOpacity})`);
            eq(w0.text, 'Open vault', 'wait-line (Welcome Open vault t0): label stays "Open vault"');
            eq(mark0.running, 0, 'wait-line (Welcome): Welcome mark has zero running animations');
            eq(mark0.hasUnlock, false, 'wait-line (Welcome): Welcome mark never gets ls-unlock-focus');
            await subPage.waitForTimeout(700);
            const w1 = await measureWaitEl(subPage, '#open-vault-btn');
            eq(w1.waitOpacity, 1, 'wait-line (Welcome Open vault t700): opacity 1 after 700ms');
            eq(w1.textLeft, w0.textLeft, `wait-line (Welcome Open vault t700): label x unchanged (${w0.textLeft} -> ${w1.textLeft})`);
            await subPage.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 3000 });
            const wDone = await measureWaitEl(subPage, '#open-vault-btn');
            eq(wDone.hasWait, false, 'wait-line (Welcome Open vault done): .ls-wait gone after open');
          } finally {
            await subCtx.close();
          }
        }

        // 9. first-box-run 17: the wave covers the whole 28-unit box, cap to spare, at every point of
        // its loop, and neither end of the path is ever inside the box. Last on its page: it stops the clock.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'wait-line-cover',
            scenarioName: 'running-mixed',
            delays: { '/api/vault/open': 4000 },
          });
          try {
            await subPage.locator('.vault-item').first().click();
            await subPage.locator('#open-pass').fill('wave-cover-pass-123!');
            await subPage.locator('#open-vault-btn').click();
            await subPage.waitForSelector('#open-vault-btn[aria-busy="true"] > .ls-wait', { timeout: 1000 });
            const ends = await subPage.evaluate(measureWaitLine, { sel: '#open-vault-btn > .ls-wait', times: [0, 750, 1499.99] });
            eq(ends.viewBox, '0 0 28 10', 'wait line (button): the box is 28 by 10 units');
            eq(ends.w, 28, 'wait line (button): the slot is 28px wide');
            eq(ends.h, 10, 'wait line (button): the slot is 10px tall');
            eq(ends.strokeWidth, '1.5px', 'wait line (button): the stroke is 1.5px');
            eq(ends.cap, 'round', 'wait line (button): the line cap is round');
            eq(ends.hasLoop, true, 'wait line (button): the ls-wait loop is on the group');
            eq(ends.duration, 1500, 'wait line (button): one loop takes 1.5 s');
            eq(ends.samples.length, 3, 'wait line (button): start, midpoint and end were read');
            eq(ends.samples[0].slide, -14, 'wait line (button): the loop starts one wavelength left');
            eq(ends.samples[1].slide, -7, 'wait line (button): the midpoint is half a wavelength left');
            check(Math.abs(ends.samples[2].slide) <= 0.01, `wait line (button): the loop ends at rest (slide ${ends.samples[2].slide})`);
            for (const [name, m] of [['start', ends.samples[0]], ['midpoint', ends.samples[1]], ['end', ends.samples[2]]]) {
              check(m.left <= -0.75, `wait line (button, ${name}): the wave's left edge is left of the box with the cap to spare (${m.left}, need <= -0.75)`);
              check(m.right >= 28.75, `wait line (button, ${name}): the wave's right edge is right of the box with the cap to spare (${m.right}, need >= 28.75)`);
            }
            const cycle = await subPage.evaluate(measureWaitLine, { sel: '#open-vault-btn > .ls-wait', times: [0, 150, 300, 450, 600, 750, 900, 1050, 1200, 1350] });
            eq(cycle.samples.length, 10, 'wait line (button): ten points across one loop were read');
            for (const m of cycle.samples) {
              check(m.endA <= -0.75, `wait line (button, ${m.t}ms): the path's left end and its cap are outside the box (${m.endA}, need <= -0.75)`);
              check(m.endB >= 28.75, `wait line (button, ${m.t}ms): the path's right end and its cap are outside the box (${m.endB}, need >= 28.75)`);
            }
          } finally {
            await subCtx.close();
          }
        }

        // 10 and 11. first-box-run 17: a poll during a wait does not restart the mark. Coming back to
        // the tab polls at once (as the 15 s timer does); after two polls the mark is the same element
        // with the same looping Animation, and its clock only went forward.
        const pollTwice = async subPage => {
          for (let i = 0; i < 2; i++) {
            const polled = subPage.waitForResponse(r => new URL(r.url()).pathname === '/api/engine/status', { timeout: 5000 });
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await polled;
            await subPage.waitForTimeout(150);
          }
        };
        const assertWaitKept = async (subPage, markSel, label, redraw) => {
          await subPage.waitForFunction(sel => {
            const g = document.querySelector(sel + ' .ls-wait-d');
            const a = g && g.getAnimations().find(x => x.animationName === 'ls-wait');
            return !!a && Number(a.currentTime) >= 100;
          }, markSel, { timeout: 3000 });
          const before = await subPage.evaluate(holdLoops, { rootSel: markSel });
          eq(before.found, true, `wait-kept (${label}): the mark is on screen while waiting`);
          same(before.names, ['ls-wait'], `wait-kept (${label}): one looping animation, ls-wait`);
          await redraw(subPage);
          const after = await subPage.evaluate(readHeldLoops, { rootSel: markSel });
          eq(after.sameElement, true, `wait-kept (${label}): the mark is the same element afterwards`);
          check(after.checks.length === 1 && after.checks.every(c => c.sameObj && c.running && c.monotonic),
            `wait-kept (${label}): the loop keeps its Animation object and its time only grows (${JSON.stringify(after.checks)})`);
        };
        {
          let holdSync = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-kept-plan-sync',
            scenarioName: 'wallets-only',
            delays: { '/api/wallets/old/sync': () => (holdSync ? 6000 : 0) },
            mutateFx: f => { const coins = f.routes['/api/wallets/old/utxos']; f.routes['/api/wallets/old/sync'] = { utxos: coins.length, total_sats: coins.reduce((n, c) => n + c.amount_sats, 0) }; },
          });
          try {
            await unlock();
            await subPage.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
            await subPage.waitForSelector('#wz-step-2:not(.hidden) #coins-sync', { state: 'visible', timeout: 5000 });
            holdSync = true;
            await subPage.locator('#coins-sync').click();
            await subPage.waitForSelector('#coins-sync[aria-busy="true"] > .ls-wait', { timeout: 1000 });
            await assertWaitKept(subPage, '#coins-sync > .ls-wait', 'Plan step, held sync', pollTwice);
            eq(await subPage.locator('#coins-sync').getAttribute('aria-busy'), 'true', 'wait-kept (Plan step, held sync): the sync is still held after the polls');
          } finally {
            await subCtx.close();
          }
        }
        {
          let holdTest = false;
          const savingRow = '#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"]';
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-kept-detect-saving',
            scenarioName: 'running-mixed',
            scenarioOpts: { detectCandidates: [
              { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs 0.10.5' },
              { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' },
            ] },
            delays: { '/api/chain/status': url => (holdTest && url.searchParams.get('pool') === 'true' ? 6000 : 0) },
          });
          try {
            await unlock();
            await subPage.locator('#nav button.nv[data-s="connection"]').click();
            await subPage.waitForSelector('#s-connection:not(.hidden) #conn-detect-btn', { state: 'visible', timeout: 5000 });
            await subPage.locator('#conn-detect-btn').click();
            await subPage.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
            await subPage.waitForSelector(`${savingRow} [data-detect-apply="electrum"]`, { timeout: 5000 });
            holdTest = true;
            await subPage.locator(`${savingRow} [data-detect-apply="electrum"]`).click();
            await subPage.waitForSelector(`${savingRow} .nd-tag.wait > .ls-wait`, { timeout: 5000 });
            await assertWaitKept(subPage, `${savingRow} .nd-tag.wait > .ls-wait`, 'detect readout, saving', pollTwice);
            eq((await subPage.locator(`${savingRow} .nd-tag`).textContent()).trim(), 'saving and testing', 'wait-kept (detect readout, saving): the row is still saving after the polls');
          } finally {
            await subCtx.close();
          }
        }
        // 12. The Change pace card says "Drawing the schedule…" again on every move of the slider:
        // the words are rewritten, the mark in front of them is kept.
        {
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-kept-pace-slider',
            scenarioName: 'running-mixed',
            delays: { '/api/plan/pace': url => (url.searchParams.has('dial') ? 6000 : 0) },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-dash:not(.hidden) #dash-pace-btn', { state: 'visible', timeout: 5000 });
            await subPage.locator('#dash-pace-btn').click();
            await subPage.waitForSelector('#pace-card:not(.hidden)', { timeout: 2000 });
            await subPage.waitForFunction(() => !document.querySelector('#pace-preview .ls-wait') && document.getElementById('pace-v').textContent.trim() !== '—', null, { timeout: 3000 });
            const current = +(await subPage.locator('#pace-dial').inputValue());
            const moves = [1, 2, 3, 4].filter(v => v !== current).slice(0, 3).map(String);
            await subPage.locator('#pace-dial').fill(moves[0]);
            await subPage.waitForSelector('#pace-preview > .ls-wait', { timeout: 1000 });
            await assertWaitKept(subPage, '#pace-preview > .ls-wait', 'Change pace, slider moved', async p => {
              for (const v of moves.slice(1)) { await p.locator('#pace-dial').fill(v); await p.waitForTimeout(150); }
            });
            eq((await subPage.locator('#pace-preview').textContent()).trim(), 'Drawing the schedule…', 'wait-kept (Change pace, slider moved): the card still waits for the schedule');
            eq(await subPage.locator('#pace-preview .ls-wait').count(), 1, 'wait-kept (Change pace, slider moved): one mark, not one per move');
          } finally {
            await subCtx.close();
          }
        }
        // 13. Start step before the start: each poll redraws the Route card. While "Test again" is
        // held, the button's mark and the "checking…" mark beside the heading both stay.
        {
          let holdRoute = false;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'wait-kept-start-route',
            scenarioName: 'ready-to-start',
            delays: { '/api/chain/status': url => (holdRoute && url.searchParams.get('probe') !== 'false' ? 6000 : 0) },
          });
          try {
            await unlock();
            await subPage.waitForSelector('#s-wizard:not(.hidden) #pf-route-test', { state: 'visible', timeout: 5000 });
            await subPage.waitForFunction(() => !document.querySelector('#pf-route-st .ls-wait'), null, { timeout: 5000 });
            holdRoute = true;
            await subPage.locator('#pf-route-test').click();
            await subPage.waitForSelector('#pf-route-test[aria-busy="true"] > .ls-wait', { timeout: 1000 });
            await subPage.waitForSelector('#pf-route-st > .ls-wait', { timeout: 1000 });
            await assertWaitKept(subPage, '#pf-route-st > .ls-wait', 'Start step, route status', pollTwice);
            eq((await subPage.locator('#pf-route-st').textContent()).trim(), 'checking…', 'wait-kept (Start step, route status): still reads checking… after the polls');
            await assertWaitKept(subPage, '#pf-route-test > .ls-wait', 'Start step, Test again', pollTwice);
            eq(await subPage.locator('#pf-route-test').getAttribute('aria-busy'), 'true', 'wait-kept (Start step, Test again): the test is still held after the polls');
          } finally {
            await subCtx.close();
          }
        }
      }
      if (job.checkEmptyStates && screen === 'overview') {
        // Living mark Ticket 06: At anchor on empty timeline ("No plan yet." only) and Open water in empty activity log.
        // (Reduced-motion stills live in running-mixed+reduced-motion.)

        // 1. At anchor: vault with no plan on timeline (desktop 1440px), 4 dots reach opacity 1 by 2.5s,
        // poll via visibilitychange preserves the same scene without restarting dots, and leaving/returning mounts fresh.
        {
          let journeyCalls = 0;
          const { subCtx, subPage } = await openSubPage({
            label: 'anchor-desktop',
            scenarioName: 'empty-vault',
            autoUnlock: true,
            mutateFx: f => {
              const orig = f.routes['/api/plan/journey'];
              f.routes['/api/plan/journey'] = () => { journeyCalls++; return orig; };
            },
          });
          try {
            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty:not(.hidden)', { timeout: 3000 });
            const initial = await subPage.evaluate(() => {
              const card = document.getElementById('viz-empty');
              const scenes = card.querySelectorAll('svg.ls-scene.is-anchored');
              const scene = scenes[0] || null;
              const h2 = card.querySelector('h2');
              const p = card.querySelector('p');
              const btn = card.querySelector('button');
              const dots = scene ? [...scene.querySelectorAll('.ls-dot')] : [];
              const sr = scene ? scene.getBoundingClientRect() : null;
              const br = btn ? btn.getBoundingClientRect() : null;
              const hr = h2 ? h2.getBoundingClientRect() : null;
              window.__anchorScene = scene;
              return {
                heading: h2 ? h2.textContent.trim() : null,
                sentence: p ? p.textContent.trim() : null,
                button: btn ? btn.textContent.trim() : null,
                sceneCount: scenes.length,
                ariaHidden: scene ? scene.getAttribute('aria-hidden') : null,
                dotCount: dots.length,
                dot4EarlyOpacity: dots[3] ? parseFloat(getComputedStyle(dots[3]).opacity) : null,
                sceneH: sr ? Math.round(sr.height) : 0,
                sceneLeft: sr ? Math.round(sr.left) : 0,
                btnRight: br ? Math.round(br.right) : 0,
                headingLeft: hr ? Math.round(hr.left) : 0,
                scrollW: document.documentElement.scrollWidth,
                innerW: window.innerWidth,
              };
            });
            eq(initial.heading, 'No plan yet.', 'at-anchor: heading text unchanged');
            eq(initial.sentence, 'Create a plan to see its schedule, every send, and where each coin is.', 'at-anchor: sentence unchanged');
            eq(initial.button, 'Create a plan →', 'at-anchor: button label unchanged');
            eq(initial.sceneCount, 1, 'at-anchor: exactly one .ls-scene.is-anchored in empty card');
            eq(initial.ariaHidden, 'true', 'at-anchor: scene has aria-hidden="true"');
            eq(initial.dotCount, 4, 'at-anchor: four .ls-dot circles present');
            check(initial.dot4EarlyOpacity < 0.05, `at-anchor: 4th dot starts hidden before 1.9s (got ${initial.dot4EarlyOpacity})`);
            eq(initial.sceneH, 280, 'at-anchor (desktop): scene is 280px tall');
            check(initial.sceneLeft >= initial.btnRight - 2 && initial.sceneLeft > initial.headingLeft, `at-anchor (desktop): scene sits on the right of text/button (sceneLeft=${initial.sceneLeft}, btnRight=${initial.btnRight})`);
            check(initial.scrollW <= initial.innerW, `at-anchor (desktop): no horizontal scroll (${initial.scrollW} <= ${initial.innerW})`);

            // After 2.5 s all four dots have opacity 1.
            await subPage.waitForTimeout(2500);
            const after2500 = await subPage.evaluate(() => {
              const dots = [...document.querySelectorAll('#viz-empty .ls-scene .ls-dot')];
              return dots.map(d => parseFloat(getComputedStyle(d).opacity));
            });
            same(after2500, [1, 1, 1, 1], 'at-anchor: after 2.5s all four dots have opacity 1');

            // Second poll (visibilitychange): same scene element, dots do not appear again.
            const callsBeforePoll = journeyCalls;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            const pollDeadline = Date.now() + 3000;
            while (journeyCalls <= callsBeforePoll && Date.now() < pollDeadline) await subPage.waitForTimeout(50);
            check(journeyCalls > callsBeforePoll, `at-anchor (poll): visibilitychange triggered a second /api/plan/journey poll (${callsBeforePoll} -> ${journeyCalls})`);
            await subPage.waitForTimeout(150);
            const afterPoll = await subPage.evaluate(() => {
              const scene = document.querySelector('#viz-empty .ls-scene.is-anchored');
              const dots = scene ? [...scene.querySelectorAll('.ls-dot')] : [];
              return {
                sameEl: scene === window.__anchorScene,
                dotOpacities: dots.map(d => parseFloat(getComputedStyle(d).opacity)),
                runningDotAnims: dots.reduce((n, d) => n + d.getAnimations().filter(a => a.playState === 'running').length, 0),
              };
            });
            eq(afterPoll.sameEl, true, 'at-anchor (poll): scene is the exact same DOM element after poll');
            same(afterPoll.dotOpacities, [1, 1, 1, 1], 'at-anchor (poll): all four dots stay at opacity 1');
            eq(afterPoll.runningDotAnims, 0, 'at-anchor (poll): dots did not restart on poll');

            // Leave timeline and come back: scene removed while away, dots appear once more on return.
            await subPage.locator('#nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            const awayScenes = await subPage.evaluate(() => document.querySelectorAll('#s-viz .ls-scene').length);
            eq(awayScenes, 0, 'at-anchor (away): leaving timeline removes the scene from #s-viz');

            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty .ls-scene.is-anchored', { timeout: 3000 });
            const returned = await subPage.evaluate(() => {
              const scene = document.querySelector('#viz-empty .ls-scene.is-anchored');
              const dot4 = scene ? scene.querySelector('.ls-dot4') : null;
              return {
                isFreshEl: !!scene && scene !== window.__anchorScene,
                dot4EarlyOpacity: dot4 ? parseFloat(getComputedStyle(dot4).opacity) : null,
              };
            });
            eq(returned.isFreshEl, true, 'at-anchor (return): returning to timeline mounts a fresh scene');
            check(returned.dot4EarlyOpacity < 0.05, `at-anchor (return): dots appear once more on return (dot4=${returned.dot4EarlyOpacity})`);
            await subPage.waitForTimeout(2500);
            const returnOpacities = await subPage.evaluate(() => [...document.querySelectorAll('#viz-empty .ls-scene .ls-dot')].map(d => parseFloat(getComputedStyle(d).opacity)));
            same(returnOpacities, [1, 1, 1, 1], 'at-anchor (return): after 2.5s all four dots reach opacity 1 again');
          } finally {
            await subCtx.close();
          }
        }

        // 2. At anchor at 390px: scene drops below the button and the page does not scroll sideways.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'anchor-phone-390',
            scenarioName: 'empty-vault',
            viewport: { width: 390, height: 844 },
            autoUnlock: true,
          });
          try {
            await subPage.locator('#tab-timeline').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty .ls-scene.is-anchored', { timeout: 3000 });
            const phone = await subPage.evaluate(() => {
              const btn = document.querySelector('#viz-empty button');
              const scene = document.querySelector('#viz-empty .ls-scene.is-anchored');
              const br = btn.getBoundingClientRect();
              const sr = scene.getBoundingClientRect();
              return {
                btnBottom: Math.round(br.bottom),
                sceneTop: Math.round(sr.top),
                sceneRight: Math.round(sr.right),
                scrollW: document.documentElement.scrollWidth,
                innerW: window.innerWidth,
              };
            });
            check(phone.sceneTop >= phone.btnBottom - 1, `at-anchor (390px): scene is below button (sceneTop=${phone.sceneTop}, btnBottom=${phone.btnBottom})`);
            check(phone.scrollW <= phone.innerW, `at-anchor (390px): page does not scroll sideways (${phone.scrollW} <= ${phone.innerW})`);
          } finally {
            await subCtx.close();
          }
        }

        // 3. M6 negative checks: schedule failing to load, "No planned transactions yet.", message change removing scene,
        // and a timeline with a plan holds no .ls-scene anywhere (shown or hidden).
        {
          // 3a. Schedule failing to load shows no scene.
          const { subCtx, subPage } = await openSubPage({
            label: 'anchor-load-fail',
            scenarioName: 'running-mixed',
            fail: '/api/plan/journey',
            autoUnlock: true,
          });
          try {
            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty:not(.hidden)', { timeout: 3000 });
            const failed = await subPage.evaluate(() => ({
              heading: document.querySelector('#viz-empty h2')?.textContent.trim(),
              scenes: document.querySelectorAll('#s-viz .ls-scene').length,
            }));
            eq(failed.heading, 'The schedule could not be loaded.', 'at-anchor (load failure): shows error heading');
            eq(failed.scenes, 0, 'at-anchor (load failure): shows no .ls-scene');
          } finally {
            await subCtx.close();
          }
        }
        {
          // 3b. "No planned transactions yet." shows no scene (M6), and message change from "No plan yet." removes the scene.
          let phase = 'no-plan';
          let calls = 0;
          const { subCtx, subPage } = await openSubPage({
            label: 'anchor-no-txs-and-transition',
            scenarioName: 'empty-vault',
            autoUnlock: true,
            mutateFx: f => {
              f.routes['/api/plan/journey'] = () => {
                calls++;
                if (phase === 'no-plan') return { status: 404, body: { error: 'no plan' } };
                if (phase === 'empty-txs') return { plan_status: 'draft', is_current: true, txs: [], sends: [], now_unix: NOW };
                return { status: 503, body: { error: 'backend unavailable' } };
              };
            },
          });
          try {
            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty .ls-scene.is-anchored', { timeout: 3000 });
            phase = 'empty-txs';
            const beforeEmptyTxs = calls;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            const deadline1 = Date.now() + 3000;
            while (calls <= beforeEmptyTxs && Date.now() < deadline1) await subPage.waitForTimeout(50);
            await subPage.waitForFunction(() => document.querySelector('#viz-empty h2')?.textContent.trim() === 'No planned transactions yet.', null, { timeout: 3000 });
            eq(await subPage.evaluate(() => document.querySelectorAll('#s-viz .ls-scene').length), 0, 'at-anchor (M6): "No planned transactions yet." removes and shows no .ls-scene');

            phase = 'error';
            const beforeErr = calls;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            const deadline2 = Date.now() + 3000;
            while (calls <= beforeErr && Date.now() < deadline2) await subPage.waitForTimeout(50);
            await subPage.waitForFunction(() => document.querySelector('#viz-empty h2')?.textContent.trim() === 'The schedule could not be loaded.', null, { timeout: 3000 });
            eq(await subPage.evaluate(() => document.querySelectorAll('#s-viz .ls-scene').length), 0, 'at-anchor (M6): "The schedule could not be loaded." shows no .ls-scene');
          } finally {
            await subCtx.close();
          }
        }
        {
          // 3c. A timeline that has a plan holds no .ls-scene anywhere, shown or hidden.
          const { subCtx, subPage } = await openSubPage({
            label: 'anchor-with-plan',
            scenarioName: 'running-mixed',
            autoUnlock: true,
          });
          try {
            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-body:not(.hidden)', { timeout: 3000 });
            const withPlan = await subPage.evaluate(() => ({
              emptyHidden: document.getElementById('viz-empty').classList.contains('hidden'),
              scenesAnywhere: document.querySelectorAll('#s-viz .ls-scene').length,
            }));
            eq(withPlan.emptyHidden, true, 'at-anchor (with plan): #viz-empty is hidden');
            eq(withPlan.scenesAnywhere, 0, 'at-anchor (with plan): zero .ls-scene anywhere on timeline, shown or hidden');
          } finally {
            await subCtx.close();
          }
        }

        // 4. Open water: empty log ("No events yet…") shows one .ls-sea with 30 tildes above the unchanged message,
        // aria-hidden="true", in the log's own font, and survives a poll (visibilitychange) without restarting.
        {
          let eventCalls = 0;
          const { subCtx, subPage } = await openSubPage({
            label: 'open-water-empty-log',
            scenarioName: 'empty-vault',
            autoUnlock: true,
            mutateFx: f => {
              f.routes['/api/events'] = () => {
                eventCalls++;
                return { events: [], total: 0, problems: 0, notes: 0, unplaced: [] };
              };
            },
          });
          try {
            await subPage.locator('#nav .nv[data-s="activity"]').click();
            await subPage.waitForSelector('#s-activity:not(.hidden) #activity-list .term-empty', { timeout: 3000 });
            const emptyLog = await subPage.evaluate(() => {
              const box = document.querySelector('#activity-list .term-empty');
              const seas = box.querySelectorAll('.ls-sea');
              const sea = seas[0] || null;
              const tildes = sea ? [...sea.querySelectorAll('i')] : [];
              const clone = box.cloneNode(true);
              clone.querySelectorAll('.ls-sea').forEach(n => n.remove());
              const msgText = clone.textContent.trim();
              const sr = sea ? sea.getBoundingClientRect() : null;
              // Measure the message text node(s) outside .ls-sea.
              const walk = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
              let msgTop = null;
              for (let n = walk.nextNode(); n; n = walk.nextNode()) {
                if (!n.nodeValue || !n.nodeValue.trim()) continue;
                if (sea && sea.contains(n)) continue;
                const r = document.createRange();
                r.selectNodeContents(n);
                const rect = r.getBoundingClientRect();
                if (rect.height > 0) { msgTop = Math.round(rect.top); break; }
              }
              window.__seaEl = sea;
              window.__seaAnims = sea ? sea.getAnimations({ subtree: true }) : [];
              return {
                seaCount: seas.length,
                ariaHidden: sea ? sea.getAttribute('aria-hidden') : null,
                tildeCount: tildes.length,
                allTildes: tildes.length === 30 && tildes.every(i => i.textContent === '~'),
                msgText,
                seaFont: sea ? getComputedStyle(sea).fontFamily : '',
                boxFont: getComputedStyle(box).fontFamily,
                seaBottom: sr ? Math.round(sr.bottom) : null,
                msgTop,
                runningAnims: window.__seaAnims.filter(a => a.playState === 'running').length,
              };
            });
            eq(emptyLog.seaCount, 1, 'open-water (empty log): exactly one .ls-sea in .term-empty');
            eq(emptyLog.ariaHidden, 'true', 'open-water (empty log): .ls-sea has aria-hidden="true"');
            eq(emptyLog.tildeCount, 30, 'open-water (empty log): 30 tilde elements');
            eq(emptyLog.allTildes, true, 'open-water (empty log): every child is a "~"');
            eq(emptyLog.msgText, 'No events yet — they appear here as you connect wallets and set up a migration.', 'open-water (empty log): message unchanged');
            eq(emptyLog.seaFont, emptyLog.boxFont, 'open-water (empty log): uses the log font');
            check(emptyLog.seaBottom != null && emptyLog.msgTop != null && emptyLog.seaBottom <= emptyLog.msgTop + 1, `open-water (empty log): .ls-sea sits above the message (seaBottom=${emptyLog.seaBottom}, msgTop=${emptyLog.msgTop})`);
            eq(emptyLog.runningAnims, 30, 'open-water (empty log): 30 tilde animations running');

            // Poll via visibilitychange: same .ls-sea node and animations do not restart.
            const callsBefore = eventCalls;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            const deadline = Date.now() + 3000;
            while (eventCalls <= callsBefore && Date.now() < deadline) await subPage.waitForTimeout(50);
            check(eventCalls > callsBefore, `open-water (poll): visibilitychange polled /api/events (${callsBefore} -> ${eventCalls})`);
            await subPage.waitForTimeout(100);
            const afterPoll = await subPage.evaluate(() => {
              const sea = document.querySelector('#activity-list .term-empty .ls-sea');
              const nowAnims = sea ? sea.getAnimations({ subtree: true }) : [];
              return {
                sameEl: sea === window.__seaEl,
                sameAnims: window.__seaAnims.length === 30 && window.__seaAnims.every(a => nowAnims.includes(a)),
              };
            });
            eq(afterPoll.sameEl, true, 'open-water (poll): .ls-sea is the exact same DOM element after poll');
            eq(afterPoll.sameAnims, true, 'open-water (poll): animations kept running without restarting');
          } finally {
            await subCtx.close();
          }
        }

        // 5. Open water (filter matches nothing) + M7 (running-clean on Activity):
        // .ls-sea with 30 tildes above unchanged message; marks carry is-underway and run zero loop animations while .ls-sea is on screen;
        // clearing filter resumes sidebar mark loop; poll keeps .ls-sea in place.
        {
          let eventCalls = 0;
          const { subCtx, subPage } = await openSubPage({
            label: 'open-water-filter-and-m7',
            scenarioName: 'running-clean',
            autoUnlock: true,
            mutateFx: f => {
              const orig = f.routes['/api/events'];
              f.routes['/api/events'] = url => { eventCalls++; return orig(url); };
            },
          });
          try {
            await subPage.locator('#nav .nv[data-s="activity"]').click();
            await subPage.waitForSelector('#s-activity:not(.hidden) #activity-list details.term-line', { timeout: 3000 });
            const inspectMarks = () => subPage.evaluate(() => {
              const checkMark = sel => {
                const svg = document.querySelector(sel);
                const loopNames = svg.getAnimations({ subtree: true })
                  .filter(a => a.playState === 'running' && (a.animationName === 'ls-m-heave' || a.animationName === 'ls-m-pitch'))
                  .map(a => a.animationName).sort();
                return { underway: svg.classList.contains('is-underway'), loopNames };
              };
              return {
                sidebar: checkMark('#app-brand .brand-mark-svg'),
                phone: checkMark('#phone-top .brand-mark-svg'),
              };
            });
            const beforeFilter = await inspectMarks();
            eq(beforeFilter.sidebar.underway, true, 'open-water (M7 before filter): sidebar mark carries is-underway');
            same(beforeFilter.sidebar.loopNames, ['ls-m-heave', 'ls-m-pitch'], 'open-water (M7 before filter): sidebar mark loop runs when log has lines');

            await subPage.locator('#ev-search').fill('no-such-event-matches-xyz');
            await subPage.waitForSelector('#activity-list .term-empty', { timeout: 3000 });
            const filtered = await subPage.evaluate(() => {
              const box = document.querySelector('#activity-list .term-empty');
              const seas = box.querySelectorAll('.ls-sea');
              const sea = seas[0] || null;
              const tildes = sea ? [...sea.querySelectorAll('i')] : [];
              const clone = box.cloneNode(true);
              clone.querySelectorAll('.ls-sea').forEach(n => n.remove());
              const sr = sea ? sea.getBoundingClientRect() : null;
              const walk = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
              let msgTop = null;
              for (let n = walk.nextNode(); n; n = walk.nextNode()) {
                if (!n.nodeValue || !n.nodeValue.trim()) continue;
                if (sea && sea.contains(n)) continue;
                const r = document.createRange();
                r.selectNodeContents(n);
                const rect = r.getBoundingClientRect();
                if (rect.height > 0) { msgTop = Math.round(rect.top); break; }
              }
              window.__filteredSeaEl = sea;
              return {
                seaCount: seas.length,
                ariaHidden: sea ? sea.getAttribute('aria-hidden') : null,
                tildeCount: tildes.length,
                msgText: clone.textContent.trim(),
                seaBottom: sr ? Math.round(sr.bottom) : null,
                msgTop,
                seaRunning: sea ? sea.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : 0,
              };
            });
            eq(filtered.seaCount, 1, 'open-water (filtered): exactly one .ls-sea in .term-empty');
            eq(filtered.ariaHidden, 'true', 'open-water (filtered): .ls-sea has aria-hidden="true"');
            eq(filtered.tildeCount, 30, 'open-water (filtered): 30 tildes');
            eq(filtered.msgText, 'Nothing matches the current filters — reset level, kind, or filter text to see the rest of the log.', 'open-water (filtered): message unchanged');
            check(filtered.seaBottom != null && filtered.msgTop != null && filtered.seaBottom <= filtered.msgTop + 1, `open-water (filtered): .ls-sea sits above the message (seaBottom=${filtered.seaBottom}, msgTop=${filtered.msgTop})`);
            eq(filtered.seaRunning, 30, 'open-water (filtered): open-water row is animating');

            const duringEmpty = await inspectMarks();
            eq(duringEmpty.sidebar.underway, true, 'open-water (M7): sidebar mark still carries is-underway');
            eq(duringEmpty.phone.underway, true, 'open-water (M7): phone mark still carries is-underway');
            eq(duringEmpty.sidebar.loopNames.length, 0, `open-water (M7): no loop animation runs on sidebar mark while .ls-sea is on screen (${duringEmpty.sidebar.loopNames.join(',')})`);
            eq(duringEmpty.phone.loopNames.length, 0, `open-water (M7): no loop animation runs on phone mark while .ls-sea is on screen (${duringEmpty.phone.loopNames.join(',')})`);

            // Poll keeps the filtered .ls-sea node in place.
            const callsBefore = eventCalls;
            await subPage.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            const deadline = Date.now() + 3000;
            while (eventCalls <= callsBefore && Date.now() < deadline) await subPage.waitForTimeout(50);
            await subPage.waitForTimeout(100);
            eq(await subPage.evaluate(() => document.querySelector('#activity-list .term-empty .ls-sea') === window.__filteredSeaEl), true, 'open-water (filtered poll): .ls-sea node stays in place across poll');

            // Clearing filter removes .ls-sea and resumes the sidebar mark's loop.
            await subPage.locator('#ev-search').fill('');
            await subPage.waitForSelector('#activity-list details.term-line', { timeout: 3000 });
            const afterClear = await inspectMarks();
            eq(afterClear.sidebar.underway, true, 'open-water (M7 after clear): sidebar mark carries is-underway');
            same(afterClear.sidebar.loopNames, ['ls-m-heave', 'ls-m-pitch'], 'open-water (M7 after clear): sidebar mark loop resumes once .ls-sea is gone');
          } finally {
            await subCtx.close();
          }
        }

        // 6. Open water at 390px: no horizontal scroll on empty activity log.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'open-water-phone-390',
            scenarioName: 'empty-vault',
            viewport: { width: 390, height: 844 },
            autoUnlock: true,
            mutateFx: f => {
              f.routes['/api/events'] = () => ({ events: [], total: 0, problems: 0, notes: 0, unplaced: [] });
            },
          });
          try {
            await subPage.locator('#tab-activity').click();
            await subPage.waitForSelector('#s-activity:not(.hidden) #activity-list .term-empty .ls-sea', { timeout: 3000 });
            const sw = await subPage.evaluate(() => ({ scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth }));
            check(sw.scrollW <= sw.innerW, `open-water (390px): no horizontal scroll (${sw.scrollW} <= ${sw.innerW})`);
          } finally {
            await subCtx.close();
          }
        }
      }
      if (job.checkLandfall && screen === 'overview') {
        // Living mark Ticket 08: Landfall on the verified completion card — once per verified migration,
        // then the held still. All assertions observe DOM, classes, boxes, running animations, storage,
        // and HTTP requests through real UI interactions; no page function is called.

        // 0. Never requests /api/settings/landfall at unlock when landing on a non-verified screen (running-mixed -> Overview).
        {
          const { subCtx, subPage, subFx } = await openSubPage({
            label: 'landfall-not-at-unlock',
            scenarioName: 'running-mixed',
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            eq(subFx.calls.landfallGets, 0, 'landfall (unlock on running plan): GET /api/settings/landfall must not be called at unlock');
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (unlock on running plan): POST /api/settings/landfall must not be called at unlock');
          } finally {
            await subCtx.close();
          }
        }

        // 1. completed-verified, nothing stored:
        //    - landing on verified completion card plays .is-landfall (220 px band, aria-hidden="true", running animations, unchanged title);
        //    - redrawing via clicking Start again during play keeps the exact same DOM node & running animations;
        //    - zero POST at 3 s;
        //    - after 7.6 s: .ls-w1 stroke is --confirmed (rgb(156, 218, 180)), exactly 1 POST with plan_id 4,
        //      scene swapped to .is-landed with 0 running animations;
        //    - leaving to Overview and returning keeps .is-landed, 0 animations, no second GET or POST;
        //    - localStorage and sessionStorage hold no new keys.
        {
          let statusCalls = 0;
          const { subCtx, subPage, subFx, storageBefore } = await openSubPage({
            label: 'landfall-verified-play',
            scenarioName: 'completed-verified',
            autoUnlock: true,
            mutateFx: f => {
              const orig = f.routes['/api/setup/status'];
              f.routes['/api/setup/status'] = (u, b) => { statusCalls++; return typeof orig === 'function' ? orig(u, b) : orig; };
            },
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landfall', { timeout: 5000 });
            const mountedAt = Date.now();

            const initial = await subPage.evaluate(() => {
              const band = document.getElementById('done-landfall');
              const scenes = document.querySelectorAll('#wz-done .ls-scene');
              const scene = scenes[0] || null;
              const anims = scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running') : [];
              window.__landfallScene = scene;
              window.__landfallAnims = anims;
              return {
                bandVis: !!band && !band.classList.contains('hidden'),
                bandH: band ? Math.round(band.getBoundingClientRect().height) : 0,
                sceneCount: scenes.length,
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                isLanded: !!scene && scene.classList.contains('is-landed'),
                ariaHidden: scene ? scene.getAttribute('aria-hidden') : null,
                runningCount: anims.length,
                title: document.getElementById('wz-done-title')?.textContent.trim() || '',
              };
            });
            eq(initial.bandVis, true, 'landfall (verified): band is visible');
            eq(initial.bandH, 220, 'landfall (verified): band is 220 px tall');
            eq(initial.sceneCount, 1, 'landfall (verified): exactly one .ls-scene in #wz-done');
            eq(initial.isLandfall, true, 'landfall (verified): scene carries .is-landfall');
            eq(initial.isLanded, false, 'landfall (verified): scene is not yet .is-landed');
            eq(initial.ariaHidden, 'true', 'landfall (verified): scene is aria-hidden="true"');
            check(initial.runningCount >= 7, `landfall (verified): landfall animations running (got ${initial.runningCount})`);
            eq(initial.title, 'Migration complete', 'landfall (verified): card heading text unchanged');
            eq(subFx.calls.landfallGets, 1, 'landfall (verified): GET /api/settings/landfall called once');

            // Redraw the card during the play by clicking the active Start nav button (re-runs refreshWiz8 without leaving step 4).
            const statusBefore = statusCalls;
            await subPage.locator('#nav .nv[data-s="wizard"][data-step="4"]').click();
            const redrawDeadline = Date.now() + 3000;
            while (statusCalls <= statusBefore && Date.now() < redrawDeadline) await subPage.waitForTimeout(40);
            check(statusCalls > statusBefore, `landfall (redraw): clicking Start nav re-ran refreshWiz8 (${statusBefore} -> ${statusCalls})`);
            await subPage.waitForTimeout(100);
            const afterRedraw = await subPage.evaluate(() => {
              const scenes = document.querySelectorAll('#wz-done .ls-scene');
              const scene = scenes[0] || null;
              const nowAnims = scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running') : [];
              const longAnims = window.__landfallAnims.filter(a => a.animationName !== 'ls-land-in');
              return {
                sceneCount: scenes.length,
                sameEl: scene === window.__landfallScene,
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                keptRunning: longAnims.length >= 6 && longAnims.every(a => nowAnims.includes(a)),
              };
            });
            eq(afterRedraw.sceneCount, 1, 'landfall (redraw): still exactly one .ls-scene');
            eq(afterRedraw.sameEl, true, 'landfall (redraw): scene is the exact same DOM element');
            eq(afterRedraw.isLandfall, true, 'landfall (redraw): scene still carries .is-landfall');
            eq(afterRedraw.keptRunning, true, 'landfall (redraw): running landfall animations kept running without restarting');
            eq(subFx.calls.landfallGets, 1, 'landfall (redraw): GET /api/settings/landfall not called a second time');

            // At 3 s: no POST yet.
            const waitTo3s = Math.max(0, 3000 - (Date.now() - mountedAt));
            if (waitTo3s > 0) await subPage.waitForTimeout(waitTo3s);
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (at 3s): no POST before animation ends');

            // After 7.6 s: first water line stroke is --confirmed, scene swapped to .is-landed, exactly 1 POST with plan_id 4.
            const waitToEnd = Math.max(0, 7600 - (Date.now() - mountedAt));
            if (waitToEnd > 0) await subPage.waitForTimeout(waitToEnd);
            await subPage.waitForSelector('#wz-done .ls-scene.is-landed', { timeout: 2000 });
            const atEnd = await subPage.evaluate(() => {
              const scene = document.querySelector('#wz-done .ls-scene');
              const w1 = scene ? scene.querySelector('.ls-w1') : null;
              return {
                sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
                isLanded: !!scene && scene.classList.contains('is-landed'),
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                w1Stroke: w1 ? getComputedStyle(w1).stroke : '',
                w1Opacity: w1 ? getComputedStyle(w1).opacity : '',
                runningCount: scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : -1,
              };
            });
            eq(atEnd.sceneCount, 1, 'landfall (after 7.6s): still one scene');
            eq(atEnd.isLanded, true, 'landfall (after 7.6s): scene swapped to .is-landed');
            eq(atEnd.isLandfall, false, 'landfall (after 7.6s): .is-landfall removed');
            eq(atEnd.w1Stroke, 'rgb(156, 218, 180)', 'landfall (after 7.6s): first water line stroke is --confirmed');
            eq(atEnd.w1Opacity, '1', 'landfall (after 7.6s): first water line opacity is 1');
            eq(atEnd.runningCount, 0, 'landfall (after 7.6s): zero running animations once landed');
            eq(subFx.calls.landfallPosts.length, 1, 'landfall (after 7.6s): exactly one POST made');
            same(subFx.calls.landfallPosts[0], { plan_id: 4 }, 'landfall (after 7.6s): POST carries scenario plan_id 4');

            // Go to another screen (Overview) and come back: still .is-landed, no animation, no second POST or GET.
            await subPage.locator('#nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            await subPage.locator('#nav .nv[data-s="wizard"][data-step="4"]').click();
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 3000 });
            await subPage.waitForTimeout(150);
            const afterReturn = await subPage.evaluate(() => {
              const scene = document.querySelector('#wz-done .ls-scene');
              return {
                sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
                isLanded: !!scene && scene.classList.contains('is-landed'),
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                runningCount: scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : -1,
              };
            });
            eq(afterReturn.sceneCount, 1, 'landfall (return): still one scene');
            eq(afterReturn.isLanded, true, 'landfall (return): still .is-landed');
            eq(afterReturn.isLandfall, false, 'landfall (return): does not replay .is-landfall');
            eq(afterReturn.runningCount, 0, 'landfall (return): zero running animations');
            eq(subFx.calls.landfallGets, 1, 'landfall (return): no second GET within the same unlock');
            eq(subFx.calls.landfallPosts.length, 1, 'landfall (return): no second POST');

            // localStorage and sessionStorage hold no new key.
            const storageAfter = await subPage.evaluate(() => ({
              ls: Object.keys(localStorage).sort(),
              ss: Object.keys(sessionStorage).sort(),
            }));
            same(storageAfter.ls, storageBefore.ls, 'landfall: localStorage holds no new key');
            same(storageAfter.ss, storageBefore.ss, 'landfall: sessionStorage holds no new key');
          } finally {
            await subCtx.close();
          }
        }

        // 2. Leaving the card before the end records nothing (M2), and returning plays it again.
        {
          const { subCtx, subPage, subFx } = await openSubPage({
            label: 'landfall-leave-early',
            scenarioName: 'completed-verified',
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landfall', { timeout: 5000 });
            await subPage.waitForTimeout(500);
            await subPage.locator('#nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (leave early): zero POST when leaving before end');

            await subPage.locator('#nav .nv[data-s="wizard"][data-step="4"]').click();
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landfall', { timeout: 3000 });
            const replayed = await subPage.evaluate(() => {
              const scene = document.querySelector('#wz-done .ls-scene');
              return {
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                runningCount: scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : 0,
              };
            });
            eq(replayed.isLandfall, true, 'landfall (leave early then return): plays .is-landfall again');
            check(replayed.runningCount >= 7, `landfall (leave early then return): animations running (got ${replayed.runningCount})`);
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (leave early then return): still zero POST before end');
          } finally {
            await subCtx.close();
          }
        }

        // 2b. Phone (390px): leaving mid-play to Overview and returning via #tab-move replays .is-landfall
        // cleanly (never a blank 220px band), and tapping #tab-move while already playing does not restart it.
        {
          const { subCtx, subPage, subFx } = await openSubPage({
            label: 'landfall-phone-tab-move-return',
            scenarioName: 'completed-verified',
            viewport: { width: 390, height: 844 },
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landfall', { timeout: 5000 });
            await subPage.waitForTimeout(500);
            await subPage.locator('#tab-overview').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (phone leave early): zero POST when leaving before end');

            await subPage.locator('#tab-move').click();
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landfall', { timeout: 3000 });
            const replayed = await subPage.evaluate(() => {
              const band = document.getElementById('done-landfall');
              const scenes = document.querySelectorAll('#wz-done .ls-scene');
              const scene = scenes[0] || null;
              const anims = scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running') : [];
              window.__phoneLandfallScene = scene;
              window.__phoneLandfallAnims = anims;
              return {
                bandH: band ? Math.round(band.getBoundingClientRect().height) : 0,
                sceneCount: scenes.length,
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                runningCount: anims.length,
              };
            });
            eq(replayed.bandH, 220, 'landfall (phone #tab-move return): 220 px band preserved');
            eq(replayed.sceneCount, 1, 'landfall (phone #tab-move return): scene mounted (not blank)');
            eq(replayed.isLandfall, true, 'landfall (phone #tab-move return): replays .is-landfall');
            check(replayed.runningCount >= 7, `landfall (phone #tab-move return): animations running (got ${replayed.runningCount})`);
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (phone #tab-move return): still zero POST before end');

            // Tapping #tab-move again while already on #wz-done keeps the exact same scene & running animations.
            await subPage.locator('#tab-move').click();
            await subPage.waitForTimeout(150);
            const afterRetap = await subPage.evaluate(() => {
              const scene = document.querySelector('#wz-done .ls-scene');
              const nowAnims = scene ? scene.getAnimations({ subtree: true }) : [];
              const longAnims = (window.__phoneLandfallAnims || []).filter(a => a.animationName !== 'ls-land-calm');
              return {
                sameEl: scene === window.__phoneLandfallScene,
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                keptRunning: longAnims.length >= 6 && longAnims.every(a => nowAnims.includes(a)),
              };
            });
            eq(afterRetap.sameEl, true, 'landfall (phone #tab-move retap): keeps same DOM element without restarting');
            eq(afterRetap.isLandfall, true, 'landfall (phone #tab-move retap): stays .is-landfall');
            eq(afterRetap.keptRunning, true, 'landfall (phone #tab-move retap): running animations unbroken');
          } finally {
            await subCtx.close();
          }
        }

        // 3. completed-verified with plan id 4 already stored: held still .is-landed, no animation, no POST.
        {
          const { subCtx, subPage, subFx } = await openSubPage({
            label: 'landfall-already-stored',
            scenarioName: 'completed-verified',
            scenarioOpts: { landfallShownPlanId: 4 },
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            const still = await subPage.evaluate(() => {
              const band = document.getElementById('done-landfall');
              const scene = document.querySelector('#wz-done .ls-scene');
              const w1 = scene ? scene.querySelector('.ls-w1') : null;
              return {
                bandH: band ? Math.round(band.getBoundingClientRect().height) : 0,
                sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
                isLanded: !!scene && scene.classList.contains('is-landed'),
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                ariaHidden: scene ? scene.getAttribute('aria-hidden') : null,
                w1Stroke: w1 ? getComputedStyle(w1).stroke : '',
                runningCount: scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : -1,
              };
            });
            eq(still.bandH, 220, 'landfall (already stored): band is 220 px tall');
            eq(still.sceneCount, 1, 'landfall (already stored): one scene');
            eq(still.isLanded, true, 'landfall (already stored): scene carries .is-landed');
            eq(still.isLandfall, false, 'landfall (already stored): not .is-landfall');
            eq(still.ariaHidden, 'true', 'landfall (already stored): aria-hidden="true"');
            eq(still.w1Stroke, 'rgb(156, 218, 180)', 'landfall (already stored): first water line stroke is --confirmed');
            eq(still.runningCount, 0, 'landfall (already stored): zero running animations');
            eq(subFx.calls.landfallGets, 1, 'landfall (already stored): GET called once');
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (already stored): zero POST calls');
          } finally {
            await subCtx.close();
          }
        }

        // 4. completed-partial (archived) and all-confirmed-verifying (unverified): no band and no request to /api/settings/landfall.
        for (const [label, scenarioName, expectedTitle] of [
          ['landfall-archived', 'completed-partial', 'Plan archived'],
          ['landfall-unverified', 'all-confirmed-verifying', 'Completion not yet verified'],
        ]) {
          const { subCtx, subPage, subFx } = await openSubPage({ label, scenarioName, autoUnlock: true });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden)', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            const outcome = await subPage.evaluate(() => {
              const band = document.getElementById('done-landfall');
              return {
                bandVis: !!band && !band.classList.contains('hidden') && band.getBoundingClientRect().height > 0,
                sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
                title: document.getElementById('wz-done-title')?.textContent.trim() || '',
              };
            });
            eq(outcome.bandVis, false, `${label}: no band rendered`);
            eq(outcome.sceneCount, 0, `${label}: zero .ls-scene elements`);
            eq(outcome.title, expectedTitle, `${label}: heading unchanged`);
            eq(subFx.calls.landfallGets, 0, `${label}: zero GET /api/settings/landfall`);
            eq(subFx.calls.landfallPosts.length, 0, `${label}: zero POST /api/settings/landfall`);
          } finally {
            await subCtx.close();
          }
        }

        // 5. GET /api/settings/landfall failing: shows the held still (.is-landed) and makes no POST.
        {
          let getAttempts = 0;
          const { subCtx, subPage, subFx } = await openSubPage({
            label: 'landfall-get-fails',
            scenarioName: 'completed-verified',
            autoUnlock: true,
            mutateFx: f => {
              f.routes['/api/settings/landfall'] = (_u, body) => {
                if (body && typeof body === 'object' && 'plan_id' in body) {
                  f.calls.landfallPosts.push(body);
                  return { status: 503, body: { error: 'unavailable' } };
                }
                getAttempts++;
                return { status: 503, body: { error: 'unavailable' } };
              };
            },
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            const failState = await subPage.evaluate(() => {
              const scene = document.querySelector('#wz-done .ls-scene');
              const w1 = scene ? scene.querySelector('.ls-w1') : null;
              return {
                isLanded: !!scene && scene.classList.contains('is-landed'),
                isLandfall: !!scene && scene.classList.contains('is-landfall'),
                w1Stroke: w1 ? getComputedStyle(w1).stroke : '',
                runningCount: scene ? scene.getAnimations({ subtree: true }).filter(a => a.playState === 'running').length : -1,
              };
            });
            eq(getAttempts, 1, 'landfall (GET fails): GET attempted once');
            eq(failState.isLanded, true, 'landfall (GET fails): mounts held still .is-landed');
            eq(failState.isLandfall, false, 'landfall (GET fails): does not play .is-landfall');
            eq(failState.w1Stroke, 'rgb(156, 218, 180)', 'landfall (GET fails): line stroke is --confirmed');
            eq(failState.runningCount, 0, 'landfall (GET fails): zero running animations');
            eq(subFx.calls.landfallPosts.length, 0, 'landfall (GET fails): zero POST calls');
          } finally {
            await subCtx.close();
          }
        }

        // 6. No layout shift: band is 220 px from first paint; card heading sits at the exact same y before and after scene mounts.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'landfall-no-shift',
            scenarioName: 'completed-verified',
            delays: { '/api/settings/landfall': 350 },
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden)', { timeout: 5000 });
            const beforeMount = await subPage.evaluate(() => ({
              sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
              bandH: Math.round(document.getElementById('done-landfall').getBoundingClientRect().height),
              titleY: Math.round(document.getElementById('wz-done-title').getBoundingClientRect().top),
              headlineY: Math.round(document.getElementById('track-headline').getBoundingClientRect().top),
            }));
            eq(beforeMount.sceneCount, 0, 'landfall (no shift): measured before scene mounts');
            eq(beforeMount.bandH, 220, 'landfall (no shift): band is already 220 px tall on first paint');

            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene', { timeout: 3000 });
            const afterMount = await subPage.evaluate(() => ({
              sceneCount: document.querySelectorAll('#wz-done .ls-scene').length,
              bandH: Math.round(document.getElementById('done-landfall').getBoundingClientRect().height),
              titleY: Math.round(document.getElementById('wz-done-title').getBoundingClientRect().top),
              headlineY: Math.round(document.getElementById('track-headline').getBoundingClientRect().top),
            }));
            eq(afterMount.sceneCount, 1, 'landfall (no shift): scene mounted');
            eq(afterMount.bandH, 220, 'landfall (no shift): band stays 220 px tall after mount');
            eq(afterMount.titleY, beforeMount.titleY, `landfall (no shift): #wz-done-title y unchanged (${beforeMount.titleY} -> ${afterMount.titleY})`);
            eq(afterMount.headlineY, beforeMount.headlineY, `landfall (no shift): #track-headline y unchanged (${beforeMount.headlineY} -> ${afterMount.headlineY})`);
          } finally {
            await subCtx.close();
          }
        }

        // 7. Under reduce motion, nothing stored: records via exactly 1 POST on first paint, writes no
        // browser storage, and makes no second POST on return. (Still visuals & zero-animation checks
        // live in running-mixed+reduced-motion.)
        {
          const { subCtx, subPage, subFx, storageBefore } = await openSubPage({
            label: 'landfall-reduced-motion',
            scenarioName: 'completed-verified',
            reducedMotion: 'reduce',
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            const storageNow = await subPage.evaluate(() => ({
              ls: Object.keys(localStorage).sort(),
              ss: Object.keys(sessionStorage).sort(),
            }));
            eq(subFx.calls.landfallPosts.length, 1, 'landfall (reduced-motion): exactly one POST made');
            same(subFx.calls.landfallPosts[0], { plan_id: 4 }, 'landfall (reduced-motion): POST carries plan_id 4');
            same(storageNow.ls, storageBefore.ls, 'landfall (reduced-motion): localStorage holds no new key');
            same(storageNow.ss, storageBefore.ss, 'landfall (reduced-motion): sessionStorage holds no new key');

            // Leaving and returning makes no second POST.
            await subPage.locator('#nav .nv[data-s="dash"]').click();
            await subPage.waitForSelector('#s-dash:not(.hidden)', { timeout: 3000 });
            await subPage.locator('#nav .nv[data-s="wizard"][data-step="4"]').click();
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 3000 });
            await subPage.waitForTimeout(100);
            eq(subFx.calls.landfallPosts.length, 1, 'landfall (reduced-motion return): no second POST');
          } finally {
            await subCtx.close();
          }
        }

        // 8. Failed POST is ignored (no error/toast), and closing the vault gate resets the per-unlock cache so it runs again on next unlock.
        {
          let failPost = true, lockedByOtherTab = false, getCount = 0, postCount = 0, storedId = null;
          const { subCtx, subPage, unlock } = await openSubPage({
            label: 'landfall-post-fail-and-reset',
            scenarioName: 'completed-verified',
            reducedMotion: 'reduce',
            autoUnlock: true,
            mutateFx: f => {
              const origStatus = f.routes['/api/setup/status'];
              f.routes['/api/setup/status'] = (u, b) => lockedByOtherTab ? { status: 423, body: { error: 'vault locked' } } : (typeof origStatus === 'function' ? origStatus(u, b) : origStatus);
              f.routes['/api/settings/landfall'] = (_u, body) => {
                if (body && typeof body === 'object' && 'plan_id' in body) {
                  postCount++;
                  if (failPost) return { status: 503, body: { error: 'temporary failure' } };
                  storedId = Number(body.plan_id);
                  return { shown_plan_id: storedId };
                }
                getCount++;
                return { shown_plan_id: storedId };
              };
            },
          });
          try {
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            eq(getCount, 1, 'landfall (POST fails): initial GET called once');
            eq(postCount, 1, 'landfall (POST fails): POST attempted once');
            eq(await subPage.locator('#toasts .toast.err').count(), 0, 'landfall (POST fails): failure is silently ignored with no error toast');

            // Trigger gate close without page reload (423 from another tab locking the vault).
            lockedByOtherTab = true;
            await subPage.locator('#nav .nv[data-s="wizard"][data-step="4"]').click();
            await subPage.waitForSelector('#welcome:not(.hidden)', { timeout: 5000 });

            // Re-open the vault: cache was reset on gate close, so GET runs again and POST succeeds.
            lockedByOtherTab = false;
            failPost = false;
            await unlock();
            await subPage.waitForSelector('#wz-done:not(.hidden) .ls-scene.is-landed', { timeout: 5000 });
            await subPage.waitForTimeout(150);
            eq(getCount, 2, 'landfall (after gate close & reopen): GET called again on new unlock');
            eq(postCount, 2, 'landfall (after gate close & reopen): POST retried because previous failed POST did not record it');
            eq(storedId, 4, 'landfall (after gate close & reopen): plan_id 4 now stored');
          } finally {
            await subCtx.close();
          }
        }
      }
      if (job.checkThemeSwitch && screen === 'overview') {
        // Living mark Ticket 09: switching theme while a scene or mark is looping keeps the exact same
        // running Animation objects with monotonically advancing currentTime (no reset) and updates ink colour.
        const assertSwitchContinuity = async ({ subPage, label, rootSel, lineSel, minAnims, toTheme, expectedInk }) => {
          const before = await subPage.evaluate(holdLoops, { rootSel });
          check(before.count >= minAnims, `theme-switch (${label} before): expected >=${minAnims} looping animations (got ${before.count}: ${before.names.join(',')})`);
          check(before.minTime >= 100, `theme-switch (${label} before): animations should be past 100ms before switching (minTime=${Math.round(before.minTime)}ms)`);

          await subPage.locator(`#sidebar-theme button[data-theme-choice="${toTheme}"]`).click();
          await subPage.waitForTimeout(250);

          const after = {
            ...await subPage.evaluate(readHeldLoops, { rootSel }),
            ...await subPage.evaluate(lineSel => {
              const line = document.querySelector(lineSel);
              return {
                theme: document.documentElement.getAttribute('data-theme'),
                ink: line ? (line.tagName.toLowerCase() === 'path' ? getComputedStyle(line).stroke : getComputedStyle(line).color) : '',
              };
            }, lineSel),
          };
          eq(after.theme, toTheme, `theme-switch (${label} -> ${toTheme}): document theme updated`);
          check(after.checks.length >= minAnims && after.checks.every(c => c.sameObj && c.running && c.monotonic),
            `theme-switch (${label} -> ${toTheme}): every running animation must keep same Animation object and monotonic currentTime (${JSON.stringify(after.checks)})`);
          eq(after.ink, expectedInk, `theme-switch (${label} -> ${toTheme}): ink colour updated to ${expectedInk}`);
        };

        // 1. At anchor scene looping on empty Timeline: dark -> light -> dark.
        {
          const { subCtx, subPage } = await openSubPage({ label: 'theme-anchor', scenarioName: 'empty-vault', autoUnlock: true });
          try {
            await subPage.locator('#nav .nv[data-s="viz"]').click();
            await subPage.waitForSelector('#s-viz:not(.hidden) #viz-empty .ls-scene.is-anchored', { timeout: 3000 });
            await subPage.waitForTimeout(350);
            const darkStroke = await subPage.evaluate(() => getComputedStyle(document.querySelector('#viz-empty .ls-scene .ls-w1')).stroke);
            eq(darkStroke, 'rgba(255, 255, 255, 0.92)', 'theme-switch (at-anchor dark): initial line stroke is dark --ink');
            await assertSwitchContinuity({
              subPage,
              label: 'at-anchor',
              rootSel: '#viz-empty .ls-scene',
              lineSel: '#viz-empty .ls-scene .ls-w1',
              minAnims: 6,
              toTheme: 'light',
              expectedInk: 'rgb(14, 13, 12)',
            });
            await assertSwitchContinuity({
              subPage,
              label: 'at-anchor',
              rootSel: '#viz-empty .ls-scene',
              lineSel: '#viz-empty .ls-scene .ls-w1',
              minAnims: 6,
              toTheme: 'dark',
              expectedInk: 'rgba(255, 255, 255, 0.92)',
            });
          } finally {
            await subCtx.close();
          }
        }

        // 2. Unlock loader scene looping under way: dark -> light.
        {
          const { subCtx, subPage } = await openSubPage({
            label: 'theme-loader',
            scenarioName: 'running-mixed',
            delays: { '/api/txs': 2400 },
            autoUnlock: true,
          });
          try {
            await subPage.waitForSelector('#s-dash .ls-loader .ls-scene.is-underway', { timeout: 2500 });
            await subPage.waitForTimeout(300);
            const darkStroke = await subPage.evaluate(() => getComputedStyle(document.querySelector('#s-dash .ls-loader .ls-w1')).stroke);
            eq(darkStroke, 'rgba(255, 255, 255, 0.92)', 'theme-switch (loader dark): initial line stroke is dark --ink');
            await assertSwitchContinuity({
              subPage,
              label: 'loader',
              rootSel: '#s-dash .ls-loader .ls-scene',
              lineSel: '#s-dash .ls-loader .ls-w1',
              minAnims: 6,
              toTheme: 'light',
              expectedInk: 'rgb(14, 13, 12)',
            });
          } finally {
            await subCtx.close();
          }
        }

        // 3. Sidebar mark under way on running-clean Overview: dark -> light -> dark.
        {
          const { subCtx, subPage } = await openSubPage({ label: 'theme-sidebar-mark', scenarioName: 'running-clean', autoUnlock: true });
          try {
            await subPage.waitForSelector('#s-dash:not(.hidden) #dash-bento:not(.hidden)', { timeout: 5000 });
            await subPage.waitForSelector('#app-brand .brand-mark-svg.is-underway', { timeout: 3000 });
            await subPage.waitForTimeout(350);
            const darkColor = await subPage.evaluate(() => getComputedStyle(document.querySelector('#app-brand .brand-mark-svg')).color);
            eq(darkColor, 'rgba(255, 255, 255, 0.92)', 'theme-switch (sidebar-mark dark): initial mark colour is dark --ink');
            await assertSwitchContinuity({
              subPage,
              label: 'sidebar-mark',
              rootSel: '#app-brand .brand-mark-svg',
              lineSel: '#app-brand .brand-mark-svg',
              minAnims: 2,
              toTheme: 'light',
              expectedInk: 'rgb(14, 13, 12)',
            });
            await assertSwitchContinuity({
              subPage,
              label: 'sidebar-mark',
              rootSel: '#app-brand .brand-mark-svg',
              lineSel: '#app-brand .brand-mark-svg',
              minAnims: 2,
              toTheme: 'dark',
              expectedInk: 'rgba(255, 255, 255, 0.92)',
            });
          } finally {
            await subCtx.close();
          }
        }
      }
      const err = errorsSince(pe, ce); if (err) throw new Failure(err);
      const known = KNOWN_GAPS[job.id] && KNOWN_GAPS[job.id][screen];
      results[screen] = known ? { ok: false, message: `known gap no longer reproduces (${known}) — remove it from KNOWN_GAPS` } : { ok: true };
    } catch (e) {
      const lines = String(e.message).split('\n'), where = lines.find(l => /waiting for/.test(l));
      const message = ((e instanceof Failure ? '' : e.constructor.name + ': ') + lines[0] + (where ? ' — ' + where.trim() : '')).slice(0, 260);
      const known = KNOWN_GAPS[job.id] && KNOWN_GAPS[job.id][screen];
      results[screen] = known && known.test(message) ? { ok: true, known: true, message } : { ok: false, message };
      try { await page.setViewportSize({ width: 1440, height: 1000 }); } catch (_) {}
    }
  }
  if (unmocked.length) results.routes = { ok: false, message: `unmocked request(s): ${[...new Set(unmocked)].slice(0, 3).join(', ')}` };
  await context.close();
  return { id: job.id, results, ms: Date.now() - started };
}

// ---------------------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------------------
function buildJobs() {
  const jobs = [];
  for (const name of SCENARIOS) jobs.push({ id: name, fx: scenario(name, { now: NOW }) });
  for (const name of HOSTILE_SET) jobs.push({ id: `${name}+hostile`, fx: scenario(name, { now: NOW, hostile: true }) });
  // A locked plan asks for no estimate (first-box-run 16), so that route fails on a vault without a plan.
  for (const route of ROUTE_FAILURE_TARGETS) jobs.push({ id: `route-failures:${route}`, fx: scenario(route === '/api/plan/preview' ? 'wallets-only' : 'running-mixed', { now: NOW, fail: route }) });
  jobs.push({ id: 'running-mixed+reduced-motion', fx: scenario('running-mixed', { now: NOW }), context: { reducedMotion: 'reduce' }, checkReducedMotion: true, screens: ['welcome', 'overview', 'timeline', 'plan', 'sign'] });
  for (const name of Object.keys(MULTISIG_STATES)) jobs.push(multisigScenario(name));
  jobs.push(addressUsedScenario());
  // D125: a draw outside the usual range on Plan Review — the new draw (button → dialog →
  // POST /plan/regenerate → Review again), and a manual-fee plan that says how instead.
  // D130: a refused or failed new draw leaves the plan on Review.
  for (const [id, draw, redraw, fails] of [['plan-draw-longer', 'longer', null, null], ['plan-draw-shorter-manual-fee', 'shorter', 'manual_fee', null],
    ['plan-redraw-fails-plan-kept', 'longer', null, 'failed'], ['plan-redraw-refused', 'longer', null, 'refused']]) {
    const fx = scenario('signing-in-progress', { now: NOW, paceDraw: draw, paceRedraw: redraw, regenerateFails: fails });
    jobs.push({ id, fx, screens: ['welcome', 'overview', 'plan'] });
  }
  // D127: the Change pace card with a schedule earlier than usual: Draw again shows a new one.
  jobs.push({ id: 'pace-card-draw-again', fx: scenario('running-mixed', { now: NOW, pacePosition: 'early' }), checkPaceDrawer: { mode: 'draw-again', theme: 'dark' }, screens: ['welcome', 'overview', 'start'] });
  // D127: the Change pace card's schedule runs out while the card is open: a new one, one line why.
  jobs.push({ id: 'pace-card-replaced-after-expiry', fx: scenario('running-mixed', { now: NOW, paceReplaced: 'expired' }), checkPaceDrawer: { mode: 'replaced', theme: 'dark' }, screens: ['welcome', 'overview', 'start'] });
  // D125: one measure on every screen, before Start and for a plan started two days before
  // its first window (Leo's case). On the real clock: the Overview reads the browser's.
  jobs.push({ id: 'one-measure-before-start', fx: scenario('signing-in-progress', {}), oneMeasure: true, screens: ['welcome', 'overview', 'timeline', 'plan'] });
  jobs.push({ id: 'one-measure-started-late', fx: scenario('running-mixed', { startedBefore: 2 * 86400 }), oneMeasure: true, screens: ['welcome', 'overview', 'timeline'] });
  // The schedule axis at every plan length, in a US time zone (both 2026 clock changes) and
  // in Japanese (day names twice as wide).
  jobs.push({ id: 'schedule-axis-lengths', fx: scenario('running-mixed', { now: NOW }), context: { timezoneId: 'America/New_York', locale: 'en-US' }, axisSweep: true, screens: ['welcome', 'overview', 'timeline'] });
  jobs.push({ id: 'schedule-axis-lengths+ja', fx: scenario('running-mixed', { now: NOW }), context: { timezoneId: 'Asia/Tokyo', locale: 'ja-JP' }, axisSweep: true, screens: ['welcome', 'overview', 'timeline'] });
  jobs.push({ id: 'running-mixed+light-scheme', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', screens: ['welcome', 'overview', 'timeline'] });
  jobs.push({ id: 'running-mixed+dark-scheme', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', screens: ['welcome', 'overview', 'timeline'] });
  jobs.push({ id: 'theme-stored-override', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, storedTheme: true, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'fonts-same-origin', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkFonts: true, screens: ['welcome', 'overview'] });
  // Phase 1 Ticket 02: 248px desktop left sidebar (dark/light), 68px tablet icon rail, 390px phone 5-tab bar + 312px slide-out drawer.
  jobs.push({ id: 'shell-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkShell: true, checkHealthLabels: { node: 'Local node', tor: 'Tor · verified', schedRe: /^Beat \d+s ago$/, popoverRe: /Reads use your own node.*Sending uses the separate Tor server pool/ }, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkShell: true, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-tablet-768', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkTabletShell: true, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-phone-390', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkPhoneShell: true, screens: ['welcome', 'overview', 'timeline', 'activity'] });
  jobs.push({ id: 'shell-phone-drawer', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkPhoneDrawer: true, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-health-disconnected', fx: scenario('node-down', { now: NOW }), context: { colorScheme: 'dark' }, checkHealthLabels: { node: 'Not connected', tor: 'Not connected', schedRe: /^Beat \d+s ago$/, popoverRe: /refused by the host.*proxy refused the connection/ }, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-health-unverified', fx: scenario('tor-not-verified', { now: NOW }), context: { colorScheme: 'dark' }, checkHealthLabels: { node: 'Tor server', tor: 'Tor · unverified', schedRe: /^Beat \d+s ago$/, popoverRe: /Tor route not proven yet/ }, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'shell-health-paused', fx: scenario('paused', { now: NOW }), context: { colorScheme: 'dark' }, checkHealthLabels: { node: 'Local node', tor: 'Tor · verified', sched: 'Paused' }, screens: ['welcome', 'overview'] });
  // Phase 1 Ticket 03: dedicated Settings screen (dark & light), two-column Welcome gate (Open & Create + locked background-sending).
  jobs.push({ id: 'settings-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkSettings: true, screens: ['welcome', 'overview', 'settings', 'help'] });
  jobs.push({ id: 'settings-startos-price', fx: scenario('running-mixed', { now: NOW, network: 'Bitcoin', startos: true, priceSource: 'startos-mempool' }), context: { colorScheme: 'dark' }, checkSettingsStartosPrice: true, screens: ['welcome', 'overview', 'settings'] });
  jobs.push({ id: 'settings-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkSettings: true, screens: ['welcome', 'overview', 'settings', 'help'] });
  // Follow-ups 10: the highlighted row of Timeline's Transactions and of the server list on Connection.
  for (const theme of ['dark', 'light']) jobs.push({ id: `table-highlight-${theme}`, fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: theme }, checkRowHighlight: theme, screens: ['welcome', 'overview', 'timeline', 'connection'] });
  jobs.push({ id: 'welcome-two-col-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkWelcomeTwoCol: true, screens: ['welcome'] });
  jobs.push({ id: 'welcome-two-col-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkWelcomeTwoCol: true, screens: ['welcome'] });
  {
    const fxLocked = scenario('running-mixed', { now: NOW });
    fxLocked.routes['/api/vault/list'] = {
      vaults: [
        { name: fxLocked.vaultName, network: 'Signet', unstamped: false, last_opened_at: (NOW || Math.floor(Date.now() / 1000)) - 3600, sending_in_background: true, needs_you: 'address already used — open the vault to choose' },
        { name: 'older-vault', network: 'Bitcoin', unstamped: false, last_opened_at: (NOW || Math.floor(Date.now() / 1000)) - 86400 * 14, sending_in_background: false, needs_you: null },
      ],
    };
    jobs.push({ id: 'welcome-locked-sending', fx: fxLocked, context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkWelcomeLockedSending: true, screens: ['welcome'] });
  }
  // Phase 2 Ticket 05: Plan Configure (8+4 desktop dark/light with sticky Estimate rail & unclipped Coin table, plus 390px phone docked bar).
  {
    const fxPlanDark = scenario('wallets-only', { now: NOW });
    fxPlanDark.routes['/api/settings/explorer'] = { explorer_base: 'https://192.168.1.171:63683/' };
    jobs.push({ id: 'plan-configure-dark', fx: fxPlanDark, context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkPlanConfigure: 'dark', screens: ['welcome', 'overview', 'plan'] });
    const fxPlanLight = scenario('wallets-only', { now: NOW });
    fxPlanLight.routes['/api/settings/explorer'] = { explorer_base: 'https://192.168.1.171:63683/' };
    jobs.push({ id: 'plan-configure-light', fx: fxPlanLight, context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkPlanConfigure: 'light', screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-configure-phone-390', fx: scenario('wallets-only', { now: NOW }), context: { colorScheme: 'dark' }, checkPlanPhone: true, screens: ['welcome', 'overview', 'plan'] });
    // first-box-run 13: fifty coins, both charts open, five widths, both themes. Dark carries the
    // longest fee label that keeps its unit; light a seven-digit fee and a coin above 100 BTC.
    jobs.push({ id: 'plan-charts-fit-dark', fx: scenario('wallets-only', { now: NOW, coins: 50, feePerCoin: 2200 }), context: { colorScheme: 'dark' }, checkChartsFit: 'dark', feeLabel: '110,000 sats', screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-charts-fit-light', fx: scenario('wallets-only', { now: NOW, coins: 50, feePerCoin: 22000, largestCoinSats: 12345678901 }), context: { colorScheme: 'light' }, checkChartsFit: 'light', feeLabel: '1,100,000', screens: ['welcome', 'overview', 'plan'] });
    // first-box-run 14: seventeen coins of known sizes, one of them planned, one on each bound of
    // the range the job types. The job reads every plan preview the page asks for.
    for (const theme of ['dark', 'light']) {
      const fx = scenario('wallets-only', { now: NOW, coinSats: COIN_FILTER_SATS, planned: [4] }), r = fx.routes, previews = [], answer = r['/api/plan/preview'];
      r['/api/plan/preview'] = (url, body) => { previews.push(body); return answer(url, body); };
      // The coin list as the next read answers it, and how often it was read.
      const scans = { coins: r['/api/wallets/old/utxos'], asked: 0 };
      r['/api/wallets/old/utxos'] = () => { scans.asked++; return scans.coins; };
      r['/api/wallets/old/sync'] = () => ({ utxos: scans.coins.length, total_sats: scans.coins.reduce((a, c) => a + c.amount_sats, 0), pruned: 0, suspicious: false, checked: 110 });
      jobs.push({ id: `coin-size-filter-${theme}`, fx, context: { colorScheme: theme }, checkCoinFilter: { theme, previews, scans }, screens: ['welcome', 'overview', 'plan'] });
      if (theme === 'dark') jobs.push({ id: 'coin-size-filter-locked', fx: scenario('signing-in-progress', { now: NOW, coinSats: COIN_FILTER_SATS, planned: [4] }), context: { colorScheme: 'dark' }, checkCoinFilterLocked: true, screens: ['welcome', 'overview', 'plan'] });
    }
  }
  // first-box-run 16: Configure with a saved, locked plan. The job creates the plan as a user
  // does; from then on the fixture answers as a vault whose 51 coins are all in the plan, and an
  // estimate is refused as the server refuses it. "Edit plan…" brings the first vault back.
  for (const theme of ['dark', 'light']) {
    const fx = scenario('wallets-only', { now: NOW, coins: 51 }), r = fx.routes, before = { ...r };
    const after = scenario('signing-in-progress', { now: NOW, queueOf: 51 }).routes, seen = { previews: 0, atLock: null, generates: 0 };
    r['/api/plan/preview'] = (url, body) => { seen.previews++; return seen.atLock === null ? before['/api/plan/preview'](url, body) : { status: 400, body: { error: 'no unspent UTXOs in the source wallet' } }; };
    r['/api/plan/generate'] = () => {
      seen.generates++; seen.atLock = seen.previews;
      for (const k of ['/api/setup/status', '/api/engine/status', '/api/txs', '/api/txs/awaiting', '/api/plan', '/api/plan/detail', '/api/plan/journey']) r[k] = after[k];
      r['/api/wallets/old/utxos'] = after['/api/wallets/old/utxos'].filter(c => c.planned);
      r['/api/plan'] = { ...after['/api/plan'], ...PLAN_NOTES.staleAddresses }; // the server keeps them with the plan
      return { plan_id: 2, tx_count: 51, total_fee_sats: 11526, privacy_score: 0.67, privacy_notes: 'One source coin per transaction.', completion_unix: after['/api/plan'].completion_unix,
        ...PLAN_NOTES.staleAddresses };
    };
    r['/api/plan/reset'] = () => {
      seen.atLock = null;
      for (const k of ['/api/setup/status', '/api/engine/status', '/api/txs', '/api/txs/awaiting', '/api/plan', '/api/plan/detail', '/api/plan/journey', '/api/wallets/old/utxos']) r[k] = before[k];
      return { reset: true, released: [] };
    };
    jobs.push({ id: `plan-locked-configure-${theme}`, fx, context: { colorScheme: theme }, checkLockedConfigure: { theme, seen }, screens: ['welcome', 'overview', 'plan'] });
  }
  {
    // A Create the server refuses, then one it accepts with nothing to note. Two coins stay outside the plan.
    const fx = scenario('wallets-only', { now: NOW, coins: 51 }), r = fx.routes, after = scenario('signing-in-progress', { now: NOW, queueOf: 51 }).routes;
    let asked = 0;
    r['/api/plan/generate'] = () => {
      if (++asked === 1) return { status: 400, body: { error: 'refusing to plan: fees are 12.4% of the amount, above the 10% guard. Set a fee range on purpose, or wait for lower fees.' } };
      for (const k of ['/api/setup/status', '/api/engine/status', '/api/txs', '/api/txs/awaiting', '/api/plan', '/api/plan/detail', '/api/plan/journey', '/api/wallets/old/utxos']) r[k] = after[k];
      r['/api/plan'] = { ...after['/api/plan'], ...PLAN_NOTES.plain };
      return { plan_id: 2, tx_count: 51, total_fee_sats: 11526, privacy_score: 0.67, privacy_notes: 'One source coin per transaction.', completion_unix: after['/api/plan'].completion_unix,
        ...PLAN_NOTES.plain };
    };
    jobs.push({ id: 'plan-create-refused-then-plain', fx, context: { colorScheme: 'dark' }, checkCreateRefused: 'dark', screens: ['welcome', 'overview', 'plan'] });
  }
  {
    const fx = scenario('signing-in-progress', { now: NOW, queueOf: 51 }), r = fx.routes, seen = { previews: 0 }, answer = r['/api/plan/preview'];
    r['/api/plan/preview'] = (url, body) => { seen.previews++; return answer(url, body); };
    jobs.push({ id: 'plan-locked-configure-partly', fx, context: { colorScheme: 'dark' }, checkLockedPartly: { seen }, screens: ['welcome', 'overview', 'plan'] });
  }
  {
    // First-box-run follow-ups 04: a vault whose saved plan has notes, and a Redraw that replaces it.
    const fx = scenario('signing-in-progress', { now: NOW, paceDraw: 'longer' }), r = fx.routes, plan = r['/api/plan'], saved = { notes: PLAN_NOTES.fallback };
    r['/api/plan'] = () => ({ ...plan, ...saved.notes });
    r['/api/plan/regenerate'] = () => { fx.calls.regenerate++; saved.notes = PLAN_NOTES.capped; return { ...plan, ...saved.notes }; };
    jobs.push({ id: 'plan-notes-after-reload', fx, context: { colorScheme: 'dark' }, checkPlanNotes: { saved }, screens: ['welcome', 'overview', 'plan'] });
  }
  // Phase 2 Ticket 06: Plan Saved review (8+4 desktop dark/light, inside usual range without Redraw, outside usual range with Redraw).
  {
    // first-box-run 18: Saved review as rows, for a locked plan of 51, a draft and a finished
    // migration's record (which has no usual range), in both themes.
    for (const theme of ['dark', 'light']) {
      jobs.push({ id: `saved-review-rows-locked-${theme}`, fx: scenario('signing-in-progress', { now: NOW, queueOf: 51 }), context: { colorScheme: theme }, checkReviewRows: { kind: 'locked', theme, usual: true, figures: ['Transactions 51 over 6d 7h', 'Amount 0.64260000 BTC in 51 coins, one coin per transaction', 'Fees 11,526 sats 0.02% of the amount', 'New coins 85 outputs · 1–2 per coin'], sentence: 'Not started · first window opens ≈ 30m 0s after Start · spread over ≈ 6d 6h, mean gap ≈ 3h 0m · the last window closes ≈ 6d 7h after Start · confirmations follow on-chain' }, screens: ['welcome', 'overview', 'plan'] });
      jobs.push({ id: `saved-review-rows-draft-${theme}`, fx: scenario('plan-draft-not-started', { now: NOW }), context: { colorScheme: theme }, checkReviewRows: { kind: 'draft', theme, usual: true, figures: ['Transactions 4 over 6h 50m', 'Amount 0.04100000 BTC in 4 coins, one coin per transaction', 'Fees 810 sats 0.02% of the amount', 'New coins 7 outputs · 1–2 per coin'], sentence: 'Not started · first window opens ≈ 20m 0s after Start · spread over ≈ 6h 0m, mean gap ≈ 2h 0m · the last window closes ≈ 6h 50m after Start · confirmations follow on-chain' }, screens: ['welcome', 'overview', 'plan'] });
      jobs.push({ id: `saved-review-rows-record-${theme}`, fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: theme }, checkReviewRows: { kind: 'record', theme, usual: false, figures: ['Transactions 5 over 1d 8h', 'Amount 0.05150000 BTC in 5 coins, one coin per transaction', 'Fees 1,015 sats 0.02% of the amount', 'New coins 9 outputs · 1–2 per coin'] }, screens: ['welcome', 'overview', 'plan'] });
    }
    // Follow-ups 10: the same rows with a price set (80,000 dollars a coin), and for a plan whose last
    // send went out 8 h after its last window opened and is still confirming.
    jobs.push({ id: 'saved-review-rows-price', fx: scenario('plan-draft-not-started', { now: NOW, network: 'Bitcoin', priceUsd: 80000 }), context: { colorScheme: 'dark' }, planDollars: '≈ $3,280', checkReviewRows: { kind: 'price', theme: 'dark', usual: true, figures: ['Transactions 4 over 6h 50m', 'Amount 0.04100000 BTC ≈ $3,280 · in 4 coins, one coin per transaction', 'Fees 810 sats 0.02% of the amount · ≈ $0.65', 'New coins 7 outputs · 1–2 per coin'] }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'saved-review-rows-late', fx: scenario('all-confirmed-verifying', { now: NOW, lastStillConfirming: true }), context: { colorScheme: 'dark' }, checkReviewRows: { kind: 'late', theme: 'dark', usual: false, lateDot: 'Transaction 6, In a block', figures: ['Transactions 5 over 1d 8h', 'Amount 0.05150000 BTC in 5 coins, one coin per transaction', 'Fees 1,015 sats 0.02% of the amount', 'New coins 9 outputs · 1–2 per coin'] }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-usual-dark', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkPlanReview: { theme: 'dark', pace: 'usual', redraw: false }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-usual-light', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkPlanReview: { theme: 'light', pace: 'usual', redraw: false }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-outside-dark', fx: scenario('signing-in-progress', { now: NOW, paceDraw: 'longer', paceRedraw: 'available' }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkPlanReview: { theme: 'dark', pace: 'longer', redraw: true }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-outside-light', fx: scenario('signing-in-progress', { now: NOW, paceDraw: 'longer', paceRedraw: 'available' }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkPlanReview: { theme: 'light', pace: 'longer', redraw: true }, screens: ['welcome', 'overview', 'plan'] });
  }
  // Phase 3 Ticket 07: Signing Workstation (8+4 desktop dark/light with sticky Signing dock, plus 390px phone bottom sheet).
  {
    jobs.push({ id: 'sign-workstation-dark', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkSignWorkstation: 'dark', screens: ['welcome', 'overview', 'sign'] });
    jobs.push({ id: 'sign-workstation-light', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkSignWorkstation: 'light', screens: ['welcome', 'overview', 'sign'] });
    for (const theme of ['dark', 'light']) {
      // The job brings one signed file: the fixture holds it and counts how often the queue is read.
      const fx = scenario('signing-in-progress', { now: NOW, queueOf: 51 }), r = fx.routes, txs = r['/api/txs'], queueReads = { n: 0 };
      r['/api/txs'] = () => { queueReads.n++; return txs; };
      r['/api/txs/submit-batch'] = (_url, body) => ({ results: body.items.map(it => ({ line: it.result, ok: true, id: 11, already: false, state: 'signed', expected_txid: 'e'.repeat(64) })), signed: 1, already: 0 });
      jobs.push({ id: `sign-open-row-${theme}`, fx, queueReads, context: { colorScheme: theme }, checkSignOpenRow: theme, screens: ['welcome', 'overview', 'sign'] });
    }
    // Follow-ups 02: the queue's widths, single-sig (51 rows; a running plan) and multisig.
    for (const [kind, fx] of [['single', scenario('signing-in-progress', { now: NOW, queueOf: 51 })], ['running', scenario('running-mixed', { now: NOW })],
      ...['ms-tx-0of2', 'ms-tx-1of2', 'ms-tx-2of2', 'ms-mixed-plan'].map(name => [name, multisigScenario(name).fx])]) {
      jobs.push({ id: `sign-queue-fits-${kind}`, fx, context: { colorScheme: 'dark' }, checkQueueFits: true, screens: ['welcome', 'overview', 'sign'] });
    }
    // Follow-ups 09: a job that starts with the hardware API on, as Chrome on localhost has it.
    jobs.push({ id: 'sign-row-psbt-with-device', fx: scenario('signing-in-progress', { now: NOW, queueOf: 51, prepared: true }), context: { colorScheme: 'dark' }, checkRowPsbtWithDevice: true, hwJs: HW_STANDIN.MODULE,
      initScript: () => Object.defineProperty(navigator, 'usb', { configurable: true, value: {} }), screens: ['welcome', 'overview', 'sign'] });
    // Follow-ups 09: 51 transactions to prepare; the job moves the batch on (0, 20, all 51).
    for (const [width, height] of [[1440, 844], [900, 844], [900, 500], [390, 844]]) {
      const queue = opts => scenario('signing-in-progress', { now: NOW, queueOf: 51, ...opts }).routes;
      const fx = scenario('signing-in-progress', { now: NOW, queueOf: 51, toPrepare: true }), r = fx.routes, batch = { step: 0, started: false };
      const all = queue({ prepared: true }), todo = { ...r }, txs = ['/api/txs', '/api/plan/detail'];
      const some = k => (k === '/api/txs' ? todo[k].map((t, i) => (i < 20 ? all[k][i] : t)) : { ...todo[k], txs: todo[k].txs.map((t, i) => (i < 20 ? all[k].txs[i] : t)) });
      for (const k of txs) { const at = [todo[k], some(k), all[k]]; r[k] = () => at[batch.step]; }
      r['/api/txs/awaiting'] = () => [{ count: 0, items: [] }, { count: 20, items: all['/api/txs/awaiting'].items.slice(0, 20) }, all['/api/txs/awaiting']][batch.step];
      for (const k of ['/api/setup/status', '/api/engine/status', '/api/plan', '/api/plan/journey']) r[k] = () => (batch.step === 2 ? all[k] : todo[k]);
      const progress = () => {
        const done = [0, 20, 51][batch.step], running = batch.step < 2, t = NOW || Math.floor(Date.now() / 1000);
        return { batch_id: 1, plan_id: 1, running, phase: running ? { kind: 'preparing', seq: done, coin: 'fixture', outputs: 1 } : { kind: 'done' }, total: 51, done, built: done, failed: 0, skipped: 0,
          items: [], scans: 1, sources: 1, scan_ms: 100, build_ms: 100, elapsed_ms: 200, started_at: t, finished_at: running ? null : t };
      };
      r['/api/txs/build-all'] = (_url, body) => { if (body) { batch.started = true; return { started: true, batch: progress() }; } return { batch: batch.started ? progress() : null }; };
      jobs.push({ id: `sign-prepare-scrolled-${width}x${height}`, fx, context: { colorScheme: 'dark' }, checkPrepareScrolled: { width, height, batch }, screens: ['welcome', 'overview', 'sign'] });
    }
    // A queue of 51 prepared transactions that takes signed files as the server does: "signed
    // fixture transaction N" is held as transaction N, anything else is refused with a reason.
    const takesSignedFiles = signed => {
      const queue = held => scenario('signing-in-progress', { now: NOW, queueOf: 51, prepared: true, held: [...held] });
      const held = new Set(signed), fx = queue(held), r = fx.routes, extPosts = [];
      r['/api/txs/submit-batch'] = (_url, body) => {
        extPosts.push(body.items.map(it => it.result));
        const results = body.items.map(it => {
          const m = /^signed fixture transaction (\d+)$/.exec(Buffer.from(it.result, 'base64').subarray(5).toString());
          if (!m) return { line: it.result, ok: false, error: 'this PSBT spends coins that are not in the plan' };
          const already = held.has(+m[1]); held.add(+m[1]);
          return { line: it.result, ok: true, id: +m[1], already, state: 'signed', expected_txid: 'e'.repeat(64) };
        });
        const next = queue(held).routes;
        for (const k of ['/api/setup/status', '/api/engine/status', '/api/txs', '/api/txs/awaiting', '/api/plan', '/api/plan/detail', '/api/plan/journey']) r[k] = next[k];
        return { results, signed: results.filter(x => x.ok && !x.already).length, already: results.filter(x => x.already).length };
      };
      return { fx, extPosts };
    };
    for (const [width, height, atTop] of [[1440, 844], [900, 500], [390, 844], [1440, 844, true]]) {
      const { fx } = takesSignedFiles(Array.from({ length: 50 }, (_, i) => i + 1));
      jobs.push({ id: `sign-last-signed-${atTop ? 'top' : 'scrolled'}-${width}x${height}`, fx, context: { colorScheme: 'dark' }, checkLastSignedScrolled: { width, height, atTop }, screens: ['welcome', 'overview', 'sign'] });
    }
    // first-box-run 21: the External tab as two steps, with 51 prepared transactions.
    for (const theme of ['dark', 'light']) {
      const { fx, extPosts } = takesSignedFiles([]);
      jobs.push({ id: `sign-external-dock-${theme}`, fx, extPosts, context: { colorScheme: theme }, checkExtDock: theme, screens: ['welcome', 'overview', 'sign'] });
    }
    // first-box-run 06: the device picker boxes in all six places, both forms, both themes.
    for (const theme of ['dark', 'light']) {
      jobs.push({ id: `device-picker-forms-${theme}`, fx: scenario('wallets-only', { now: NOW }), context: { colorScheme: theme }, checkDevicePicker: theme, screens: ['welcome', 'overview', 'wallets', 'tools'] });
      jobs.push({ id: `device-picker-first-import-${theme}`, fx: scenario('empty-vault', { now: NOW }), context: { colorScheme: theme }, checkDevicePicker: theme, screens: ['welcome', 'overview', 'wallets'] });
      // first-box-run 07: the first import into an empty vault, from a Trezor, with the scan held
      // open by the job. The wallet exists once the import answered, its coins once the scan did.
      {
        const fx = scenario('empty-vault', { now: NOW }), full = scenario('wallets-only', { now: NOW }).routes, gate = { hold: null }, r = fx.routes;
        const coins = full['/api/wallets/old/utxos'], descriptor = `wpkh([${HW_STANDIN.FINGERPRINT}/84'/1'/0']${HW_STANDIN.PUB}/<0;1>/*)`;
        const stored = { ...full['/api/wallets'][0], source: 'trezor-browser', descriptor };
        r['/api/wallets/old/import-device'] = () => {
          r['/api/wallets'] = [stored]; r['/api/setup/status'] = { ...r['/api/setup/status'], source_wallet: true };
          return { wallet_id: 1, captured: [{ script_type: 'wpkh', account: 0, path: "m/84'/1'/0'", xpub: HW_STANDIN.PUB, fingerprint: HW_STANDIN.FINGERPRINT, descriptor }] };
        };
        r['/api/wallets/old/sync'] = () => {
          r['/api/wallets/old/utxos'] = coins; r['/api/setup/status'] = { ...r['/api/setup/status'], utxo_count: coins.length };
          return { utxos: coins.length, total_sats: coins.reduce((a, c) => a + c.amount_sats, 0), pruned: 0, suspicious: false, checked: 180 };
        };
        r['/api/wallets/old/sync/progress'] = { running: true, checked: 140, started_at: NOW || 1800000000 };
        jobs.push({ id: `import-readout-${theme}`, fx, context: { colorScheme: theme }, checkImportReadout: { theme, gate }, hwJs: HW_STANDIN.MODULE,
          initScript: () => Object.defineProperty(navigator, 'usb', { configurable: true, value: {} }),
          delays: url => (url.pathname === '/api/wallets/old/sync' ? gate.hold : 0), screens: ['welcome', 'overview', 'wallets'] });
      }
      // first-box-run 12: the destination's address check, by where the key came from.
      // 'device' is a row from before the vault recorded the device; 'ledger' is one with it.
      for (const src of ['device', 'ledger', 'pasted', 'multisig']) {
        const fx = scenario('wallets-only', { now: NOW }), r = fx.routes;
        if (src === 'ledger') r['/api/wallets'] = r['/api/wallets'].map(w => (w.role === 'new' ? { ...w, device: 'ledger' } : w));
        if (src === 'multisig') {
          r['/api/wallets'] = r['/api/wallets'].map(w => (w.role === 'new' ? { ...w, source: 'multisig', device: null, script_type: 'wsh', path: '2-of-3 P2WSH (BIP48)', descriptor: MS_DESCRIPTOR } : w));
          r['/api/wallets/new/addresses'] = { script_type: 'wsh', start: 0, addresses: ['a', 'b', 'c'].map(c => 'tb1q' + c.repeat(58)) };
        }
        if (src === 'pasted') r['/api/wallets'] = r['/api/wallets'].map(w => (w.role === 'new' ? { ...w, source: 'key', descriptor: `wpkh(${HW_STANDIN.PUB}/<0;1>/*)` } : w));
        jobs.push({ id: `verify-row-${src}-${theme}`, fx, context: { colorScheme: theme }, checkVerifyRow: { theme, source: src }, hwJs: HW_STANDIN.MODULE,
          initScript: () => Object.defineProperty(navigator, 'usb', { configurable: true, value: {} }), screens: ['welcome', 'overview', 'wallets'] });
      }
      jobs.push({ id: `device-picker-sign-dock-${theme}`, fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: theme }, checkDevicePicker: theme, screens: ['welcome', 'overview', 'sign'] });
    }
    jobs.push({ id: 'sign-workstation-phone-390', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, checkSignPhone: true, screens: ['welcome', 'overview', 'sign'] });
  }
  // Phase 3 Ticket 08: Pre-flight Start (2×2 with live Route health & single primary button) + Verified Completion (8+4, settled, settling, archived) in dark & light.
  {
    jobs.push({ id: 'start-preflight-dark', fx: scenario('ready-to-start', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkStartPreflight: 'dark', screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-preflight-light', fx: scenario('ready-to-start', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkStartPreflight: 'light', screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-verified-dark', fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkStartComplete: { kind: 'verified', theme: 'dark' }, screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-verified-light', fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkStartComplete: { kind: 'verified', theme: 'light' }, screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-settling-dark', fx: scenario('completed-verified', { now: NOW, settling: 2 }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkStartComplete: { kind: 'settling', theme: 'dark' }, screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-settling-light', fx: scenario('completed-verified', { now: NOW, settling: 2 }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkStartComplete: { kind: 'settling', theme: 'light' }, screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-archived-dark', fx: scenario('completed-partial', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkStartComplete: { kind: 'archived', theme: 'dark' }, screens: ['welcome', 'overview', 'start'] });
    jobs.push({ id: 'start-complete-archived-light', fx: scenario('completed-partial', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkStartComplete: { kind: 'archived', theme: 'light' }, screens: ['welcome', 'overview', 'start'] });
  }
  // Phase 4 Ticket 09: Overview 3-row 8+4 bento (dark/light/phone), unified fee math, conservative D124 buttons, and Change pace slide-over drawer (D127).
  {
    jobs.push({ id: 'overview-bento-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkOverviewBento: 'dark', screens: ['welcome', 'overview', 'timeline'] });
    jobs.push({ id: 'overview-bento-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkOverviewBento: 'light', screens: ['welcome', 'overview', 'timeline'] });
    jobs.push({ id: 'overview-bento-phone-390', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkOverviewPhone: true, screens: ['welcome', 'overview'] });
    jobs.push({ id: 'pace-drawer-inside-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkPaceDrawer: { mode: 'inside', theme: 'dark' }, screens: ['welcome', 'overview'] });
    jobs.push({ id: 'pace-drawer-inside-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkPaceDrawer: { mode: 'inside', theme: 'light' }, screens: ['welcome', 'overview'] });
  }
  // Phase 4 Ticket 10: Lean Timeline, 540px Transaction Inspector (Failed + interactive flow switch), phone 100% drawer, and D124 Stopped Inspector in dark & light.
  {
    const fxTlDark = scenario('running-mixed', { now: NOW });
    fxTlDark.routes['/api/settings/explorer'] = { explorer_base: 'https://192.168.1.171:63683/' };
    jobs.push({ id: 'timeline-inspector-dark', fx: fxTlDark, context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkTimelineInspector: { mode: 'failed', theme: 'dark' }, screens: ['welcome', 'overview', 'timeline'] });
    const fxTlLight = scenario('running-mixed', { now: NOW });
    fxTlLight.routes['/api/settings/explorer'] = { explorer_base: 'https://192.168.1.171:63683/' };
    jobs.push({ id: 'timeline-inspector-light', fx: fxTlLight, context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkTimelineInspector: { mode: 'failed', theme: 'light' }, screens: ['welcome', 'overview', 'timeline'] });
    jobs.push({ id: 'timeline-inspector-phone-390', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkTimelinePhone: true, screens: ['welcome', 'overview', 'timeline'] });
    jobs.push(addressUsedScenario({ id: 'timeline-stopped-d124-dark', explorerBase: 'https://192.168.1.171:63683/', extra: { context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', glowExpect: { mood: 'failed', color: 'rgb(42, 39, 36)', opacity: '0.12', wordRe: /stopped/i }, checkTimelineInspector: { mode: 'stopped', theme: 'dark' } } }));
    jobs.push(addressUsedScenario({ id: 'timeline-stopped-d124-light', explorerBase: 'https://192.168.1.171:63683/', extra: { context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', glowExpect: { mood: 'failed', color: 'rgb(221, 216, 206)', opacity: '0.18', wordRe: /stopped/i }, checkTimelineInspector: { mode: 'stopped', theme: 'light' } } }));
    // Ticket 11: Activity pill-filtered ledger, selected-row detail + Inspector jump, and unclipped Sends table at 1440px/1280px/phone.
    jobs.push({ id: 'activity-redesign-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkActivityRedesign: { theme: 'dark' }, screens: ['welcome', 'overview', 'activity'] });
    jobs.push({ id: 'activity-redesign-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkActivityRedesign: { theme: 'light' }, screens: ['welcome', 'overview', 'activity'] });
    jobs.push({ id: 'activity-redesign-phone-390', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkActivityPhone: true, screens: ['welcome', 'overview', 'activity'] });
  }
  // Detect my node readout + dedicated Connection screen (dark/light/phone), pure Wallets (healthy vs broken amber banner).
  {
    const threeCandidates = [
      { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs 0.10.5' },
      { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' },
      { kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', url: 'http://umbrel.local:3006', local: true, note: 'block 890,000' },
    ];
    const threeTried = [
      { kind: 'electrum', preset: 'startos', label: 'StartOS', address: '10.0.3.1:50001', answered: true },
      { kind: 'electrum', preset: 'localhost', label: 'This machine', address: '127.0.0.1:60601', answered: false },
      { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', address: 'umbrel.local:50001', answered: true },
      { kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', address: 'umbrel.local:3006', answered: true },
      { kind: 'explorer', preset: 'localhost', label: 'Local mempool', address: '127.0.0.1:3006', answered: false },
      { kind: 'explorer', preset: 'localhost', label: 'Local mempool', address: '127.0.0.1:4080', answered: false },
    ];
    // first-box-run 09: the connection test as a list of checks. The job holds the status request
    // open and answers the progress route with the board's record: 5 of 8 asked, 4 answered.
    for (const theme of ['dark', 'light']) {
      const fx = scenario('running-mixed', { now: NOW }), r = fx.routes, ch = r['/api/chain/status']();
      const pool8 = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map(c => 'tcp://' + c.repeat(56) + '.onion:50001');
      const srv = (i, tip, ms) => (tip ? { url: pool8[i], state: 'answered', tip_height: tip, detail: null, ms } : { url: pool8[i], state: 'failed', tip_height: null, detail: 'no answer in 20 s', ms });
      const open = (i, state) => ({ url: pool8[i], state, tip_height: null, detail: null, ms: null });
      const five = [srv(0, 927114, 4012), srv(1, 927114, 5230), srv(2, null, 20000), srv(3, 927114, 6800), srv(4, 927113, 9100)];
      const eight = [...five, srv(5, 927114, 11200), srv(6, null, 20000), srv(7, 927114, 12400)];
      const record = servers => ({ running: true, read: { ok: true, detail: 'electrs/0.12.1 responding · tip 927114 · network check ok', ms: 212 }, tor: { ok: true, verified: true, detail: 'exit 185.220.101.5', ms: 3100 }, servers });
      const gate = { hold: null, progress: null, done: { ...record(eight), running: false } };
      const refused = 'connect: Connection refused (os error 61)';
      gate.fail = () => { ch.electrum = { ok: false, detail: refused }; gate.progress = { ...gate.done, read: { ok: false, detail: refused, ms: 1240 } }; };
      gate.reset = () => {
        gate.hold = null; gate.progress = record([...five, open(5, 'waiting'), open(6, 'waiting'), open(7, 'waiting')]);
        ch.electrum = { ok: true, server_version: 'electrs/0.12.1', detail: 'electrs/0.12.1 responding · tip 927114 · network check ok' };
      };
      gate.reset();
      ch.broadcast = { ...ch.broadcast, pool: pool8, electrum: { ok: true, detail: '6 of 8 pool servers responding' },
        servers: eight.map(s => ({ url: s.url, ok: s.state === 'answered', genesis_ok: s.state === 'answered' ? true : null, tip_height: s.tip_height, detail: s.detail || 'tip ' + s.tip_height })) };
      r['/api/chain/status/progress'] = () => gate.progress;
      jobs.push({ id: `connection-checklist-${theme}`, fx, context: { colorScheme: theme }, checkConnChecklist: { theme, gate },
        delays: url => (url.pathname === '/api/chain/status' && url.searchParams.get('pool') === 'true' ? gate.hold : 0), screens: ['welcome', 'overview', 'connection'] });
    }
    {
      const refuse = { on: false }, fx = scenario('running-mixed', { now: NOW, chain: 'tor-unverified' }), status = fx.routes['/api/chain/status'];
      fx.routes['/api/chain/status'] = (...a) => (refuse.on ? { ...status(...a), proof: { state: 'red', detail: 'proxy connect timed out' } } : status(...a));
      jobs.push({ id: 'connection-tor-retries-run-out', fx, context: { colorScheme: 'dark' }, checkTorGaveUp: { refuse }, screens: ['welcome', 'overview', 'connection'] });
    }
    jobs.push({ id: 'connection-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', screens: ['welcome', 'overview', 'connection'] });
    jobs.push({ id: 'connection-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', screens: ['welcome', 'overview', 'connection'] });
    jobs.push({ id: 'connection-phone-390', fx: scenario('running-mixed', { now: NOW, detectCandidates: threeCandidates, detectTried: threeTried }), context: { colorScheme: 'dark' }, checkConnectionPhone: true, screens: ['welcome', 'overview', 'connection'] });
    const fxDetect = scenario('running-mixed', { now: NOW, detectCandidates: threeCandidates, detectTried: threeTried });
    jobs.push({ id: 'connection-detect-readout', fx: fxDetect, context: { colorScheme: 'dark' }, checkConnectionDetect: true, screens: ['welcome', 'overview', 'connection'] });
    const detectPhase = { current: 'error' };
    const fxStates = scenario('running-mixed', { now: NOW, chain: 'tor-unverified' });
    fxStates.routes['/api/chain/detect'] = (_url, body) => {
      fxStates.calls.detectPosts.push(body || {});
      if (detectPhase.current === 'error') return { status: 503, body: { error: 'internal probe timeout detail' } };
      return {
        probed_ms: 48,
        candidates: [],
        tried: [
          { kind: 'electrum', preset: 'localhost', label: 'This machine', address: '127.0.0.1:60601', answered: false },
          { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', address: 'umbrel.local:50001', answered: false },
          { kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', address: 'umbrel.local:3006', answered: false },
        ],
      };
    };
    jobs.push({ id: 'connection-detect-states', fx: fxStates, detectPhase, context: { colorScheme: 'dark' }, checkDetectStates: true, screens: ['welcome', 'overview', 'connection'] });
    const fxOnlyInUse = scenario('running-mixed', {
      now: NOW,
      detectCandidates: [
        { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs 0.10.5' },
      ],
      detectTried: [
        { kind: 'electrum', preset: 'startos', label: 'StartOS', address: '10.0.3.1:50001', answered: true },
        { kind: 'electrum', preset: 'localhost', label: 'This machine', address: '127.0.0.1:60601', answered: false },
        { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', address: 'umbrel.local:50001', answered: false },
      ],
    });
    const holdStatus = { on: false };
    const savingCandidates = [
      { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs 0.10.5' },
      { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' },
      { kind: 'electrum', preset: 'localhost', label: 'This machine', url: 'tcp://127.0.0.1:60601', local: true, note: 'electrs 0.10.5' },
      { kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', url: 'http://umbrel.local:3006', local: true, note: 'block 890,000' },
    ];
    const fxSaving = scenario('running-mixed', { now: NOW, detectCandidates: savingCandidates });
    jobs.push({
      id: 'connection-detect-saving',
      fx: fxSaving,
      holdStatus,
      delays: { '/api/chain/status': url => (holdStatus.on && url.searchParams.get('pool') === 'true' ? 1200 : 0) },
      context: { colorScheme: 'dark' },
      checkDetectSaving: true,
      screens: ['welcome', 'overview', 'connection'],
    });
    const fxSameServer = scenario('running-mixed', {
      now: NOW,
      network: 'Regtest',
      detectCandidates: [
        { kind: 'electrum', preset: 'localhost', label: 'This machine', url: 'tcp://127.0.0.1:60401', local: true, note: 'electrs 0.10.5' },
        { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' },
      ],
    });
    jobs.push({ id: 'connection-detect-same-server', fx: fxSameServer, context: { colorScheme: 'dark' }, checkDetectSameServer: true, screens: ['welcome', 'overview', 'connection'] });
    const fxStalePage = scenario('running-mixed', { now: NOW, detectCandidates: threeCandidates, detectTried: threeTried });
    jobs.push({ id: 'connection-detect-stale-page', fx: fxStalePage, context: { colorScheme: 'dark' }, checkDetectStalePage: true, screens: ['welcome', 'overview', 'connection'] });
    const fxSaveFailure = scenario('running-mixed', { now: NOW, detectCandidates: threeCandidates, detectTried: threeTried });
    fxSaveFailure.routes['/api/chain/node'] = (_url, body) => {
      fxSaveFailure.calls.nodePosts.push(body || {});
      return { status: 400, body: { error: 'node rejected by test' } };
    };
    jobs.push({ id: 'connection-detect-save-failure', fx: fxSaveFailure, context: { colorScheme: 'dark' }, checkDetectSaveFailure: true, screens: ['welcome', 'overview', 'connection'] });
    // first-box-run follow-ups 08: the box's node at a new port.
    const offered = { now: NOW, startos: true, offeredNode: 'tcp://10.0.3.1:50011' };
    jobs.push({ id: 'connection-offered-node-dark', fx: scenario('running-mixed', { ...offered, chain: 'node-down' }), context: { colorScheme: 'dark' }, checkOfferedNode: { down: true }, screens: ['welcome', 'overview', 'connection'] });
    const fxOffered = scenario('running-mixed', offered);
    fxOffered.routes['/api/chain/node'] = () => ({ status: 400, body: { error: 'node rejected by test' } });
    jobs.push({ id: 'connection-offered-node-light', fx: fxOffered, context: { colorScheme: 'light' }, checkOfferedNode: { down: false, refused: true }, screens: ['welcome', 'overview', 'connection'] });
    // first-box-run 10: the readout on StartOS (board tab E).
    {
      const link = 'https://unreasonablylongstartoshostnamewithouthyphens.local:49720/';
      const boxNode = { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs/0.12.1' };
      const boxMempool = link_url => ({ kind: 'explorer', preset: 'startos', label: 'StartOS mempool', url: 'http://10.0.3.1:49613', local: true, note: 'block 927,114', link_url });
      const slow = { '/api/chain/detect': 400 };
      for (const theme of ['dark', 'light']) {
        jobs.push({ id: `detect-startos-found-${theme}`, fx: scenario('running-mixed', { now: NOW, startos: true, detectCandidates: [boxNode, boxMempool(link)] }), delays: slow,
          context: { colorScheme: theme }, checkDetectE: { kind: 'startos-found', link }, screens: ['welcome', 'overview', 'connection'] });
      }
      jobs.push({ id: 'detect-startos-nolink-dark', fx: scenario('running-mixed', { now: NOW, startos: true, detectCandidates: [boxNode, boxMempool(null)] }), delays: slow,
        context: { colorScheme: 'dark' }, checkDetectE: { kind: 'startos-nolink' }, screens: ['welcome', 'overview', 'connection'] });
      jobs.push({ id: 'detect-startos-mempool-down-dark', delays: slow, context: { colorScheme: 'dark' }, checkDetectE: { kind: 'startos-mempool-down' }, screens: ['welcome', 'overview', 'connection'],
        fx: scenario('running-mixed', { now: NOW, startos: true, detectCandidates: [boxNode], detectTried: [
          { kind: 'electrum', preset: 'startos', label: 'StartOS', address: '10.0.3.1:50001', answered: true },
          { kind: 'explorer', preset: 'startos', label: 'StartOS mempool', address: '10.0.3.1:49613', answered: false }] }) });
      // Not on StartOS, a node answered: the five places that did not are one folded line.
      const umbrel = { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' };
      const miss = (kind, preset, label, address) => ({ kind, preset, label, address, answered: false });
      const fiveMissed = [miss('electrum', 'localhost', 'This machine', '127.0.0.1:50001'), { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', address: 'umbrel.local:50001', answered: true },
        miss('explorer', 'umbrel', 'Umbrel mempool', 'umbrel.local:3006'), miss('explorer', 'localhost', 'Local mempool', '127.0.0.1:3006'), miss('explorer', 'localhost', 'Local mempool', '127.0.0.1:4080'),
        miss('electrum', 'host_hint', 'This address', '192.168.1.20:50001')];
      for (const theme of ['dark', 'light']) {
        jobs.push({ id: `detect-elsewhere-fold-${theme}`, fx: scenario('running-mixed', { now: NOW, chain: 'tor-unverified', detectCandidates: [umbrel], detectTried: fiveMissed }), delays: slow,
          context: { colorScheme: theme }, checkDetectE: { kind: 'elsewhere-fold' }, screens: ['welcome', 'overview', 'connection'] });
      }
      jobs.push({ id: 'detect-elsewhere-fold-one-dark', fx: scenario('running-mixed', { now: NOW, chain: 'tor-unverified', detectCandidates: [umbrel], detectTried: fiveMissed.slice(0, 2) }), delays: slow,
        context: { colorScheme: 'dark' }, checkDetectE: { kind: 'elsewhere-fold-one' }, screens: ['welcome', 'overview', 'connection'] });
      // Nothing answered: the places stay listed. On StartOS the list is the saved node.
      const noneTried = [miss('electrum', 'localhost', 'This machine', '127.0.0.1:50001'), miss('electrum', 'umbrel', 'Umbrel', 'umbrel.local:50001'),
        miss('explorer', 'umbrel', 'Umbrel mempool', 'umbrel.local:3006'), miss('explorer', 'localhost', 'Local mempool', '127.0.0.1:3006'), miss('explorer', 'localhost', 'Local mempool', '127.0.0.1:4080')];
      for (const theme of ['dark', 'light']) {
        jobs.push({ id: `detect-none-${theme}`, fx: scenario('running-mixed', { now: NOW, chain: 'tor-unverified', detectTried: noneTried }), delays: slow,
          context: { colorScheme: theme }, checkDetectE: { kind: 'none' }, screens: ['welcome', 'overview', 'connection'] });
      }
      jobs.push({ id: 'detect-startos-none-dark', fx: scenario('running-mixed', { now: NOW, startos: true }), delays: slow,
        context: { colorScheme: 'dark' }, checkDetectE: { kind: 'startos-none' }, screens: ['welcome', 'overview', 'connection'] });
    }
    jobs.push({ id: 'connection-startos-tor-reads', fx: scenario('running-mixed', { now: NOW, startos: true, chain: 'tor-unverified' }), context: { colorScheme: 'dark' }, checkStartosTorReads: true, screens: ['welcome', 'overview', 'connection'] });
    jobs.push({ id: 'connection-detect-only-in-use', fx: fxOnlyInUse, context: { colorScheme: 'dark' }, checkDetectOnlyInUse: true, screens: ['welcome', 'overview', 'connection'] });
    jobs.push({ id: 'wallets-pure-healthy', fx: scenario('wallets-only', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', screens: ['welcome', 'overview', 'wallets'] });
    jobs.push({ id: 'wallets-broken-banner', fx: scenario('node-down', { now: NOW }), context: { colorScheme: 'dark' }, checkWalletsBrokenLink: true, screens: ['welcome', 'overview', 'wallets'] });
  }
  // Ticket 04 (connection-onboarding): 2-step post-create vault onboarding flow.
  {
    const obCandidates = [
      { kind: 'electrum', preset: 'umbrel', label: 'Umbrel', url: 'tcp://192.168.1.50:50001', local: true, note: 'electrs 0.10.5 · umbrel.local' },
      { kind: 'explorer', preset: 'umbrel', label: 'Umbrel mempool', url: 'http://umbrel.local:3006', local: true, note: 'block 890,000' },
    ];
    jobs.push({ id: 'onboarding-regtest-direct', fx: scenario('empty-vault', { now: NOW, network: 'Regtest', onboardingCompleted: false }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkOnboarding: { mode: 'regtest' }, screens: ['welcome', 'onboarding'] });
    // What a StartOS box can report: its own node and its Mempool, nothing else.
    const boxCandidates = [
      { kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs/0.12.1' },
      { kind: 'explorer', preset: 'startos', label: 'StartOS mempool', url: 'http://10.0.3.1:49613', local: true, note: 'block 927,114', link_url: 'https://recent-cleat.local:49720/' },
    ];
    const step2DetectFail = { on: false };
    const fxObStartosDark = scenario('empty-vault', { now: NOW, network: 'Bitcoin', startos: true, onboardingCompleted: false, detectCandidates: boxCandidates });
    const origObDetect = fxObStartosDark.routes['/api/chain/detect'];
    fxObStartosDark.routes['/api/chain/detect'] = (url, body) => {
      if (step2DetectFail.on) {
        fxObStartosDark.calls.detectPosts.push(body || {});
        return { status: 503, body: { error: 'step 2 detect probe failure' } };
      }
      return origObDetect(url, body);
    };
    jobs.push({ id: 'onboarding-mainnet-startos-dark', fx: fxObStartosDark, context: { colorScheme: 'dark' }, themeExpect: 'dark', checkOnboarding: { mode: 'mainnet-startos', checkResponsive: true, step2DetectFail }, screens: ['welcome', 'onboarding'] });
    jobs.push({ id: 'onboarding-mainnet-startos-light', fx: scenario('empty-vault', { now: NOW, network: 'Bitcoin', startos: true, offeredNode: 'tcp://10.0.3.1:50011', onboardingCompleted: false, detectCandidates: boxCandidates }), context: { colorScheme: 'light' }, themeExpect: 'light', checkOnboarding: { mode: 'mainnet-startos' }, screens: ['welcome', 'onboarding'] });
    // first-box-run 10 (E3): step 2 with the StartOS Mempool found.
    {
      const link = 'https://unreasonablylongstartoshostnamewithouthyphens.local:49720/';
      const found = link_url => [{ kind: 'electrum', preset: 'startos', label: 'StartOS', url: 'tcp://10.0.3.1:50001', local: true, note: 'electrs/0.12.1' },
        { kind: 'explorer', preset: 'startos', label: 'StartOS mempool', url: 'http://10.0.3.1:49613', local: true, note: 'block 927,114', link_url }];
      for (const flow of ['save', 'skip', 'nolink', 'step2', 'touched', 'emptied', 'none']) {
        const l = flow === 'nolink' ? null : link;
        jobs.push({ id: `onboarding-startos-mempool-${flow}`, fx: scenario('empty-vault', { now: NOW, network: 'Bitcoin', startos: true, onboardingCompleted: false, detectCandidates: flow === 'none' ? found(l).slice(0, 1) : found(l) }),
          context: { colorScheme: flow === 'skip' ? 'light' : 'dark' }, checkOnboarding: { mode: 'startos-mempool', flow, link: l }, screens: ['welcome', 'onboarding'] });
      }
    }
    jobs.push({ id: 'onboarding-mainnet-custom-skip', fx: scenario('empty-vault', { now: NOW, network: 'Bitcoin', chain: 'node-down', recoverOnSave: true, onboardingCompleted: false, detectCandidates: obCandidates }), context: { colorScheme: 'dark' }, checkOnboarding: { mode: 'mainnet-custom-skip' }, screens: ['welcome', 'onboarding'] });
    jobs.push({ id: 'onboarding-signet', fx: scenario('empty-vault', { now: NOW, network: 'Signet', onboardingCompleted: false, detectCandidates: obCandidates }), context: { colorScheme: 'dark' }, checkOnboarding: { mode: 'signet' }, screens: ['welcome', 'onboarding'] });
    jobs.push({ id: 'onboarding-existing-vault-skip', fx: scenario('wallets-only', { now: NOW, onboardingCompleted: true }), context: { colorScheme: 'dark' }, checkOnboarding: { mode: 'existing' }, screens: ['welcome', 'onboarding'] });
  }
  // Ticket 11: one sentence per screen, no limits banner, full limits at plan review / Start / Help, keyboard "why" toggles.
  jobs.push({ id: 'text-pass-headings-and-banner', fx: scenario('running-mixed', { now: NOW }), checkTextPass: true, screens: ['welcome', 'overview', 'wallets', 'plan', 'sign', 'start', 'timeline', 'activity', 'connection', 'tools', 'settings', 'help'] });
  jobs.push({ id: 'text-pass-limits-decision-points', fx: scenario('ready-to-start', { now: NOW }), checkLimitsDecision: true, screens: ['welcome', 'overview', 'plan', 'start', 'help'] });
  jobs.push({ id: 'text-pass-why-keyboard', fx: scenario('running-mixed', { now: NOW }), checkWhyKeyboard: true, screens: ['welcome', 'overview', 'wallets', 'tools'] });
  // Ticket 09 / D140: subtle state glow at bottom 40% (neutral mist on failed, no reddish wash).
  jobs.push({ id: 'glow-ember', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, glowExpect: { mood: 'failed', color: 'rgb(42, 39, 36)', opacity: '0.12', wordRe: /failed|conflicted/i }, screens: ['welcome', 'overview', 'timeline'] });
  jobs.push({ id: 'glow-sand', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, glowExpect: { mood: 'sign', color: 'rgb(232, 201, 154)', opacity: '0.12', wordRe: /to sign/i }, screens: ['welcome', 'overview', 'sign'] });
  jobs.push({ id: 'glow-schedule-dark', fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: 'dark' }, glowExpect: { mood: 'schedule', color: 'rgb(23, 21, 58)', opacity: '0.12', wordRe: /confirmed|done/i }, screens: ['welcome', 'overview'] });
  jobs.push({ id: 'glow-schedule-light', fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: 'light' }, glowExpect: { mood: 'schedule', color: 'rgb(183, 180, 232)', opacity: '0.18', wordRe: /confirmed|done/i }, screens: ['welcome', 'overview'] });
  // Phase 1 surfaces: opaque cards with 1px --border, controls with 1px --edge, accent discipline, compact tables, hero figures, and dark/light review screenshots.
  jobs.push({ id: 'surfaces-dark', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', screens: ['welcome', 'overview', 'timeline', 'activity', 'connection', 'tools', 'settings', 'help', 'wallets', 'plan', 'sign', 'start'] });
  jobs.push({ id: 'surfaces-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', screens: ['welcome', 'overview', 'timeline', 'activity', 'connection', 'tools', 'settings', 'help', 'wallets', 'plan', 'sign', 'start'] });
  // Ticket 13 + Phase 1 Ticket 03 + Living mark: screen-change focus-in, no false-0 count-up animations, colour-only hovers, logo unlock moment.
  jobs.push({ id: 'motion-and-logo', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkMotionAndLogo: true, screens: ['welcome', 'overview', 'timeline', 'activity'] });
  // Living mark Ticket 03: under way while sending with nothing wrong, one crest per send, cleared on lock, still under reduce motion.
  jobs.push({ id: 'living-mark-underway-and-crest', fx: scenario('running-clean', { now: NOW }), context: { colorScheme: 'dark' }, checkUnderwayAndCrest: true, screens: ['welcome', 'overview'] });
  // Living mark Ticket 04: unlock loader timing, failure, non-overview landings, cancel on lock/leave, M7 one-loop-per-screen, reduced motion.
  jobs.push({ id: 'living-mark-unlock-loader', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkUnlockLoader: true, screens: ['welcome', 'overview'] });
  // Living mark Ticket 05: wait line in pills, status lines, Connection panel, working buttons, never-list, Welcome, reduced motion.
  jobs.push({ id: 'living-mark-wait-line', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkWaitLine: true, screens: ['welcome', 'overview'] });
  // Living mark Ticket 06: empty states — at anchor on empty timeline, open water in empty activity log.
  jobs.push({ id: 'living-mark-empty-states', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'dark' }, checkEmptyStates: true, screens: ['welcome', 'overview'] });
  // Living mark Ticket 08: landfall on the verified completion card — once per verified migration, then the held still.
  jobs.push({ id: 'living-mark-landfall', fx: scenario('completed-verified', { now: NOW }), context: { colorScheme: 'dark' }, checkLandfall: true, screens: ['welcome', 'overview'] });
  // Living mark Ticket 09: theme switch keeps every running animation without resetting currentTime and updates ink colour.
  jobs.push({ id: 'living-mark-theme-switch', fx: scenario('running-clean', { now: NOW }), context: { colorScheme: 'dark' }, checkThemeSwitch: true, screens: ['welcome', 'overview'] });
  return ONLY.length ? jobs.filter(j => ONLY.some(o => j.id.includes(o))) : jobs;
}

(async () => {
  const jobs = buildJobs();
  if (!jobs.length) { console.error('no job matches UI_STATES_ONLY=' + ONLY.join(',')); process.exitCode = 2; return; }
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch({ headless: true });
  const t0 = Date.now(), done = [];
  try {
    const failed = r => Object.values(r.results).some(x => !x.ok && !x.known);
    const runOne = job => {
      const timeout = new Promise(resolve => setTimeout(() => resolve({ id: job.id, results: { timeout: { ok: false, message: `job exceeded ${JOB_TIMEOUT_MS / 1000}s` } }, ms: JOB_TIMEOUT_MS }), JOB_TIMEOUT_MS).unref());
      return Promise.race([runJob(browser, job).catch(e => ({ id: job.id, results: { job: { ok: false, message: String(e.message).split('\n')[0] } }, ms: 0 })), timeout]);
    };
    const queue = jobs.slice();
    await Promise.all(Array.from({ length: Math.min(WORKERS, jobs.length) }, async () => {
      for (let job = queue.shift(); job; job = queue.shift()) done.push(await runOne(job));
    }));
    // A job that failed beside others runs once more alone: the timing checks (animation
    // phases, the unlock loader's delay) read the wall clock, and a busy machine with few
    // cores stretches it. A real failure fails again; a pass on the second run is reported.
    for (let i = 0; i < done.length && !process.env.UI_STATES_NO_RETRY; i++) {
      if (!failed(done[i])) continue;
      const first = Object.entries(done[i].results).find(([, x]) => !x.ok && !x.known);
      const again = await runOne(jobs.find(j => j.id === done[i].id));
      if (!failed(again)) again.retried = `${first[0]}: ${first[1].message}`;
      done[i] = again;
    }
  } finally { await browser.close(); }
  done.sort((a, b) => jobs.findIndex(j => j.id === a.id) - jobs.findIndex(j => j.id === b.id));
  // The table: one row per job, one column per screen.
  const cols = [...SCREEN_IDS, 'onboarding', 'routes'], w = Math.max(...done.map(d => d.id.length)) + 1;
  const cell = r => r === undefined ? '  ·  ' : r.known ? 'known' : r.ok ? ' ok  ' : 'FAIL ';
  console.log('scenario'.padEnd(w) + cols.map(c => c.padEnd(5).slice(0, 5)).join('') + '  first failure');
  let failures = 0;
  for (const d of done) {
    const first = cols.map(c => d.results[c]).find(r => r && !r.ok) || Object.values(d.results).find(r => !r.ok) || cols.map(c => d.results[c]).find(r => r && r.known);
    if (first && !first.known) failures++;
    console.log(d.id.padEnd(w) + cols.map(c => cell(d.results[c])).join('') + '  ' + (first ? `${Object.keys(d.results).find(k => d.results[k] === first)}: ${first.message}` : `(${(d.ms / 1000).toFixed(1)}s)${d.retried ? ` passed alone on a second run; first run: ${d.retried}` : ''}`));
  }
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  fs.writeFileSync(path.join(OUT, 'report.json'), JSON.stringify({ at: new Date().toISOString(), seconds: +secs, now: NOW || null, jobs: done }, null, 1));
  const retried = done.filter(d => d.retried).length;
  console.log(`\n${done.length} jobs, ${done.length - failures} ok${retried ? ` (${retried} on a second run alone)` : ''}, ${failures} failed · ${secs}s · screenshots and report.json under ${path.relative(process.cwd(), OUT)}`);
  if (failures) process.exitCode = 1;
})().catch(error => { console.error(error); process.exitCode = 1; });
