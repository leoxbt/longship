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
const { chromium } = require('playwright');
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
  r['/api/wallets/old/sync'] = { utxos: coins.length, total_sats: coins.reduce((a, c) => a + c.amount_sats, 0) };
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
class Failure extends Error {}
const check = (ok, msg) => { if (!ok) throw new Failure(msg); };
const eq = (a, b, what) => check(a === b, `${what}: got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`);
const same = (a, b, what) => eq(JSON.stringify(a), JSON.stringify(b), what);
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
      check(head.includes(`${e.value.total} BTC planned · ${e.value.pct}% of the value has arrived`), `overview value header: "${head}"`);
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
    await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state !== 'testing', null, { timeout: 5000 });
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

    if (cfg.mode === 'regtest') {
      eq(await visible(page, '#ob-step-ind-1'), true, 'onboarding regtest: step 1 indicator visible');
      eq(await visible(page, '#ob-step-ind-2'), false, 'onboarding regtest: step 2 indicator hidden on regtest');
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'ok', 'onboarding regtest: local defaults auto-verify');
      eq(await text(page, '#connect-status-title'), 'Connection works', 'onboarding regtest: verified summary title');
      eq(await visible(page, '#conn-editor'), false, 'onboarding regtest: editor collapsed when defaults pass');
      eq(await visible(page, '#connect-edit-toggle'), true, 'onboarding regtest: Edit connection toggle visible');
      eq(await visible(page, '#connect-retest'), true, 'onboarding regtest: Test again visible');
      eq(await visible(page, '#conn-detect'), false, 'onboarding regtest: readout hidden while collapsed and idle');
      eq(await visible(page, '#connect-head-actions #conn-detect-btn'), true, 'onboarding regtest: quiet Detect my node trigger in strip');
      eq(await count(page, '#conn-detect-btn'), 1, 'onboarding regtest: only one #conn-detect-btn exists');
      eq(await count(page, '#connect-head-actions #conn-detect-btn svg'), 0, 'onboarding regtest: strip trigger has no icon');
      eq(await text(page, '#ob-next-btn'), 'Continue to Wallets →', 'onboarding regtest: primary CTA continues directly to Wallets');
      eq(await page.locator('#ob-next-btn').isDisabled(), false, 'onboarding regtest: Continue to Wallets enabled');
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
      // Failing initial connection auto-expands the readout and Read/Send form inline (no presets).
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'bad', 'onboarding custom: failing defaults report bad');
      eq(await visible(page, '#conn-editor'), true, 'onboarding custom: failing defaults expand editor inline');
      eq(await visible(page, '#conn-detect'), true, 'onboarding custom: readout visible above form when editor open');
      eq(await page.getAttribute('#conn-detect', 'data-state'), 'idle', 'onboarding custom: readout starts idle');
      eq(await visible(page, '#conn-detect #conn-detect-btn'), true, 'onboarding custom: Detect my node button sits in readout');
      eq(await count(page, '#connect-head-actions #conn-detect-btn'), 0, 'onboarding custom: no strip trigger when editor open');
      eq(await visible(page, '#connect-head-startos'), true, 'onboarding custom: StartOS badge shown in strip even when failing');
      eq(await page.locator('#ob-next-btn').isDisabled(), true, 'onboarding custom: Continue disabled while failing');
      // Refresh mid-onboarding returns cleanly to onboarding until completed.
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
      await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state !== 'testing', null, { timeout: 5000 });
      eq(await visible(page, '#s-onboarding'), true, 'onboarding custom: refresh mid-onboarding returns to onboarding');
      eq(await page.locator('#nav button.nv[data-step="1"]').isDisabled(), true, 'onboarding custom: move steps remain gated after refresh');
      // Detect my node -> 1 node answered (not in use, pool saved) -> one click on Use for reads saves and tests at once -> recovers and unlocks Continue (no Save & test click).
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
      eq(fx.calls.detectPosts.length, 1, 'onboarding custom: Detect my node calls POST /api/chain/detect on click');
      eq(await text(page, '#conn-detect .nd-say'), '1 node answered', 'onboarding custom: single non-active node summary');
      await page.locator('#conn-detect [data-detect-apply="electrum"]').first().click();
      await page.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'ok', null, { timeout: 5000 });
      await page.waitForFunction(() => document.querySelector('#conn-detect .nd-row[data-detect-kind="electrum"] .nd-tag')?.textContent.trim() === 'in use', null, { timeout: 5000 });
      eq(fx.calls.nodePosts.length, 1, 'onboarding custom: Use for reads posts once to /api/chain/node');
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
      }), 'onboarding custom: POST /api/chain/node body matches literal pool and flags');
      eq(await visible(page, '#conn-editor'), false, 'onboarding custom: editor collapses after one-click rescue succeeds');
      eq(await text(page, '#conn-detect .nd-row[data-detect-kind="electrum"] .nd-tag'), 'in use', 'onboarding custom: rescued row ends as in use');
      eq(await page.locator('#ob-next-btn').isDisabled(), false, 'onboarding custom: Continue enabled after one click on Use for reads');
      await page.locator('#ob-next-btn').click();
      await page.waitForSelector('#ob-step-2:not(.hidden)', { timeout: 5000 });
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
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'ok', 'onboarding startos: defaults auto-verify');
      eq(await text(page, '#connect-status-title'), 'Connection works', 'onboarding startos: verified summary title');
      eq(await visible(page, '#connect-head-startos'), true, 'onboarding startos: StartOS badge shown in verified summary');
      eq(await visible(page, '#conn-editor'), false, 'onboarding startos: editor collapsed when defaults pass');
      eq(await visible(page, '#connect-edit-toggle'), true, 'onboarding startos: Edit connection toggle visible');
      eq(await visible(page, '#connect-retest'), true, 'onboarding startos: Test again visible');
      eq(await visible(page, '#conn-detect'), false, 'onboarding startos: readout hidden while collapsed and idle');
      eq(await visible(page, '#connect-head-actions #conn-detect-btn'), true, 'onboarding startos: quiet Detect my node trigger in strip');
      eq(await count(page, '#conn-detect-btn'), 1, 'onboarding startos: only one #conn-detect-btn exists');
      eq(await count(page, '#connect-head-actions #conn-detect-btn svg'), 0, 'onboarding startos: strip trigger has no icon');
      const stripOrder = await page.evaluate(() => {
        const d = document.getElementById('conn-detect-btn'), e = document.getElementById('connect-edit-toggle');
        return !!(d && e && d.parentElement === e.parentElement && (d.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING));
      });
      eq(stripOrder, true, 'onboarding startos: quiet Detect my node sits before Edit connection in strip');
      eq(await page.locator('#conn-detect-btn').evaluate(el => el.classList.contains('qt') && el.classList.contains('sm')), true, 'onboarding startos: strip trigger uses btn qt sm');
      if (cfg.checkResponsive) {
        for (const [label, w, h] of [['tablet-step1-idle', 768, 1024], ['phone-step1-idle', 390, 844]]) {
          await page.setViewportSize({ width: w, height: h });
          const r1 = await page.evaluate(() => {
            const b = document.getElementById('conn-detect-btn');
            return { overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, h: b ? Math.round(b.getBoundingClientRect().height) : 0 };
          });
          check(r1.overflow <= 1, `onboarding ${label}: zero horizontal overflow (${r1.overflow}px)`);
          check(r1.h >= 44, `onboarding ${label}: strip Detect my node >=44px (got ${r1.h}px)`);
        }
        await page.setViewportSize({ width: 1440, height: 1000 });
      }
      eq(await text(page, '#ob-next-btn'), 'Continue →', 'onboarding startos: primary CTA is Continue →');
      eq(await page.locator('#ob-next-btn').isDisabled(), false, 'onboarding startos: Continue enabled');
      // Sidebar remains functional: user can visit Help & privacy and return cleanly to onboarding.
      await page.locator('#nav button.nv[data-s="help"]').click();
      await page.waitForSelector('#s-help:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#onboarding-return-banner'), true, 'onboarding: Return to setup banner shown when visiting Help');
      await page.locator('#onboarding-return-btn').click();
      await page.waitForSelector('#s-onboarding:not(.hidden)', { timeout: 5000 });
      eq(await visible(page, '#onboarding-return-banner'), false, 'onboarding: Return to setup banner hidden on onboarding screen');
      // Run Detect my node in Step 1 so readout opens under strip and detected Mempool candidate carries forward into Step 2.
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"] .nd-row[data-detect-kind="explorer"]', { timeout: 5000 });
      eq(await visible(page, '#conn-detect'), true, 'onboarding startos: readout opens under strip after click');
      eq(await count(page, '#connect-head-actions #conn-detect-btn'), 0, 'onboarding startos: strip trigger hidden once readout opens');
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
      // StartOS 10.0.3.1 note present in Explorer card.
      check(/10\.0\.3\.1/.test(await text(page, '#ob-explorer-startos-note')), 'onboarding mainnet step 2: StartOS 10.0.3.1 browser-link note visible');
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
      eq(await page.locator('#ob-explorer-base').inputValue(), 'http://umbrel.local:3006', 'onboarding mainnet step 2: Mempool chip fills Explorer URL');
      // Dollar values radio cards: Off default, Manual, Fetch over Tor, My own mempool instance.
      eq(await page.locator('input[name="ob-price-mode"]:checked').inputValue(), 'off', 'onboarding mainnet step 2: Dollar values defaults to Off');
      await page.locator('input[name="ob-price-mode"][value="mempool"]').check();
      eq(await visible(page, '#ob-price-mempool-row'), true, 'onboarding mainnet step 2: My own mempool URL input visible');
      eq(await page.locator('#ob-price-custom').inputValue(), 'http://umbrel.local:3006', 'onboarding mainnet step 2: My own mempool auto-suggests detected local Mempool URL');
      // M12: failing "Detect local mempool" in Step 2 keeps the earlier mempool chip visible while Step 1's readout enters error state.
      if (cfg.step2DetectFail) {
        cfg.step2DetectFail.on = true;
        await page.locator('#ob-detect-mempool-btn').click();
        await page.waitForFunction(() => /Could not detect local mempool/i.test(document.getElementById('ob-detect-mempool-status')?.textContent || ''), null, { timeout: 5000 });
        eq(fx.calls.detectPosts.length, 2, 'onboarding step 2 detect failure: Detect local mempool posts POST /api/chain/detect');
        eq(await visible(page, '#ob-mempool-chips [data-ob-fill-explorer="http://umbrel.local:3006"]'), true, 'onboarding step 2 detect failure: earlier mempool chip stays visible');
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
      eq(await page.locator('#ob-explorer-base').inputValue(), 'http://umbrel.local:3006', 'onboarding mainnet step 2: draft preserved across Back/Continue');
      if (cfg.step2DetectFail) {
        eq(await visible(page, '#ob-mempool-chips [data-ob-fill-explorer="http://umbrel.local:3006"]'), true, 'onboarding step 2 detect failure: earlier mempool chip still visible after returning from Step 1');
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
      eq(fx.calls.explorerPosts[1].explorer_base, 'http://umbrel.local:3006', 'onboarding save: valid explorer URL persisted');
      eq(fx.calls.pricePosts.length, 1, 'onboarding save: POST /api/settings/price called');
      eq(fx.calls.pricePosts[0].mode, 'fetch', 'onboarding save: mempool price mode posts mode=fetch');
      eq(fx.calls.pricePosts[0].source, 'http://umbrel.local:3006', 'onboarding save: mempool price source persisted');
      eq(fx.calls.onboardingPosts.length, 1, 'onboarding save: POST /api/settings/onboarding called');
      eq(await visible(page, '#wz-step-1'), true, 'onboarding save: lands on pure Wallets');
      eq(await page.locator('#tab-move').isDisabled(), false, 'onboarding save: #tab-move unlocked after onboarding completes');
      eq(await page.getAttribute('#tab-move', 'aria-disabled'), null, 'onboarding save: #tab-move clears aria-disabled');
      return;
    }

    if (cfg.mode === 'signet') {
      eq(await page.getAttribute('#connect-apply', 'data-state'), 'ok', 'onboarding signet: defaults auto-verify');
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
      eq(fx.calls.explorerPosts.length, 1, 'onboarding signet save: saves Explorer URL');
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
    eq(await visible(page, '#connect-edit-toggle'), false, 'connection: Edit connection toggle hidden on dedicated connection screen');
    eq(await visible(page, '#conn-detect'), true, 'connection: detect readout visible');
    eq(await page.getAttribute('#conn-detect', 'data-state'), 'idle', 'connection: detect readout starts idle');
    eq(await page.getAttribute('#conn-detect', 'aria-label'), 'Detect my node', 'connection: detect readout labelled Detect my node');
    eq(await visible(page, '#conn-detect #conn-detect-btn'), true, 'connection: Detect my node button sits in idle readout');
    eq(await count(page, '#conn-detect-btn'), 1, 'connection: only one #conn-detect-btn exists');
    eq(await count(page, '#connect-head-actions #conn-detect-btn'), 0, 'connection: no Detect my node trigger in strip on Connection page');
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
      // StartOS local node badge shows in the strip on the Connection page (M8).
      eq(await visible(page, '#connect-head-startos'), true, 'connection detect: StartOS local node badge visible in strip for 10.0.3.1 local node');
      // Idle sentence (with StartOS), status region role, and idle height <= 56 px at 1440 px.
      eq(await page.getAttribute('#conn-detect .nd-say', 'role'), 'status', 'connection detect: head sentence is a status region');
      eq(await text(page, '#conn-detect .nd-say'), 'Running your own node? Longship can check this machine, StartOS and umbrel.local for it. Private addresses only, and no wallet data is sent.', 'connection detect: StartOS idle sentence exact');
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
      eq(await text(page, '#conn-detect .nd-also'), 'no answer from 127.0.0.1:60601 · 127.0.0.1:3006 · 127.0.0.1:4080', 'connection detect: missed places line literal');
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
      eq(await visible(page, '#connect-head-startos'), true, 'connection detect (dirty): StartOS badge stays visible in draft state');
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
    if (ctx.job.checkDetectOnlyInUse) {
      // Single answering node that is already the saved node -> "Your node answered. It is the one in use."
      await page.locator('#conn-detect-btn').click();
      await page.waitForSelector('#conn-detect[data-state="done"]', { timeout: 5000 });
      eq(await text(page, '#conn-detect .nd-say'), 'Your node answered. It is the one in use.', 'detect only-in-use: summary exact');
      eq(await count(page, '#conn-detect .nd-row'), 1, 'detect only-in-use: 1 row rendered');
      eq(await text(page, '#conn-detect .nd-row .nd-tag'), 'in use', 'detect only-in-use: row reads in use');
      eq(await count(page, '#conn-detect .nd-row button'), 0, 'detect only-in-use: no button on saved row');
      eq(await text(page, '#conn-detect .nd-also'), 'no answer from 127.0.0.1:60601 · umbrel.local:50001', 'detect only-in-use: missed places line exact');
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
              check(/Source wallet imported \(2-of-3 multisig\)/.test(await text(page, '#old-msg')), `wallets/source ms: import result: "${await text(page, '#old-msg')}"`);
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
          await page.waitForFunction(a => document.getElementById('new-first-addr')?.textContent === a, a, { timeout: 3000 }).catch(() => { throw new Failure('wallets/destination: the first receive address was not derived'); });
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
    await page.waitForFunction(() => document.querySelectorAll('#dial-chart polyline.ln.off').length === 2 || /Estimate unavailable/.test(document.getElementById('dial-preview').textContent), null, { timeout: 5000 }).catch(() => {});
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
          check(new RegExp(`^${e.avail}\\s*of ${e.avail} available ${plural(e.avail, 'coin', 'coins')} selected`).test(hl), `plan/coins headline: "${hl}"`);
          eq(await count(page, '#coin-preview-bars .cb'), Math.min(5, e.n), 'plan/coins: compact top-5 preview bars');
          if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) await page.locator('#coins-disclosure > summary').click();
          eq(await count(page, '#coin-chart g.coin'), e.bars, 'plan/coins: one bar per coin (60 at most)');
          eq(await count(page, 'input.pick'), e.listed, 'plan/coins: the ten largest listed');
          eq(await count(page, '#coin-chart g.coin.planned'), Math.min(60, e.planned), 'plan/coins: planned coins marked');
          if (e.planned) check((await text(page, '#coins-facts')).includes(`${e.planned} already in the plan`), 'plan/coins facts: planned count');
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
      else {
        eq(await count(page, '#dial-chart svg.wb-trade'), 1, 'plan/pace: the trade-off chart');
        eq(await count(page, '#dial-chart .wb-mark-pt'), 3, 'plan/pace: one marker per panel');
        eq(await count(page, '#dial-chart polyline.ln.off'), 2, 'plan/pace: the other shape as a fainter line');
        check(new RegExp(`${e.coins}\\s*${plural(e.coins, 'transaction', 'transactions')}`).test(await text(page, '#dial-preview')), `plan/pace preview counts the coins: "${(await text(page, '#dial-preview')).slice(0, 120)}"`);
        // D125: the typical length and the range, never the one dry run alone; the band behind it.
        check(/to finish · usually \S/.test(await text(page, '#dial-preview')), `plan/pace: the preview names the usual range: "${(await text(page, '#dial-preview')).slice(0, 120)}"`);
        eq(await count(page, '#dial-chart polygon.band'), 1, 'plan/pace: the 8-in-10 band on the duration panel');
        check(/usually finishes/.test(await text(page, '#dial-guide')), 'plan/pace: the guidance speaks of the usual length');
        const isLocked = !!statusPlan && statusPlan.status === 'approved';
        if (isLocked) {
          const wantDial = String((statusPlan.pace && statusPlan.pace.dial) || statusPlan.dial);
          eq(await page.locator('#dial').isDisabled(), true, 'plan/pace: locked plan disables pace slider');
          eq(await page.locator('#split-coins').isDisabled(), true, 'plan/pace: locked plan disables output shape radio');
          eq(await page.locator('#whole-coins').isDisabled(), true, 'plan/pace: locked plan disables whole-coin radio');
          eq(await page.locator('#min-output').isDisabled(), true, 'plan/pace: locked plan disables smallest output');
          eq(await page.locator('#fee-lo').isDisabled(), true, 'plan/pace: locked plan disables lower fee input');
          eq(await page.locator('#fee-hi').isDisabled(), true, 'plan/pace: locked plan disables upper fee input');
          eq(await page.locator('#dial').inputValue(), wantDial, 'plan/pace: locked plan syncs pace slider');
          eq(await text(page, '#dial-v'), wantDial, 'plan/pace: locked plan syncs pace readout');
        } else {
          await page.locator('#dial').fill('9'); eq(await text(page, '#dial-v'), '9', 'plan/pace: dial moves');
          await page.locator('#dial').fill('5');
        }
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
    await page.locator('#sign-list tr.c-row').first().click();
    eq(await count(page, '#sign-list tr.c-detail'), 0, 'sign: no inline detail expansion in signing queue');
    eq(await visible(page, '#sign-selected-card'), true, 'sign: selected transaction card visible');
    check(await count(page, '#sign-selected-card [data-copy]') >= 2, 'sign: inputs and outputs copyable in selected card');
    const selectedId = await page.locator('#sign-list tr.c-row.sel').getAttribute('data-tx');
    await page.evaluate(() => loadSign());
    eq(await page.locator('#sign-list tr.c-row.sel').getAttribute('data-tx'), selectedId, 'sign: selected row survives a refresh');
    eq(await count(page, '#batch-psbts .psbt-row'), e.psbts, 'sign: prepared PSBTs listed');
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
      check((await text(page, `#batch-psbts .psbt-row[data-psbt-tx="${t.id}"]`)).includes(`${t.have} of ${t.need} signatures`), 'sign ms: the prepared PSBT carries its count');
      check(await visible(page, `#batch-psbts [data-psbt-download="${t.id}"]`) && await visible(page, `#batch-psbts [data-psbt-copy="${t.id}"]`), 'sign ms: Download .psbt and Copy visible');
      const help = await text(page, `#batch-psbts .psbt-row[data-psbt-tx="${t.id}"] .psbt-row-help`);
      check((t.have ? /Sign with your second cosigner in Sparrow, then paste again/ : /Sign it in Sparrow — one cosigner or all 2/).test(help), `sign ms card guidance: "${help}"`);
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
  const page = await context.newPage();
  const pageErrors = [], consoleErrors = [], unmocked = [];
  page.on('pageerror', e => pageErrors.push(e.message));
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
      if (url.pathname.startsWith('/hw/')) return route.abort();
      if (url.pathname === '/api/vault/status') return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...activeFx.routes['/api/vault/status'], unlocked: state.getUnlocked() }) });
      const r = respond(activeFx, url, req);
      if (!r) { unmocked.push(req.method() + ' ' + url.pathname + url.search); return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'not mocked: ' + url.pathname }) }); }
      if ((url.pathname === '/api/vault/create' || url.pathname === '/api/vault/open') && r.status === 200) state.setUnlocked(true);
      if (url.pathname === '/api/vault/lock' && r.status === 200) state.setUnlocked(false);
      const rawDelay = delays && (typeof delays === 'function' ? delays(url, req) : delays[url.pathname]);
      const delayMs = typeof rawDelay === 'function' ? rawDelay(url, req) : rawDelay;
      if (delayMs > 0) {
        await new Promise(resolve => setTimeout(resolve, delayMs));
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
          const dockBtns = [...document.querySelectorAll('#plan-phone-dock button')].map(b => {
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
          const left = document.querySelector('#wz-6 .plan-rev-left').getBoundingClientRect();
          const right = document.querySelector('#wz-6 .plan-rev-right').getBoundingClientRect();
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
        check(rev.rightLeft > rev.leftRight, `plan review (${cfg.theme}/${cfg.pace}): 8+4 right column sits right of left column (${JSON.stringify(rev)})`);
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
        // Switch through all 3 dock tabs cleanly and check dropzone in External tab.
        await page.locator('#sign-tab-ext').click();
        eq(await visible(page, '#psbt-dropzone'), true, `sign workstation (${theme}): .psbt dropzone visible in External tab`);
        eq(await visible(page, '#batch-signed'), true, `sign workstation (${theme}): paste textarea visible in External tab`);
        await page.locator('#sign-tab-usb').click();
        eq(await visible(page, '#usb-device-card'), true, `sign workstation (${theme}): USB Trezor card visible in USB tab`);
        await page.locator('#sign-tab-prep').click();
        await shot(`sign-workstation-${theme}`, 1440);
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
        const surf = await page.evaluate(({ scr, expected }) => {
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

        // 3. Connection panel (#connect-status-wrap under #connect-apply[data-state="testing"]) on #s-connection and onboarding step 1.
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
            const c0 = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(c0.hasWait, true, 'wait-line (#connect-status-wrap t0): .ls-wait present while testing');
            eq(c0.waitW, 28, 'wait-line (#connect-status-wrap t0): 28px slot');
            check(c0.waitOpacity < 0.05, `wait-line (#connect-status-wrap t0): opacity 0 initially (got ${c0.waitOpacity})`);
            eq(c0.dotVis, false, 'wait-line (#connect-status-wrap t0): status dot hidden while testing');
            await subPage.waitForTimeout(700);
            const c1 = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(c1.waitOpacity, 1, 'wait-line (#connect-status-wrap t700): opacity 1 after 700ms');
            eq(c1.textLeft, c0.textLeft, `wait-line (#connect-status-wrap t700): words x unchanged (${c0.textLeft} -> ${c1.textLeft})`);
            await subPage.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'ok', null, { timeout: 3000 });
            const cDone = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(cDone.hasWait, false, 'wait-line (#connect-status-wrap done): .ls-wait gone');
            eq(cDone.dotVis, true, 'wait-line (#connect-status-wrap done): status dot restored');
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
            await subPage.waitForSelector('#s-onboarding:not(.hidden) #connect-apply[data-state="testing"]', { timeout: 3000 });
            const ob0 = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(ob0.hasWait, true, 'wait-line (onboarding #connect-status-wrap t0): .ls-wait present while testing');
            eq(ob0.dotVis, false, 'wait-line (onboarding #connect-status-wrap t0): dot hidden while testing');
            await subPage.waitForFunction(() => document.getElementById('connect-apply')?.dataset.state === 'ok', null, { timeout: 3000 });
            const obDone = await measureWaitEl(subPage, '#connect-status-wrap');
            eq(obDone.hasWait, false, 'wait-line (onboarding #connect-status-wrap done): .ls-wait gone');
            eq(obDone.dotVis, true, 'wait-line (onboarding #connect-status-wrap done): dot restored');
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
            eq(d0.text, 'Checking this machine, StartOS and umbrel.local…', 'wait-line (#conn-detect .nd-say t0): checking sentence exact');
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
          const before = await subPage.evaluate(({ rootSel, lineSel }) => {
            const root = document.querySelector(rootSel);
            const anims = root ? root.getAnimations({ subtree: true }).filter(a => a.playState === 'running' && a.effect && a.effect.getTiming().iterations === Infinity) : [];
            window.__themeSwitchAnims = anims.map(a => ({ anim: a, time: Number(a.currentTime) || 0, name: a.animationName || '' }));
            const line = document.querySelector(lineSel);
            return {
              count: anims.length,
              names: window.__themeSwitchAnims.map(x => x.name).sort(),
              minTime: anims.length ? Math.min(...window.__themeSwitchAnims.map(x => x.time)) : 0,
              ink: line ? (line.tagName.toLowerCase() === 'path' ? getComputedStyle(line).stroke : getComputedStyle(line).color) : '',
            };
          }, { rootSel, lineSel });
          check(before.count >= minAnims, `theme-switch (${label} before): expected >=${minAnims} looping animations (got ${before.count}: ${before.names.join(',')})`);
          check(before.minTime >= 100, `theme-switch (${label} before): animations should be past 100ms before switching (minTime=${Math.round(before.minTime)}ms)`);

          await subPage.locator(`#sidebar-theme button[data-theme-choice="${toTheme}"]`).click();
          await subPage.waitForTimeout(250);

          const after = await subPage.evaluate(({ rootSel, lineSel }) => {
            const root = document.querySelector(rootSel);
            const nowAnims = root ? root.getAnimations({ subtree: true }) : [];
            const checks = (window.__themeSwitchAnims || []).map(x => ({
              name: x.name,
              sameObj: nowAnims.includes(x.anim),
              running: x.anim.playState === 'running',
              beforeTime: Math.round(x.time),
              afterTime: Math.round(Number(x.anim.currentTime) || 0),
              monotonic: (Number(x.anim.currentTime) || 0) > x.time,
            }));
            const line = document.querySelector(lineSel);
            return {
              theme: document.documentElement.getAttribute('data-theme'),
              checks,
              ink: line ? (line.tagName.toLowerCase() === 'path' ? getComputedStyle(line).stroke : getComputedStyle(line).color) : '',
            };
          }, { rootSel, lineSel });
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
  for (const route of ROUTE_FAILURE_TARGETS) jobs.push({ id: `route-failures:${route}`, fx: scenario('running-mixed', { now: NOW, fail: route }) });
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
  jobs.push({ id: 'settings-light', fx: scenario('running-mixed', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkSettings: true, screens: ['welcome', 'overview', 'settings', 'help'] });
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
  }
  // Phase 2 Ticket 06: Plan Saved review (8+4 desktop dark/light, inside usual range without Redraw, outside usual range with Redraw).
  {
    jobs.push({ id: 'plan-review-usual-dark', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkPlanReview: { theme: 'dark', pace: 'usual', redraw: false }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-usual-light', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkPlanReview: { theme: 'light', pace: 'usual', redraw: false }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-outside-dark', fx: scenario('signing-in-progress', { now: NOW, paceDraw: 'longer', paceRedraw: 'available' }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkPlanReview: { theme: 'dark', pace: 'longer', redraw: true }, screens: ['welcome', 'overview', 'plan'] });
    jobs.push({ id: 'plan-review-outside-light', fx: scenario('signing-in-progress', { now: NOW, paceDraw: 'longer', paceRedraw: 'available' }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkPlanReview: { theme: 'light', pace: 'longer', redraw: true }, screens: ['welcome', 'overview', 'plan'] });
  }
  // Phase 3 Ticket 07: Signing Workstation (8+4 desktop dark/light with sticky Signing dock, plus 390px phone bottom sheet).
  {
    jobs.push({ id: 'sign-workstation-dark', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'dark' }, themeExpect: 'dark', checkSurfaces: 'dark', checkSignWorkstation: 'dark', screens: ['welcome', 'overview', 'sign'] });
    jobs.push({ id: 'sign-workstation-light', fx: scenario('signing-in-progress', { now: NOW }), context: { colorScheme: 'light' }, themeExpect: 'light', checkSurfaces: 'light', checkSignWorkstation: 'light', screens: ['welcome', 'overview', 'sign'] });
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
    const step2DetectFail = { on: false };
    const fxObStartosDark = scenario('empty-vault', { now: NOW, network: 'Bitcoin', onboardingCompleted: false, detectCandidates: obCandidates });
    const origObDetect = fxObStartosDark.routes['/api/chain/detect'];
    fxObStartosDark.routes['/api/chain/detect'] = (url, body) => {
      if (step2DetectFail.on) {
        fxObStartosDark.calls.detectPosts.push(body || {});
        return { status: 503, body: { error: 'step 2 detect probe failure' } };
      }
      return origObDetect(url, body);
    };
    jobs.push({ id: 'onboarding-mainnet-startos-dark', fx: fxObStartosDark, context: { colorScheme: 'dark' }, themeExpect: 'dark', checkOnboarding: { mode: 'mainnet-startos', checkResponsive: true, step2DetectFail }, screens: ['welcome', 'onboarding'] });
    jobs.push({ id: 'onboarding-mainnet-startos-light', fx: scenario('empty-vault', { now: NOW, network: 'Bitcoin', onboardingCompleted: false, detectCandidates: obCandidates }), context: { colorScheme: 'light' }, themeExpect: 'light', checkOnboarding: { mode: 'mainnet-startos' }, screens: ['welcome', 'onboarding'] });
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
    for (let i = 0; i < done.length; i++) {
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
