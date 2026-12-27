#!/usr/bin/env node
// e2e-regtest-pace.cjs — the live check of D126 (changing the pace of a running plan) on
// regtest, along the path a box takes: a plan started and partly sent by one binary, the
// vault then opened by the binary that can change the pace.
//
// What it does
//   1. With --old-bin (default: the same binary as phase 2): create a vault, import two new
//      Bitcoin Core descriptor wallets' tpubs, fund 5 coins (--scale N), plan at pace 8,
//      sign every PSBT with `bitcoin-cli walletprocesspsbt`, Start, send two transactions
//      (one window opened at a time with /plan/reschedule, the rest left a day apart) and
//      mine them. Stop that server.
//   2. Start the new binary on the same vault folder and open the vault.
//      - GET /plan/pace: the plan's pace 8, the waiting sends, nothing in flight.
//      - Change the pace to 4 through the real page (Start & track → Change pace → move the
//        dial → Apply → confirm). D127: the times the page lists are read first, and the
//        plan's windows afterwards equal them exactly. Every waiting send has a fresh window
//        in the future; the sent ones, the txids and every other column are as they were;
//        every reader agrees.
//      - Watch the heartbeat: nothing goes out before its new window opens.
//      - kill -9, restart, reopen: the new windows and the pace on record survive.
//      - Pause, change to pace 3 (the card's schedule, by API): the engine stays paused; resume.
//      - Finish: each remaining window opened with /plan/reschedule, sent by the heartbeat,
//        mined; the plan completes and verifies against the chain.
//   A phase table prints at the end; the exit code is non-zero on any failed check.
//
// Run (from the repo root; Chromium needs to run outside a sandbox):
//   scripts/regtest-stack.sh up && cargo build -p longship
//   NODE_PATH=<dir with playwright> node scripts/e2e-regtest-pace.cjs [--old-bin <path>] [--scale 5] [--port 8823]
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');

let chromium;
try { ({ chromium } = require('playwright')); }
catch (e) { console.error('playwright is not on the module path — run with NODE_PATH=<directory containing playwright>'); process.exit(2); }

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt; };
const SCALE = Math.max(3, +opt('--scale', 5));
const PORT = +opt('--port', 8823);
const ROOT = path.resolve(__dirname, '..');
const TARGET = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
const NEW_BIN = path.join(TARGET, 'debug', 'longship');
const OLD_BIN = path.resolve(opt('--old-bin', NEW_BIN));
const OUT = path.join(TARGET, 'e2e-regtest-pace');
const RUN = path.join(OUT, 'run');
const DATADIR = process.env.BITCOIN_REGTEST_DATADIR || path.join(os.homedir(), '.bitcoin-regtest');
const CLI = ['/opt/homebrew/bin/bitcoin-cli', '/opt/homebrew/opt/bitcoin/bin/bitcoin-cli', '/usr/local/opt/bitcoin/bin/bitcoin-cli'].find(p => fs.existsSync(p)) || 'bitcoin-cli';
const ELECTRS_PORT = 60401;
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const OLD = `pace-old-${STAMP}`, NEW = `pace-new-${STAMP}`, VAULT = `pace-${STAMP}`;
const PASSWORD = `regtest-pace-Vault-${STAMP}-7Qx`;

const t0 = Date.now();
const stamp = () => ((Date.now() - t0) / 1000).toFixed(1).padStart(6) + 's';
const log = (...a) => console.log(stamp(), ...a);
const results = [];
let phase = 'preflight', failures = 0;
const setPhase = name => { phase = name; log(`== ${name}`); };
function check(what, ok, detail = '') {
  results.push({ phase, what, ok: !!ok });
  if (!ok) { failures++; log(`  FAIL ${what}${detail ? ' — ' + detail : ''}`); }
  else log(`  ok   ${what}${detail ? ' — ' + detail : ''}`);
  return !!ok;
}
function must(what, ok, detail = '') { if (!check(what, ok, detail)) throw new Error(`${phase}: ${what} — ${detail}`); }
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, what, timeoutMs = 30000, everyMs = 300) {
  const end = Date.now() + timeoutMs; let last;
  while (Date.now() < end) { try { last = await fn(); if (last) return last; } catch (e) { last = e; } await sleep(everyMs); }
  throw new Error(`timed out after ${timeoutMs / 1000}s waiting for ${what}${last instanceof Error ? ' (last error: ' + last.message + ')' : ''}`);
}
const now = () => Math.floor(Date.now() / 1000);
const btc8 = sats => (sats / 1e8).toFixed(8);

function cli(wallet, ...args) {
  const out = execFileSync(CLI, ['-regtest', `-datadir=${DATADIR}`, ...(wallet ? [`-rpcwallet=${wallet}`] : []), ...args.map(String)],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try { return JSON.parse(out); } catch { return out; }
}
function electrum(method, params = []) {
  return new Promise((resolve, reject) => {
    const s = net.connect(ELECTRS_PORT, '127.0.0.1'); let buf = '';
    s.setTimeout(5000, () => { s.destroy(); reject(new Error('electrs did not answer within 5 s')); });
    s.on('connect', () => s.write(JSON.stringify({ id: 1, method, params }) + '\n'));
    s.on('data', d => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { s.destroy(); try { resolve(JSON.parse(buf.slice(0, i))); } catch (e) { reject(e); } } });
    s.on('error', reject);
  });
}
let mineTo;
async function mine(n = 1) {
  cli('miner', 'generatetoaddress', n, mineTo);
  const height = cli(null, 'getblockcount');
  await until(async () => (await electrum('blockchain.headers.subscribe')).result.height >= height, `electrs to index block ${height}`, 60000);
  return height;
}
function descriptorOf(wallet) {
  const d = cli(wallet, 'listdescriptors').descriptors.find(x => x.desc.startsWith('wpkh(') && !x.internal);
  const m = /^wpkh\(\[([0-9a-f]{8})\/84h\/1h\/0h\]([a-zA-Z0-9]+)\/0\/\*\)(#\w+)?$/.exec(d.desc);
  if (!m) throw new Error(`unexpected descriptor from ${wallet}: ${d.desc}`);
  return { fingerprint: m[1], tpub: m[2] };
}

// ---------- the longship server ----------
let TOKEN, server;
async function api(p, opts = {}) {
  // Every vault route wants the open vault session named (vault-and-scan-follow-ups 06): the
  // generation /vault/status gives, read for each request so a lock, an open and a restart are followed.
  const session = await fetch(`http://127.0.0.1:${PORT}/api/vault/status`, { headers: { 'x-longship-token': TOKEN } }).then(s => s.json()).catch(() => ({}));
  const r = await fetch(`http://127.0.0.1:${PORT}/api${p}`, { ...opts, headers: { 'x-longship-token': TOKEN, 'x-longship-vault': String(session.generation), 'content-type': 'application/json', ...(opts.headers || {}) } });
  const text = await r.text(); let body; try { body = JSON.parse(text); } catch { body = text; }
  if (!r.ok && !opts.allowError) throw new Error(`${opts.method || 'GET'} ${p} → ${r.status} ${typeof body === 'object' ? JSON.stringify(body) : body}`);
  return opts.full ? { status: r.status, body } : body;
}
const post = (p, body = {}, o = {}) => api(p, { method: 'POST', body: JSON.stringify(body), ...o });
async function startServer(bin, label) {
  const tokenFile = path.join(RUN, 'token');
  fs.rmSync(tokenFile, { force: true });
  const logFd = fs.openSync(path.join(OUT, `server-${label}.log`), 'a');
  server = spawn(bin, ['--network', 'regtest', '--port', String(PORT), '--vault-dir', path.join(RUN, 'vaults'), '--token-file', tokenFile, '--tick-secs', '2'],
    { cwd: RUN, stdio: ['ignore', logFd, logFd], env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'info' } });
  await until(() => fs.existsSync(tokenFile) && fs.readFileSync(tokenFile, 'utf8').trim(), 'the token file');
  TOKEN = fs.readFileSync(tokenFile, 'utf8').trim();
  await until(async () => (await fetch(`http://127.0.0.1:${PORT}/health`)).ok, `the server on :${PORT}`);
  log(`  ${label} server up (${bin})`);
}
async function stopServer(signal) {
  const s = server; if (!s || s.exitCode !== null) return;
  const done = new Promise(r => s.once('exit', r));
  s.kill(signal); await done;
  await until(async () => { try { await fetch(`http://127.0.0.1:${PORT}/health`); return false; } catch { return true; } }, 'the port to free', 15000);
}
// Every row as the store holds it: id → {state, txid, not_before, not_after}.
async function rows() { const m = new Map(); for (const t of await api('/txs')) m.set(t.id, t); return m; }
async function openOneWindow() {
  for (let attempt = 0; attempt < 8; attempt++) {
    await post('/plan/reschedule', { start_offset_secs: 1, spacing_secs: 86400, window_secs: 7200 });
    const txs = await api('/txs'), t = now();
    const open = txs.filter(x => x.state === 'signed' && x.not_before <= t + 1);
    if (open.length === 1) return open[0].id;
  }
  throw new Error('could not lay a schedule with exactly one open window');
}
const SENT = ['broadcasting', 'confirming', 'confirmed'];
const waitSent = id => until(async () => SENT.includes((await rows()).get(id).state), `tx ${id} to be sent`, 30000);

async function main() {
  log(`live pace check on regtest · ${SCALE} coins · port ${PORT}`);
  log(`  phase 1 binary: ${OLD_BIN}`);
  log(`  phase 2 binary: ${NEW_BIN}`);
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(path.join(RUN, 'vaults'), { recursive: true });

  setPhase('preflight');
  must('both binaries present', fs.existsSync(OLD_BIN) && fs.existsSync(NEW_BIN));
  const info = cli(null, 'getblockchaininfo');
  must('bitcoind is regtest', info.chain === 'regtest', `height ${info.blocks}`);
  const tip = (await electrum('blockchain.headers.subscribe')).result.height;
  must('electrs is at the tip', tip >= info.blocks, `electrs ${tip}`);
  must('miner wallet loaded', cli(null, 'listwallets').includes('miner'));
  mineTo = cli('miner', 'getnewaddress');

  setPhase('funding');
  for (const w of [OLD, NEW]) cli(null, '-named', 'createwallet', `wallet_name=${w}`, 'descriptors=true');
  const oldKey = descriptorOf(OLD), newKey = descriptorOf(NEW);
  const pay = {};
  for (let i = 0; i < SCALE; i++) pay[cli(OLD, 'getnewaddress', '', 'bech32')] = btc8(150_000 + i * 37_013);
  cli('miner', 'sendmany', '', JSON.stringify(pay));
  await mine(1);
  must('coins confirmed on the old wallet', cli(OLD, 'listunspent').length === SCALE);

  // ---- phase 1: the old binary starts the plan and sends two ----
  setPhase('phase 1: plan, sign, start, send two (old binary)');
  await startServer(OLD_BIN, 'old');
  await post('/vault/create', { name: VAULT, password: PASSWORD, network: 'regtest' });
  await post('/chain/node', { electrum_url: `tcp://127.0.0.1:${ELECTRS_PORT}`, local: true, tor_enabled: false });
  await post('/wallets/old/import', { xpub: oldKey.tpub, fingerprint: oldKey.fingerprint, script_type: 'wpkh' });
  await post('/wallets/old/sync');
  await post('/wallets/new/import', { xpub: newKey.tpub, fingerprint: newKey.fingerprint, script_type: 'wpkh' });
  must('every coin found', (await api('/wallets/old/utxos')).length === SCALE);
  await post('/plan/generate', { dial: 8, fee_range_sat_per_vb: [2, 4] });
  await post('/plan/review');
  await post('/txs/build-all');
  const awaiting = await api('/txs/awaiting');
  const signed = awaiting.items.map(i => { const r = cli(OLD, 'walletprocesspsbt', i.psbt); if (!r.complete) throw new Error('Core could not sign'); return r.psbt; });
  await post('/txs/submit-batch', { items: signed.map(result => ({ result })) });
  const N = (await api('/txs')).length;
  must('every transaction signed', (await api('/txs')).every(t => t.state === 'signed' && t.txid), `${N} transactions`);
  await post('/plan/start');
  for (let k = 0; k < 2; k++) { const id = await openOneWindow(); await waitSent(id); log(`  sent tx ${id}`); }
  await mine(1);
  // Leave the rest a day apart, as a slow plan would be.
  await post('/plan/reschedule', { start_offset_secs: 86400, spacing_secs: 86400, window_secs: 7200 });
  const beforeSwap = await rows();
  must('two sent, the rest waiting', [...beforeSwap.values()].filter(t => SENT.includes(t.state)).length === 2);
  await stopServer('SIGTERM');

  // ---- phase 2: the new binary opens the same vault ----
  setPhase('phase 2: the new binary opens the vault');
  await startServer(NEW_BIN, 'new');
  await post('/vault/open', { name: VAULT, password: PASSWORD });
  const p0 = await api('/plan/pace');
  check('the pace route reads the old vault', p0.dial === 8 && p0.original_dial === 8 && p0.changed_at === null, JSON.stringify(p0));
  check('the waiting sends are counted', p0.waiting === N - 2 && p0.in_flight === 0 && p0.can_change === true, `${p0.waiting} waiting`);
  const before = await rows();
  check('the schedule is as the old binary left it', [...before.values()].every(t => t.not_before === beforeSwap.get(t.id).not_before && t.state === beforeSwap.get(t.id).state));

  setPhase('change the pace through the page');
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1050 } });
  const pageErrors = []; page.on('pageerror', e => pageErrors.push(e.message));
  await page.goto(`http://127.0.0.1:${PORT}/#token=${TOKEN}`);
  await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 30000 });
  await page.waitForSelector('#s-dash:not(.hidden)', { timeout: 15000 });
  const startReady = page.waitForResponse(r => /\/api\/setup\/status(\?|$)/.test(r.url()) && r.ok(), { timeout: 15000 });
  await page.locator('#nav button.nv[data-s="wizard"][data-step="4"]').click();
  await page.waitForSelector('#wz-8:not(.hidden)', { timeout: 15000 });
  await startReady;
  try { await page.waitForSelector('#wz-pace-btn', { state: 'visible', timeout: 15000 }); }
  catch (e) { await page.screenshot({ path: path.join(OUT, 'no-pace-button.png'), fullPage: true }); throw e; }
  await page.click('#wz-pace-btn');
  await page.waitForFunction(() => document.getElementById('pace-v').textContent === '8', null, { timeout: 10000 });
  check('the card opens at pace 8 with Apply off', await page.locator('#pace-apply').isDisabled());
  const tShown = now();
  await page.locator('#pace-dial').fill('4');
  await page.waitForFunction(() => /This schedule/.test(document.getElementById('pace-preview').textContent), null, { timeout: 10000 });
  const said = await page.textContent('#pace-preview');
  check('the card leads with the schedule', /This schedule: first send \S.*, last send \S.*\(its window closes \S/.test(said), said);
  check('the usual range follows at pace 4', new RegExp(`Usual range at pace 4, ${N - 2} sends`).test(said), said);
  // D127: the times the page shows — what Apply must write.
  const shown = await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => [+li.dataset.opens, +li.dataset.closes]));
  const sortPairs = a => a.map(w => w.join(':')).sort();
  check('the page lists one time per waiting send', shown.length === N - 2, JSON.stringify(shown));
  await page.screenshot({ path: path.join(OUT, 'pace-card.png'), fullPage: true });
  const tClick = now();
  await page.click('#pace-apply');
  await page.waitForSelector('#dlg-title');
  const dlgBody = await page.textContent('#dlg-body');
  check('the confirmation names the move and its exact times', /Move \d+ sends to pace 4\?/.test(await page.textContent('#dlg-title')) && /First send \S.*, last send \S.*; its window closes \S/.test(dlgBody) && /stay the same/.test(dlgBody), dlgBody);
  await page.screenshot({ path: path.join(OUT, 'pace-confirm.png') });
  await page.click('#dlg-yes');
  await page.waitForFunction(() => /Pace changed from 8 to 4/.test(document.getElementById('pace-msg').textContent), null, { timeout: 15000 });
  await page.screenshot({ path: path.join(OUT, 'pace-done.png'), fullPage: true });
  const after = await rows();
  const waiting = [...before.values()].filter(t => t.state === 'signed').map(t => t.id);
  check('the plan\'s windows are exactly the times the page showed', JSON.stringify(sortPairs(waiting.map(id => [after.get(id).not_before, after.get(id).not_after]))) === JSON.stringify(sortPairs(shown)),
    JSON.stringify({ shown: sortPairs(shown), plan: sortPairs(waiting.map(id => [after.get(id).not_before, after.get(id).not_after])) }));
  check('every waiting send has a fresh window in the future', waiting.every(id => after.get(id).not_before >= tShown + 17 && after.get(id).not_before !== before.get(id).not_before && after.get(id).not_after > after.get(id).not_before));
  // The heartbeat may move a sent row along (broadcasting → confirming) meanwhile; the pace
  // change itself touches no txid, no waiting row's state and no sent row's window.
  const diffs = [...before.values()].filter(t => {
    const a = after.get(t.id);
    return a.txid !== t.txid || (waiting.includes(t.id) ? a.state !== 'signed' : a.not_before !== t.not_before || a.not_after !== t.not_after || !SENT.includes(a.state));
  }).map(t => `tx ${t.id}: ${t.state}/${t.txid?.slice(0, 8)}/${t.not_before} → ${after.get(t.id).state}/${after.get(t.id).txid?.slice(0, 8)}/${after.get(t.id).not_before}`);
  check('txids, the waiting sends\' state and the sent sends\' windows untouched', diffs.length === 0, diffs.join('; ') || `${before.size} rows`);
  const st = await api('/setup/status');
  check('the pace on record is 4, created at 8', st.plan.pace.dial === 4 && st.plan.pace.original_dial === 8 && st.plan.pace.changed_at >= tClick, JSON.stringify(st.plan.pace));
  const firstNew = Math.min(...waiting.map(id => after.get(id).not_before));
  check('the next window the status reports is the first new one', st.next_window_opens_at === firstNew, `${st.next_window_opens_at} vs ${firstNew}`);
  const ev = (await api('/events?kind=plan.repaced&limit=5')).events.filter(e => e.kind === 'plan.repaced');
  check('the change is in the log', ev.length === 1 && /from_dial=8 to_dial=4/.test(ev[0].detail), ev[0]?.detail);

  setPhase('nothing leaves before its new window');
  const watchUntil = Math.min(now() + 20, firstNew + 25);
  while (now() < watchUntil) {
    const r = await rows();
    for (const id of waiting) {
      const t = r.get(id);
      if (SENT.includes(t.state)) must(`tx ${id} went out no earlier than its window`, now() >= t.not_before, `window ${t.not_before}, now ${now()}`);
    }
    await sleep(1000);
  }
  check('watched the heartbeat', true, firstNew <= now() ? 'the first new window opened during the watch' : `first new window in ${firstNew - now()} s`);

  setPhase('kill -9 and restart');
  const snap = await rows();
  await stopServer('SIGKILL');
  await startServer(NEW_BIN, 'new-restart');
  await post('/vault/open', { name: VAULT, password: PASSWORD });
  const back = await rows();
  check('the new windows survive a crash', [...snap.values()].every(t => back.get(t.id).not_before === t.not_before || SENT.includes(back.get(t.id).state)));
  const p1 = await api('/plan/pace');
  check('the pace on record survives', p1.dial === 4 && p1.original_dial === 8, JSON.stringify({ dial: p1.dial, original: p1.original_dial }));

  setPhase('paused stays paused');
  await post('/engine/pause');
  const shown3 = await api('/plan/pace?dial=3');
  const apply3 = { dial: 3, card: shown3.card, draw_id: shown3.draw.id };
  const r3 = await post('/plan/pace', apply3);
  check('the change goes through while paused', r3.dial === 3 && r3.paused === true, JSON.stringify(r3));
  check('the engine is still paused', (await api('/engine/status')).paused === true);
  const same = await post('/plan/pace', apply3, { allowError: true, full: true });
  check('the same pace again is refused', same.status === 409, JSON.stringify(same.body));
  await post('/engine/resume');

  setPhase('finish the plan');
  for (;;) {
    const left = [...(await rows()).values()].filter(t => t.state === 'signed');
    if (!left.length) break;
    const id = await openOneWindow(); await waitSent(id); log(`  sent tx ${id}`);
  }
  await mine(7);
  const done = await until(async () => { const p = (await api('/setup/status')).plan; return p.status === 'completed' ? p : null; }, 'the plan to complete', 120000, 1000);
  check('the plan completed and verified', done.verification && done.verification.status === 'verified', JSON.stringify(done.verification));
  const received = cli(NEW, 'getbalances').mine.trusted;
  check('the new wallet holds the funds', received > 0, `${received} BTC`);
  check('no page errors', pageErrors.length === 0, pageErrors.join(' | '));
  await browser.close();
}

main().catch(e => { failures++; log(`ABORT ${e.message}`); }).finally(async () => {
  try { await stopServer('SIGTERM'); } catch { /* already gone */ }
  for (const w of [OLD, NEW]) { try { cli(null, 'unloadwallet', w); } catch { /* not loaded */ } }
  console.log('\nphase · checks');
  const by = new Map(); for (const r of results) { const x = by.get(r.phase) || { ok: 0, fail: 0 }; r.ok ? x.ok++ : x.fail++; by.set(r.phase, x); }
  for (const [p, x] of by) console.log(`  ${x.fail ? 'FAIL' : 'ok  '} ${p} — ${x.ok} ok${x.fail ? `, ${x.fail} failed` : ''}`);
  console.log(`\n${failures ? 'FAILED' : 'PASSED'} in ${((Date.now() - t0) / 1000).toFixed(0)}s · logs and screenshots in ${OUT}`);
  process.exit(failures ? 1 : 0);
});
