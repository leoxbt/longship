#!/usr/bin/env node
// e2e-regtest.cjs — the live end-to-end run on regtest: one real migration through the real
// server and the real browser UI, from the welcome screen to the verified outcome, with every
// screen checked against the chain (bitcoin-cli) and the audit trail (/plan/journey, /events).
//
// What it covers
//   - two NEW Bitcoin Core descriptor wallets (e2e-old-<ts>, e2e-new-<ts>) whose account tpubs
//     are imported into longship. The old one holds 10 uneven coins on addresses of their own
//     (--scale N for more) and 8 more on three shared addresses, funded in mined batches. Five
//     of its addresses, two of the shared ones among them, were spent from before (key-exposure);
//   - the real UI: create the vault on the welcome screen (Regtest), Connect (own node,
//     Save & test must pass), Source (paste tpub: coins found), Destination (paste tpub: first
//     address matches Core), Coins (chart + list, counts match the funding), Pace (dial, trade-
//     off chart, create plan), Review (headline matches /plan/detail), Sign (prepare, download
//     and copy the PSBTs through the external-signer path, sign each with
//     `bitcoin-cli -rpcwallet=e2e-old walletprocesspsbt`, paste back, "N of N signed and
//     held"), Start & track (press Start through the real dialog);
//   - the migration driven by the real heartbeat (--tick-secs, default 2): one window opened
//     at a time with /plan/reschedule, blocks mined with generatetoaddress, and at each phase
//     — sent, in the mempool, in a block / confirmed, watched six blocks — the Overview, the
//     Timeline (journey steps, punch card, value strip, schedule marks) and the Activity
//     console are read and compared with bitcoin-cli and /plan/journey;
//   - a dead server for one send (the beat reports the outage, then the restore), a server
//     that rejects one transaction three times (the row fails, the Overview offers Retry, the
//     real Retry button re-sends it), pause / resume (nothing moves while paused; the manual
//     tick button says so), the completed + verified outcome, the six-block watch.
//   - key exposure (key-exposure 12): the source card, the coin list and the API name exactly the
//     addresses the chain shows a spend from; one tick takes all coins of an address; the plan
//     has "Send key-visible coins first" on, one send per address; Change pace midway, through
//     the real card, after which the heartbeat sends the first one at the window the card showed;
//     the completion screen says what moved off visible keys. At the end the BLOCKS are read
//     (scripts/fixtures/chain-audit.cjs, bitcoind only): no transaction combines two addresses,
//     each address left in one transaction, every key-visible address before every other one. At
//     the start the same reading of a bad history made with Core must find each of those faults.
//   Screenshots per phase land in <target>/e2e-regtest/shots/; a phase table prints at the end
//   and the exit code is non-zero on any failed check or page error.
//
// How the failures are forced: the UI's "own node" points at a tiny TCP proxy this script runs
// on 127.0.0.1:60499 in front of electrs (60401). The proxy passes everything through, except
// that for one send it can be "dead" (connections dropped) or "reject" (the
// blockchain.transaction.broadcast request is rewritten so the node refuses it). Nothing in
// the app is mocked; electrs and bitcoind answer every other call for real.
//
// Run (from the repo root; Chromium needs to run outside a sandbox):
//   scripts/regtest-stack.sh up
//   cargo build -p longship
//   NODE_PATH=<directory containing playwright> node scripts/e2e-regtest.cjs [--scale 40]
//       [--port 8821] [--tick-secs 2] [--keep-server]
// Needs: the regtest stack (scripts/regtest-stack.sh up), the longship binary at
// $CARGO_TARGET_DIR/debug/longship (default target/debug/longship), Playwright with Chromium,
// bitcoin-cli, Node 20+. Runtime: about 5 minutes at the default scale, up to 4 of them
// waiting for the window Change pace set; 2 minutes more at --scale 40.
// It creates Core wallets with an e2e- prefix (unloaded at the end, kept on disk) and spends
// from the "miner" wallet only; the stack is left running.
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { chainAudit, keysShownIn, provesItCanFail, spendCoins } = require('./fixtures/chain-audit.cjs');

let chromium;
try { ({ chromium } = require('playwright')); }
catch (e) { console.error('playwright is not on the module path — run with NODE_PATH=<directory containing playwright>'); process.exit(2); }

// ---------- arguments & paths ----------
const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt; };
const SCALE = Math.max(1, +opt('--scale', 10));
const PORT = +opt('--port', 8821);
const TICK = +opt('--tick-secs', 2);
const KEEP_SERVER = argv.includes('--keep-server');
const ROOT = path.resolve(__dirname, '..');
const TARGET = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
const BIN = path.join(TARGET, 'debug', 'longship');
const OUT = path.join(TARGET, 'e2e-regtest');
const SHOTS = path.join(OUT, 'shots');
const RUN = path.join(OUT, 'run');
const DATADIR = process.env.BITCOIN_REGTEST_DATADIR || path.join(os.homedir(), '.bitcoin-regtest');
const CLI = ['/opt/homebrew/bin/bitcoin-cli', '/opt/homebrew/opt/bitcoin/bin/bitcoin-cli', '/usr/local/opt/bitcoin/bin/bitcoin-cli'].find(p => fs.existsSync(p)) || 'bitcoin-cli';
const ELECTRS_PORT = 60401, PROXY_PORT = 60499;
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const OLD = `e2e-old-${STAMP}`, NEW = `e2e-new-${STAMP}`, CONTROL = `e2e-control-${STAMP}`, VAULT = `e2e-${STAMP}`;
const PASSWORD = `regtest-e2e-Vault-${STAMP}-7Qx`;

// ---------- bookkeeping ----------
const t0 = Date.now();
const stamp = () => ((Date.now() - t0) / 1000).toFixed(1).padStart(6) + 's';
const log = (...a) => console.log(stamp(), ...a);
const results = [];
let phase = 'preflight', failures = 0, shotN = 0;
const setPhase = name => { phase = name; log(`== ${name}`); };
function check(what, ok, detail = '') {
  results.push({ phase, what, ok: !!ok, detail: String(detail) });
  if (!ok) { failures++; log(`  FAIL ${what}${detail ? ' — ' + detail : ''}`); }
  else log(`  ok   ${what}${detail ? ' — ' + detail : ''}`);
  return !!ok;
}
function must(what, ok, detail = '') { if (!check(what, ok, detail)) throw new Error(`${phase}: ${what} — ${detail}`); }
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, what, timeoutMs = 20000, everyMs = 250) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    try { last = await fn(); if (last) return last; } catch (e) { last = e; }
    await sleep(everyMs);
  }
  throw new Error(`timed out after ${timeoutMs / 1000}s waiting for ${what}${last instanceof Error ? ' (last error: ' + last.message + ')' : ''}`);
}
const now = () => Math.floor(Date.now() / 1000);
const btc8 = sats => (sats / 1e8).toFixed(8);

// ---------- bitcoin-cli ----------
function cli(wallet, ...args) {
  const out = execFileSync(CLI, ['-regtest', `-datadir=${DATADIR}`, ...(wallet ? [`-rpcwallet=${wallet}`] : []), ...args.map(String)],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28 }).trim();
  try { return JSON.parse(out); } catch { return out; }
}
function electrum(method, params = [], port = ELECTRS_PORT) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    let buf = '';
    s.setTimeout(5000, () => { s.destroy(); reject(new Error('electrs did not answer within 5 s')); });
    s.on('connect', () => s.write(JSON.stringify({ id: 1, method, params }) + '\n'));
    s.on('data', d => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { s.destroy(); try { resolve(JSON.parse(buf.slice(0, i))); } catch (e) { reject(e); } } });
    s.on('error', reject);
  });
}
let mineTo;
async function waitElectrsTip() {
  const height = cli(null, 'getblockcount');
  await until(async () => (await electrum('blockchain.headers.subscribe')).result.height >= height, `electrs to index block ${height}`, 60000, 300);
}
async function mine(n = 1) {
  cli('miner', 'generatetoaddress', n, mineTo);
  await waitElectrsTip();
  return cli(null, 'getblockcount');
}

// ---------- the proxy in front of electrs ----------
function startProxy() {
  const st = { mode: 'pass', rejected: 0, connections: 0, sockets: new Set() };
  const server = net.createServer(client => {
    st.connections++;
    if (st.mode === 'dead') { client.destroy(); return; }
    const up = net.connect(ELECTRS_PORT, '127.0.0.1');
    st.sockets.add(client); st.sockets.add(up);
    let buf = '';
    client.on('data', chunk => {
      if (st.mode !== 'reject') { up.write(chunk); return; }
      buf += chunk.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        let line = buf.slice(0, i); buf = buf.slice(i + 1);
        try {
          const j = JSON.parse(line); let hit = false;
          for (const r of Array.isArray(j) ? j : [j]) if (r && r.method === 'blockchain.transaction.broadcast') { r.params = ['00']; hit = true; st.rejected++; }
          if (hit) line = JSON.stringify(j);
        } catch { /* not JSON: forward as-is */ }
        up.write(line + '\n');
      }
    });
    up.on('data', d => client.write(d));
    const done = () => { client.destroy(); up.destroy(); st.sockets.delete(client); st.sockets.delete(up); };
    for (const s of [client, up]) { s.on('close', done); s.on('error', done); }
  });
  st.set = mode => { st.mode = mode; log(`  proxy → ${mode}`); if (mode === 'dead') for (const s of st.sockets) s.destroy(); };
  st.close = () => new Promise(r => { for (const s of st.sockets) s.destroy(); server.close(() => r()); });
  return new Promise((resolve, reject) => { server.once('error', reject); server.listen(PROXY_PORT, '127.0.0.1', () => resolve(st)); });
}

// ---------- the longship server ----------
let TOKEN, server, serverLog;
async function api(p, opts = {}) {
  // Every vault route wants the open vault session named (vault-and-scan-follow-ups 06): the
  // generation /vault/status gives, read for each request so a lock, an open and a restart are followed.
  const session = await fetch(`http://127.0.0.1:${PORT}/api/vault/status`, { headers: { 'x-longship-token': TOKEN } }).then(s => s.json()).catch(() => ({}));
  const r = await fetch(`http://127.0.0.1:${PORT}/api${p}`, { ...opts, headers: { 'x-longship-token': TOKEN, 'x-longship-vault': String(session.generation), 'content-type': 'application/json', ...(opts.headers || {}) } });
  const text = await r.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  if (!r.ok && !opts.allowError) throw new Error(`${opts.method || 'GET'} ${p} → ${r.status} ${typeof body === 'object' ? JSON.stringify(body) : body}`);
  return opts.full ? { status: r.status, body } : body;
}
const post = (p, body = {}, o = {}) => api(p, { method: 'POST', body: JSON.stringify(body), ...o });
const journey = () => api('/plan/journey');
// The plan as /setup/status reports it: status, is_current, started_at, verification.
const planStatus = async () => (await api('/setup/status')).plan;
const jtx = (j, id) => j.txs.find(t => t.id === id);
// The trail's rows of exactly this kind (the route's filter is a prefix match).
async function events(kind, limit = 100) { return ((await api(`/events?kind=${encodeURIComponent(kind)}&limit=${limit}`)).events || []).filter(e => e.kind === kind); }
async function startServer() {
  fs.rmSync(RUN, { recursive: true, force: true });
  fs.mkdirSync(path.join(RUN, 'vaults'), { recursive: true });
  const tokenFile = path.join(RUN, 'token');
  serverLog = fs.openSync(path.join(OUT, 'server.log'), 'w');
  server = spawn(BIN, ['--network', 'regtest', '--port', String(PORT), '--vault-dir', path.join(RUN, 'vaults'), '--token-file', tokenFile, '--tick-secs', String(TICK)],
    { cwd: RUN, stdio: ['ignore', serverLog, serverLog], env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'info' } });
  server.on('exit', code => { if (!server.wanted) log(`server exited with code ${code} (see ${path.join(OUT, 'server.log')})`); });
  await until(() => fs.existsSync(tokenFile) && fs.readFileSync(tokenFile, 'utf8').trim(), 'the token file', 30000);
  TOKEN = fs.readFileSync(tokenFile, 'utf8').trim();
  await until(async () => (await fetch(`http://127.0.0.1:${PORT}/health`)).ok, `the server on :${PORT}`, 30000);
}

// ---------- the chain-side wallets and funding ----------
function descriptorOf(wallet) {
  const d = cli(wallet, 'listdescriptors').descriptors.find(x => x.desc.startsWith('wpkh(') && !x.internal);
  const m = /^wpkh\(\[([0-9a-f]{8})\/84h\/1h\/0h\]([a-zA-Z0-9]+)\/0\/\*\)(#\w+)?$/.exec(d.desc);
  if (!m) throw new Error(`unexpected descriptor from ${wallet}: ${d.desc}`);
  return { desc: d.desc, fingerprint: m[1], tpub: m[2] };
}
function coinAmounts(n) {
  // Uneven, deterministic, none below 0.0012 BTC, a few larger ones, never a repeated value.
  const out = []; const seen = new Set();
  for (let i = 0; i < n; i++) {
    let sats = 120_000 + ((i * 7919) % 11) * 45_000 + ((i * 104_729) % 997) * 10 + (i % 7 === 3 ? 900_000 : 0);
    while (seen.has(sats)) sats += 1_234;
    seen.add(sats); out.push(sats);
  }
  return out;
}

// The old wallet's addresses: SCALE with one coin each, then three that hold several. `spent`
// ones are spent from before the plan, so the chain shows their key.
const SHARED = [
  { coins: 3, spent: false },
  { coins: 3, spent: true },
  { coins: 2, spent: true },
];
const SPENT_SINGLES = Math.min(3, SCALE);
function layout() {
  const singles = Array.from({ length: SCALE }, (_, i) => ({ coins: 1, spent: i < SPENT_SINGLES }));
  const all = [...singles, ...SHARED], amounts = coinAmounts(all.reduce((a, x) => a + x.coins, 0));
  return all.map(x => ({ ...x, address: cli(OLD, 'getnewaddress', '', 'bech32'), amounts: amounts.splice(0, x.coins) }));
}

// ---------- the browser ----------
let browser, page;
const pageErrors = [], serverErrors = [];
const text = sel => page.locator(sel).first().textContent().then(t => (t || '').trim());
const count = sel => page.locator(sel).count();
const all = sel => page.locator(sel).allTextContents().then(a => a.map(s => s.trim()));
async function shot(name) {
  shotN++;
  await page.evaluate(() => { const t = document.getElementById('toasts'); if (t) t.replaceChildren(); window.scrollTo(0, 0); });
  const file = path.join(SHOTS, `${String(shotN).padStart(2, '0')}-${name}.png`);
  await page.screenshot({ path: file, fullPage: true, animations: 'disabled' });
  return file;
}
async function waitCountUp() { await page.waitForFunction(() => !document.querySelector('[data-counting="1"]'), null, { timeout: 5000 }); }
async function overview() {
  const r1 = page.waitForResponse(r => /\/api\/engine\/status(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  const r2 = page.waitForResponse(r => /\/api\/txs(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  const r3 = page.waitForResponse(r => /\/api\/events\/sends(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  await page.locator('#nav button.nv[data-s="dash"]').click();
  await page.waitForSelector('#s-dash:not(.hidden)', { timeout: 10000 });
  await Promise.all([r1, r2, r3]);
  await page.waitForTimeout(100);
  await waitCountUp();
}
async function timeline() {
  const done = page.waitForResponse(r => /\/api\/plan\/journey(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  const btn = (await page.locator('#tab-timeline').isVisible()) ? page.locator('#tab-timeline') : page.locator('#nav button.nv[data-s="viz"]');
  await btn.click();
  await page.waitForSelector('#s-viz:not(.hidden)', { timeout: 10000 });
  await done;
  await page.waitForTimeout(100);
  await waitCountUp();
}
async function activity() {
  const done = page.waitForResponse(r => /\/api\/events\?/.test(r.url()) && r.ok(), { timeout: 30000 });
  await page.locator('#nav button.nv[data-s="activity"]').click();
  await page.waitForSelector('#s-activity:not(.hidden)', { timeout: 10000 });
  await done;
  await page.waitForTimeout(100);
  await waitCountUp();
}
async function track() {
  const r1 = page.waitForResponse(r => /\/api\/setup\/status(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  const r2 = page.waitForResponse(r => /\/api\/engine\/status(\?|$)/.test(r.url()) && r.ok(), { timeout: 30000 });
  await page.locator('#nav button.nv[data-s="wizard"][data-step="4"]').click();
  await page.waitForSelector('#wz-8:not(.hidden)', { timeout: 10000 });
  await Promise.all([r1, r2]);
  await page.waitForTimeout(100);
  await waitCountUp();
}
// The Activity console's lines of one kind: [{kind, msg}].
async function consoleLines(kind) {
  return page.evaluate(k => [...document.querySelectorAll('#activity-list details.term-line')]
    .filter(l => l.querySelector('.term-kind')?.textContent === k)
    .map(l => ({ kind: k, lvl: l.querySelector('.term-lvl')?.textContent, msg: l.querySelector('.term-msg')?.textContent || '' })), kind);
}
// Open one Timeline row in the Transaction Inspector drawer and read its state, banner, metadata, and txid.
async function timelineRow(id) {
  const row = page.locator(`#viz-rows tr.c-row[data-tx="${id}"]`);
  const state = (await row.locator('.c-st').textContent()).trim();
  const rowText = (await row.textContent()).replace(/\s+/g, ' ').trim();
  await row.click();
  await page.waitForSelector('#tx-inspector:not(.hidden)', { timeout: 10000 });
  const insp = await page.evaluate(() => {
    const meta = {};
    const dl = document.getElementById('tx-inspector-meta');
    if (dl) {
      const dts = [...dl.querySelectorAll('dt')];
      const dds = [...dl.querySelectorAll('dd')];
      for (let i = 0; i < dts.length && i < dds.length; i++) {
        meta[dts[i].textContent.trim()] = dds[i].textContent.replace(/\s+/g, ' ').trim();
      }
    }
    const banner = (document.getElementById('tx-inspector-banner')?.textContent || '').replace(/\s+/g, ' ').trim();
    const chip = (document.getElementById('tx-inspector-chip')?.textContent || '').trim();
    return { meta, banner, chip };
  });
  await page.locator('#tx-inspector-close').click();
  await page.locator('#tx-inspector').waitFor({ state: 'hidden', timeout: 5000 });
  return { state, text: rowText, chip: insp.chip, banner: insp.banner, meta: insp.meta, txid: insp.meta.Txid || '' };
}

// ---------- the migration driver ----------
async function openOneWindow() {
  for (let attempt = 0; attempt < 6; attempt++) {
    await post('/plan/reschedule', { start_offset_secs: 1, spacing_secs: 86400, window_secs: 7200 });
    const txs = await api('/txs'), t = now();
    const open = txs.filter(x => x.state === 'signed' && x.not_before <= t + 1);
    if (open.length === 1) return open[0].id;
  }
  throw new Error('could not lay a schedule with exactly one open window');
}
const SENT = ['broadcasting', 'confirming', 'confirmed'];
const waitState = (id, pred, what, timeout = 25000) => until(async () => { const j = await journey(); const t = jtx(j, id); return pred(t, j) ? { j, t } : null; }, `tx ${id} ${what}`, timeout);
const waitSent = id => waitState(id, t => SENT.includes(t.state), 'to be sent');
const waitConfirmed = id => waitState(id, t => t.state === 'confirmed', 'to confirm');
// What bitcoind knows about one of our transactions: the old Core wallet sees it the moment
// it spends one of its coins (mempool or block); a transaction the node refused is unknown.
function chainTx(txid) {
  let w = null; try { w = cli(OLD, 'gettransaction', txid); } catch { /* never reached the node */ }
  let mempool = null; try { mempool = cli(null, 'getmempoolentry', txid); } catch { /* not in the mempool */ }
  return { known: !!w, confirmations: w ? w.confirmations : null, blockheight: w?.blockheight ?? null, blockhash: w?.blockhash ?? null, inMempool: !!mempool };
}

async function main() {
  log(`live end-to-end on regtest · scale ${SCALE} · port ${PORT} · heartbeat ${TICK}s · wallets ${OLD} / ${NEW}`);
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(SHOTS, { recursive: true });

  // ---- preflight ----
  setPhase('preflight');
  must('longship binary present', fs.existsSync(BIN), BIN + ' (cargo build -p longship)');
  let info; try { info = cli(null, 'getblockchaininfo'); } catch (e) { must('bitcoind answers', false, 'scripts/regtest-stack.sh up — ' + e.message.split('\n')[0]); }
  must('bitcoind is regtest', info.chain === 'regtest', `chain ${info.chain}, height ${info.blocks}`);
  let tip; try { tip = (await electrum('blockchain.headers.subscribe')).result.height; } catch (e) { must('electrs answers on 60401', false, e.message); }
  must('electrs is at the tip', tip >= info.blocks, `electrs ${tip} vs bitcoind ${info.blocks}`);
  must('miner wallet loaded', cli(null, 'listwallets').includes('miner'), 'scripts/regtest-stack.sh up');
  mineTo = cli('miner', 'getnewaddress');
  const proxy = await startProxy();
  log(`  proxy 127.0.0.1:${PROXY_PORT} → electrs :${ELECTRS_PORT}`);

  // ---- the chain checks themselves: they must find the faults of a bad history ----
  setPhase('chain checks can fail');
  const bad = await provesItCanFail({ cli, wallet: CONTROL, mine });
  check('a bad history is caught: combined, split, out of order, not sent', bad.on.join() === 'address-split,combined,not-sent,order', bad.on.join(' · '));
  check('the order counts only for a plan that promises it', bad.off.join() === 'address-split,combined,not-sent', bad.off.join(' · '));

  // ---- the two Core wallets and the funding ----
  setPhase('funding');
  for (const w of [OLD, NEW]) cli(null, '-named', 'createwallet', `wallet_name=${w}`, 'descriptors=true');
  const oldKey = descriptorOf(OLD), newKey = descriptorOf(NEW);
  log(`  old ${oldKey.fingerprint} ${oldKey.tpub.slice(0, 12)}… · new ${newKey.fingerprint} ${newKey.tpub.slice(0, 12)}…`);
  const book = layout(), addresses = book.map(x => x.address), SENDS = book.length;
  const COINS = book.reduce((a, x) => a + x.coins, 0);
  // Before anything else, the `spent` addresses get a coin each and spend it: their key shows.
  const spentBefore = book.filter(x => x.spent).map(x => x.address);
  cli('miner', 'sendmany', '', JSON.stringify(Object.fromEntries(spentBefore.map((a, i) => [a, btc8(200_000 + i * 1_000)]))));
  const fundedFrom = await mine(1), away = cli('miner', 'getnewaddress', '', 'bech32');
  for (const u of cli(OLD, 'listunspent')) spendCoins(cli, OLD, [u], away);
  await mine(1);
  must('the old wallet starts empty', cli(OLD, 'listunspent', 0).length === 0);
  // The coins of the plan. A shared address gets one coin per batch: Core pays it once at a time.
  const batches = 3;
  for (let b = 0; b < batches; b++) {
    const pay = {};
    book.forEach((x, i) => { const n = x.coins === 1 ? (i % batches === b ? 0 : -1) : b; if (n >= 0 && n < x.coins) pay[x.address] = btc8(x.amounts[n]); });
    if (Object.keys(pay).length) cli('miner', 'sendmany', '', JSON.stringify(pay));
    await mine(1);
  }
  const unspent = cli(OLD, 'listunspent');
  const totalSats = book.reduce((a, x) => a + x.amounts.reduce((b, c) => b + c, 0), 0);
  must('funding confirmed on the old wallet', unspent.length === COINS && unspent.every(u => u.confirmations >= 1), `${unspent.length} coins, ${btc8(totalSats)} BTC, confirmations ${[...new Set(unspent.map(u => u.confirmations))].join('/')}`);
  const coinAt = new Map(unspent.map(u => [`${u.txid}:${u.vout}`, { address: u.address, sats: Math.round(u.amount * 1e8) }]));
  const sorted = a => [...a].sort((x, y) => x - y).join();
  must('every address holds the coins meant for it', book.every(x => sorted([...coinAt.values()].filter(c => c.address === x.address).map(c => c.sats)) === sorted(x.amounts)), `${COINS} coins on ${SENDS} addresses`);
  const planFrom = cli(null, 'getblockcount') + 1;
  // Which keys show, read from the blocks; everything below compares longship with this.
  const visible = keysShownIn(cli, fundedFrom, planFrom - 1, addresses);
  must('the blocks show a spend from exactly the addresses spent from', [...visible].sort().join() === [...spentBefore].sort().join(), `${visible.size} of ${SENDS} addresses`);
  const visibleCoins = [...coinAt.values()].filter(c => visible.has(c.address)), visibleSats = visibleCoins.reduce((a, c) => a + c.sats, 0);
  // The addresses of one of longship's transactions, looked up in Core's own coin list.
  const addressesOf = t => [...new Set(t.inputs.map(i => coinAt.get(i.outpoint)?.address))];
  const isVisible = t => addressesOf(t).some(a => visible.has(a));
  const newFirst = cli(null, 'deriveaddresses', newKey.desc, '[0,0]')[0];

  // ---- the server and the browser ----
  await startServer();
  log(`  longship on http://127.0.0.1:${PORT} (log: ${path.join(OUT, 'server.log')})`);
  browser = await chromium.launch({ headless: true });
  page = await browser.newPage({ viewport: { width: 1440, height: 1050 }, acceptDownloads: true });
  page.on('pageerror', e => pageErrors.push(e.message));
  page.on('response', r => { if (r.status() >= 500) serverErrors.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });
  const posted = [];
  page.on('request', r => { if (r.method() === 'POST' && r.url().includes('/api/')) posted.push({ path: new URL(r.url()).pathname, body: r.postData() }); });

  // ---- 1. welcome: create the vault ----
  setPhase('welcome');
  await page.goto(`http://127.0.0.1:${PORT}/#token=${TOKEN}`);
  await page.waitForSelector('#welcome:not(.hidden)');
  check('token stripped from the URL', new URL(page.url()).hash === '');
  await page.getByRole('tab', { name: 'Create vault', exact: true }).click();
  await page.waitForSelector('#vault-create-panel:not(.hidden)');
  check('Regtest is offered (regtest start)', await page.locator('#create-net-regtest').isVisible());
  await page.locator('#create-name').fill(VAULT);
  await page.locator('#create-pass').fill(PASSWORD);
  await page.locator('#create-pass2').fill(PASSWORD);
  await page.locator('input[name="create-net"][value="regtest"]').check();
  check('create button names the network', (await text('#create-vault-btn')) === 'Create Regtest vault');
  await shot('welcome-create');
  await page.locator('#create-vault-btn').click();
  await page.waitForFunction(() => !document.body.classList.contains('vault-gated'), null, { timeout: 30000 });
  await page.waitForSelector('#s-onboarding:not(.hidden)');
  await page.waitForSelector('#ob-step-1:not(.hidden)');
  must('vault created and open', (await text('#workspace-vault')) === VAULT && (await api('/vault/status')).unlocked === true, VAULT);
  check('header names the vault network', (await text('#net-name')) === 'Regtest');
  check('Regtest onboarding hides Step 2 and its one button saves and tests', await page.locator('#ob-step-ind-2').isHidden() && (await text('#ob-next-btn')) === 'Save & test →', await text('#ob-next-btn'));

  // ---- 2. connect (onboarding Step 1 + dedicated Connection screen) ----
  setPhase('connect');
  // The vault open runs a quiet test of the boot default (60401, direct). Step 1 is unfolded
  // and names the step until a send route is chosen (first-box-run 08); wait for that first
  // test to end before editing: the read controls are in view, or the found row is.
  await page.waitForFunction(() => {
    const vis = el => !!el && el.getClientRects().length > 0;
    return document.getElementById('connect-apply')?.getAttribute('data-state') !== 'testing'
      && (vis(document.getElementById('wz-node-url')) || vis(document.querySelector('#conn-read-found .nd-row')));
  }, null, { timeout: 30000 });
  check('a new vault has no send route selected and the button waits', (await page.locator('input[name="wz-send"]:checked').count()) === 0 && await page.locator('#ob-next-btn').isDisabled(), await text('#ob-step-1-hint'));
  if (await page.locator('#wz-node-url').isHidden()) await page.getByRole('button', { name: 'Use a different server', exact: true }).click();
  await page.locator('input[name="wz-read"][value="local"]').check();
  await page.locator('#wz-node-url').fill(`tcp://127.0.0.1:${PROXY_PORT}`);
  await page.locator('input[name="wz-send"][value="same"]').check();
  check('unsaved connection is a draft', (await page.locator('#connect-apply').getAttribute('data-state')) === 'draft');
  check('the one button reads Save & test until the saved connection has passed', (await text('#ob-next-btn')) === 'Save & test →' && !(await page.locator('#ob-next-btn').isDisabled()), await text('#ob-next-btn'));
  await page.locator('#ob-next-btn').click();
  await page.waitForFunction(() => document.getElementById('connect-apply')?.getAttribute('data-state') === 'ok' && document.getElementById('ob-next-btn')?.textContent === 'Continue to Wallets →' && !document.getElementById('ob-next-btn').disabled, null, { timeout: 30000 });
  const nodePost = posted.filter(p => p.path === '/api/chain/node').at(-1);
  check('the page posted own node + the proxy URL', nodePost && JSON.parse(nodePost.body).local === true && JSON.parse(nodePost.body).electrum_url === `tcp://127.0.0.1:${PROXY_PORT}`, `${nodePost?.body}`);
  check('Save & test passed', (await text('#connect-status-title')) === 'Connection works', await text('#connect-status-detail'));
  // On regtest every read goes through the regtest backend, so the strip and the status
  // route say "direct server" whatever the radio said; the saved URL is what must change.
  check('status names the read server, sends through the same server', /^Reads: direct server · Sends: through the same server · tested /.test(await text('#connect-status-detail')));
  const chain = await api('/chain/status?probe=false');
  check('server holds the saved connection', chain.electrum_url === `tcp://127.0.0.1:${PROXY_PORT}` && chain.tor_enabled === false, `${chain.electrum_url} tor=${chain.tor_enabled} transport=${chain.transport}`);
  check('the proxy saw the test', proxy.connections > 0, `${proxy.connections} connections`);
  await shot('connect');
  await page.locator('#ob-next-btn').click();
  await page.waitForSelector('#s-wizard:not(.hidden)', { timeout: 15000 });
  await page.waitForSelector('#wz-2:not(.hidden)', { timeout: 15000 });
  check('Regtest Continue to Wallets completes onboarding directly', (await api('/settings/onboarding')).completed === true && await page.locator('#s-onboarding').isHidden());
  check('pure Wallets hides broken-connection banner when healthy', await page.locator('#wallets-conn-banner').isHidden());
  // Dedicated Connection screen under more holds the saved proxy connection.
  await page.locator('#nav button.nv[data-s="connection"]').click();
  await page.waitForSelector('#s-connection:not(.hidden)', { timeout: 10000 });
  check('dedicated Connection screen shows saved node under more', (await page.locator('#wz-node-url').inputValue()) === `tcp://127.0.0.1:${PROXY_PORT}` && (await text('#connect-status-title')) === 'Connection works', await text('#connect-status-detail'));
  await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
  await page.waitForSelector('#wz-2:not(.hidden)', { timeout: 10000 });

  // ---- 3. source ----
  setPhase('source');
  check('no source yet', /No source wallet yet/.test(await text('#old-headline')));
  await page.locator('#old-xpub').fill(oldKey.tpub);
  await page.locator('#old-fp').fill(oldKey.fingerprint);
  await page.locator('#old-import-key').click();
  await page.waitForFunction(() => /Found \d+ coins?/.test(document.getElementById('old-msg').textContent), null, { timeout: 120000 });
  const foundN = +(/Found (\d+) coins?/.exec(await text('#old-msg'))[1]);
  check('import scan found every funded coin', foundN === COINS, `${foundN} of ${COINS}`);
  await page.waitForFunction(b => document.getElementById('old-headline').textContent.includes(b), btc8(totalSats), { timeout: 30000 });
  check('headline shows the amount found', new RegExp(`${btc8(totalSats)}.*BTC`).test(await text('#old-headline')) && new RegExp(`${COINS} coins?`).test(await text('#old-facts')), `${await text('#old-headline')} · ${await text('#old-facts')}`);
  check('facts show the key and fingerprint', new RegExp(`Native SegWit · BIP84 \\(wpkh\\)`).test(await text('#old-captured')) && (await text('#old-captured')).includes(oldKey.fingerprint), await text('#old-captured'));
  const utxos = await api('/wallets/old/utxos');
  check('API coins match bitcoin-cli listunspent', utxos.length === COINS && utxos.every(u => coinAt.get(u.outpoint)?.address === u.address && coinAt.get(u.outpoint).sats === u.amount_sats), `${utxos.length} outpoints`);
  check('each coin\'s key exposure is what the blocks show', utxos.every(u => u.key_visible === visible.has(u.address)), `${utxos.filter(u => u.key_visible).length} visible, ${utxos.filter(u => u.key_visible === false).length} hidden`);
  check('the source card says it in one line', (await text('#old-exposure')).startsWith(`Key visible: ${visibleCoins.length} of ${COINS} coins, ${btc8(visibleSats).replace(/0+$/, '')}`), await text('#old-exposure'));
  await shot('source');
  await page.waitForSelector('#wz-3:not(.hidden)');

  // ---- 4. destination ----
  setPhase('destination');
  check('no destination yet', /No destination yet/.test(await text('#new-headline')));
  await page.locator('#new-xpub').fill(newKey.tpub);
  await page.locator('#new-import-key').click();
  await page.waitForFunction(() => /stored in this vault/.test(document.getElementById('new-status-pill').textContent), null, { timeout: 30000 });
  await page.getByRole('button', { name: 'Verify on hardware wallet', exact: true }).click(); // D172: the address is shown when asked for
  await page.waitForFunction(a => document.getElementById('new-first-addr')?.textContent === a, newFirst, { timeout: 30000 });
  check('first receive address matches Core deriveaddresses', (await text('#new-first-addr')) === newFirst, newFirst);
  check('the full destination key stays visible', (await page.locator('#new-captured').innerText()).includes(newKey.tpub));
  await shot('destination');
  await page.locator('#wz-next').click();
  await page.waitForSelector('#wz-4:not(.hidden)');

  // ---- 5. coins ----
  setPhase('coins');
  if (!(await page.locator('#coins-disclosure').evaluate(el => el.open))) {
    await page.locator('#coins-disclosure > summary').click();
  }
  await page.waitForFunction(n => document.querySelectorAll('#coin-chart g.coin').length === n, COINS, { timeout: 30000 });
  check('one bar per coin', (await count('#coin-chart g.coin')) === COINS);
  check('the list opens on the ten largest', (await count('input.pick')) === Math.min(COINS, 10));
  if (COINS > 10) { await page.locator('#coins-more-btn').click(); check('the rest of the list unfolds', (await count('input.pick')) === COINS); }
  check('every coin is selected', (await count('input.pick:checked')) === COINS);
  check('headline counts the coins and the amount', new RegExp(`${COINS}.*of ${COINS} available coins selected.*${btc8(totalSats)}.*BTC`, 's').test(await text('#coins-headline')), (await text('#coins-headline')).replace(/\s+/g, ' '));
  check('footer counts the coins', new RegExp(`${COINS} coins`).test(await text('#utxo-list tfoot')));
  await shot('coins');
  // One tick takes every coin of the address with it, out and back in (ADR 0001).
  {
    const shared = book.find(x => x.coins === 3), op = [...coinAt].find(([, c]) => c.address === shared.address)[0];
    const pick = page.locator(`#utxo-list input.pick[data-op="${op}"]`);
    await pick.click();
    await page.waitForFunction(n => document.querySelectorAll('input.pick:checked').length === n, COINS - 3, { timeout: 5000 });
    check('unticking one coin takes the three on its address', /These 3 coins share an address, so they move together\./.test(await text('#utxo-sel-bar')), await text('#utxo-sel-bar'));
    await shot('coins-together');
    await pick.click();
    await page.waitForFunction(n => document.querySelectorAll('input.pick:checked').length === n, COINS, { timeout: 5000 });
    check('ticking it again brings the three back', true);
    await page.locator('#coin-key-only').click();
    await page.waitForFunction(n => document.querySelectorAll('input.pick:checked').length === n, visibleCoins.length, { timeout: 5000 });
    check('"Select only key-visible coins" selects them', true, await text('#utxo-sel-bar'));
    await page.locator('#coin-mode-all').click();
    await page.waitForFunction(n => document.querySelectorAll('input.pick:checked').length === n, COINS, { timeout: 5000 });
  }
  await page.waitForSelector('#wz-5:not(.hidden)');

  // ---- 6. pace ----
  setPhase('pace');
  await page.waitForSelector('#dial-chart .wb-trade', { state: 'attached', timeout: 60000 });
  check('trade-off chart drawn', (await count('#dial-chart .wb-panel > svg')) === 3 && (await count('#dial-chart .wb-mark-pt')) === 3);
  check('the switch is offered, off', await page.locator('#key-first-box').isVisible() && !(await page.locator('#key-first').isChecked()));
  await page.locator('#key-first').check();
  await page.locator('#dial').fill('2');
  await page.waitForFunction(() => !/Settings changed/.test(document.getElementById('plan-choice-summary').textContent), null, { timeout: 20000 });
  check('dial reads 2', (await text('#dial-v')) === '2' && /Pace 2 of 10/.test(await text('#plan-choice-summary')), await text('#plan-choice-summary'));
  await page.waitForFunction(() => document.getElementById('dial-preview').textContent.length > 10);
  await shot('pace');
  await page.locator('#generate-plan').click();
  // first-box-run 16: a created plan leaves nothing under the Create button; it opens Saved review.
  await page.waitForSelector('#wz-6:not(.hidden)', { timeout: 120000 });
  check('plan generated', (await text('#plan-gen-msg')) === '', (await text('#plan-gen-msg')).slice(0, 120));

  // ---- 7. review ----
  setPhase('review');
  await page.waitForFunction(() => /^\d+$/.test((document.getElementById('p-txs')?.textContent || '').trim()) && document.querySelectorAll('#p-flows tr.c-row').length > 0 && !document.getElementById('wz-next')?.disabled, null, { timeout: 60000 });
  {
    // D125: a new draw of the same plan, against the real node (discard → create, with the
    // destination-freshness check): the same coins, pace and shape; the review follows it.
    const coinsOf = d => d.txs.flatMap(t => t.inputs.map(i => i.outpoint)).sort().join(',');
    const first = await api('/plan/detail'), before = coinsOf(first), oldId = first.plan_id;
    const r = await post('/plan/regenerate');
    check('a new draw of the plan', r && r.plan_id != null && r.tx_count === first.tx_count, JSON.stringify(r).slice(0, 200));
    const again = await api('/plan/detail');
    check('the new draw keeps the switch', first.key_visible_first === true && again.key_visible_first === true);
    check('the new draw moves the same coins', coinsOf(again) === before && again.output_shape === first.output_shape && (await api('/setup/status')).plan.dial === 2, `${again.plan_id} vs ${oldId}`);
    check('the redraw is in the audit log', (await events('plan.redraw')).length === 1);
    await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
    const refreshed = page.waitForResponse(res => /\/api\/plan\/detail(\?|$)/.test(res.url()) && res.ok(), { timeout: 30000 });
    await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
    await refreshed;
    await page.waitForSelector('#wz-6:not(.hidden)', { timeout: 30000 });
    await page.waitForFunction(n => document.getElementById('p-txs')?.textContent.trim() === String(n) && !document.getElementById('wz-next')?.disabled, again.tx_count, { timeout: 60000 });
    await waitCountUp();
    check('the Coins headline counts the coins of the saved plan', new RegExp(`^${COINS}\\s+coins in the saved plan`).test(await text('#coins-headline')), (await text('#coins-headline')).replace(/\s+/g, ' '));
    await shot('plan-locked');
  }
  const plan = await api('/plan'), detail = await api('/plan/detail');
  const N = detail.tx_count;
  // Core's coin list says which address each coin is on; the plan must follow it.
  check('one transaction per address, with every coin on it', N === SENDS && detail.txs.every(t => { const a = addressesOf(t); return a.length === 1 && t.inputs.length === book.find(x => x.address === a[0])?.coins; })
    && new Set(detail.txs.map(t => addressesOf(t)[0])).size === N && detail.txs.flatMap(t => t.inputs).length === COINS, `${N} transactions, ${COINS} coins`);
  const opensLast = txs => Math.max(...txs.map(t => t.not_before)), opensFirst = txs => Math.min(...txs.map(t => t.not_before));
  {
    const at = new Map((await api('/txs')).map(t => [t.id, t])), of = f => detail.txs.filter(f).map(t => at.get(t.id));
    check('the plan opens every key-visible send first', opensLast(of(isVisible)) < opensFirst(of(t => !isVisible(t))), `${of(isVisible).length} visible, then ${N - of(isVisible).length}`);
  }
  check('review headline matches the plan', (await text('#p-txs')) === String(N), await text('#p-txs'));
  const durText = await text('#p-dur');
  // "19h 33m", "2d 1h", "45m": the page's span words, read back as seconds (rounded to the
  // smallest unit shown).
  const unit = { d: 86400, h: 3600, m: 60 };
  const durSecs = [...durText.matchAll(/(\d+)\s*([dhm])/g)].reduce((a, m) => a + (+m[1]) * unit[m[2]], 0);
  const shown = [...durText.matchAll(/(\d+)\s*([dhm])/g)].map(m => unit[m[2]]);
  // D125: Start → the last window's close, the dial screen's measure.
  const fromStart = detail.end_unix - detail.plan_created_at;
  check('review duration is Start → the last window', shown.length > 0 && Math.abs(durSecs - fromStart) <= Math.min(...shown), `${durText} vs ${fromStart}s`);
  const ps = detail.pace_spread;
  check('the draw is compared with the usual range', !!ps && ps.from_start_secs === fromStart && ps.tx_count === N && ps.completion_secs[0] <= ps.completion_secs[2] && await page.locator('#p-pace').isVisible(), JSON.stringify(ps));
  check('review score matches /plan', (await text('#p-score')) === (+plan.privacy_score).toFixed(2));
  check('schedule preview chart present', (await count('#p-timeline svg')) === 1);
  check('one row per transaction', (await count('#p-flows tr.c-row')) === N);
  check('the data-derived checks pass', (await count('#p-checks span.no')) === 0, (await all('#p-checks span')).join(' · '));
  check('a saved plan locks the pace step', (await page.locator('#wz-5').getAttribute('data-locked')) === 'true' && await page.locator('#generate-plan').isDisabled(), await text('#wz-hint'));
  await shot('review');
  // A generated plan is saved and locked: the footer's Continue (which records the review,
  // D98) is the way on; the draft strip's own button is for drafts.
  await page.locator('#wz-next').click();
  await page.waitForSelector('#wz-7:not(.hidden)');
  check('leaving Review is recorded once', (await events('plan.reviewed')).length === 1);

  // ---- 8. sign (external signer: download, copy, sign with Core, paste back) ----
  setPhase('sign');
  await page.waitForFunction(() => document.getElementById('sign-done-n').textContent !== '—', null, { timeout: 30000 });
  check('nothing signed yet', (await text('#sign-done-n')) === '0' && new RegExp(`of ${N} signed and held`).test(await text('#sign-progress')));
  await page.locator('#build-all-btn').click();
  await page.waitForFunction(n => document.querySelector('#psbt-zip span').textContent === `Download all ${n} (.zip)`, N, { timeout: 180000 });
  await page.locator('#sign-tab-ext').click();
  await page.waitForSelector('#sign-panel-ext:not(.hidden)');
  check('no box per transaction in the dock', await page.locator('#sign-dock .psbt-row').count() === 0);
  const [download] = await Promise.all([page.waitForEvent('download'), page.locator('#psbt-txt').click()]);
  const psbtFile = path.join(OUT, download.suggestedFilename());
  await download.saveAs(psbtFile);
  const unsigned = fs.readFileSync(psbtFile, 'utf8').split('\n').map(s => s.trim()).filter(Boolean);
  check('downloaded one PSBT per transaction', unsigned.length === N && unsigned.every(p => p.startsWith('cHNidP')), download.suggestedFilename());
  const awaiting = await api('/txs/awaiting');
  check('download matches /txs/awaiting', awaiting.count === N && awaiting.items.every(i => unsigned.includes(i.psbt)));
  // The .zip holds the same PSBTs as binary files: each one's bytes are in it, after the magic bytes.
  const [zipDownload] = await Promise.all([page.waitForEvent('download'), page.locator('#psbt-zip').click()]);
  const zipFile = path.join(OUT, zipDownload.suggestedFilename());
  await zipDownload.saveAs(zipFile);
  const zip = fs.readFileSync(zipFile);
  check('the .zip ends with an end record for N files', zip.readUInt32LE(zip.length - 22) === 0x06054b50 && zip.readUInt16LE(zip.length - 12) === N, zipDownload.suggestedFilename());
  check('the .zip holds every PSBT as it is', unsigned.every(p => zip.includes(Buffer.from(p, 'base64'))));
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { window.__copied = t; } } }));
  await page.locator('#ext-one [data-psbt-copy]').click();
  await page.waitForFunction(() => !!window.__copied, null, { timeout: 5000 });
  check('the single row copies a prepared PSBT', unsigned.includes(await page.evaluate(() => window.__copied)));
  const signed = unsigned.map(p => { const r = cli(OLD, 'walletprocesspsbt', p); if (!r.complete) throw new Error('Core could not complete a PSBT'); return r.psbt; });
  check('Core signed every PSBT', signed.length === N);
  await page.locator('#ext-paste-toggle').click();
  await page.locator('#batch-signed').fill(signed.join('\n'));
  await page.getByRole('button', { name: /Validate & hold signed results/ }).click();
  await page.waitForFunction(n => new RegExp(`^${n} signed & held`).test(document.getElementById('batch-msg').textContent), N, { timeout: 60000 });
  await page.waitForFunction(n => document.getElementById('sign-done-n').textContent === String(n), N, { timeout: 30000 });
  check('Sign page shows N of N signed and held', new RegExp(`of ${N} signed and held`).test(await text('#sign-progress')), `${await text('#sign-done-n')} ${await text('#sign-progress')}`);
  const txRows = await api('/txs');
  check('every row is signed with a txid', txRows.length === N && txRows.every(t => t.state === 'signed' && t.txid));
  check('the Start CTA appeared', (await count('#start-card-7 button')) === 1);
  await shot('sign');
  await page.locator('#start-card-7 button').click();
  await page.waitForSelector('#wz-8:not(.hidden)');

  // ---- 9. start & track ----
  setPhase('start');
  await page.waitForFunction(n => document.getElementById('track-n').textContent === String(n), N, { timeout: 30000 });
  check('tracker counts the held transactions', /signed and held · nothing sent/.test(await text('#track-sub')), await text('#track-sub'));
  check('journey waits at Start', (await text('#track-journey .c-step.now .lbl')) === 'Start');
  check('the tracker waits for Start', !(await page.locator('#monitor-card').isVisible()) && (await page.locator('#start-what').isVisible()));
  await shot('start-ready');
  await page.locator('#start-card-8 button.wb-start').click();
  await page.waitForSelector('#modal-root[role="dialog"]', { state: 'visible' });
  check('Start asks first', (await text('#dlg-title')) === 'Start the migration?');
  check('nothing started before the answer', !(await planStatus()).started_at);
  await page.locator('#dlg-yes').click();
  await until(async () => (await planStatus()).started_at, 'plan/start', 20000);
  const startedAt = (await planStatus()).started_at;
  const startEvents = await events('plan.started');
  check('plan.started in the trail', startEvents.length === 1);
  // Ticket 08: confirming Start navigates directly to Overview.
  await page.waitForSelector('#s-dash:not(.hidden)', { timeout: 20000 });
  await track();
  await page.waitForSelector('#monitor-card:not(.hidden)', { timeout: 20000 });
  check('journey moved to Sending', (await text('#track-journey .c-step.now .lbl')) === 'Sending');
  check('tracker says 0 of N confirmed', (await text('#track-n')) === '0' && new RegExp(`of ${N} transactions confirmed`).test(await text('#track-sub')), `${await text('#track-n')} ${await text('#track-sub')}`);
  await shot('started');
  await overview();
  check('Overview: nothing needs you after Start', (await count('#dash-todo .ov-row')) === 0, (await all('#dash-todo .ov-row')).join(' | '));
  check('Overview facts: 0 confirmed, N held', new RegExp(`0 of ${N} confirmed.*0 on the network.*${N} signed and held`).test(await text('#dash-facts')), await text('#dash-facts'));
  check('Overview shows the heartbeat', /last scheduler beat/.test(await text('#dash-updated')), await text('#dash-updated'));
  await timeline();
  check('Timeline: N rows held, no sends yet', (await count('#viz-rows tr.c-row')) === N && (await count('#viz-chart .sent')) === 0 && /No transaction has been sent/.test(await text('#viz-punch')), await text('#viz-headline'));

  // ---- 10. the first transaction: sent → mempool → block → confirmed ----
  setPhase('sent');
  const idA = await openOneWindow();
  const { t: A } = await waitSent(idA);
  const txidA = A.txid;
  let chainA = chainTx(txidA);
  check('bitcoind holds it in the mempool', chainA.inMempool && chainA.confirmations === 0, txidA.slice(0, 16));
  check('journey: sent through the node', A.state === 'broadcasting' && A.sent_at >= startedAt && A.sent_via_kind === 'node' && A.sent_via === `127.0.0.1:${PROXY_PORT}` && A.sent_over_tor === false, `${A.state} via ${A.sent_via} (${A.sent_via_kind})`);
  check('journey: mempool_at = the send', A.mempool_at === A.sent_at && !A.block && !A.confirmed_at);
  const bc = await events('tx.broadcast');
  check('tx.broadcast in the trail with the txid', bc.some(e => e.detail.includes(`id=${idA}`) && e.detail.includes(`txid=${txidA}`) && e.detail.includes('via_kind=node')));
  await overview();
  check('Overview facts: 1 on the network', new RegExp(`0 of ${N} confirmed.*1 on the network.*${N - 1} signed and held`).test(await text('#dash-facts')), await text('#dash-facts'));
  check('Overview strip: one square on the network', (await count('#dash-pace svg rect.net')) === 1 && (await count('#dash-pace svg rect')) === N);
  check('Overview value: the sent amount is on the network', new RegExp(`${btc8(A.input_sats - A.fee_sats)} BTC on the network`).test(await text('#dash-value .c-strip-legend')), await text('#dash-value .c-strip-legend'));
  await shot('overview-sent');
  await timeline();
  let row = await timelineRow(idA);
  check('Timeline row: On the network, in the mempool', row.state === 'On the network' && /in the mempool since/.test(row.text), row.text.slice(0, 120));
  check('Timeline inspector: Mempool waiting for a block', row.chip === 'On the network' && /waiting for a block/.test(row.meta.Mempool || ''), JSON.stringify(row.meta));
  check('Timeline inspector route: through your node', /through your node.*no broadcast pool/.test(row.meta.Attempts || ''), (row.meta.Attempts || '').slice(0, 120));
  check('Timeline shows the txid', row.txid.includes(txidA.slice(0, 8)));
  check('Timeline chart: one sent tick, a now line', (await count('#viz-chart .sent')) === 1 && (await count('#viz-chart line.now')) === 1 && (await count('#viz-chart .viz-row')) === N);
  check('Timeline punch card: one send', (await count('#viz-punch .c-punch .cell i')) === 1 && /1 send/.test((await all('#viz-checks > span')).join(' ')), (await all('#viz-checks > span')).join(' · '));
  check('Timeline chips', (await all('#viz-chips .c-chip')).join(' ').includes('On the network 1'), (await all('#viz-chips .c-chip')).join(' '));
  await shot('timeline-sent');
  await activity();
  await page.locator('#ev-lines').selectOption('1000');
  await page.waitForFunction(() => /^\d+ lines/.test(document.getElementById('activity-status').textContent), null, { timeout: 15000 });
  const bcLines = await consoleLines('tx.broadcast');
  // D107: Tor is required on mainnet only. On regtest (plain TCP by design) a send without
  // Tor is the configured path, so its line is not an error and carries no Tor reason.
  check('Activity console: the tx.broadcast line names the txid', bcLines.length === 1 && bcLines[0].msg.includes(txidA), `${bcLines[0]?.lvl} · ${bcLines[0]?.msg.slice(0, 80)}`);
  check('Activity console: a regtest send without Tor is not an error', bcLines.length === 1 && bcLines[0].lvl !== 'ERROR' && !/Tor/.test(bcLines[0].msg), `${bcLines[0]?.lvl} · ${bcLines[0]?.msg.slice(0, 120)}`);
  await shot('activity-sent');

  setPhase('in a block / confirmed');
  const heightA = await mine(1);
  const { t: A2 } = await waitConfirmed(idA);
  chainA = chainTx(txidA);
  check('bitcoind: 1 confirmation at the mined height', chainA.confirmations === 1 && chainA.blockheight === heightA, `height ${chainA.blockheight}`);
  check('journey: block height and confirmation match the chain', A2.block?.height === heightA && A2.confirmed_at >= A2.sent_at && A2.confirmations === 1 && A2.watched && A2.watched.done === false && A2.watched.blocks === 6, `block ${A2.block?.height} confirmations ${A2.confirmations} watched ${JSON.stringify(A2.watched)}`);
  const cf = await events('tx.confirmed');
  check('tx.confirmed in the trail', cf.some(e => e.detail.includes(`id=${idA}`)));
  await overview();
  check('Overview facts: 1 confirmed', new RegExp(`1 of ${N} confirmed.*0 on the network`).test(await text('#dash-facts')), await text('#dash-facts'));
  check('Overview value: the amount arrived', new RegExp(`${btc8(A2.input_sats - A2.fee_sats)} BTC confirmed in the new wallet`).test(await text('#dash-value .c-strip-legend')), await text('#dash-value .c-strip-legend'));
  check('Overview strip: one confirmed square', (await count('#dash-pace svg rect.conf')) === 1);
  await shot('overview-confirmed');
  await timeline();
  row = await timelineRow(idA);
  check('Timeline row: Confirmed at the block, watched', row.state === 'Confirmed' && new RegExp(`block ${heightA.toLocaleString()} · \\d of 6 blocks watched`).test(row.text), row.text.slice(0, 140));
  check('Timeline inspector: Confirmed at block height and Watched', (row.meta.Confirmed || '').includes(heightA.toLocaleString()) && /of 6 blocks watched/.test(row.meta.Watched || ''), JSON.stringify(row.meta));
  check('Timeline chart: one confirmed dot', (await count('#viz-chart .conf')) === 1);
  check('Timeline headline: 1 of N confirmed', new RegExp(`^1of ${N} transactions confirmed`).test(await text('#viz-headline')), await text('#viz-headline'));
  await shot('timeline-confirmed');
  await activity();
  const cfLines = await consoleLines('tx.confirmed');
  check('Activity console: tx.confirmed line', cfLines.length === 1 && cfLines[0].msg.includes(`id=${idA}`), cfLines[0]?.msg.slice(0, 80));

  // ---- 10a. Change pace midway: the order holds, and the chain sees it at the new window ----
  setPhase('change pace midway');
  // The rest of the run lays its own windows (/plan/reschedule), so the send after the change
  // is left to the heartbeat, at the window the card showed. At pace 1 a schedule usually
  // starts half an hour out: the card is reopened, as a user can, until one starts within
  // four minutes (about 1 in 100; opening one takes a fraction of a second).
  await track();
  let soon = null, cards = 0;
  while (!soon && cards < 1000) {
    cards++;
    await page.locator('#wz-pace-btn').click();
    await page.waitForFunction(() => document.getElementById('pace-v').textContent === '2', null, { timeout: 10000 });
    const answer = page.waitForResponse(r => /\/api\/plan\/pace\?dial=1/.test(r.url()) && r.ok(), { timeout: 10000 });
    await page.locator('#pace-dial').fill('1');
    const drawn = await (await answer).json();
    const wait = drawn.draw.first_send_at - drawn.now;
    if (wait >= 140 && wait <= 240) soon = drawn.draw;   // under 2 minutes the card draws again
    else await page.locator('#pace-close-btn').click();
  }
  must('the card showed a schedule that starts soon', !!soon, `${cards} cards opened`);
  await page.waitForFunction(() => !document.getElementById('pace-apply').disabled, null, { timeout: 10000 });
  check('the card says key-visible coins still go first', /Key-visible coins still go first/.test(await text('#pace-order')), await text('#pace-order'));
  const listed = await page.$$eval('#pace-preview .pace-sends li', lis => lis.map(li => [+li.dataset.opens, +li.dataset.closes].join(':')));
  await shot('pace-card');
  await page.locator('#pace-apply').click();
  await page.waitForSelector('#modal-root[role="dialog"]', { state: 'visible' });
  await page.locator('#dlg-yes').click();
  await page.waitForFunction(() => /Pace changed from 2 to 1/.test(document.getElementById('pace-msg').textContent), null, { timeout: 15000 });
  await page.locator('#pace-close-btn').click();
  const repaced = (await api('/txs')).filter(t => t.state === 'signed').sort((a, b) => a.not_before - b.not_before);
  check('the waiting sends have exactly the windows the card listed', repaced.length === N - 1 && repaced.map(t => `${t.not_before}:${t.not_after}`).join() === listed.join(), `${repaced.length} sends`);
  const inPlan = new Map(detail.txs.map(t => [t.id, t])), showsKey = t => isVisible(inPlan.get(t.id));
  check('after Change pace every key-visible send still opens before the others', repaced.some(showsKey) && opensLast(repaced.filter(showsKey)) < opensFirst(repaced.filter(t => !showsKey(t))),
    repaced.map(t => (showsKey(t) ? 'v' : 'h')).join(''));
  const next = repaced[0], { t: P } = await waitState(next.id, t => SENT.includes(t.state), 'to go out at its new window', 300000);
  const paid = cli(null, 'getrawtransaction', P.txid, true).vin.map(i => coinAt.get(`${i.txid}:${i.vout}`)?.address);
  check('the heartbeat sent the first one, not before its window', P.sent_at >= next.not_before && (await api('/txs')).filter(t => t.state === 'signed').length === N - 2, `${P.sent_at - next.not_before} s after it opened`);
  check('bitcoind: that transaction spends one address, and its key was visible', new Set(paid).size === 1 && visible.has(paid[0]), `${paid.length} inputs from ${paid[0]}`);
  await mine(1);
  await waitConfirmed(next.id);

  // ---- 11. a dead server for one send ----
  setPhase('dead server');
  proxy.set('dead');
  const idB = await openOneWindow();
  const unreachable = await until(async () => (await events('scheduler.backend_unreachable')).length ? true : null, 'scheduler.backend_unreachable', 30000);
  check('beat reports the outage once', unreachable && (await events('scheduler.backend_unreachable')).length === 1);
  check('nothing sent while the server is dead', jtx(await journey(), idB).state === 'signed');
  await activity();
  const unLines = await consoleLines('scheduler.backend_unreachable');
  check('Activity console shows the outage line', unLines.length === 1, `${unLines[0]?.lvl} ${unLines[0]?.msg.slice(0, 80)}`);
  await shot('activity-outage');
  proxy.set('pass');
  await until(async () => (await events('scheduler.backend_restored')).length ? true : null, 'scheduler.backend_restored', 30000);
  check('beat reports the restore', true);
  const { t: B } = await waitSent(idB);
  check('the held transaction went out after the restore', B.state === 'broadcasting' && B.attempts_failed === 0, `tx ${idB} ${B.state}`);
  await activity();
  check('Activity console: restored line', (await consoleLines('scheduler.backend_restored')).length === 1);
  const heightB = await mine(1);
  const { t: B2 } = await waitConfirmed(idB);
  check('it confirmed at the next block', B2.block?.height === heightB && chainTx(B.txid).confirmations === 1);

  // ---- 12. a rejected send, three strikes, Retry from the Overview ----
  setPhase('failed + retry');
  proxy.set('reject');
  const idC = await openOneWindow();
  const { t: C } = await waitState(idC, t => t.state === 'failed', 'to strike out', 40000);
  proxy.set('pass');
  check('three rejected sends mark the row failed', C.attempts_failed === 3 && proxy.rejected === 3 && C.failed_at && /TX decode|decode|rejected|error/i.test(C.last_error || ''), `attempts ${C.attempts_failed}, rejected ${proxy.rejected}, last_error ${String(C.last_error).slice(0, 60)}`);
  check('bitcoind never saw it', !chainTx(C.txid).known && !chainTx(C.txid).inMempool);
  const strikes = await events('tx.broadcast_attempt_failed');
  check('every strike is in the trail, then the failure', strikes.filter(e => e.detail.includes(`id=${idC}`)).length === 3 && (await events('tx.broadcast_failed')).some(e => e.detail.includes(`id=${idC}`)));
  await overview();
  check('Overview headline: 1 transaction needs you', (await text('#dash-headline-n')) === '1' && /transaction needs you/.test(await text('#dash-headline-text')), `${await text('#dash-headline-n')} ${await text('#dash-headline-text')}`);
  check('Overview facts: 1 failed', /1 failed/.test(await text('#dash-facts')), await text('#dash-facts'));
  check('Overview offers Retry for the failed row', (await count('#dash-todo [data-retry]')) === 1 && (await page.locator('#dash-todo [data-retry]').getAttribute('data-retry')) === String(idC));
  await shot('overview-failed');
  await timeline();
  row = await timelineRow(idC);
  check('Timeline row: Failed, 3 attempts', row.state === 'Failed' && /3 attempts failed/.test(row.text), row.text.slice(0, 120));
  check('Timeline inspector: 3 send attempts failed', /3 send attempts failed/.test(row.meta.Attempts || ''), row.meta.Attempts || '');
  check('Timeline inspector banner: last answer + Retry action', /3 send attempts.*Last answer:.*Retry transaction/.test(row.banner), row.banner.slice(0, 200));
  check('Timeline chart: a failed cross', (await count('#viz-chart .fail')) >= 1 && (await all('#viz-chips .c-chip')).join(' ').includes('Failed 1'));
  await shot('timeline-failed');
  await activity();
  const failLines = await consoleLines('tx.broadcast_failed');
  check('Activity console: the failure is flagged', failLines.length === 1 && ['ERROR', 'WARN'].includes(failLines[0].lvl), `${failLines[0]?.lvl} ${failLines[0]?.msg.slice(0, 80)}`);
  check('Activity console: three strike lines', (await consoleLines('tx.broadcast_attempt_failed')).length === 3);
  await shot('activity-failed');
  await overview();
  await page.locator('#dash-todo [data-retry]').click();
  await page.waitForSelector('#modal-root[role="dialog"]', { state: 'visible' });
  // The dialog names the transaction the way every screen does: its place in the plan, from 1.
  check('Retry asks first', /^Retry transaction \d+\?$/.test(await text('#dlg-title')), await text('#dlg-title'));
  const tRetry = now(), windowsBefore = new Map((await api('/txs')).map(x => [x.id, `${x.not_before}..${x.not_after}`]));
  await page.locator('#dlg-yes').click();
  const { t: Cr } = await waitState(idC, t => t.state !== 'failed', 'to leave failed after Retry', 20000);
  check('Retry put the same signed transaction back', Cr.state === 'signed' && Cr.retries === 1 && Cr.txid === C.txid, `${Cr.state} retries ${Cr.retries}`);
  check('tx.retried in the trail', (await events('tx.retried')).some(e => e.detail.includes(`id=${idC}`)));
  // D128: back in line with a fresh window, one gap at the current pace from the retry
  // (at least 17 s); every other transaction keeps its window.
  const txsAfter = await api('/txs'), cAfter = txsAfter.find(x => x.id === idC);
  check('Retry gave it a fresh window from now', cAfter.not_before >= tRetry + 17 && cAfter.not_after > cAfter.not_before, `opens ${cAfter.not_before - tRetry}s after the retry`);
  check('Retry moved no other window', txsAfter.filter(x => x.id !== idC).every(x => windowsBefore.get(x.id) === `${x.not_before}..${x.not_after}`));
  // Open its window: openOneWindow re-lays the waiting sends and opens one of them, so
  // re-lay until the open one is the retried transaction (another one sent meanwhile is
  // just sent early, inside its window).
  const cap = 8 * txsAfter.filter(x => x.state === 'signed').length;
  let opened = null;
  for (let i = 0; i < cap && opened !== idC; i++) opened = await openOneWindow();
  must('the retried transaction\'s window opened', opened === idC, `opened ${opened}`);
  const { t: C2 } = await waitSent(idC);
  check('re-sent as is at its window', C2.state === 'broadcasting' && C2.txid === C.txid && chainTx(C.txid).inMempool, C2.txid.slice(0, 16));
  await overview();
  check('Overview: nothing needs you after the retry', (await count('#dash-todo .ov-row')) === 0 && (await count('#dash-todo [data-retry]')) === 0);
  const heightC = await mine(1);
  const { t: C3 } = await waitConfirmed(idC);
  check('the retried transaction confirmed', C3.block?.height === heightC && C3.retries === 1 && C3.attempts_failed === 0, `block ${C3.block?.height}`);
  await timeline();
  row = await timelineRow(idC);
  check('Timeline inspector remembers the retry', /put back in line by hand 1×/.test(row.meta.Retries || '') && row.state === 'Confirmed', JSON.stringify(row.meta));
  await shot('timeline-retried');

  // ---- 13. pause / resume ----
  setPhase('pause / resume');
  await overview();
  await page.locator('#dash-pause').click();
  await page.waitForFunction(() => document.getElementById('dash-headline-n').textContent === 'Paused', null, { timeout: 15000 });
  check('engine paused', (await api('/engine/status')).paused === true && (await events('engine.paused')).length === 1);
  check('Overview: Paused, Resume offered', (await page.locator('#dash-resume').isVisible()) && !(await page.locator('#dash-pause').isVisible()));
  await shot('overview-paused');
  const idD = await openOneWindow();
  await sleep(Math.max(3000, TICK * 2500));
  check('nothing sent while paused', jtx(await journey(), idD).state === 'signed');
  await overview();
  if (!(await page.locator('#dash-controls').evaluate(el => el.open))) {
    await page.locator('#dash-controls > summary').click();
  }
  await page.locator('#tick-btn').click();
  await page.waitForFunction(() => /manual tick/.test(document.getElementById('dash-tick-msg').textContent), null, { timeout: 15000 });
  check('manual tick while paused says so', /paused/.test(await text('#dash-tick-msg')), (await text('#dash-tick-msg')).slice(0, 120));
  await track();
  check('Start & track shows the pause', await page.locator('#wz-resume').isVisible());
  await shot('track-paused');
  await overview();
  await page.locator('#dash-resume').click();
  await page.waitForFunction(() => document.getElementById('dash-headline-n').textContent !== 'Paused', null, { timeout: 15000 });
  check('engine resumed', (await api('/engine/status')).paused === false && (await events('engine.resumed')).length === 1);
  const { t: D } = await waitSent(idD);
  check('the held transaction went out after Resume', D.state === 'broadcasting', `tx ${idD}`);

  // ---- 14. the rest of the plan ----
  setPhase('remaining sends');
  let remaining = (await api('/txs')).filter(t => t.state === 'signed').map(t => t.id);
  let sentSoFar = N - remaining.length, visibleLeft = true;
  while (remaining.length) {
    // One block between the two parts, so the blocks alone show which part went first.
    if (visibleLeft && !cli(OLD, 'listunspent', 0, 9999999, JSON.stringify([...visible])).length) { await mine(1); visibleLeft = false; }
    const id = await openOneWindow();
    const { t } = await waitSent(id);
    const c = chainTx(t.txid);
    if (!c.inMempool) check(`tx ${id} in the mempool after its send`, false, t.txid);
    sentSoFar++;
    if (sentSoFar % 4 === 0) await mine(1);
    remaining = (await api('/txs')).filter(x => x.state === 'signed').map(x => x.id);
    log(`  sent ${sentSoFar}/${N} · ${remaining.length} left`);
  }
  check('every transaction was sent exactly once', (await journey()).txs.every(t => SENT.includes(t.state) && t.resends === 0), `${N} sent`);
  check('the plan\'s sends are distinct and all inside their windows', (j => j.sends.length === N && new Set(j.sends.map(s => s.txid)).size === N && j.sends.every(s => s.sent_inside_window))(await journey()));
  const finalHeight = await mine(1);
  await until(async () => (await journey()).txs.every(t => t.state === 'confirmed'), 'every transaction to confirm', 60000);
  const jAll = await journey();
  check('every transaction is confirmed where bitcoind says', jAll.txs.every(t => { const c = chainTx(t.txid); return c.confirmations >= 1 && c.blockheight === t.block?.height; }), `heights ${[...new Set(jAll.txs.map(t => t.block?.height))].sort().join(',')}`);
  await timeline();
  check('Timeline: every row Confirmed', (await all('#viz-rows tr.c-row .c-st')).every(s => s === 'Confirmed') && (await count('#viz-chart .conf')) === N);
  check('Timeline punch card: N sends over one server', (await count('#viz-punch .c-punch .cell i')) === N, (await all('#viz-checks > span')).join(' · '));
  check('Timeline progress bar: all confirmed', new RegExp(`^${N}of ${N} transactions confirmed`).test(await text('#viz-headline')) && (await count('#viz-bar .seg-ok')) === 1, await text('#viz-headline'));
  await shot('timeline-all-confirmed');

  // ---- 14a. what the blocks say, without asking longship ----
  setPhase('the chain itself');
  const audit = chainAudit({ cli, addresses, fundedFrom, planFrom, to: finalHeight, visibleFirst: true });
  const kinds = k => audit.faults.filter(f => f.kind === k).map(f => f.detail).join('; ');
  check('the blocks hold one spend per address', audit.sends.length === SENDS && !kinds('not-sent') && !kinds('address-split'), kinds('not-sent') || kinds('address-split') || `${audit.sends.length} transactions`);
  check('no transaction combines two addresses', !kinds('combined'), kinds('combined') || `inputs ${audit.sends.map(x => x.outpoints.length).join(',')}`);
  check('every coin of the plan is spent in them', audit.sends.flatMap(x => x.outpoints).sort().join() === [...coinAt.keys()].sort().join(), `${COINS} coins`);
  const heights = v => audit.sends.filter(x => audit.visible.has(x.addresses[0]) === v).map(x => x.height);
  check('key-visible coins went first', !kinds('order'), kinds('order') || `key-visible in blocks ${heights(true).join(',')}; then ${heights(false).join(',')}`);

  // ---- 15. completion: verified against the chain ----
  setPhase('completed + verified');
  await until(async () => (await events('plan.verified')).length ? true : null, 'plan.verified', 60000);
  const planDone = await planStatus();
  check('plan completed and verified', planDone.status === 'completed' && planDone.verification?.status === 'verified' && planDone.verification.outputs_checked >= N, JSON.stringify(planDone.verification));
  const oldBal = cli(OLD, 'getbalances').mine, newBal = cli(NEW, 'getbalances').mine;
  const outSats = jAll.txs.reduce((a, t) => a + t.outputs.reduce((b, o) => b + o.amount_sats, 0), 0);
  check('old Core wallet is empty', oldBal.trusted === 0 && oldBal.untrusted_pending === 0, JSON.stringify(oldBal));
  check('new Core wallet holds exactly the planned outputs', Math.round(newBal.trusted * 1e8) === outSats, `${newBal.trusted} BTC vs ${btc8(outSats)}`);
  check('old wallet in longship has no coins left', (await api('/wallets/old/utxos')).length === 0);
  await track();
  await page.waitForFunction(() => document.getElementById('wz-done-title').textContent === 'Migration complete', null, { timeout: 30000 });
  // D117: verified, but the last transactions are under six blocks — erase waits for them.
  check('Start & track: Migration complete, erase waits for six blocks', /Your funds are on the destination wallet/.test(await text('#wz-done-body'))
    && (await page.locator('#completion-erase').isDisabled()) && /not yet 6 blocks deep/.test(await text('#cleanup-help')), await text('#cleanup-help'));
  check('erase refused while under six blocks', /less than 6 blocks deep/.test(JSON.stringify((await post('/vault/erase', { name: VAULT, confirm_name: VAULT }, { allowError: true, full: true })).body)));
  check('Start & track journey ends verified', /verified on-chain/.test(await page.locator('#track-journey .c-step').last().textContent()));
  check('the completion screen says what moved off visible keys', (await text('#done-key-visible')) === `${btc8(visibleSats).replace(/\.?0+$/, '')} BTC moved off visible keys. 0 coins with visible keys remain in the old wallet.`, await text('#done-key-visible'));
  await shot('track-complete');
  await overview();
  check('Overview: Previous migration · verified', (await text('#dash-headline-n')) === 'Previous migration' && /completed and verified/.test(await text('#dash-headline-text')), await text('#dash-headline-text'));
  await shot('overview-complete');
  await timeline();
  check('Timeline: previous migration', /previous migration/.test(await text('#viz-headline')), await text('#viz-headline'));
  await activity();
  check('Activity console: plan.completed and plan.verified', (await consoleLines('plan.completed')).length === 1 && (await consoleLines('plan.verified')).length === 1);
  // Every ERROR-level line must come from a failure this run forced; anything else is the
  // app misbehaving (listed in the detail).
  const forced = new Set(['tx.broadcast_failed', 'tx.broadcast_attempt_failed', 'scheduler.broadcast_failures', 'scheduler.backend_unreachable',
    'log.warn', 'log.error', 'engine.tick_refused']);
  const errorKinds = await page.evaluate(() => [...document.querySelectorAll('#activity-list details.term-line.lvl-error')].map(l => l.querySelector('.term-kind').textContent));
  check('Activity console: every ERROR line is one of the forced failures', errorKinds.every(k => forced.has(k)), `${await text('#term-count-problem')} · kinds ${[...new Set(errorKinds)].join(',') || 'none'}`);
  await shot('activity-complete');

  // ---- 16. watched six blocks ----
  setPhase('watched 6 blocks');
  for (let i = 0; i < 6; i++) await mine(1);
  await until(async () => (await journey()).txs.every(t => t.watched?.done), 'every transaction watched six blocks', 60000);
  const jW = await journey();
  check('journey: every row watched 6 blocks deep', jW.txs.every(t => t.watched.done && t.reorgs === 0), `blocks_seen ${[...new Set(jW.txs.map(t => t.watched.blocks_seen))].join('/')}`);
  check('chain depth agrees', jW.txs.every(t => chainTx(t.txid).confirmations >= 6));
  await timeline();
  check('Timeline rows: 6 blocks deep', (await all('#viz-rows tr.c-row')).every(s => /6 blocks deep/.test(s)));
  row = await timelineRow(idA);
  check('Timeline inspector: Watched done, no reorg', /6 blocks deep, no reorg/.test(row.meta.Watched || ''), row.meta.Watched || '');
  await shot('timeline-watched');
  check('no tx.reorg_suspected in the trail', (await events('tx.reorg_suspected')).length === 0);
  // D117: six blocks deep — now the cleanup offers the erase.
  await track();
  await page.waitForFunction(() => !document.getElementById('completion-erase').disabled, null, { timeout: 30000 }).catch(() => {});
  check('Start & track: cleanup offered once six blocks deep', !(await page.locator('#completion-erase').isDisabled()), await text('#cleanup-help'));

  // ---- the page itself ----
  setPhase('page');
  check('no page errors', pageErrors.length === 0, pageErrors.join(' | '));
  check('no 5xx answers', serverErrors.length === 0, serverErrors.join(' | '));
  await page.setViewportSize({ width: 390, height: 844 });
  await timeline();
  check('Timeline fits a phone', await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await shot('timeline-phone');
  return { N, txidA };
}

function table() {
  const w1 = Math.max(...results.map(r => r.phase.length), 5), w2 = Math.max(...results.map(r => r.what.length), 5);
  console.log('\nphase'.padEnd(w1 + 1) + ' | ' + 'check'.padEnd(w2) + ' | result | detail');
  console.log('-'.repeat(w1) + '-|-' + '-'.repeat(w2) + '-|--------|-------');
  for (const r of results) console.log(r.phase.padEnd(w1) + ' | ' + r.what.padEnd(w2) + ' | ' + (r.ok ? 'ok    ' : 'FAIL  ') + ' | ' + r.detail.slice(0, 100));
  fs.writeFileSync(path.join(OUT, 'phases.json'), JSON.stringify(results, null, 1));
}

(async () => {
  let fatal = null;
  try { await main(); }
  catch (e) { fatal = e; failures++; log('ABORTED: ' + e.message); try { if (page) await shot('aborted'); } catch { /* no page */ } }
  finally {
    try { if (browser) await browser.close(); } catch { /* already gone */ }
    if (server && !KEEP_SERVER) { server.wanted = true; server.kill('SIGTERM'); }
    for (const w of [OLD, NEW, CONTROL]) { try { cli(null, 'unloadwallet', w); } catch { /* not loaded */ } }
    table();
    const secs = ((Date.now() - t0) / 1000).toFixed(0);
    console.log(`\n${results.filter(r => r.ok).length} checks passed, ${failures} failed · ${secs}s · screenshots in ${SHOTS}${fatal ? '\nABORTED at ' + phase + ': ' + fatal.message : ''}`);
    if (KEEP_SERVER && server) console.log(`longship left running on http://127.0.0.1:${PORT}/#token=${TOKEN} (pid ${server.pid})`);
    process.exit(failures ? 1 : 0);
  }
})();
