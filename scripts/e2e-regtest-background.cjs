#!/usr/bin/env node
// e2e-regtest-background.cjs — D122 live: a plan keeps sending while its vault is LOCKED.
// The real binary, real bitcoind + electrs on regtest, real signatures from Core.
//
// Scenarios
//   A  finishes while locked: start, Lock (the screen only), then nothing but mining. The
//      node refuses the first sends as "warming up" (more refusals than the strike limit):
//      none of them strikes. Every transaction is sent, confirms and goes six blocks deep
//      with the vault locked; the vault then closes itself (settled). Reopened: completed +
//      verified, no failure, the trail in the right order, the destination holds exactly
//      the planned outputs.
//   B  power cut while sending in the background: the server is SIGKILLed after the first
//      send, started again — the vault list says nothing is being sent, nothing goes out —
//      the vault is opened with its password, locked again, and the plan finishes, every
//      transaction exactly once.
//   C  the real page (Playwright, when available): Lock → the vault list shows "sending in
//      the background — locked" with Pause and close; Pause and close through its dialog →
//      the vault closed, and it opens paused.
//   D  D123, the plan keeps sending after a restart (`--keep-sending-after-restart`, what the
//      StartOS package runs): Lock saves the vault's key beside it; the server is SIGKILLed
//      twice mid-plan and started again with nobody opening anything; each time the vault
//      is back open by itself, already screen-locked, the node first refuses as "warming
//      up" (no strike), and the plan finishes — every transaction handed over exactly once,
//      the vault closes itself once settled and the saved key is gone.
//   S  D124, a new address already used: before anything is sent the miner pays one of the
//      second transaction's addresses (from outside the plan), and the read node first
//      cannot answer the check (nothing sent, no strike). Locked, the first and third go out
//      and the second is stopped — StartOS sees "sending, a transaction needs you"; once the
//      others are six deep the vault closes itself (needs you) and the key is gone. Opened:
//      the row names the used address; Send anyway sends it; every tx handed over once and
//      the destination holds the planned outputs plus the outside payment.
//   U  the upgrade over a running plan (only with --old-bin, a longship built from an older
//      version, e.g. 0.1.0:31 = 030e58b, which saves no key): the old binary sends with the
//      vault open, is stopped with SIGTERM (what StartOS sends) after its first send, and the
//      new binary starts on the same vault dir with --keep-sending-after-restart. Expected:
//      nothing opens by itself, no key file, nothing sent, the status says nothing is sent;
//      one password open saves the key and the plan carries on; a SIGKILL after that resumes
//      by itself; every transaction handed over exactly once.
//   V  as U, but the old version's first send is cut mid-way: its bytes reach the node and
//      the answer never comes back before the SIGTERM. The new version must learn it from the
//      network and not send it again.
//
// Run (repo root; the regtest stack up — scripts/regtest-stack.sh up; cargo build -p longship):
//   NODE_PATH=<dir with playwright> node scripts/e2e-regtest-background.cjs [--port 8830] [--tick-secs 2] [--skip-ui]
//     [--only ABDSCUV] [--old-bin <path to an older longship>]
// It creates Core wallets with a bg- prefix and spends from "miner" only. Own ports (8830,
// proxy 60497), so it never collides with e2e-regtest.cjs (8821, 60499).
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt; };
const PORT = +opt('--port', 8830);
const TICK = +opt('--tick-secs', 2);
const SKIP_UI = argv.includes('--skip-ui');
const ONLY = opt('--only', null);
const OLD_BIN = opt('--old-bin', null);
const wanted = letter => !ONLY || ONLY.includes(letter);
const ROOT = path.resolve(__dirname, '..');
const TARGET = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
const BIN = path.join(TARGET, 'debug', 'longship');
const OUT = path.join(TARGET, 'e2e-regtest-background');
const RUN = path.join(OUT, 'run');
const DATADIR = process.env.BITCOIN_REGTEST_DATADIR || path.join(os.homedir(), '.bitcoin-regtest');
const CLI = ['/opt/homebrew/bin/bitcoin-cli', '/opt/homebrew/opt/bitcoin/bin/bitcoin-cli', '/usr/local/opt/bitcoin/bin/bitcoin-cli'].find(p => fs.existsSync(p)) || 'bitcoin-cli';
const ELECTRS_PORT = 60401, PROXY_PORT = 60497;
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const PASSWORD = `regtest-bg-Vault-${STAMP}-7Qx`;
const STRIKE_LIMIT = 3;

// ---------- bookkeeping ----------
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
async function until(fn, what, timeoutMs = 20000, everyMs = 300) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    try { last = await fn(); if (last) return last; } catch (e) { last = e; }
    await sleep(everyMs);
  }
  throw new Error(`timed out after ${timeoutMs / 1000}s waiting for ${what}${last instanceof Error ? ' (last error: ' + last.message + ')' : ''}`);
}
const btc8 = sats => (sats / 1e8).toFixed(8);
const sats = btc => Math.round(Number(btc) * 1e8);

// ---------- bitcoin-cli / electrs ----------
function cli(wallet, ...args) {
  const out = execFileSync(CLI, ['-regtest', `-datadir=${DATADIR}`, ...(wallet ? [`-rpcwallet=${wallet}`] : []), ...args.map(String)],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try { return JSON.parse(out); } catch { return out; }
}
function electrum(method, params = []) {
  return new Promise((resolve, reject) => {
    const s = net.connect(ELECTRS_PORT, '127.0.0.1');
    let buf = '';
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
const created = [];
function createWallet(name) { cli(null, '-named', 'createwallet', `wallet_name=${name}`, 'descriptors=true'); created.push(name); return name; }
function singleSigKey(wallet) {
  const d = cli(wallet, 'listdescriptors').descriptors.find(x => x.desc.startsWith('wpkh(') && !x.internal);
  const m = /^wpkh\(\[([0-9a-f]{8})\/84h\/1h\/0h\]([a-zA-Z0-9]+)\/0\/\*\)(#\w+)?$/.exec(d.desc);
  if (!m) throw new Error(`unexpected descriptor from ${wallet}: ${d.desc}`);
  return { desc: d.desc, fingerprint: m[1], tpub: m[2] };
}
// The old wallet's spends as Core sees them: txid → confirmations.
function spendsOf(wallet) {
  const out = new Map();
  for (const t of cli(wallet, 'listtransactions', '*', 1000, 0, true)) if (t.category === 'send') out.set(t.txid, t.confirmations);
  return out;
}

// ---------- the proxy in front of electrs: refuse broadcasts as "warming up" ----------
// Line-buffered both ways, so an injected answer never lands inside an electrs line.
function startProxy() {
  const st = { warmupLeft: 0, refused: 0, broadcasts: 0, hangNext: 0, hung: 0, failHistory: false, historyRefused: 0, sockets: new Set() };
  const server = net.createServer(client => {
    const up = net.connect(ELECTRS_PORT, '127.0.0.1');
    st.sockets.add(client); st.sockets.add(up);
    let cbuf = '', ubuf = '';
    client.on('data', chunk => {
      cbuf += chunk.toString('utf8');
      let i;
      while ((i = cbuf.indexOf('\n')) >= 0) {
        const line = cbuf.slice(0, i); cbuf = cbuf.slice(i + 1);
        let j = null; try { j = JSON.parse(line); } catch { /* forward */ }
        if (j && !Array.isArray(j) && j.method === 'blockchain.scripthash.get_history' && st.failHistory) {
          // D124: the read node cannot answer the address check.
          st.historyRefused++;
          client.write(JSON.stringify({ jsonrpc: '2.0', id: j.id, error: { code: -32603, message: 'history unavailable' } }) + '\n');
          continue;
        }
        if (j && !Array.isArray(j) && j.method === 'blockchain.transaction.broadcast') {
          st.broadcasts++;
          if (st.warmupLeft > 0) {
            st.warmupLeft--; st.refused++;
            client.write(JSON.stringify({ jsonrpc: '2.0', id: j.id, error: { code: -28, message: 'Loading block index…' } }) + '\n');
            continue;
          }
          if (st.hangNext > 0) {
            // The bytes reach the network (Core's mempool) but the answer never comes back:
            // a stop landing here is a send cut off mid-way.
            st.hangNext--;
            try { cli(null, 'sendrawtransaction', j.params[0]); st.hung++; } catch (e) { log(`  proxy: hung send failed: ${e.message}`); }
            continue;
          }
        }
        up.write(line + '\n');
      }
    });
    up.on('data', chunk => {
      ubuf += chunk.toString('utf8');
      let i;
      while ((i = ubuf.indexOf('\n')) >= 0) { client.write(ubuf.slice(0, i + 1)); ubuf = ubuf.slice(i + 1); }
    });
    const done = () => { client.destroy(); up.destroy(); st.sockets.delete(client); st.sockets.delete(up); };
    for (const s of [client, up]) { s.on('close', done); s.on('error', done); }
  });
  st.close = () => new Promise(r => { for (const s of st.sockets) s.destroy(); server.close(() => r()); });
  return new Promise((resolve, reject) => { server.once('error', reject); server.listen(PROXY_PORT, '127.0.0.1', () => resolve(st)); });
}

// ---------- the longship server ----------
let TOKEN, server;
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
const status = p => api(p, { allowError: true, full: true }).then(x => x.status);
async function startServer(tag, { fresh, keep = false, bin = BIN }) {
  if (fresh) { fs.rmSync(RUN, { recursive: true, force: true }); fs.mkdirSync(path.join(RUN, 'vaults'), { recursive: true }); }
  const tokenFile = path.join(RUN, 'token');
  fs.rmSync(tokenFile, { force: true });
  const logFile = path.join(OUT, `server-${tag}.log`);
  const fd = fs.openSync(logFile, 'w');
  const flags = ['--network', 'regtest', '--port', String(PORT), '--vault-dir', path.join(RUN, 'vaults'), '--token-file', tokenFile, '--tick-secs', String(TICK)];
  if (keep) flags.push('--keep-sending-after-restart');
  server = spawn(bin, flags,
    { cwd: RUN, stdio: ['ignore', fd, fd], env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'info' } });
  server.exited = new Promise(r => server.on('exit', code => { if (!server?.wanted) log(`server exited with code ${code} (see ${logFile})`); r(); }));
  await until(() => fs.existsSync(tokenFile) && fs.readFileSync(tokenFile, 'utf8').trim(), 'the token file', 30000);
  TOKEN = fs.readFileSync(tokenFile, 'utf8').trim();
  await until(async () => (await fetch(`http://127.0.0.1:${PORT}/health`)).ok, `the server on :${PORT}`, 30000);
  log(`  longship on http://127.0.0.1:${PORT} (log: ${logFile})`);
}
async function stopServer(signal = 'SIGTERM') {
  if (!server) return;
  server.wanted = true; server.kill(signal);
  await Promise.race([server.exited, sleep(10000)]);
  server = null;
}
async function events(kind) { return ((await api(`/events?kind=${encodeURIComponent(kind)}&limit=500`)).events || []).filter(e => e.kind === kind); }

// ---------- one funded, signed, started plan, its windows a few seconds apart ----------
async function preparePlan(tag, vault, coins) {
  const OLD = createWallet(`bg-old-${STAMP}-${tag}`), NEW = createWallet(`bg-new-${STAMP}-${tag}`);
  const amounts = coins.map((c, i) => c + i * 1_337);
  const pay = {};
  for (const s of amounts) pay[cli(OLD, 'getnewaddress', '', 'bech32')] = btc8(s);
  cli('miner', 'sendmany', '', JSON.stringify(pay));
  await mine(1);
  must(`${tag}: ${coins.length} coins funded`, cli(OLD, 'listunspent').length === coins.length);
  await post('/vault/create', { name: vault, password: PASSWORD, network: 'regtest' });
  await post('/chain/node', { electrum_url: `tcp://127.0.0.1:${PROXY_PORT}`, local: true });
  const o = singleSigKey(OLD), n = singleSigKey(NEW);
  await post('/wallets/old/import', { xpub: o.tpub, script_type: 'wpkh', fingerprint: o.fingerprint, account: 0, label: 'old' });
  await post('/wallets/new/import', { xpub: n.tpub, script_type: 'wpkh', fingerprint: n.fingerprint, account: 0 });
  await post('/wallets/old/sync');
  await post('/plan/generate', { dial: 1, fee_range_sat_per_vb: [2, 4] });
  await post('/plan/review');
  await post('/txs/build-all');
  for (const t of await api('/txs')) {
    const { psbt } = await api(`/txs/${t.id}/psbt`);
    const r = cli(OLD, 'walletprocesspsbt', psbt);
    must(`${tag}: Core signs #${t.id}`, r.complete);
    await post(`/txs/${t.id}/submit-signed`, { psbt: r.psbt });
  }
  const txs = await api('/txs');
  must(`${tag}: every tx signed and held`, txs.every(t => t.state === 'signed'), txs.map(t => t.state).join(','));
  await post('/plan/start');
  const detail = await api('/plan/detail');
  return { OLD, NEW, n: txs.length, detail, total: amounts.reduce((a, b) => a + b, 0) };
}
async function lockScreen(tag) {
  const r = await post('/vault/lock');
  must(`${tag}: Lock locks the screen only`, r.screen_locked === true, JSON.stringify(r));
  const s = await api('/vault/status');
  check(`${tag}: status says sending in the background`, s.unlocked === false && s.screen_locked === true && s.migration === 'sending_background', JSON.stringify(s).slice(0, 200));
  check(`${tag}: vault data refused while locked (423)`, (await status('/plan')) === 423 && (await status('/txs')) === 423 && (await status('/plan/journey')) === 423);
}
// Mine until every spend of `wallet` is `depth` deep and there are `n` of them.
async function mineUntilDeep(wallet, n, depth, timeoutMs) {
  return until(async () => {
    const sp = spendsOf(wallet);
    if (sp.size === n && [...sp.values()].every(c => c >= depth)) return sp;
    await mine(1);
    return null;
  }, `${n} spends ${depth} blocks deep`, timeoutMs, 1500);
}
async function verifyOutcome(tag, plan) {
  const ps = (await api('/setup/status')).plan;
  check(`${tag}: plan completed and verified`, ps.status === 'completed' && ps.verification?.status === 'verified', JSON.stringify(ps.verification));
  const txs = await api('/txs');
  check(`${tag}: every tx confirmed, no failure count`, txs.every(t => t.state === 'confirmed' && !(t.broadcast_failures > 0)), txs.map(t => `${t.state}/${t.broadcast_failures ?? 0}`).join(' '));
  const outSats = plan.detail.txs.reduce((a, t) => a + t.outputs.reduce((b, o) => b + o.amount_sats, 0), 0);
  const nOut = plan.detail.txs.reduce((a, t) => a + t.outputs.length, 0);
  const dest = cli(plan.NEW, 'listunspent');
  check(`${tag}: destination holds exactly the planned outputs`, dest.length === nOut && dest.reduce((a, u) => a + sats(u.amount), 0) === outSats, `${dest.length}/${nOut} coins, ${btc8(outSats)} BTC`);
  check(`${tag}: old wallet empty on Core`, cli(plan.OLD, 'listunspent', 0).length === 0);
  check(`${tag}: no tx struck failed`, (await events('tx.broadcast_failed')).length === 0 && (await events('tx.broadcast_attempt_failed')).length === 0);
}

// ---------- scenarios ----------
async function scenarioA(proxy) {
  setPhase('A: finishes while locked');
  await startServer('A', { fresh: true });
  const vault = `bg-a-${STAMP}`;
  const plan = await preparePlan('A', vault, [410_000, 520_000, 630_000]);
  await post('/plan/reschedule', { start_offset_secs: 3, spacing_secs: 8, window_secs: 1800 });
  proxy.warmupLeft = STRIKE_LIMIT + 1; // more refusals than the strike limit
  await lockScreen('A');
  log(`  locked; ${plan.n} txs to go; the node refuses the next ${proxy.warmupLeft} sends as warming up`);
  await mineUntilDeep(plan.OLD, plan.n, 7, 240000);
  check('A: the warm-up refusals happened while locked', proxy.refused === STRIKE_LIMIT + 1, `${proxy.refused} refused, ${proxy.broadcasts} broadcasts seen`);
  await until(async () => { const s = await api('/vault/status'); return !s.unlocked && !s.screen_locked; }, 'the vault to close itself (settled)', 120000, 1000);
  const s = await api('/vault/status');
  check('A: closed itself; nothing is being sent', s.migration === 'nothing', JSON.stringify(s.background));
  const row = (await api('/vault/list')).vaults.find(v => v.name === vault);
  check('A: the list no longer shows it sending', row && row.sending_in_background === false, JSON.stringify(row));
  await post('/vault/open', { name: vault, password: PASSWORD });
  await verifyOutcome('A', plan);
  const id = kind => events(kind).then(e => e.map(x => x.id));
  const [locked] = await id('vault.screen_locked');
  const sends = await id('tx.broadcast');
  const closed = (await events('vault.locked')).find(e => /closed itself/.test(e.detail));
  check('A: every send happened after the screen locked', locked && sends.length === plan.n && sends.every(x => x > locked), `${sends.length} sends`);
  check('A: the vault closed itself only after the plan settled', closed && sends.every(x => x < closed.id) && /six blocks deep/.test(closed.detail), closed?.detail);
  const nr = await events('tx.send_node_not_ready');
  check('A: each warm-up refusal logged as NOT a strike', nr.length === STRIKE_LIMIT + 1 && nr.every(e => /NOT a strike/.test(e.detail)), `${nr.length} events`);
  // The shareable diagnostic log: it downloads (its leak check passes on the new events)
  // and carries neither a txid nor how many transactions the plan had.
  const diag = await api('/events/export/diagnostic', { allowError: true, full: true });
  const diagText = typeof diag.body === 'string' ? diag.body : JSON.stringify(diag.body);
  const txids = [...spendsOf(plan.OLD).keys()];
  check('A: the diagnostic log downloads, with no txid and no transaction counts', diag.status === 200 && !txids.some(t => diagText.includes(t)) && !/transaction\(s\) left/.test(diagText) && /screen_locked|send_node_not_ready/.test(diagText), `HTTP ${diag.status}, ${diagText.length} chars`);
  await stopServer();
}

async function scenarioB(proxy) {
  setPhase('B: power cut while sending in the background');
  const handedBefore = proxy.broadcasts;
  await startServer('B1', { fresh: true });
  const vault = `bg-b-${STAMP}`;
  const plan = await preparePlan('B', vault, [450_000, 560_000, 670_000]);
  await post('/plan/reschedule', { start_offset_secs: 2, spacing_secs: 40, window_secs: 3600 });
  await lockScreen('B');
  await until(() => spendsOf(plan.OLD).size >= 1, 'the first send while locked', 60000, 500);
  await stopServer('SIGKILL');
  const afterCut = spendsOf(plan.OLD).size;
  log(`  SIGKILL after ${afterCut} send(s) — no clean shutdown`);
  await startServer('B2', { fresh: false });
  const s = await api('/vault/status');
  check('B: after the restart nothing is open, the status says nothing is sent', s.unlocked === false && s.screen_locked === false && s.migration === 'nothing', JSON.stringify(s).slice(0, 160));
  await sleep(12000);
  check('B: nothing sent while the vault waits for its password', spendsOf(plan.OLD).size === afterCut);
  await post('/vault/open', { name: vault, password: PASSWORD });
  check('B: the vault opens normally', (await api('/vault/status')).unlocked === true);
  await lockScreen('B (again)');
  await mineUntilDeep(plan.OLD, plan.n, 7, 300000);
  await until(async () => { const st = await api('/vault/status'); return !st.unlocked && !st.screen_locked; }, 'the vault to close itself', 120000, 1000);
  await post('/vault/open', { name: vault, password: PASSWORD });
  await verifyOutcome('B', plan);
  // Counted where the bytes go — the proxy in front of electrs: each transaction handed over
  // exactly once, whether the cut landed before the send, between the send and its record
  // (then the vault learns it from the chain: the exposed row is promoted by a block), or
  // after it.
  const handed = proxy.broadcasts - handedBefore;
  const sends = await events('tx.broadcast');
  check('B: every tx handed to the network exactly once, across the cut', spendsOf(plan.OLD).size === plan.n && handed === plan.n,
    `${handed} broadcasts for ${plan.n} txs · ${sends.length} recorded as sends, ${plan.n - sends.length} learned from the chain after the cut`);
  await stopServer();
}

async function scenarioD(proxy) {
  setPhase('D: the plan keeps sending after a restart (D123)');
  const handedBefore = proxy.broadcasts, refusedBefore = proxy.refused;
  await startServer('D1', { fresh: true, keep: true });
  const vault = `bg-d-${STAMP}`;
  const keyFile = path.join(RUN, 'vaults', `${vault}.db.resume`);
  const plan = await preparePlan('D', vault, [440_000, 550_000, 660_000, 770_000]);
  await post('/plan/reschedule', { start_offset_secs: 2, spacing_secs: 25, window_secs: 3600 });
  await lockScreen('D');
  check('D: Lock saved the vault key beside it, owner-only', fs.existsSync(keyFile) && (fs.statSync(keyFile).mode & 0o777) === 0o600);
  check('D: the saved key is not the password', !fs.readFileSync(keyFile, 'utf8').includes(PASSWORD));
  let cuts = 0;
  for (const [sentBefore, tag] of [[1, 'D2'], [2, 'D3']]) {
    await until(() => spendsOf(plan.OLD).size >= sentBefore, `send #${sentBefore} before cut ${cuts + 1}`, 120000, 500);
    await stopServer('SIGKILL');
    cuts++;
    const afterCut = spendsOf(plan.OLD).size;
    proxy.warmupLeft = STRIKE_LIMIT + 1; // the node "warms up" after the power cut
    log(`  SIGKILL #${cuts} after ${afterCut} send(s); the node refuses the next ${proxy.warmupLeft} sends as warming up`);
    await startServer(tag, { fresh: false, keep: true });
    // The very first request after boot: open in the server, locked to the page.
    const s = await api('/vault/status');
    check(`D: after restart ${cuts} the vault is back by itself, screen-locked from the first request`,
      s.unlocked === false && s.screen_locked === true && s.migration === 'sending_background', JSON.stringify(s).slice(0, 200));
    check(`D: after restart ${cuts} vault data is refused (423)`, (await status('/plan')) === 423 && (await status('/txs')) === 423);
    const row = (await api('/vault/list')).vaults.find(v => v.name === vault);
    check(`D: after restart ${cuts} the list shows it sending in the background`, row && row.sending_in_background === true, JSON.stringify(row));
  }
  await mineUntilDeep(plan.OLD, plan.n, 7, 400000);
  check('D: the warm-up refusals after both restarts happened, none of them a strike', proxy.refused - refusedBefore === 2 * (STRIKE_LIMIT + 1),
    `${proxy.refused - refusedBefore} refused`);
  await until(async () => { const st = await api('/vault/status'); return !st.unlocked && !st.screen_locked; }, 'the vault to close itself (settled)', 120000, 1000);
  check('D: settled — the vault closed itself and the saved key is gone', !fs.existsSync(keyFile) && !fs.existsSync(`${keyFile}.tmp`));
  await post('/vault/open', { name: vault, password: PASSWORD });
  await verifyOutcome('D', plan);
  const handed = proxy.broadcasts - handedBefore - (proxy.refused - refusedBefore);
  const sends = await events('tx.broadcast');
  check('D: every tx handed to the network exactly once, across two cuts', spendsOf(plan.OLD).size === plan.n && handed === plan.n,
    `${handed} accepted broadcasts for ${plan.n} txs · ${sends.length} recorded as sends, ${plan.n - sends.length} learned from the chain after a cut`);
  const resumed = await events('vault.resumed_after_restart');
  const saved = await events('vault.resume_key_saved');
  const removed = await events('vault.resume_key_removed');
  check('D: the trail records both restarts and the key saved and removed', resumed.length === 2 && saved.length >= 1 && removed.length === 1,
    `resumed ${resumed.length}, saved ${saved.length}, removed ${removed.length}`);
  const nr = await events('tx.send_node_not_ready');
  check('D: each warm-up refusal is logged as NOT a strike, with the 12 h limit', nr.length === 2 * (STRIKE_LIMIT + 1) && nr.every(e => /NOT a strike/.test(e.detail) && /hold_limit=12h/.test(e.detail)),
    `${nr.length} events; ${nr[0]?.detail?.slice(0, 120)}`);
  await stopServer();
}

async function scenarioU(proxy, { midSend = false } = {}) {
  const U = midSend ? 'V' : 'U';
  setPhase(midSend ? 'V: the upgrade over a running plan, the old version cut mid-send' : 'U: the upgrade from an older version over a running plan');
  const handedBefore = proxy.broadcasts;
  proxy.warmupLeft = 0;
  await startServer(`${U}1-old`, { fresh: true, bin: OLD_BIN }); // the old version knows no --keep-sending-after-restart
  const vault = `bg-${U.toLowerCase()}-${STAMP}`;
  const keyFile = path.join(RUN, 'vaults', `${vault}.db.resume`);
  const plan = await preparePlan(U, vault, [430_000, 540_000, 650_000, 760_000]);
  if (midSend) proxy.hangNext = 1;
  await post('/plan/reschedule', { start_offset_secs: 2, spacing_secs: 20, window_secs: 3600 });
  // The old version sends only while the vault is open — as on the box before the sideload.
  await until(() => spendsOf(plan.OLD).size >= 1, 'the old version\'s first send', 90000, 500);
  if (midSend) {
    must(`${U}: the old version's first send is out and its answer held back`, proxy.hung === 1 && proxy.hangNext === 0);
    await sleep(1000);
  }
  await stopServer('SIGTERM');
  const afterStop = spendsOf(plan.OLD).size;
  log(`  old version stopped with SIGTERM after ${afterStop} send(s)`);
  check(`${U}: the old version saved no key`, !fs.existsSync(keyFile));

  await startServer(`${U}2-new`, { fresh: false, keep: true });
  const s = await api('/vault/status');
  check(`${U}: after the upgrade nothing opened by itself; the status says nothing is sent (StartOS: Nothing is being sent)`,
    s.unlocked === false && s.screen_locked === false && s.migration === 'nothing', JSON.stringify(s).slice(0, 200));
  check(`${U}: no key file appeared`, !fs.existsSync(keyFile));
  const row0 = (await api('/vault/list')).vaults.find(v => v.name === vault);
  check(`${U}: the list does not show it sending`, row0 && row0.sending_in_background === false, JSON.stringify(row0));
  await sleep(45000); // two or more send windows pass while it waits
  check(`${U}: nothing sent while the vault waits for its password`, spendsOf(plan.OLD).size === afterStop, `${spendsOf(plan.OLD).size} spends`);
  const logU2 = fs.readFileSync(path.join(OUT, `server-${U}2-new.log`), 'utf8');
  check(`${U}: the new version did not try to open anything by itself`, !/opened by itself|could not open by itself/.test(logU2));

  await post('/vault/open', { name: vault, password: PASSWORD });
  check(`${U}: the old vault opens in the new version with its password`, (await api('/vault/status')).unlocked === true);
  check(`${U}: that open saved the key, owner-only (the plan is sending)`, fs.existsSync(keyFile) && (fs.statSync(keyFile).mode & 0o777) === 0o600);
  check(`${U}: the trail records the key saved`, (await events('vault.resume_key_saved')).length === 1);
  await until(() => spendsOf(plan.OLD).size > afterStop, 'a send after the password open', 120000, 500);
  log(`  sending again: ${spendsOf(plan.OLD).size} of ${plan.n} out`);
  await lockScreen(U);
  if (spendsOf(plan.OLD).size < plan.n) {
    await stopServer('SIGKILL');
    log(`  SIGKILL after ${spendsOf(plan.OLD).size} send(s) — the first restart on the new version`);
    await startServer(`${U}3-new`, { fresh: false, keep: true });
    const s3 = await api('/vault/status');
    check(`${U}: the next restart resumes by itself, screen-locked`, s3.unlocked === false && s3.screen_locked === true && s3.migration === 'sending_background', JSON.stringify(s3).slice(0, 200));
  } else {
    check(`${U}: (every tx already out before the restart check — rerun with wider spacing)`, false);
  }
  await mineUntilDeep(plan.OLD, plan.n, 7, 400000);
  await until(async () => { const st = await api('/vault/status'); return !st.unlocked && !st.screen_locked; }, 'the vault to close itself (settled)', 120000, 1000);
  check(`${U}: settled — the vault closed itself and the saved key is gone`, !fs.existsSync(keyFile) && !fs.existsSync(`${keyFile}.tmp`));
  await post('/vault/open', { name: vault, password: PASSWORD });
  await verifyOutcome(U, plan);
  const handed = proxy.broadcasts - handedBefore;
  const sends = await events('tx.broadcast');
  if (midSend) check(`${U}: the send cut mid-way was learned from the network, never sent again`, sends.length === plan.n - 1, `${sends.length} recorded as sends`);
  check(`${U}: every tx handed to the network exactly once, across the upgrade and a cut`, spendsOf(plan.OLD).size === plan.n && handed === plan.n,
    `${handed} broadcasts for ${plan.n} txs · ${sends.length} recorded as sends, ${plan.n - sends.length} learned from the chain`);
  const resumed = await events('vault.resumed_after_restart');
  check(`${U}: the trail records one restart resumed by itself (not the upgrade)`, resumed.length === 1, `resumed ${resumed.length}`);
  await stopServer();
}

async function scenarioS(proxy) {
  setPhase('S: a new address already used — that send stops, the rest goes on (D124)');
  const handedBefore = proxy.broadcasts;
  await startServer('S1', { fresh: true, keep: true });
  const vault = `bg-s-${STAMP}`;
  const keyFile = path.join(RUN, 'vaults', `${vault}.db.resume`);
  const plan = await preparePlan('S', vault, [420_000, 530_000, 640_000]);
  must('S: three transactions', plan.n === 3, String(plan.n));
  await post('/plan/reschedule', { start_offset_secs: 3, spacing_secs: 15, window_secs: 3600 });
  const order = (await api('/txs')).sort((a, b) => a.not_before - b.not_before);
  const victim = order[1];
  const victimAddr = plan.detail.txs.find(t => t.id === victim.id).outputs[0].to_address;
  const OUTSIDE = 12_345;
  cli('miner', 'sendtoaddress', victimAddr, btc8(OUTSIDE));
  await mine(1);
  log(`  paid ${OUTSIDE} sats to tx ${victim.id}'s address from outside the plan`);
  proxy.failHistory = true;
  await lockScreen('S');
  await sleep(10000);
  check('S: while the read node cannot answer the check, nothing is sent', spendsOf(plan.OLD).size === 0 && proxy.historyRefused > 0,
    `${spendsOf(plan.OLD).size} sends, ${proxy.historyRefused} history questions refused`);
  proxy.failHistory = false;
  await until(() => spendsOf(plan.OLD).size >= 2, 'the other two sends', 180000, 500);
  await sleep(4000);
  check('S: the stopped transaction did not go out', spendsOf(plan.OLD).size === 2, `${spendsOf(plan.OLD).size} spends`);
  const st = await api('/vault/status');
  check('S: StartOS sees it still sending, with a transaction that needs you', st.screen_locked === true && st.migration === 'sending_needs_you' && st.background?.stopped === 1,
    JSON.stringify({ m: st.migration, b: st.background }));
  const row = (await api('/vault/list')).vaults.find(v => v.name === vault);
  check('S: the vault list says sending and needs you', row && row.sending_in_background === true && /stopped/.test(row.needs_you || ''), JSON.stringify(row));
  check('S: the key stays saved while the others still move', fs.existsSync(keyFile));
  await mineUntilDeep(plan.OLD, 2, 7, 300000);
  await until(async () => { const s = await api('/vault/status'); return !s.unlocked && !s.screen_locked; }, 'the vault to close itself (only the stopped one left)', 120000, 1000);
  const closed = await api('/vault/status');
  check('S: closed itself because it needs you; the key is gone', closed.migration === 'needs_you' && /stopped/.test(closed.background?.detail || '') && !fs.existsSync(keyFile),
    JSON.stringify(closed.background));
  await post('/vault/open', { name: vault, password: PASSWORD });
  const stopped = (await api('/txs')).find(t => t.id === victim.id);
  check('S: the row names the used address', stopped.state === 'signed' && stopped.address_used?.addresses?.includes(victimAddr), JSON.stringify(stopped.address_used));
  const es = await api('/engine/status');
  check('S: the status counts it, and it is no missed window', es.address_used_stopped === 1 && es.expired_signed === 0, JSON.stringify({ s: es.address_used_stopped, e: es.expired_signed }));
  check('S: the page is told the address check is on (own node)', es.address_check?.on === true, JSON.stringify(es.address_check));
  const r = await post(`/txs/${victim.id}/send-anyway`);
  check('S: Send anyway releases it', r.released === true, JSON.stringify(r));
  await until(() => spendsOf(plan.OLD).size === 3, 'the released send', 60000, 500);
  await mineUntilDeep(plan.OLD, 3, 2, 120000);
  await until(async () => (await api('/setup/status')).plan?.verification?.status === 'verified', 'the plan to verify', 120000, 1000);
  const txs = await api('/txs');
  check('S: every tx confirmed, no failure count', txs.every(t => t.state === 'confirmed' && !(t.broadcast_failures > 0)), txs.map(t => t.state).join(','));
  const outSats = plan.detail.txs.reduce((a, t) => a + t.outputs.reduce((b, o) => b + o.amount_sats, 0), 0);
  const nOut = plan.detail.txs.reduce((a, t) => a + t.outputs.length, 0);
  const dest = cli(plan.NEW, 'listunspent');
  check('S: the destination holds the planned outputs plus the outside payment', dest.length === nOut + 1 && dest.reduce((a, u) => a + sats(u.amount), 0) === outSats + OUTSIDE,
    `${dest.length}/${nOut + 1} coins`);
  check('S: every tx handed to the network exactly once', proxy.broadcasts - handedBefore === 3, `${proxy.broadcasts - handedBefore} broadcasts`);
  const n = async k => (await events(k)).length;
  check('S: the trail: one stop, one unavailable spell and its end, one Send anyway, no strike',
    (await n('tx.send_stopped_address_used')) === 1 && (await n('chain.address_check_unavailable')) === 1 && (await n('chain.address_check_restored')) === 1
      && (await n('tx.sent_anyway_address_used')) === 1 && (await n('tx.broadcast_attempt_failed')) === 0,
    ['tx.send_stopped_address_used', 'chain.address_check_unavailable', 'chain.address_check_restored', 'tx.sent_anyway_address_used'].join(' '));
  const stopEv = (await events('tx.send_stopped_address_used'))[0];
  check('S: the trail line names no address', stopEv && !stopEv.detail.includes(victimAddr));
  await stopServer();
}

async function scenarioC() {
  setPhase('C: the page — Lock, the vault list, Pause and close');
  let chromium;
  try { ({ chromium } = require('playwright')); } catch { check('C: Playwright available (skipped)', true, 'not on NODE_PATH — run with NODE_PATH to cover the page'); return; }
  await startServer('C', { fresh: true, keep: true }); // as the StartOS package runs it (D123)
  const vault = `bg-c-${STAMP}`;
  await preparePlan('C', vault, [480_000, 590_000]);
  await post('/plan/reschedule', { start_offset_secs: 3600, spacing_secs: 600, window_secs: 1800 }); // nothing sends during the check
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = []; page.on('pageerror', e => errors.push(e.message));
  try {
    await page.goto(`http://127.0.0.1:${PORT}/#token=${TOKEN}`);
    await page.locator('#lock-btn').waitFor({ state: 'visible', timeout: 20000 });
    await page.locator('#lock-btn').click();
    const lockText = await page.locator('#dlg-body').textContent();
    check('C: Lock asks first and says the plan keeps sending', /keeps sending in the background/.test(lockText));
    check('C: Lock says it keeps sending after a restart, and what that costs (D123)',
      /after a restart or power cut/.test(lockText) && /key is saved on this machine/.test(lockText) && /send the signed transactions that still wait, all at once/.test(lockText) && /cannot move your coins anywhere else/.test(lockText), lockText.slice(0, 400));
    await page.locator('#dlg-yes').click();
    await page.locator('.vault-row', { hasText: vault }).waitFor({ timeout: 20000 });
    const row = page.locator('.vault-row', { hasText: vault });
    check('C: the list row says sending in the background — locked', /sending in the background — locked/.test(await row.textContent()));
    check('C: the row offers Pause and close, not Erase', await row.locator('[data-pause-close]').count() === 1 && await row.locator('[data-erase]').count() === 0);
    check('C: the hints say the server still reads it, and how to open another', /still open in the server/.test(await page.locator('#vault-list-help').textContent()) && /pause and close/.test(await page.locator('#vault-one-help').textContent()));
    fs.mkdirSync(OUT, { recursive: true });
    await page.screenshot({ path: path.join(OUT, 'C-vault-list-sending.png') });
    await row.locator('[data-pause-close]').click();
    check('C: Pause and close asks first', /Pause and close/.test(await page.locator('#dlg-title').textContent()));
    await page.locator('#dlg-yes').click();
    await until(async () => { const s = await api('/vault/status'); return !s.unlocked && !s.screen_locked; }, 'the vault to close', 15000);
    await until(async () => !/sending in the background/.test(await page.locator('.vault-row', { hasText: vault }).textContent()), 'the list to refresh', 10000);
    await page.screenshot({ path: path.join(OUT, 'C-vault-list-closed.png') });
    check('C: Pause and close removed the saved key', !fs.existsSync(path.join(RUN, 'vaults', `${vault}.db.resume`)));
    check('C: once closed, the hints are the usual ones again', /Nothing inside is read/.test(await page.locator('#vault-list-help').textContent()) && /lock it before/.test(await page.locator('#vault-one-help').textContent()));
    await post('/vault/open', { name: vault, password: PASSWORD });
    check('C: it opens paused', (await api('/engine/status')).paused === true);
    check('C: no page errors', errors.length === 0, errors.join(' | '));
  } finally { await browser.close(); }
  await stopServer();
}

(async () => {
  let proxy;
  try {
    setPhase('preflight');
    must('longship binary built', fs.existsSync(BIN), BIN);
    must('bitcoind answers', typeof cli(null, 'getblockcount') === 'number');
    mineTo = cli('miner', 'getnewaddress');
    proxy = await startProxy();
    log(`  proxy 127.0.0.1:${PROXY_PORT} → electrs :${ELECTRS_PORT}`);
    if (wanted('A')) await scenarioA(proxy);
    if (wanted('B')) await scenarioB(proxy);
    if (wanted('D')) await scenarioD(proxy);
    if (wanted('S')) await scenarioS(proxy);
    if (!SKIP_UI && wanted('C')) await scenarioC();
    if (OLD_BIN && (wanted('U') || wanted('V'))) {
      must('the older longship binary exists', fs.existsSync(OLD_BIN), OLD_BIN);
      if (wanted('U')) await scenarioU(proxy);
      if (wanted('V')) await scenarioU(proxy, { midSend: true });
    }
  } catch (e) {
    failures++; log(`ABORT in ${phase}: ${e.message}`);
  } finally {
    await stopServer().catch(() => {});
    if (proxy) await proxy.close();
    for (const w of created) { try { cli(null, 'unloadwallet', w); } catch { /* already unloaded */ } }
  }
  const passed = results.filter(r => r.ok).length;
  console.log(`\n${passed}/${results.length} checks passed${failures ? `, ${failures} failed` : ''} · ${((Date.now() - t0) / 1000).toFixed(0)}s`);
  process.exit(failures ? 1 : 0);
})();
