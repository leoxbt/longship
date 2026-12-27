#!/usr/bin/env node
// e2e-regtest-multisig.cjs — the live run of a migration FROM a P2WSH multisig on regtest
// (decision #20 / D118): a real 2-of-3 `wsh(sortedmulti(2, …))` held by three Bitcoin Core
// wallets, each with ONE private key — the way a Trezor and a Coldcard each hold one key and
// sign through Sparrow — moved by the real longship binary over its HTTP API (no browser).
//
// What it covers
//   - three cosigner keys (Core wallets e2e-ms-<ts>-s<N>-key-{a,b,c}) at BIP48 m/48'/1'/0'/2',
//     three signer wallets (…-ms-{a,b,c}, blank, each importing the policy with its own tprv
//     and the other two tpubs), a single-sig source wallet (…-ss-src) and a fourth key (…-key-d)
//     outside the policy;
//   - 5 multisig coins (--coins N) + 2 single-sig coins on addresses of their own, so the plan
//     MIXES sources (decision #20 item 5), and three shared addresses (key-exposure): a multisig
//     one with 3 coins, a multisig one and a single-sig one with 2 coins each that were spent
//     from before. One address, one transaction: every coin of it is signed, merged, checked
//     and sent together. Scenario 1 has "Send key-visible coins first" on, scenario 2 off;
//   - import: the single-sig tpub through POST /wallets/old/import, the multisig through
//     POST /wallets/old/import-multisig (scenario 1 pastes the multipath `<0;1>/*` form,
//     scenario 2 the receive-only `/0/*` form — the change chain must come out as `/1/*`),
//     the first receive AND change addresses compared with Core's deriveaddresses, the
//     refusals of other descriptor kinds, the privacy of the import event;
//   - the destination: scenario 1 a single-sig tpub, scenario 2 a NEW 2-of-3 multisig
//     through POST /wallets/new/import-multisig, watched by a Core watch-only wallet;
//   - sync, plan, build: every tx's `signing` route follows its coin; a multisig PSBT carries
//     the witness script, all three key origins, both utxo forms and the global xpubs;
//   - refusals before any signature lands: in-app Trezor signing (409), another tx's PSBT,
//     a signature under a key outside the policy, a corrupted signature;
//   - signing through "the coordinator": per multisig tx, ms-a signs (walletprocesspsbt
//     finalize=false), the partial is pasted (have 1 need 2), GET /txs/{id}/psbt serves the
//     merged partial, ms-b signs it, pasted → signed. Variants: both cosigners sign the
//     ORIGINAL PSBT independently (longship takes the union); ms-a then ms-c with finalize=true
//     (Sparrow's finalized shape); the second cosigner through POST /txs/submit-batch.
//     Single-sig txs are signed by …-ss-src as today;
//   - start, windows opened one at a time with /plan/reschedule, blocks mined, every tx
//     confirmed on chain, the plan verified, the destination holding the planned outputs
//     (= funded total − fees), and every tx's real vsize within the planned size (the fee
//     rate paid is never under the planned rate);
//   - the BLOCKS, read with bitcoind only (scripts/fixtures/chain-audit.cjs): no transaction
//     combines two addresses, each address left in one, key-visible ones first in scenario 1.
//     The same reading of a bad history must find each of those faults first.
//   A phase table prints at the end; the exit code is non-zero on any failed check.
//
//   --selftest-core   Core only, no longship binary: builds the 2-of-3 with three cosigner
//                     wallets, has Core create a PSBT spending a funded multisig coin and
//                     proves the shapes this script relies on (ms-a partial → ms-b partial →
//                     finalize; ms-a → ms-c finalize=true; combinepsbt of two independent
//                     partials; a key outside the policy signs nothing; the tampered PSBTs
//                     still decode and never pass testmempoolaccept), then spends the coin.
//
// Run (from the repo root; bitcoin-cli and the longship port need to run outside a sandbox):
//   scripts/regtest-stack.sh up
//   cargo build -p longship
//   node scripts/e2e-regtest-multisig.cjs [--scenario 1|2] [--coins 5] [--port 8822]
//       [--tick-secs 2] [--keep-server] [--selftest-core]
// Needs: the regtest stack, the longship binary at $CARGO_TARGET_DIR/debug/longship (default
// target/debug/longship) except for --selftest-core, bitcoin-cli (Core 29+ for the multipath
// import; older Core gets the two chains imported separately), Node 20+.
// Runtime: about 1–2 minutes for both scenarios. Core wallets carry an e2e-ms prefix (unloaded
// at the end, kept on disk); only the "miner" wallet is spent from; the stack is left running.
//
// POST /txs/{id}/sign-trezor is called on a multisig tx only, where the route must refuse
// with 409 BEFORE any device I/O (contract). Keep a Trezor unplugged while this runs anyway.
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { chainAudit, keysShownIn, provesItCanFail } = require('./fixtures/chain-audit.cjs');

// ---------- arguments & paths ----------
const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt; };
const COINS = Math.max(4, +opt('--coins', 5));   // multisig coins: sequential, union, finalized, batch, + the rest
const SINGLE_COINS = 2;
const PORT = +opt('--port', 8822);
const TICK = +opt('--tick-secs', 2);
const ONLY = opt('--scenario', '');
const KEEP_SERVER = argv.includes('--keep-server');
const SELFTEST = argv.includes('--selftest-core');
const ROOT = path.resolve(__dirname, '..');
const TARGET = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
const BIN = path.join(TARGET, 'debug', 'longship');
const OUT = path.join(TARGET, 'e2e-regtest-multisig');
const DATADIR = process.env.BITCOIN_REGTEST_DATADIR || path.join(os.homedir(), '.bitcoin-regtest');
const CLI = ['/opt/homebrew/bin/bitcoin-cli', '/opt/homebrew/opt/bitcoin/bin/bitcoin-cli', '/usr/local/opt/bitcoin/bin/bitcoin-cli'].find(p => fs.existsSync(p)) || 'bitcoin-cli';
const ELECTRS_PORT = 60401;
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const PASSWORD = `regtest-e2e-Multisig-${STAMP}-7Qx`;
const K = 2, N_KEYS = 3;                 // the 2-of-3 under test
const BIP48 = '48h/1h/0h/2h';            // m/48'/coin'/account'/2' — P2WSH, regtest coin 1, account 0

// ---------- bookkeeping ----------
const t0 = Date.now();
const stamp = () => ((Date.now() - t0) / 1000).toFixed(1).padStart(6) + 's';
const log = (...a) => console.log(stamp(), ...a);
const results = [];
let phase = 'preflight', failures = 0;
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
const sats = btc => Math.round(btc * 1e8);
const normPath = p => String(p).replace(/^m\//, '').replace(/h/g, "'");
const sameSet = (a, b) => a.length === b.length && [...a].sort().join() === [...b].sort().join();
// Private keys never reach the log or the phase table.
const redact = s => String(s).replace(/[tx]prv[0-9A-Za-z]{20,}/g, m => m.slice(0, 4) + '…');

// ---------- bitcoin-cli ----------
function cli(wallet, ...args) {
  let out;
  try {
    out = execFileSync(CLI, ['-regtest', `-datadir=${DATADIR}`, ...(wallet ? [`-rpcwallet=${wallet}`] : []), ...args.map(String)],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28 }).trim();
  } catch (e) {
    throw new Error(redact(`bitcoin-cli ${args[0] === '-named' ? args[1] : args[0]}: ${(e.stderr || e.message || '').toString().trim().split('\n')[0]}`));
  }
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

// ---------- Core wallets: cosigner keys, signers, watch wallets ----------
const created = [];
function createWallet(name, { blank = false, noKeys = false } = {}) {
  cli(null, '-named', 'createwallet', `wallet_name=${name}`, 'descriptors=true', `blank=${blank}`, `disable_private_keys=${noKeys}`);
  created.push(name);
  return name;
}
const withChecksum = desc => `${desc.replace(/#\w+$/, '')}#${cli(null, 'getdescriptorinfo', desc.replace(/#\w+$/, '')).checksum}`;
function importDesc(wallet, desc, { active = false, internal, range = [0, 100] } = {}) {
  const req = { desc: withChecksum(desc), timestamp: 'now', active, range };
  if (internal !== undefined) req.internal = internal;
  const r = cli(wallet, 'importdescriptors', JSON.stringify([req]));
  if (!r[0]?.success) throw new Error(redact(`importdescriptors into ${wallet} failed: ${JSON.stringify(r[0]?.error || r)}`));
}
// Core 29+ imports a `<0;1>/*` descriptor as two (receive + change); older Core needs the
// chains imported separately. Probed once.
let MULTIPATH;
function multipathSupported() {
  if (MULTIPATH === undefined) {
    const probe = 'wsh(sortedmulti(1,tpubD6NzVbkrYhZ4XNLyBoufF99dzFN36kG7XJWBNVm8FdHuYE9RQu6Wddva7PMX31t5dbP2eZfMePSoupnXZG2JbBq7haLfVe8SSRXZ6ZoFwr8/<0;1>/*))';
    try { MULTIPATH = Array.isArray(cli(null, 'getdescriptorinfo', probe).multipath_expansion); } catch { MULTIPATH = false; }
  }
  return MULTIPATH;
}
// One cosigner: a fresh Core wallet's master tprv, and its BIP48 account key in the normalized
// public form `[fp/48h/1h/0h/2h]tpub…` — Core normalizes hardened steps into the origin when it
// lists an imported descriptor (getdescriptorinfo does not).
function cosignerKey(name) {
  createWallet(name);
  const priv = cli(name, 'listdescriptors', 'true').descriptors.find(x => x.desc.startsWith('wpkh(')).desc;
  const master = /^wpkh\((tprv[0-9A-Za-z]+)\//.exec(priv)[1];
  importDesc(name, `pkh(${master}/${BIP48}/0/*)`, { range: [0, 5] });
  const pub = cli(name, 'listdescriptors').descriptors.map(x => x.desc).find(d => d.includes(`/${BIP48}]`));
  const m = /^pkh\(\[([0-9a-f]{8})\/48h\/1h\/0h\/2h\](tpub[0-9A-Za-z]+)\/0\/\*\)/.exec(pub || '');
  if (!m) throw new Error(`no normalized BIP48 key in ${name}: ${pub}`);
  return { wallet: name, master, fp: m[1], tpub: m[2], origin: `[${m[1]}/${BIP48}]`, path: "m/48'/1'/0'/2'" };
}
// The policy as a coordinator exports it: every key with its origin, `<0;1>/*` (Sparrow) or
// `/0/*` (a receive-only export), with the checksum.
const policyText = (keys, suffix, k = K) => withChecksum(`wsh(sortedmulti(${k},${keys.map(c => `${c.origin}${c.tpub}${suffix}`).join(',')}))`);
const chainDesc = (keys, chain, k = K) => policyText(keys, `/${chain}/*`, k);
const deriveAddrs = (keys, chain, from, to, k = K) => cli(null, 'deriveaddresses', chainDesc(keys, chain, k), JSON.stringify([from, to]));
// A signer: a blank wallet holding the policy with ITS OWN private key and the others' tpubs.
function signerWallet(name, own, keys, k = K) {
  createWallet(name, { blank: true });
  const keyExpr = (c, suffix) => (c === own ? `${c.master}/${BIP48}${suffix}` : `${c.origin}${c.tpub}${suffix}`);
  const text = suffix => `wsh(sortedmulti(${k},${keys.map(c => keyExpr(c, suffix)).join(',')}))`;
  if (multipathSupported()) importDesc(name, text('/<0;1>/*'), { active: true });
  else { importDesc(name, text('/0/*'), { active: true, internal: false }); importDesc(name, text('/1/*'), { active: true, internal: true }); }
  return name;
}
// A watch-only wallet of a policy (the new multisig destination, from the coordinator's view).
function watchWallet(name, keys, k = K) {
  createWallet(name, { blank: true, noKeys: true });
  if (multipathSupported()) importDesc(name, policyText(keys, '/<0;1>/*', k), { active: true });
  else { importDesc(name, chainDesc(keys, 0, k), { active: true, internal: false }); importDesc(name, chainDesc(keys, 1, k), { active: true, internal: true }); }
  return name;
}
function singleSigKey(wallet) {
  const d = cli(wallet, 'listdescriptors').descriptors.find(x => x.desc.startsWith('wpkh(') && !x.internal);
  const m = /^wpkh\(\[([0-9a-f]{8})\/84h\/1h\/0h\]([a-zA-Z0-9]+)\/0\/\*\)(#\w+)?$/.exec(d.desc);
  if (!m) throw new Error(`unexpected descriptor from ${wallet}: ${d.desc}`);
  return { desc: d.desc, fingerprint: m[1], tpub: m[2] };
}
const foreignPubkey = wallet => cli(wallet, 'getaddressinfo', cli(wallet, 'getnewaddress', '', 'bech32')).pubkey;

// ---------- PSBTs ----------
const decode = psbt => cli(null, 'decodepsbt', psbt);
// The keys that signed the transaction: a signer signs every input or it has not signed.
const sigsOf = d => {
  const per = d.inputs.map(i => Object.keys(i.partial_signatures || {}));
  if (per.some(keys => !sameSet(keys, per[0]))) throw new Error(`the inputs carry different signatures: ${per.map(k => k.length).join('/')}`);
  return per[0];
};
const isFinal = d => d.inputs.every(i => !!i.final_scriptwitness);
const processPsbt = (wallet, psbt, finalize) =>
  cli(wallet, '-named', 'walletprocesspsbt', `psbt=${psbt}`, 'sign=true', 'sighashtype=ALL', 'bip32derivs=true', `finalize=${finalize}`);
// Binary edits Core will not make for us: a partial signature moved under a key outside the
// policy ('foreign' — the pubkey of the first partial_sig record replaced), or a signature
// with one bit of r flipped ('corrupt'; the DER framing stays valid). Same length either way,
// so the record is edited in place, in the input map `at` (the first unless told).
function readVarint(b, p) {
  const f = b[p];
  if (f < 0xfd) return [f, p + 1];
  if (f === 0xfd) return [b.readUInt16LE(p + 1), p + 3];
  if (f === 0xfe) return [b.readUInt32LE(p + 1), p + 5];
  return [Number(b.readBigUInt64LE(p + 1)), p + 9];
}
function readMap(b, p) {
  const entries = [];
  for (;;) {
    let klen, vlen;
    [klen, p] = readVarint(b, p);
    if (klen === 0) return [entries, p];
    const keyAt = p; p += klen;
    [vlen, p] = readVarint(b, p);
    entries.push({ type: b[keyAt], keyAt, keyLen: klen, valAt: p, valLen: vlen });
    p += vlen;
  }
}
function tamperPartialSig(psbt, how, foreignPub, at = 0) {
  const b = Buffer.from(psbt, 'base64');
  if (b.subarray(0, 5).toString('hex') !== '70736274ff') throw new Error('not a PSBT');
  let [input, next] = readMap(b, 5);
  for (let i = 0; i <= at; i++) [input, next] = readMap(b, next);
  const rec = input.find(e => e.type === 0x02 && e.keyLen === 34);
  if (!rec) throw new Error('no partial signature to tamper with');
  if (how === 'foreign') Buffer.from(foreignPub, 'hex').copy(b, rec.keyAt + 1);
  else b[rec.valAt + 10] ^= 0x01;
  return b.toString('base64');
}

// ---------- the longship server ----------
let TOKEN, server, RUN;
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
const postFull = (p, body = {}) => post(p, body, { allowError: true, full: true });
const errText = r => (typeof r.body === 'object' ? JSON.stringify(r.body) : String(r.body)).slice(0, 160);
const journey = () => api('/plan/journey');
const planStatus = async () => (await api('/setup/status')).plan;
const jtx = (j, id) => j.txs.find(t => t.id === id);
async function events(kind, limit = 200) { return ((await api(`/events?kind=${encodeURIComponent(kind)}&limit=${limit}`)).events || []).filter(e => e.kind === kind); }
async function startServer(tag) {
  RUN = path.join(OUT, `run-${tag}`);
  fs.rmSync(RUN, { recursive: true, force: true });
  fs.mkdirSync(path.join(RUN, 'vaults'), { recursive: true });
  const tokenFile = path.join(RUN, 'token');
  const logFile = path.join(OUT, `server-${tag}.log`);
  const fd = fs.openSync(logFile, 'w');
  server = spawn(BIN, ['--network', 'regtest', '--port', String(PORT), '--vault-dir', path.join(RUN, 'vaults'), '--token-file', tokenFile, '--tick-secs', String(TICK)],
    { cwd: RUN, stdio: ['ignore', fd, fd], env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'info' } });
  server.exited = new Promise(r => server.on('exit', code => { if (!server.wanted) log(`server exited with code ${code} (see ${logFile})`); r(); }));
  await until(() => fs.existsSync(tokenFile) && fs.readFileSync(tokenFile, 'utf8').trim(), 'the token file', 30000);
  TOKEN = fs.readFileSync(tokenFile, 'utf8').trim();
  await until(async () => (await fetch(`http://127.0.0.1:${PORT}/health`)).ok, `the server on :${PORT}`, 30000);
  log(`  longship on http://127.0.0.1:${PORT} (log: ${logFile})`);
}
async function stopServer() {
  if (!server) return;
  server.wanted = true; server.kill('SIGTERM');
  await Promise.race([server.exited, sleep(10000)]);
  server = null;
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
// A transaction as one of the given Core wallets sees it (each spends a coin one of them holds).
function walletTx(txid, wallets) {
  for (const w of wallets) { try { return cli(w, 'gettransaction', txid, true, true); } catch { /* not this wallet's */ } }
  return null;
}

// ---------- scenarios ----------
const SCENARIOS = [
  { id: 1, name: '2-of-3 → single-sig', dest: 'single', sourceForm: 'multipath', visibleFirst: true, groupModes: ['union', 'finalized'] },
  { id: 2, name: '2-of-3 → new 2-of-3', dest: 'multisig', sourceForm: 'receive-only', visibleFirst: false, groupModes: ['sequential', 'batch'] },
];
// The addresses that hold several coins; `spent` ones are spent from before the plan.
const SHARED = [{ kind: 'multisig', coins: 3, spent: false }, { kind: 'multisig', coins: 2, spent: true }, { kind: 'single', coins: 2, spent: true }];
// How each multisig tx of one coin is signed (index in plan order; the rest are 'sequential');
// those of a shared address are signed as the scenario's `groupModes` say, the 3-coin one first.
const MODES = ['sequential', 'union', 'finalized', 'batch'];

function coinAmounts(n, base) {
  const out = []; const seen = new Set();
  for (let i = 0; i < n; i++) {
    let s = base + ((i * 7919) % 11) * 47_000 + ((i * 104_729) % 997) * 10;
    while (seen.has(s)) s += 1_234;
    seen.add(s); out.push(s);
  }
  return out;
}

async function runScenario(sc) {
  const P = `e2e-ms-${STAMP}-s${sc.id}`;
  const tag = `S${sc.id}`;
  const VAULT = `e2e-ms-${STAMP}-s${sc.id}`;

  // ---- Core: keys, signers, funding ----
  setPhase(`${tag} keys + funding`);
  const keys = ['a', 'b', 'c'].map(x => cosignerKey(`${P}-key-${x}`));
  const [A, B, C] = keys;
  const msA = signerWallet(`${P}-ms-a`, A, keys), msB = signerWallet(`${P}-ms-b`, B, keys), msC = signerWallet(`${P}-ms-c`, C, keys);
  const D = createWallet(`${P}-key-d`);
  const ssSrc = createWallet(`${P}-ss-src`);
  const ssKey = singleSigKey(ssSrc);
  let destKeys = null, destWallet, destSingle = null;
  if (sc.dest === 'single') { destWallet = createWallet(`${P}-dst`); destSingle = singleSigKey(destWallet); }
  else { destKeys = ['e', 'f', 'g'].map(x => cosignerKey(`${P}-dkey-${x}`)); destWallet = watchWallet(`${P}-dst-watch`, destKeys); }
  const recv0 = deriveAddrs(keys, 0, 0, 2), change0 = deriveAddrs(keys, 1, 0, 2);
  check('the three signers derive the same policy', [msA, msB, msC].every(w => { const i = cli(w, 'getaddressinfo', recv0[0]); return i.ismine && i.solvable; }), `${A.fp}/${B.fp}/${C.fp} · multipath import ${multipathSupported() ? 'yes' : 'no (two chains)'}`);
  const msAmts = coinAmounts(COINS, 310_000), ssAmts = coinAmounts(SINGLE_COINS, 260_000);
  const msAddrs = deriveAddrs(keys, 0, 0, COINS - 1);
  const pay = {}, meant = new Map();   // address → the amounts paid to it
  msAddrs.forEach((a, i) => { pay[a] = btc8(msAmts[i]); meant.set(a, [msAmts[i]]); });
  for (const s of ssAmts) { const a = cli(ssSrc, 'getnewaddress', '', 'bech32'); pay[a] = btc8(s); meant.set(a, [s]); }
  // The shared addresses: the multisig ones follow the single ones in the receive chain.
  const sharedMs = deriveAddrs(keys, 0, COINS, COINS + 1);
  const shared = SHARED.map((x, i) => ({ ...x, address: x.kind === 'multisig' ? sharedMs.shift() : cli(ssSrc, 'getnewaddress', '', 'bech32'), amounts: coinAmounts(x.coins, 420_000 + i * 230_000) }));
  // First the ones whose key must show: one coin each, spent again with Core alone.
  const spent = shared.filter(x => x.spent);
  cli('miner', 'sendmany', '', JSON.stringify(Object.fromEntries(spent.map(x => [x.address, '0.00200000']))));
  const fundedFrom = await mine(1), away = cli('miner', 'getnewaddress', '', 'bech32');
  for (const x of spent) {
    const w = x.kind === 'multisig' ? msA : ssSrc, [u] = cli(w, 'listunspent', 1, 9999999, JSON.stringify([x.address]));
    let psbt = cli(w, '-named', 'walletcreatefundedpsbt', `inputs=${JSON.stringify([{ txid: u.txid, vout: u.vout }])}`, `outputs=${JSON.stringify([{ [away]: u.amount }])}`,
      `options=${JSON.stringify({ add_inputs: false, subtractFeeFromOutputs: [0], fee_rate: 2 })}`).psbt;
    for (const signer of x.kind === 'multisig' ? [msA, msB] : [ssSrc]) psbt = processPsbt(signer, psbt, false).psbt;
    cli(null, 'sendrawtransaction', cli(null, 'finalizepsbt', psbt).hex);
  }
  await mine(1);
  must('nothing is left from before', cli(msA, 'listunspent', 0).length === 0 && cli(ssSrc, 'listunspent', 0).length === 0);
  // Then every coin of the plan; Core pays an address once per transaction.
  cli('miner', 'sendmany', '', JSON.stringify(pay));
  for (let k = 0; k < 3; k++) cli('miner', 'sendmany', '', JSON.stringify(Object.fromEntries(shared.filter(x => k < x.coins).map(x => [x.address, btc8(x.amounts[k])]))));
  for (const x of shared) meant.set(x.address, x.amounts);
  const planFrom = (await mine(1)) + 1, addresses = [...meant.keys()];
  const msUnspent = cli(msA, 'listunspent'), ssUnspent = cli(ssSrc, 'listunspent');
  const totalSats = [...meant.values()].flat().reduce((a, b) => a + b, 0);
  const coinsOf = kind => shared.filter(x => x.kind === kind).reduce((a, x) => a + x.coins, 0);
  must('funding confirmed: multisig + single-sig coins', msUnspent.length === COINS + coinsOf('multisig') && ssUnspent.length === SINGLE_COINS + coinsOf('single'),
    `${msUnspent.length} multisig + ${ssUnspent.length} single-sig, ${btc8(totalSats)} BTC`);
  const msOutpoints = new Set(msUnspent.map(u => `${u.txid}:${u.vout}`));
  const allOutpoints = new Set([...msOutpoints, ...ssUnspent.map(u => `${u.txid}:${u.vout}`)]);
  const coinAt = new Map([...msUnspent, ...ssUnspent].map(u => [`${u.txid}:${u.vout}`, { address: u.address, sats: sats(u.amount) }]));
  const visible = keysShownIn(cli, fundedFrom, planFrom - 1, addresses);
  must('the blocks show a spend from exactly the addresses spent from', sameSet([...visible], spent.map(x => x.address)), `${visible.size} of ${addresses.length} addresses`);
  const N = addresses.length, COINS_ALL = coinAt.size;

  // ---- longship: vault, connection ----
  setPhase(`${tag} vault`);
  await startServer(tag);
  await post('/vault/create', { name: VAULT, password: PASSWORD, network: 'regtest' });
  must('vault created and open', (await api('/vault/status')).unlocked === true, VAULT);
  await post('/chain/node', { electrum_url: `tcp://127.0.0.1:${ELECTRS_PORT}`, local: true });
  const probe = await postFull('/wallets/old/import-multisig', {});
  must('server implements the multisig source import', probe.status !== 404 && probe.status !== 405, `POST /wallets/old/import-multisig → ${probe.status}`);

  // ---- source: single-sig first, then the multisig beside it ----
  setPhase(`${tag} source import`);
  await post('/wallets/old/import', { xpub: ssKey.tpub, script_type: 'wpkh', fingerprint: ssKey.fingerprint, account: 0, label: 'single-sig source' });
  if (sc.id === 1) {
    // Other descriptor kinds are refused with a reason that names them (decision #20 item 1).
    const bare = keys.map(c => `${c.tpub}/<0;1>/*`), withO = keys.map(c => `${c.origin}${c.tpub}/<0;1>/*`);
    const refusals = [
      ['nested sh(wsh(…))', `sh(wsh(sortedmulti(2,${withO.join(',')})))`, /nested|sh\(wsh|P2SH/i],
      ['legacy sh(sortedmulti)', `sh(sortedmulti(2,${withO.join(',')}))`, /P2SH|legacy|sh\(/i],
      ['unsorted wsh(multi)', `wsh(multi(2,${withO.join(',')}))`, /multi|sorted/i],
      ['single-sig wpkh', ssKey.desc, /single/i],
      ['cosigners without origins', `wsh(sortedmulti(2,${bare.join(',')}))`, /fingerprint|origin|path/i],
    ];
    for (const [what, desc, re] of refusals) {
      const r = await postFull('/wallets/old/import-multisig', { descriptor: desc });
      check(`refused: ${what}`, r.status >= 400 && r.status < 500 && re.test(errText(r)), `${r.status} ${errText(r)}`);
    }
  }
  const pasted = sc.sourceForm === 'multipath' ? policyText(keys, '/<0;1>/*') : chainDesc(keys, 0);
  const imp = await post('/wallets/old/import-multisig', { descriptor: pasted, label: 'multisig source' });
  check(`import (${sc.sourceForm} form): 2-of-3`, imp.threshold === K && imp.n === N_KEYS, `${imp.threshold}-of-${imp.n}`);
  check('import: every cosigner with its fingerprint and BIP48 path', Array.isArray(imp.cosigners) && sameSet(imp.cosigners.map(c => c.fingerprint), keys.map(c => c.fp))
    && imp.cosigners.every(c => normPath(c.path) === normPath(keys[0].path) && keys.some(k => k.tpub === c.xpub)), JSON.stringify((imp.cosigners || []).map(c => `${c.fingerprint} ${c.path}`)));
  check('import: first receive addresses = Core deriveaddresses /0/*', JSON.stringify(imp.first_receive) === JSON.stringify(recv0), (imp.first_receive || []).join(' '));
  check(`import: first change addresses = Core deriveaddresses /1/*${sc.sourceForm === 'receive-only' ? ' (derived from a /0/* paste)' : ''}`, JSON.stringify(imp.first_change) === JSON.stringify(change0), (imp.first_change || []).join(' '));
  check('import: no warnings for unrelated keys', Array.isArray(imp.warnings) && imp.warnings.length === 0, JSON.stringify(imp.warnings));
  let wallets = await api('/wallets');
  let oldActive = wallets.filter(w => w.role === 'old' && w.active);
  must('the mix: single-sig and multisig sources both active', sameSet(oldActive.map(w => w.script_type), ['wpkh', 'wsh']),
    `active old rows: ${oldActive.map(w => `${w.script_type}@${w.account}`).join(', ') || 'none'} — an import that replaces the other makes a mixed plan impossible`);
  const wshRow = oldActive.find(w => w.script_type === 'wsh');
  check('stored as role old, wsh, source descriptor, canonical <0;1>/* form', wshRow.source === 'descriptor' && wshRow.account === 0 && wshRow.descriptor.includes('<0;1>/*') && wshRow.id === imp.wallet_id, `${wshRow.source} @${wshRow.account} id ${wshRow.id}`);
  // Re-importing the same policy updates its row; nothing else changes.
  const again = await post('/wallets/old/import-multisig', { descriptor: policyText(keys, '/<0;1>/*') });
  wallets = await api('/wallets');
  oldActive = wallets.filter(w => w.role === 'old' && w.active);
  check('re-import of the same policy keeps one active wsh row beside the single-sig', oldActive.length === 2 && sameSet(oldActive.map(w => w.script_type), ['wpkh', 'wsh']), `rows ${oldActive.map(w => w.id).join(',')} · re-import id ${again.wallet_id}`);
  const impEv = await events('wallet.imported_multisig_source');
  const leaks = ev => keys.concat(destKeys || []).some(c => ev.detail.includes(c.tpub) || ev.detail.includes(c.fp)) || /tpub|bcrt1|wsh\(/.test(ev.detail);
  check('event wallet.imported_multisig_source: threshold/n only', impEv.length >= 1 && impEv.every(e => !leaks(e)) && /2/.test(impEv[0].detail), impEv.map(e => e.detail).join(' | '));

  // ---- sync ----
  setPhase(`${tag} sync`);
  const sync = await post('/wallets/old/sync');
  check('sync finds every coin of both sources', sync.utxos === COINS_ALL && sync.total_sats === totalSats, `${sync.utxos} coins, ${btc8(sync.total_sats)} BTC`);
  const utxos = await api('/wallets/old/utxos');
  check('API coins match bitcoin-cli listunspent', utxos.length === COINS_ALL && utxos.every(u => coinAt.get(u.outpoint)?.address === u.address && coinAt.get(u.outpoint).sats === u.amount_sats), `${utxos.length} outpoints`);
  check('each coin\'s key exposure is what the blocks show', utxos.every(u => u.key_visible === visible.has(u.address)), `${utxos.filter(u => u.key_visible).length} visible, ${utxos.filter(u => u.key_visible === false).length} hidden`);

  // ---- destination ----
  setPhase(`${tag} destination`);
  if (sc.dest === 'single') {
    await post('/wallets/new/import', { xpub: destSingle.tpub, script_type: 'wpkh', fingerprint: destSingle.fingerprint, account: 0 });
    check('single-sig destination stored', (await api('/wallets')).some(w => w.role === 'new' && w.active && w.script_type === 'wpkh'));
  } else {
    const dimp = await post('/wallets/new/import-multisig', { descriptor: policyText(destKeys, '/<0;1>/*') });
    const destRecv0 = deriveAddrs(destKeys, 0, 0, 2);
    check('multisig destination: 2-of-3, first addresses = Core', dimp.multisig?.threshold === K && dimp.multisig?.n === N_KEYS && JSON.stringify(dimp.multisig?.first_addresses) === JSON.stringify(destRecv0), (dimp.multisig?.first_addresses || []).join(' '));
    check('multisig destination: no same-seed warning (fresh cosigners)', !dimp.warning, dimp.warning || '');
  }

  // ---- plan ----
  setPhase(`${tag} plan`);
  // An explicit band, as the UI sends one: regtest electrs has no fee estimate, and a fixed
  // band is also what the vsize check below divides by.
  const gen = await post('/plan/generate', { dial: 2, fee_range_sat_per_vb: [2, 4], key_visible_first: sc.visibleFirst });
  const detail = await api('/plan/detail');
  const addressesOf = t => [...new Set(t.inputs.map(i => coinAt.get(i.outpoint)?.address))];
  must('one transaction per address with every coin on it, both kinds', detail.tx_count === N && detail.txs.every(t => { const a = addressesOf(t); return a.length === 1 && t.inputs.length === meant.get(a[0])?.length; })
    && sameSet(detail.txs.flatMap(t => t.inputs.map(i => i.outpoint)), [...allOutpoints]),
    `${detail.tx_count} txs · skipped ${JSON.stringify(gen.skipped || gen.skipped_coins || null)}`);
  await post('/plan/review');
  const kindOf = new Map(detail.txs.map(t => [t.id, msOutpoints.has(t.inputs[0].outpoint) ? 'multisig' : 'single']));
  check('the plan keeps the switch', detail.key_visible_first === sc.visibleFirst, String(detail.key_visible_first));
  // The multisig sends of one coin in plan order, then those of the shared addresses.
  const inputsOf = new Map(detail.txs.map(t => [t.id, t.inputs.length]));
  const msAll = detail.txs.filter(t => kindOf.get(t.id) === 'multisig').map(t => t.id);
  const msOne = msAll.filter(id => inputsOf.get(id) === 1), msShared = msAll.filter(id => inputsOf.get(id) > 1).sort((a, b) => inputsOf.get(b) - inputsOf.get(a));
  must('both shared multisig addresses are one send each', msShared.map(id => inputsOf.get(id)).join() === '3,2', msShared.map(id => `#${id} ${inputsOf.get(id)} inputs`).join(', '));
  const msIds = [...msOne, ...msShared];
  const ssIds = detail.txs.filter(t => kindOf.get(t.id) === 'single').map(t => t.id);

  // ---- build ----
  setPhase(`${tag} build`);
  const built = await post('/txs/build-all');
  must('every tx built', built.count === N && built.failed.length === 0, `built ${built.count}, failed ${JSON.stringify(built.failed)}`);
  let txs = await api('/txs');
  const routeOk = t => (kindOf.get(t.id) === 'multisig'
    ? t.signing === 'coordinator' && t.signatures?.have === 0 && t.signatures?.need === K
    : t.signing === 'device' && t.signatures === null);
  check('each tx\'s signing route follows its coin', txs.length === N && txs.every(t => t.state === 'awaiting_signature' && routeOk(t)),
    txs.filter(t => !routeOk(t)).map(t => `#${t.id} ${kindOf.get(t.id)} signing=${t.signing} signatures=${JSON.stringify(t.signatures)}`).join('; ') || `${msIds.length} coordinator, ${ssIds.length} device`);
  const unsignedOf = new Map();
  for (const id of [...msIds, ...ssIds]) unsignedOf.set(id, (await api(`/txs/${id}/psbt`)).psbt);
  {
    const g = decode(unsignedOf.get(msShared[0]));
    check('multisig PSBT of 3 coins: each input has its witness script, key origins and utxo forms', g.inputs.length === 3 && g.inputs.every(i => !!i.witness_script && (i.bip32_derivs || []).length === N_KEYS && !!i.witness_utxo && !!i.non_witness_utxo), `${g.inputs.length} inputs`);
    const d = decode(unsignedOf.get(msIds[0])), in0 = d.inputs[0];
    check('multisig PSBT: witness script, all 3 key origins, both utxo forms', !!in0.witness_script && (in0.bip32_derivs || []).length === N_KEYS && !!in0.witness_utxo && !!in0.non_witness_utxo,
      `witness_script ${!!in0.witness_script} · bip32_derivs ${(in0.bip32_derivs || []).length} · witness_utxo ${!!in0.witness_utxo} · non_witness_utxo ${!!in0.non_witness_utxo}`);
    const gx = d.global_xpubs || [];
    check('multisig PSBT: global xpubs list every cosigner with its origin', gx.length === N_KEYS && keys.every(c => gx.some(g => g.xpub === c.tpub && g.master_fingerprint === c.fp)), `${gx.length} global xpubs`);
  }

  // ---- refusals, before any signature lands ----
  setPhase(`${tag} refusals`);
  const [Y, X] = msIds;
  const trez = await postFull(`/txs/${Y}/sign-trezor`, {});
  check('in-app Trezor signing on a multisig tx → 409', trez.status === 409 && /coordinator|Sparrow|multisig/i.test(errText(trez)), `${trez.status} ${errText(trez)}`);
  const otherTx = processPsbt(msA, unsignedOf.get(X), false).psbt;
  let r = await postFull(`/txs/${Y}/submit-signed`, { psbt: otherTx });
  check('a PSBT of another transaction → refused', r.status >= 400 && r.status < 500, `${r.status} ${errText(r)}`);
  const ySigned = processPsbt(msA, unsignedOf.get(Y), false).psbt;
  const dPub = foreignPubkey(D);
  const foreign = tamperPartialSig(ySigned, 'foreign', dPub);
  check('tampered PSBT under a foreign key still decodes', sigsOf(decode(foreign))[0] === dPub);
  r = await postFull(`/txs/${Y}/submit-signed`, { psbt: foreign });
  check('a signature under a key outside the policy → refused', r.status >= 400 && r.status < 500, `${r.status} ${errText(r)}`);
  const dOnly = processPsbt(D, unsignedOf.get(Y), false).psbt;
  r = await postFull(`/txs/${Y}/submit-signed`, { psbt: dOnly });
  check('a PSBT run through a 4th wallet (no signature of the policy) advances nothing', r.status >= 400 || r.body.signatures?.have === 0, `${r.status} ${errText(r)}`);
  r = await postFull(`/txs/${Y}/submit-signed`, { psbt: tamperPartialSig(ySigned, 'corrupt') });
  check('a signature that does not verify → refused', r.status >= 400 && r.status < 500, `${r.status} ${errText(r)}`);
  {
    // The same on a send of several coins: one bad signature on its LAST input is enough.
    const G = msShared[0], gSigned = processPsbt(msA, unsignedOf.get(G), false).psbt;
    r = await postFull(`/txs/${G}/submit-signed`, { psbt: tamperPartialSig(gSigned, 'corrupt', null, 2) });
    const g = decode((await api(`/txs/${G}/psbt`)).psbt), gRow = (await api('/txs')).find(t => t.id === G);
    check('3 coins, the last input\'s signature does not verify → refused, nothing merged', r.status >= 400 && r.status < 500 && gRow.signatures?.have === 0 && sigsOf(g).length === 0, `${r.status} ${errText(r)}`);
  }
  txs = await api('/txs');
  const yRow = txs.find(t => t.id === Y);
  check('nothing merged by the refusals', yRow.state === 'awaiting_signature' && yRow.signatures?.have === 0 && (dy => sigsOf(dy).length === 0 && !isFinal(dy) && dy.tx.txid === decode(unsignedOf.get(Y)).tx.txid)(decode((await api(`/txs/${Y}/psbt`)).psbt)), `${yRow.state} ${JSON.stringify(yRow.signatures)}`);

  // ---- signing: multisig through "the coordinator", single-sig as today ----
  setPhase(`${tag} sign`);
  // Every paste is a check, never a throw: a refused paste shows in the table and the next
  // tx is tried.
  const submit = async (id, psbt) => { const x = await postFull(`/txs/${id}/submit-signed`, { psbt }); return x.status === 200 ? x.body : { status: x.status, error: errText(x) }; };
  const partialOk = res => res.state === 'awaiting_signature' && res.signatures?.have === 1 && res.signatures?.need === K;
  const signedOk = (res, id) => res.state === 'signed' && res.signatures?.have === K && res.signatures?.need === K && res.expected_txid === decode(unsignedOf.get(id)).tx.txid;
  let partialSubmits = 0;
  for (const [i, id] of msIds.entries()) {
    const mode = i < msOne.length ? MODES[i] || 'sequential' : sc.groupModes[i - msOne.length];
    const p0 = unsignedOf.get(id);
    const sa = processPsbt(msA, p0, false);
    if (!check(`#${id} ${mode}: ms-a adds one partial signature`, !sa.complete && sigsOf(decode(sa.psbt)).length === 1 && !isFinal(decode(sa.psbt)))) continue;
    if (mode === 'finalized') {
      // Sparrow's shape when both cosigners sign in one session: final witness, no partial_sigs.
      const fc = processPsbt(msC, sa.psbt, true), d = decode(fc.psbt);
      check(`#${id} finalized: ms-c completes it`, fc.complete && isFinal(d) && sigsOf(d).length === 0);
      const res = await submit(id, fc.psbt);
      check(`#${id} finalized: pasted → signed ${K} of ${K}`, signedOk(res, id), JSON.stringify(res).slice(0, 160));
      continue;
    }
    let res = await submit(id, sa.psbt);
    partialSubmits++;
    check(`#${id} ${mode}: first paste → awaiting, 1 of ${K}`, partialOk(res), JSON.stringify(res).slice(0, 160));
    const row = (await api('/txs')).find(t => t.id === id);
    check(`#${id} ${mode}: /txs shows 1 of ${K}`, row.state === 'awaiting_signature' && row.signatures?.have === 1 && row.signatures?.need === K, JSON.stringify(row.signatures));
    const merged = (await api(`/txs/${id}/psbt`)).psbt;
    check(`#${id} ${mode}: GET psbt serves the merged partial`, merged !== p0 && sigsOf(decode(merged)).length === 1 && decode(merged).tx.txid === decode(p0).tx.txid);
    if (mode === 'union') {
      const again = await postFull(`/txs/${id}/submit-signed`, { psbt: sa.psbt });
      check(`#${id} union: the same partial twice never counts twice`, again.status >= 400 || again.body.signatures?.have === 1, `${again.status} ${errText(again)}`);
      // ms-b signed the ORIGINAL PSBT on its own; longship takes the union.
      const sb = processPsbt(msB, p0, false);
      res = await submit(id, sb.psbt);
      check(`#${id} union: an independent ms-b partial completes it`, signedOk(res, id), JSON.stringify(res).slice(0, 160));
      continue;
    }
    const sb = processPsbt(msB, merged, false);
    check(`#${id} ${mode}: ms-b adds the second signature`, sigsOf(decode(sb.psbt)).length === 2);
    if (mode === 'batch') {
      const br = (await postFull('/txs/submit-batch', { items: [{ result: sb.psbt }] })).body;
      check(`#${id} batch: the second signature through submit-batch`, br.results?.[0]?.ok === true && br.results[0].id === id, JSON.stringify(br).slice(0, 160));
      const brow = (await api('/txs')).find(t => t.id === id);
      check(`#${id} batch: signed ${K} of ${K}`, brow.state === 'signed' && brow.signatures?.have === K, `${brow.state} ${JSON.stringify(brow.signatures)}`);
      continue;
    }
    res = await submit(id, sb.psbt);
    check(`#${id} ${mode}: second paste → signed ${K} of ${K}`, signedOk(res, id), JSON.stringify(res).slice(0, 160));
  }
  for (const id of ssIds) {
    const s = processPsbt(ssSrc, unsignedOf.get(id), true);
    const res = await submit(id, s.psbt);
    check(`#${id} single-sig: signed by ${ssSrc.split('-').pop()} as today`, s.complete && res.state === 'signed', JSON.stringify(res).slice(0, 120));
  }
  txs = await api('/txs');
  must('every tx signed and held', txs.every(t => t.state === 'signed' && t.txid), txs.filter(t => t.state !== 'signed').map(t => `#${t.id} ${t.state}`).join(', '));
  check('multisig rows show 2 of 2 signatures', txs.filter(t => kindOf.get(t.id) === 'multisig').every(t => t.signatures?.have === K && t.signatures?.need === K));
  const partEv = await events('tx.partially_signed');
  check('event tx.partially_signed per partial paste, no txid', partEv.length >= partialSubmits && partEv.every(e => /have=1 need=2/.test(e.detail) && !/txid|cHNid|bcrt1/.test(e.detail)), `${partEv.length} events (≥ ${partialSubmits}) · ${partEv[0]?.detail || ''}`);

  // ---- start, send, confirm ----
  setPhase(`${tag} send + confirm`);
  await post('/plan/start');
  let remaining = txs.map(t => t.id), sentN = 0, visibleLeft = sc.visibleFirst;
  const keyVisibleLeft = () => [msA, ssSrc].some(w => cli(w, 'listunspent', 0, 9999999, JSON.stringify([...visible])).length);
  while (remaining.length) {
    // One block between the two parts, so the blocks alone show which part went first.
    if (visibleLeft && !keyVisibleLeft()) { await mine(1); visibleLeft = false; }
    const id = await openOneWindow();
    await waitSent(id);
    sentN++;
    if (sentN % 3 === 0) await mine(1);
    remaining = (await api('/txs')).filter(x => x.state === 'signed').map(x => x.id);
    log(`  sent ${sentN}/${N} · ${remaining.length} left`);
  }
  const finalHeight = await mine(1);
  await until(async () => (await journey()).txs.every(t => t.state === 'confirmed'), 'every transaction to confirm', 60000);
  const jAll = await journey();
  const oldWallets = [msA, ssSrc];
  check('every tx confirmed where bitcoind says', jAll.txs.every(t => { const w = walletTx(t.txid, oldWallets); return w && w.confirmations >= 1 && w.blockheight === t.block?.height; }), `${jAll.txs.length} txs`);

  // ---- what the blocks say, without asking longship ----
  setPhase(`${tag} the chain itself`);
  const audit = chainAudit({ cli, addresses, fundedFrom, planFrom, to: finalHeight, visibleFirst: sc.visibleFirst });
  const kinds = k => audit.faults.filter(f => f.kind === k).map(f => f.detail).join('; ');
  check('the blocks hold one spend per address', audit.sends.length === N && !kinds('not-sent') && !kinds('address-split'), kinds('not-sent') || kinds('address-split') || `${audit.sends.length} transactions`);
  check('no transaction combines two addresses', !kinds('combined'), kinds('combined') || `inputs ${audit.sends.map(x => x.outpoints.length).join(',')}`);
  check('every coin of the plan is spent in them', sameSet(audit.sends.flatMap(x => x.outpoints), [...allOutpoints]), `${COINS_ALL} coins`);
  const heights = v => audit.sends.filter(x => audit.visible.has(x.addresses[0]) === v).map(x => x.height).join(',');
  if (sc.visibleFirst) check('key-visible coins went first', !kinds('order'), kinds('order') || `key-visible in blocks ${heights(true)}; then ${heights(false)}`);

  // ---- outcome ----
  setPhase(`${tag} verified`);
  await until(async () => (await events('plan.verified')).length ? true : null, 'plan.verified', 90000);
  const ps = await planStatus();
  check('plan completed and verified', ps.status === 'completed' && ps.verification?.status === 'verified', JSON.stringify(ps.verification));
  const detailEnd = await api('/plan/detail');
  const outSats = detailEnd.txs.reduce((a, t) => a + t.outputs.reduce((b, o) => b + o.amount_sats, 0), 0);
  const feeSats = detailEnd.txs.reduce((a, t) => a + t.fee_sats, 0);
  check('outputs = funded total − fees', outSats + feeSats === totalSats, `${btc8(outSats)} + fees ${btc8(feeSats)} vs ${btc8(totalSats)}`);
  const sizes = detailEnd.txs.map(t => {
    const w = walletTx(t.txid, oldWallets), [lo, hi] = t.fee_band_sat_per_vb || [0, 0];
    const rate = (lo + hi) / 2, vsize = w?.decoded?.vsize;
    return { id: t.id, kind: kindOf.get(t.id), vsize, planned: rate ? t.fee_sats / rate : NaN };
  });
  const msSizes = sizes.filter(s => s.kind === 'multisig');
  check('every multisig tx: real vsize ≤ planned (fee rate never under the plan)', msSizes.every(s => s.vsize && s.vsize <= s.planned + 1e-9), msSizes.map(s => `#${s.id} ${s.vsize}/${s.planned.toFixed(1)} vB`).join(' '));
  check('every single-sig tx: real vsize ≤ planned', sizes.filter(s => s.kind === 'single').every(s => s.vsize && s.vsize <= s.planned + 1e-9), sizes.filter(s => s.kind === 'single').map(s => `#${s.id} ${s.vsize}/${s.planned.toFixed(1)} vB`).join(' '));
  check('old wallets on Core are empty', sats(cli(msA, 'getbalances').mine.trusted) === 0 && sats(cli(ssSrc, 'getbalances').mine.trusted) === 0);
  check('old wallet in longship has no coins left', (await api('/wallets/old/utxos')).length === 0);
  const destUnspent = cli(destWallet, 'listunspent');
  const destSum = destUnspent.reduce((a, u) => a + sats(u.amount), 0);
  check(`destination (${sc.dest}) holds exactly the planned outputs`, destSum === outSats && destUnspent.length === detailEnd.txs.reduce((a, t) => a + t.outputs.length, 0), `${btc8(destSum)} BTC in ${destUnspent.length} coins vs ${btc8(outSats)}`);
  if (sc.dest === 'multisig') {
    const outAddrs = detailEnd.txs.flatMap(t => t.outputs.map(o => o.to_address));
    check('every output pays the destination policy (Core watch wallet ismine)', outAddrs.every(a => cli(destWallet, 'getaddressinfo', a).ismine), `${outAddrs.length} outputs`);
  }
  // Every output is a receive address Core derives from the destination (any cursor start).
  const span = 4 * N + 20;
  const destAddrs = new Set(sc.dest === 'single' ? cli(null, 'deriveaddresses', destSingle.desc, JSON.stringify([0, span])) : deriveAddrs(destKeys, 0, 0, span));
  const paid = detailEnd.txs.flatMap(t => t.outputs.map(o => o.to_address));
  check('every output is a destination receive address Core derives', paid.every(a => destAddrs.has(a)), `${paid.length} outputs within index 0–${span}`);

  // ---- privacy: the diagnostic export never carries a key or an address ----
  setPhase(`${tag} privacy`);
  const diag = await api('/events/export/diagnostic', { allowError: true });
  const diagText = typeof diag === 'string' ? diag : JSON.stringify(diag);
  const secrets = [...keys.map(c => c.tpub), ...addresses, ...detailEnd.txs.map(t => t.txid)];
  check('diagnostic export carries no cosigner xpub, address or txid', diagText.length > 0 && !secrets.some(s => diagText.includes(s)), `${diagText.length} chars`);
  if (!KEEP_SERVER) await stopServer();
}

// ---------- --selftest-core: what Core itself does with the 2-of-3 ----------
async function selftestCore() {
  const P = `e2e-msst-${STAMP}`;
  setPhase('selftest: keys');
  const keys = ['a', 'b', 'c'].map(x => cosignerKey(`${P}-key-${x}`));
  const [A, B, C] = keys;
  check('three BIP48 cosigner keys, normalized origins', keys.every(c => /^\[[0-9a-f]{8}\/48h\/1h\/0h\/2h\]$/.test(c.origin) && c.tpub.startsWith('tpub')), keys.map(c => c.origin).join(' '));
  const msA = signerWallet(`${P}-ms-a`, A, keys), msB = signerWallet(`${P}-ms-b`, B, keys), msC = signerWallet(`${P}-ms-c`, C, keys);
  const D = createWallet(`${P}-key-d`);
  check(`Core multipath import (${multipathSupported() ? '<0;1>/* as one' : 'two chains'})`, cli(msA, 'listdescriptors').descriptors.filter(d => d.desc.startsWith('wsh(')).length === 2);
  const recv = deriveAddrs(keys, 0, 0, 1), change = deriveAddrs(keys, 1, 0, 0);
  check('signers agree on receive and change', [msA, msB, msC].every(w => cli(w, 'getaddressinfo', recv[0]).ismine && cli(w, 'getaddressinfo', change[0]).ismine && cli(w, 'getaddressinfo', change[0]).ischange));
  check('the pasted forms parse in Core (multipath + receive-only, with checksums)', /#\w{8}$/.test(policyText(keys, '/<0;1>/*')) && /#\w{8}$/.test(chainDesc(keys, 0)));

  setPhase('selftest: fund');
  cli('miner', 'sendmany', '', JSON.stringify({ [recv[0]]: '0.00400000', [recv[1]]: '0.00300000' }));
  await mine(1);
  const coins = cli(msA, 'listunspent');
  must('two multisig coins seen by ms-a', coins.length === 2, coins.map(u => u.amount).join(' '));

  setPhase('selftest: psbt shapes');
  const [c0, c1] = coins;
  const payTo = cli('miner', 'getnewaddress', '', 'bech32');
  const create = c => cli(msA, '-named', 'walletcreatefundedpsbt', `inputs=${JSON.stringify([{ txid: c.txid, vout: c.vout }])}`,
    `outputs=${JSON.stringify([{ [payTo]: c.amount }])}`, `options=${JSON.stringify({ add_inputs: false, subtractFeeFromOutputs: [0], fee_rate: 2 })}`).psbt;
  const p0 = create(c0);
  const d0 = decode(p0), in0 = d0.inputs[0];
  check('unsigned: witness script, 3 key origins, both utxo forms, no sigs', !!in0.witness_script && (in0.bip32_derivs || []).length === 3 && !!in0.witness_utxo && !!in0.non_witness_utxo && sigsOf(d0).length === 0,
    `witness_script ${in0.witness_script?.type} · bip32_derivs ${(in0.bip32_derivs || []).length} · global_xpubs ${(d0.global_xpubs || []).length}`);
  const sa = processPsbt(msA, p0, false), da = decode(sa.psbt);
  check('ms-a (finalize=false): 1 partial sig, not final, complete=false', sigsOf(da).length === 1 && !isFinal(da) && sa.complete === false && !!da.inputs[0].witness_script && da.inputs[0].bip32_derivs.length === 3, `complete=${sa.complete}`);
  const sb = processPsbt(msB, sa.psbt, false), db = decode(sb.psbt);
  check('ms-b on ms-a\'s partial: 2 partial sigs, still not final', sigsOf(db).length === 2 && !isFinal(db), `complete=${sb.complete}`);
  const fin = cli(null, 'finalizepsbt', sb.psbt);
  const accept = hex => cli(null, 'testmempoolaccept', JSON.stringify([hex]))[0];
  const ok = fin.complete && accept(fin.hex).allowed;
  const vsize = cli(null, 'decoderawtransaction', fin.hex).vsize;
  // 1 multisig input (planner: 105 vB for a 2-of-3) + 1 P2WPKH output (31) + overhead (≤ 11).
  check('finalizepsbt → a valid tx, vsize within the 105 vB per-input budget', ok && vsize <= 11 + 105 + 31, `vsize ${vsize}`);
  const sbo = processPsbt(msB, p0, false);
  const comb = cli(null, 'combinepsbt', JSON.stringify([sa.psbt, sbo.psbt]));
  check('combinepsbt of two independent partials → 2 sigs (the merge longship does)', sigsOf(decode(comb)).length === 2 && cli(null, 'finalizepsbt', comb).complete);
  const scf = processPsbt(msC, sa.psbt, true), dc = decode(scf.psbt);
  check('ms-a then ms-c finalize=true: final witness, partial_sigs stripped (Sparrow\'s shape)', scf.complete && isFinal(dc) && sigsOf(dc).length === 0 && !dc.inputs[0].bip32_derivs, `complete=${scf.complete} · witness items ${dc.inputs[0].final_scriptwitness?.length}`);
  const sd = processPsbt(D, p0, false);
  check('a key outside the policy signs nothing', sigsOf(decode(sd.psbt)).length === 0 && !sd.complete);
  const dPub = foreignPubkey(D);
  const foreign = tamperPartialSig(sa.psbt, 'foreign', dPub), corrupt = tamperPartialSig(sa.psbt, 'corrupt');
  check('tampered PSBTs still decode (foreign key in place, sig changed)', sigsOf(decode(foreign))[0] === dPub && Object.values(decode(corrupt).inputs[0].partial_signatures)[0] !== Object.values(da.inputs[0].partial_signatures)[0]);
  const withBad = how => { const f = cli(null, 'finalizepsbt', cli(null, 'combinepsbt', JSON.stringify([how, sbo.psbt]))); return f.complete ? accept(f.hex).allowed : false; };
  check('a tampered signature never makes a valid tx', !withBad(foreign) && !withBad(corrupt));
  const p1 = create(c1);
  const fin1 = cli(null, 'finalizepsbt', processPsbt(msC, processPsbt(msB, p1, false).psbt, false).psbt);
  check('ms-b + ms-c (the other pair) also complete a spend', fin1.complete && accept(fin1.hex).allowed);

  setPhase('selftest: spend');
  const txid = cli(null, 'sendrawtransaction', fin.hex), txid1 = cli(null, 'sendrawtransaction', fin1.hex);
  await mine(1);
  check('both multisig spends confirmed', cli(msA, 'gettransaction', txid).confirmations === 1 && cli(msA, 'gettransaction', txid1).confirmations === 1 && cli(msA, 'listunspent').length === 0, `${txid.slice(0, 16)}… ${txid1.slice(0, 16)}…`);
}

async function main() {
  log(SELFTEST ? `Core selftest on regtest · wallets e2e-msst-${STAMP}-*` : `live multisig-source run on regtest · ${COINS}+${SINGLE_COINS} coins alone and ${SHARED.reduce((a, x) => a + x.coins, 0)} on ${SHARED.length} shared addresses · port ${PORT} · heartbeat ${TICK}s · wallets e2e-ms-${STAMP}-*`);
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });
  setPhase('preflight');
  let info; try { info = cli(null, 'getblockchaininfo'); } catch (e) { must('bitcoind answers', false, 'scripts/regtest-stack.sh up — ' + e.message); }
  must('bitcoind is regtest', info.chain === 'regtest', `chain ${info.chain}, height ${info.blocks}, Core ${cli(null, 'getnetworkinfo').subversion}`);
  let tip; try { tip = (await electrum('blockchain.headers.subscribe')).result.height; } catch (e) { must('electrs answers on 60401', false, e.message); }
  must('electrs is at the tip', tip >= info.blocks, `electrs ${tip} vs bitcoind ${info.blocks}`);
  must('miner wallet loaded', cli(null, 'listwallets').includes('miner'), 'scripts/regtest-stack.sh up');
  mineTo = cli('miner', 'getnewaddress');
  if (SELFTEST) return selftestCore();
  must('longship binary present', fs.existsSync(BIN), BIN + ' (cargo build -p longship)');
  setPhase('chain checks can fail');
  created.push(`e2e-ms-${STAMP}-control`);
  const bad = await provesItCanFail({ cli, wallet: `e2e-ms-${STAMP}-control`, mine });
  check('a bad history is caught: combined, split, out of order, not sent', bad.on.join() === 'address-split,combined,not-sent,order', bad.on.join(' · '));
  check('the order counts only for a plan that promises it', bad.off.join() === 'address-split,combined,not-sent', bad.off.join(' · '));
  for (const sc of SCENARIOS) {
    if (ONLY && String(sc.id) !== ONLY) continue;
    log(`---- scenario ${sc.id}: ${sc.name} (source pasted ${sc.sourceForm}) ----`);
    try { await runScenario(sc); }
    catch (e) { failures++; results.push({ phase, what: 'ABORTED', ok: false, detail: redact(e.message) }); log('ABORTED: ' + redact(e.message)); }
    finally { if (!KEEP_SERVER) await stopServer(); }
    if (KEEP_SERVER && server) break;
  }
}

function table() {
  if (!results.length) return;
  const w1 = Math.max(...results.map(r => r.phase.length), 5), w2 = Math.max(...results.map(r => r.what.length), 5);
  console.log('\nphase'.padEnd(w1 + 1) + ' | ' + 'check'.padEnd(w2) + ' | result | detail');
  console.log('-'.repeat(w1) + '-|-' + '-'.repeat(w2) + '-|--------|-------');
  for (const r of results) console.log(r.phase.padEnd(w1) + ' | ' + r.what.padEnd(w2) + ' | ' + (r.ok ? 'ok    ' : 'FAIL  ') + ' | ' + redact(r.detail).slice(0, 100));
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'phases.json'), redact(JSON.stringify(results, null, 1)));
}

(async () => {
  let fatal = null;
  try { await main(); }
  catch (e) { fatal = e; failures++; log('ABORTED: ' + redact(e.message)); }
  finally {
    if (server && !KEEP_SERVER) { server.wanted = true; server.kill('SIGTERM'); }
    for (const w of created) { try { cli(null, 'unloadwallet', w); } catch { /* not loaded */ } }
    table();
    const secs = ((Date.now() - t0) / 1000).toFixed(0);
    console.log(`\n${results.filter(r => r.ok).length} checks passed, ${failures} failed · ${secs}s · output in ${OUT}${fatal ? '\nABORTED at ' + phase + ': ' + redact(fatal.message) : ''}`);
    if (KEEP_SERVER && server) console.log(`longship left running on http://127.0.0.1:${PORT}/#token=${TOKEN} (pid ${server.pid})`);
    process.exit(failures ? 1 : 0);
  }
})();
