#!/usr/bin/env node
// hw-wasm-check.mjs — what the checked-in bhwi wasm requires between "connect" and the first
// command, per hardware wallet. Node loads crates/server/assets/hw/bhwi_wasm_bg.wasm and
// gives it fake WebHID / WebSerial / WebUSB devices; no real device is involved.
//
// Why it exists: the browser tests (scripts/ui-smoke.cjs) replace this wasm with a mock. A
// mock that answers every command at once hid that a Coldcard refuses everything until
// `unlock` ran. This script pins the library's rule; the smoke
// test pins that the page follows it. Every expected string here is a literal seen from the
// wasm named in crates/server/assets/hw/BUILD.txt; a new wasm build that changes one fails
// here, and the mock in ui-smoke.cjs is then updated to match.
//
// It also pins which WebHID product names connect ("WebHID product names" below): the rule is
// the module's, and a Coldcard or BitBox02 whose name breaks it cannot connect in the browser.
// A Ledger has no name rule; what the picker is asked for (vendor 0x2c97) is its only limit.
//
// And what a Ledger must be given to sign a single-key source ("Ledger" below): with no wallet
// policy the module refuses before anything is sent.
//
// And which key a Trezor is asked for to read the master fingerprint ("Trezor" below): firmware
// 2.13.1 and later warns on a root key request, and scripts/bhwi/0004-*.patch stops making one.
// And how a Trezor's account key requests are labelled: by the path's purpose, or the device warns
// of a wrong derivation path when it shows the key (scripts/bhwi/0005-*.patch).
//
// A line starting "ok" was asserted. A line starting "not verified" names what a fake
// transport cannot show; nothing is claimed for it. Exit status 1 on any failed assertion.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HW = path.join(path.dirname(fileURLToPath(import.meta.url)), '../crates/server/assets/hw');

// ---- fake browser -------------------------------------------------------------------------
const bytes = d => new Uint8Array(d.buffer ? d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength) : d);
const hex = u => Buffer.from(u).toString('hex');

class Window {}
class HIDDevice {
  constructor(vendorId, productId, productName, responder) {
    Object.assign(this, { vendorId, productId, productName, responder, opened: false, collections: [], sent: [], listeners: {} });
  }
  async open() { this.opened = true; }
  async close() { this.opened = false; }
  addEventListener(type, cb) { (this.listeners[type] ||= []).push(cb); }
  removeEventListener() {}
  async sendReport(_id, data) {
    const u = bytes(data);
    this.sent.push(u);
    if (this.responder) queueMicrotask(() => this.responder(this, u));
  }
  emit(report) {
    const data = new DataView(Uint8Array.from(report).buffer);
    for (const cb of this.listeners.inputreport || []) cb({ data, device: this, reportId: 0 });
  }
}
class SerialPort {
  constructor() {
    this.sent = [];
    this.readable = new ReadableStream({});
    this.writable = new WritableStream({ write: chunk => { this.sent.push(bytes(chunk)); } });
  }
  async open() {}
  async close() {}
  addEventListener() {}
  removeEventListener() {}
}
class USBInTransferResult {}
class USBOutTransferResult { constructor(status, bytesWritten) { this.status = status; this.bytesWritten = bytesWritten; } }
class USBDevice {
  constructor() {
    this.vendorId = 0x1209; this.productId = 0x53c1; this.sent = []; this.opened = false;
    const endpoint = direction => ({ direction, endpointNumber: 1, type: 'interrupt', packetSize: 64 });
    this.configuration = { interfaces: [{ interfaceNumber: 0, alternate: { interfaceClass: 255, endpoints: [endpoint('in'), endpoint('out')] } }] };
  }
  async open() { this.opened = true; }
  async close() {}
  async selectConfiguration() {}
  async claimInterface() {}
  async releaseInterface() {}
  async transferOut(_endpoint, data) { const u = bytes(data); this.sent.push(u); return new USBOutTransferResult('ok', u.length); }
  transferIn() { return new Promise(() => {}); } // a device that never answers
}
Object.assign(globalThis, { Window, HIDDevice, SerialPort, USBDevice, USBInTransferResult, USBOutTransferResult });

// The device the next "browser picker" hands out, per transport.
const plugged = { hid: null, serial: null, usb: null };
let hidPickerOptions = null; // what the last WebHID picker was asked for
const navigator = {
  hid: { requestDevice: async options => { hidPickerOptions = options; return [plugged.hid]; }, getDevices: async () => [plugged.hid], addEventListener() {}, removeEventListener() {} },
  serial: { requestPort: async () => plugged.serial, addEventListener() {}, removeEventListener() {} },
  usb: { requestDevice: async () => plugged.usb, addEventListener() {}, removeEventListener() {} },
};
const win = Object.assign(Object.create(Window.prototype), {
  navigator, crypto: globalThis.crypto,
  setTimeout: setTimeout.bind(globalThis), clearTimeout: clearTimeout.bind(globalThis),
});
globalThis.window = win; globalThis.self = win;
Object.defineProperty(globalThis, 'navigator', { value: navigator, configurable: true });

// Loaded from a data: URL so Node does not have to guess the module type of a .js file.
const glue = fs.readFileSync(path.join(HW, 'bhwi_wasm.js'));
const bhwi = await import('data:text/javascript;base64,' + glue.toString('base64'));
bhwi.initSync({ module: fs.readFileSync(path.join(HW, 'bhwi_wasm_bg.wasm')) });

// ---- helpers ------------------------------------------------------------------------------
let failed = 0;
function check(what, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  if (g === w) { console.log(`ok            ${what}`); return; }
  failed++;
  console.log(`FAILED        ${what}\n              got  ${g}\n              want ${w}`);
}
const notVerified = what => console.log(`not verified  ${what}`);
// How a call ends: {ok}, {err: message}, or {pending: true} when it is still waiting for the
// device after `ms`. A fake that does not answer leaves a call pending; that is not a failure.
const outcome = (call, ms = 5000) => Promise.race([
  Promise.resolve().then(call).then(ok => ({ ok }), e => ({ err: String((e && e.message) || e) })),
  new Promise(resolve => setTimeout(() => resolve({ pending: true }), ms)),
]);
// Start a call and return as soon as the device has been sent `n` messages (or after `ms`).
async function sentBy(device, call, n = 1, ms = 5000) {
  Promise.resolve().then(call).catch(() => {});
  const deadline = Date.now() + ms;
  while (device.sent.length < n && Date.now() < deadline) await new Promise(r => setTimeout(r, 5));
  return device.sent;
}
const noop = () => {};
const PSBT = 'cHNidP8BAHECAAAAAfZ0X2hqK8tjF8AQjq1oLGp0AsZ0hOKq0J6o3RkL9oZKAAAAAAD9////AugDAAAAAAAAFgAU1cA0hQO0C5eiVqHTsn0f3HIUoZTUHwAAAAAAABYAFNXANIUDtAuXolah07J9H9xyFKGUAAAAAAABAR8QJwAAAAAAABYAFNXANIUDtAuXolah07J9H9xyFKGUAAAA';
const ACCOUNT = "m/84'/0'/0'";
// A 2-of-2 policy over public BIP32 test-vector keys; only its form matters here.
const POLICY = "wsh(sortedmulti(2,[34421900/48'/0'/0'/2']xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/<0;1>/*,[34421901/48'/0'/0'/2']xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ/<0;1>/*))";

// ---- Coldcard -----------------------------------------------------------------------------
// The Coldcard's own framing: 64-byte reports, byte 0 = length (low 6 bits) | 0x40 encrypted
// | 0x80 last report of the message.
const COLDCARD = () => new HIDDevice(0xd13e, 0xcc10, 'Coldcard', null);
async function coldcard() {
  plugged.hid = COLDCARD();
  const c = new bhwi.Client();
  check('Coldcard: connect resolves', await outcome(() => c.connect_coldcard(noop)), {});
  return { c, dev: plugged.hid };
}
// Answers the plain `ncry` key exchange with `mypb` (device public key, fingerprint, xpub),
// as a Coldcard does. Encrypted frames are counted, not answered.
function coldcardThatAnswersTheHandshake(dev) {
  const XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
  const ecdh = crypto.createECDH('secp256k1'); ecdh.generateKeys();
  let message = [];
  dev.commands = [];
  dev.responder = (d, report) => {
    message.push(...report.slice(1, 1 + (report[0] & 0x3f)));
    if (!(report[0] & 0x80)) return;
    const encrypted = !!(report[0] & 0x40), body = Uint8Array.from(message); message = [];
    d.commands.push(encrypted ? 'encrypted' : Buffer.from(body.slice(0, 4)).toString('latin1'));
    if (encrypted) return;
    const answer = Buffer.concat([Buffer.from('mypb'), ecdh.getPublicKey().subarray(1), Buffer.from([0x34, 0x42, 0x19, 0x3e]), Buffer.from([XPUB.length, 0, 0, 0]), Buffer.from(XPUB)]);
    for (let i = 0; i < answer.length; i += 63) {
      const chunk = answer.subarray(i, i + 63), report = new Uint8Array(64);
      report[0] = chunk.length | (i + 63 >= answer.length ? 0x80 : 0);
      report.set(chunk, 1);
      d.emit(report);
    }
  };
}

console.log('Coldcard — without unlock, every command is refused and nothing reaches the device');
for (const [name, call, want] of [
  ['get_master_fingerprint', c => c.get_master_fingerprint(), 'Failed to get fingerprint: Interpreter(Encryption("Engine not ready"))'],
  ['get_info', c => c.get_info(), 'Failed to get info: Interpreter(Encryption("Engine not ready"))'],
  // The key request asks for the fingerprint first, so it fails with the fingerprint's words.
  ['get_extended_pubkey', c => c.get_extended_pubkey(ACCOUNT, false), 'Failed to get fingerprint: Interpreter(Encryption("Engine not ready"))'],
  ['display_address_by_path', c => c.display_address_by_path(ACCOUNT + '/0/0', true, 'native-segwit'), 'Failed to display address: Interpreter(Encryption("Engine not ready"))'],
  ['sign_psbt', c => c.sign_psbt(PSBT, undefined, undefined, undefined), 'Failed to sign psbt: Interpreter(Encryption("Engine not ready"))'],
]) {
  const { c, dev } = await coldcard();
  check(`Coldcard: ${name} before unlock fails`, await outcome(() => call(c)), { err: want });
  check(`Coldcard: ${name} before unlock sent 0 reports`, dev.sent.length, 0);
}

console.log('Coldcard — unlock(network) does the key exchange; the next command goes out encrypted');
// Every network name the page can pass (hwNet() in crates/server/src/ui.rs).
for (const network of ['bitcoin', 'testnet', 'signet', 'regtest']) {
  const { c, dev } = await coldcard();
  coldcardThatAnswersTheHandshake(dev);
  check(`Coldcard: unlock("${network}") resolves once the device answers mypb`, await outcome(() => c.unlock(network)), {});
  check(`Coldcard: unlock("${network}") sent one plain ncry message`, dev.commands, ['ncry']);
  dev.sent = [];
  const sent = await sentBy(dev, () => c.get_master_fingerprint());
  check(`Coldcard: after unlock("${network}"), get_master_fingerprint sends 1 report`, sent.length, 1);
  check(`Coldcard: after unlock("${network}"), that report is flagged encrypted + last (0xc0)`, sent.length ? sent[0][0] & 0xc0 : null, 0xc0);
}
{
  const { c, dev } = await coldcard();
  coldcardThatAnswersTheHandshake(dev);
  await outcome(() => c.unlock('bitcoin'));
  check('Coldcard: a second unlock on the same client fails', await outcome(() => c.unlock('bitcoin')), { err: 'Failed to unlock: Interpreter(Encryption("Engine is not new"))' });
}
notVerified('Coldcard: the answer to an encrypted command, and whether the device prompts during the key exchange (the fake does not decrypt; needs a real Coldcard)');

// ---- Ledger -------------------------------------------------------------------------------
console.log('Ledger — no step between connect and the first command');
{
  plugged.hid = new HIDDevice(0x2c97, 0x5011, 'Ledger Nano S Plus', null);
  const c = new bhwi.Client(), dev = plugged.hid;
  check('Ledger: connect resolves', await outcome(() => c.connect_ledger(noop)), {});
  check('Ledger: connect sent 0 reports', dev.sent.length, 0);
  const sent = await sentBy(dev, () => c.get_master_fingerprint());
  // Ledger HID frame: channel 0101, tag 05, sequence 0000, length 0005, then the Bitcoin
  // app's GET_MASTER_FINGERPRINT (class e1, instruction 05).
  check('Ledger: get_master_fingerprint goes out at once, no unlock', sent.length ? hex(sent[0].slice(0, 12)) : null, '01010500000005e105000100');
}
// The commands a Ledger was sent, put back together from its HID frames (channel 0101, tag 05,
// sequence, and in the first frame the command's length): [{ command: 'e104', data: <hex> }].
function ledgerCommands(sent) {
  const out = [];
  let body = [], length = 0;
  for (const report of sent) {
    const first = report[3] === 0 && report[4] === 0;
    if (first) { length = (report[5] << 8) | report[6]; body = []; }
    body.push(...report.slice(first ? 7 : 5));
    if (body.length < length) continue;
    const command = Uint8Array.from(body.slice(0, length));
    out.push({ command: hex(command.slice(0, 2)), data: hex(command.slice(5)) });
  }
  return out;
}
const ledger = async () => {
  plugged.hid = new HIDDevice(0x2c97, 0x5011, 'Nano S+', null);
  const c = new bhwi.Client();
  await c.connect_ledger(noop);
  return { c, dev: plugged.hid };
};
// SIGN_PSBT is e104; its last 64 bytes are the id of the wallet policy to sign with and the
// HMAC of its registration, 32 zero bytes for a policy that needs none.
const signsWith = sent => ledgerCommands(sent).map(({ command, data }) => ({ command, policy: data.slice(-128, -64), hmac: data.slice(-64) }));
// The app signs a standard single-key account with no registration: the policy has an empty name
// and its HMAC is 32 zero bytes (LedgerHQ/app-bitcoin, doc/wallet.md "Default wallets" and
// doc/bitcoin.md SIGN_PSBT). The ids below were computed with Ledger's own Python client
// (bitcoin_client/ledger_bitcoin/wallet.py, WalletPolicy("", template, [key]).id), not with bhwi.
// The key is the BIP84 test vector's account key; only its text matters here.
const NO_HMAC = '0'.repeat(64);
const LEDGER_XPUB = 'xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V';
const LEDGER_TPUB = 'tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs';
const WPKH_POLICY = 'ad9de30bf97a12adf70b45ece3890a8f1861c317f478ab3a80acdb59902252d4';
{
  const { c, dev } = await ledger();
  check('Ledger: sign_psbt with no policy fails', await outcome(() => c.sign_psbt(PSBT, null, null, null)), { err: 'Failed to sign psbt: Interpreter(MissingCommandInfo("ledger sign tx context"))' });
  check('Ledger: sign_psbt with no policy sent 0 reports', dev.sent.length, 0);
}
// What the page passes (ledgerDefaultPolicy in crates/server/src/ui.rs): an empty name, the source
// wallet's own descriptor, no HMAC. 0 and 100 are the first and last account the app takes this way.
for (const [type, descriptor, purpose, accounts] of [
  ['wpkh', key => `wpkh(${key})`, 84, [
    ["0'/0'", WPKH_POLICY],
    ["0'/1'", 'e9e881e5a30951b91a6e42bdf02ecfdc23d1175fe778139d7413d7ff1101f098'],
    ["0'/100'", 'd5c133a09d41abc7bad8a574f07892674d482f5b1006c5f2f9454ed6e91fd483'],
    ["1'/0'", '839305966e894430854a8a8a64912b9a440dc3f35ec22f1645c6eeca94faa6ce'],
  ]],
  ['pkh', key => `pkh(${key})`, 44, [
    ["0'/0'", '5a3c463fccbadae8a7917c3fd06ae9f283d3a08402f0a8977607bdda462880d4'],
    ["0'/1'", 'dffb876e68bd4c19b747227df8b3604f750748aa3ea1926643e4de0a0c4482b2'],
    ["0'/100'", '14c958a94ee526de35b99776ecd8e075c09e5ad62248460a0af59f869bbe950c'],
    ["1'/0'", 'f1295f021e157aa166ce90ba8a46733f0260fb6a4c35df1aff7807b5217efd89'],
  ]],
  ['sh(wpkh)', key => `sh(wpkh(${key}))`, 49, [
    ["0'/0'", '38e4b7109ec1c68da577a93d7bb73c08711b1ed4cacc8e3f13528cb7069421eb'],
    ["0'/1'", 'bddccda3b19990fff60d262cf66b3e045709c60c0fe31859b48b2db603c58541'],
    ["0'/100'", 'b50e696f071fd4addbb8386112b0c5097a6a9f1842abf3ce145b48becf8002cf'],
    ["1'/0'", '58895f22cb151b1c7c459cbc977730b4e7d3bdf4ca42422203c0f72adb5273ac'],
  ]],
  ['tr', key => `tr(${key})`, 86, [
    ["0'/0'", '370946a514df392f9c6657fe295e72ce73bb5860bd0e427a98d88359e52422d6'],
    ["0'/1'", '844b0177307135083caea66bfc4f613185ec05cc301a1878440f59b4aabb89e6'],
    ["0'/100'", 'f19f6080af043fc873cb78e65d28193b61df2a699b6cf6d9a28698add7f5b0b5'],
    ["1'/0'", '667043a3f80879595743434c31938733715823f596ccade7fc57e6f18afcab8a'],
  ]],
]) {
  for (const [account, policy] of accounts) { // coin type (0' mainnet, 1' every test network), then the account
    const { c, dev } = await ledger(), key = `[73c5da0a/${purpose}'/${account}]${account.startsWith("1'") ? LEDGER_TPUB : LEDGER_XPUB}/<0;1>/*`;
    check(`Ledger: sign_psbt for a ${type} source at ${purpose}'/${account} sends SIGN_PSBT with its default policy and no HMAC`,
      signsWith(await sentBy(dev, () => c.sign_psbt(PSBT, '', descriptor(key), null), 4)), [{ command: 'e104', policy, hmac: NO_HMAC }]);
  }
}
// A Ledger that gives these answers in order, each with its status word (9000 = done), then none.
function ledgerAnswers(dev, answers, status = [0x90, 0x00]) {
  dev.responder = (d, report) => {
    if (report[3] || report[4] || !answers.length) return;
    const body = [...answers.shift(), ...status], framed = [body.length >> 8, body.length & 0xff, ...body];
    for (let i = 0, seq = 0; i < framed.length; i += 59, seq++) {
      const out = new Uint8Array(64);
      out.set([0x01, 0x01, 0x05, seq >> 8, seq & 0xff, ...framed.slice(i, i + 59)]);
      d.emit(out);
    }
  };
}
// What the page's app-version check reads before it signs a Taproot source (D174). The answer to
// b001 is 01, then name, version and flags, each after its length; with no app open the
// dashboard answers the same command as "BOLOS" and the version of the OS.
for (const [name, version] of [['Bitcoin', '2.5.1'], ['Bitcoin Test', '2.6.0'], ['BOLOS', '1.7.2']]) {
  const { c, dev } = await ledger();
  ledgerAnswers(dev, [[1, name.length, ...Buffer.from(name), version.length, ...Buffer.from(version), 1, 0]]);
  const { ok } = await outcome(() => c.get_info());
  check(`Ledger: get_info asks b001 and gives the name and version of what is open (${name} ${version})`,
    [ledgerCommands(dev.sent).map(x => x.command), ok && ok.firmware, ok && ok.version], [['b001'], name, version]);
}
{
  const { c, dev } = await ledger();
  ledgerAnswers(dev, [[]], [0x55, 0x15]);
  check('Ledger: get_info fails when the device answers with an error (5515, locked)', 'err' in await outcome(() => c.get_info()), true);
}
{
  // Address check of a single-key wallet: the module asks for the fingerprint and the account
  // key, then for the address with the same default policy. This Ledger answers the first two.
  const { c, dev } = await ledger();
  ledgerAnswers(dev, [[0x73, 0xc5, 0xda, 0x0a], [...Buffer.from(LEDGER_XPUB)]]);
  const commands = ledgerCommands(await sentBy(dev, () => c.display_address_by_path(ACCOUNT + '/0/0', true, 'native-segwit'), 4));
  // GET_WALLET_ADDRESS: 01 show it, policy id, HMAC, 00 receive, 00000000 address index.
  check('Ledger: display_address_by_path needs no registration either', [commands.map(x => x.command), commands.at(-1).data],
    [['e105', 'e100', 'e103'], `01${WPKH_POLICY}${NO_HMAC}0000000000`]);
}
notVerified('Ledger: every answer of a real one (it needs its Bitcoin app open). That the app takes the default policy without registration is read from its documentation and source; the fake answers neither the signing nor the address request.');

// ---- BitBox02 -----------------------------------------------------------------------------
console.log('BitBox02 — connect does not pair; unlock(network) does');
{
  const bitbox = async () => {
    plugged.hid = new HIDDevice(0x03eb, 0x2403, 'BitBox02', null);
    const c = new bhwi.Client();
    const codes = [];
    check('BitBox02: connect resolves', await outcome(() => c.connect_bitbox('bitcoin', noop, code => codes.push(code))), {});
    check('BitBox02: connect sent 0 reports', plugged.hid.sent.length, 0);
    check('BitBox02: connect shows no pairing code', codes, []);
    return { c, dev: plugged.hid };
  };
  let c, dev;
  for (const [name, call, want] of [
    ['get_info', c => c.get_info(), 'Failed to get info: Interpreter(Serialization("noise channel error: not paired"))'],
    ['get_master_fingerprint', c => c.get_master_fingerprint(), 'Failed to get fingerprint: Interpreter(Serialization("noise channel error: not paired"))'],
    ['get_extended_pubkey', c => c.get_extended_pubkey(ACCOUNT, false), 'Failed to get fingerprint: Interpreter(Serialization("noise channel error: not paired"))'],
    ['display_address_by_path', c => c.display_address_by_path(ACCOUNT + '/0/0', true, 'native-segwit'), 'Failed to display address: Interpreter(Serialization("noise channel error: not paired"))'],
    ['sign_psbt', c => c.sign_psbt(PSBT, undefined, undefined, undefined), 'Failed to sign psbt: Interpreter(Serialization("noise channel error: not paired"))'],
    ['register_wallet', c => c.register_wallet('Vault', POLICY), 'Failed to register wallet: Interpreter(Serialization("noise channel error: not paired"))'],
    ['display_address_by_descriptor', c => c.display_address_by_descriptor('Vault', 0, false, true, undefined, POLICY), 'Failed to display address: Interpreter(Serialization("noise channel error: not paired"))'],
  ]) {
    ({ c, dev } = await bitbox());
    check(`BitBox02: ${name} before unlock fails`, await outcome(() => call(c)), { err: want });
    check(`BitBox02: ${name} before unlock sent 0 reports`, dev.sent.length, 0);
  }
  ({ c, dev } = await bitbox());
  const sent = await sentBy(dev, () => c.unlock('bitcoin'));
  // U2F-HID frame: channel ff00ff00, command c1 (BitBox02 API).
  check('BitBox02: unlock starts talking to the device', sent.length ? hex(sent[0].slice(0, 5)) : null, 'ff00ff00c1');
}
notVerified('BitBox02: the pairing code during unlock, the pairing itself and every command after it (the fake never answers). The page calls unlock for BitBox02.');

// ---- WebHID product names -----------------------------------------------------------------
// bhwi 197ec978, bhwi-wasm/src/webhid.rs:51 (no patch touches it): after the picker and before
// opening the device, connect refuses unless `device.product_name().contains(name)`, where
// name is the literal in bhwi-wasm/src/lib.rs:219 (Coldcard), :239 (BitBox02), :261 (Ledger).
// scripts/bhwi/0003-*.patch makes the Ledger literal empty, which every name contains: the
// names in Ledger's own source do not contain "Ledger".
// Each name below says where it comes from:
//   firmware     the USB product string in the vendor's own source or API library
//   device log   a product string seen on a real device, in a public report
//   linux prefix manufacturer + product, as Chromium on Linux reported it before it preferred
//                the product string alone (its kProductNameOverHidName); the Coldcard one is
//                put together from its two strings, the Ledger ones were seen in kernel logs
//   made up      no device is known to report it; it only probes the rule
console.log('WebHID product names — connect needs a name that contains "Coldcard" or "BitBox02", anywhere, same upper and lower case; otherwise it fails and the device is never opened. A Ledger connects whatever its name');
for (const { device, vendorId, productId, filter, connect, refusal, connects, refused } of [
  {
    device: 'Coldcard', vendorId: 0xd13e, productId: 0xcc10, filter: { vendorId: 0xd13e },
    connect: c => c.connect_coldcard(noop), refusal: 'Failed to connect to coldcard',
    connects: [['Coldcard Wallet', 'firmware'], ['Coinkite Coldcard Wallet', 'linux prefix'], ['Coldcard', 'made up']],
    refused: [['COLDCARD Mk4', 'made up'], ['coldcard', 'made up'], ['', 'made up']],
  },
  {
    device: 'BitBox02', vendorId: 0x03eb, productId: 0x2403, filter: { vendorId: 0x03eb, productId: 0x2403 },
    connect: c => c.connect_bitbox('bitcoin', noop, noop), refusal: 'Failed to connect to bitbox',
    connects: [['BitBox02', 'firmware'], ['BitBox02BTC', 'firmware'], ['BitBox02 Nova Multi', 'firmware'], ['BitBox02 Nova BTC-only', 'firmware']],
    refused: [['bb02-bootloader', 'firmware'], ['bb02btc-bootloader', 'firmware'], ['bitbox02', 'made up'], ['BitBox', 'made up'], ['', 'made up']],
  },
  {
    // No name is refused, so the picker filter below is what keeps other vendors' devices out.
    device: 'Ledger', vendorId: 0x2c97, productId: 0x5011, filter: { vendorId: 0x2c97 },
    connect: c => c.connect_ledger(noop),
    connects: [
      ['Nano S', 'device log'], ['Nano X', 'firmware'], ['Nano S+', 'firmware'], ['Nano S Plus', 'device log'],
      ['Stax', 'firmware'], ['Flex', 'firmware'], ['Nano Gen5', 'firmware'],
      ['Ledger Nano X', 'linux prefix'], ['Ledger Nano S', 'linux prefix'],
      ['Ledger', 'made up'], ['ledger', 'made up'], ['', 'made up'],
    ],
    refused: [],
  },
]) {
  const tryName = async name => {
    plugged.hid = new HIDDevice(vendorId, productId, name, null);
    return { result: await outcome(() => connect(new bhwi.Client())), opened: plugged.hid.opened };
  };
  for (const [name, source] of connects) {
    check(`${device}: product name "${name}" (${source}) connects`, await tryName(name), { result: {}, opened: true });
  }
  for (const [name, source] of refused) {
    check(`${device}: product name "${name}" (${source}) is refused, device not opened`, await tryName(name), { result: { err: refusal }, opened: false });
  }
  check(`${device}: the module asks the browser's picker for these USB ids only`, hidPickerOptions, { filters: [filter] });
}
notVerified('WebHID product names: what a real device reports. The names marked firmware are read from source, not from a device in hand. Nor that the browser applies the picker filter: the fake records it and does not filter.');

// ---- Jade ---------------------------------------------------------------------------------
console.log('Jade — the wasm does not enforce unlock; the device does');
{
  const jade = async () => {
    plugged.serial = new SerialPort();
    const c = new bhwi.Client();
    check('Jade: connect resolves', await outcome(() => c.connect_jade('bitcoin', noop)), {});
    check('Jade: connect wrote 0 messages', plugged.serial.sent.length, 0);
    return { c, dev: plugged.serial };
  };
  const text = sent => (sent.length ? Buffer.from(sent[0]).toString('latin1') : '');
  let { c, dev } = await jade();
  check('Jade: unlock writes auth_user', text(await sentBy(dev, () => c.unlock('bitcoin'))).includes('fmethodiauth_user'), true);
  ({ c, dev } = await jade());
  check('Jade: get_master_fingerprint without unlock is written anyway (get_xpub)', text(await sentBy(dev, () => c.get_master_fingerprint())).includes('fmethodhget_xpub'), true);
}
notVerified('Jade: that a locked Jade refuses get_xpub until auth_user ran (the fake never answers). The page calls unlock for Jade.');

// ---- Trezor -------------------------------------------------------------------------------
// Codec v1 on the wire: 64-byte reports, 3f 23 23, message type (2 bytes), payload length
// (4 bytes), payload. Message types: 0 Initialize, 11 GetPublicKey, 12 PublicKey, 15 SignTx,
// 17 Features.
// A GetPublicKey payload in protobuf: 08 <varint> per path step (0x80000054 = 84', written
// d4 80 80 80 08), 18 00 show_display off, 22 07 <coin name>, 28 <script type> (0 legacy,
// 3 native segwit, 4 nested segwit, 5 Taproot), 30 01 ignore_xpub_magic.
console.log('Trezor — the master fingerprint is read from an account key (m/84\'/coin\'/0\'), not the root key; an account key request is labelled by its purpose');
{
  const frame = (type, payload) => { const r = new Uint8Array(64); r.set([0x3f, 0x23, 0x23, type >> 8, type & 0xff, 0, 0, 0, payload.length, ...payload]); return r; };
  const ACCOUNT_KEY = { mainnet: '08d48080800808808080800808808080800818002207426974636f696e28033001', testnet: '08d48080800808818080800808808080800818002207546573746e657428033001', regtest: '08d480808008088180808008088080808008180022075265677465737428033001' };
  const ROOT_KEY = '18002207426974636f696e28003001';
  const request = payload => hex(frame(11, [...Buffer.from(payload, 'hex')]));
  // A Trezor that answers Initialize with empty Features and GetPublicKey with `publicKeys`,
  // one per request, in order; after the last one it stops answering.
  const trezor = async (network, publicKeys = []) => {
    const dev = new USBDevice(); plugged.usb = dev;
    const replies = [], readers = [], left = [...publicKeys];
    const answer = report => { const reader = readers.shift(); if (reader) reader(report); else replies.push(report); };
    dev.transferIn = () => new Promise(resolve => {
      const give = report => resolve(Object.assign(Object.create(USBInTransferResult.prototype), { status: 'ok', data: new DataView(report.buffer) }));
      const waiting = replies.shift(); if (waiting) give(waiting); else readers.push(give);
    });
    dev.transferOut = async (_endpoint, data) => {
      const u = bytes(data); dev.sent.push(u);
      const type = (u[3] << 8) | u[4];
      if (type === 0) answer(frame(17, []));
      if (type === 11 && left.length) answer(frame(12, left.shift()));
      return new USBOutTransferResult('ok', u.length);
    };
    const c = new bhwi.Client();
    check(`Trezor (${network}): connect resolves once the device answers Initialize with Features`, await outcome(() => c.connect_trezor(network, noop, undefined, {
      app_name: 'longship', host_name: 'hw-wasm-check', credentials: [], on_credential: noop, on_pairing_code: async () => '', on_prompt: noop,
    })), {});
    check(`Trezor (${network}): that device speaks codec v1`, c.trezor_protocol(), 'v1');
    dev.sent = [];
    check(`Trezor (${network}): unlock resolves`, await outcome(() => c.unlock(network)), {});
    check(`Trezor (${network}): unlock sent one Initialize`, dev.sent.map(hex), [hex(frame(0, []))]);
    dev.sent = [];
    return { c, dev };
  };
  // Every network name the page can pass (hwNet() in crates/server/src/ui.rs).
  for (const [network, key] of [['bitcoin', ACCOUNT_KEY.mainnet], ['testnet', ACCOUNT_KEY.testnet], ['signet', ACCOUNT_KEY.testnet], ['regtest', ACCOUNT_KEY.regtest]]) {
    let { c, dev } = await trezor(network);
    check(`Trezor (${network}): get_master_fingerprint asks for the account key, no display`, (await sentBy(dev, () => c.get_master_fingerprint())).map(hex), [request(key)]);
    ({ c, dev } = await trezor(network));
    check(`Trezor (${network}): sign_psbt asks for the account key first, no display`, (await sentBy(dev, () => c.sign_psbt(PSBT, undefined, undefined, undefined))).map(hex), [request(key)]);
  }
  // The account key requests: the script type follows the path's purpose, because the firmware
  // compares the two when it shows a key and warns "Wrong derivation path for selected account."
  // when they differ (scripts/bhwi/0005-*.patch). Paths as hwPath() in crates/server/src/ui.rs
  // writes them; a hardened step n' is 08, then n (ac 44, b0 48, b1 49, d4 84, d6 86, 80 to 83
  // for 0 to 3), then 80808008. 18 00 / 18 01 is show_display off / on.
  for (const [network, coin, coinName] of [
    ['bitcoin', 0, '2207426974636f696e'], ['testnet', 1, '2207546573746e6574'],
    ['signet', 1, '2207546573746e6574'], ['regtest', 1, '220752656774657374'],
  ]) {
    const coinStep = coin ? '088180808008' : '088080808008';
    for (const [what, path, before, after, label] of [
      ['legacy', `m/44'/${coin}'/0'`, '08ac80808008', '088080808008', '2800'],
      ['nested segwit', `m/49'/${coin}'/0'`, '08b180808008', '088080808008', '2804'],
      ['native segwit', `m/84'/${coin}'/0'`, '08d480808008', '088080808008', '2803'],
      ['Taproot', `m/86'/${coin}'/0'`, '08d680808008', '088080808008', '2805'],
      ['Taproot', `m/86'/${coin}'/3'`, '08d680808008', '088380808008', '2805'],
      ['native segwit (multisig cosigner)', `m/48'/${coin}'/0'/2'`, '08b080808008', '088080808008088280808008', '2803'],
    ]) {
      for (const [display, shown] of [[false, '1800'], [true, '1801']]) {
        const { c, dev } = await trezor(network);
        check(`Trezor (${network}): get_extended_pubkey at ${path}, display ${display ? 'on' : 'off'}, is labelled ${what}`,
          (await sentBy(dev, () => c.get_extended_pubkey(path, display))).map(hex), [request(before + coinStep + after + shown + coinName + label + '3001')]);
      }
    }
  }
  // PublicKey payload: 0a 00 an empty node, 12 00 an empty xpub, 18 <varint> root_fingerprint.
  // 0x1a2b3c4d as a varint is cd f8 ac d1 01.
  const WITH_ROOT_FINGERPRINT = [0x0a, 0x00, 0x12, 0x00, 0x18, 0xcd, 0xf8, 0xac, 0xd1, 0x01];
  const NO_ROOT_FINGERPRINT = [0x0a, 0x00, 0x12, 0x00];
  {
    const { c, dev } = await trezor('bitcoin', [WITH_ROOT_FINGERPRINT]);
    check('Trezor: get_master_fingerprint answers with the reply\'s root_fingerprint', await outcome(() => c.get_master_fingerprint()), { ok: '1a2b3c4d' });
    check('Trezor: with root_fingerprint in the reply, the root key is never asked for', dev.sent.map(hex), [request(ACCOUNT_KEY.mainnet)]);
  }
  {
    // SignTx payload for PSBT: 08 02 two outputs, 10 01 one input, 1a 07 <coin name>,
    // 20 02 version 2, 28 00 lock time 0.
    const SIGN_TX = '080210011a07426974636f696e20022800';
    const { c, dev } = await trezor('bitcoin', [WITH_ROOT_FINGERPRINT]);
    check('Trezor: with root_fingerprint in the reply, sign_psbt sends SignTx next and no second key request', (await sentBy(dev, () => c.sign_psbt(PSBT, undefined, undefined, undefined), 2)).map(hex), [request(ACCOUNT_KEY.mainnet), hex(frame(15, [...Buffer.from(SIGN_TX, 'hex')]))]);
  }
  {
    const { c, dev } = await trezor('bitcoin', [NO_ROOT_FINGERPRINT]);
    check('Trezor: a reply without root_fingerprint is followed by the request for the root key (old firmware)', (await sentBy(dev, () => c.get_master_fingerprint(), 2)).map(hex), [request(ACCOUNT_KEY.mainnet), request(ROOT_KEY)]);
  }
  {
    const { c, dev } = await trezor('bitcoin', [NO_ROOT_FINGERPRINT]);
    check('Trezor: sign_psbt does the same', (await sentBy(dev, () => c.sign_psbt(PSBT, undefined, undefined, undefined), 2)).map(hex), [request(ACCOUNT_KEY.mainnet), request(ROOT_KEY)]);
  }
}
notVerified('Trezor: what a real device answers. That firmware 2.13.1 and later shows no warning for the account key, and that every firmware sends root_fingerprint, are read from the firmware source, not seen on a device. Nor that the wrong derivation path warning is gone. Nor the signing exchange after SignTx (the fake does not answer it), nor THP (the Safe 7): the fake speaks codec v1 and answers two message types.');

// Last: this connect never resolves, and its client must not be touched again.
console.log('Trezor — connect itself talks to the device');
{
  plugged.usb = new USBDevice();
  const c = new bhwi.Client(), dev = plugged.usb;
  const sent = await sentBy(dev, () => c.connect_trezor('bitcoin', noop, undefined, {
    app_name: 'longship', host_name: 'hw-wasm-check', credentials: [], on_credential: noop, on_pairing_code: async () => '', on_prompt: noop,
  }));
  // Codec v1 report: 3f 23 23, message type 0000 (Initialize), length 00000000.
  check('Trezor: connect sends Initialize to find the protocol', sent.length ? hex(sent[0].slice(0, 9)) : null, '3f2323000000000000');
}
notVerified('Trezor: a device that never answers Initialize leaves connect waiting; nothing after it is tried on that client. The page calls unlock after connect_trezor (hwConnect).');

if (failed) { console.log(`hw-wasm-check: ${failed} check(s) FAILED`); process.exit(1); }
console.log('hw-wasm-check: all checks passed (see the "not verified" lines for what a fake transport cannot show)');
process.exit(0);
