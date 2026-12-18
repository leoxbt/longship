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
notVerified('Ledger: the answer (a real Ledger needs its Bitcoin app open); the fake never answers');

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
notVerified('Trezor: everything after connect. connect waits for the device to answer Initialize and the fake never does, so this script cannot get past it. The page calls unlock after connect_trezor (hwConnect).');

if (failed) { console.log(`hw-wasm-check: ${failed} check(s) FAILED`); process.exit(1); }
console.log('hw-wasm-check: all checks passed (see the "not verified" lines for what a fake transport cannot show)');
process.exit(0);
