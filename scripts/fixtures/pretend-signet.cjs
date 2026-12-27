// A test network of our own for the outside checks of the Docker version: one Electrum server on
// this computer with a few blocks, and an old and a new wallet whose keys can sign. It lets a
// check run a real plan (import, scan, plan, sign, Start) with no live chain and no npm packages.
// longship cannot tell it from signet by what it checks: the blocks begin at signet's own first
// block, link, and meet the (easy) work target they state.
//
// Test keys only: they come from fixed seeds that anyone can read here.
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const net = require('node:net');

const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const hash256 = (b) => sha256(sha256(b));
const hash160 = (b) => crypto.createHash('ripemd160').update(sha256(b)).digest();
const reversed = (b) => Buffer.from(b).reverse();
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const varint = (n) => { assert.ok(n < 0xfd); return Buffer.from([n]); };
const prefixed = (b) => Buffer.concat([varint(b.length), b]);

// ---------- keys (BIP32, secp256k1) ----------
const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HARD = 0x80000000;
const bytes32 = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
const toInt = (b) => BigInt(`0x${b.toString('hex')}`);
function publicKey(secret, format = 'compressed') {
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(secret);
  return ecdh.getPublicKey(null, format);
}
const hmac = (key, data) => crypto.createHmac('sha512', key).update(data).digest();
function child(node, index) {
  const i = Buffer.alloc(4);
  i.writeUInt32BE(index);
  const data = index >= HARD ? Buffer.concat([Buffer.from([0]), node.secret, i]) : Buffer.concat([publicKey(node.secret), i]);
  const out = hmac(node.chain, data);
  return {
    secret: bytes32((toInt(out.subarray(0, 32)) + toInt(node.secret)) % ORDER), chain: out.subarray(32),
    depth: node.depth + 1, index: i, parent: hash160(publicKey(node.secret)).subarray(0, 4),
  };
}
function base58check(payload) {
  const letters = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = toInt(Buffer.concat([payload, hash256(payload).subarray(0, 4)])), text = '';
  for (; n > 0n; n /= 58n) text = letters[Number(n % 58n)] + text;
  return text; // no leading zero bytes in a tpub
}

/** A native segwit test wallet (m/84'/1'/0'): its account key, its addresses' scripts, its signatures. */
class TestWallet {
  constructor(seedByte) {
    const root = hmac('Bitcoin seed', Buffer.alloc(32, seedByte));
    this.master = { secret: root.subarray(0, 32), chain: root.subarray(32), depth: 0 };
    this.fingerprint = hash160(publicKey(this.master.secret)).subarray(0, 4).toString('hex');
    const account = this.derive([84 + HARD, 1 + HARD, HARD]);
    this.tpub = base58check(Buffer.concat([
      Buffer.from('043587cf', 'hex'), Buffer.from([account.depth]), account.parent, account.index, account.chain, publicKey(account.secret),
    ]));
  }

  derive(path) { return path.reduce(child, this.master); }

  /** The script of receive address `index`. */
  script(index) {
    const key = this.derive([84 + HARD, 1 + HARD, HARD, 0, index]);
    return Buffer.concat([Buffer.from([0x00, 0x14]), hash160(publicKey(key.secret))]);
  }

  /** The PSBT (base64) with this wallet's signature on every input, as a hardware wallet gives it. */
  sign(base64) {
    const psbt = readPsbt(Buffer.from(base64, 'base64'));
    const tx = readTx(psbt.unsigned);
    psbt.inputs.forEach((map, i) => {
      const spent = map.find(([k]) => k[0] === 0x01)[1];
      const [origin, path] = map.find(([k]) => k[0] === 0x06);
      const key = origin.subarray(1);
      const steps = Array.from({ length: path.length / 4 - 1 }, (_, n) => path.readUInt32LE(4 + 4 * n));
      const { secret } = this.derive(steps);
      assert.ok(publicKey(secret).equals(key), 'the PSBT asks for a key this wallet does not have');
      map.push([Buffer.concat([Buffer.from([0x02]), key]), Buffer.concat([signDigest(secret, segwitMessage(tx, i, key, spent.subarray(0, 8))), Buffer.from([0x01])])]);
    });
    return writePsbt(psbt).toString('base64');
  }
}

/** ECDSA over hash256(message), low S. */
function signDigest(secret, message) {
  const point = publicKey(secret, 'uncompressed');
  const part = (b) => b.toString('base64url');
  const key = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'secp256k1', d: part(secret), x: part(point.subarray(1, 33)), y: part(point.subarray(33)) } });
  const raw = crypto.sign('sha256', sha256(message), { key, dsaEncoding: 'ieee-p1363' });
  const r = toInt(raw.subarray(0, 32));
  let s = toInt(raw.subarray(32));
  if (s > ORDER / 2n) s = ORDER - s;
  const integer = (n) => {
    let b = Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
    while (b[0] === 0 && b[1] < 0x80) b = b.subarray(1);
    if (b[0] >= 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return Buffer.concat([Buffer.from([0x02]), prefixed(b)]);
  };
  return Buffer.concat([Buffer.from([0x30]), prefixed(Buffer.concat([integer(r), integer(s)]))]);
}

/** What a signature on native segwit input `i` covers (BIP143, SIGHASH_ALL). */
function segwitMessage(tx, i, key, amount) {
  const input = tx.inputs[i];
  return Buffer.concat([
    tx.version, hash256(Buffer.concat(tx.inputs.map((x) => x.outpoint))), hash256(Buffer.concat(tx.inputs.map((x) => x.sequence))),
    input.outpoint, Buffer.from('1976a914', 'hex'), hash160(key), Buffer.from('88ac', 'hex'), amount, input.sequence,
    hash256(Buffer.concat(tx.outputs.map((x) => x.raw))), tx.lockTime, u32(1),
  ]);
}

// ---------- transactions and PSBTs ----------
class Reader {
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  take(n) { assert.ok(this.at + n <= this.bytes.length, 'the data ends too early'); this.at += n; return this.bytes.subarray(this.at - n, this.at); }
  varint() {
    const first = this.take(1)[0];
    return first < 0xfd ? first : first === 0xfd ? this.take(2).readUInt16LE() : this.take(4).readUInt32LE();
  }
  prefixed() { return this.take(this.varint()); }
}

/** A transaction's parts; `txid` leaves the witnesses out. */
function readTx(bytes) {
  const r = new Reader(bytes);
  const version = r.take(4);
  const segwit = r.bytes[r.at] === 0 && r.bytes[r.at + 1] === 1;
  if (segwit) r.take(2);
  const body = r.at;
  const inputs = Array.from({ length: r.varint() }, () => ({ outpoint: r.take(36), script: r.prefixed(), sequence: r.take(4) }));
  const outputs = Array.from({ length: r.varint() }, () => { const from = r.at; r.take(8); const script = r.prefixed(); return { script, raw: r.bytes.subarray(from, r.at) }; });
  const core = r.bytes.subarray(body, r.at);
  if (segwit) for (const _ of inputs) for (let n = r.varint(); n > 0; n--) r.prefixed();
  const lockTime = r.take(4);
  return { version, inputs, outputs, lockTime, txid: reversed(hash256(Buffer.concat([version, core, lockTime]))).toString('hex') };
}
function writeTx(inputs, outputs) {
  return Buffer.concat([
    u32(2), varint(inputs.length), ...inputs.map(({ outpoint, script = Buffer.alloc(0) }) => Buffer.concat([outpoint, prefixed(script), u32(0xffffffff)])),
    varint(outputs.length), ...outputs.map(([sats, script]) => Buffer.concat([u64(sats), prefixed(script)])), u32(0),
  ]);
}

function readPsbt(bytes) {
  const r = new Reader(bytes);
  assert.equal(r.take(5).toString('hex'), '70736274ff');
  const map = () => { const pairs = []; for (let key; (key = r.prefixed()).length;) pairs.push([key, r.prefixed()]); return pairs; };
  const global = map();
  const unsigned = global.find(([k]) => k[0] === 0x00)[1];
  const tx = readTx(unsigned);
  return { global, unsigned, inputs: tx.inputs.map(map), outputs: tx.outputs.map(map) };
}
function writePsbt({ global, inputs, outputs }) {
  const long = (b) => (b.length < 0xfd ? prefixed(b) : Buffer.concat([Buffer.from([0xfd, b.length & 0xff, b.length >> 8]), b]));
  const map = (pairs) => Buffer.concat([...pairs.flatMap(([k, v]) => [long(k), long(v)]), Buffer.from([0])]);
  return Buffer.concat([Buffer.from('70736274ff', 'hex'), ...[global, ...inputs, ...outputs].map(map)]);
}

// ---------- the chain and its Electrum server ----------
const SIGNET_GENESIS = Buffer.from(
  `01000000${'00'.repeat(32)}3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a008f4d5fae77031e8ad22203`, 'hex');
const EASIEST = Buffer.from('ffff7f20', 'hex');

class PretendSignet {
  constructor() { this.headers = [SIGNET_GENESIS]; this.blocks = [[]]; this.txs = new Map(); this.sent = []; this.requests = 0; this.sockets = new Set(); }

  add(raw) { const tx = { ...readTx(raw), raw }; this.txs.set(tx.txid, tx); return tx.txid; }

  /** One block with this one transaction, whose id is then the block's merkle root. */
  mine(txid) {
    const head = Buffer.concat([u32(2), hash256(this.headers.at(-1)), reversed(Buffer.from(txid, 'hex')), u32(Math.floor(Date.now() / 1000)), EASIEST]);
    let header;
    for (let nonce = 0; ; nonce++) {
      header = Buffer.concat([head, u32(nonce)]);
      if (hash256(header)[31] < 0x7f) break;
    }
    this.headers.push(header);
    this.blocks.push([txid]);
  }

  /** Gives `script`s one coin each, confirmed: [[sats, script], …]. */
  fund(outputs) {
    const total = outputs.reduce((sum, [sats]) => sum + sats, 0);
    const none = Buffer.concat([Buffer.alloc(32), Buffer.alloc(4, 0xff)]);
    // A coin from a coinbase may not move for 100 blocks, so the wallet gets a payment from one.
    const mined = this.add(writeTx([{ outpoint: none, script: Buffer.from('0101', 'hex') }], [[total, Buffer.from('51', 'hex')]]));
    this.mine(mined);
    this.mine(this.add(writeTx([{ outpoint: Buffer.concat([reversed(Buffer.from(mined, 'hex')), u32(0)]) }], outputs)));
  }

  heightOf(txid) { return Math.max(0, this.blocks.findIndex((b) => b.includes(txid))); }

  /** Every transaction that pays the script or spends from it; height 0 is not in a block yet. */
  history(scripthash) {
    const is = (out) => out && reversed(sha256(out.script)).toString('hex') === scripthash;
    const spent = (input) => this.txs.get(reversed(input.outpoint.subarray(0, 32)).toString('hex'))?.outputs[input.outpoint.readUInt32LE(32)];
    return [...this.txs.values()].filter((tx) => tx.outputs.some(is) || tx.inputs.some((i) => is(spent(i))))
      .map((tx) => ({ tx_hash: tx.txid, height: this.heightOf(tx.txid) }));
  }

  answer(method, params) {
    const tip = this.headers.length - 1;
    switch (method) {
      case 'server.version': return ['pretend-signet 1.0', '1.4'];
      case 'server.ping': return null;
      case 'server.features': return { genesis_hash: '00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6', hash_function: 'sha256', protocol_min: '1.4', protocol_max: '1.4', server_version: 'pretend-signet 1.0', hosts: {}, pruning: null };
      case 'blockchain.headers.subscribe': return { height: tip, hex: this.headers[tip].toString('hex') };
      case 'blockchain.block.header': if (this.headers[params[0]]) return this.headers[params[0]].toString('hex'); break;
      case 'blockchain.block.headers': {
        const some = this.headers.slice(params[0], params[0] + params[1]);
        return { count: some.length, hex: Buffer.concat(some).toString('hex'), max: 2016 };
      }
      case 'blockchain.scripthash.get_history': return this.history(params[0]);
      case 'blockchain.scripthash.get_balance': return { confirmed: 0, unconfirmed: 0 };
      case 'blockchain.transaction.get': if (this.txs.has(params[0])) return this.txs.get(params[0]).raw.toString('hex'); break;
      case 'blockchain.transaction.get_merkle': if (this.blocks[params[1]]?.includes(params[0])) return { block_height: params[1], merkle: [], pos: 0 }; break;
      case 'blockchain.transaction.broadcast': { const txid = this.add(Buffer.from(params[0], 'hex')); this.sent.push(txid); return txid; }
      case 'blockchain.estimatefee': return 0.00003;
      case 'blockchain.relayfee': return 0.00001;
    }
    throw new Error(`no answer to ${method}`);
  }

  /** Answers Electrum clients on `address`, on a free port. */
  listen(address) {
    this.server = net.createServer((socket) => {
      this.sockets.add(socket);
      socket.on('close', () => this.sockets.delete(socket)).on('error', () => {});
      let text = '';
      socket.on('data', (data) => {
        text += data;
        const lines = text.split('\n');
        text = lines.pop();
        for (const line of lines.filter(Boolean)) {
          const asked = JSON.parse(line);
          const replies = [asked].flat().map(({ id, method, params = [] }) => {
            this.requests += 1;
            try { return { jsonrpc: '2.0', id, result: this.answer(method, params) }; } catch (e) { return { jsonrpc: '2.0', id, error: { code: 1, message: e.message } }; }
          });
          socket.write(`${JSON.stringify(Array.isArray(asked) ? replies : replies[0])}\n`);
        }
      });
    });
    return new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, address, () => { this.port = this.server.address().port; resolve(this); });
    });
  }

  close() { for (const s of this.sockets) s.destroy(); return new Promise((done) => this.server.close(done)); }
}

module.exports = { PretendSignet, TestWallet };
