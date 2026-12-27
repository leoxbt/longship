// chain-audit.cjs — what the blocks themselves say about how coins left an old wallet
// (key-exposure 12). It asks bitcoind only (`getblock <hash> 3`, which carries each input's
// previous output) and never longship, so it can contradict what the app reports.
//
//   const audit = chainAudit({ cli, addresses, fundedFrom, planFrom, to, visibleFirst });
//
//   cli           the script's own bitcoin-cli helper: cli(wallet, ...args) → parsed answer
//   addresses     every address of the old wallet that ever held a coin
//   fundedFrom    first block of the run; the spends in [fundedFrom, planFrom) came before the
//                 plan and are what shows an address's public key
//   planFrom, to  the blocks of the plan
//   visibleFirst  whether the plan sends key-visible coins first
//
// Returns { visible: Set of addresses whose key showed before the plan,
//           sends:   [{ txid, height, addresses, outpoints }] the plan's spends, by block,
//           faults:  [{ kind, detail }] }; no fault means every rule held. The kinds:
//   combined        a transaction spends coins of two or more addresses
//   address-split   the coins of one address left in more than one transaction
//   order           a hidden-key coin is not in a later block than every key-visible one (the
//                   same block proves no order, so the script mines one between the two parts)
//   not-sent        an address has no spend in the plan's blocks (so nothing is proved for it)
//
// A fault must be seen before "no fault" means anything: `provesItCanFail` makes a bad history
// on the same chain and audits it.
'use strict';

function spendsIn(cli, from, to, addresses) {
  const mine = new Set(addresses), out = [];
  for (let height = from; height <= to; height++) {
    const block = cli(null, 'getblock', cli(null, 'getblockhash', height), 3);
    for (const tx of block.tx) {
      const inputs = tx.vin.filter(i => i.txid).map(i => {
        if (!i.prevout) throw new Error(`block ${height} has no previous outputs for ${tx.txid} (pruned undo data?)`);
        return { address: i.prevout.scriptPubKey.address || i.prevout.scriptPubKey.hex, outpoint: `${i.txid}:${i.vout}` };
      });
      if (!inputs.some(i => mine.has(i.address))) continue;
      out.push({ txid: tx.txid, height, addresses: [...new Set(inputs.map(i => i.address))], outpoints: inputs.map(i => i.outpoint) });
    }
  }
  return out;
}

const keysShownIn = (cli, from, to, addresses) =>
  new Set(spendsIn(cli, from, to, addresses).flatMap(s => s.addresses).filter(a => addresses.includes(a)));

function chainAudit({ cli, addresses, fundedFrom, planFrom, to, visibleFirst }) {
  const visible = keysShownIn(cli, fundedFrom, planFrom - 1, addresses);
  const sends = spendsIn(cli, planFrom, to, addresses);
  const faults = [], short = t => t.slice(0, 12);
  for (const s of sends) if (s.addresses.length > 1) faults.push({ kind: 'combined', detail: `${short(s.txid)} spends ${s.addresses.length} addresses` });
  for (const a of addresses) {
    const by = sends.filter(s => s.addresses.includes(a));
    if (!by.length) faults.push({ kind: 'not-sent', detail: a });
    if (by.length > 1) faults.push({ kind: 'address-split', detail: `${a} in ${by.map(s => short(s.txid)).join(', ')}` });
  }
  if (visibleFirst) {
    const isVisible = s => s.addresses.some(a => visible.has(a));
    const lastVisible = Math.max(...sends.filter(isVisible).map(s => s.height));
    for (const s of sends) if (!isVisible(s) && s.height <= lastVisible) faults.push({ kind: 'order', detail: `hidden-key ${short(s.txid)} in block ${s.height}, a key-visible one still in ${lastVisible}` });
  }
  return { visible, sends, faults };
}

// A bad history, made with Core alone in a wallet of its own: address A shows its key, then
//   block 1: hidden B leaves                   (order: A is still waiting)
//   block 2: C leaves together with one of the two coins of D   (combined)
//   block 3: A leaves; the other coin of D leaves               (address-split)
//   E stays                                    (not-sent)
// Returns the kinds found for it, sorted, once each; with `visibleFirst` off as well.
async function provesItCanFail({ cli, wallet, mine }) {
  cli(null, '-named', 'createwallet', `wallet_name=${wallet}`, 'descriptors=true');
  const [A, B, C, D, E] = [0, 1, 2, 3, 4].map(() => cli(wallet, 'getnewaddress', '', 'bech32'));
  const away = cli('miner', 'getnewaddress', '', 'bech32');
  const pay = addrs => cli('miner', 'sendmany', '', JSON.stringify(Object.fromEntries(addrs.map((a, i) => [a, (0.002 + i * 0.0001).toFixed(8)]))));
  const spend = coins => spendCoins(cli, wallet, coins, away);
  const coinsOn = a => cli(wallet, 'listunspent', 1, 9999999, JSON.stringify([a]));
  pay([A]);
  const fundedFrom = await mine(1);
  spend(coinsOn(A));
  await mine(1);
  pay([A, B, C, D, E]); await mine(1);
  pay([D]);
  const planFrom = (await mine(1)) + 1;
  const [d1, d2] = coinsOn(D);
  spend(coinsOn(B)); await mine(1);
  spend([...coinsOn(C), d1]); await mine(1);
  spend(coinsOn(A)); spend([d2]);
  const to = await mine(1);
  const kinds = visibleFirst => [...new Set(chainAudit({ cli, addresses: [A, B, C, D, E], fundedFrom, planFrom, to, visibleFirst }).faults.map(f => f.kind))].sort();
  return { on: kinds(true), off: kinds(false) };
}

// Spend whole coins of a Core wallet to one address, outside longship.
function spendCoins(cli, wallet, coins, to) {
  const total = coins.reduce((a, c) => a + Math.round(c.amount * 1e8), 0);
  const raw = cli(null, 'createrawtransaction', JSON.stringify(coins.map(c => ({ txid: c.txid, vout: c.vout }))), JSON.stringify([{ [to]: ((total - 1000) / 1e8).toFixed(8) }]));
  const signed = cli(wallet, 'signrawtransactionwithwallet', raw);
  if (!signed.complete) throw new Error(`${wallet} could not sign its own spend`);
  return cli(null, 'sendrawtransaction', signed.hex);
}

module.exports = { chainAudit, keysShownIn, provesItCanFail, spendCoins };
