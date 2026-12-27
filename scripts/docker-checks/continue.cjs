// A running plan and a restart (ticket 07 of the Docker version). How to add a check: the header
// of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { PretendSignet, TestWallet } = require("../fixtures/pretend-signet.cjs");

const NAME = "host.docker.internal";
// When the first send is due after Start: later than the restart, which takes a few seconds.
const DUE_SECS = 15;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** What the user does to turn on Automatic continue: remove the "# " in front of its line. */
function turnOn(text) {
  const line = /^( +)# (- --keep-sending-after-restart)$/gm;
  assert.equal((text.match(line) || []).length, 1, "the compose file has one commented line for Automatic continue");
  return text.replace(line, "$1$2");
}

/** Only to save time: longship looks for due sends every few seconds, not once a minute. */
const lookOften = (text) => text.replace(/^( +)- --docker$/m, "$&\n$1- --tick-secs\n$1- \"4\"");

/** The pretend test network, where this installation's containers can reach it. */
async function pretendSignet(app) {
  const bridge = (await app.compose(["exec", "-T", "longship", "getent", "ahostsv4", NAME])).stdout.split(/\s/)[0];
  try { return await new PretendSignet().listen(bridge); } catch (e) {
    if (e.code !== "EADDRNOTAVAIL") throw e;
    return new PretendSignet().listen("127.0.0.1"); // Docker Desktop passes the name on to it
  }
}

/** One call that has to succeed. */
async function ok(app, method, route, body) {
  const answer = await app.api(method, route, body);
  assert.equal(answer.status, 200, `${method} ${route}: ${JSON.stringify(answer.body)}`);
  return answer.body;
}

/** A vault whose plan is signed and started: the steps the page takes, on the pretend network. */
async function startPlan(app, chain, vault) {
  const [from, to] = [new TestWallet(7), new TestWallet(8)];
  chain.fund([[4_000_000, from.script(0)], [3_000_000, from.script(1)], [2_000_000, from.script(2)]]);
  await app.createVault(vault);
  await ok(app, "POST", "chain/node", { electrum_url: `tcp://${NAME}:${chain.port}`, local: true });
  for (const [role, wallet] of [["old", from], ["new", to]]) {
    await ok(app, "POST", `wallets/${role}/import`, { xpub: wallet.tpub, script_type: "wpkh", fingerprint: wallet.fingerprint, account: 0 });
  }
  await ok(app, "POST", "wallets/old/sync", {});
  assert.equal((await ok(app, "GET", "wallets/old/utxos")).length, 3);
  await ok(app, "POST", "plan/generate", { dial: 1 });
  await ok(app, "POST", "plan/review", {});
  await ok(app, "POST", "txs/build-all", {});
  for (const { id } of await ok(app, "GET", "txs")) {
    const { psbt } = await ok(app, "GET", `txs/${id}/psbt`);
    await ok(app, "POST", `txs/${id}/submit-signed`, { psbt: from.sign(psbt) });
  }
  await ok(app, "POST", "plan/start", {});
  // The first send is due in seconds, the others hours later.
  await ok(app, "POST", "plan/reschedule", { start_offset_secs: DUE_SECS, spacing_secs: 86400, window_secs: 3600 });
  const due = Date.now() + DUE_SECS * 1000;
  assert.equal(await isRunning(app), true);
  return due;
}

/** Whether the open vault's plan is started, not paused, and has sends waiting. */
async function isRunning(app) {
  const { plan, engine } = await ok(app, "GET", "setup/status");
  return plan.started_at > 0 && !engine.paused && engine.drivable > 0;
}

const status = (app) => ok(app, "GET", "vault/status");

/** The files beside the vaults. */
const files = async (app) => (await app.compose(["exec", "-T", "longship", "ls", "-A", "/data/vaults"])).stdout.trim().split("\n");

module.exports = ({ check }) => {
  check("without Automatic continue a running plan waits for the password after a restart", async (t) => {
    const app = await t.start({ edit: lookOften });
    const chain = await pretendSignet(app);
    try {
      const due = await startPlan(app, chain, "waits");
      assert.equal((await status(app)).keep_sending_after_restart, false);
      assert.deepEqual((await files(app)).filter((f) => /resume/.test(f)), [], "a key is saved");
      assert.equal(chain.sent.length, 0);

      await app.restart();
      const after = await status(app);
      assert.deepEqual([after.unlocked, after.screen_locked, after.migration], [false, false, "nothing"]);
      const asked = chain.requests;
      await sleep(due + 15_000 - Date.now());
      assert.deepEqual([chain.sent.length, chain.requests - asked], [0, 0], "longship sent, or asked the node, with no vault open");

      await app.openVault("waits");
      assert.equal(await isRunning(app), true);
      await t.waitFor("the first send, after the password", () => chain.sent.length > 0, 60_000);
    } finally { await chain.close(); }
  });

  check("with Automatic continue a running plan goes on behind the locked screen, and a backup holds no key", async (t) => {
    const app = await t.start({ edit: (text) => turnOn(lookOften(text)) });
    const chain = await pretendSignet(app);
    try {
      await startPlan(app, chain, "goes-on");
      assert.equal((await status(app)).keep_sending_after_restart, true);
      const saved = (await app.compose(["exec", "-T", "longship", "cat", "/data/vaults/goes-on.db.resume"])).stdout;
      const key = saved.match(/[0-9a-f]{64}/)[0];

      const backup = await app.api("GET", "vault/backup", undefined, { raw: true });
      assert.equal(backup.status, 200);
      const zip = path.join(app.folder, "backup.zip");
      fs.writeFileSync(zip, backup.body);
      assert.equal(execFileSync("unzip", ["-Z1", zip], { encoding: "utf8" }), "goes-on.db\ngoes-on.db.salt\n");
      assert.ok(!backup.body.includes(key) && !backup.body.includes(Buffer.from(key, "hex")), "the saved key is in the backup");
      assert.equal(chain.sent.length, 0, "the first send went out before the restart, so nothing is shown");

      await app.restart();
      const locked = async () => {
        const now = await status(app);
        assert.deepEqual([now.unlocked, now.screen_locked, now.migration], [false, true, "sending_background"]);
        app.session = now.generation; // even a request that names the open vault session is refused
        assert.equal((await app.api("GET", "txs")).status, 423, "the vault can be read without its password");
      };
      await locked();
      await t.waitFor("the first send, with no password given", () => chain.sent.length > 0, 60_000);
      await locked();

      await app.openVault("goes-on");
      assert.equal(await isRunning(app), true);
    } finally { await chain.close(); }
  });
};
