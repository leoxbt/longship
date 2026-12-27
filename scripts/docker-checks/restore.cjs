// Downloading a backup and putting it back (ticket 06 of the Docker version). How to add a check:
// the header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

/** The documented command, typed beside the compose file. Gives { code, stdout, stderr }. */
const restore = (app, file) => app.compose(
  ["run", "--rm", "--no-deps", "-v", `./${file}:/backup.zip:ro`, "longship", "restore", "/backup.zip"],
  { mayFail: true });

const vaultNames = async (app) => (await app.api("GET", "vault/list")).body.vaults.map((v) => v.name);

/** A backup of a new vault, as the page downloads it. */
async function backupOf(app, name) {
  await app.createVault(name);
  const { status, body } = await app.api("GET", "vault/backup", undefined, { raw: true });
  assert.equal(status, 200);
  return body;
}

module.exports = ({ check }) => {
  check("a downloaded backup is restored into an empty installation, and never over a vault", async (t) => {
    const old = await t.start();
    const backup = await backupOf(old, "My savings");

    // An ordinary unzip program takes it too, and finds the two files only.
    const zip = path.join(old.folder, "backup.zip");
    fs.writeFileSync(zip, backup);
    execFileSync("unzip", ["-tq", zip]);
    assert.equal(execFileSync("unzip", ["-Z1", zip], { encoding: "utf8" }), "My savings.db\nMy savings.db.salt\n");

    // A new computer: nothing has run here yet.
    const app = await t.start({ up: false });
    fs.writeFileSync(path.join(app.folder, "backup.zip"), backup);
    const first = await restore(app, "backup.zip");
    assert.equal(first.code, 0, first.stderr);
    assert.match(first.stdout, /^Restored the vault "My savings"\. Open it in the page with its password\.$/m);
    await app.up();
    assert.deepEqual(await vaultNames(app), ["My savings"]);
    await app.openVault("My savings");

    // Now longship runs, with the vault open.
    const second = await restore(app, "backup.zip");
    assert.equal(second.code, 1);
    assert.match(second.stderr, /Nothing was restored\. A vault named "My savings" is already here, and a restore never replaces a vault\./);
    assert.deepEqual(await vaultNames(app), ["My savings"]);
    assert.equal((await app.api("GET", "wallets")).status, 200, "the open vault no longer answers");
  });

  check("a restore while longship runs shows the vault at once; a wrong path is explained", async (t) => {
    const app = await t.start();
    const backup = await backupOf(app, "one");
    const other = await t.start();
    await other.createVault("two");
    fs.writeFileSync(path.join(other.folder, "backup.zip"), backup);
    const done = await restore(other, "backup.zip");
    assert.equal(done.code, 0, done.stderr);
    assert.deepEqual(await vaultNames(other), ["one", "two"]);
    assert.equal((await other.api("POST", "vault/lock")).status, 200);
    await other.openVault("one");

    const wrong = await restore(other, "not-there.zip");
    assert.notEqual(wrong.code, 0);
    assert.match(wrong.stderr, /Nothing was restored\. \/backup\.zip is a folder, not a file\. Docker makes an empty folder/);
    assert.deepEqual(await vaultNames(other), ["one", "two"]);
  });
};
