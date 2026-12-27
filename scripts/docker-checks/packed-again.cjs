// Restoring a backup that was unpacked and packed again, as Safari and Finder leave it (ticket 12
// of the Docker version). How to add a check: the header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

module.exports = ({ check }) => {
  check("a backup that was unpacked and packed again is restored", async (t) => {
    const old = await t.start();
    await old.createVault("My savings");
    const { status, body } = await old.api("GET", "vault/backup", undefined, { raw: true });
    assert.equal(status, 200);
    const run = (program, ...args) => execFileSync(program, args, { cwd: old.folder, encoding: "utf8" });
    fs.writeFileSync(path.join(old.folder, "backup.zip"), body);
    run("unzip", "-q", "backup.zip", "-d", "box");
    if (process.platform === "darwin") {
      // What a browser puts on a download, then what Finder's Compress runs.
      run("xattr", "-w", "com.example.from", "somewhere", "box/My savings.db");
      run("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", "box", "again.zip");
      assert.match(run("unzip", "-Z1", "again.zip"), /^__MACOSX\/box\/\._My savings\.db$/m);
    } else {
      run("zip", "-qr", "again.zip", "box");
    }

    // A new computer: nothing has run here yet.
    const app = await t.start({ up: false });
    fs.copyFileSync(path.join(old.folder, "again.zip"), path.join(app.folder, "again.zip"));
    const done = await app.compose(
      ["run", "--rm", "--no-deps", "-v", "./again.zip:/backup.zip:ro", "longship", "restore", "/backup.zip"],
      { mayFail: true });
    assert.equal(done.code, 0, done.stderr);
    assert.match(done.stdout, /^Restored the vault "My savings"\. Open it in the page with its password\.$/m);
    await app.up();
    assert.deepEqual((await app.api("GET", "vault/list")).body.vaults.map((v) => v.name), ["My savings"]);
    await app.openVault("My savings");
  });
};
