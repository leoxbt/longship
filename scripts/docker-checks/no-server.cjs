// A new vault has no read server (ticket 15 of the Docker version). How to add a check: the
// header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");

module.exports = ({ check }) => {
  check("a new vault has no server until one is saved, and refuses to read before that", async (t) => {
    const app = await t.start();
    await app.createVault("no-server");
    // What the page asks when it tests the connection.
    const tested = (await app.api("GET", "chain/status?test=first")).body;
    assert.deepEqual([tested.docker, tested.server_chosen, tested.electrum_url, tested.electrum], [true, false, null, null]);
    const fee = (await app.api("GET", "chain/fee")).body;
    assert.equal(fee.error, "No server chosen yet. Choose the server to read from under Connection, then try again.");

    const url = "tcp://host.docker.internal:50001";
    const saved = await app.api("POST", "chain/node", { electrum_url: url, local: true });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const after = (await app.api("GET", "chain/status?probe=false")).body;
    assert.deepEqual([after.server_chosen, after.electrum_url], [true, url]);
  });
};
