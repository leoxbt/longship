// A Mempool on the user's own computer (ticket 04 of the Docker version). How to add a check: the
// header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const http = require("node:http");

const NAME = "host.docker.internal";
// Where detection looks for a Mempool.
const PORTS = [3006, 4080];

/** A server that knows a Mempool's tip height. Rejects when it cannot listen there. */
const fakeMempool = (address, port) => new Promise((resolve, reject) => {
  const server = http.createServer((req, res) => {
    res.setHeader("Connection", "close");
    if (req.url === "/api/blocks/tip/height") return res.end("890123");
    res.statusCode = 404;
    res.end();
  });
  server.once("error", reject);
  server.listen(port, address, () => resolve(server));
});
const close = (server) => new Promise((done) => server.close(done));

/** Listens on every address of `addresses`, on the first port that no other program uses there. */
async function onFreePort(addresses) {
  for (const port of PORTS) {
    const servers = [];
    try {
      for (const address of addresses) servers.push(await fakeMempool(address, port));
      return [port, servers];
    } catch (e) {
      await Promise.all(servers.map(close));
      if (e.code !== "EADDRINUSE") throw e;
    }
  }
  throw new Error(`other programs use the ports ${PORTS.join(" and ")}`);
}

module.exports = ({ check }) => {
  check("a Mempool on this computer is found, with one address to ask and one to open", async (t) => {
    const app = await t.start();
    // Docker Desktop passes the name on to the computer's own 127.0.0.1. A Docker that runs on
    // Linux itself gives the bridge's address. A Mempool that Docker publishes on all addresses
    // answers on both there, so the fake one does too; a browser opens the other.
    const bridge = (await app.compose(["exec", "-T", "longship", "getent", "ahostsv4", NAME])).stdout.split(/\s/)[0];
    let onLinux = true, found;
    try { found = await onFreePort([bridge, "127.0.0.1"]); } catch (e) {
      if (e.code !== "EADDRNOTAVAIL") throw e;
      [onLinux, found] = [false, await onFreePort(["127.0.0.1"])];
    }
    const [port, servers] = found;
    const mempool = async () => {
      const { body } = await app.api("POST", "chain/detect", { host_hint: "127.0.0.1" });
      const at = (address) => body.tried.find((x) => x.address === address);
      assert.ok(PORTS.every((p) => at(`${NAME}:${p}`)), JSON.stringify(body.tried));
      return { answered: at(`${NAME}:${port}`).answered, candidate: body.candidates.find((c) => c.url === `http://${NAME}:${port}`) };
    };
    try {
      await app.createVault("with-a-mempool");
      const { answered, candidate } = await mempool();
      assert.equal(answered, true);
      assert.deepEqual([candidate.label, candidate.note, candidate.link_url], ["Mempool on this computer", "block 890,123", `http://localhost:${port}`]);
      // The link opens where the browser is: on this computer, not in the container.
      assert.equal(await (await fetch(`${candidate.link_url}/api/blocks/tip/height`)).text(), "890123");

      const links = await app.api("POST", "settings/explorer", { explorer_base: candidate.link_url });
      assert.deepEqual([links.status, links.body.explorer_base], [200, `http://localhost:${port}/`]);
      const asLink = await app.api("POST", "settings/explorer", { explorer_base: candidate.url });
      assert.equal(asLink.status, 400, "the address longship asks is refused for links");
      const dollars = await app.api("POST", "settings/price", { mode: "fetch", source: candidate.url });
      assert.deepEqual([dollars.status, dollars.body.source], [200, `http://${NAME}:${port}/`]);
      const loopback = await app.api("POST", "settings/price", { mode: "fetch", source: candidate.link_url });
      assert.equal(loopback.status, 400);
      assert.match(loopback.body.error, new RegExp(`type http://${NAME}:${port}/$`));
    } finally { await Promise.all(servers.map(close)); }

    // What the guide says of Linux: a Mempool on 127.0.0.1 only is out of longship's reach.
    if (!onLinux) return;
    const own = await fakeMempool("127.0.0.1", port);
    try { assert.equal((await mempool()).answered, false); } finally { await close(own); }
  });
};
