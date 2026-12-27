// A node on the user's own computer (ticket 03 of the Docker version). How to add a check: the
// header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const net = require("node:net");

const NAME = "host.docker.internal";
// Where detection looks for each test network's node.
const PORTS = { signet: 60601, testnet: 50001 };

/** A server that answers an Electrum client's greeting. Rejects when it cannot listen there. */
const fakeNode = (address, port) => new Promise((resolve, reject) => {
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.once("data", () => socket.end('{"jsonrpc":"2.0","id":1,"result":["fake-node 1.0","1.4"]}\n'));
  });
  server.once("error", reject);
  server.listen(port, address, () => resolve(server));
});
const close = (server) => new Promise((done) => server.close(done));

/** The nodes of a report's list; what it says of a Mempool is mempool.cjs's. */
const nodes = (list) => list.filter((x) => x.kind === "electrum");

/** Listens on the first of the ports that no other program uses: [network, port, server]. */
async function onFreePort(address) {
  for (const [network, port] of Object.entries(PORTS)) {
    try { return [network, port, await fakeNode(address, port)]; } catch (e) { if (e.code !== "EADDRINUSE") throw e; }
  }
  throw new Error(`other programs use the ports ${Object.values(PORTS).join(" and ")} of ${address}`);
}

module.exports = ({ check }) => {
  check("a node on this computer is found, saved by its Docker name, and 127.0.0.1 is refused", async (t) => {
    const app = await t.start();
    // Docker Desktop passes the name on to the computer's own 127.0.0.1. A Docker that runs on
    // Linux itself gives the bridge's address, which is one of the computer's own.
    const bridge = (await app.compose(["exec", "-T", "longship", "getent", "ahostsv4", NAME])).stdout.split(/\s/)[0];
    let [address, found] = [bridge, null];
    try { found = await onFreePort(bridge); } catch (e) {
      if (e.code !== "EADDRNOTAVAIL") throw e;
      [address, found] = ["127.0.0.1", await onFreePort("127.0.0.1")];
    }
    const [network, port, node] = found;
    const url = `tcp://${NAME}:${port}`;
    try {
      await app.createVault("with-a-node", { network });
      const { body: report } = await app.api("POST", "chain/detect", { host_hint: "127.0.0.1" });
      assert.deepEqual(nodes(report.tried).map((x) => [x.address, x.answered]), [[`${NAME}:${port}`, true]]);
      assert.deepEqual(nodes(report.candidates).map((c) => [c.url, c.note, c.label]), [[url, "fake-node 1.0", "This computer"]]);

      const saved = await app.api("POST", "chain/node", { electrum_url: url, local: true });
      assert.equal(saved.status, 200, JSON.stringify(saved.body));
      const status = (await app.api("GET", "chain/status?probe=false")).body;
      assert.deepEqual([status.electrum_url, status.transport], [url, "local node"]);

      const refused = await app.api("POST", "chain/node", { electrum_url: `tcp://127.0.0.1:${port}`, local: true });
      assert.equal(refused.status, 400);
      assert.match(refused.body.error, new RegExp(`type ${url}$`));
    } finally { await close(node); }

    // What the guide says of Linux: a node that listens on 127.0.0.1 only is out of reach.
    if (address !== bridge) return;
    const own = await fakeNode("127.0.0.1", port);
    try {
      const { body: report } = await app.api("POST", "chain/detect", {});
      assert.deepEqual(nodes(report.tried).map((x) => [x.address, x.answered]), [[`${NAME}:${port}`, false]]);
    } finally { await close(own); }
  });
};
