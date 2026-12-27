// Starting, stopping and keeping vaults (ticket 01 of the Docker version). How to add a check:
// the header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const net = require("node:net");
const os = require("node:os");

/** Whether something accepts a connection there. Refused and silent both mean no. */
const accepts = (host, port) => new Promise((resolve) => {
  const socket = net.connect({ host, port, timeout: 3000 });
  const done = (answer) => () => { socket.destroy(); resolve(answer); };
  socket.on("connect", done(true)).on("timeout", done(false)).on("error", done(false));
});

/** This computer's addresses other than its own loopback. */
const otherAddresses = () => Object.entries(os.networkInterfaces()).flatMap(([card, list]) =>
  list.filter((a) => !a.internal).map((a) => (a.scopeid ? `${a.address}%${card}` : a.address)));

const vaultNames = async (app) => (await app.api("GET", "vault/list")).body.vaults.map((v) => v.name);

module.exports = ({ check, torCheck }) => {
  check("the page answers on 127.0.0.1 and on no other address of this computer", async (t) => {
    const app = await t.start();
    assert.equal(await accepts("127.0.0.1", app.port), true);
    const others = otherAddresses();
    assert.notEqual(others.length, 0, "this computer has no other address, so the check would prove nothing");
    const open = await Promise.all(others.map((address) => accepts(address, app.port)));
    assert.deepEqual(others.filter((_, i) => open[i]), [], "the page answers on these addresses too");
    const published = Object.values((await app.inspect("tor")).NetworkSettings.Ports).filter(Boolean);
    assert.deepEqual(published, [], "Tor's port is published");
  });

  check("it starts as the Docker version, on the main network, reading and sending over Tor", async (t) => {
    const app = await t.start();
    assert.equal((await app.api("GET", "vault/status")).body.boot_network, "Bitcoin");
    await app.createVault("first");
    const { body } = await app.api("GET", "chain/status?probe=false");
    assert.equal(body.docker, true);
    assert.equal(body.startos, false);
    assert.equal(body.transport, "tor");
    assert.equal(body.broadcast.transport, "tor");
    assert.doesNotMatch(await app.log("longship"), /WARNING/);
  });

  check("both services run without root, and longship has a name for this computer", async (t) => {
    const app = await t.start();
    for (const service of ["longship", "tor"]) {
      assert.equal((await app.compose(["exec", "-T", service, "id", "-u"])).stdout.trim(), "1000", service);
    }
    const found = await app.compose(["exec", "-T", "longship", "getent", "hosts", "host.docker.internal"]);
    assert.notEqual(found.stdout.trim(), "");
  });

  check("a vault is still there after a restart, new containers and moving the file", async (t) => {
    const app = await t.start();
    await app.createVault("kept");
    const stillThere = async (after) => {
      assert.deepEqual(await vaultNames(app), ["kept"], after);
      await app.openVault("kept");
    };
    await app.restart();
    await stillThere("after a restart");
    const before = (await app.inspect("longship")).Id;
    await app.up(["--force-recreate"]);
    assert.notEqual((await app.inspect("longship")).Id, before, "the container was not replaced");
    await stillThere("after new containers");
    await app.compose(["down"]);
    app.moveFile();
    await app.up();
    await stillThere("after moving the file");
  });

  check("both services come back when they end by themselves, and stay down after a stop", async (t) => {
    const app = await t.start();
    for (const service of ["longship", "tor"]) {
      const { State: { StartedAt: before } } = await app.inspect(service);
      await app.compose(["exec", "-T", service, "sh", "-c", "kill -TERM 1"], { mayFail: true });
      await t.waitFor(`${service} running again`, async () => {
        const { State } = await app.inspect(service);
        return State.Running && State.StartedAt !== before;
      });
    }
    await app.answering();
    await app.compose(["stop"]);
    for (const service of ["longship", "tor"]) assert.equal((await app.inspect(service)).State.Running, false, service);
  });

  check("stop is clean and takes a few seconds", async (t) => {
    const app = await t.start();
    await app.createVault("open-while-stopping");
    const began = Date.now();
    await app.compose(["stop"]);
    const seconds = (Date.now() - began) / 1000;
    // Docker waits 10 s and then kills, which shows as exit status 137.
    for (const service of ["longship", "tor"]) assert.notEqual((await app.inspect(service)).State.ExitCode, 137, `${service} was killed`);
    assert.ok(seconds < 8, `stop took ${seconds} s`);
  });

  check("as on StartOS, a volume that starts as root's works once the package has set its owner", async (t) => {
    const [volume, port] = [await t.volume(), await t.freePort()];
    const asRoot = (...command) => t.docker(["run", "--rm", "--user", "root", "-v", `${volume}:/data:nocopy`, "--entrypoint", command[0], t.images.longship, ...command.slice(1)]);
    assert.equal((await asRoot("stat", "-c", "%U", "/data")).stdout.trim(), "root");
    await asRoot("chown", "-R", "longship:longship", "/data");
    const name = await t.container([
      "-p", `127.0.0.1:${port}:${port}`, "-v", `${volume}:/data:nocopy`, t.images.longship,
      "--startos", "--bind", "0.0.0.0", "--port", String(port), "--network", "bitcoin", "--vault-dir", "/data/vaults", "--token-file", "/data/.token",
    ]);
    await t.waitFor("longship as StartOS starts it", async () => (await fetch(`http://127.0.0.1:${port}/health`)).ok);
    const token = (await t.docker(["exec", name, "cat", "/data/.token"])).stdout.trim();
    const made = await fetch(`http://127.0.0.1:${port}/api/vault/create`, {
      method: "POST", headers: { "X-Longship-Token": token, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "box", password: "north-lantern-47-harbour-quilt", network: "signet" }),
    });
    assert.equal(made.status, 200, await made.text());
  });

  torCheck("Tor is reported as verified", async (t) => {
    const app = await t.start();
    await app.createVault("over-tor");
    let status;
    try {
      // The default read server is not a real one, so only the Tor proof counts here.
      await t.waitFor("a verified Tor route", async () => {
        status = (await app.api("GET", "chain/status?probe=true&send_probe=false")).body;
        return status.transport_verified;
      }, 120_000);
    } catch (e) {
      const connected = /Bootstrapped 100%/.test(await app.log("tor"));
      throw new Error(`${e.message}\nTor itself ${connected ? "connected to its network" : "did NOT connect to its network, so nothing is said about longship"}; longship says: ${JSON.stringify(status?.proof)}`);
    }
    assert.equal(status.transport_label, "tor (verified)");
  });
};
