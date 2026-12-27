// The private link (ticket 02 of the Docker version). How to add a check: the header of
// scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const COMPOSE_FILE = path.join(__dirname, "..", "..", "docker", "compose.yaml");

/** The documented command. Gives what it printed. */
const printLink = async (app) => (await app.compose(["exec", "-T", "longship", "longship", "link"])).stdout;

/** What the page's API answers to whoever opens `link`: its token is the part after #token=. */
async function open(link) {
  const { origin, hash } = new URL(link);
  const token = new URLSearchParams(hash.slice(1)).get("token");
  return (await fetch(`${origin}/api/vault/list`, { headers: { "X-Longship-Token": token } })).status;
}

const linkOn = (port) => new RegExp(`^http://127\\.0\\.0\\.1:${port}/#token=[0-9a-f]{32}\\n$`);
const tokenIn = (link) => link.trim().split("#token=")[1];

module.exports = ({ check }) => {
  check("the printed link opens the page, and a restart replaces it", async (t) => {
    const app = await t.start();
    const first = await printLink(app);
    assert.match(first, linkOn(app.port));
    assert.equal(await open(first), 200);

    await app.restart();
    assert.equal(await open(first), 401, "the old link still works after a restart");
    const second = await printLink(app);
    assert.notEqual(second, first);
    assert.equal(await open(second), 200);

    const log = await app.log("longship");
    assert.match(log, /docker compose exec longship longship link/);
    assert.doesNotMatch(log, /http:\/\/0\.0\.0\.0/);
    for (const link of [first, second]) assert.ok(!log.includes(tokenIn(link)), "a token is in the log");
  });

  check("the printed link has the file's own port, and another one after the user changes it", async (t) => {
    // 8734 may be in use on this computer. So the port line stays as it is in the file, only the
    // published side is moved, and the link is opened there.
    const portLine = fs.readFileSync(COMPOSE_FILE, "utf8").match(/^x-port: .*$/m)[0];
    const app = await t.start({
      edit: (text) => {
        const [, port] = text.match(/^x-port: &port (.*)$/m);
        return text.replace(/^x-port: .*$/m, portLine).replace("published: *port", `published: ${port}`);
      },
    });
    const byDefault = await printLink(app);
    assert.match(byDefault, linkOn(8734));
    assert.equal(await open(byDefault.replace(":8734/", `:${app.port}/`)), 200);

    // What the user does: another number in that line, and `up` again.
    app.port = await t.freePort();
    app.url = `http://127.0.0.1:${app.port}`;
    app.writeFile();
    await app.up();
    const changed = await printLink(app);
    assert.match(changed, linkOn(app.port));
    assert.equal(await open(changed), 200);
  });

  check("without a running server the link command says so and fails", async (t) => {
    const app = await t.start();
    // The same image and settings in a container of its own: the token file is there, no server is.
    const alone = await app.compose(["run", "--rm", "--no-deps", "-T", "longship", "link"], { mayFail: true });
    assert.equal(alone.code, 1);
    assert.equal(alone.stdout, "");
    assert.match(alone.stderr, new RegExp(`no link: longship does not answer on port ${app.port} `));

    await app.compose(["exec", "-T", "longship", "rm", "/data/.token"]);
    const noFile = await app.compose(["exec", "-T", "longship", "longship", "link"], { mayFail: true });
    assert.equal(noFile.code, 1);
    assert.equal(noFile.stdout, "");
    assert.match(noFile.stderr, /no link: there is no token file at \/data\/\.token\. Is longship running\?/);
  });
};
