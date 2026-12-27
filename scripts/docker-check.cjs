#!/usr/bin/env node
// docker-check.cjs — proves the Docker version from the outside: it builds both images, starts
// docker/compose.yaml the way a user does, and looks only at what a user can reach (the page's
// address, the documented commands). It needs Docker with Compose and Node, no npm packages.
//
//   node scripts/docker-check.cjs               every check
//   node scripts/docker-check.cjs --no-tor      only the checks that need no Tor network
//   node scripts/docker-check.cjs --only-tor    only the checks that need the real Tor network
//   node scripts/docker-check.cjs --only TEXT   only the checks with TEXT in their name
//   node scripts/docker-check.cjs --jobs N      how many checks run side by side (default 4)
//   node scripts/docker-check.cjs --images LONGSHIP TOR
//                                               check these two images, which exist already:
//                                               nothing is built, and they are not removed
//
// Exit status: 0 all passed · 1 a check of longship failed · 2 could not run (usage, no Docker,
// a failed build) · 3 only checks that need the real Tor network failed, which can also be an
// outage of Tor or of check.torproject.org.
//
// ADDING A CHECK. Put it in a file in scripts/docker-checks/ (every .cjs there is loaded):
//
//   module.exports = ({ check, torCheck }) => {
//     check("what the user sees", async (t) => {
//       const app = await t.start();                     // an installation of its own, answering
//       await app.createVault("first");                  // a signet vault, open
//       const { status, body } = await app.api("GET", "wallets");
//       assert.equal(status, 200);
//     });
//   };
//
// Use `torCheck` when the check cannot pass without the real Tor network. Each check has its own
// project, port, volumes and folder, so checks run side by side and never see each other;
// everything is removed when the check ends. `Installation` and `Check` below list what `app`
// and `t` offer. Compose files, volumes and containers made in another way are not cleaned up:
// use `t.folder()`, `t.volume()` and `t.container()`.
//
// LONGSHIP_DOCKER_CHECK_ID (default: the process id) is part of every name the script gives.
"use strict";
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const COMPOSE_FILE = path.join(ROOT, "docker", "compose.yaml");
const CHECKS_DIR = path.join(__dirname, "docker-checks");
const ID = (process.env.LONGSHIP_DOCKER_CHECK_ID || String(process.pid)).toLowerCase();
const IMAGES = { longship: `longship-check:${ID}`, tor: `longship-tor-check:${ID}` };
const PASSWORD = "north-lantern-47-harbour-quilt";

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

// Set by Ctrl-C or a TERM: commands in progress end, no new ones start, and what is left to do
// is the cleaning up (`cleanup: true`), on the same path as after a normal run.
let interrupted = false;
const running = new Set();
function interrupt(signal) {
  if (!interrupted) console.error(`\n${signal}: removing what was made`);
  interrupted = true;
  for (const child of running) child.kill("SIGTERM");
}

/** Runs a program. Resolves to { code, stdout, stderr }; a failure throws unless `mayFail`. */
function run(program, args, { cwd = ROOT, input, timeoutMs = 120_000, mayFail = false, cleanup = false } = {}) {
  return new Promise((resolve, reject) => {
    if (interrupted && !cleanup) return reject(new Error("interrupted"));
    // The caller's own Compose settings must not reach the file under test.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("COMPOSE_")));
    // A group of its own when cleaning up, so that Ctrl-C in the terminal does not end it.
    const child = spawn(program, args, { cwd, env, detached: cleanup, stdio: ["pipe", "pipe", "pipe"] });
    if (!cleanup) running.add(child);
    let stdout = "", stderr = "", timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.stdin.on("error", () => {}); // a program that exits without reading its input
    child.stdin.end(input);
    child.on("error", (e) => { clearTimeout(timer); running.delete(child); reject(e); });
    child.on("close", (code) => {
      clearTimeout(timer);
      running.delete(child);
      if (!timedOut && (code === 0 || mayFail)) return resolve({ code, stdout, stderr });
      const why = timedOut ? `took longer than ${timeoutMs / 1000} s` : `exit status ${code}`;
      reject(new Error(`${program} ${args.join(" ")}: ${why}\n${(stderr || stdout).trim().split("\n").slice(-15).join("\n")}`));
    });
  });
}

const docker = (args, options) => run("docker", args, options);

/** Asks until `ask` gives something truthy; its last error is the reason when time runs out. */
async function waitFor(what, ask, timeoutMs = 60_000) {
  const end = Date.now() + timeoutMs;
  let last = "";
  for (;;) {
    try {
      const got = await ask();
      if (got) return got;
      last = "";
    } catch (e) { last = `: ${e.cause?.message || e.message}`; }
    if (interrupted) throw new Error("interrupted");
    if (Date.now() > end) throw new Error(`${what}: not within ${timeoutMs / 1000} s${last}`);
    await sleep(250);
  }
}

/** A port no program listens on right now. */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}

/** Replaces the one line of the compose file that matches; none or several is an error. */
function replaceLine(text, pattern, line) {
  const found = text.match(new RegExp(pattern.source, "gm")) || [];
  if (found.length !== 1) throw new Error(`docker/compose.yaml: ${found.length} lines match ${pattern}, expected 1`);
  return text.replace(new RegExp(pattern.source, "m"), line);
}

/** One installation of the Docker version: the real compose file in a folder of its own. Only
 *  the project name, the port (the line the user changes) and the image names differ. */
class Installation {
  constructor(name, port, folder) {
    Object.assign(this, { name, port, folder, home: folder, url: `http://127.0.0.1:${port}`, token: null, session: null });
  }

  /** `docker compose <args>` in the installation's folder, as the user types it. */
  compose(args, options) { return docker(["compose", ...args], { cwd: this.folder, ...options }); }

  /** Writes the compose file. `edit` changes its text the way a user would. */
  writeFile(edit = (text) => text) {
    let text = fs.readFileSync(COMPOSE_FILE, "utf8");
    text = replaceLine(text, /^name: .*$/, `name: ${this.name}`);
    text = replaceLine(text, /^x-port: &port .*$/, `x-port: &port "${this.port}"`);
    text = replaceLine(text, /^    image: ghcr\.io\/leoxbt\/longship(?!-tor).*$/, `    image: ${IMAGES.longship}`);
    text = replaceLine(text, /^    image: ghcr\.io\/leoxbt\/longship-tor.*$/, `    image: ${IMAGES.tor}`);
    fs.writeFileSync(path.join(this.folder, "compose.yaml"), edit(text));
  }

  /** `docker compose up -d` (plus `args`), then waits for the page and reads the new token. */
  async up(args = []) {
    await this.compose(["up", "-d", ...args]);
    await this.answering();
  }

  async restart() {
    await this.compose(["restart"]);
    await this.answering();
  }

  /** Moves the compose file to a new folder; later commands run there. */
  moveFile() {
    const folder = fs.mkdtempSync(path.join(this.home, "moved-"));
    fs.renameSync(path.join(this.folder, "compose.yaml"), path.join(folder, "compose.yaml"));
    this.folder = folder;
  }

  async answering() {
    await waitFor(`the page on ${this.url}`, async () => (await fetch(`${this.url}/health`)).ok);
    this.session = null;
    this.token = await this.readToken();
  }

  /** The access token of this run. */
  async readToken() {
    return (await this.compose(["exec", "-T", "longship", "cat", "/data/.token"])).stdout.trim();
  }

  /** One request to the page's API: { status, body }. `raw: true` gives the body as a Buffer. */
  async api(method, route, body, { token = this.token, raw = false } = {}) {
    const headers = { "X-Longship-Token": token };
    if (this.session !== null) headers["X-Longship-Vault"] = String(this.session);
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await fetch(`${this.url}/api/${route}`, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(120_000),
    });
    const bytes = Buffer.from(await res.arrayBuffer());
    if (raw) return { status: res.status, body: bytes };
    try { return { status: res.status, body: JSON.parse(bytes.toString()) }; }
    catch { return { status: res.status, body: bytes.toString() }; }
  }

  async #vault(route, body) {
    const answer = await this.api("POST", route, body);
    if (answer.status !== 200) throw new Error(`${route} ${body.name}: ${answer.status} ${JSON.stringify(answer.body)}`);
    this.session = answer.body.generation;
    return answer.body;
  }

  /** Makes a vault on a test network and keeps it open. */
  createVault(name, { password = PASSWORD, network = "signet" } = {}) {
    return this.#vault("vault/create", { name, password, network });
  }

  openVault(name, { password = PASSWORD } = {}) { return this.#vault("vault/open", { name, password }); }

  /** What a service has written to its log. */
  async log(service) { const r = await this.compose(["logs", "--no-color", service]); return r.stdout + r.stderr; }

  /** What Docker reports of a service's container (`docker inspect`). */
  async inspect(service) {
    const id = (await this.compose(["ps", "-aq", service])).stdout.trim();
    return JSON.parse((await docker(["inspect", id])).stdout)[0];
  }

  remove() { return this.compose(["down", "-v", "--remove-orphans", "--timeout", "2"], { cleanup: true }); }
}

/** What a check gets: a maker of installations, folders, volumes and containers, each removed
 *  by its exact name when the check ends. */
class Check {
  static #count = 0;
  constructor() { this.prefix = `longship-check-${ID}-${++Check.#count}`; this.made = 0; this.undo = []; this.installations = []; }

  images = IMAGES;
  docker = docker;
  waitFor = waitFor;
  freePort = freePort;

  #name() { return `${this.prefix}-${++this.made}`; }

  /** Starts an installation and waits until the page answers. Options: `port`; `edit`, a change
   *  to the compose file's text; `up: false`, to write the file only. */
  async start({ port, edit, up = true } = {}) {
    const app = new Installation(this.#name(), port || await freePort(), this.folder());
    app.writeFile(edit);
    this.installations.push(app);
    this.undo.push(() => app.remove());
    if (up) await app.up();
    return app;
  }

  folder() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "longship-check-"));
    this.undo.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    return dir;
  }

  async volume() {
    const name = this.#name();
    await docker(["volume", "create", name]);
    this.undo.push(() => docker(["volume", "rm", "-f", name], { cleanup: true }));
    return name;
  }

  /** Starts a container of your own in the background: `docker run -d <args>`. Gives its name. */
  async container(args) {
    const name = this.#name();
    this.undo.push(() => docker(["rm", "-f", name], { mayFail: true, cleanup: true }));
    await docker(["run", "-d", "--name", name, ...args]);
    return name;
  }

  async logs() {
    let text = "";
    for (const app of this.installations) {
      const r = await app.compose(["logs", "--no-color", "--tail", "12"], { mayFail: true }).catch((e) => ({ stdout: e.message }));
      text += r.stdout;
    }
    return text;
  }

  /** Removes everything, last made first. Gives what could not be removed. */
  async clean() {
    const left = [];
    while (this.undo.length) {
      try { await this.undo.pop()(); } catch (e) { left.push(e.message); }
    }
    return left;
  }
}

function usage(message) {
  console.error(`docker-check: ${message}\nusage: node scripts/docker-check.cjs [--no-tor | --only-tor] [--only TEXT] [--jobs N] [--images LONGSHIP TOR]`);
  process.exit(2);
}

function options(argv) {
  const opts = { tor: true, own: true, only: "", jobs: 4, images: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--no-tor") opts.tor = false;
    else if (argv[i] === "--only-tor") opts.own = false;
    else if (argv[i] === "--only" && argv[i + 1]) opts.only = argv[++i];
    else if (argv[i] === "--jobs" && Number(argv[i + 1]) >= 1) opts.jobs = Math.floor(Number(argv[++i]));
    else if (argv[i] === "--images" && argv[i + 2]) opts.images = { longship: argv[++i], tor: argv[++i] };
    else usage(`cannot use '${argv[i]}'`);
  }
  if (!opts.tor && !opts.own) usage("--no-tor and --only-tor leave nothing to check");
  return opts;
}

function loadChecks() {
  const all = [];
  const add = (needsTor) => (name, body) => all.push({ name, body, needsTor });
  for (const file of fs.readdirSync(CHECKS_DIR).filter((f) => f.endsWith(".cjs")).sort()) {
    require(path.join(CHECKS_DIR, file))({ check: add(false), torCheck: add(true) });
  }
  return all;
}

/** Removes the images this run built. The build cache stays, so the next run builds quickly. */
let built = false;
const removeImages = async () => built && docker(["image", "rm", "-f", IMAGES.longship, IMAGES.tor], { mayFail: true, cleanup: true });

/** Builds both images from this checkout. A failed build ends the run. */
async function buildImages() {
  const began = Date.now();
  built = true;
  console.log("== Building both images ==");
  const build = (args) => docker(["buildx", "build", "--load", ...args], { timeoutMs: 60 * 60_000 });
  const builds = await Promise.allSettled([
    build(["-f", "start9/Dockerfile", "-t", IMAGES.longship, "."]),
    build(["-t", IMAGES.tor, "docker/tor"]),
  ]);
  const failed = builds.filter((b) => b.status === "rejected");
  if (failed.length) {
    if (!interrupted) for (const b of failed) console.error(b.reason.message);
    await removeImages();
    process.exit(interrupted ? 130 : 2);
  }
  console.log(`built in ${((Date.now() - began) / 1000).toFixed(0)} s`);
}

async function runCheck(c) {
  const t = new Check();
  const began = Date.now();
  try { await c.body(t); } catch (e) {
    c.error = e;
    if (!interrupted) c.logs = await t.logs();
  }
  const left = await t.clean();
  if (left.length) {
    const why = `could not remove what the check made:\n${left.join("\n")}`;
    c.error = new Error(c.error ? `${c.error.message}\n${why}` : why);
  }
  c.seconds = ((Date.now() - began) / 1000).toFixed(1);
}

function report(title, checks) {
  if (!checks.length) return 0;
  console.log(`\n${title}`);
  for (const c of checks) {
    console.log(`  ${c.error ? "FAIL" : "ok  "} ${c.name} (${c.seconds} s)`);
    if (c.error) console.log(`${c.error.message}\n--- log ---\n${c.logs || "(none)"}`.replace(/^/gm, "         "));
  }
  return checks.filter((c) => c.error).length;
}

async function main() {
  const opts = options(process.argv.slice(2));
  const chosen = loadChecks().filter((c) => (c.needsTor ? opts.tor : opts.own) && c.name.includes(opts.only));
  if (!chosen.length) usage(`no check has '${opts.only}' in its name`);

  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => interrupt(signal));

  const began = Date.now();
  if (opts.images) Object.assign(IMAGES, opts.images);
  else await buildImages();

  console.log(`== Running ${chosen.length} checks ==`);
  const queue = [...chosen];
  await Promise.all(Array.from({ length: opts.jobs }, async () => {
    while (queue.length && !interrupted) await runCheck(queue.shift());
  }));
  await removeImages();
  if (interrupted) {
    for (const c of chosen) if (/could not remove/.test(c.error?.message)) console.error(c.error.message);
    process.exit(130);
  }

  const own = report("Checks of longship", chosen.filter((c) => !c.needsTor));
  const tor = report("Checks that need the real Tor network", chosen.filter((c) => c.needsTor));
  console.log(`\n${chosen.length - own - tor} of ${chosen.length} passed in ${((Date.now() - began) / 1000).toFixed(0)} s`);
  if (own) process.exit(1);
  if (tor) {
    console.log("Only checks that need the real Tor network failed. Tor or check.torproject.org may be out: read the reason above before looking for a fault in longship.");
    process.exit(3);
  }
}

main().catch(async (e) => { console.error(e); await removeImages(); process.exit(2); });
