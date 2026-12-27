#!/usr/bin/env node
// release-compose.cjs — makes a release's compose file: the repository's docker/compose.yaml with
// every image named by its digest, and no other difference. The image workflow runs it
// (.github/workflows/image.yml). It needs Node and Docker Compose, no npm packages, and asks no
// registry whether the images exist.
//
//   node scripts/release-compose.cjs SOURCE OUT NAME@sha256:DIGEST...
//
// Each image in SOURCE needs exactly one NAME@sha256:DIGEST, in any order. OUT must not exist; it
// is written only when Docker's own config check reads exactly these images from it. That check
// alone is not enough: Compose accepts an image without a digest, or with one that was cut off.
//
// Exit status: 0 written · 1 refused, nothing written · 2 wrong command line.
// Its checks: scripts/docker-checks/release-file.cjs.
"use strict";
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");

const refuse = (why) => { throw new Error(why); };

/** The given images as NAME → NAME@sha256:DIGEST. */
function byName(images) {
  const given = new Map();
  for (const image of images) {
    const [, name] = /^([a-z0-9][a-z0-9./_-]*)@sha256:[0-9a-f]{64}$/.exec(image) || refuse(`'${image}' is not NAME@sha256:DIGEST with 64 hex digits`);
    if (given.has(name)) refuse(`${name} was given twice`);
    given.set(name, image);
  }
  return given;
}

/** `text` with a digest in each image line. */
function fillIn(text, given) {
  const imageLine = /^( *image: *)(\S+)$/gm;
  const names = [...text.matchAll(imageLine)].map(([, , name]) => name);
  for (const name of names) if (/[:@]/.test(name)) refuse(`${name} has a tag or a digest already`);
  for (const name of given.keys()) if (!names.includes(name)) refuse(`the file has no image ${name}`);
  for (const name of names) if (!given.has(name)) refuse(`no digest was given for ${name}`);
  return text.replace(imageLine, (_, key, name) => key + given.get(name));
}

/** Docker's config check: the file is valid, and its images are exactly these. */
function checkWithDocker(file, images) {
  // The caller's own Compose settings must not reach the file under test.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("COMPOSE_")));
  const { status, stdout, stderr, error } = spawnSync("docker", ["compose", "-f", file, "config", "--images"], { env, encoding: "utf8" });
  if (error) refuse(`could not run Docker: ${error.message}`);
  if (status !== 0) refuse(`Docker refuses the file:\n${stderr.trim()}`);
  const read = stdout.trim().split("\n").sort().join("\n");
  if (read !== [...images].sort().join("\n")) refuse(`Docker reads other images from the file than were filled in:\n${read}`);
}

function main([source, out, ...images]) {
  if (!source || !out) {
    console.error("usage: node scripts/release-compose.cjs SOURCE OUT NAME@sha256:DIGEST...");
    return 2;
  }
  const unchecked = `${out}.unchecked`;
  try {
    if (fs.existsSync(out)) refuse(`${out} exists already`);
    const given = byName(images);
    fs.writeFileSync(unchecked, fillIn(fs.readFileSync(source, "utf8"), given));
    checkWithDocker(unchecked, given.values());
    fs.renameSync(unchecked, out);
    return 0;
  } catch (e) {
    console.error(`release-compose: ${e.message}`);
    return 1;
  } finally {
    fs.rmSync(unchecked, { force: true });
  }
}

process.exitCode = main(process.argv.slice(2));
