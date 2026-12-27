// The release's compose file: scripts/release-compose.cjs, run as the image workflow runs it
// (ticket 08 of the Docker version). How to add a check: the header of scripts/docker-check.cjs.
"use strict";
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..", "..");
const IN_REPO = path.join(ROOT, "docker", "compose.yaml");
const LONGSHIP = "ghcr.io/leoxbt/longship@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TOR = "ghcr.io/leoxbt/longship-tor@sha256:2222222222222222222222222222222222222222222222222222222222222222";

/** Fills in `source` with `images`. Gives { code, stderr, file }; `file` is null when none was left. */
function fill(t, images, source = IN_REPO) {
  const out = path.join(t.folder(), "compose.yaml");
  const { status, stderr } = spawnSync("node", [path.join(ROOT, "scripts", "release-compose.cjs"), source, out, ...images], { encoding: "utf8" });
  return { code: status, stderr, file: fs.existsSync(out) ? fs.readFileSync(out, "utf8") : null };
}

module.exports = ({ check }) => {
  check("the release file names both images by digest and is otherwise the file in the repository", async (t) => {
    const { code, stderr, file } = fill(t, [LONGSHIP, TOR]);
    assert.equal(code, 0, stderr);
    const before = fs.readFileSync(IN_REPO, "utf8").split("\n");
    const after = file.split("\n");
    assert.equal(after.length, before.length);
    assert.deepEqual(before.flatMap((line, i) => (line === after[i] ? [] : [[line, after[i]]])), [
      ["    image: ghcr.io/leoxbt/longship", `    image: ${LONGSHIP}`],
      ["    image: ghcr.io/leoxbt/longship-tor", `    image: ${TOR}`],
    ]);
  });

  check("no release file is made when a digest is missing or wrong, or an image does not fit", async (t) => {
    const refused = (images, reason, source) => {
      const { code, stderr, file } = fill(t, images, source);
      const what = `${path.basename(source || "compose.yaml")} with ${JSON.stringify(images)}`;
      assert.equal(code, 1, `${what}: ${stderr}`);
      assert.match(stderr, reason, what);
      assert.equal(file, null, `${what}: a file was left`);
    };
    /** The repository's file with one change. */
    const changed = (name, from, to) => {
      const text = fs.readFileSync(IN_REPO, "utf8");
      assert.ok(text.includes(from), from);
      const file = path.join(t.folder(), name);
      fs.writeFileSync(file, text.replace(from, to));
      return file;
    };

    refused([LONGSHIP], /no digest was given for ghcr\.io\/leoxbt\/longship-tor/);
    refused([], /no digest was given for ghcr\.io\/leoxbt\/longship/);
    // What the workflow would pass if it could not read a digest.
    refused([LONGSHIP, "ghcr.io/leoxbt/longship-tor@"], /longship-tor@' is not NAME@sha256:/);
    refused([LONGSHIP, ""], /'' is not NAME@sha256:/);
    refused([LONGSHIP, "ghcr.io/leoxbt/longship-tor:0.2.0"], /longship-tor:0\.2\.0' is not NAME@sha256:/);
    // Docker's own check accepts a digest that was cut off.
    refused([LONGSHIP, TOR.slice(0, -1)], /is not NAME@sha256:/);
    refused([LONGSHIP, `${TOR}\n    privileged: true`], /is not NAME@sha256:/);
    // As in a copy of the repository under another owner.
    refused([LONGSHIP, TOR.replace("leoxbt", "someone")], /the file has no image ghcr\.io\/someone\/longship-tor/);
    refused([LONGSHIP, TOR, TOR], /given twice/);

    refused([LONGSHIP, TOR], /has a tag or a digest already/, changed("filled.yaml", "longship-tor\n", "longship-tor:0.1.0\n"));
    refused([LONGSHIP, TOR], /no digest was given for docker\.io\/library\/redis/,
      changed("third-image.yaml", "\nvolumes:\n", "\n  third:\n    image: docker.io/library/redis\n\nvolumes:\n"));
    // Written so that a search for "image:" lines does not see it; Docker's config check does.
    refused([LONGSHIP, TOR], /Docker reads other images/,
      changed("hidden-image.yaml", "\nvolumes:\n", '\n  third: { "image": redis }\n\nvolumes:\n'));
    refused([LONGSHIP, TOR], /Docker refuses the file/, changed("broken.yaml", "    init: true\n", "    init: maybe\n"));
  });
};
