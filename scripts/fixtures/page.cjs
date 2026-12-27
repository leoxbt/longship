// The page as the server serves it, for the browser tests that run without one: the SPA text of
// crates/server/src/ui.rs with the sentences the server writes into it (`ui::page`).
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const src = name => fs.readFileSync(path.join(__dirname, '../../crates/server/src', name), 'utf8');

/** The sentence `const NAME: &str = "…";` of routes.rs or lib.rs. */
function sentence(name) {
  const found = `${src('routes.rs')}\n${src('lib.rs')}`.match(new RegExp(`const ${name}: &str =\\s*("(?:[^"\\\\]|\\\\")*");`));
  if (!found) throw new Error(`${name} is not a one-line text constant in routes.rs or lib.rs`);
  return JSON.parse(found[1]);
}

/** All of ui.rs, for a check of what stands beside the page (its CSP). */
const source = src('ui.rs');
const spa = source.split('const SPA: &str = r##"')[1].split('"##;')[0];
const html = spa.replace(/\{\{([A-Z_]+)\}\}/g, (_, name) => sentence(name));
module.exports = { html, source };
