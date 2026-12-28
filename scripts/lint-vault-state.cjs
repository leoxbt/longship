#!/usr/bin/env node
// lint-vault-state.cjs: every value the page holds is either put back when a vault closes, or
// named here as the page's own (D151, vault-and-scan-follow-ups 01).
//
// The page (the script in crates/server/src/ui.rs) keeps what it read of the open vault in
// variables declared at the top level of that script. When the vault closes under the page with
// no reload, `forgetVault()` puts each of them back as the page starts. A variable added later
// and not put back there would carry one vault's data into the next. This check reads the
// script's top-level declarations and fails for each one that is
//   - not named in the body of `forgetVault` (named, which a reader then checks: the check
//     cannot tell a value put back from one only read there), and
//   - not put back by a function `forgetVault` calls (RESET_BY below), and
//   - not listed below as the page's own (PAGE_OWN), with the reason it holds nothing of a vault.
// It also fails for an entry below that names nothing the script declares any more.
//
// A held object (`const wiz={…}`) is checked field by field: every field the script sets
// anywhere (`wiz.selectedBy=…`, also one the declaration does not list) must be named in
// `forgetVault` (`selectedBy:` or `wiz.selectedBy`), or in a function it calls (FIELD_RESET_BY).
//
// What counts as a held value: every top-level `let`, and every top-level `const` that starts as
// an object, an array, a Map or a Set, unless its name is written in capitals (a fixed table).
// What it cannot see: a value kept on an element or in a closure, and what is drawn. The states
// jobs `closed-vault-*` (scripts/ui-states.cjs) cover what is drawn.
//
// A second rule (vault-and-scan-follow-ups review 2): a wait that is not a request must be
// bound to the vault it was asked under, or the code after it runs on under the next vault.
// The page's `api()` binds every request; `forVault(…)` and `vaultWait(ms)` bind the rest. This
// check fails for a timed wait written as `await new Promise(… setTimeout …)` and for an
// `await fetch(…)` that is neither inside `forVault(` nor listed below as the page's own
// (OWN_FETCH). It reads lines, not the program: a wait on anything else (a device, a file, the
// clipboard) and a timer that is not awaited are for review and the states jobs.
//
// Run: node scripts/lint-vault-state.cjs        (part of `scripts/test-all.sh --only lint`)
'use strict';
const fs = require('node:fs');
const path = require('node:path');

// Held by the page for itself, not for a vault: name -> why.
const PAGE_OWN = {
  tok: 'the access token of this tab',
  tokenPromptOpen: 'whether the token dialog is open',
  tokenRefused: 'whether the server refused the token of this tab; only a reload brings another',
  uiReported: 'script errors already reported, so one is not reported twice',
  uiReportCount: 'how many script errors were reported in this window of time',
  uiReportWindow: 'when that window of time began',
  dialogQueue: 'the order dialogs open in; a dialog asked for a closed vault is not opened (dlg)',
  servedRegions: 'the copies of the page as served that forgetVault puts back',
  hwMod: 'the hardware wallet code, loaded once',
  hwThpCredentials: 'a Trezor pairing made from this page; the pairing dialog says it lasts until the page is reloaded',
  currentNetwork: 'set from the server on every load and every open (setNet)',
  bootNetwork: 'the network the server was started on',
  vaultCreatePending: "the vault list's own: a vault is being made; showWelcome ends it",
  vaultOpenPending: "the vault list's own: a vault is being opened; showWelcome ends it",
  currentVaultName: "the vault list's own: showWelcome empties it, opening a vault sets it",
  vaultOpenedByName: 'when each listed vault was last opened, as the vault list shows it',
  selectedVault: 'the vault picked in the vault list',
  _lsLandfallMountGen: 'a count lsLandfallClear moves on; lsLandfallReset calls it',
};
// Put back by a function that forgetVault calls: name -> that function.
const RESET_BY = {
  liveTimer: 'stopLiveUpdates', tickTimer: 'stopLiveUpdates',
  connPoll: 'connPollStop',
  hwPolicyRegistrations: 'hwClearPolicyRegistrations',
  _lsCrestPlanId: 'lsCrestReset', _lsCrestSent: 'lsCrestReset',
  _lsLandfallState: 'lsLandfallReset', _lsLandfallPromise: 'lsLandfallReset', _lsLandfallVaultGen: 'lsLandfallReset',
  _lsLoader: 'lsLoaderFinish',
  _screenVisitId: 'bumpScreenVisit', _focusedInVisit: 'bumpScreenVisit',
};
// A field of a held object, put back by a function that forgetVault calls: object.field -> that function.
const FIELD_RESET_BY = {
  'pace.seq': 'closePace', 'pace.timer': 'closePace', 'pace.expiry': 'closePace',
};

// A `fetch` the page awaits outside `forVault`: the text that names it on its line -> why.
const OWN_FETCH = {
  '"/api"+path': "the page's request function `api`, which binds its own answers",
  '"/api/vault/status"': 'the token check: it reads only whether the token is refused, on a route of no vault',
};

// The page's script, with the line each of its lines has in ui.rs.
function pageScript(source) {
  // The page has two scripts: a few lines in the head that set the theme, and the page's own, the last.
  const lines = source.split('\n'), start = lines.lastIndexOf('<script>'), end = lines.findIndex((l, i) => i > start && l === '</script>');
  if (start < 0 || end < 0) throw new Error('the page script was not found in ui.rs (a line "<script>" and a line "</script>")');
  return { lines: lines.slice(start + 1, end), first: start + 2 };
}
// The statements of one line of code that begin at its top level, and the declarators of one
// `let`/`const` statement: split at `;` and `,` outside brackets and strings.
function split(text, at) {
  const parts = []; let depth = 0, quote = null, cur = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) { cur += c; if (c === '\\') cur += text[++i] ?? ''; else if (c === quote) quote = null; continue; }
    if (c === '/' && text[i + 1] === '/' && depth === 0) break;
    if (c === '"' || c === "'" || c === '`') { quote = c; cur += c; continue; }
    if ('([{'.includes(c)) depth++;
    if (')]}'.includes(c)) depth--;
    if (c === at && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += c;
  }
  parts.push(cur);
  return parts.map(p => p.trim()).filter(Boolean);
}
function heldValues(script) {
  const held = [];
  script.lines.forEach((line, i) => {
    if (!/^(let|const) /.test(line)) return; // top level only: a declaration inside a function is indented
    for (const statement of split(line, ';')) {
      const m = /^(let|const) (.*)$/s.exec(statement); if (!m) continue;
      for (const d of split(m[2], ',')) {
        const dm = /^([A-Za-z_$][\w$]*)\s*(?:=\s*(.*))?$/s.exec(d); if (!dm) continue;
        const [, name, init = ''] = dm;
        const container = /^(\{|\[|new (Map|Set)\b)/.test(init);
        if (m[1] === 'let' || (container && !/^[A-Z0-9_]+$/.test(name))) held.push({ name, line: script.first + i, object: init.startsWith('{') });
      }
    }
  });
  return held;
}
// The body of a top-level function of the script: from its line to the next line that is "}".
function bodyOf(script, name) {
  const from = script.lines.findIndex(l => l.startsWith(`function ${name}(`) || l.startsWith(`async function ${name}(`));
  if (from < 0) return null;
  if (/\}\s*$/.test(script.lines[from]) && split(script.lines[from], ';').length) { const one = script.lines[from]; if ((one.match(/\{/g) || []).length === (one.match(/\}/g) || []).length) return one; }
  const to = script.lines.findIndex((l, i) => i > from && l === '}');
  return script.lines.slice(from, to + 1).join('\n');
}
// Whether a piece of code names a variable: the word itself, not a property of that name (`x.name`).
const names = (text, name) => new RegExp(`(^|[^\\w$.]|\\.\\.\\.)${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(text);

function check(source) {
  const script = pageScript(source), held = heldValues(script), problems = [];
  const forget = bodyOf(script, 'forgetVault');
  if (!forget) return { held, problems: ['the page has no top-level function forgetVault'] };
  const declared = new Set(held.map(h => h.name));
  for (const h of held) {
    if (h.object && !PAGE_OWN[h.name] && !RESET_BY[h.name]) {
      const n = h.name.replace(/\$/g, '\\$'), fields = new Set(), text = script.lines.join('\n');
      for (const m of text.matchAll(new RegExp(`(?<![\\w$.])${n}\\.([A-Za-z_$][\\w$]*)\\s*(?:=(?!=)|\\+\\+|--|[-+*/|&]=)`, 'g'))) fields.add(m[1]);
      for (const m of text.matchAll(new RegExp(`(?:\\+\\+|--)${n}\\.([A-Za-z_$][\\w$]*)`, 'g'))) fields.add(m[1]);
      for (const f of fields) {
        const named = body => new RegExp(`(^|[^\\w$.])${f}\\s*:|(?<![\\w$.])${n}\\.${f}(?![\\w$])`).test(body);
        if (named(forget)) continue;
        const fn = FIELD_RESET_BY[`${h.name}.${f}`], body = fn && bodyOf(script, fn);
        if (fn && body && named(body) && names(forget, fn)) continue;
        problems.push(`ui.rs:${h.line}: ${h.name}.${f} is set by the page and not put back when a vault closes. Put it back in forgetVault()` + (fn ? ` (${fn}, named for it in FIELD_RESET_BY, does not do it or is not called)` : ''));
      }
    }
    if (names(forget, h.name)) continue;
    if (RESET_BY[h.name]) {
      const fn = RESET_BY[h.name], body = bodyOf(script, fn);
      if (!body) problems.push(`ui.rs:${h.line}: ${h.name} is to be put back by ${fn}, and the page has no such function`);
      else if (!names(body, h.name)) problems.push(`ui.rs:${h.line}: ${h.name} is to be put back by ${fn}, which does not name it`);
      else if (!names(forget, fn)) problems.push(`ui.rs:${h.line}: ${h.name} is to be put back by ${fn}, which forgetVault does not call`);
      continue;
    }
    if (PAGE_OWN[h.name]) continue;
    problems.push(`ui.rs:${h.line}: ${h.name} is held by the page and not put back when a vault closes. Put it back in forgetVault(), or name it in PAGE_OWN in scripts/lint-vault-state.cjs with the reason it holds nothing of a vault`);
  }
  const ownFetchSeen = new Set();
  script.lines.forEach((line, i) => {
    const code = line.replace(/^\s*\/\/.*$/, ''), at = `ui.rs:${script.first + i}`;
    if (/await new Promise\([^)]*setTimeout/.test(code)) problems.push(`${at}: a timed wait that is not bound to the vault: the code after it runs on when the vault has closed. Write "await vaultWait(ms)"`);
    if (/await fetch\(/.test(code) && !/forVault\(fetch\(/.test(code)) {
      const own = Object.keys(OWN_FETCH).find(k => code.includes(k));
      if (own) ownFetchSeen.add(own);
      else problems.push(`${at}: a fetch outside api() that is not bound to the vault: its answer is drawn when the vault has closed. Write "await forVault(fetch(…))", or name it in OWN_FETCH in scripts/lint-vault-state.cjs with the reason`);
    }
  });
  for (const k of Object.keys(OWN_FETCH)) if (!ownFetchSeen.has(k)) problems.push(`scripts/lint-vault-state.cjs names the fetch ${k} in OWN_FETCH, which the page no longer has: remove the entry`);
  for (const name of [...Object.keys(PAGE_OWN), ...Object.keys(RESET_BY)]) {
    if (!declared.has(name)) problems.push(`scripts/lint-vault-state.cjs names ${name}, which the page no longer declares: remove the entry`);
  }
  return { held, problems };
}

if (require.main === module) {
  const { held, problems } = check(fs.readFileSync(path.join(__dirname, '../crates/server/src/ui.rs'), 'utf8'));
  if (problems.length) { for (const p of problems) console.error('lint-vault-state: ' + p); console.error(`lint-vault-state: FAIL (${problems.length})`); process.exit(1); }
  console.log(`lint-vault-state: ok (${held.length} held values: each put back by forgetVault or named as the page's own)`);
}
module.exports = { check };
