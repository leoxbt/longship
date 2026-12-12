#!/usr/bin/env node
// lint-contrast.cjs — checks the token table in crates/server/src/ui.rs:
//   1. Both themes (dark and light) define every colour/elevation token from the spec,
//      and prefers-color-scheme:light matches [data-theme="light"] exactly.
//   2. Every text/fill pair in TEXT_PAIRS meets WCAG AA (>= 4.5:1) in both themes,
//      including ink, stone, confirmed, needs-you, failed, and accent-text on
//      --ground, --surface, --surface2, --side, and --field.
//   3. Every non-text control boundary pair in EDGE_PAIRS meets WCAG 2.2 §1.4.11
//      (>= 3.0:1) in both themes (--edge composited against --surface, --surface2,
//      --ground, and --field).
//   4. No raw colour literal (#hex, rgb(), rgba(), hsl(), hsla()) appears in <style>
//      outside the unified /* tokens:start */ ... /* tokens:end */ block.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const UI_PATH = path.join(__dirname, '../crates/server/src/ui.rs');
const MIN_TEXT_RATIO = 4.5;
const MIN_EDGE_RATIO = 3.0;

// Literal list of [foregroundToken, backgroundToken] text pairs checked in both themes (>= 4.5:1).
const TEXT_PAIRS = [
  ['ink', 'ground'],
  ['ink', 'surface'],
  ['ink', 'surface2'],
  ['ink', 'side'],
  ['ink', 'field'],
  ['stone', 'ground'],
  ['stone', 'surface'],
  ['stone', 'surface2'],
  ['stone', 'side'],
  ['stone', 'field'],
  ['on-accent', 'accent'],
  ['accent-text', 'ground'],
  ['accent-text', 'surface'],
  ['accent-text', 'surface2'],
  ['accent-text', 'side'],
  ['confirmed', 'ground'],
  ['confirmed', 'surface'],
  ['confirmed', 'surface2'],
  ['confirmed', 'side'],
  ['needs-you', 'ground'],
  ['needs-you', 'surface'],
  ['needs-you', 'surface2'],
  ['needs-you', 'side'],
  ['failed', 'ground'],
  ['failed', 'surface'],
  ['failed', 'surface2'],
  ['failed', 'side'],
  ['ground', 'ink'],
];

// Literal list of [edgeToken, backgroundToken] non-text control boundary pairs (WCAG 2.2 §1.4.11 >= 3.0:1).
const EDGE_PAIRS = [
  ['edge', 'surface'],
  ['edge', 'surface2'],
  ['edge', 'ground'],
  ['edge', 'field'],
];

const REQUIRED_TOKENS = [
  'ground',
  'side',
  'surface',
  'surface2',
  'field',
  'ink',
  'stone',
  'line',
  'border',
  'edge',
  'accent',
  'on-accent',
  'accent-text',
  'confirmed',
  'needs-you',
  'failed',
  't-accent',
  't-ok',
  't-warn',
  't-bad',
  'hover',
  'track',
  'scrim',
  'shadow',
  'glow-schedule',
  'glow-sign',
  'glow-failed',
];

function parseColor(raw) {
  const s = raw.trim();
  if (s.startsWith('#')) {
    const h = s.slice(1);
    if (h.length === 3) {
      return {
        r: parseInt(h[0] + h[0], 16),
        g: parseInt(h[1] + h[1], 16),
        b: parseInt(h[2] + h[2], 16),
        a: 1,
      };
    }
    if (h.length === 6) {
      return {
        r: parseInt(h.slice(0, 2), 16),
        g: parseInt(h.slice(2, 4), 16),
        b: parseInt(h.slice(4, 6), 16),
        a: 1,
      };
    }
    if (h.length === 8) {
      return {
        r: parseInt(h.slice(0, 2), 16),
        g: parseInt(h.slice(2, 4), 16),
        b: parseInt(h.slice(4, 6), 16),
        a: parseInt(h.slice(6, 8), 16) / 255,
      };
    }
  }
  const m = s.match(/^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i);
  if (m) {
    return {
      r: Number(m[1]),
      g: Number(m[2]),
      b: Number(m[3]),
      a: m[4] === undefined ? 1 : Number(m[4]),
    };
  }
  throw new Error(`unrecognised colour value: ${JSON.stringify(raw)}`);
}

function composite(fg, bg) {
  const a = fg.a;
  return {
    r: fg.r * a + bg.r * (1 - a),
    g: fg.g * a + bg.g * (1 - a),
    b: fg.b * a + bg.b * (1 - a),
    a: 1,
  };
}

function relativeLuminance(c) {
  const linear = v => {
    const x = v / 255;
    return x <= 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b);
}

function contrastRatio(a, b) {
  const l1 = relativeLuminance(a);
  const l2 = relativeLuminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function extractVars(block) {
  const vars = {};
  const re = /--([a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let m;
  while ((m = re.exec(block)) !== null) {
    vars[m[1]] = m[2].trim();
  }
  return vars;
}

function main() {
  const src = fs.readFileSync(UI_PATH, 'utf8');
  const styleMatch = src.match(/<style>([\s\S]*?)<\/style>/);
  if (!styleMatch) {
    console.error('lint-contrast: could not find <style> block in crates/server/src/ui.rs');
    process.exit(1);
  }
  const css = styleMatch[1];

  const startMarker = '/* tokens:start */';
  const endMarker = '/* tokens:end */';
  const sIdx = css.indexOf(startMarker);
  const eIdx = css.indexOf(endMarker);
  if (sIdx === -1 || eIdx === -1 || eIdx <= sIdx) {
    console.error('lint-contrast: missing /* tokens:start */ ... /* tokens:end */ block in <style>');
    process.exit(1);
  }
  const tokenBlock = css.slice(sIdx + startMarker.length, eIdx);
  const restCss = css.slice(0, sIdx) + css.slice(eIdx + endMarker.length);

  // Extract dark theme (:root { ... }), system-light (@media ... :root:not([data-theme="dark"]) { ... }),
  // and explicit light theme (:root[data-theme="light"] { ... }).
  const darkMatch = tokenBlock.match(/:root\s*\{([\s\S]*?)\}/);
  const mediaLightMatch = tokenBlock.match(/:root:not\(\[data-theme="dark"\]\)\s*\{([\s\S]*?)\}/);
  const lightMatch = tokenBlock.match(/:root\[data-theme="light"\]\s*\{([\s\S]*?)\}/);
  if (!darkMatch || !mediaLightMatch || !lightMatch) {
    console.error('lint-contrast: token block must define :root, :root:not([data-theme="dark"]), and :root[data-theme="light"]');
    process.exit(1);
  }

  const themes = {
    dark: extractVars(darkMatch[1]),
    light: extractVars(lightMatch[1]),
  };
  const mediaLight = extractVars(mediaLightMatch[1]);
  const allLightKeys = new Set([...Object.keys(mediaLight), ...Object.keys(themes.light)]);
  for (const tok of allLightKeys) {
    if (mediaLight[tok] !== themes.light[tok]) {
      console.error(`lint-contrast: --${tok} differs between prefers-color-scheme:light (${mediaLight[tok]}) and [data-theme="light"] (${themes.light[tok]})`);
      process.exit(1);
    }
  }

  let failures = 0;

  for (const [themeName, vars] of Object.entries(themes)) {
    for (const tok of REQUIRED_TOKENS) {
      if (!vars[tok]) {
        console.error(`lint-contrast: missing --${tok} in ${themeName} theme`);
        failures++;
      }
    }
    if (!vars.ground || !vars.side || !vars.surface || !vars.surface2 || !vars.field || !vars.accent || !vars.ink) continue;

    const ground = parseColor(vars.ground);
    const side = composite(parseColor(vars.side), ground);
    const surface = composite(parseColor(vars.surface), ground);
    const surface2 = composite(parseColor(vars.surface2), surface);
    const field = composite(parseColor(vars.field), surface);
    const accent = composite(parseColor(vars.accent), ground);
    const ink = composite(parseColor(vars.ink), ground);
    const backgrounds = { ground, side, surface, surface2, field, accent, ink };

    for (const [fgName, bgName] of TEXT_PAIRS) {
      if (!vars[fgName]) continue;
      const bg = backgrounds[bgName];
      const fg = composite(parseColor(vars[fgName]), bg);
      const ratio = contrastRatio(fg, bg);
      if (ratio < MIN_TEXT_RATIO) {
        console.error(
          `lint-contrast: FAIL ${themeName} text: --${fgName} (${vars[fgName]}) on --${bgName} (${vars[bgName]}) = ${ratio.toFixed(2)}:1 (minimum ${MIN_TEXT_RATIO}:1)`
        );
        failures++;
      }
    }

    for (const [edgeName, bgName] of EDGE_PAIRS) {
      if (!vars[edgeName]) continue;
      const bg = backgrounds[bgName];
      const edge = composite(parseColor(vars[edgeName]), bg);
      const ratio = contrastRatio(edge, bg);
      if (ratio < MIN_EDGE_RATIO) {
        console.error(
          `lint-contrast: FAIL ${themeName} edge: --${edgeName} (${vars[edgeName]}) on --${bgName} (${vars[bgName]}) = ${ratio.toFixed(2)}:1 (minimum ${MIN_EDGE_RATIO}:1)`
        );
        failures++;
      }
    }
  }

  // Strip CSS comments from restCss before scanning for stray colour literals.
  const restNoComments = restCss.replace(/\/\*[\s\S]*?\*\//g, '');
  const colorRe = /(?:#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()/g;
  const stray = [];
  for (const line of restNoComments.split('\n')) {
    const matches = line.match(colorRe);
    if (matches) {
      stray.push(`${matches.join(', ')} in: ${line.trim().slice(0, 100)}`);
    }
  }
  if (stray.length > 0) {
    console.error(`lint-contrast: found ${stray.length} raw colour literal(s) outside the token block:`);
    for (const s of stray.slice(0, 10)) console.error(`  ${s}`);
    if (stray.length > 10) console.error(`  ... (+${stray.length - 10} more)`);
    failures++;
  }

  if (failures > 0) {
    process.exit(1);
  }
  console.log(
    `lint-contrast: OK (${TEXT_PAIRS.length * 2} text pairs >= ${MIN_TEXT_RATIO}:1, ${EDGE_PAIRS.length * 2} edge pairs >= ${MIN_EDGE_RATIO}:1 across dark & light, 0 stray colour literals)`
  );
}

main();
