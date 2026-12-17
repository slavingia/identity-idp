#!/usr/bin/env node
// Builds app/assets/builds/nds_dark_mode.css, the dark appearance of the NDS pages, from the
// compiled NDS bundle (nds_application.css).
//
// The design system compiles its colors into the CSS rather than exposing them as custom
// properties, so there is no token to swap at runtime. Instead, this reads every rule of the
// compiled bundle, keeps only the declarations that set a color, maps each color to its dark
// counterpart, and writes those declarations back out under `html.dark-mode`. The layout loads the
// result only when `dark_mode_enabled` is on, and only for a device that prefers dark
// (`media="(prefers-color-scheme: dark)"`). Because it is generated from the bundle on every
// build, it keeps up with design-system and page changes without hand-written overrides.
//
// A color is mapped by the role it plays where it is used, since one NDS token can be text in one
// place and a surface in another (white is a page background and the label on a blue button):
//   text     color, fill, stroke, caret-color
//   surface  background, background-color, background-image
//   line     border*, outline*, box-shadow, text-decoration-color, column-rule
//
// The dark values follow the IRS app's dark mode (expo-irs constants/theme.ts and
// constants/momentum.ts): a #121212 page with flat surfaces edged by a hairline, #FFFFFF /
// #E0E0E0 / #98989D text, #81C5F8 links and focus, IRS blue #0071BC buttons, and lighter status
// colors that pass AA on the dark page. Translucent NDS surfaces use the design system's own
// `-invert` tokens (white at the same strength). Shadows that lift a surface are dropped, as in the
// IRS app, and the first one becomes a hairline ring so a card still has an edge; rings and
// hairlines already drawn with box-shadow are kept as lines.
//
// Usage: node scripts/build-nds-dark-mode.mjs [--report] [--watch]
//   --report  lists colors that had no entry in the tables below and fell back to the formula.
//   --watch   builds again whenever nds_application.css changes (used by `npm run watch:css`).

import { existsSync, readFileSync, watchFile, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import browserslist from 'browserslist';
import { browserslistToTargets, transform } from 'lightningcss';

const BUILDS = join(dirname(fileURLToPath(import.meta.url)), '..', 'app', 'assets', 'builds');
const SOURCE = join(BUILDS, 'nds_application.css');
const TARGET = join(BUILDS, 'nds_dark_mode.css');

/** IRS app dark palette. */
const DARK = {
  page: '#121212',
  chrome: '#1e1e1e',
  raised: '#2a2a2a',
  control: '#3a3a3c',
  brandTint: '#25303c',
  ink: '#ffffff',
  ink2: '#e0e0e0',
  ink3: '#98989d',
  cardEdge: 'rgba(110, 110, 116, 0.5)',
  hairline: 'rgba(110, 110, 116, 0.3)',
  inputBorder: '#8a8a8a',
  accent: '#81c5f8',
  accentHover: '#b3dcfb',
  button: '#0071bc',
  buttonHover: '#00599c',
  buttonActive: '#004c97',
  green: '#4cc38a',
  greenBg: '#12291c',
  greenFace: '#1e7b45',
  amber: '#e0a45e',
  amberBg: 'rgba(224, 164, 94, 0.16)',
  red: '#ff6369',
  redBg: '#3c1618',
  redBgStrong: '#5a1f24',
  redFace: '#cd2026',
  teal: '#57bfd4',
  purple: '#c3a6f2',
};

// NDS and USWDS colors (lowercase #rrggbb or #rrggbbaa, as compiled) by role.
const TEXT = {
  '#000c1f': DARK.ink, // text-primary
  '#000c1fa6': DARK.ink2, // text-secondary
  '#000c1f73': DARK.ink3, // text-tertiary, disabled-dark
  '#000c1f40': 'rgba(255, 255, 255, 0.35)', // disabled
  '#000d22': DARK.ink,
  '#000610': DARK.ink,
  '#00163b': DARK.ink, // primary-darker
  '#001c48': DARK.ink, // base
  '#000000': DARK.ink,
  '#1b1b1b': DARK.ink,
  '#454545': DARK.ink2,
  '#5c5c5c': DARK.ink3,
  '#767676': DARK.ink3,
  '#adadad': DARK.ink3,
  '#ffffff': DARK.ink,
  '#0066c5': DARK.accent, // primary, text-link
  '#003980': DARK.accentHover, // primary-dark
  '#61aff0': DARK.accent,
  '#54278f': DARK.purple, // visited link
  '#e21d3e': DARK.red,
  '#ad142b': DARK.red,
  '#d80007': DARK.red, // text-destructive
  '#810e1d': DARK.red,
  '#530912': DARK.red,
  '#0aa93a': DARK.green,
  '#077e23': DARK.green,
  '#035321': DARK.green,
  '#e99b00': DARK.amber,
  '#a36700': DARK.amber,
  '#754400': DARK.amber,
  '#9c3d10': DARK.amber,
  '#007187': DARK.teal,
  '#00a2c4': DARK.teal,
  '#008099': DARK.teal,
};

const SURFACE = {
  '#ffffff': DARK.page, // background-primary
  '#ffffff00': 'rgba(18, 18, 18, 0)',
  '#f5f9fc': DARK.chrome, // primary-lightest
  '#ebf3fa': DARK.brandTint, // primary-lighter
  '#b7dde9': DARK.brandTint,
  '#7bbfd6': DARK.brandTint,
  '#001c481a': 'rgba(255, 255, 255, 0.1)', // background-secondary -> background-secondary-invert
  '#001c480d': 'rgba(255, 255, 255, 0.05)', // background-tertiary -> background-tertiary-invert
  '#001c4880': 'rgba(255, 255, 255, 0.3)',
  '#001c484d': 'rgba(0, 0, 0, 0.6)', // background-overlay
  '#000c1f0d': 'rgba(255, 255, 255, 0.05)', // disabled-light
  '#000c1f40': 'rgba(255, 255, 255, 0.12)', // disabled
  '#00163b0d': 'rgba(129, 197, 248, 0.08)', // checkbox-hover-surface
  '#f0f0f0': DARK.raised,
  '#fafafa': DARK.raised,
  '#dedede': DARK.control,
  '#adadad': DARK.control,
  '#767676': DARK.control,
  '#0066c51a': 'rgba(129, 197, 248, 0.16)', // primary wash -> IRS accentSoft
  '#cfe8ff': DARK.brandTint,
  '#c3ebfa': DARK.brandTint,
  '#000c1f': DARK.control, // background-primary-invert (toasts, tooltips)
  '#000610': DARK.control,
  '#001c48': DARK.button, // base: the navy primary button face becomes IRS blue, as in the IRS app
  '#001637': DARK.buttonHover, // base-dark
  '#000d22': DARK.buttonActive, // base-darker
  '#454545': DARK.control,
  '#5c5c5c': DARK.control,
  '#1b1b1b': DARK.raised,
  '#0066c5': DARK.button, // primary button face
  '#003980': DARK.buttonHover,
  '#00163b': DARK.buttonActive, // primary-darker
  '#61aff0': DARK.accent,
  '#ffecf1': DARK.redBg, // error-lighter
  '#fec7d2': DARK.redBgStrong, // error-light
  '#e21d3e': DARK.redFace,
  '#ad142b': '#a3161f',
  '#810e1d': '#7a1118',
  '#530912': '#4a0d12',
  '#e8f7eb': DARK.greenBg, // success-lighter
  '#0aa93a': DARK.greenFace,
  '#077e23': DARK.greenFace,
  '#faf5e6': DARK.amberBg, // warning-lighter
};

const LINE = {
  '#000610': DARK.inputBorder, // border-primary
  '#001c4880': DARK.inputBorder, // border-secondary
  '#000c1fd9': DARK.ink, // input-focus-border
  '#001c481a': DARK.cardEdge, // border-tertiary
  '#001c480d': DARK.hairline, // border-quaternary
  '#000c1f1a': DARK.cardEdge, // card-disabled-border
  '#000c1f': DARK.inputBorder,
  '#000c1f40': DARK.hairline,
  '#001c48': DARK.accent, // focus ring
  '#00163b': DARK.accent,
  '#0066c5': DARK.accent,
  '#003980': DARK.accentHover,
  '#61aff0': DARK.accent,
  '#ffffff': DARK.page, // rings that separate a control from the page
  '#dedede': DARK.control,
  '#f0f0f0': DARK.raised,
  '#adadad': DARK.inputBorder,
  '#767676': DARK.inputBorder,
  '#5c5c5c': DARK.inputBorder,
  '#454545': DARK.inputBorder,
  '#ebf3fa': DARK.brandTint,
  '#e21d3e': DARK.red,
  '#ad142b': DARK.red,
  '#810e1d': DARK.red,
  '#530912': DARK.red,
  '#fec7d2': DARK.redBgStrong,
  '#ffecf1': DARK.redBg,
  '#0aa93a': DARK.green,
  '#077e23': DARK.green,
  '#e8f7eb': DARK.greenBg,
  '#e99b00': DARK.amber,
  '#faf5e6': DARK.amberBg,
};

const TABLES = { text: TEXT, surface: SURFACE, line: LINE };

function roleOf(property) {
  if (/^(color|fill|stroke|caret-color|-webkit-text-fill-color)$/.test(property)) {
    return 'text';
  }
  if (/^background/.test(property)) {
    return 'surface';
  }
  if (/^border-(.*-)?radius$|^border-(collapse|spacing)$/.test(property)) {
    return null;
  }
  if (/^(border|outline|box-shadow|text-decoration|column-rule|accent-color)/.test(property)) {
    return 'line';
  }
  if (property.startsWith('--')) {
    if (/rule|border|stroke|ring|edge|line/.test(property)) {
      return 'line';
    }
    if (/ink|text|fg|color$/.test(property)) {
      return 'text';
    }
    return 'surface';
  }
  return null;
}

const hex2 = (n) => Math.round(n).toString(16).padStart(2, '0');

function toHex({ r, g, b, alpha }) {
  const a = alpha >= 0.999 ? '' : hex2(alpha * 255);
  return `#${hex2(r)}${hex2(g)}${hex2(b)}${a}`;
}

function parse(css) {
  let m = css.match(/^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i);
  if (m) {
    return { r: parseInt(m[1], 16), g: parseInt(m[2], 16), b: parseInt(m[3], 16), alpha: 1 };
  }
  m = css.match(/^rgba\((\d+), (\d+), (\d+), ([\d.]+)\)$/);
  return { r: +m[1], g: +m[2], b: +m[3], alpha: +m[4] };
}

const luminance = ({ r, g, b }) => (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;

const unmapped = new Map();

/** The formula for colors the tables do not name: flip lightness, then keep it in the role's band. */
function fallback(color, role) {
  const { r, g, b, alpha } = color;
  if (alpha === 0) {
    return color;
  }
  const lum = luminance(color);
  if (alpha < 1 && lum < 0.5) {
    // A translucent dark wash becomes a white one of the same strength, like NDS's -invert tokens.
    return { r: 255, g: 255, b: 255, alpha: role === 'text' ? Math.max(alpha, 0.65) : alpha };
  }
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const lightness = (max + min) / 510;
  // Light text (on an inverted surface) and dark surfaces already read on a dark page.
  if (role === 'text' && lightness > 0.7) {
    return color;
  }
  if (role === 'surface' && lightness < 0.3) {
    return color;
  }
  const target = {
    text: Math.max(1 - lightness, 0.75),
    surface: Math.min(1 - lightness, 0.22),
    line: Math.min(Math.max(1 - lightness, 0.4), 0.8),
  }[role];
  const scale = (v) => {
    const mid = (max + min) / 2;
    return Math.min(255, Math.max(0, target * 255 + (v - mid)));
  };
  return { r: scale(r), g: scale(g), b: scale(b), alpha };
}

function mapColor(color, role) {
  const key = toHex(color);
  const named = TABLES[role][key];
  if (named) {
    return parse(named);
  }
  // A very light line is usually drawn in its surface's own color, to be invisible or nearly so;
  // give it that surface's dark value so it stays that way.
  if (role === 'line' && luminance(color) > 0.85) {
    return mapColor(color, 'surface');
  }
  if (color.alpha === 0) {
    return color;
  }
  unmapped.set(`${role} ${key}`, (unmapped.get(`${role} ${key}`) || 0) + 1);
  return fallback(color, role);
}

/** Maps every color inside a declaration value. Returns whether one was found. */
function mapColors(node, role) {
  let found = false;
  const walk = (value) => {
    if (Array.isArray(value)) {
      value.forEach(walk);
    } else if (value && typeof value === 'object') {
      if (value.type === 'rgb' && 'r' in value && 'alpha' in value) {
        Object.assign(value, mapColor(value, role));
        found = true;
        return;
      }
      Object.values(value).forEach(walk);
    }
  };
  walk(node);
  return found;
}

function propertyName(declaration) {
  if (declaration.property === 'unparsed') {
    return declaration.value.propertyId.property;
  }
  if (declaration.property === 'custom') {
    return declaration.value.name;
  }
  return declaration.property;
}

/** Shadows that lift a surface are dropped in dark mode; rings and hairlines stay. */
function flattenShadows(declaration) {
  if (declaration.property !== 'box-shadow' || !Array.isArray(declaration.value)) {
    return;
  }
  let ringed = false;
  for (const shadow of declaration.value) {
    const blur = shadow.blur?.value?.value ?? 0;
    if (!shadow.inset && blur > 0) {
      if (ringed) {
        Object.assign(shadow.color, { alpha: 0 });
      } else {
        // The first lifting shadow becomes the hairline that edges a flat dark card.
        ringed = true;
        const zero = { type: 'value', value: { unit: 'px', value: 0 } };
        shadow.xOffset = zero;
        shadow.yOffset = zero;
        shadow.blur = zero;
        shadow.spread = { type: 'value', value: { unit: 'px', value: 1 } };
        Object.assign(shadow.color, parse(DARK.cardEdge));
      }
    }
  }
}

// lightningcss gives optional fields (a `var()`'s `from` and `fallback`) a null it then refuses to
// read back; leaving the field out means the same thing.
function dropNulls(value) {
  if (Array.isArray(value)) {
    value.forEach(dropNulls);
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      if (child === null) {
        delete value[key];
      } else {
        dropNulls(child);
      }
    }
  }
}

// Every declaration of a color property is copied, with or without a color in it, so the dark rules
// repeat the light cascade exactly. Copying only the colored ones would let a dark copy of an early
// rule (`border: 1px solid ...`) outrank a later light rule that changed the same property
// (`border-width: 0`, `box-shadow: none`, `color: inherit`), bringing back what that rule removed.
// Custom properties are copied only when they hold a color; the others need no dark value.
function darkDeclarations(list) {
  dropNulls(list);
  return list.filter((declaration) => {
    const name = propertyName(declaration);
    const role = roleOf(name);
    if (!role) {
      return false;
    }
    const hasColor = mapColors(declaration.value, role);
    flattenShadows(declaration);
    return hasColor || !name.startsWith('--');
  });
}

const PREFIX = [
  { type: 'type', name: 'html' },
  { type: 'class', name: 'dark-mode' },
];

function prefixSelector(selector) {
  const [first] = selector;
  if (first?.type === 'pseudo-class' && first.kind === 'root') {
    return [...PREFIX, ...selector.slice(1)];
  }
  if (first?.type === 'type' && first.name === 'html') {
    return [...PREFIX, ...selector.slice(1)];
  }
  return [...PREFIX, { type: 'combinator', value: 'descendant' }, ...selector];
}

// Rules the bundle cannot supply:
// - The Login.gov logo is inlined as SVG (NDS::InlineSvgComponent) with a navy wordmark that would
//   vanish on the dark page; draw the wordmark white, as the white logo does.
// - The official banner is the same navy as the primary button, which becomes IRS blue; as page
//   chrome it takes the IRS app's near-black chrome instead.
const EXTRA = [
  'html.dark-mode svg [fill="#112e51"]{fill:#fff}',
  `html.dark-mode .official-banner{background:${DARK.chrome}}`,
].join('');

// Elements that keep their light colors: a QR code must stay dark on light for every authenticator
// app to scan it.
const KEEP_LIGHT = /qr-?code/i;

const keepsLight = (selectors) =>
  selectors.some((selector) =>
    selector.some((part) => part.type === 'class' && KEEP_LIGHT.test(part.name)),
  );

// The same browser targets as the bundle (see @18f/identity-build-sass), so syntax is lowered alike.
const TARGETS = browserslistToTargets(
  browserslist(browserslist.loadConfig({ path: process.cwd() })),
);

const DROP = new Set([
  'font-face',
  'keyframes',
  'import',
  'namespace',
  'page',
  'property',
  'viewport',
]);

/**
 * The dark-mode stylesheet for a compiled NDS stylesheet.
 *
 * @param {string} source Compiled CSS.
 * @return {{ css: string, unmapped: Map<string, number> }} The dark CSS, and how often each color
 * without a table entry fell back to the formula.
 */
export function darkModeCss(source) {
  unmapped.clear();
  const { code } = transform({
    filename: 'nds_application.css',
    code: Buffer.from(source),
    minify: true,
    targets: TARGETS,
    errorRecovery: true,
    visitor: {
      Rule(rule) {
        if (DROP.has(rule.type)) {
          return [];
        }
        if (rule.type !== 'style') {
          return undefined;
        }
        if (keepsLight(rule.value.selectors)) {
          return [];
        }
        const block = rule.value.declarations;
        const declarations = darkDeclarations(block.declarations || []);
        const importantDeclarations = darkDeclarations(block.importantDeclarations || []);
        if (!declarations.length && !importantDeclarations.length && !rule.value.rules?.length) {
          return [];
        }
        rule.value.declarations = { declarations, importantDeclarations };
        rule.value.selectors = rule.value.selectors.map(prefixSelector);
        return rule;
      },
    },
  });

  const css = code.toString().replace(/@media[^{]*\{\}/g, '') + EXTRA;
  return { css, unmapped: new Map(unmapped) };
}

function build() {
  const { css, unmapped: fellBack } = darkModeCss(readFileSync(SOURCE, 'utf8'));
  const header =
    '/* Generated by scripts/build-nds-dark-mode.mjs from nds_application.css. Do not edit. */\n';
  writeFileSync(TARGET, header + css);

  if (process.argv.includes('--report')) {
    const rows = [...fellBack].sort((a, b) => b[1] - a[1]);
    const lines = rows.map(([key, count]) => `${String(count).padStart(4)}  ${key}`);
    process.stdout.write(`${rows.length} colors fell back to the formula:\n${lines.join('\n')}\n`);
  }
}

// Build only when run as a script, so tests can import darkModeCss.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--watch')) {
    if (existsSync(SOURCE)) {
      build();
    }
    watchFile(SOURCE, { interval: 500 }, () => existsSync(SOURCE) && build());
  } else {
    build();
  }
}
