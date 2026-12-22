// UI, privacy and security-policy tests. No dependencies, no real DOM.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { DICT, LANG_STORAGE_KEY, applyTranslations, detectLang, hasKey, t } from '../src/ui/i18n.js';
import {
  ImageLoadError, MAX_IMAGE_BYTES, MAX_IMAGE_EDGE, MAX_IMAGE_PIXELS, MAX_OUTPUT_PIXELS,
  MAX_SOURCE_EDGE, PIXEL_BLOCK, ScreenshotRedactor, exceedsSourceLimit, fitWithin, normalizeRect,
  pixelateBuffer, readImageDimensionsFromBytes
} from '../src/ui/redactor.js';
import { describeCloakStatus, escapeAction } from '../src/ui/decisions.js';
import { CARD_HEIGHT, CARD_URL, CARD_WIDTH, bucketOf, findExactSample, renderShareCard } from '../src/ui/export_card.js';
import { CATEGORIES, CloakVault, DEMO_SAMPLES, getSampleById, restoreFromAI } from '../src/core/index.js';
import * as core from '../src/core/index.js';
import { buildPortable, transformModule } from '../scripts/build-portable.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFileSync(path.join(ROOT, file), 'utf8').replace(/\r\n?/g, '\n');
const listJs = (dir) => readdirSync(path.join(ROOT, dir)).filter((n) => n.endsWith('.js')).map((n) => `${dir}/${n}`);

const html = read('index.html');
const appJs = read('src/ui/app.js');
const css = read('src/ui/style.css');
const uiModules = listJs('src/ui');
const runtimeFiles = [...listJs('src/core'), ...uiModules, 'index.html', 'src/ui/style.css'];
const PAGES = 'https://hikabotdesk-tech.github.io/prompt-cloak/';

const htmlIds = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
const idSet = new Set(htmlIds);
const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

/* ---------- i18n ---------- */

test('i18n: JA and EN have exactly the same keys and placeholders', () => {
  assert.deepEqual(Object.keys(DICT.en).sort(), Object.keys(DICT.ja).sort());
  for (const key of Object.keys(DICT.ja)) {
    assert.ok(DICT.ja[key].trim(), `empty JA string: ${key}`);
    assert.ok(DICT.en[key].trim(), `empty EN string: ${key}`);
    assert.deepEqual(placeholders(DICT.en[key]), placeholders(DICT.ja[key]), `placeholders differ: ${key}`);
  }
});

test('i18n: t() substitutes once, and detectLang prefers the saved choice', () => {
  assert.equal(t('en', 'raw.chars', { count: 3 }), '3 chars');
  assert.equal(t('en', 'dict.removeAria', { term: '{term}' }), 'Remove {term} from the blocklist');
  assert.equal(t('en', 'no.such.key'), 'no.such.key');
  assert.equal(hasKey('top.tagline'), true);
  assert.equal(hasKey('toString'), false);
  const storage = (value) => ({ getItem: (key) => (key === LANG_STORAGE_KEY ? value : null) });
  assert.equal(detectLang(storage('en'), { language: 'ja-JP' }), 'en');
  assert.equal(detectLang(storage(null), { language: 'ja-JP' }), 'ja');
  assert.equal(detectLang(storage('xx'), { language: 'fr-FR' }), 'en');
  assert.equal(detectLang({ getItem: () => { throw new Error('blocked'); } }, undefined), 'ja');
});

test('i18n: applyTranslations writes text and attributes only', () => {
  const node = (attrs) => ({
    textContent: '', attrs,
    getAttribute: (k) => attrs[k], setAttribute: (k, v) => { attrs[k] = v; }
  });
  const a = node({ 'data-i18n': 'raw.paste' });
  const b = node({ 'data-i18n-placeholder': 'raw.placeholder' });
  const root = {
    querySelectorAll: (selector) => [a, b].filter((n) => selector.slice(1, -1) in n.attrs)
  };
  applyTranslations(root, 'en');
  assert.equal(a.textContent, DICT.en['raw.paste']);
  assert.equal(b.attrs.placeholder, DICT.en['raw.placeholder']);
});

/* ---------- HTML <-> JS wiring ---------- */

function walkBody(visit) {
  const body = html.slice(html.indexOf('<body'), html.indexOf('</body>')).replace(/<!--[\s\S]*?-->/g, '');
  const voids = new Set(['meta', 'link', 'img', 'input', 'br', 'hr']);
  const stack = [];
  for (const [token, closing, name, rawAttrs, text] of body.matchAll(/<(\/?)([a-z0-9]+)((?:\s+[^\s=>]+(?:="[^"]*")?)*)\s*>|([^<]+)/gi)) {
    if (text !== undefined) {
      if (text.trim()) visit.text?.(text.trim(), stack.at(-1));
    } else if (closing) {
      assert.equal(stack.pop()?.name, name, `unbalanced ${token}`);
    } else {
      const attrs = Object.fromEntries([...rawAttrs.matchAll(/([^\s=]+)(?:="([^"]*)")?/g)].map((m) => [m[1], m[2] ?? '']));
      if (stack.length && stack.at(-1)) stack.at(-1).hasChild = true;
      const element = { name, attrs };
      visit.element?.(element);
      if (!voids.has(name)) stack.push(element);
    }
  }
}

test('index.html: every data-i18n key exists and the static Japanese matches the dictionary', () => {
  const translated = [];
  walkBody({
    element: (el) => {
      for (const [attr, target] of [['data-i18n-title', 'title'], ['data-i18n-placeholder', 'placeholder'], ['data-i18n-aria', 'aria-label']]) {
        if (attr in el.attrs) assert.equal(el.attrs[target], DICT.ja[el.attrs[attr]], `${attr}=${el.attrs[attr]}`);
        else if (target in el.attrs) assert.fail(`untranslated ${target} on <${el.name}>: ${el.attrs[target]}`);
      }
      if ('data-i18n' in el.attrs) translated.push(el);
    },
    text: (value, parent) => {
      const key = parent?.attrs['data-i18n'];
      if (key) assert.equal(value, DICT.ja[key], `static text for ${key}`);
      else assert.doesNotMatch(value, /[぀-ヿ一-鿿]/, `untranslated text: ${value}`);
    }
  });
  assert.ok(translated.length > 40);
  for (const el of translated) {
    assert.ok(DICT.ja[el.attrs['data-i18n']], `missing key ${el.attrs['data-i18n']}`);
    assert.ok(!el.hasChild, `data-i18n element must hold text only: ${el.attrs['data-i18n']}`);
  }
});

test('app.js: every translation key it asks for exists', () => {
  const sources = uiModules.map(read).join('\n');
  const literal = [...sources.matchAll(/(?:\btr|\btoast|setKey\(\w+,)\(?\s*'([a-z]+\.[A-Za-z0-9]+)'/g)].map((m) => m[1]);
  const anywhere = [...appJs.matchAll(/'((?:toast|top|cloaked|restored|raw|map|dict|trust|img)\.[A-Za-z0-9]+)'/g)].map((m) => m[1]);
  assert.ok(literal.length > 30);
  for (const key of [...literal, ...anywhere]) assert.ok(hasKey(key), `missing key ${key}`);
  for (const bucket of new Set(CATEGORIES.map(bucketOf))) assert.ok(hasKey(`sev.${bucket}`));
  const shotNames = /const names = \[([^\]]+)\]/.exec(appJs)[1].match(/\w+/g);
  for (const name of shotNames) assert.ok(hasKey(`shot.${name}`), `missing shot.${name}`);
});

test('index.html: ids are unique and every id the script touches exists', () => {
  assert.equal(htmlIds.length, idSet.size, 'duplicate id');
  const used = [...appJs.matchAll(/(?:\$\(|\bon\(|freshField\(|pasteInto\()'([A-Za-z][\w-]*)'/g)].map((m) => m[1]);
  assert.ok(used.length > 50);
  for (const id of used) assert.ok(idSet.has(id), `app.js uses missing id #${id}`);
  for (const m of html.matchAll(/(?:aria-controls|aria-labelledby|for|data-close)="([^"]+)"|href="#([^"]+)"/g)) {
    assert.ok(idSet.has(m[1] ?? m[2]), `dangling reference ${m[0]}`);
  }
});

test('index.html: sample buttons resolve to real samples', () => {
  const ids = [...html.matchAll(/data-sample="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(ids, DEMO_SAMPLES.map((s) => s.id));
  for (const id of ids) assert.ok(getSampleById(id));
});

test('UI modules import only real names, and only from the core barrel', () => {
  for (const file of uiModules) {
    for (const m of read(file).matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']+)'/g)) {
      if (!m[2].includes('core')) continue;
      assert.equal(m[2], '../core/index.js', `${file} must import from the core barrel`);
      for (const name of m[1].split(',').map((n) => n.trim()).filter(Boolean)) {
        assert.ok(name in core, `${file} imports missing core export ${name}`);
      }
    }
  }
});

/* ---------- security policy ---------- */

const cspOf = (document) => /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(document)[1];

test('CSP: index.html carries the exact strict policy before any resource', () => {
  assert.equal(cspOf(html), "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'none'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'");
  const meta = html.indexOf('http-equiv="Content-Security-Policy"');
  for (const marker of ['<link', '<script', '<img']) assert.ok(meta < html.indexOf(marker), `${marker} before CSP`);
  assert.match(html, /<meta name="referrer" content="no-referrer">/);
});

const BANNED = [
  /\binnerHTML\b/, /\bouterHTML\b/, /\binsertAdjacentHTML\b/, /\bdocument\s*\.\s*write/, /\beval\s*\(/,
  /new\s+Function\b/, /\bcreateContextualFragment\b/, /\bDOMParser\b/, /\bsrcdoc\b/,
  /\bXMLHttpRequest\b/, /\bWebSocket\b/, /\bsendBeacon\b/, /\bEventSource\b/, /\bRTCPeerConnection\b/,
  /\bimportScripts\b/, /\bserviceWorker\b/, /\bsessionStorage\b/, /\bindexedDB\b/, /document\s*\.\s*cookie/,
  /\bcaches\s*\./, /\bwindow\s*\.\s*open\b/
];

test('no dangerous DOM sinks, no network or persistence APIs', () => {
  for (const file of runtimeFiles) {
    const source = read(file);
    for (const pattern of BANNED) assert.doesNotMatch(source, pattern, `${file}: ${pattern}`);
  }
});

test('fetch exists only inside the user-clicked block test and targets .invalid', () => {
  // The UI copy names what the CSP blocks ("fetch/XHR"); that phrase is text, not a call.
  const code = (file) => read(file).replace(/fetch ?\/ ?XHR/g, '');
  const mentions = runtimeFiles.flatMap((file) => [...code(file).matchAll(/\bfetch\b/g)].map(() => file));
  assert.deepEqual(mentions, ['src/ui/app.js']);
  const start = appJs.indexOf('async function runLiveBlockTest()');
  const body = appJs.slice(start, appJs.indexOf('\n}\n', start));
  assert.match(body, /await fetch\('https:\/\/csp-proof\.invalid\/probe'/);
  assert.match(body, /securitypolicyviolation/, 'a DNS failure alone must not count as proof');
  assert.equal(appJs.match(/runLiveBlockTest/g).length, 2, 'only the definition and the button binding');
  assert.match(appJs, /on\('liveTestBtn', 'click', runLiveBlockTest\)/);
});

test('no external resources, inline styles or inline handlers', () => {
  for (const m of html.matchAll(/<(?:script|img|iframe|source|video|audio)\b[^>]*\ssrc="([^"]*)"/g)) {
    assert.doesNotMatch(m[1], /^(?:[a-z]+:)?\/\//i);
  }
  for (const m of html.matchAll(/<link\b[^>]*>/g)) {
    if (/rel="canonical"/.test(m[0])) continue;
    assert.doesNotMatch(m[0], /href="(?:[a-z]+:)?\/\//i, m[0]);
  }
  assert.doesNotMatch(css, /@import|url\(|@font-face/);
  assert.doesNotMatch(html, /\sstyle="|<style|\son[a-z]+="|javascript:/i);
  for (const m of html.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) assert.match(m[0], /rel="noopener noreferrer"/);
});

test('sensitive fields opt out of spell-check services and form restore', () => {
  const fields = [...html.matchAll(/<(?:textarea\b|input type="text")[^>]*>/g)].map((m) => m[0]);
  assert.equal(fields.length, 3);
  for (const field of fields) {
    assert.match(field, /spellcheck="false"/);
    assert.match(field, /autocomplete="off"/);
  }
});

test('localStorage is written only with the language and blocklist keys', () => {
  const writes = uiModules.flatMap((file) => [...read(file).matchAll(/localStorage\??\.setItem\(([^,]+),/g)].map((m) => m[1]));
  assert.deepEqual(writes.sort(), ['DICT_STORAGE_KEY', 'LANG_STORAGE_KEY']);
  assert.match(appJs, /const DICT_STORAGE_KEY = 'promptcloak\.customDict';/);
  assert.equal(LANG_STORAGE_KEY, 'promptcloak.lang');
});

test('OGP and Twitter cards point at the published site', () => {
  const meta = (name) => new RegExp(`<meta (?:property|name)="${name}" content="([^"]*)">`).exec(html)?.[1];
  assert.equal(meta('og:url'), PAGES);
  assert.equal(meta('twitter:url'), PAGES);
  assert.equal(meta('og:image'), `${PAGES}og-image.png`);
  assert.equal(meta('twitter:image'), `${PAGES}og-image.png`);
  assert.equal(meta('og:image:width'), '1600');
  assert.equal(meta('og:image:height'), '900');
  assert.equal(meta('twitter:card'), 'summary_large_image');
  for (const name of ['og:title', 'og:description', 'twitter:title', 'twitter:description']) assert.ok(meta(name), name);
});

/* ---------- redactor ---------- */

test('redactor: sizing and rectangle rounding', () => {
  assert.deepEqual(fitWithin(4800, 2400), { width: 4800, height: 2400, scaled: false });
  assert.deepEqual(fitWithin(6000, 4000), { width: 4242, height: 2828, scaled: true });
  assert.deepEqual(fitWithin(800, 600), { width: 800, height: 600, scaled: false });
  assert.deepEqual(normalizeRect({ x: 20.6, y: 10.2 }, { x: 3.4, y: 4.9 }, 100, 100), { x: 3, y: 4, w: 18, h: 7 });
  assert.deepEqual(normalizeRect({ x: -50, y: -50 }, { x: 500, y: 500 }, 100, 80), { x: 0, y: 0, w: 100, h: 80 });
  assert.deepEqual(normalizeRect({ x: 99, y: 79 }, { x: 99, y: 79 }, 100, 80, 14), { x: 86, y: 66, w: 14, h: 14 });
});

const rgba = (values) => Uint8ClampedArray.from(values.flatMap((v) => [v, v, v, 255]));

test('redactor: pixelation destroys detail and leaves no narrow sliver', () => {
  const width = PIXEL_BLOCK + 1;
  const ramp = rgba(Array.from({ length: width }, (_, i) => i * 10));
  pixelateBuffer(ramp, width, 1);
  assert.equal(new Set(ramp.filter((_, i) => i % 4 === 0)).size, 1, 'the 1px remainder must merge');
  const a = pixelateBuffer(rgba([0, 100]), 2, 1);
  const b = pixelateBuffer(rgba([100, 0]), 2, 1);
  assert.deepEqual(a, b, 'different originals give identical output');
});

function fakeDoc() {
  const ctx = new Proxy({}, { get: (target, key) => target[key] ?? (() => ({ data: new Uint8ClampedArray(4) })), set: (target, key, value) => { target[key] = value; return true; } });
  return { createElement: () => ({ width: 0, height: 0, getContext: () => ctx }) };
}

test('redactor: limits, undo/redo, and reset', async () => {
  const doc = fakeDoc();
  const canvas = { ...doc.createElement('canvas'), addEventListener() {} };
  const pad = new ScreenshotRedactor(canvas, { doc });
  await assert.rejects(pad.load({ size: MAX_IMAGE_BYTES + 1, type: 'image/png' }), (e) => e instanceof ImageLoadError && e.code === 'tooLarge');
  await assert.rejects(pad.load({ size: 10, type: 'image/svg+xml' }), (e) => e.code === 'unsupported');
  pad.loadCanvas({ width: 8000, height: 4000 });
  assert.ok(pad.downscaled);
  assert.ok(pad.width * pad.height <= MAX_OUTPUT_PIXELS);
  pad.addRect({ x: 1, y: 1, w: 5, h: 5 });
  pad.clear();
  assert.equal(pad.ops.length, 0);
  pad.undo();
  assert.equal(pad.ops.length, 1);
  pad.redo();
  assert.equal(pad.ops.length, 0);
  pad.reset();
  assert.equal(pad.hasImage, false);
  assert.equal(pad.canUndo, false);
  assert.equal(canvas.width, 0);
  await assert.rejects(pad.toBlob());
});

test('redactor: a tall phone screenshot keeps its width; both caps hold', () => {
  assert.deepEqual(fitWithin(1080, 9000), { width: 1080, height: 9000, scaled: false });
  for (const [w, h] of [[1440, 12000], [1000, 30000], [30000, 1000], [7000, 7000], [4001, 3001], [1, 40000]]) {
    const size = fitWithin(w, h);
    assert.ok(size.scaled, `${w}x${h}`);
    assert.ok(size.width >= 1 && size.height >= 1);
    assert.ok(Math.max(size.width, size.height) <= MAX_IMAGE_EDGE, `${w}x${h} edge`);
    assert.ok(size.width * size.height <= MAX_OUTPUT_PIXELS, `${w}x${h} area`);
  }
  assert.equal(fitWithin(1000, 30000).height, MAX_IMAGE_EDGE);
  assert.match(css, /\.canvas-wrap \{[^}]*max-height: 75vh;[^}]*overflow: auto;/);
  assert.doesNotMatch(/#redactCanvas \{[^}]*\}/.exec(css)[0], /max-height/);
});

const bytesOf = (...parts) => Uint8Array.from(parts.flatMap((part) =>
  (typeof part === 'string' ? [...part].map((c) => c.charCodeAt(0)) : part)));
const be = (value, size) => Array.from({ length: size }, (_, i) => Math.floor(value / 256 ** (size - 1 - i)) % 256);
const le = (value, size) => be(value, size).reverse();

const png = (w, h) => bytesOf('\x89PNG\r\n\x1a\n', be(13, 4), 'IHDR', be(w, 4), be(h, 4), [8, 6, 0, 0, 0]);
const jpeg = (w, h, sof = 0xc0) => bytesOf(
  [0xff, 0xd8],
  [0xff, 0xe1], be(2 + 300, 2), new Array(300).fill(0), // a long EXIF-like segment first
  [0xff, 0xc4], be(4, 2), [0, 0], // DHT shares the C0..CF range but is not a frame header
  [0xff, 0xff, sof], be(11, 2), [8], be(h, 2), be(w, 2), [1, 1, 0x11, 0]);
const gif = (w, h, frameW = w, frameH = h) => bytesOf(
  'GIF89a', le(w, 2), le(h, 2), [0x80, 0, 0], [0, 0, 0, 255, 255, 255], // 2-colour global table
  [0x21, 0xf9, 4, 0, 0, 0, 0, 0],
  [0x2c, 0, 0, 0, 0], le(frameW, 2), le(frameH, 2), [0]);
const webp = (chunk, payload) => bytesOf('RIFF', le(4 + 8 + payload.length, 4), 'WEBP', chunk, le(payload.length, 4), payload);
const webpLossy = (w, h) => webp('VP8 ', [0, 0, 0, 0x9d, 0x01, 0x2a, ...le(w, 2), ...le(h, 2)]);
const webpLossless = (w, h) => webp('VP8L', [0x2f, ...le((w - 1) + (h - 1) * 0x4000, 4), 0, 0, 0, 0, 0]);
const webpExtended = (w, h) => webp('VP8X', [0x10, 0, 0, 0, ...le(w - 1, 3), ...le(h - 1, 3)]);

test('redactor: PNG / JPEG / GIF / WebP sizes are read from the header bytes', () => {
  for (const [name, bytes] of [
    ['png', png(1080, 9000)], ['jpeg baseline', jpeg(1080, 9000)], ['jpeg progressive', jpeg(1080, 9000, 0xc2)],
    ['jpeg SOF15', jpeg(1080, 9000, 0xcf)], ['gif', gif(1080, 9000)], ['webp VP8', webpLossy(1080, 9000)],
    ['webp VP8L', webpLossless(1080, 9000)], ['webp VP8X', webpExtended(1080, 9000)]
  ]) {
    assert.deepEqual(readImageDimensionsFromBytes(bytes), { width: 1080, height: 9000 }, name);
    for (let length = 0; length < 12; length += 1) {
      assert.equal(readImageDimensionsFromBytes(bytes.subarray(0, length)), null, `${name} cut at ${length}`);
    }
  }
  assert.deepEqual(readImageDimensionsFromBytes(gif(1, 1, 30000, 20000)), { width: 30000, height: 20000 });
  assert.deepEqual(readImageDimensionsFromBytes(readFileSync(path.join(ROOT, 'og-image.png'))), { width: 1600, height: 900 });
  assert.equal(readImageDimensionsFromBytes(bytesOf('BM', new Array(60).fill(7))), null);
  assert.equal(readImageDimensionsFromBytes(bytesOf([0xff, 0xd8, 0xff, 0xda, 0, 2])), null);
});

test('redactor: oversized images are refused before anything is decoded', async () => {
  assert.equal(exceedsSourceLimit(MAX_SOURCE_EDGE, 2000), false);
  assert.equal(exceedsSourceLimit(MAX_SOURCE_EDGE + 1, 1), true);
  assert.equal(exceedsSourceLimit(10_000, MAX_IMAGE_PIXELS / 10_000 + 1), true);
  const doc = fakeDoc();
  const pad = new ScreenshotRedactor({ ...doc.createElement('canvas'), addEventListener() {} }, { doc });
  let decodes = 0;
  const previous = globalThis.createImageBitmap;
  globalThis.createImageBitmap = async () => { decodes += 1; return { width: 10, height: 10, close() {} }; };
  const blob = (bytes) => ({ size: bytes.length, type: 'image/png', arrayBuffer: async () => bytes.slice().buffer });
  try {
    for (const bomb of [png(60_000, 60_000), png(10, 20_001), jpeg(8000, 8000), gif(1, 1, 30000, 30000), webpExtended(16000, 16000)]) {
      await assert.rejects(pad.load(blob(bomb)), (e) => e instanceof ImageLoadError && e.code === 'tooLarge');
    }
    assert.equal(decodes, 0);
    assert.equal(await pad.load(blob(png(10, 10))), true);
    assert.equal(decodes, 1);
  } finally {
    globalThis.createImageBitmap = previous;
  }
});

test('redactor: only the first pointer draws; a second finger is ignored', () => {
  const doc = fakeDoc();
  const listeners = {};
  const canvas = {
    ...doc.createElement('canvas'),
    addEventListener: (type, handler) => { listeners[type] = handler; },
    getBoundingClientRect: () => ({ left: 0, top: 0, width: canvas.width, height: canvas.height }),
    getContext: doc.createElement('canvas').getContext
  };
  const pad = new ScreenshotRedactor(canvas, { doc });
  pad.loadCanvas({ width: 200, height: 100 });
  const send = (type, pointerId, x, y) =>
    listeners[type]({ pointerId, clientX: x, clientY: y, button: 0, preventDefault() {} });

  send('pointerdown', 1, 10, 10);
  send('pointerdown', 2, 150, 80);
  send('pointermove', 2, 190, 90);
  send('pointerup', 2, 190, 90);
  send('pointercancel', 2, 0, 0);
  send('lostpointercapture', 2, 0, 0);
  assert.equal(pad.ops.length, 0);
  send('pointermove', 1, 30, 30);
  send('pointerup', 1, 30, 30);
  assert.deepEqual(pad.ops, [{ x: 10, y: 10, w: 20, h: 20, mode: 'blackout' }]);

  // A finger that disappears without a pointerup must not block the next one.
  for (const [lost, next] of [['pointercancel', 3], ['lostpointercapture', 4]]) {
    send('pointerdown', next, 5, 5);
    send(lost, next, 5, 5);
    assert.equal(pad.drag, null);
    assert.equal(pad.activePointerId, null);
  }
  send('pointerdown', 9, 40, 40);
  send('pointerup', 9, 60, 60);
  assert.equal(pad.ops.length, 2);
});

/* ---------- UI decisions ---------- */

test('cloak status: anything unmasked or a failed round trip is a warning, never "safe"', () => {
  const result = (totalCount, enabledCount, extra = {}) => ({ stats: { totalCount, enabledCount, elapsedMs: 1.25 }, ...extra });
  const keys = (value) => value.messages.map((m) => m.key);
  assert.deepEqual(keys(describeCloakStatus(result(3, 3))), ['cloaked.status']);
  assert.deepEqual(keys(describeCloakStatus(result(0, 0))), ['cloaked.statusNone']);
  assert.equal(describeCloakStatus(result(3, 3, { roundTripOk: true })).warn, false);
  assert.equal(describeCloakStatus(result(3, 3, { roundTripOk: undefined })).warn, false);

  const partial = describeCloakStatus(result(5, 3));
  assert.equal(partial.warn, true);
  assert.deepEqual(partial.messages, [{ key: 'cloaked.statusPartial', params: { count: 3, off: 2 } }]);
  assert.deepEqual(keys(describeCloakStatus(result(2, 0))), ['cloaked.statusPartial'], 'all off is not "nothing found"');
  assert.deepEqual(keys(describeCloakStatus(result(3, 3, { roundTripOk: false }))), ['cloaked.statusRoundTrip']);
  assert.deepEqual(keys(describeCloakStatus(result(3, 2, { roundTripOk: false }))), ['cloaked.statusPartial', 'cloaked.statusRoundTrip']);
  for (const key of ['cloaked.status', 'cloaked.statusNone', 'cloaked.statusPartial', 'cloaked.statusRoundTrip']) assert.ok(hasKey(key), key);
  assert.match(css, /\.status\.is-warn \{[^}]*var\(--amber\)/);
});

test('escape: IME, repeats, dialogs and text fields never count towards a burn', () => {
  const press = (extra = {}) => ({ repeat: false, isComposing: false, target: { tagName: 'BODY' }, ...extra });
  assert.equal(escapeAction(press()), 'count');
  assert.equal(escapeAction(press({ target: undefined })), 'count');
  assert.equal(escapeAction(press({ isComposing: true })), 'ignore');
  assert.equal(escapeAction(press({ keyCode: 229 })), 'ignore');
  assert.equal(escapeAction(press({ repeat: true })), 'ignore');
  assert.equal(escapeAction(press(), true), 'ignore');
  for (const tagName of ['TEXTAREA', 'INPUT']) assert.equal(escapeAction(press({ target: { tagName } })), 'field');
});

test('claims: the badge, the labels and the README say only what the app does', () => {
  const readme = read('README.md');
  const i18n = read('src/ui/i18n.js');
  for (const source of [html, i18n, readme]) assert.doesNotMatch(source, /物理遮断|0 bytes|不可逆モザイク|Irreversible mosaic/);
  assert.equal(DICT.ja['top.trustSecure'], '🟢 CSPで外部通信を遮断 (fetch/XHR)');
  assert.equal(DICT.en['top.trustSecure'], '🟢 CSP blocks fetch/XHR');
  assert.equal(DICT.ja['img.pixelate'], '▦ モザイク（文字には非推奨）');
  assert.equal(DICT.en['img.pixelate'], '▦ Pixelate (not for text)');
  for (const lang of ['ja', 'en']) {
    for (const word of ['WebRTC', 'fetch/XHR']) assert.ok(DICT[lang]['trust.limitsBody'].includes(word), `${lang} ${word}`);
    for (const word of ['localStorage', 'hikabotdesk-tech.github.io', 'file://']) {
      assert.ok(DICT[lang]['dict.storageNote'].includes(word), `${lang} ${word}`);
    }
  }
  assert.doesNotMatch(readme, /60\+|sato@client\.jp|sk-proj-CLOAK_01(?!_REDACTED)/);
  for (const phrase of ['30+ high-precision patterns across 3 layers', 'sato@example.co.jp', 'sk-proj-CLOAK_01_REDACTED', '末尾オクテット', '単体の「田中」']) {
    assert.ok(readme.includes(phrase), phrase);
  }
});

/* ---------- share card ---------- */

function stubCanvas() {
  const texts = [];
  const methods = {
    measureText: (value) => ({ width: [...String(value)].length * 9 }),
    fillText: (value) => texts.push(String(value)),
    strokeText: (value) => texts.push(String(value)),
    createLinearGradient: () => ({ addColorStop() {} })
  };
  const ctx = new Proxy(methods, { get: (target, key) => (key in target ? target[key] : () => {}), set: (target, key, value) => { target[key] = value; return true; } });
  return { texts, canvas: { getContext: () => ctx } };
}

for (const lang of ['ja', 'en']) {
  test(`share card (${lang}): renders a built-in sample at 1600×900`, () => {
    const sample = DEMO_SAMPLES[0];
    const { canvas, texts } = stubCanvas();
    renderShareCard(canvas, sample.text, new CloakVault().cloak(sample.text), null, lang);
    assert.equal(canvas.width, CARD_WIDTH);
    assert.equal(canvas.height, CARD_HEIGHT);
    const all = texts.join('\n');
    for (const expected of [CARD_URL, 'PromptCloak', t(lang, 'card.step2'), t(lang, 'card.sampleNote')]) {
      assert.ok(all.includes(expected), expected);
    }
    assert.ok(all.includes('CLOAK'), 'cloaked column shows pseudonyms');
  });

  test(`share card (${lang}): never draws a character of user input`, () => {
    const secret = ['sk-', 'proj-', 'CanaryZq9Lm3Xv7Rt2Yp8Ws4Kd6Hn1Bf5'].join('');
    const raw = `株式会社秘密研究所の機密メモ canary-word\nkey=${secret}\nhost 192.168.77.99`;
    const vault = new CloakVault();
    const cloak = vault.cloak(raw);
    const restored = restoreFromAI(`private-reply-canary ${cloak.cloakedText}`, vault.getEntries());
    const { canvas, texts } = stubCanvas();
    renderShareCard(canvas, raw, cloak, restored, lang);
    const all = texts.join('\n');
    for (const forbidden of ['canary', 'Canary', '秘密研究所', '192.168', secret, cloak.cloakedText, ...cloak.entries.map((e) => e.cloakValue)]) {
      assert.ok(!all.includes(forbidden), `leaked: ${forbidden}`);
    }
    assert.ok(all.includes(t(lang, 'card.privateNote')));
    assert.ok(all.includes(CARD_URL));
  });
}

test('share card: a sample with a hostile reply or edited result still shows only sample data', () => {
  const sample = DEMO_SAMPLES[1];
  const { canvas, texts } = stubCanvas();
  const hostile = { restoredText: 'typed-canary', replacedSegments: [], replacedCount: 1 };
  const edited = { spans: [], cloakedSpans: [], cloakedText: 'typed-canary', stats: { elapsedMs: 1 } };
  renderShareCard(canvas, `${sample.text}\n`, edited, hostile, 'ja');
  assert.ok(!texts.join('\n').includes('typed-canary'));
  assert.equal(findExactSample(`${sample.text} and my own note`), null);
});

/* ---------- portable build ---------- */

const portable = await buildPortable(ROOT);
const portableScript = /<script>([\s\S]*)<\/script>/.exec(portable)[1];
const portableStyle = /<style>([\s\S]*?)<\/style>/.exec(portable)[1];
const hashOf = (value) => `'sha256-${createHash('sha256').update(value, 'utf8').digest('base64')}'`;

test('portable: hash-locked CSP and fully self-contained', () => {
  const csp = cspOf(portable);
  assert.equal(csp, `default-src 'none'; script-src ${hashOf(portableScript)}; style-src ${hashOf(portableStyle)}; img-src data: blob:; connect-src 'none'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`);
  assert.doesNotMatch(csp, /unsafe|http|\*/);
  const markup = portable.replace(portableScript, '').replace(portableStyle, '');
  assert.equal(markup.match(/<script\b/g).length, 1);
  assert.equal(markup.match(/<style\b/g).length, 1);
  assert.doesNotMatch(markup, /\ssrc="(?!data:)/);
  assert.doesNotMatch(markup, /<link\b(?![^>]*href="data:)/);
  assert.equal(portable.includes('\r'), false, 'CR would be normalised by the parser and break the hashes');
  for (const pattern of BANNED) assert.doesNotMatch(portable, pattern, String(pattern));
});

test('portable: build is deterministic and the bundler rejects syntax it cannot rewrite', async () => {
  assert.equal(await buildPortable(ROOT), portable);
  assert.throws(() => transformModule('src/a.js', 'export default 1;'), /unsupported/);
  assert.throws(() => transformModule('src/a.js', 'export let x = 1;'), /unsupported/);
  assert.throws(() => transformModule('src/a.js', "import x from './x.js';"), /unsupported/);
  assert.throws(() => transformModule('src/a.js', "await import('./x.js');"), /dynamic import/);
  assert.throws(() => transformModule('src/a.js', "import { a } from 'pkg';"), /relative/);
});

test('portable: several declarations in one export are refused, not silently dropped', () => {
  for (const source of [
    'export const a = 1, b = 2;',
    'export const a = 1,\n  b = 2;',
    'export const a = { x: 1 }, b = 2;',
    "export const a = 'x;', b = 2;",
    'export const a = /[;]/, b = 2;',
    'export const a = `p;${q}`, b = 2;',
    'export const a = 1 /* ; */, b = 2;',
    'export const a = 1 // ;\n  , b = 2;',
    'export const a = 6 / 2, b = 1 / 3;',
    'export const a = f(1), b = 2;'
  ]) {
    assert.throws(() => transformModule('src/a.js', source), /several declarations/, source);
  }
  for (const source of [
    'export const a = [1, 2];',
    'export const a = f(1, 2);',
    'export const a = { x: 1, y: 2 };',
    "export const a = 'x,y';",
    'export const a = /x,y/g;',
    'export const a = `p,${q(1, `r,${s}`)},t`;',
    'export const a = (b, c) => b + c;',
    'export const a = 1; // one, two\nconst c = 2, d = 3;',
    "export const a = s.replace(/'/g, ''); const c = 2, d = 3;"
  ]) {
    assert.doesNotThrow(() => transformModule('src/a.js', source), source);
  }
});

// Minimal stand-in for the DOM: enough to boot the bundled app and press its buttons.
function bootBundle() {
  const registry = new Map();
  const storage = new Map();
  const fake = (id = '') => {
    let text = '';
    const classes = new Set();
    const node = {
      id, children: [], listeners: {}, dataset: {}, style: {}, value: '', checked: false, hidden: false,
      selectionStart: 0, selectionEnd: 0, width: 0, height: 0,
      classList: {
        add: (name) => classes.add(name),
        remove: (name) => classes.delete(name),
        toggle: (name, on = !classes.has(name)) => { if (on) classes.add(name); else classes.delete(name); },
        contains: (name) => classes.has(name)
      },
      get textContent() { return this.children.length ? this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join('') : text; },
      set textContent(value) { text = String(value); this.children = []; },
      addEventListener(type, handler) { (this.listeners[type] ??= []).push(handler); },
      append(...items) { this.children.push(...items); },
      replaceChildren(...items) { text = ''; this.children = items; },
      cloneNode() { return fake(id); },
      replaceWith(next) { registry.set(id, next); },
      setAttribute() {}, getAttribute: () => null, removeAttribute() {}, remove() {}, focus() {}, scrollIntoView() {},
      querySelector: () => null, contains: () => false, getContext: () => ({})
    };
    return node;
  };
  const byId = (id) => {
    if (!idSet.has(id)) return null;
    if (!registry.has(id)) registry.set(id, fake(id));
    return registry.get(id);
  };
  const samples = DEMO_SAMPLES.map((sample) => Object.assign(fake(), { dataset: { sample: sample.id } }));
  const listeners = {};
  const document = {
    documentElement: fake(), body: fake(),
    getElementById: byId,
    querySelector: (selector) => (selector.startsWith('meta') ? { content: cspOf(portable) } : null),
    querySelectorAll: (selector) => (selector === '.sample-btn' ? samples : []),
    createElement: () => fake(), createDocumentFragment: () => fake(), createTextNode: (value) => String(value),
    addEventListener: (type, handler) => { (listeners[type] ??= []).push(handler); }
  };
  byId('optJapanese').checked = true;
  const localStorage = {
    getItem: (key) => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, String(value)),
    removeItem: (key) => storage.delete(key)
  };
  vm.runInNewContext(portableScript, {
    document, localStorage, URL,
    navigator: { language: 'ja-JP', onLine: true },
    location: { protocol: 'file:', href: 'file:///app.html', origin: 'null' },
    performance: { now: () => performance.now(), getEntriesByType: () => [] },
    setTimeout: (handler, ms) => { const timer = setTimeout(handler, ms); timer.unref(); return timer; },
    clearTimeout,
    getSelection: () => ({ isCollapsed: true, removeAllRanges() {} }),
    addEventListener() {}
  });
  const fire = (id, type, event = {}) => {
    for (const handler of byId(id).listeners[type] ?? []) handler({ preventDefault() {}, target: byId(id), ...event });
  };
  const escape = (event = {}) => {
    for (const handler of listeners.keydown) handler({ key: 'Escape', repeat: false, isComposing: false, ...event });
  };
  return { $: byId, fire, escape, storage };
}

test('portable bundle boots, round-trips, burns, and persists nothing sensitive', () => {
  const { $, fire, escape, storage } = bootBundle();
  assert.equal($('bootNotice').hidden, true);
  assert.match($('cloakedView').textContent, /10\.240\./);
  assert.doesNotMatch($('cloakedView').textContent, /192\.168\.10\.45|hokuriku-seiki|Hk9!vQ2mZx7p/);
  assert.ok(Number($('countSecret').textContent) > 0);

  fire('simulateBtn', 'click');
  assert.match($('restoredView').textContent, /192\.168\.10\.45/);

  escape();
  escape();
  for (const id of ['rawInput', 'aiReplyInput']) assert.equal($(id).value, '', id);
  for (const id of ['cloakedView', 'restoredView', 'rawHighlight', 'mappingList']) {
    assert.doesNotMatch($(id).textContent, /192\.168|10\.240|sato@|sk-proj/, id);
  }

  // A quick-cloaked selection may itself be a password: it must stay in memory.
  const input = $('rawInput');
  input.value = 'login with Tr0ub4dor-and-3 today';
  input.selectionStart = 11;
  input.selectionEnd = 26;
  fire('cloakSelectionBtn', 'click');
  assert.doesNotMatch($('cloakedView').textContent, /Tr0ub4dor/);
  assert.match($('cloakedView').textContent, /CUSTOM_TERM_A/);
  assert.deepEqual([...storage.keys()], []);

  // Adding from the dialog keeps the term in memory unless saving is explicitly chosen.
  $('dictInput').value = 'Project Nightjar';
  fire('dictAddBtn', 'click');
  assert.deepEqual([...storage.keys()], []);
  input.value = 'ship Project Nightjar and Project Bluebird';
  fire('optEntropy', 'change');
  assert.doesNotMatch($('cloakedView').textContent, /Nightjar/);

  $('dictPersist').checked = true;
  $('dictInput').value = 'Project Bluebird';
  fire('dictAddBtn', 'click');
  fire('langToggle', 'click');
  assert.deepEqual([...storage.keys()].sort(), ['promptcloak.customDict', 'promptcloak.lang']);
  assert.equal(storage.get('promptcloak.customDict'), '["Project Bluebird"]');

  // Burning forgets the memory-only terms, keeps the saved one and resets the opt-in.
  fire('burnBtn', 'click');
  assert.equal($('dictPersist').checked, false);
  $('rawInput').value = 'ship Project Nightjar and Project Bluebird';
  fire('optEntropy', 'change');
  assert.match($('cloakedView').textContent, /Nightjar/);
  assert.doesNotMatch($('cloakedView').textContent, /Bluebird/);
});

test('portable bundle: an unticked value warns, and Clear forgets the choice', () => {
  const { $, fire } = bootBundle();
  const status = $('cloakStatus');
  const sampleText = $('rawInput').value;
  assert.equal(status.classList.contains('is-warn'), false);

  const firstRow = $('mappingList').children[0].children[0];
  const toggle = firstRow.children[0];
  const rawValue = firstRow.children[2].textContent;
  toggle.checked = false;
  for (const handler of toggle.listeners.change) handler();
  assert.equal(status.classList.contains('is-warn'), true);
  assert.match(status.textContent, /伏せずに送信/);
  assert.doesNotMatch(status.textContent, /✅/);
  assert.ok($('cloakedView').textContent.includes(rawValue));

  fire('clearRawBtn', 'click');
  assert.equal(status.classList.contains('is-warn'), false);
  $('rawInput').value = sampleText;
  fire('optEntropy', 'change');
  assert.equal(status.classList.contains('is-warn'), false);
  assert.ok(!$('cloakedView').textContent.includes(rawValue), 'the value must be cloaked again');
});

test('portable bundle: Esc inside a text field or an IME conversion never burns', () => {
  const { $, escape } = bootBundle();
  const draft = $('rawInput').value;
  for (const event of [{ target: { tagName: 'TEXTAREA' } }, { target: { tagName: 'INPUT' } }, { isComposing: true }]) {
    for (let i = 0; i < 4; i += 1) escape(event);
    assert.equal($('rawInput').value, draft);
  }
  // One press outside, one inside, one outside: not two in a row.
  escape();
  escape({ target: { tagName: 'TEXTAREA' } });
  escape();
  assert.equal($('rawInput').value, draft);
  escape();
  assert.equal($('rawInput').value, '');
});

test('manual cloak edits hand the core the current original text', () => {
  assert.match(appJs, /updateCustomCloak\(entry\.tokenId, cloak\.value, \$\('rawInput'\)\.value\)/);
});

/* ---------- repository hygiene ---------- */

test('repository hygiene: licence, Pages marker, icon, zero dependencies, CI', () => {
  assert.match(read('LICENSE'), /MIT License/);
  assert.ok(existsSync(path.join(ROOT, '.nojekyll')));
  const icon = read('favicon.svg');
  assert.match(icon, /^<svg\b/);
  assert.doesNotMatch(icon, /<script|\son[a-z]+=|href=/i);
  const pkg = JSON.parse(read('package.json'));
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    assert.equal(Object.keys(pkg[field] ?? {}).length, 0, field);
  }
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci, /node --test tests\/\*\.test\.mjs/);
  assert.match(ci, /build-portable\.mjs --check/);
  assert.match(ci, /contents: read/);
});
