// 1600×900 share card for X.
//
// Privacy guarantee: not one character of user input is ever drawn on the card. Sample text is
// shown only when the input equals a built-in fictional sample, and even then it is rebuilt from
// the sample with a fresh vault, so nothing typed, edited or pasted by the user can reach it.
// Otherwise the card carries counts and placeholder bars only.

import { CloakVault, DEMO_SAMPLES, buildSimulatedAiReply, restoreFromAI } from '../core/index.js';
import { t } from './i18n.js';
import { saveBlob, timestampedName } from './redactor.js';

export const CARD_WIDTH = 1600;
export const CARD_HEIGHT = 900;
export const CARD_URL = 'hikabotdesk-tech.github.io/prompt-cloak';

const SANS = 'system-ui, "Segoe UI", "Hiragino Kaku Gothic ProN", "Yu Gothic UI", Meiryo, sans-serif';
const MONO = 'ui-monospace, "Cascadia Mono", Menlo, Consolas, "BIZ UDGothic", monospace';

const COLOR = {
  bg: '#070a10',
  card: '#101522',
  line: '#26314a',
  text: '#e6ebf5',
  muted: '#8d99b3',
  secret: '#f43f5e',
  pii: '#f97316',
  entity: '#eab308',
  emerald: '#34d399',
  sky: '#38bdf8'
};

const TINT = {
  secret: 'rgba(244,63,94,0.32)',
  pii: 'rgba(249,115,22,0.30)',
  entity: 'rgba(234,179,8,0.28)',
  cloak: 'rgba(56,189,248,0.26)',
  restore: 'rgba(52,211,153,0.30)'
};

const BUCKET_BY_CATEGORY = Object.freeze({
  API_KEY: 'secret',
  PRIVATE_KEY: 'secret',
  HIGH_ENTROPY: 'secret',
  NETWORK_ID: 'pii',
  PERSONAL_ID: 'pii',
  JP_ORG: 'entity',
  JP_PERSON: 'entity',
  JP_ADDRESS: 'entity',
  CUSTOM_TERM: 'entity'
});

/** UI risk group for a detector category: 'secret' | 'pii' | 'entity'. */
export function bucketOf(category) {
  return BUCKET_BY_CATEGORY[category] ?? 'secret';
}

export function countByBucket(spans) {
  const counts = { secret: 0, pii: 0, entity: 0 };
  for (const span of spans ?? []) counts[bucketOf(span.category)] += 1;
  return counts;
}

const normalizeText = (value) => String(value ?? '').replace(/\r\n?/g, '\n').trim();

export function findExactSample(rawText) {
  const text = normalizeText(rawText);
  return DEMO_SAMPLES.find((sample) => normalizeText(sample.text) === text) ?? null;
}

const safeCount = (value) => (Number.isFinite(value) && value > 0 ? Math.floor(value) : 0);

// Split text into lines, each as [{ text, mark }] segments according to the spans.
function toSegmentedLines(text, spans, markFor) {
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const lines = [];
  let offset = 0;
  for (const line of text.split('\n')) {
    const end = offset + line.length;
    const segments = [];
    let cursor = offset;
    for (const span of sorted) {
      const from = Math.max(span.start, cursor);
      const to = Math.min(span.end, end);
      if (to <= from) continue;
      if (from > cursor) segments.push({ text: text.slice(cursor, from), mark: null });
      segments.push({ text: text.slice(from, to), mark: markFor(span) });
      cursor = to;
    }
    if (cursor < end) segments.push({ text: text.slice(cursor, end), mark: null });
    lines.push(segments);
    offset = end + 1;
  }
  return lines;
}

const hasMark = (segments) => segments.some((segment) => segment.mark);

// Cut a long unmarked lead-in so the highlighted part stays inside the column.
function focusOnMark(segments, lead = 10) {
  const first = segments[0];
  if (!first || first.mark || first.text.length <= lead + 4 || !hasMark(segments)) return segments;
  return [{ text: `…${first.text.slice(-lead)}`, mark: null }, ...segments.slice(1)];
}

function buildDemoColumns(sample, lang) {
  const vault = new CloakVault();
  const cloak = vault.cloak(sample.text);
  const reply = buildSimulatedAiReply(cloak, sample.id, lang);
  const restored = restoreFromAI(reply, vault.getEntries());

  const rawLines = toSegmentedLines(sample.text, cloak.spans, (span) => bucketOf(span.category));
  const cloakedLines = toSegmentedLines(cloak.cloakedText, cloak.cloakedSpans, () => 'cloak');
  const picked = rawLines.map((line, i) => (hasMark(line) ? i : -1)).filter((i) => i >= 0).slice(0, 11);
  const restoredLines = toSegmentedLines(restored.restoredText, restored.replacedSegments, () => 'restore')
    .filter((line) => line.length > 0)
    .slice(0, 11);

  const result = {
    columns: [
      picked.map((i) => focusOnMark(rawLines[i])),
      picked.map((i) => focusOnMark(cloakedLines[i] ?? [])),
      restoredLines.map((line) => focusOnMark(line))
    ],
    counts: countByBucket(cloak.spans),
    cloaked: cloak.cloakedSpans.length,
    restored: restored.replacedCount,
    elapsed: cloak.stats.elapsedMs
  };
  vault.burn();
  return result;
}

function roundedRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function panel(ctx, x, y, w, h, r, fill, stroke) {
  roundedRect(ctx, x, y, w, h, r);
  ctx.fillStyle = fill;
  ctx.fill();
  if (stroke) {
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();
  }
}

function label(ctx, value, x, y, { size = 20, color = COLOR.text, weight = 400, family = SANS, align = 'left' } = {}) {
  ctx.font = `${weight} ${size}px ${family}`;
  ctx.fillStyle = color;
  ctx.textAlign = align;
  ctx.textBaseline = 'alphabetic';
  ctx.fillText(value, x, y);
}

function segmentedLine(ctx, segments, x, y, maxWidth) {
  ctx.font = `400 17px ${MONO}`;
  ctx.textAlign = 'left';
  ctx.textBaseline = 'alphabetic';
  const ellipsis = ctx.measureText('…').width;
  let cursor = x;
  for (const segment of segments) {
    const room = x + maxWidth - cursor;
    let value = segment.text.replace(/\t/g, '  ');
    let width = ctx.measureText(value).width;
    const truncated = width > room;
    if (truncated) {
      const chars = [...value];
      while (chars.length && ctx.measureText(chars.join('')).width > room - ellipsis) chars.pop();
      value = chars.join('');
      width = ctx.measureText(value).width;
    }
    if (segment.mark && value) {
      ctx.fillStyle = TINT[segment.mark];
      ctx.fillRect(cursor - 1, y - 17, width + 2, 23);
    }
    ctx.fillStyle = COLOR.text;
    ctx.fillText(truncated ? `${value}…` : value, cursor, y);
    cursor += width;
    if (truncated) break;
  }
}

// Fixed decorative layout (independent of the user's text) used instead of real content.
const BAR_ROWS = [
  [110, 190, 0], [70, 240, 1], [150, 120, 0], [90, 200, 1], [130, 150, 1],
  [60, 220, 0], [120, 180, 1], [180, 90, 0], [80, 210, 1], [140, 130, 0]
];

function placeholderBars(ctx, x, y, mark) {
  BAR_ROWS.forEach(([lead, chip, marked], row) => {
    const top = y + row * 34 - 14;
    ctx.fillStyle = 'rgba(141,153,179,0.28)';
    ctx.fillRect(x, top, lead, 14);
    ctx.fillStyle = marked ? TINT[mark(row)] : 'rgba(141,153,179,0.18)';
    ctx.fillRect(x + lead + 10, top - 4, chip, 22);
  });
}

function shield(ctx, x, y, size) {
  const k = size / 64;
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(k, k);
  const gradient = ctx.createLinearGradient(14, 10, 50, 54);
  gradient.addColorStop(0, COLOR.sky);
  gradient.addColorStop(0.55, '#818cf8');
  gradient.addColorStop(1, COLOR.emerald);
  ctx.beginPath();
  ctx.moveTo(32, 10);
  ctx.lineTo(50, 17.5);
  ctx.lineTo(50, 31.5);
  ctx.bezierCurveTo(50, 43.2, 42.3, 50.8, 32, 54.5);
  ctx.bezierCurveTo(21.7, 50.8, 14, 43.2, 14, 31.5);
  ctx.lineTo(14, 17.5);
  ctx.closePath();
  ctx.fillStyle = 'rgba(56,189,248,0.14)';
  ctx.fill();
  ctx.strokeStyle = gradient;
  ctx.lineWidth = 3;
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(23, 32.5);
  ctx.lineTo(29.2, 38.5);
  ctx.lineTo(41.5, 25.5);
  ctx.strokeStyle = COLOR.emerald;
  ctx.lineWidth = 3.6;
  ctx.lineCap = 'round';
  ctx.stroke();
  ctx.restore();
}

export function renderShareCard(canvas, rawText, cloakResult, restoreResult, lang = 'ja') {
  canvas.width = CARD_WIDTH;
  canvas.height = CARD_HEIGHT;
  const ctx = canvas.getContext('2d');
  const tr = (key, params) => t(lang, key, params);

  const sample = findExactSample(rawText);
  const demo = sample ? buildDemoColumns(sample, lang) : null;
  const spans = (cloakResult?.spans ?? []).filter((span) => span.enabled !== false);
  const counts = demo ? demo.counts : countByBucket(spans);
  const cloaked = safeCount(demo ? demo.cloaked : cloakResult?.cloakedSpans?.length);
  const restored = safeCount(demo ? demo.restored : restoreResult?.replacedCount);
  const elapsed = Number(demo ? demo.elapsed : cloakResult?.stats?.elapsedMs) || 0;

  ctx.fillStyle = COLOR.bg;
  ctx.fillRect(0, 0, CARD_WIDTH, CARD_HEIGHT);
  const glow = ctx.createLinearGradient(0, 0, CARD_WIDTH, 260);
  glow.addColorStop(0, 'rgba(56,189,248,0.16)');
  glow.addColorStop(1, 'rgba(52,211,153,0.10)');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, CARD_WIDTH, 176);

  shield(ctx, 44, 40, 100);
  label(ctx, 'PromptCloak', 164, 96, { size: 58, weight: 800 });
  label(ctx, tr('card.tagline'), 166, 138, { size: 26, color: COLOR.muted });

  const proof = tr('card.proof');
  ctx.font = `700 21px ${SANS}`;
  const proofWidth = Math.min(620, ctx.measureText(proof).width + 76);
  const proofX = CARD_WIDTH - 60 - proofWidth;
  panel(ctx, proofX, 64, proofWidth, 52, 26, 'rgba(52,211,153,0.12)', 'rgba(52,211,153,0.6)');
  ctx.beginPath();
  ctx.arc(proofX + 28, 90, 7, 0, Math.PI * 2);
  ctx.fillStyle = COLOR.emerald;
  ctx.fill();
  label(ctx, proof, proofX + 48, 98, { size: 21, weight: 700, color: '#a7f3d0' });

  const columns = [
    { title: tr('card.step1'), sub: tr('card.step1Sub'), color: COLOR.secret, mark: (row) => ['secret', 'pii', 'entity'][row % 3] },
    { title: tr('card.step2'), sub: tr('card.step2Sub'), color: COLOR.sky, mark: () => 'cloak' },
    { title: tr('card.step3'), sub: tr('card.step3Sub'), color: COLOR.emerald, mark: () => 'restore' }
  ];
  columns.forEach((column, i) => {
    const x = 60 + i * 510;
    panel(ctx, x, 192, 460, 528, 16, COLOR.card, COLOR.line);
    ctx.fillStyle = column.color;
    ctx.fillRect(x + 16, 192, 428, 4);
    label(ctx, column.title, x + 24, 244, { size: 30, weight: 800, color: column.color });
    label(ctx, column.sub, x + 24, 276, { size: 19, color: COLOR.muted });
    if (demo) {
      demo.columns[i].forEach((segments, row) => segmentedLine(ctx, segments, x + 24, 322 + row * 35, 412));
    } else {
      placeholderBars(ctx, x + 24, 326, column.mark);
    }
    if (i < 2) label(ctx, '→', x + 485, 468, { size: 40, weight: 700, color: COLOR.muted, align: 'center' });
  });

  const pills = [
    { text: `${tr('raw.countSecret')}  ${safeCount(counts.secret)}`, color: COLOR.secret },
    { text: `${tr('raw.countPii')}  ${safeCount(counts.pii)}`, color: COLOR.pii },
    { text: `${tr('raw.countEntity')}  ${safeCount(counts.entity)}`, color: COLOR.entity },
    { text: tr('card.statCloaked', { count: cloaked }), color: COLOR.sky },
    { text: tr('card.statRestored', { count: restored }), color: COLOR.emerald },
    { text: tr('card.statTime', { ms: elapsed.toFixed(1) }), color: COLOR.muted }
  ];
  let pillX = 60;
  for (const pill of pills) {
    ctx.font = `700 20px ${SANS}`;
    const width = ctx.measureText(pill.text).width + 36;
    panel(ctx, pillX, 744, width, 46, 23, COLOR.card, pill.color);
    label(ctx, pill.text, pillX + 18, 774, { size: 20, weight: 700 });
    pillX += width + 14;
  }

  label(ctx, demo ? tr('card.sampleNote') : tr('card.privateNote'), 60, 822, { size: 17, color: COLOR.muted });
  label(ctx, CARD_URL, 60, 868, { size: 32, weight: 800, color: COLOR.sky, family: MONO });
  label(ctx, tr('card.footer'), CARD_WIDTH - 60, 866, { size: 22, color: COLOR.muted, align: 'right' });
  ctx.textAlign = 'left';
  return canvas;
}

export async function downloadShareCardPng(rawText, cloakResult, restoreResult, lang = 'ja', doc = globalThis.document) {
  const canvas = doc.createElement('canvas');
  renderShareCard(canvas, rawText, cloakResult, restoreResult, lang);
  const blob = await new Promise((resolve, reject) => {
    canvas.toBlob((result) => (result ? resolve(result) : reject(new Error('PNG encoding failed'))), 'image/png');
  });
  const filename = timestampedName('promptcloak-card');
  saveBlob(blob, filename, doc);
  return filename;
}
