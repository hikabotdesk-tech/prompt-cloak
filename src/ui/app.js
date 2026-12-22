// PromptCloak UI wiring.
// Privacy rules: input, cloaked text, restored text and the vault live in memory only.
// The only persisted values are the display language and the blocklist terms the user explicitly
// chose to save. Added terms and cloaked selections may be secrets, so they stay in memory.
// All dynamic DOM is built with createElement / textContent.

import { CloakVault, buildSimulatedAiReply, getSampleById, restoreFromAI } from '../core/index.js';
import { LANG_STORAGE_KEY, applyTranslations, detectLang, t } from './i18n.js';
import { ImageLoadError, ScreenshotRedactor, createDemoScreenshotCanvas } from './redactor.js';
import { bucketOf, countByBucket, downloadShareCardPng, findExactSample } from './export_card.js';
import { describeCloakStatus, escapeAction } from './decisions.js';

const DICT_STORAGE_KEY = 'promptcloak.customDict';
const MAX_INPUT_CHARS = 200_000;
const MAX_TERM_CHARS = 80;
const MAX_TERMS = 200;
const MAX_MAPPING_ROWS = 300;
const INPUT_DEBOUNCE_MS = 150;
const DOUBLE_ESC_MS = 1200;
const DEFAULT_SAMPLE = 'incident-log';
const PROBE_HOST = 'csp-proof.invalid';

const $ = (id) => document.getElementById(id);

const state = {
  lang: detectLang(),
  vault: new CloakVault(),
  cloakResult: null,
  restoreResult: null,
  failure: null, // 'tooLong' | 'error' | null
  customDict: loadDictionary(),
  sessionTerms: [], // blocklist terms held in memory only, never persisted
  replySimulated: false,
  session: 0,
  timer: 0,
  toastTimer: 0,
  lastEsc: 0,
  lastFieldEsc: 0,
  violations: 0,
  redactor: null
};

const tr = (key, params) => t(state.lang, key, params);

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** Re-point an element at another dictionary key so language switches keep it right. */
function setKey(node, key) {
  node.setAttribute('data-i18n', key);
  node.textContent = tr(key);
}

function toast(key, params, { error = false } = {}) {
  const node = $('toast');
  // A modal dialog sits in the top layer, so the toast has to move into it to be visible.
  const host = document.querySelector('dialog[open]') ?? document.body;
  if (node.parentNode !== host) host.append(node);
  node.textContent = tr(key, params);
  node.classList.toggle('is-error', error);
  node.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => { node.hidden = true; }, 3200);
}

/* ---------- storage (language and blocklist only) ---------- */

function cleanTerm(value) {
  if (typeof value !== 'string') return null;
  const term = value.trim();
  if (term.length < 2 || term.length > MAX_TERM_CHARS || /[\r\n]/.test(term)) return null;
  return term;
}

function loadDictionary() {
  try {
    const parsed = JSON.parse(globalThis.localStorage.getItem(DICT_STORAGE_KEY) ?? '[]');
    if (!Array.isArray(parsed)) return [];
    return [...new Set(parsed.map(cleanTerm).filter(Boolean))].slice(0, MAX_TERMS);
  } catch {
    return [];
  }
}

function saveDictionary() {
  try {
    if (state.customDict.length) {
      globalThis.localStorage.setItem(DICT_STORAGE_KEY, JSON.stringify(state.customDict));
    } else {
      globalThis.localStorage.removeItem(DICT_STORAGE_KEY);
    }
    return true;
  } catch {
    return false;
  }
}

const allTerms = () => [...state.customDict, ...state.sessionTerms];

/* ---------- cloak / restore pipeline ---------- */

function cloakOptions() {
  return {
    strictEntropy: $('optEntropy').checked,
    detectJapaneseNames: $('optJapanese').checked,
    customDictionary: allTerms()
  };
}

function recompute({ keepMapping = false } = {}) {
  clearTimeout(state.timer);
  state.timer = 0;
  const raw = $('rawInput').value;
  state.cloakResult = null;
  state.failure = null;
  // Fail closed: if anything goes wrong there is no cloaked text to copy.
  if (raw.length > MAX_INPUT_CHARS) {
    state.failure = 'tooLong';
  } else if (raw) {
    try {
      state.cloakResult = state.vault.cloak(raw, cloakOptions());
    } catch {
      state.failure = 'error';
    }
  }
  if (state.replySimulated) fillSimulatedReply();
  renderRaw();
  renderCloaked();
  if (!keepMapping) renderMapping();
  restore();
}

function scheduleRecompute() {
  clearTimeout(state.timer);
  // Until the new text is processed, the previous result must not be copyable.
  state.cloakResult = null;
  state.timer = setTimeout(recompute, INPUT_DEBOUNCE_MS);
}

function flushPending() {
  if (state.timer) recompute();
}

function restore() {
  const reply = $('aiReplyInput').value;
  state.restoreResult = null;
  let failed = false;
  if (reply) {
    try {
      state.restoreResult = restoreFromAI(reply, state.vault.getEntries());
    } catch {
      failed = true;
    }
  }
  renderRestored(failed);
}

/* ---------- rendering ---------- */

function renderMarked(container, text, spans, describe, emptyKey) {
  container.classList.toggle('is-empty', !text);
  if (!text) {
    container.replaceChildren(document.createTextNode(tr(emptyKey)));
    return;
  }
  const fragment = document.createDocumentFragment();
  let cursor = 0;
  for (const span of spans) {
    if (span.start < cursor || span.end > text.length) continue;
    if (span.start > cursor) fragment.append(text.slice(cursor, span.start));
    const { className, title } = describe(span);
    const mark = element('mark', className, text.slice(span.start, span.end));
    if (title) mark.title = title;
    fragment.append(mark);
    cursor = span.end;
  }
  fragment.append(text.slice(cursor));
  container.replaceChildren(fragment);
}

function renderRaw() {
  const raw = $('rawInput').value;
  const spans = state.cloakResult?.spans ?? [];
  const counts = countByBucket(spans);
  $('countSecret').textContent = String(counts.secret);
  $('countPii').textContent = String(counts.pii);
  $('countEntity').textContent = String(counts.entity);
  $('rawCharCount').textContent = tr('raw.chars', { count: raw.length.toLocaleString('en-US') });
  renderMarked($('rawHighlight'), state.failure ? '' : raw, spans, (span) => ({
    className: `hl sev-${bucketOf(span.category)}${span.enabled === false ? ' is-off' : ''}`,
    title: span.category
  }), 'raw.xrayEmpty');
}

function renderCloaked() {
  const result = state.cloakResult;
  const status = $('cloakStatus');
  status.classList.toggle('is-error', Boolean(state.failure));
  status.classList.toggle('is-idle', !result && !state.failure);
  const summary = result && !state.failure ? describeCloakStatus(result) : null;
  status.classList.toggle('is-warn', Boolean(summary?.warn));
  if (state.failure) {
    status.textContent = tr(state.failure === 'tooLong' ? 'toast.tooLong' : 'cloaked.statusError');
  } else if (!result) {
    status.textContent = tr('cloaked.statusIdle');
  } else {
    status.textContent = summary.messages.map(({ key, params }) => tr(key, params)).join(' ');
  }
  renderMarked($('cloakedView'), result?.cloakedText ?? '', result?.cloakedSpans ?? [],
    (span) => ({ className: 'hl hl-cloak', title: span.category }), 'cloaked.empty');
  $('copyCloakedBtn').disabled = !result;
}

function renderRestored(failed = false) {
  const result = state.restoreResult;
  const status = $('restoreStatus');
  status.classList.toggle('is-error', failed);
  status.classList.toggle('is-idle', !result || result.replacedCount === 0);
  if (failed) status.textContent = tr('restored.statusError');
  else if (!result) status.textContent = tr('restored.statusIdle');
  else if (result.replacedCount === 0) status.textContent = tr('restored.statusNone');
  else status.textContent = tr('restored.status', { count: result.replacedCount, ms: result.elapsedMs.toFixed(1) });

  renderMarked($('restoredView'), result?.restoredText ?? '', result?.replacedSegments ?? [],
    (span) => ({ className: 'hl hl-restore', title: span.cloakValue }), 'restored.empty');

  const unmatched = result?.unmatchedTokens ?? [];
  $('unmatchedNote').hidden = unmatched.length === 0;
  $('unmatchedNote').textContent = unmatched.length
    ? tr('restored.unmatched', { count: unmatched.length, tokens: unmatched.slice(0, 8).join(', ') })
    : '';
  $('simNote').hidden = !state.replySimulated;
  $('copyRestoredBtn').disabled = !result;
}

function mappingRow(entry) {
  const bucket = bucketOf(entry.category);
  const row = element('li', `mapping-row sev-${bucket}${entry.enabled ? '' : ' is-off'}`);

  const toggle = element('input');
  toggle.type = 'checkbox';
  toggle.checked = entry.enabled;
  toggle.dataset.token = entry.tokenId;
  toggle.setAttribute('aria-label', tr('map.toggleAria', { value: entry.rawValue }));
  toggle.addEventListener('change', () => {
    state.vault.toggleEntry(entry.rawValue, toggle.checked);
    recompute();
    $('mappingList').querySelector(`input[data-token="${entry.tokenId}"]`)?.focus();
  });

  const tag = element('span', 'sev-tag', tr(`sev.${bucket}`));
  tag.title = entry.category;
  const raw = element('span', 'map-raw', entry.rawValue);
  raw.title = entry.rawValue;

  const cloak = element('input', 'map-cloak');
  cloak.type = 'text';
  cloak.value = entry.cloakValue;
  cloak.spellcheck = false;
  cloak.autocomplete = 'off';
  cloak.setAttribute('aria-label', tr('map.cloakAria', { value: entry.rawValue }));
  // A single-line input would silently drop the line breaks of a multi-line (PEM) cloak.
  cloak.readOnly = entry.cloakValue.includes('\n');
  cloak.addEventListener('change', () => {
    const current = state.vault.getEntries().find((item) => item.tokenId === entry.tokenId);
    if (!current) return; // burned while the field still had focus
    if (!state.vault.updateCustomCloak(entry.tokenId, cloak.value, $('rawInput').value)) {
      cloak.value = current.cloakValue;
      toast('toast.cloakRejected', undefined, { error: true });
      return;
    }
    cloak.value = cloak.value.trim();
    recompute({ keepMapping: true });
  });

  row.append(toggle, tag, raw, element('span', 'map-arrow', '→'), cloak,
    element('span', 'map-times', tr('map.times', { count: entry.occurrences })));
  if (!entry.enabled) row.append(element('span', 'map-off', tr('map.offWarn')));
  return row;
}

function renderMapping() {
  const entries = state.cloakResult?.entries ?? [];
  const fragment = document.createDocumentFragment();
  for (const entry of entries.slice(0, MAX_MAPPING_ROWS)) fragment.append(mappingRow(entry));
  $('mappingList').replaceChildren(fragment);
  $('mappingCount').textContent = tr('map.count', { count: entries.length });
  $('mappingEmpty').hidden = entries.length > 0;
  $('mappingMore').hidden = entries.length <= MAX_MAPPING_ROWS;
  $('mappingMore').textContent = tr('map.more', { count: Math.max(0, entries.length - MAX_MAPPING_ROWS) });
}

function dictionaryButton(labelKey, ariaKey, term, onClick) {
  const button = element('button', 'btn btn-ghost', tr(labelKey));
  button.type = 'button';
  button.setAttribute('aria-label', tr(ariaKey, { term }));
  button.addEventListener('click', onClick);
  return button;
}

function dictionaryItem(term, saved) {
  const item = element('li');
  const name = element('span', 'dict-term', term);
  const actions = element('div', 'dict-actions');
  if (!saved) {
    actions.append(
      element('span', 'badge badge-muted', tr('dict.sessionOnly')),
      dictionaryButton('dict.keep', 'dict.keepAria', term, () => {
        const key = saveTerm(term);
        toast(key, undefined, { error: key === 'toast.dictNotSaved' });
      }));
  }
  actions.append(dictionaryButton('dict.remove', 'dict.removeAria', term, () => {
    state.customDict = state.customDict.filter((other) => other !== term);
    state.sessionTerms = state.sessionTerms.filter((other) => other !== term);
    saveDictionary();
    renderDictionary();
    recompute();
    toast('toast.dictRemoved');
  }));
  item.append(name, actions);
  return item;
}

function renderDictionary() {
  const fragment = document.createDocumentFragment();
  for (const term of state.customDict) fragment.append(dictionaryItem(term, true));
  for (const term of state.sessionTerms) fragment.append(dictionaryItem(term, false));
  $('dictList').replaceChildren(fragment);
  const total = allTerms().length;
  $('dictEmpty').hidden = total > 0;
  $('dictBadge').textContent = String(total);
}

/** Persist a term because the user asked to. Returns the dictionary key of the message. */
function saveTerm(term) {
  state.sessionTerms = state.sessionTerms.filter((other) => other !== term);
  if (!state.customDict.includes(term)) state.customDict = [...state.customDict, term];
  const saved = saveDictionary();
  if (!saved) {
    // Storage refused it, so keep showing it as what it is: a memory-only term.
    state.customDict = state.customDict.filter((other) => other !== term);
    state.sessionTerms = [...state.sessionTerms, term];
  }
  renderDictionary();
  return saved ? 'toast.dictAdded' : 'toast.dictNotSaved';
}

function addFromDialog() {
  const input = $('dictInput');
  const term = cleanTerm(input.value);
  const persist = $('dictPersist').checked;
  const inMemory = state.sessionTerms.includes(term);
  let key;
  if (!term) key = 'toast.dictInvalid';
  else if (state.customDict.includes(term) || (inMemory && !persist)) key = 'toast.dictExists';
  else if (!inMemory && allTerms().length >= MAX_TERMS) key = 'toast.dictFull';
  else {
    if (persist) {
      key = saveTerm(term);
    } else {
      state.sessionTerms = [...state.sessionTerms, term];
      renderDictionary();
      key = 'toast.dictAddedSession';
    }
    input.value = '';
    state.vault.toggleEntry(term, true);
    recompute();
  }
  const added = ['toast.dictAdded', 'toast.dictAddedSession', 'toast.dictNotSaved'].includes(key);
  toast(key, undefined, { error: !added });
  input.focus();
}

/* ---------- actions ---------- */

function selectedPhrase() {
  const input = $('rawInput');
  if (input.selectionEnd > input.selectionStart) {
    return input.value.slice(input.selectionStart, input.selectionEnd);
  }
  const selection = globalThis.getSelection();
  const preview = $('rawHighlight');
  if (selection && !selection.isCollapsed
    && preview.contains(selection.anchorNode) && preview.contains(selection.focusNode)) {
    return selection.toString();
  }
  return '';
}

function quickCloak() {
  const phrase = selectedPhrase();
  if (!phrase) {
    toast('toast.selectFirst', undefined, { error: true });
    return;
  }
  const term = cleanTerm(phrase);
  if (!term) {
    toast('toast.selectionInvalid', undefined, { error: true });
    return;
  }
  if (!allTerms().includes(term)) {
    if (allTerms().length >= MAX_TERMS) {
      toast('toast.dictFull', undefined, { error: true });
      return;
    }
    state.sessionTerms = [...state.sessionTerms, term];
    renderDictionary();
  }
  state.vault.toggleEntry(term, true);
  recompute();
  toast('toast.quickCloaked');
}

async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const helper = element('textarea', 'visually-hidden');
    helper.value = text;
    helper.readOnly = true;
    document.body.append(helper);
    helper.select();
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    helper.value = '';
    helper.remove();
    return copied;
  }
}

async function copyText(text, successKey) {
  if (!text) {
    toast('toast.nothingToCopy', undefined, { error: true });
    return;
  }
  const copied = await writeClipboard(text);
  toast(copied ? successKey : 'toast.copyFailed', undefined, { error: !copied });
}

async function pasteInto(id) {
  const session = state.session;
  let text = '';
  try {
    text = await navigator.clipboard.readText();
  } catch {
    $(id).focus();
    toast('toast.pasteUnavailable', undefined, { error: true });
    return;
  }
  // A burn while the permission prompt was open must not be undone.
  if (session !== state.session || !text) return;
  $(id).value = text;
  if (id === 'rawInput') onRawEdited();
  else onReplyEdited();
  flushPending();
  toast('toast.pasted');
}

function onRawEdited() {
  if (state.replySimulated) {
    // The simulated reply belonged to the previous text.
    state.replySimulated = false;
    $('aiReplyInput').value = '';
    restore();
  }
  pressSample(null);
  scheduleRecompute();
}

function onReplyEdited() {
  state.replySimulated = false;
  restore();
}

function fillSimulatedReply() {
  if (!state.cloakResult) {
    $('aiReplyInput').value = '';
    state.replySimulated = false;
    return;
  }
  const sampleId = findExactSample($('rawInput').value)?.id;
  $('aiReplyInput').value = buildSimulatedAiReply(state.cloakResult, sampleId, state.lang);
}

function simulate() {
  flushPending();
  if (!state.cloakResult || !$('rawInput').value.trim()) {
    toast('toast.simulateEmpty', undefined, { error: true });
    return;
  }
  state.replySimulated = true;
  fillSimulatedReply();
  restore();
  showTab('restored');
  $('paneRestored').scrollIntoView({ block: 'nearest' });
  toast('toast.simulated');
}

function pressSample(id) {
  for (const button of document.querySelectorAll('.sample-btn')) {
    button.setAttribute('aria-pressed', String(button.dataset.sample === id));
  }
}

function loadSample(id) {
  const sample = getSampleById(id);
  if (!sample) return;
  state.vault.burn();
  state.replySimulated = false;
  $('aiReplyInput').value = '';
  $('rawInput').value = sample.text;
  pressSample(id);
  recompute();
  showTab('raw');
}

/** Replace a field with a fresh node so that its undo history cannot bring the text back. */
function freshField(id) {
  const old = $(id);
  // Resizing adds an inline style attribute, which the CSP would reject on the clone.
  old.removeAttribute('style');
  const node = old.cloneNode(false);
  node.value = '';
  old.replaceWith(node);
  node.value = '';
  return node;
}

function burnSession() {
  clearTimeout(state.timer);
  state.timer = 0;
  state.session += 1;
  state.vault.burn();
  state.sessionTerms = [];
  renderDictionary();
  state.cloakResult = null;
  state.restoreResult = null;
  state.failure = null;
  state.replySimulated = false;
  state.lastEsc = 0;
  state.lastFieldEsc = 0;
  freshField('rawInput').addEventListener('input', onRawEdited);
  freshField('aiReplyInput').addEventListener('input', onReplyEdited);
  $('dictInput').value = '';
  $('dictPersist').checked = false;
  $('imageFileInput').value = '';
  state.redactor.reset();
  globalThis.getSelection()?.removeAllRanges();
  pressSample(null);
  renderRaw();
  renderCloaked();
  renderMapping();
  renderRestored();
  showTab('raw');
  toast('toast.burned');
}

function showTab(name) {
  $('studio').dataset.activeTab = name;
  for (const tab of document.querySelectorAll('.tab')) {
    const selected = tab.dataset.tab === name;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
  }
}

function showMode(mode) {
  const image = mode === 'image';
  $('textStudio').hidden = image;
  $('imagePadSection').hidden = !image;
  $('modeTextBtn').setAttribute('aria-pressed', String(!image));
  $('modeImageBtn').setAttribute('aria-pressed', String(image));
}

/* ---------- image pad ---------- */

function updateImagePad() {
  const pad = state.redactor;
  const loaded = pad.hasImage;
  $('dropZone').hidden = loaded;
  $('canvasWrap').hidden = !loaded;
  $('undoBtn').disabled = !pad.canUndo;
  $('redoBtn').disabled = !pad.canRedo;
  $('clearImageBtn').disabled = !loaded || pad.ops.length === 0;
  for (const id of ['discardImageBtn', 'copyImageBtn', 'saveImageBtn']) $(id).disabled = !loaded;
  const badge = $('exifBadge');
  setKey(badge, loaded ? 'img.exifBadge' : 'img.exifPending');
  badge.classList.toggle('badge-emerald', loaded);
  badge.classList.toggle('badge-muted', !loaded);
  $('imageInfo').textContent = loaded
    ? `${tr('img.info', { width: pad.width, height: pad.height, count: pad.ops.length })} ${pad.downscaled ? tr('img.downscaled') : ''}`.trim()
    : '';
}

async function loadImage(file) {
  if (!file) return;
  showMode('image');
  try {
    if (await state.redactor.load(file)) {
      $('canvasWrap').scrollTop = 0;
      toast('toast.imageLoaded');
    }
  } catch (error) {
    const keys = { tooLarge: 'toast.imageTooLarge', unsupported: 'toast.imageUnsupported' };
    const key = (error instanceof ImageLoadError && keys[error.code]) || 'toast.imageFailed';
    toast(key, undefined, { error: true });
  }
}

function loadDemoShot() {
  const names = ['title', 'badge', 'colCompany', 'colPerson', 'colMail', 'colAmount', 'company1', 'company2',
    'company3', 'person1', 'person2', 'person3', 'keyLabel', 'hostLabel', 'note'];
  const labels = Object.fromEntries(names.map((name) => [name, tr(`shot.${name}`)]));
  state.redactor.loadCanvas(createDemoScreenshotCanvas(labels));
  $('canvasWrap').scrollTop = 0;
}

async function exportImage(action) {
  if (!state.redactor.hasImage) {
    toast('toast.noImage', undefined, { error: true });
    return;
  }
  try {
    if (action === 'copy') {
      await state.redactor.copyPng();
      toast('toast.imageCopied');
    } else {
      await state.redactor.downloadPng();
      toast('toast.imageSaved');
    }
  } catch {
    toast(action === 'copy' ? 'toast.imageCopyFailed' : 'toast.imageFailed', undefined, { error: true });
  }
}

function setTool(mode) {
  state.redactor.setMode(mode);
  $('toolBlackoutBtn').setAttribute('aria-pressed', String(mode === 'blackout'));
  $('toolPixelateBtn').setAttribute('aria-pressed', String(mode === 'pixelate'));
}

/* ---------- trust centre ---------- */

function cspDirectives() {
  const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  return (meta?.content ?? '').split(';').map((part) => part.trim()).filter(Boolean);
}

function resourceCounts() {
  const counts = { external: 0, local: 0 };
  for (const entry of performance.getEntriesByType('resource')) {
    let url;
    try {
      url = new URL(entry.name, location.href);
    } catch {
      continue;
    }
    if (url.protocol === 'file:') counts.local += 1;
    else if (/^(?:https?|wss?):$/.test(url.protocol)) {
      if (url.origin === location.origin) counts.local += 1;
      else if (url.hostname !== PROBE_HOST) counts.external += 1;
    }
  }
  return counts;
}

function updateTrustBadge() {
  const locked = cspDirectives().includes("connect-src 'none'");
  const clean = resourceCounts().external === 0;
  const badge = $('trustBadgeBtn');
  let key = 'top.trustSecure';
  if (!locked || !clean) key = 'top.trustWarn';
  else if (navigator.onLine === false) key = 'top.trustOffline';
  setKey(badge, key);
  badge.classList.toggle('is-warn', key === 'top.trustWarn');
  badge.classList.toggle('is-offline', key === 'top.trustOffline');
}

function renderTrust() {
  const directives = cspDirectives();
  const list = directives.length ? directives : [tr('trust.cspMissing')];
  $('cspDirectives').replaceChildren(...list.map((line) => element('li', '', line)));
  const counts = resourceCounts();
  $('resourceStats').replaceChildren(
    element('li', '', tr('trust.resExternal', { count: counts.external })),
    element('li', '', tr('trust.resLocal', { count: counts.local })),
    element('li', '', tr('trust.violations', { count: state.violations }))
  );
  let keys = [];
  try {
    keys = Object.keys(globalThis.localStorage).filter((key) => key.startsWith('promptcloak.'));
  } catch {
    keys = [];
  }
  $('storageProof').textContent = keys.length
    ? tr('trust.storageKeys', { keys: keys.sort().join(', ') })
    : tr('trust.storageNone');
}

// The single deliberate network attempt in this app, run only by a button click in the trust
// dialog. It carries no user data, and success means the browser's CSP refused it.
async function runLiveBlockTest() {
  const button = $('liveTestBtn');
  const output = $('liveTestResult');
  button.disabled = true;
  output.className = 'test-result';
  output.textContent = tr('trust.testRunning');
  let directive = '';
  const onViolation = (event) => {
    if (String(event.blockedURI).includes(PROBE_HOST)) directive = event.effectiveDirective || event.violatedDirective;
  };
  document.addEventListener('securitypolicyviolation', onViolation);
  let reached = false;
  try {
    await fetch('https://csp-proof.invalid/probe', {
      mode: 'no-cors', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'
    });
    reached = true;
  } catch {
    reached = false;
  }
  // The violation event is queued separately from the rejected promise.
  await new Promise((resolve) => setTimeout(resolve, 300));
  document.removeEventListener('securitypolicyviolation', onViolation);
  // A failure alone proves nothing (the host does not exist), so require the CSP's own report.
  if (reached) {
    output.classList.add('is-fail');
    output.textContent = tr('trust.testAllowed');
  } else if (directive.startsWith('connect-src')) {
    output.classList.add('is-pass');
    output.textContent = tr('trust.testBlocked', { directive });
  } else {
    output.classList.add('is-unknown');
    output.textContent = tr('trust.testInconclusive');
  }
  button.disabled = false;
  renderTrust();
}

/* ---------- language ---------- */

function applyLanguage() {
  document.documentElement.lang = state.lang;
  document.title = tr('meta.title');
  applyTranslations(document, state.lang);
  for (const option of document.querySelectorAll('.lang-opt')) {
    option.classList.toggle('is-active', option.dataset.lang === state.lang);
  }
  if (state.replySimulated) fillSimulatedReply();
  renderRaw();
  renderCloaked();
  renderMapping();
  restore();
  renderDictionary();
  updateImagePad();
  updateTrustBadge();
  $('liveTestResult').textContent = '';
  if ($('trustModal').open) renderTrust();
}

function toggleLanguage() {
  state.lang = state.lang === 'ja' ? 'en' : 'ja';
  try {
    globalThis.localStorage.setItem(LANG_STORAGE_KEY, state.lang);
  } catch {
    // The choice just lasts for this tab.
  }
  applyLanguage();
}

/* ---------- wiring ---------- */

function on(id, type, handler) {
  $(id).addEventListener(type, handler);
}

function bindTextStudio() {
  on('rawInput', 'input', onRawEdited);
  on('aiReplyInput', 'input', onReplyEdited);
  for (const button of document.querySelectorAll('.sample-btn')) {
    button.addEventListener('click', () => {
      showMode('text');
      loadSample(button.dataset.sample);
      toast('toast.sampleLoaded');
    });
  }
  const tabs = [...document.querySelectorAll('.tab')];
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => showTab(tab.dataset.tab));
    tab.addEventListener('keydown', (event) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      if (!step) return;
      const next = tabs[(index + step + tabs.length) % tabs.length];
      showTab(next.dataset.tab);
      next.focus();
    });
  });
  on('optEntropy', 'change', () => recompute());
  on('optJapanese', 'change', () => recompute());
  // Keep the current selection alive while the button is pressed.
  on('cloakSelectionBtn', 'mousedown', (event) => event.preventDefault());
  on('cloakSelectionBtn', 'click', quickCloak);
  on('pasteRawBtn', 'click', () => pasteInto('rawInput'));
  on('pasteReplyBtn', 'click', () => pasteInto('aiReplyInput'));
  on('clearRawBtn', 'click', () => {
    // Also drop the mapping: an "off" choice made for this text must not leak into the next one.
    state.vault.burn();
    $('rawInput').value = '';
    onRawEdited();
    flushPending();
    toast('toast.cleared');
  });
  on('copyCloakedBtn', 'click', () => {
    flushPending();
    copyText(state.cloakResult?.cloakedText, 'toast.copiedPrompt');
  });
  on('copyRestoredBtn', 'click', () => copyText(state.restoreResult?.restoredText, 'toast.copiedRestored'));
  on('simulateBtn', 'click', simulate);
  on('shareCardBtn', 'click', async () => {
    flushPending();
    try {
      await downloadShareCardPng($('rawInput').value, state.cloakResult, state.restoreResult, state.lang);
      toast('toast.cardSaved');
    } catch {
      toast('toast.cardFailed', undefined, { error: true });
    }
  });
}

function bindImagePad() {
  state.redactor = new ScreenshotRedactor($('redactCanvas'), { onChange: updateImagePad });
  on('modeTextBtn', 'click', () => showMode('text'));
  on('modeImageBtn', 'click', () => showMode('image'));
  on('chooseImageBtn', 'click', () => $('imageFileInput').click());
  on('dropZone', 'click', () => $('imageFileInput').click());
  on('imageFileInput', 'change', (event) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    loadImage(file);
  });
  on('demoShotBtn', 'click', loadDemoShot);
  on('toolBlackoutBtn', 'click', () => setTool('blackout'));
  on('toolPixelateBtn', 'click', () => setTool('pixelate'));
  on('undoBtn', 'click', () => state.redactor.undo());
  on('redoBtn', 'click', () => state.redactor.redo());
  on('clearImageBtn', 'click', () => state.redactor.clear());
  on('discardImageBtn', 'click', () => state.redactor.reset());
  on('copyImageBtn', 'click', () => exportImage('copy'));
  on('saveImageBtn', 'click', () => exportImage('save'));
}

function bindDialogs() {
  on('trustBadgeBtn', 'click', () => {
    $('liveTestResult').textContent = '';
    renderTrust();
    updateTrustBadge();
    $('trustModal').showModal();
  });
  on('liveTestBtn', 'click', runLiveBlockTest);
  on('dictBtn', 'click', () => {
    $('dictPersist').checked = false;
    renderDictionary();
    $('dictModal').showModal();
    $('dictInput').focus();
  });
  on('dictAddBtn', 'click', addFromDialog);
  on('dictInput', 'keydown', (event) => {
    // Enter that only confirms an IME conversion must not submit.
    if (event.key !== 'Enter' || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    addFromDialog();
  });
  for (const button of document.querySelectorAll('[data-close]')) {
    button.addEventListener('click', () => $(button.dataset.close).close());
  }
  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.addEventListener('close', () => {
      const node = $('toast');
      if (node.parentNode === dialog) document.body.append(node);
    });
  }
}

function bindGlobal() {
  on('burnBtn', 'click', burnSession);
  on('langToggle', 'click', toggleLanguage);
  on('downloadPortableBtn', 'click', (event) => {
    if (location.protocol !== 'file:') return;
    event.preventDefault();
    toast('toast.portableAlready');
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      // Esc that closes a dialog or cancels an IME conversion does not count, and Esc inside a
      // text field never burns: mashing it to cancel Japanese input must not destroy the draft.
      const action = escapeAction(event, Boolean(document.querySelector('dialog[open]')));
      const now = performance.now();
      if (action !== 'count') {
        state.lastEsc = 0;
        if (action === 'field') {
          if (state.lastFieldEsc && now - state.lastFieldEsc < DOUBLE_ESC_MS) toast('toast.escInField');
          state.lastFieldEsc = now;
        }
        return;
      }
      if (state.lastEsc && now - state.lastEsc < DOUBLE_ESC_MS) {
        burnSession();
      } else {
        state.lastEsc = now;
        toast('toast.escAgain');
      }
      return;
    }
    if ($('imagePadSection').hidden || !(event.ctrlKey || event.metaKey)) return;
    const key = event.key.toLowerCase();
    if (key === 'z' && !event.shiftKey) state.redactor.undo();
    else if (key === 'y' || (key === 'z' && event.shiftKey)) state.redactor.redo();
    else return;
    event.preventDefault();
  });

  document.addEventListener('paste', (event) => {
    const data = event.clipboardData;
    const item = [...(data?.items ?? [])].find((entry) => entry.kind === 'file' && entry.type.startsWith('image/'));
    if (!item) return;
    // Office apps put both text and a picture on the clipboard: keep the text in text fields.
    const inField = event.target instanceof Element && event.target.closest('textarea, input');
    if (inField && data.types.includes('text/plain')) return;
    event.preventDefault();
    loadImage(item.getAsFile());
  });

  // Never let a dropped file navigate away from (and discard) the session.
  const hasFiles = (event) => [...(event.dataTransfer?.types ?? [])].includes('Files');
  document.addEventListener('dragover', (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    $('dropZone').classList.add('is-over');
  });
  document.addEventListener('dragleave', (event) => {
    if (!event.relatedTarget) $('dropZone').classList.remove('is-over');
  });
  document.addEventListener('drop', (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    $('dropZone').classList.remove('is-over');
    const file = [...event.dataTransfer.files].find((entry) => entry.type.startsWith('image/'));
    if (file) loadImage(file);
    else toast('toast.imageUnsupported', undefined, { error: true });
  });

  globalThis.addEventListener('online', () => {
    updateTrustBadge();
    toast('toast.online');
  });
  globalThis.addEventListener('offline', () => {
    updateTrustBadge();
    toast('toast.offline');
  });
  globalThis.addEventListener('load', updateTrustBadge);
  document.addEventListener('securitypolicyviolation', () => {
    state.violations += 1;
  });
}

function boot() {
  $('bootNotice').hidden = true;
  bindTextStudio();
  bindImagePad();
  bindDialogs();
  bindGlobal();
  showTab('raw');
  applyLanguage();
  loadSample(DEFAULT_SAMPLE);
}

boot();
