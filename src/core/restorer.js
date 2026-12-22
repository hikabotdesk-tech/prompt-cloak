// Restores real values in an AI reply with one longest-match pass.
import { canonicalize, createMatcher } from "./matcher.js";

// Pseudonym-shaped strings that survive restoration are reported to the user.
const LEFTOVER_RE = /[A-Za-z0-9_.-]{0,16}CLOAK_(?:[A-Z]{1,8}_)?[0-9]{2,}(?:_REDACTED)?|CUSTOM_TERM_[A-Z]{1,3}|(?:株式会社|合同会社|有限会社|\(株\)|（株）|㈱|\(有\)|（有）|㈲)サンプル[A-Z]{1,3}|サンプル[A-Z]{1,3}(?:株式会社|合同会社|有限会社|\(株\)|（株）|㈱|\(有\)|（有）|㈲|社)|担当者[A-Z]{1,3}(?![A-Za-z])|担当者(?:[ \t　][A-ZＡ-Ｚ]|[Ａ-Ｚ]{1,3})(?![A-Za-zＡ-Ｚａ-ｚ])|member_[0-9]{2,6}@company-[a-z]{1,3}\.example|cloak-(?:db|host)-[0-9]{2,6}(?:\.internal)?|cloak[_-](?:user|db)[_-][0-9]{2,6}|10\.2(?:4[0-9]|5[0-5])\.[0-9]{1,3}\.[0-9]{1,3}|fd00:c10a:[0-9a-f:]{1,30}|090-0000-[0-9]{4}|4000-0000-0000-[0-9]{4}|0000-0000-[0-9]{4}|〒000-[0-9]{4}/g;

const isDigit = (ch) => ch !== undefined && ch >= "0" && ch <= "9";
const isLetter = (ch) => ch !== undefined && /[A-Za-z]/.test(ch);

// Rejects matches that sit inside a longer word, e.g. ".4" within ".45" or
// "担当者A" within "担当者AB". A digit may touch a letter ("TEL090-…", "v10.…").
function hasCleanEdges(text, start, end, key) {
  const first = key[0];
  const last = key[key.length - 1];
  if (isDigit(first) && isDigit(text[start - 1])) return false;
  if (isDigit(last) && isDigit(text[end])) return false;
  // CLOAK_ tokens cannot be mistaken for part of a word.
  if (key.includes("cloak_")) return true;
  if (isLetter(first) && isLetter(text[start - 1])) {
    const escaped = text[start - 2] === "\\" && /[nrt]/.test(text[start - 1]);
    if (!escaped) return false;
  }
  return !(isLetter(last) && isLetter(text[end]));
}

// Every (cloak, real value) pair an entry stands for.
function* pairsOf(entry) {
  const { cloakValue, rawValue } = entry;
  yield { entry, cloakValue, rawValue };
  // An assistant often drops the brackets of a custom-term cloak.
  if (typeof cloakValue === "string" && /^\[CUSTOM_TERM_[A-Z]+\]$/.test(cloakValue)) {
    yield { entry, cloakValue: cloakValue.slice(1, -1), rawValue };
  }
  for (const part of entry.parts || []) {
    yield { entry, cloakValue: part.cloakValue, rawValue: part.rawValue };
  }
}

export function restoreFromAI(aiResponseText, entries) {
  const started = globalThis.performance.now();
  const text = typeof aiResponseText === "string" ? aiResponseText : "";
  const lookup = new Map();
  for (const entry of entries || []) {
    if (!entry || entry.enabled === false) continue;
    for (const pair of pairsOf(entry)) {
      if (typeof pair.cloakValue !== "string" || !pair.cloakValue || typeof pair.rawValue !== "string") continue;
      const key = canonicalize(pair.cloakValue).text;
      if (!lookup.has(key)) lookup.set(key, pair);
    }
  }

  const parts = [];
  const replacedSegments = [];
  const gaps = [];
  let cursor = 0;
  let length = 0;

  if (lookup.size > 0 && text) {
    const find = createMatcher(lookup.keys());
    const { text: canon, map } = canonicalize(text);
    const startOf = (i) => {
      if (!map) return i;
      // Take the Markdown escape of the first character along with it.
      return text[map[i] - 1] === "\\" && (i === 0 || map[i - 1] < map[i] - 1) && /[_.\-[\]]/.test(canon[i])
        ? map[i] - 1
        : map[i];
    };
    const endOf = (i) => (map ? map[i - 1] + 1 : i);
    const accept = (key, s, e) => hasCleanEdges(text, startOf(s), endOf(e), key);
    let at = 0;
    while (at < canon.length) {
      const key = find(canon, at, accept);
      if (!key) {
        at += 1;
        continue;
      }
      const { entry, cloakValue, rawValue } = lookup.get(key);
      const from = startOf(at);
      const to = endOf(at + key.length);
      const before = text.slice(cursor, from);
      gaps.push(before);
      parts.push(before, rawValue);
      const start = length + before.length;
      length = start + rawValue.length;
      replacedSegments.push({
        start,
        end: length,
        tokenId: entry.tokenId,
        category: entry.category,
        severity: entry.severity,
        cloakValue,
        rawValue,
        matched: text.slice(from, to),
      });
      cursor = to;
      at += key.length;
    }
  }
  const rest = text.slice(cursor);
  gaps.push(rest);
  parts.push(rest);

  const unmatched = new Set();
  for (const gap of gaps) {
    for (const m of gap.replace(/\\(?=[_.\-[\]])/g, "").matchAll(LEFTOVER_RE)) unmatched.add(m[0]);
  }

  return {
    restoredText: parts.join(""),
    replacedCount: replacedSegments.length,
    replacedSegments,
    unmatchedTokens: [...unmatched],
    elapsedMs: globalThis.performance.now() - started,
  };
}
