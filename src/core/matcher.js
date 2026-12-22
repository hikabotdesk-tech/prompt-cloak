// Multi-string lookup shared by the repeat pass and the restorer. A regular
// expression with thousands of alternatives is far too slow for large documents.

export const foldAscii = (value) => value.replace(/[A-Z]+/g, (s) => s.toLowerCase());

const LONG = 8;
const SHORT = 2;

function addToTable(table, head, key) {
  let bucket = table.get(head);
  if (!bucket) {
    bucket = { keys: new Set(), lengths: [] };
    table.set(head, bucket);
  }
  bucket.keys.add(key);
  if (!bucket.lengths.includes(key.length)) bucket.lengths.push(key.length);
}

// Returns find(text, at, accept): the longest key starting at `at` for which
// accept(key, start, end) holds, or "".
export function createMatcher(keys) {
  const long = new Map();
  const short = new Map();
  const single = new Set();
  for (const key of keys) {
    if (key.length >= LONG) addToTable(long, key.slice(0, LONG), key);
    else if (key.length >= SHORT) addToTable(short, key.slice(0, SHORT), key);
    else if (key.length === 1) single.add(key);
  }
  for (const table of [long, short]) {
    for (const bucket of table.values()) bucket.lengths.sort((a, b) => b - a);
  }

  const search = (bucket, text, at, accept) => {
    for (const length of bucket.lengths) {
      if (at + length > text.length) continue;
      const slice = text.slice(at, at + length);
      if (bucket.keys.has(slice) && accept(slice, at, at + length)) return slice;
    }
    return "";
  };

  return (text, at, accept) => {
    let bucket = long.size > 0 ? long.get(text.slice(at, at + LONG)) : undefined;
    let found = bucket ? search(bucket, text, at, accept) : "";
    if (found) return found;
    bucket = short.get(text.slice(at, at + SHORT));
    found = bucket ? search(bucket, text, at, accept) : "";
    if (found) return found;
    const ch = text[at];
    return single.has(ch) && accept(ch, at, at + 1) ? ch : "";
  };
}

// Comparison form of a text: ASCII lower case, Markdown escapes removed and
// CRLF collapsed. `map[i]` is the original index of canonical character i
// (null when nothing was removed).
export function canonicalize(text) {
  if (!text.includes("\\") && !text.includes("\r")) return { text: foldAscii(text), map: null };
  const map = [];
  const pieces = [];
  let from = 0;
  const flush = (to) => {
    for (let i = from; i < to; i += 1) map.push(i);
    pieces.push(text.slice(from, to));
  };
  for (const m of text.matchAll(/\\(?=[_.\-[\]])|\r(?=\n)/g)) {
    flush(m.index);
    from = m.index + 1;
  }
  flush(text.length);
  return { text: foldAscii(pieces.join("")), map };
}
