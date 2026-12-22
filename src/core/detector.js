// PromptCloak detection engine. Pure ES module: no DOM, no storage, no network.
import { createMatcher } from "./matcher.js";
//
// ReDoS rule for this file: every pattern is either bounded or consumes a single
// character class once, starts only at a token boundary (or at a literal), and
// has no ambiguous nested quantifiers. Where a match may be longer than the
// bounded pattern, it is extended with a plain loop and the scan resumes after it.

export const SEVERITIES = Object.freeze(["critical", "high", "medium"]);

export const CATEGORIES = Object.freeze([
  "API_KEY",
  "PRIVATE_KEY",
  "HIGH_ENTROPY",
  "NETWORK_ID",
  "PERSONAL_ID",
  "JP_ORG",
  "JP_PERSON",
  "JP_ADDRESS",
  "CUSTOM_TERM",
]);

function meta(id, severity, color, badgeBg) {
  return Object.freeze({ id, severity, color, badgeBg });
}

export const CATEGORY_META = Object.freeze({
  API_KEY: meta("API_KEY", "critical", "#f43f5e", "rgba(244,63,94,0.18)"),
  PRIVATE_KEY: meta("PRIVATE_KEY", "critical", "#ef4444", "rgba(239,68,68,0.18)"),
  HIGH_ENTROPY: meta("HIGH_ENTROPY", "critical", "#fb7185", "rgba(251,113,133,0.18)"),
  NETWORK_ID: meta("NETWORK_ID", "high", "#f97316", "rgba(249,115,22,0.18)"),
  PERSONAL_ID: meta("PERSONAL_ID", "high", "#fb923c", "rgba(251,146,60,0.18)"),
  JP_ORG: meta("JP_ORG", "medium", "#eab308", "rgba(234,179,8,0.18)"),
  JP_PERSON: meta("JP_PERSON", "medium", "#facc15", "rgba(250,204,21,0.18)"),
  JP_ADDRESS: meta("JP_ADDRESS", "medium", "#fde047", "rgba(253,224,71,0.18)"),
  CUSTOM_TERM: meta("CUSTOM_TERM", "critical", "#c084fc", "rgba(192,132,252,0.18)"),
});

export function shannonEntropy(str) {
  if (typeof str !== "string" || str.length === 0) return 0;
  const counts = new Map();
  let total = 0;
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
    total += 1;
  }
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / total;
    bits -= p * Math.log2(p);
  }
  return bits;
}

export function isValidLuhn(digits) {
  if (typeof digits !== "string" || !/^[0-9]{13,19}$/.test(digits)) return false;
  if (/^([0-9])\1+$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

export function isValidJapanMyNumber(digits) {
  if (typeof digits !== "string" || !/^[0-9]{12}$/.test(digits)) return false;
  if (/^([0-9])\1+$/.test(digits)) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n += 1) {
    const p = digits.charCodeAt(11 - n) - 48;
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const check = rem <= 1 ? 0 : 11 - rem;
  return check === digits.charCodeAt(11) - 48;
}

export const JP_STOPWORDS = new Set([
  "お客様", "お客", "皆様", "皆", "各位", "関係各位", "ご担当者", "担当者", "担当",
  "弊社", "貴社", "御社", "当社", "自社", "他社", "各社", "相手先", "取引先", "顧客", "先方",
  "株式会社", "合同会社", "有限会社", "一般社団法人", "医療法人",
  "代表取締役", "取締役", "社長", "副社長", "専務", "常務", "部長", "次長", "課長", "係長",
  "主任", "店長", "院長", "先生",
  "スタッフ", "メンバー", "ユーザー", "ユーザ", "クライアント", "パートナー", "チーム",
  "部署", "部門", "システム", "プロジェクト", "サンプル", "テスト", "ダミー",
  "東京都", "大阪府", "京都府", "北海道", "神奈川県", "愛知県", "福岡県",
  "日本", "国内", "海外", "社内", "社外", "本番", "開発", "検証", "環境",
]);

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const SEVERITY_RANK = { critical: 3, high: 2, medium: 1 };

const CLOAK_MARKER = /CLOAK_(?:PEM_|PASS_|SECRET_|TOKEN_)?[0-9]{2,}/;

// Same length as the input, so positions carry over to the original text.
// Full-width ASCII becomes ASCII; dash look-alikes only between digits, so that
// Japanese long vowels stay intact.
export function normalizeWidth(text) {
  if (!/[\u2010-\u2015\u2212\u30fc\u3000\uff01-\uff5e]/.test(text)) return text;
  return text
    .replace(/[\uff01-\uff5e]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(/\u3000/g, " ")
    .replace(/(?<=[0-9)])[\u2010-\u2015\u2212\u30fc](?=[0-9(])/g, "-");
}

function pushCandidate(out, category, ruleId, start, end, text) {
  if (end - start < 1) return;
  out.push({
    start,
    end,
    rawValue: text.slice(start, end),
    category,
    severity: CATEGORY_META[category].severity,
    ruleId,
    order: out.length,
  });
}

function extendWhile(text, end, charRe) {
  let i = end;
  while (i < text.length && charRe.test(text[i])) i += 1;
  return i;
}

function trimTrailing(text, start, end, charRe) {
  let i = end;
  while (i > start && charRe.test(text[i - 1])) i -= 1;
  return i;
}

// ---------------------------------------------------------------------------
// Layer 1: signatures
// ---------------------------------------------------------------------------

function isKeyLine(line) {
  if (!/^(?:[A-Za-z0-9+/=]|\\\/)+$/.test(line)) return false;
  if (line.length >= 16) return true;
  if (line.length < 4) return false;
  return /[=+/]/.test(line) || (/[0-9]/.test(line) && /[A-Z]/.test(line) && /[a-z]/.test(line));
}

// End of the Base64 block that follows a BEGIN line with no END line, or 0.
function truncatedPemEnd(text, from) {
  const gap = /(?:[ \t\r\n]|\\[rnt])*/y;
  const row = /(?:[^\r\n"'\\]|\\\/){0,200}/y;
  let pos = from;
  let end = 0;
  while (pos - from < 16384) {
    gap.lastIndex = pos;
    gap.exec(text);
    const start = gap.lastIndex;
    row.lastIndex = start;
    const line = row.exec(text)[0].trimEnd();
    if (isKeyLine(line)) end = start + line.length;
    else if (!/^(?:Proc-Type|DEK-Info|Version|Comment|Charset|MessageID|Hash):/.test(line)) break;
    pos = start + line.length;
  }
  return end;
}

function scanPem(text, out) {
  if (!text.includes("PRIVATE KEY")) return;
  const footers = [...text.matchAll(/-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g)];
  const heads = [...text.matchAll(/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g)];
  let f = 0;
  let consumed = 0;
  for (let i = 0; i < heads.length; i += 1) {
    const head = heads[i];
    if (head.index < consumed) continue;
    const bodyStart = head.index + head[0].length;
    const nextHead = i + 1 < heads.length ? heads[i + 1].index : text.length;
    while (f < footers.length && footers[f].index < bodyStart + 16) f += 1;
    const foot = footers[f];
    let end;
    if (foot && foot.index < nextHead && foot.index - bodyStart <= 8192) end = foot.index + foot[0].length;
    else end = truncatedPemEnd(text, bodyStart);
    if (!end) continue;
    consumed = end;
    if (!/\[CLOAK_PEM_[0-9]{2,}\]/.test(text.slice(bodyStart, end))) {
      pushCandidate(out, "PRIVATE_KEY", "pem_private_key", head.index, end, text);
    }
  }
}

const DB_SCHEMES = /^(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|rediss|amqp|amqps|mssql)$/;

// Splits "scheme://user:password@host[:port][/path]". Returns null without a password.
export function parseCredentialUri(uri) {
  const head = /^([A-Za-z][A-Za-z0-9+.-]{0,40}):\/\//.exec(uri);
  if (!head) return null;
  const rest = uri.slice(head[0].length);
  const cut = rest.search(/[/?#]/);
  let at = rest.slice(0, cut < 0 ? rest.length : cut).lastIndexOf("@");
  if (at < 0) {
    // An unencoded password may hold "/", "?" or "#". "host:8080/@scope" may not.
    at = rest.lastIndexOf("@");
    if (at < 0 || !/^[^:/?#@]{0,64}:(?![0-9]{1,5}[/?#])/.test(rest)) return null;
  }
  const info = rest.slice(0, at);
  const colon = info.indexOf(":");
  if (colon < 0 || colon === info.length - 1) return null;
  const after = rest.slice(at + 1);
  const authority = /^[^/?#]*/.exec(after)[0];
  if (!authority) return null;
  const hostPort = /^(\[[0-9A-Fa-f:.]*\]|[^:,]*)(:[0-9]{1,5})?/.exec(authority);
  const scheme = head[1].split("+")[0].toLowerCase();
  const path = /^\/([^/?#]*)/.exec(after.slice(authority.length));
  return {
    head: head[1],
    scheme,
    driver: head[1].slice(scheme.length),
    user: info.slice(0, colon),
    password: info.slice(colon + 1),
    host: hostPort[1],
    port: hostPort[2] || "",
    hosts: authority.split(",").map((h) => h.replace(/:[0-9]{1,5}$/, "")),
    database: path ? path[1] : "",
    authorityEnd: head[0].length + at + 1 + authority.length,
  };
}

function scanCredentialUris(text, out) {
  if (!text.includes("://")) return;
  const re = /[A-Za-z][A-Za-z0-9+.-]{1,30}:\/\//g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const bodyStart = m.index + m[0].length;
    let body = text.slice(bodyStart, bodyStart + 1024);
    for (const boundary of [body.search(/[\s'"<>`]/), body.indexOf("://")]) {
      if (boundary >= 0 && boundary < body.length) body = body.slice(0, boundary);
    }
    if (!body.includes("@")) continue;
    const parsed = parseCredentialUri(m[0] + body);
    if (!parsed) continue;
    const database = DB_SCHEMES.test(parsed.scheme);
    let end;
    if (database) {
      end = bodyStart + body.length;
      if (body.length === 1024) end = extendWhile(text, end, /[^\s'"<>`]/);
      end = trimTrailing(text, m.index, end, /[.,;)\]}`]/);
    } else {
      // Keep path and query readable; secrets inside them have their own rules.
      if (/^(?:\$\{.*\}|\$[A-Z_]+|<.*>|\{\{.*\}\}|\*+)$/.test(parsed.password)) continue;
      end = trimTrailing(text, m.index, m.index + parsed.authorityEnd, /[.,;)}]/);
    }
    re.lastIndex = Math.max(re.lastIndex, end);
    // Only a cloaked password marks a URI as already cloaked.
    if (CLOAK_MARKER.test(parsed.password)) continue;
    pushCandidate(out, "API_KEY", database ? "db_uri" : "url_credential", m.index, end, text);
  }
}

const B64URL = /[A-Za-z0-9_-]/;

// [ruleId, pattern, tail] — `tail` is the character class used to swallow the rest
// of an over-long token so that no suffix of a secret is left in the clear.
const TOKEN_RULES = [
  ["anthropic", /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,160}/g, B64URL],
  ["openai", /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,160}/g, B64URL],
  ["aws_access_key", /(?<![A-Za-z0-9])(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}/g, /[0-9A-Z]/],
  ["github", /(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,100}/g, /[A-Za-z0-9]/],
  ["github_pat", /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{22,120}/g, /[A-Za-z0-9_]/],
  ["google_api_key", /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}/g, B64URL],
  ["stripe", /(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,100}/g, /[0-9A-Za-z]/],
  ["slack", /(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{10,120}/g, /[0-9A-Za-z-]/],
  ["twilio", /(?<![A-Za-z0-9])SK[0-9a-f]{32}/g, /[0-9a-f]/],
  ["sendgrid", /(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}/g, B64URL],
  ["huggingface", /(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,80}/g, /[A-Za-z0-9]/],
  ["npm", /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,80}/g, /[A-Za-z0-9]/],
  ["jwt", /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,1024}/g, B64URL],
  ["slack_webhook", /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,20}\/B[A-Z0-9]{6,20}\/[A-Za-z0-9]{16,64}/g, /[A-Za-z0-9]/],
  ["azure_key", /(?<=(?<![A-Za-z0-9])(?:AccountKey|SharedAccessKey)=)[A-Za-z0-9+/]{20,512}={0,2}/g, /[A-Za-z0-9+/=]/],
];

function scanTokens(text, out) {
  for (const [ruleId, re, tail] of TOKEN_RULES) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const end = extendWhile(text, m.index + m[0].length, tail);
      re.lastIndex = end;
      const value = text.slice(m.index, end);
      if (CLOAK_MARKER.test(value)) continue;
      // A CSS class such as "sk-loading-indicator" is not a key.
      if (ruleId === "openai" && /^sk-[a-z]+(?:[-_]{1,2}[a-z]+)+$/.test(value)) continue;
      pushCandidate(out, "API_KEY", ruleId, m.index, end, text);
    }
  }

  const bearer = /(?<![A-Za-z0-9])Bearer\s{1,8}([A-Za-z0-9._~+/-]{20,256}={0,3})/g;
  let m;
  while ((m = bearer.exec(text)) !== null) {
    const start = m.index + m[0].length - m[1].length;
    let end = m.index + m[0].length;
    if (m[1].length >= 256) end = extendWhile(text, end, /[A-Za-z0-9._~+/=-]/);
    bearer.lastIndex = end;
    end = trimTrailing(text, start, end, /\./);
    if (CLOAK_MARKER.test(text.slice(start, end))) continue;
    pushCandidate(out, "API_KEY", "bearer", start, end, text);
  }
}

function scanEmails(text, out) {
  if (!text.includes("@")) return;
  const re = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9-])/g;
  for (const m of text.matchAll(re)) {
    if (/^member_[0-9]{2,}@company-[a-z]{1,3}\.example$/i.test(m[0]) || CLOAK_MARKER.test(m[0])) continue;
    pushCandidate(out, "PERSONAL_ID", "email", m.index, m.index + m[0].length, text);
  }
}

function isExcludedIpv4(ip) {
  // 10.240.x.x is a real private range: the vault avoids collisions itself.
  return ip === "0.0.0.0" || ip === "127.0.0.1" || ip === "255.255.255.255";
}

function parseIpv6(value) {
  if (value.includes(":::")) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const groups = [];
  for (const half of halves) {
    if (half === "") continue;
    for (const g of half.split(":")) {
      if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return false;
      groups.push(g);
    }
  }
  if (halves.length === 1) return groups.length === 8;
  return groups.length >= 2 && groups.length <= 7;
}

function scanIps(text, out) {
  const v4 = /(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![0-9]|\.[0-9])/g;
  for (const m of text.matchAll(v4)) {
    if (isExcludedIpv4(m[0])) continue;
    pushCandidate(out, "NETWORK_ID", "ipv4", m.index, m.index + m[0].length, text);
  }

  const v6 = /(?<![0-9A-Za-z_:.])[0-9A-Fa-f:]{2,45}(?![0-9A-Za-z_:]|\.[0-9])/g;
  for (const m of text.matchAll(v6)) {
    let value = m[0];
    if (value.endsWith(":") && !value.endsWith("::")) value = value.slice(0, -1);
    if (!parseIpv6(value) || /^fd00:c10a:/i.test(value)) continue;
    pushCandidate(out, "NETWORK_ID", "ipv6", m.index, m.index + value.length, text);
  }
}

const CLOAK_PHONE = /^090-0000-[0-9]{4}$/;

function countDigits(value) {
  let n = 0;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c >= 48 && c <= 57) n += 1;
  }
  return n;
}

function scanPhones(text, out) {
  const rules = [
    [/(?<![0-9-])0[0-9]{1,4}-[0-9]{1,4}-[0-9]{3,4}(?![0-9-])/g, 10, 11],
    [/(?<![0-9-])0[789]0[0-9]{8}(?![0-9-])/g, 11, 11],
    [/(?<![0-9+])\+81[- ]?[0-9][0-9 -]{6,12}[0-9](?![0-9])/g, 11, 12],
    // Unseparated landline. Letters before it mean an identifier, except "TEL"/"FAX".
    [/(?<![0-9A-Za-z_-]|[0-9]\.)0[1-9][0-9]{8}(?![0-9A-Za-z_-]|\.[0-9])/g, 10, 10],
    [/(?<=TEL|Tel|tel|FAX|Fax|fax)0[1-9][0-9]{8}(?![0-9])/g, 10, 10],
    [/(?<![0-9-])0[0-9]{1,4}\([0-9]{1,4}\)[ -]?[0-9]{3,4}(?![0-9-])/g, 10, 11],
    [/(?<![0-9])\(0[0-9]{1,4}\)[ -]?[0-9]{1,4}[ -]?[0-9]{3,4}(?![0-9-])/g, 10, 11],
    [/(?<![0-9-])0[0-9]{1,3} [0-9]{2,4} [0-9]{4}(?![0-9-])/g, 10, 11],
    [/(?<![0-9A-Za-z+])\+[1-9][0-9]{0,2}[ -](?:\([0-9]{1,4}\)[ -]?)?[0-9]{1,4}(?:[ -][0-9]{2,6}){1,4}(?![0-9])/g, 9, 15],
    [/(?<![0-9A-Za-z+])\+[1-9][0-9]{9,14}(?![0-9])/g, 10, 15],
  ];
  for (const [re, min, max] of rules) {
    for (const m of text.matchAll(re)) {
      const digits = countDigits(m[0]);
      if (digits < min || digits > max || CLOAK_PHONE.test(m[0])) continue;
      pushCandidate(out, "PERSONAL_ID", "phone", m.index, m.index + m[0].length, text);
    }
  }
}

function scanCards(text, out) {
  const groups = [];
  for (const m of text.matchAll(/[0-9]+/g)) {
    groups.push({ start: m.index, end: m.index + m[0].length, digits: m[0] });
  }
  const cleanStart = (i) => i === 0 || !/[A-Za-z0-9_.+]/.test(text[i - 1]);
  const cleanEnd = (i) => i >= text.length || !/^(?:[A-Za-z0-9_]|\.[0-9])/.test(text.slice(i, i + 2));

  let i = 0;
  while (i < groups.length) {
    const first = groups[i];
    let bestEnd = -1;
    let bestIndex = i;
    // Issuer prefixes start with 2-6; this also skips epoch-millisecond stamps.
    if (/^[2-6]/.test(first.digits) && cleanStart(first.start)) {
      if (first.digits.length >= 13) {
        if (cleanEnd(first.end) && isValidLuhn(first.digits)) bestEnd = first.end;
      } else if (first.digits.length === 4) {
        let digits = first.digits;
        let sep = "";
        for (let j = i + 1; j < groups.length; j += 1) {
          const prev = groups[j - 1];
          const next = groups[j];
          const between = text[prev.end];
          if (next.start !== prev.end + 1 || (between !== " " && between !== "-")) break;
          if (sep && between !== sep) break;
          sep = between;
          if (next.digits.length > 6) break;
          digits += next.digits;
          if (digits.length > 19) break;
          if (cleanEnd(next.end) && isValidLuhn(digits)) {
            bestEnd = next.end;
            bestIndex = j;
          }
        }
      }
    }
    if (bestEnd > 0 && !/^4000-0000-0000-[0-9]{4}$/.test(text.slice(first.start, bestEnd))) {
      pushCandidate(out, "PERSONAL_ID", "credit_card", first.start, bestEnd, text);
      i = bestIndex + 1;
    } else {
      i += 1;
    }
  }
}

function scanMyNumber(text, out) {
  const re = /(?<![A-Za-z0-9_.])(?<![0-9][ -])([0-9]{4})([ -]?)([0-9]{4})\2([0-9]{4})(?![A-Za-z0-9_]|[ -]?[0-9])/g;
  for (const m of text.matchAll(re)) {
    if (!isValidJapanMyNumber(m[1] + m[3] + m[4])) continue;
    pushCandidate(out, "PERSONAL_ID", "my_number", m.index, m.index + m[0].length, text);
  }
}

// ---------------------------------------------------------------------------
// Layer 2: structured key/value and Shannon entropy
// ---------------------------------------------------------------------------

const SECRET_KEYWORDS = [
  "secret", "token", "passwd", "password", "pwd", "apikey", "accesskey", "privatekey",
  "clientsecret", "authtoken", "webhooksecret", "signingkey", "dbpass", "masterkey",
  "encryptionkey", "passphrase", "credential", "authkey", "smtppass",
];
const STRONG_KEY_END = /(?:password|passwd|pwd|passphrase|secret|secretkey|apikey|token|credential|credentials|dbpass|smtppass|rootpass|userpass|adminpass|mysqlpass|redispass|mailpass|dbpw)$/;
const JAPANESE_KEY = /(?:パスワード|暗証番号|合言葉|シークレット|秘密鍵|トークン)$/;
const ENV_SUFFIX = /(?:production|prod|staging|stg|dev|test|local|[0-9]{1,4})$/;

// "strong" keys accept short values; "weak" ones need eight characters.
function keyKind(key) {
  const segments = key.split(/[_.-]+|(?<=[a-z0-9])(?=[A-Z])/).filter(Boolean).map((s) => s.toLowerCase());
  while (segments.length > 1 && ENV_SUFFIX.test(segments[segments.length - 1])) segments.pop();
  const last = segments[segments.length - 1] || "";
  const joined = segments.join("").replace(ENV_SUFFIX, "");
  if (last === "pass" || last === "pw" || STRONG_KEY_END.test(joined)) return "strong";
  const whole = key.toLowerCase().replace(/[_.-]/g, "");
  return SECRET_KEYWORDS.some((word) => whole.includes(word)) ? "weak" : null;
}

function isPlaceholder(value) {
  if (/^(?:true|false|null|none|undefined)$/i.test(value)) return true;
  if (value.includes("CLOAK_")) return true;
  if (/^(?:change[_-]?me[0-9]{0,4}!?|your[_-][A-Za-z_-]{1,60}|<[A-Za-z0-9_ .-]{0,60}>?)$/i.test(value)) return true;
  if (/^(?:example|sample|dummy|test)(?:[_-](?:key|token|secret|password|value))?$/i.test(value)) return true;
  if (/^[A-Za-z]{1,20}[_-]example$/i.test(value)) return true;
  if (/^(?:\{\{|\$\{)/.test(value)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(value)) return true;
  if (/^[*x•.]+$/i.test(value)) return true;
  return false;
}

const TYPE_WORDS = /^(?:string|number|boolean|bool|str|int|float|object|any|void|bytes|text|varchar|char|nil|await|new|async|function|return|typeof|require|import|yield|this|self)$/i;
const SHORT_VARIABLES = /^(?:value|data|input|token|result|response|config|options|props|state|item|empty|unset|hidden|required)$/i;

// True when "name(…)" closes at the end of the value (or later on the line), or
// the call is chained. "Hk9v(Q2mZx7p" is a password, not a call.
function isCall(text, start, valueEnd) {
  const open = /[A-Za-z_$][\w$]{0,80}(?:\.[A-Za-z_$][\w$]{0,80}){0,8}\(/y;
  open.lastIndex = start;
  if (!open.test(text)) return false;
  let depth = 0;
  const limit = Math.min(text.length, start + 300);
  for (let i = open.lastIndex - 1; i < limit; i += 1) {
    const c = text[i];
    if (c === "\n") break;
    if (c === "(") depth += 1;
    else if (c === ")") {
      depth -= 1;
      if (depth === 0) return text[i + 1] === "." || /^[;,)\]}]{0,8}$/.test(text.slice(i + 1, valueEnd));
    }
  }
  return false;
}

// Unquoted right-hand sides in source code are usually references, not literals.
function isCodeReference(value) {
  if (/^(?:process\.env|os\.environ|os\.getenv|import\.meta|env\.)/.test(value)) return true;
  if (/^[A-Za-z_]+(?:\.[A-Za-z_]+)+(?:\[.*)?$/.test(value)) return true;
  if (/^[A-Z][A-Za-z]*\[[A-Za-z_, ]*\]?$/.test(value)) return true;
  return false;
}

// Shared by the key/value and markup rules.
function isSecretValue(value, kind) {
  if (value.length < (kind === "strong" ? 4 : 8) || isPlaceholder(value)) return false;
  // A value without a single ASCII letter or digit is a label such as "未設定".
  return /[A-Za-z0-9]/.test(value);
}

function readQuoted(text, open) {
  const quote = text[open];
  const limit = Math.min(text.length, open + 8192);
  for (let i = open + 1; i < limit; i += 1) {
    const c = text[i];
    if (c === "\\") {
      i += 1;
    } else if (c === quote) {
      return i;
    } else if (c === "\n") {
      return -1;
    }
  }
  return -1;
}

// {\"password\":\"…\"}: the closing delimiter is the next backslash-quote.
function readEscapedQuoted(text, start) {
  const limit = Math.min(text.length, start + 8192);
  for (let i = start; i < limit; i += 1) {
    if (text[i] === "\n") return -1;
    if (text[i] === "\\" && text[i + 1] === '"') return i;
  }
  return -1;
}

const KEY_CHAR = "[A-Za-z0-9_.\\-\\p{sc=Katakana}\\p{sc=Han}ー]";
const KEY_RE = new RegExp(
  `(?<!${KEY_CHAR})(${KEY_CHAR}{2,80})(?:\\\\?["'])?\\]?[ \\t]{0,64}(?::=|=>|={1,3}|:)[ \\t]{0,64}`,
  "gu",
);

function scanKeyValue(text, out) {
  const keyRe = new RegExp(KEY_RE);
  const bare = /[^\s"'`、。「」]{1,8192}/y;
  let m;
  while ((m = keyRe.exec(text)) !== null) {
    let rawKey = m[1];
    let kind = JAPANESE_KEY.test(rawKey) ? "strong" : null;
    if (!kind) {
      // "本番DB_PASSWORD": Japanese glued to the front is not part of the key.
      rawKey = /[A-Za-z0-9_.-]*$/.exec(rawKey)[0];
      kind = rawKey ? keyKind(rawKey) : null;
    }
    if (!kind) continue;
    const key = rawKey.toLowerCase().replace(/[_.-]/g, "");

    let start = m.index + m[0].length;
    let end = -1;
    let quoted = false;
    const c = text[start];
    if (c === "\\" && text[start + 1] === '"') {
      start += 2;
      end = readEscapedQuoted(text, start);
      quoted = end >= 0;
    } else if (c === '"' || c === "'" || c === "`") {
      start += 1;
      end = readQuoted(text, start - 1);
      quoted = end >= 0;
    }
    if (end < 0) {
      bare.lastIndex = start;
      const value = bare.exec(text);
      if (!value) continue;
      end = start + value[0].length;
    }
    keyRe.lastIndex = Math.max(keyRe.lastIndex, end);
    const rawEnd = end;
    if (!quoted) {
      let value = text.slice(start, end);
      // Stop at an escaped line break, the next query parameter or trailing Japanese.
      const stops = [value.search(/\\[rn]/), value.search(/(?<=[\x21-\x7e])[\p{sc=Hiragana}\p{sc=Han}]/u)];
      if (text[m.index - 1] === "?" || text[m.index - 1] === "&") stops.push(value.indexOf("&"));
      for (const stop of stops) if (stop > 0 && stop < value.length) value = value.slice(0, stop);
      end = trimTrailing(text, start, start + value.length, /[,;)\]}>]/);
    }

    const value = text.slice(start, end);
    if (!isSecretValue(value, kind)) continue;
    if (/[^\x00-\x7f]/.test(rawKey) && /[^\x00-\x7f]/.test(value)) continue;
    if (/^[0-9]+$/.test(value) && /tokens$|count|limit|^max|^min|length|expir|ttl|timeout|size/.test(key)) continue;
    if (!quoted) {
      if (value === rawKey || TYPE_WORDS.test(value) || isCodeReference(value) || isCall(text, start, rawEnd)) continue;
      // "password === confirm" or "token = cookie;" name a variable.
      if (/^[A-Za-z_$]+$/.test(value) && (/==/.test(m[0]) || (value.length < 8 && /[;)]/.test(text[end] || "")))) continue;
      if (value.length < 8 && SHORT_VARIABLES.test(value)) continue;
      // "PASS: renders_header" is a test report, not a credential.
      if (rawKey === "PASS" && m[0].includes(":") && !/[0-9]/.test(value)) continue;
    }
    if (/pwd$/.test(key) && /^(?:\.{0,2}\/|[A-Za-z]:\\)/.test(value)) continue;
    pushCandidate(out, "API_KEY", "kv_secret", start, end, text);
  }
}

// <password>…</password> and similar markup.
function scanMarkup(text, out) {
  if (!text.includes("</")) return;
  const re = /<([A-Za-z_][\w.:-]{1,40})(?:[ \t][^<>\n]{0,100})?>([^<>\n]{1,1024})(?=<\/\1[ \t]{0,8}>)/g;
  for (const m of text.matchAll(re)) {
    const kind = keyKind(m[1].slice(m[1].lastIndexOf(":") + 1));
    const value = m[2].trim();
    if (!kind || !isSecretValue(value, kind)) continue;
    const start = m.index + m[0].length - m[2].length + m[2].indexOf(value);
    pushCandidate(out, "API_KEY", "markup_secret", start, start + value.length, text);
  }
}

// curl -u user:password
function scanCurlUser(text, out) {
  if (!text.includes("curl")) return;
  const re = /(?<![A-Za-z0-9-])(?:-u|--user)(?:=|[ \t]{1,8})["']?([^\s"':]{1,64}):([^\s"']{4,256})/g;
  for (const m of text.matchAll(re)) {
    if (!text.slice(Math.max(0, m.index - 600), m.index).includes("curl")) continue;
    const password = m[2];
    if (isPlaceholder(password) || (/^[0-9]+$/.test(m[1]) && /^[0-9]+$/.test(password))) continue;
    const end = m.index + m[0].length;
    pushCandidate(out, "API_KEY", "curl_user", end - password.length, end, text);
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Base64 secrets may contain "/", and so do file and URL paths.
function isPathLike(text, token, index) {
  if (token.length < 32 || token.startsWith("~") || token.includes("//")) return true;
  if (!/[A-Z]/.test(token) || !/[a-z]/.test(token) || !/[0-9]/.test(token)) return true;
  if (token.split("/").some((segment) => /^(?:[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{3,})$/.test(segment))) return true;
  let i = index;
  while (i > 0 && index - i < 300 && !/[\s"'<>=]/.test(text[i - 1])) i -= 1;
  return text.slice(i, index + 3).includes("://");
}

function scanEntropy(text, out, strict) {
  const re = /(?<![A-Za-z0-9+/_~-])[A-Za-z0-9+/_~-]{16,8192}={0,2}(?![A-Za-z0-9+/_~-])/g;
  for (const m of text.matchAll(re)) {
    const tok = m[0];
    if (!strict && tok.length < 24) continue;
    if (tok.includes("CLOAK_") || UUID_RE.test(tok)) continue;
    if (tok.includes("/") && isPathLike(text, tok, m.index)) continue;
    if (!/[0-9]/.test(tok) || !/[A-Za-z]/.test(tok)) continue;
    if (!strict && !(/[A-Z]/.test(tok) && /[a-z]/.test(tok))) continue;
    if (shannonEntropy(tok) < (strict ? 3.5 : 4.1)) continue;
    pushCandidate(out, "HIGH_ENTROPY", "entropy", m.index, m.index + tok.length, text);
  }
}

// ---------------------------------------------------------------------------
// Layer 3: Japanese business entities and the custom dictionary
// ---------------------------------------------------------------------------

const ORG_FORMS = "株式会社|合同会社|有限会社|合資会社|一般社団法人|一般財団法人|特定非営利活動法人|医療法人|学校法人|\\(株\\)|（株）|㈱|\\(有\\)|（有）|㈲";
const ORG_SUFFIX_FORMS = "株式会社|合同会社|有限会社|\\(株\\)|（株）|㈱|\\(有\\)|（有）|㈲";
const ORG_CHARS = "[\\p{sc=Han}\\p{sc=Katakana}A-Za-z0-9ー・＆&]";
const ORG_PREFIX_RE = new RegExp(
  `(${ORG_FORMS})([ \\t　]?)(${ORG_CHARS}{2,20}|\\p{sc=Hiragana}{2,10}${ORG_CHARS}{0,10})`,
  "gu",
);
const ORG_SUFFIX_RE = new RegExp(`(${ORG_CHARS}{2,20})(${ORG_SUFFIX_FORMS})`, "gu");
const ORG_FORM_RE = new RegExp(ORG_FORMS);
const ORG_NOT_A_NAME = /^(?:設立|登記|制度|形態|組織|向け|[・ー＆&])/;
const ORG_STEM_CUT = /代表取締役|取締役|社長|部長|課長|担当|御中|各位|様|殿/;
const ORG_LEAD_WORDS = ["本日", "今回", "先日", "上記", "下記", "同じく", "以下"];
// "(有)" also means "yes": these words are form fields, not company names.
const ORG_NOT_BEFORE_ABBREVIATION = /(?:添付|有無|備考|在庫|対応|必要|確認|該当|返信|変更|駐車場|送料|特典)$/;
// Sentence fragments that may follow a legal form without naming a company.
const HIRAGANA_NOT_A_NAME = /^(?:です|では|でも|での|でし|には|にて|にも|との|とは|から|まで|など|また|より|という|として|について|における|による|のよう|の(?!ぞ)|は(?![なる])|が|を|に|へ|も(?![みり])|や|で|と(?![もき])|か(?![えが])|な(?![かな])|なら|なの|だ|さん|さま|って|じゃ|ある|あり|いる|する|した|して|しま|され|この|その|あの|どの|こと|もの|ため|ほか)/;

// { form, suffix, stem } of a detected company name.
export function splitOrgName(raw) {
  const form = ORG_FORM_RE.exec(raw);
  if (!form) return { form: "", suffix: false, stem: raw };
  const suffix = form.index > 0;
  const stem = suffix ? raw.slice(0, form.index) : raw.slice(form[0].length);
  return { form: form[0], suffix, stem: stem.trim() };
}

// Cuts a hiragana company name at the particle that follows it.
function hiraganaStem(name) {
  const lead = /^\p{sc=Hiragana}+/u.exec(name);
  if (!lead) return name;
  if (HIRAGANA_NOT_A_NAME.test(name)) return "";
  const particle = /(?:の|は|が|を|に|で|と|へ|も|や|から|まで|より|です|さん|さま)/.exec(lead[0].slice(2));
  return particle ? name.slice(0, particle.index + 2) : name;
}

// Repeatedly removes the longest leading word found in `words` (2-12 chars each).
function stripLeading(value, words) {
  let current = value;
  for (;;) {
    let n = Math.min(12, current.length);
    while (n >= 2 && !words.has(current.slice(0, n))) n -= 1;
    if (n < 2) return current;
    current = current.slice(n);
  }
}

const STOPWORD_LIST = [...JP_STOPWORDS].filter((w) => w.length >= 2);
const ORG_STRIP = new Set([...STOPWORD_LIST.filter((w) => !/^(?:日本|東京都|大阪府|京都府|北海道|神奈川県|愛知県|福岡県|システム|テスト|開発|環境|海外|国内)$/.test(w)), ...ORG_LEAD_WORDS]);

function isOrgStem(stem) {
  if (stem.length < 2 || JP_STOPWORDS.has(stem)) return false;
  return !stem.startsWith("サンプル") && !ORG_NOT_A_NAME.test(stem);
}

function scanOrgs(text, out) {
  for (const m of text.matchAll(ORG_PREFIX_RE)) {
    const [, form, space, name] = m;
    let stem = hiraganaStem(name);
    const cut = stem.search(ORG_STEM_CUT);
    if (cut >= 0) stem = stem.slice(0, cut);
    if (!isOrgStem(stem)) continue;
    // "青空株式会社 営業窓口": the form belongs to the name before it.
    if (space && (/[\p{sc=Han}\p{sc=Katakana}A-Za-z0-9ー]/u.test(text[m.index - 1] || "") || /(?:窓口|担当|部|課|室|御中|一同)$/.test(stem))) continue;
    pushCandidate(out, "JP_ORG", "jp_org_prefix", m.index, m.index + form.length + space.length + stem.length, text);
  }
  for (const m of text.matchAll(ORG_SUFFIX_RE)) {
    const stem = stripLeading(m[1], ORG_STRIP);
    if (!isOrgStem(stem)) continue;
    if (m[2].length < 4 && ORG_NOT_BEFORE_ABBREVIATION.test(stem)) continue;
    const end = m.index + m[0].length;
    pushCandidate(out, "JP_ORG", "jp_org_suffix", end - m[2].length - stem.length, end, text);
  }
}

const HONORIFIC_RE = /代表取締役|副本部長|本部長|副社長|副部長|支店長|工場長|取締役|マネージャー|弁護士|税理士|部長|次長|課長|係長|社長|会長|専務|常務|室長|主任|店長|院長|先生|さん|様|氏|殿/g;
const ENDS_WITH_TITLE = /(?:代表取締役|本部長|取締役|マネージャー|弁護士|税理士|部長|次長|課長|係長|社長|会長|専務|常務|室長|主任|店長|院長|先生|様|殿|氏)$/;
const NAME_CHAR = /^[\p{sc=Han}\p{sc=Katakana}ー々]$/u;
const TITLE_INSIDE = /代表取締役|本部長|取締役|マネージャー|弁護士|税理士|部長|次長|課長|係長|社長|会長|専務|常務|室長|主任|店長|院長|先生|各位|御中|様|殿/g;

const PERSON_LEAD_WORDS = new Set([
  ...STOPWORD_LIST,
  "本日", "今回", "先日", "明日", "昨日", "今後", "以上", "宛先", "送信者", "差出人", "受信者", "件名",
  "現場", "新任", "前任", "後任", "同社", "当方", "連絡", "報告", "承認", "確認", "依頼", "対応",
  "作成", "記録", "関連", "営業", "総務", "人事", "経理", "法務", "企画", "技術", "製造", "広報", "購買",
]);

const PERSON_NON_NAMES = new Set([
  "客", "同", "各", "両", "諸", "某", "全", "当", "元", "前", "新", "現", "旧", "副", "御", "貴",
  "彼", "何", "殿", "子", "娘", "嬢", "父", "母", "兄", "姉", "弟", "妹", "屋", "店", "会",
  "医者", "息子", "業者", "関係者", "利用者", "管理者", "責任者", "代表", "会員", "社員", "職員",
  "役員", "理事", "顧問", "患者", "生徒", "保護者", "受講者", "応募者", "参加者", "出席者",
  "発注者", "受注者", "購入者", "購読者", "読者", "筆者", "作者", "著者", "医師", "看護師",
  "同僚", "上司", "部下", "当番", "窓口", "受付", "経営", "幹部", "支配人", "本社", "支社", "支店",
  "工場", "研究", "学", "情報", "管理", "本部", "事業", "本屋", "花屋", "肉屋", "魚屋", "酒屋",
  "八百屋", "東京", "大阪", "京都", "名古屋", "横浜", "福岡", "札幌", "仙台", "神戸",
  "カスタマー", "オーナー", "ゲスト", "サポート", "ベンダー", "メーカー", "エンジニア",
  "リーダー", "デザイナー", "オペレーター", "ドライバー", "パターン",
  "株主", "自治体", "機関", "金融機関", "団体", "官庁", "役所", "校長", "園長", "理事長", "市長", "町長",
  "村長", "区長", "知事", "職人", "地主", "家主", "船長", "駅長", "名人", "未定", "不明", "未設定", "同上",
  "別途", "全員", "募集", "調整中", "変更", "交代", "世話", "邪魔", "両親", "夫婦", "兄弟", "親戚", "一同",
  "氏名", "名前", "会社名", "宛名", "顧客名",
  "大学", "病院", "学院", "会社", "商社", "代理", "商", "喫茶", "教", "教室",
  "上", "仏", "陰", "隣", "姫", "坊", "嫁", "爺", "家族", "本人", "得意", "苦労", "馳走", "愁傷",
  "粗末", "生憎", "足労", "旦那", "女将", "大家", "作家", "企業", "法人", "個人", "大会",
]);

const DEPARTMENT_END = /(?:営業|開発|総務|人事|経理|法務|企画|技術|製造|広報|購買|事業|管理|品質|情報|業務|販売|支店|支社|本社)$/;
const DEPARTMENT_PREFIX = /^.*(?:株式会社|合同会社|有限会社|会社|(?:営業|開発|総務|人事|経理|法務|企画|技術|製造|広報|購買|事業|管理)(?:部|課|室|本部)|本社|支社|支店|事業部|商事|工業|精機|製作所|電機|建設|産業|物産|商会|工務店)/;
const NOT_A_SURNAME_PART = /(?:(?:営業|開発|総務|人事|経理|法務|企画|技術|製造|広報|購買|事業|管理)(?:部|課|室)|本部|本社|支社|支店|会社|商事|工業|精機|製作所|電機|建設|産業|物産|商会|銀行|病院|大学|法人)$/;

// Whole words that merely end in a character which doubles as an honorific.
function isHonorificWord(stem, title) {
  if (title === "様") return /^(?:一|多|異|神|王|奥|外|有|左|今|如何)$/.test(stem) || /(?:仕|模|同)$/.test(stem);
  if (title === "氏") return /^(?:摂|華|源|平)$/.test(stem);
  if (title === "殿") return /^(?:神|宮|本|拝|湯|沈|仏)$/.test(stem);
  return false;
}

function charCount(str) {
  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) return [...str].length;
  }
  return str.length;
}

function endsWithStopword(stem) {
  for (let len = 2; len <= stem.length; len += 1) {
    if (JP_STOPWORDS.has(stem.slice(stem.length - len))) return true;
  }
  return false;
}

// Returns the run of name characters ending at `end`, at most 24 UTF-16 units.
function nameRunStart(text, end) {
  let i = end;
  while (i > 0 && end - i < 24) {
    const code = text.charCodeAt(i - 1);
    const width = code >= 0xdc00 && code <= 0xdfff && i >= 2 ? 2 : 1;
    // Fast paths: ASCII, hiragana, and honorific boundaries (様/殿) end the run immediately.
    if (code < 0x80 || (code >= 0x3040 && code <= 0x309f) || code === 0x69d8 || code === 0x6bbf) break;
    if (!(code >= 0x4e00 && code <= 0x9fff) && !NAME_CHAR.test(text.slice(i - width, i))) break;
    i -= width;
  }
  return i;
}

function cleanPersonStem(run, title) {
  let stem = run;
  if (stem.length >= 2) {
    let cut = 0;
    TITLE_INSIDE.lastIndex = 0;
    let m;
    while ((m = TITLE_INSIDE.exec(stem)) !== null) cut = m.index + m[0].length;
    if (cut > 0) stem = stem.slice(cut);
    if (stem.length >= 2) {
      const rest = stem.replace(DEPARTMENT_PREFIX, "");
      if (rest.length > 0) stem = rest;
      stem = stripLeading(stem, PERSON_LEAD_WORDS);
    }
  }
  let count = charCount(stem);
  if (count > 5) {
    const tail = /(?:[\p{sc=Han}々]+|[\p{sc=Katakana}ー]+)$/u.exec(stem);
    stem = tail && tail[0] !== stem ? tail[0] : "";
    count = charCount(stem);
  }
  if (!stem || count > 5 || /^[ー々]/.test(stem)) return "";
  if (JP_STOPWORDS.has(stem) || JP_STOPWORDS.has(stem + title) || PERSON_NON_NAMES.has(stem)) return "";
  if (endsWithStopword(stem) || (stem.length >= 2 && DEPARTMENT_END.test(stem))) return "";
  if (/[者員店先社業]$/.test(stem) || /(?:機関|自治体|団体|株主)$/.test(stem)) return "";
  if (isHonorificWord(stem, title)) return "";
  return stem;
}

// "佐藤 太郎様": pull in a surname separated from the given name by one space.
function fullNameStart(text, start, stem) {
  if (start < 2 || (text[start - 1] !== " " && text[start - 1] !== "　")) return start;
  if (!/^[\p{sc=Han}々]{1,4}$/u.test(stem)) return start;
  const from = nameRunStart(text, start - 1);
  const part = text.slice(from, start - 1);
  if (!/^[\p{sc=Han}々]{1,4}$/u.test(part)) return start;
  if (JP_STOPWORDS.has(part) || PERSON_NON_NAMES.has(part) || PERSON_LEAD_WORDS.has(part)) return start;
  if (NOT_A_SURNAME_PART.test(part)) return start;
  TITLE_INSIDE.lastIndex = 0;
  if (TITLE_INSIDE.test(part)) return start;
  return from;
}

// "高橋さくら様": a kanji surname followed by a hiragana given name.
function hiraganaFullName(text, end) {
  const m = /([\p{sc=Han}々]{2,3})[ 　]?(\p{sc=Hiragana}{2,4})$/u.exec(text.slice(Math.max(0, end - 8), end));
  if (!m) return -1;
  const given = m[2];
  if (/^(?:の|は(?![るな])|が|を|に|で|へ|と(?![もし])|も(?![もと])|や(?![すよ]))|[をがはにでへな]$/.test(given)) return -1;
  if (/(?:たち|ところ|くん|ちゃん|さん|よう|みたい|など|らし|という)/.test(given)) return -1;
  const surnameEnd = end - (m[0].length - m[1].length);
  const run = text.slice(nameRunStart(text, surnameEnd), surnameEnd);
  const surname = cleanPersonStem(run, "様");
  return surname ? surnameEnd - surname.length : -1;
}

// Values of "氏名:", "担当:" and "名前:".
function scanLabelledNames(text, out) {
  const re = /(氏名|担当者|担当|名前)["']?[ \t　]{0,4}[:：][ \t　]{0,4}["']?([\p{sc=Han}々]{1,4}[ \t　]{1,4}(?:[\p{sc=Han}々]{1,4}|[\p{sc=Katakana}ー]{1,6})|[\p{sc=Han}々]{1,4}\p{sc=Hiragana}{2,4}(?!\p{sc=Hiragana})|[\p{sc=Han}々]{2,6})/gu;
  const isName = (part) =>
    !JP_STOPWORDS.has(part) && !PERSON_NON_NAMES.has(part) && !PERSON_LEAD_WORDS.has(part) &&
    !DEPARTMENT_END.test(part) && !NOT_A_SURNAME_PART.test(part) && !/[部課室係中者員定社業]$/.test(part);
  for (const m of text.matchAll(re)) {
    const start = m.index + m[0].length - m[2].length;
    let name = m[2];
    TITLE_INSIDE.lastIndex = 0;
    const title = TITLE_INSIDE.exec(name);
    TITLE_INSIDE.lastIndex = 0;
    if (title) name = name.slice(0, title.index).trimEnd();
    const hiragana = /\p{sc=Hiragana}+$/u.exec(name);
    if (hiragana && !/[ 　]/.test(name)) {
      if ((m[1] !== "氏名" && m[1] !== "名前") || /(?:の|です|など|さん|くん|ちゃん)/.test(hiragana[0])) {
        name = name.slice(0, hiragana.index);
      }
    }
    const [first, second] = name.split(/[ 　]+/);
    if (!first || first.length + (second || "").length < 2 || !isName(first)) continue;
    if (/^(?:別途|未定|未入力|未記入|未設定|不明|不在|後日|追加|調整|連絡|確認|同上|全員|各自|検討|選定|決定|募集|交代|変更|記載|省略|空欄)/.test(first)) continue;
    // "氏名：山田花子 佐藤部長": a word that carries its own title is someone else.
    TITLE_INSIDE.lastIndex = 0;
    const titled = TITLE_INSIDE.exec(text.slice(start + name.length, start + name.length + 6))?.index === 0;
    TITLE_INSIDE.lastIndex = 0;
    if (second !== undefined && (titled || !isName(second))) name = first;
    if (name.length < 2) continue;
    pushCandidate(out, "JP_PERSON", "jp_person_label", start, start + name.length, text);
  }
}

function scanPersons(text, out) {
  HONORIFIC_RE.lastIndex = 0;
  let m;
  while ((m = HONORIFIC_RE.exec(text)) !== null) {
    let title = m[0];
    let at = m.index;
    // "山田　花子 様": a space may separate the name from 様 and 殿.
    const spaced = (title === "様" || title === "殿") && (text[at - 1] === " " || text[at - 1] === "　");
    if (spaced) at -= 1;
    // A title right before this one leaves no room for a name.
    if (at <= 0 || ENDS_WITH_TITLE.test(text.slice(Math.max(0, at - 6), at))) continue;
    const next = text[m.index + m[0].length] || "";
    if (title === "様" && /[々子式相]/.test(next)) continue;
    if (title === "氏" && /[名族]/.test(next)) continue;
    const runStart = nameRunStart(text, at);
    if (runStart === at) {
      const full = title === "様" ? hiraganaFullName(text, at) : -1;
      if (full >= 0) pushCandidate(out, "JP_PERSON", "jp_person_title", full, at, text);
      continue;
    }
    // 山本部長 / 松本部長: one kanji before 本部長 means the surname ends in 本.
    if (title === "本部長" && charCount(text.slice(runStart, at)) === 1) {
      title = "部長";
      at += 1;
    }
    const stem = cleanPersonStem(text.slice(runStart, at), title);
    if (!stem || (spaced && charCount(stem) < 2)) continue;
    const stemStart = at - stem.length;
    pushCandidate(out, "JP_PERSON", "jp_person_title", fullNameStart(text, stemStart, stem), at, text);
  }

  scanLabelledNames(text, out);
}

const PREFECTURE = "(?:東京都|北海道|(?:京都|大阪)府|(?:青森|岩手|宮城|秋田|山形|福島|茨城|栃木|群馬|埼玉|千葉|神奈川|新潟|富山|石川|福井|山梨|長野|岐阜|静岡|愛知|三重|滋賀|兵庫|奈良|和歌山|鳥取|島根|岡山|広島|山口|徳島|香川|愛媛|高知|福岡|佐賀|長崎|熊本|大分|宮崎|鹿児島|沖縄)県)";
const PLACE = "[\\p{sc=Han}\\p{sc=Hiragana}\\p{sc=Katakana}々ー]";
const STREET = "[\\p{sc=Han}\\p{sc=Hiragana}\\p{sc=Katakana}々0-9０-９ー－−\\-丁目番地号]";
const POSTAL_RE = new RegExp(
  `〒[ \\t　]?(?:[0-9]{3}-[0-9]{4}|[0-9]{7})(?![0-9-])(?:[ \\t　\\r\\n]{0,3}(?:${PREFECTURE})?${PLACE}{1,12}?[市区町村郡]${STREET}{0,36})?`,
  "gu",
);
const STREET_RE = new RegExp(`${PREFECTURE}${PLACE}{1,12}[市区町村郡]${STREET}{2,36}`, "gu");

const PROSE_AFTER_PLACE = /[市区町村郡][のはがをにでとへも]|[都道府県](?:内|全|下|の)|市町村|市場/;

const HOUSE_RE = /^[0-9０-９]{1,5}(?:(?:丁目|番地の?|番|号|条[東西南北]?|[-－−ー‐の東西南北])[0-9０-９]{1,5}){0,6}(?:丁目|番地|番|号|条)?/;
const BUILDING_RE = /^[ 　]?[\p{sc=Han}\p{sc=Katakana}A-Za-z0-9・ー]{0,20}?(?:ビルディング|ビル|タワー|ハイツ|マンション|コーポ|レジデンス|アパート|会館|プラザ|荘|館)(?:[ 　]?[0-9０-９]{1,4}(?:号室|階|号|F)?)?/u;

function trimAddress(value) {
  // Stop after the house number (and building), before any following prose.
  const town = value.search(/[市区町村郡]/);
  if (town >= 0) {
    const digit = value.slice(town + 1).search(/[0-9０-９]/);
    if (digit >= 0) {
      let end = town + 1 + digit;
      end += HOUSE_RE.exec(value.slice(end))[0].length;
      const building = BUILDING_RE.exec(value.slice(end));
      if (building) end += building[0].length;
      return value.slice(0, end);
    }
  }
  let out = value;
  let last = -1;
  for (const m of out.matchAll(/[0-9０-９号]|丁目|番地/g)) last = m.index + m[0].length;
  if (last >= 0 && /^[のにはをがでとへも]/.test(out.slice(last))) out = out.slice(0, last);
  if (last >= 0) out = out.replace(/(?<![\p{sc=Hiragana}])[\p{sc=Hiragana}]{1,36}$/u, "");
  return out;
}

function scanAddresses(text, out) {
  for (const re of [POSTAL_RE, STREET_RE]) {
    for (const m of text.matchAll(re)) {
      const value = trimAddress(m[0]);
      if (value.includes("サンプル区架空町") || /^〒[ \t　]?000-000/.test(value)) continue;
      // Without a house number, prose such as "県内の市町村" is not an address.
      if (re === STREET_RE && !/[0-9０-９丁]/.test(value) && PROSE_AFTER_PLACE.test(value)) continue;
      pushCandidate(out, "JP_ADDRESS", "jp_address", m.index, m.index + value.length, text);
    }
  }
}

function scanCustom(text, out, dictionary) {
  if (!Array.isArray(dictionary)) return;
  const terms = new Set();
  for (const item of dictionary) {
    if (typeof item !== "string") continue;
    const term = item.trim();
    if (term.length < 2) continue;
    terms.add(term);
    if (terms.size >= 200) break;
  }
  for (const term of terms) {
    for (let at = text.indexOf(term); at !== -1; at = text.indexOf(term, at + term.length)) {
      pushCandidate(out, "CUSTOM_TERM", "custom_term", at, at + term.length, text);
    }
  }
}

// ---------------------------------------------------------------------------
// Overlap resolution
// ---------------------------------------------------------------------------

function resolveOverlaps(text, candidates) {
  candidates.sort(
    (a, b) =>
      b.end - b.start - (a.end - a.start) ||
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.start - b.start ||
      a.order - b.order,
  );
  const taken = new Uint8Array(text.length);
  const accepted = [];
  const rejected = [];
  const accept = (c, start, end) => {
    taken.fill(1, start, end);
    const span = {
      start,
      end,
      rawValue: text.slice(start, end),
      category: c.category,
      severity: c.severity,
      ruleId: c.ruleId,
    };
    if (c.partOf !== undefined) span.partOf = c.partOf;
    // Left-over pieces of a longer secret are never searched for elsewhere.
    if (end - start < c.end - c.start) span.fragment = true;
    accepted.push(span);
  };
  for (const c of candidates) {
    // Accepted spans are never shorter than the current one, so an overlap
    // always covers one of its two ends.
    if (!taken[c.start] && !taken[c.end - 1]) accept(c, c.start, c.end);
    else if (c.severity !== "medium") rejected.push(c);
  }
  // A secret that only partly overlaps a longer span must not stay half visible:
  // cloak whatever of it is still uncovered.
  for (const c of rejected) {
    let i = c.start;
    while (i < c.end) {
      if (taken[i]) {
        i += 1;
        continue;
      }
      let j = i;
      while (j < c.end && !taken[j]) j += 1;
      let s = i;
      let e = j;
      while (s < e && /\s/.test(text[s])) s += 1;
      while (e > s && /\s/.test(text[e - 1])) e -= 1;
      if (e - s >= 2) accept(c, s, e);
      i = j;
    }
  }
  return accepted.sort((a, b) => a.start - b.start);
}

// ---------------------------------------------------------------------------
// Second pass: a value found once is hidden everywhere in the document
// ---------------------------------------------------------------------------

const GENERIC_SECRET = /^(?:password|passwd|secret|token|admin|root|user|username|test|example|pass|null|none|true|false|default|guest|changeme)$/i;
const GENERIC_USER = /^(?:admin|administrator|root|user|username|postgres|mysql|redis|mongo|mongodb|guest|default|app|api|deploy|git|ubuntu|ec2-user|sa|db|dbuser|test|anonymous|oauth2|x-access-token)$/i;
const PUBLIC_HOST = /^(?:localhost|127\..*|0\.0\.0\.0|host\.docker\.internal|(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|docker\.io)|registry\.npmjs\.org|hooks\.slack\.com)$/i;

const KATAKANA = /[\p{sc=Katakana}ー]/u;
const HAN = /[\p{sc=Han}々]/u;
// Words that may stand directly before or after a name in running Japanese.
const BEFORE_NAME = /(?:[部課室係社店長当任]|本日|今回|先日|弊社|担当|先方|後任|前任|新任|宛先|件名)$/;
const AFTER_NAME = /^(?:氏|様|殿|君|宛|側|本人|担当|経由|分|案|版|他|等|以下|作成|確認|対応|依頼|承認|記|代表|取締役|弁護士|税理士|[本副]?部長|次長|課長|係長|社長|会長|専務|常務|室長|主任|店長|院長|所長|先生|支店長|工場長)/;

const isDigitAt = (text, i) => i >= 0 && i < text.length && text[i] >= "0" && text[i] <= "9";
const isLetterAt = (text, i) => i >= 0 && i < text.length && /[A-Za-z]/.test(text[i]);

const digitEdgesClean = (text, start, end) =>
  !(isDigitAt(text, start) && isDigitAt(text, start - 1)) && !(isDigitAt(text, end - 1) && isDigitAt(text, end));

function asciiEdgesClean(text, start, end) {
  if (!digitEdgesClean(text, start, end)) return false;
  if (isLetterAt(text, start) && isLetterAt(text, start - 1)) return false;
  return !(isLetterAt(text, end - 1) && isLetterAt(text, end));
}

// Keeps a short Japanese word from matching inside a longer one (青山 / 青山学院).
function japaneseEdgesClean(text, start, end) {
  const prev = text[start - 1] || "";
  const next = text[end] || "";
  if (KATAKANA.test(text[start]) && KATAKANA.test(prev)) return false;
  if (KATAKANA.test(text[end - 1]) && KATAKANA.test(next)) return false;
  if (HAN.test(prev) && HAN.test(text[start]) && !BEFORE_NAME.test(text.slice(Math.max(0, start - 4), start))) return false;
  if (next === "々") return false;
  return !(HAN.test(next) && HAN.test(text[end - 1]) && !AFTER_NAME.test(text.slice(end, end + 4)));
}

// May this other occurrence of a detected value be replaced?
function fits(text, start, end, kind) {
  switch (kind) {
    case "secret":
      // Long secrets are hidden even when glued to other text.
      return end - start < 8 ? asciiEdgesClean(text, start, end) : digitEdgesClean(text, start, end);
    case "ip":
      // "1.2.3.4" inside "1.2.3.4.5" is a version number.
      if (text[start - 1] === "." && isDigitAt(text, start - 2)) return false;
      if (text[end] === "." && isDigitAt(text, end + 1)) return false;
      return asciiEdgesClean(text, start, end);
    case "host":
      return !/[A-Za-z0-9-]/.test(text[start - 1] || "") && !/[A-Za-z0-9-]/.test(text[end] || "");
    case "person":
      return asciiEdgesClean(text, start, end) && japaneseEdgesClean(text, start, end);
    case "stem": {
      if (!asciiEdgesClean(text, start, end)) return false;
      if (/^\p{sc=Hiragana}+$/u.test(text.slice(start, end))) {
        // Only a particle or an honorific may follow a hiragana name.
        return !/(?![のはがをにでとへもやさ])\p{sc=Hiragana}/u.test(text[end] || "");
      }
      if (end - start < 3) return japaneseEdgesClean(text, start, end);
      return !(KATAKANA.test(text[start]) && KATAKANA.test(text[start - 1] || "")) &&
        !(KATAKANA.test(text[end - 1]) && KATAKANA.test(text[end] || ""));
    }
    default:
      return asciiEdgesClean(text, start, end);
  }
}

function repeatTargets(accepted) {
  const targets = new Map();
  const add = (value, kind, span, extra) => {
    if (!value || targets.has(value) || CLOAK_MARKER.test(value)) return;
    targets.set(value, { kind, category: span.category, severity: span.severity, ruleId: span.ruleId, ...extra });
  };
  const wholes = [];
  for (const span of accepted) {
    if (span.fragment) continue;
    const value = span.rawValue;
    switch (span.category) {
      case "API_KEY":
      case "HIGH_ENTROPY":
      case "PRIVATE_KEY":
        if (span.ruleId === "db_uri" || span.ruleId === "url_credential") wholes.push(span);
        else if (value.length >= 4 && !GENERIC_SECRET.test(value)) add(value, "secret", span);
        break;
      case "NETWORK_ID":
        add(value, "ip", span);
        break;
      case "JP_PERSON": {
        if (value.length >= 2) add(value, "person", span);
        const names = value.split(/[ 　]+/);
        if (names.length > 1) for (const name of names) if (name.length >= 2) add(name, "person", span);
        break;
      }
      case "JP_ORG":
        add(value, "word", span);
        wholes.push(span);
        break;
      case "PERSONAL_ID":
      case "JP_ADDRESS":
        add(value, "word", span);
        break;
      default:
    }
  }
  // Parts come last: a value detected on its own keeps its own cloak.
  for (const span of wholes) {
    const partOf = span.rawValue;
    if (span.category === "JP_ORG") {
      const { stem } = splitOrgName(partOf);
      if (stem.length >= 2 && stem !== partOf) add(stem, "stem", span, { partOf });
      continue;
    }
    const uri = parseCredentialUri(normalizeWidth(partOf));
    if (!uri) continue;
    const secret = { category: "API_KEY", severity: "critical", ruleId: span.ruleId };
    if (uri.password.length >= 4 && !GENERIC_SECRET.test(uri.password) && !isPlaceholder(uri.password)) {
      add(uri.password, "secret", secret, { partOf });
    }
    if (uri.user.length >= 3 && !GENERIC_USER.test(uri.user) && !isPlaceholder(uri.user)) {
      add(uri.user, "word", secret, { partOf });
    }
    const host = { category: "NETWORK_ID", severity: "high", ruleId: span.ruleId };
    for (const name of uri.hosts) {
      // IP addresses are already found wherever they stand.
      if (PUBLIC_HOST.test(name) || /^[0-9.]+$|^\[/.test(name)) continue;
      if (name.includes(".") || (name.length >= 5 && /[0-9-]/.test(name))) add(name, "host", host, { partOf });
    }
  }
  return targets;
}

function findRepeats(text, accepted) {
  const targets = repeatTargets(accepted);
  if (targets.size === 0) return [];
  const covered = new Uint8Array(text.length);
  for (const span of accepted) covered.fill(1, span.start, span.end);
  const find = createMatcher(targets.keys());
  const accept = (value, start, end) => fits(text, start, end, targets.get(value).kind);
  const repeats = [];
  let at = 0;
  while (at < text.length) {
    const value = find(text, at, accept);
    if (!value) {
      at += 1;
      continue;
    }
    const end = at + value.length;
    let i = at;
    while (i < end && covered[i]) i += 1;
    if (i < end) {
      const { kind, ...target } = targets.get(value);
      repeats.push({ ...target, start: at, end });
    }
    at = end;
  }
  return repeats;
}

export function scanSecrets(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) return [];
  const { strictEntropy = false, detectJapaneseNames = true, customDictionary = [] } = options || {};
  const out = [];
  // Machine-readable rules see full-width characters as ASCII.
  const ascii = normalizeWidth(text);

  // Push order is the final tie-breaker between equal spans: specific rules first.
  scanPem(text, out);
  scanCredentialUris(ascii, out);
  scanTokens(ascii, out);
  scanEmails(ascii, out);
  scanIps(ascii, out);
  scanPhones(ascii, out);
  scanCards(ascii, out);
  scanMyNumber(ascii, out);
  scanKeyValue(ascii, out);
  scanMarkup(ascii, out);
  scanCurlUser(ascii, out);
  scanEntropy(ascii, out, strictEntropy === true);
  scanCustom(text, out, customDictionary);
  if (detectJapaneseNames !== false) {
    scanOrgs(text, out);
    scanPersons(text, out);
    scanAddresses(text, out);
  }

  const accepted = resolveOverlaps(text, out);
  const repeats = findRepeats(text, accepted);
  if (repeats.length === 0) return accepted;
  for (const repeat of repeats) {
    repeat.order = out.length;
    out.push(repeat);
  }
  return resolveOverlaps(text, out);
}
