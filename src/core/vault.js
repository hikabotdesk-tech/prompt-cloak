// RAM-only mapping between real values and their cloaks. Nothing is persisted.
import { isValidJapanMyNumber, isValidLuhn, normalizeWidth, parseCredentialUri, scanSecrets, splitOrgName } from "./detector.js";
import { canonicalize, foldAscii as fold } from "./matcher.js";
import { restoreFromAI } from "./restorer.js";

const KEY_PREFIXES = [
  "sk-ant-", "sk-proj-", "sk-svcacct-", "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
  "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza", "AKIA", "ASIA", "AIDA", "AROA",
  "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "SG.", "hf_", "npm_", "https://hooks.slack.com/services/",
];

const DB_PORTS = {
  postgres: "5432",
  postgresql: "5432",
  mysql: "3306",
  mariadb: "3306",
  mongodb: "27017",
  redis: "6379",
  rediss: "6379",
  amqp: "5672",
  amqps: "5671",
  mssql: "1433",
};

const pad = (n, width = 2) => String(n).padStart(width, "0");

// 1 -> A, 26 -> Z, 27 -> AA
function letters(n) {
  let out = "";
  let rest = n;
  while (rest > 0) {
    rest -= 1;
    out = String.fromCharCode(65 + (rest % 26)) + out;
    rest = Math.floor(rest / 26);
  }
  return out;
}

const now = () => globalThis.performance.now();

// Cloak families with a fixed head: all look-alikes in the source are collected
// once, so each candidate is checked in constant time.
const SHAPES = [
  ["10.2", /10\.2[45][0-9]\.[0-9]{1,3}\.[0-9]{1,3}/g],
  ["fd00:c10a:", /fd00:c10a:[0-9a-f:]{1,30}/g],
  ["member_", /member_[0-9]+@company-[a-z]+\.example/g],
  ["4000-0000-0000-", /4000-0000-0000-[0-9]{4}/g],
  ["0000-0000-", /0000-0000-[0-9]{4}/g],
  ["090-0000-", /090-0000-[0-9]{4}/g],
  ["cloak_secret_", /cloak_secret_[0-9]+/g],
  ["cloak_token_", /cloak_token_[0-9]+/g],
  ["担当者", /担当者[a-z]+/g],
];
const MARKERS = ["cloak_", "cloak-", "サンプル", "〒000-", "custom_term_"];

// Tells whether a would-be cloak already occurs in the text being cloaked.
function createProbe(source) {
  const canon = canonicalize(source).text;
  const collected = new Map();
  // Each head is searched for once: thousands of candidates must not rescan the text.
  const present = new Map();
  const has = (head) => {
    let found = present.get(head);
    if (found === undefined) present.set(head, (found = canon.includes(head)));
    return found;
  };
  return (candidate) => {
    let key = canonicalize(candidate).text;
    for (const [head, re] of SHAPES) {
      if (!key.startsWith(head)) continue;
      if (!has(head)) return false;
      let set = collected.get(head);
      if (!set) {
        set = new Set(canon.match(re) || []);
        collected.set(head, set);
      }
      return set.has(key);
    }
    if (/^\[custom_term_[a-z]+\]$/.test(key)) key = key.slice(1, -1);
    const marker = MARKERS.find((m) => key.includes(m));
    if (marker && !has(marker)) return false;
    return canon.includes(key);
  };
}

const freezeParts = (pairs) =>
  Object.freeze(pairs.filter(([raw]) => raw).map(([rawValue, cloakValue]) => Object.freeze({ rawValue, cloakValue })));

export class CloakVault {
  #entries = new Map(); // rawValue -> entry
  #cloaks = new Map(); // case-folded cloakValue -> rawValue
  #counters = new Map();
  #ipv4Nets = new Map();
  #ipv4NetCount = 0;
  #sharedNet = null;
  #ipv6Nets = new Map();
  #domains = new Map();
  #nextId = 1;

  cloak(text, options = {}) {
    const started = now();
    const source = typeof text === "string" ? text : "";
    const found = scanSecrets(source, options);
    const probe = createProbe(source);
    this.#retireLiteralCloaks(source, found, probe);

    const touched = new Map();
    const resolved = new Array(found.length);
    const resolve = (span, i) => {
      let entry = this.#entries.get(span.rawValue);
      let cloakValue;
      if (!entry && span.partOf !== undefined) {
        const parent = this.#entries.get(span.partOf);
        const part = parent?.parts?.find((p) => p.rawValue === span.rawValue);
        if (part) {
          entry = parent;
          cloakValue = part.cloakValue;
        }
      }
      if (!entry) entry = this.#create(span, probe);
      touched.set(entry, (touched.get(entry) || 0) + 1);
      resolved[i] = { ...span, tokenId: entry.tokenId, cloakValue: cloakValue ?? entry.cloakValue, enabled: entry.enabled };
    };
    // Parts (a password quoted on its own, a company stem) need their parent first.
    found.forEach((span, i) => span.partOf === undefined && resolve(span, i));
    found.forEach((span, i) => span.partOf !== undefined && resolve(span, i));
    const spans = resolved;
    for (const [entry, count] of touched) entry.occurrences = count;

    const parts = [];
    const cloakedSpans = [];
    let cursor = 0;
    let length = 0;
    for (const span of spans) {
      if (!span.enabled) continue;
      const before = source.slice(cursor, span.start);
      parts.push(before, span.cloakValue);
      const start = length + before.length;
      length = start + span.cloakValue.length;
      cloakedSpans.push({
        start,
        end: length,
        tokenId: span.tokenId,
        category: span.category,
        severity: span.severity,
        cloakValue: span.cloakValue,
        rawValue: span.rawValue,
      });
      cursor = span.end;
    }
    parts.push(source.slice(cursor));
    const cloakedText = parts.join("");
    const roundTripOk = restoreFromAI(cloakedText, [...this.#entries.values()]).restoredText === source;

    const count = (severity) => spans.filter((s) => s.severity === severity).length;
    return {
      cloakedText,
      spans,
      cloakedSpans,
      entries: [...touched.keys()].map((entry) => ({ ...entry })),
      roundTripOk,
      stats: {
        totalCount: spans.length,
        enabledCount: cloakedSpans.length,
        criticalCount: count("critical"),
        highCount: count("high"),
        mediumCount: count("medium"),
        roundTripOk,
        elapsedMs: now() - started,
      },
    };
  }

  getEntries() {
    return [...this.#entries.values()].map((entry) => ({ ...entry }));
  }

  toggleEntry(rawValue, enabled) {
    const entry = this.#entries.get(rawValue);
    if (!entry) return false;
    entry.enabled = Boolean(enabled);
    return true;
  }

  updateCustomCloak(tokenId, newCloakValue, sourceText = "") {
    const value = typeof newCloakValue === "string" ? newCloakValue.trim() : "";
    if (value.length < 2) return false;
    const entry = [...this.#entries.values()].find((e) => e.tokenId === tokenId);
    if (!entry) return false;
    const owner = this.#cloaks.get(fold(value));
    if (owner !== undefined && owner !== entry.rawValue) return false;
    // A cloak must not be, or carry, a real value.
    for (const e of this.#entries.values()) {
      if (value.includes(e.rawValue) || e.rawValue === value) return false;
      if (e.parts?.some((p) => p.rawValue.length >= 4 && value.includes(p.rawValue))) return false;
    }
    if (typeof sourceText === "string" && sourceText.includes(value)) return false;
    this.#cloaks.delete(fold(entry.cloakValue));
    entry.cloakValue = value;
    this.#cloaks.set(fold(value), entry.rawValue);
    return true;
  }

  burn() {
    this.#entries.clear();
    this.#cloaks.clear();
    this.#counters.clear();
    this.#ipv4Nets.clear();
    this.#ipv4NetCount = 0;
    this.#sharedNet = null;
    this.#ipv6Nets.clear();
    this.#domains.clear();
    this.#nextId = 1;
  }

  clear() {
    this.burn();
  }

  // A cloak issued earlier may turn up as ordinary text in a new input.
  // Restoring would then corrupt it, so the entry gets a new cloak. The old one
  // stays reserved.
  #retireLiteralCloaks(source, found, probe) {
    if (this.#entries.size === 0) return;
    let literal = "";
    let cursor = 0;
    for (const span of found) {
      const entry = this.#entries.get(span.rawValue) || this.#entries.get(span.partOf);
      if (entry && !entry.enabled) continue;
      literal += `${source.slice(cursor, span.start)}\n`;
      cursor = span.end;
    }
    literal += source.slice(cursor);
    const entries = [...this.#entries.values()];
    const hit = new Set(restoreFromAI(literal, entries).replacedSegments.map((s) => s.tokenId));
    if (hit.size === 0) return;
    for (const entry of entries) {
      if (hit.has(entry.tokenId)) this.#assign(entry, this.#generate(entry, probe));
    }
  }

  #assign(entry, made) {
    entry.cloakValue = made.value;
    this.#cloaks.set(fold(made.value), entry.rawValue);
    if (made.parts && made.parts.length > 0) {
      entry.parts = made.parts;
      for (const part of made.parts) this.#cloaks.set(fold(part.cloakValue), entry.rawValue);
    }
  }

  #create(span, probe) {
    const entry = {
      tokenId: `T${pad(this.#nextId++, 3)}`,
      rawValue: span.rawValue,
      cloakValue: "",
      category: span.category,
      severity: span.severity,
      ruleId: span.ruleId,
      occurrences: 0,
      enabled: true,
    };
    this.#assign(entry, this.#generate(entry, probe));
    this.#entries.set(span.rawValue, entry);
    return entry;
  }

  #isTaken(candidate, probe) {
    return this.#cloaks.has(fold(candidate)) || this.#entries.has(candidate) || probe(candidate);
  }

  // Advances the family counter until `make(n)` yields unused cloaks.
  #allocate(family, probe, make) {
    let n = this.#counters.get(family) || 0;
    let candidates;
    do {
      n += 1;
      candidates = [make(n)].flat();
    } while (candidates.some((c) => this.#isTaken(c, probe)));
    this.#counters.set(family, n);
    return candidates[0];
  }

  // Returns { value, parts? } for an entry-like { rawValue, category, ruleId }.
  #generate(entry, probe) {
    const raw = entry.rawValue;
    const value = (v) => ({ value: v });
    switch (entry.category) {
      case "PRIVATE_KEY": {
        // A one-line key (JSON or .env with literal "\n") must stay on one line.
        const nl = !raw.includes("\n") && raw.includes("\\n") ? "\\n" : "\n";
        return value(this.#allocate("pem", probe, (n) => `-----BEGIN PRIVATE KEY-----${nl}[CLOAK_PEM_${pad(n)}]${nl}-----END PRIVATE KEY-----`));
      }
      case "HIGH_ENTROPY":
        return value(this.#allocate("token", probe, (n) => `CLOAK_TOKEN_${pad(n)}`));
      case "NETWORK_ID": {
        const address = normalizeWidth(raw);
        return value(address.includes(":") ? this.#ipv6(address, probe) : this.#ipv4(address, probe));
      }
      case "PERSONAL_ID":
        return value(this.#personal(entry, probe));
      case "JP_ORG":
        return this.#org(raw, probe);
      case "JP_PERSON":
        return value(this.#allocate("person", probe, (n) => `担当者${letters(n)}`));
      case "JP_ADDRESS":
        return value(this.#allocate("address", probe, (n) => `〒000-${pad(n, 4)} 東京都サンプル区架空町${n}-${n}-${n}`));
      case "CUSTOM_TERM":
        return value(this.#allocate("custom", probe, (n) => `[CUSTOM_TERM_${letters(n)}]`));
      default:
        return this.#apiKey(raw, probe);
    }
  }

  #org(raw, probe) {
    const { form, suffix, stem } = splitOrgName(raw);
    const name = form || "株式会社";
    let short = "";
    const full = this.#allocate("org", probe, (n) => {
      short = `サンプル${letters(n)}`;
      // The stem cloak is checked too: "サンプルA" may already be in the text.
      return [suffix ? `${short}${name}` : `${name}${short}`, short];
    });
    return { value: full, parts: freezeParts([[stem.length >= 2 && stem !== raw ? stem : "", short]]) };
  }

  #apiKey(raw, probe) {
    const uri = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && raw.includes("@") ? parseCredentialUri(raw) : null;
    if (uri) return this.#uri(uri, probe);
    const prefix = KEY_PREFIXES.find((p) => raw.startsWith(p)) || (/^SK[0-9a-f]{32}/.test(raw) ? "SK" : "");
    return { value: this.#allocate("key", probe, (n) => (prefix ? `${prefix}CLOAK_${pad(n)}_REDACTED` : `CLOAK_SECRET_${pad(n)}`)) };
  }

  #uri(uri, probe) {
    const database = Object.hasOwn(DB_PORTS, uri.scheme);
    const defaultPort = database && uri.driver.toLowerCase() !== "+srv" ? `:${DB_PORTS[uri.scheme]}` : "";
    const port = database ? defaultPort : uri.port;
    let made;
    const value = this.#allocate(database ? "db" : "url", probe, (n) => {
      const id = pad(n);
      made = { user: `cloak_user_${id}`, password: `CLOAK_PASS_${id}`, host: `cloak-${database ? "db" : "host"}-${id}.internal`, name: `cloak_db_${id}` };
      const tail = database ? `/${made.name}` : "";
      const full = `${uri.head}://${made.user}:${made.password}@${made.host}${port}${tail}`;
      return [full, made.user, made.password, made.host];
    });
    const parts = freezeParts([
      [uri.user, made.user],
      [uri.password, made.password],
      [uri.host, made.host],
      [port && uri.host ? `${uri.host}${uri.port || port}` : "", `${made.host}${port}`],
      [database ? uri.database : "", made.name],
    ]);
    return { value, parts };
  }

  // Same /16 -> same 10.240.<net> network; the last octet is kept when free.
  #ipv4(raw, probe) {
    const octets = raw.split(".");
    const prefix = `${octets[0]}.${octets[1]}`;
    const address = (net, host) => `10.${240 + Math.floor((net.id - 1) / 255)}.${((net.id - 1) % 255) + 1}.${host}`;
    const open = () => ({ id: ++this.#ipv4NetCount, cursor: 0 });
    let net = this.#ipv4Nets.get(prefix);
    if (!net) {
      // Very many source networks share cloak networks instead of running out.
      if (this.#ipv4NetCount < 200) net = open();
      else net = this.#sharedNet || (this.#sharedNet = open());
      this.#ipv4Nets.set(prefix, net);
    }
    const preferred = Number(octets[3]);
    for (;;) {
      for (let i = 0; i < 4; i += 1) {
        const candidate = address(net, (preferred + i) % 256);
        if (!this.#isTaken(candidate, probe)) return candidate;
      }
      while (net.cursor < 256) {
        const candidate = address(net, net.cursor++);
        if (!this.#isTaken(candidate, probe)) return candidate;
      }
      const full = net;
      net = open();
      if (full === this.#sharedNet) this.#sharedNet = net;
      this.#ipv4Nets.set(prefix, net);
    }
  }

  #ipv6(raw, probe) {
    const prefix = fold(raw.split(":").slice(0, 2).join(":"));
    let net = this.#ipv6Nets.get(prefix);
    if (net === undefined) {
      net = this.#ipv6Nets.size + 1;
      this.#ipv6Nets.set(prefix, net);
    }
    return this.#allocate("ipv6", probe, (n) => `fd00:c10a:${net.toString(16)}::${n.toString(16)}`);
  }

  #personal(entry, probe) {
    const raw = normalizeWidth(entry.rawValue);
    const digits = raw.replace(/[^0-9]/g, "");
    let kind = entry.ruleId;
    if (!["email", "phone", "credit_card", "my_number"].includes(kind)) {
      // Fragments of another rule: classify by shape.
      if (raw.includes("@")) kind = "email";
      else if (isValidLuhn(digits)) kind = "credit_card";
      else if (isValidJapanMyNumber(digits)) kind = "my_number";
      else kind = "phone";
    }
    if (kind === "email") {
      const domain = fold(raw.slice(raw.lastIndexOf("@") + 1));
      let info = this.#domains.get(domain);
      if (!info) {
        info = { code: fold(letters(this.#domains.size + 1)), members: 0 };
        this.#domains.set(domain, info);
      }
      let candidate;
      do {
        info.members += 1;
        candidate = `member_${pad(info.members)}@company-${info.code}.example`;
      } while (this.#isTaken(candidate, probe));
      return candidate;
    }
    if (kind === "credit_card") {
      // Skip numbers that pass Luhn so a cloak never looks like a usable card.
      return this.#allocate("card", probe, (n) => {
        let m = n;
        while (isValidLuhn(`400000000000${pad(m, 4)}`)) m += 1;
        return `4000-0000-0000-${pad(m, 4)}`;
      });
    }
    if (kind === "my_number") {
      return this.#allocate("mynumber", probe, (n) => {
        let m = n;
        while (isValidJapanMyNumber(`00000000${pad(m, 4)}`)) m += 1;
        return `0000-0000-${pad(m, 4)}`;
      });
    }
    return this.#allocate("phone", probe, (n) => `090-0000-${pad(n, 4)}`);
  }
}
