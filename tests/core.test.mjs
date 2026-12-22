import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { describe, test } from "node:test";

import {
  CATEGORIES,
  CATEGORY_META,
  CloakVault,
  DEMO_SAMPLES,
  JP_STOPWORDS,
  SEVERITIES,
  buildSimulatedAiReply,
  getSampleById,
  isValidJapanMyNumber,
  isValidLuhn,
  restoreFromAI,
  scanSecrets,
  shannonEntropy,
} from "../src/core/index.js";

// Findings on already-cloaked text, apart from the 10.240 IP cloaks themselves
// (10.240.x.x is a real private range and must be detected).
const leftIn = (text, options) =>
  scanSecrets(text, options).filter((s) => !(s.ruleId === "ipv4" && s.rawValue.startsWith("10.240.")));

// Secret-shaped fixtures are assembled so repository scanners ignore this file.
const j = (...p) => p.join("");

const spans = (text, options) => scanSecrets(text, options);
const raws = (text, options) => spans(text, options).map((s) => s.rawValue);
const ofCategory = (text, category, options) =>
  spans(text, options).filter((s) => s.category === category).map((s) => s.rawValue);
const cloakOne = (text, options) => new CloakVault().cloak(text, options);

describe("metadata", () => {
  test("severities and categories are frozen and complete", () => {
    assert.deepEqual([...SEVERITIES], ["critical", "high", "medium"]);
    assert.equal(CATEGORIES.length, 9);
    assert.ok(Object.isFrozen(SEVERITIES) && Object.isFrozen(CATEGORIES) && Object.isFrozen(CATEGORY_META));
  });

  test("every category has frozen meta matching the contract", () => {
    const expected = {
      API_KEY: ["critical", "#f43f5e", "rgba(244,63,94,0.18)"],
      PRIVATE_KEY: ["critical", "#ef4444", "rgba(239,68,68,0.18)"],
      HIGH_ENTROPY: ["critical", "#fb7185", "rgba(251,113,133,0.18)"],
      NETWORK_ID: ["high", "#f97316", "rgba(249,115,22,0.18)"],
      PERSONAL_ID: ["high", "#fb923c", "rgba(251,146,60,0.18)"],
      JP_ORG: ["medium", "#eab308", "rgba(234,179,8,0.18)"],
      JP_PERSON: ["medium", "#facc15", "rgba(250,204,21,0.18)"],
      JP_ADDRESS: ["medium", "#fde047", "rgba(253,224,71,0.18)"],
      CUSTOM_TERM: ["critical", "#c084fc", "rgba(192,132,252,0.18)"],
    };
    for (const id of CATEGORIES) {
      const m = CATEGORY_META[id];
      assert.ok(Object.isFrozen(m));
      assert.deepEqual([m.id, m.severity, m.color, m.badgeBg], [id, ...expected[id]]);
    }
  });
});

describe("math", () => {
  test("shannonEntropy", () => {
    assert.equal(shannonEntropy(""), 0);
    assert.equal(shannonEntropy("aaaa"), 0);
    assert.equal(shannonEntropy("abab"), 1);
    assert.equal(shannonEntropy("abcd"), 2);
  });

  test("Luhn accepts known test cards", () => {
    for (const n of ["4111111111111111", "5555555555554444", "378282246310005", "4222222222222"]) {
      assert.ok(isValidLuhn(n), n);
    }
  });

  test("Luhn rejects bad checksum, dummies, wrong length and separators", () => {
    for (const n of ["4111111111111112", "0000000000000000", "4111", "41111111111111111111", "4111 1111 1111 1111", ""]) {
      assert.equal(isValidLuhn(n), false, n);
    }
  });

  test("My Number check digit: exactly one of ten digits is valid", () => {
    for (const body of ["12345678901", "98765432109", "31415926535"]) {
      const valid = [...Array(10).keys()].filter((d) => isValidJapanMyNumber(body + d));
      assert.equal(valid.length, 1, body);
    }
    assert.ok(isValidJapanMyNumber("123456789018"));
    assert.ok(isValidJapanMyNumber("987654321093"));
  });

  test("My Number rejects dummies and wrong lengths", () => {
    for (const n of ["000000000000", "111111111111", "12345678901", "1234567890180", "1234-5678-9018"]) {
      assert.equal(isValidJapanMyNumber(n), false, n);
    }
  });
});

describe("token signatures", () => {
  const A = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z";
  const cases = {
    openai_project: j("sk-", "proj-", A),
    openai_service: j("sk-", "svcacct-", A),
    openai_classic: j("sk-", A),
    anthropic: j("sk-", "ant-api03-", A),
    aws_akia: j("AKIA", "Z7Q4MNB2XK9TRW5P"),
    aws_asia: j("ASIA", "Z7Q4MNB2XK9TRW5P"),
    github_classic: j("ghp", "_", A),
    github_server: j("ghs", "_", A),
    github_pat: j("github", "_pat_", A),
    google: j("AI", "za", "SyD3x9KqL2mN8pR4tV6wY1zB5cF7hJ0aG2e"),
    stripe_secret: j("sk_", "live_", A),
    stripe_restricted: j("rk_", "test_", A),
    slack: j("xox", "b-", "123456789012-AbCdEfGhIjKl"),
    twilio: j("SK", "0123456789abcdef0123456789abcdef"),
    sendgrid: j("SG", ".", A.slice(0, 22), ".", A),
    huggingface: j("hf", "_", A),
    npm: j("npm", "_", A),
    jwt: j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N"),
  };
  for (const [name, key] of Object.entries(cases)) {
    test(`detects ${name} as a critical API_KEY`, () => {
      const found = spans(`値は ${key} です`);
      assert.equal(found.length, 1);
      assert.equal(found[0].rawValue, key);
      assert.equal(found[0].category, "API_KEY");
      assert.equal(found[0].severity, "critical");
    });
  }

  test("Bearer token keeps the scheme word in the clear", () => {
    const token = "AbC123.def456_ghi789-jkl012";
    assert.deepEqual(raws(`Authorization: Bearer ${token}.`), [token]);
  });

  test("over-long keys are consumed to the end", () => {
    const key = j("sk-", "proj-", "a1B2".repeat(100));
    assert.deepEqual(raws(`x ${key} y`), [key]);
  });

  test("key prefixes inside ordinary words are ignored", () => {
    assert.deepEqual(raws("task-management-and-scheduling-system"), []);
  });

  test("PEM private key block is one span", () => {
    const pem = j("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7\n-----END RSA ", "PRIVATE KEY-----");
    const found = spans(`key:\n${pem}\ndone`);
    assert.equal(found.length, 1);
    assert.equal(found[0].category, "PRIVATE_KEY");
    assert.equal(found[0].rawValue, pem);
  });

  for (const scheme of ["postgres", "postgresql", "mysql", "mariadb", "mongodb+srv", "redis", "rediss", "amqps", "mssql"]) {
    test(`database URI with credentials: ${scheme}`, () => {
      const uri = `${scheme}://admin:S3cretPw99@db.internal.corp:5432/app?sslmode=require`;
      assert.deepEqual(raws(`URL=${uri}`), [uri]);
    });
  }

  test("redis URI with empty user is detected; URI without password is not", () => {
    assert.deepEqual(raws("redis://:hunter2pass@cache:6379/0"), ["redis://:hunter2pass@cache:6379/0"]);
    assert.deepEqual(raws("postgres://db.internal.corp:5432/app"), []);
  });
});

describe("personal and network identifiers", () => {
  test("email addresses, but not .example cloak domains", () => {
    assert.deepEqual(ofCategory("a.b+c@sub.corp.co.jp と member_01@company-a.example", "PERSONAL_ID"), ["a.b+c@sub.corp.co.jp"]);
  });

  test("IPv4 detects valid octets only", () => {
    assert.deepEqual(ofCategory("from 192.168.10.45. to 8.8.8.8", "NETWORK_ID"), ["192.168.10.45", "8.8.8.8"]);
    assert.deepEqual(raws("300.1.1.1 and 1.2.3 and 1.2.3.4.5"), []);
  });

  test("IPv4 excludes loopback, unspecified and broadcast, but not real 10.240 hosts", () => {
    assert.deepEqual(raws("0.0.0.0 127.0.0.1 255.255.255.255"), []);
    assert.deepEqual(raws("10.240.1.45"), ["10.240.1.45"]);
    assert.deepEqual(raws("10.24.1.1"), ["10.24.1.1"]);
  });

  test("IPv6 full and compressed forms", () => {
    const text = "a 2001:0db8:85a3:0000:0000:8a2e:0370:7334 b fe80::1ff:fe23:4567:890a c 2001:db8::1: down";
    assert.deepEqual(ofCategory(text, "NETWORK_ID"), [
      "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
      "fe80::1ff:fe23:4567:890a",
      "2001:db8::1",
    ]);
  });

  test("IPv6 ignores times, MAC addresses and scope operators", () => {
    assert.deepEqual(raws("12:30:45 aa:bb:cc:dd:ee:ff std::cout li::before ::1"), []);
  });

  for (const phone of ["03-1234-5678", "090-1234-5678", "0120-123-456", "08012345678", "+81-90-1234-5678", "+81 3 1234 5678"]) {
    test(`phone number ${phone}`, () => {
      assert.deepEqual(raws(`電話: ${phone} まで`), [phone]);
    });
  }

  test("dates and the cloak phone range are not phone numbers", () => {
    assert.deepEqual(raws("2026-12-23 01-12-2026 090-0000-0001"), []);
  });

  for (const card of ["4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444", "3782 822463 10005"]) {
    test(`card number ${card}`, () => {
      const found = spans(`card ${card} exp`);
      assert.deepEqual(found.map((s) => [s.rawValue, s.ruleId]), [[card, "credit_card"]]);
    });
  }

  test("card numbers failing Luhn and epoch stamps are ignored", () => {
    assert.deepEqual(raws("4111 1111 1111 1112 / 1703318400000 / 2026-12-23 10:15:30"), []);
  });

  for (const num of ["123456789018", "1234-5678-9018", "1234 5678 9018"]) {
    test(`My Number ${num}`, () => {
      assert.deepEqual(spans(`番号${num}です`).map((s) => [s.rawValue, s.ruleId]), [[num, "my_number"]]);
    });
  }

  test("My Number needs a valid check digit and must stand alone", () => {
    assert.deepEqual(raws("123456789012"), []);
    assert.deepEqual(raws("9912345678901855"), []);
    assert.deepEqual(raws("ID-ab123456789018cd"), []);
  });
});

describe("structured key/value secrets", () => {
  const secretSpan = (text) => spans(text).map((s) => s.rawValue);

  test(".env assignment captures only the value", () => {
    assert.deepEqual(secretSpan("DB_PASSWORD=hunter2hunter2"), ["hunter2hunter2"]);
  });

  test("JSON value without quotes around it", () => {
    assert.deepEqual(secretSpan('{"client_secret": "abc def ghi 123"}'), ["abc def ghi 123"]);
  });

  test("YAML value with trailing comment", () => {
    assert.deepEqual(secretSpan("auth_token: zz11yy22xx33 # rotate"), ["zz11yy22xx33"]);
  });

  for (const key of ["secret", "api_key", "apiKey", "ACCESS_KEY", "signing-key", "master_key", "encryption_key", "webhook_secret", "db_pass", "passwd", "pwd"]) {
    test(`keyword ${key}`, () => {
      assert.deepEqual(secretSpan(`${key} = 'Zx81Spectrum48'`), ["Zx81Spectrum48"]);
    });
  }

  test("placeholders, booleans, short values and code references are skipped", () => {
    const text = [
      "password=changeme123",
      "api_key: your_key_here",
      "token=example-token",
      "secret: false",
      "password=abc",
      "api_key=${API_KEY}",
      "const token = process.env.TOKEN;",
      "const token = response.data.token;",
      "tokenizer = load_tokenizer(name)",
      "api_key: CLOAK_SECRET_01",
      "monkey = 'banana-banana'",
      "PWD=/home/user/project",
    ].join("\n");
    assert.deepEqual(secretSpan(text), []);
  });
});

describe("entropy layer", () => {
  const random = "q9ZpL2mX8vKr4TnB7wHc3JdY6fGs";

  test("long mixed-case random token is flagged", () => {
    assert.deepEqual(ofCategory(`value ${random} end`, "HIGH_ENTROPY"), [random]);
  });

  test("shorter token needs strictEntropy", () => {
    const tok = "q9ZpL2mX8vKr4TnB";
    assert.deepEqual(raws(`v ${tok}`), []);
    assert.deepEqual(raws(`v ${tok}`, { strictEntropy: true }), [tok]);
  });

  test("UUIDs, paths, URLs, identifiers without digits and cloaks are ignored", () => {
    const text = [
      "550e8400-e29b-41d4-a716-446655440000",
      "/var/lib/Docker9/OverlayFs2/AbC123dEf456GhI789",
      "https://host.corp/Ab3dEf6hIj9kLm2nOp5qRs8tUv",
      "getUserAccountByExternalIdentifierFromDatabase",
      "CLOAK_TOKEN_01_abcdefgh1234567890XYZ",
    ].join(" ");
    assert.deepEqual(raws(text), []);
    assert.deepEqual(raws(text, { strictEntropy: true }), []);
  });
});

describe("custom dictionary", () => {
  test("every occurrence of a term is critical CUSTOM_TERM", () => {
    const found = spans("案件オーロラは極秘。オーロラ担当へ", { customDictionary: ["  オーロラ  "] });
    assert.deepEqual(found.map((s) => [s.rawValue, s.category, s.severity]), [
      ["オーロラ", "CUSTOM_TERM", "critical"],
      ["オーロラ", "CUSTOM_TERM", "critical"],
    ]);
  });

  test("short, empty and non-string terms are ignored", () => {
    assert.deepEqual(raws("a b c", { customDictionary: ["a", "", "   ", null, 7] }), []);
  });

  test("only the first 200 terms are used", () => {
    const terms = Array.from({ length: 205 }, (_, i) => `term${String(i).padStart(3, "0")}x`);
    assert.deepEqual(raws("term199x term200x", { customDictionary: terms }), ["term199x"]);
  });

  test("a term partly overlapping a longer span is still fully hidden", () => {
    const result = cloakOne("株式会社北陸精機の件", { customDictionary: ["北陸精機の件"] });
    assert.ok(!result.cloakedText.includes("の件"));
  });
});

describe("Japanese entities", () => {
  test("company prefix and suffix forms", () => {
    assert.deepEqual(ofCategory("株式会社北陸精機と青空システムズ株式会社、合同会社みどり商店", "JP_ORG"), [
      "株式会社北陸精機",
      "青空システムズ株式会社",
      "合同会社みどり商店",
    ]);
    assert.deepEqual(ofCategory("合同会社山河の件", "JP_ORG"), ["合同会社山河"]);
  });

  test("honorifics and leading words are left out of the company name", () => {
    assert.deepEqual(ofCategory("株式会社北陸精機御中", "JP_ORG"), ["株式会社北陸精機"]);
    assert.deepEqual(ofCategory("弊社北陸精機株式会社です", "JP_ORG"), ["北陸精機株式会社"]);
  });

  test("佐藤部長 and 佐藤様 share the raw value and cloak", () => {
    const result = cloakOne("佐藤部長と佐藤様");
    assert.equal(result.cloakedText, "担当者A部長と担当者A様");
    assert.equal(result.entries.length, 1);
    assert.equal(result.entries[0].occurrences, 2);
  });

  for (const [text, name] of [
    ["鈴木さん", "鈴木"], ["田中氏", "田中"], ["高橋殿", "高橋"], ["伊藤本部長", "伊藤"],
    ["渡辺副社長", "渡辺"], ["阿部部長", "阿部"], ["服部様", "服部"], ["喜多様", "喜多"],
    ["佐藤健一様", "佐藤健一"], ["林様", "林"], ["スミス様", "スミス"], ["弊社佐藤部長", "佐藤"],
    ["営業部佐藤様", "佐藤"], ["営業部 佐藤様", "佐藤"], ["北陸精機 佐藤様", "佐藤"],
    ["佐藤 太郎様", "佐藤 太郎"], ["山本先生", "山本"], ["中村弁護士", "中村"], ["小林マネージャー", "小林"],
    ["𠮷田様", "𠮷田"],
    ["山本部長", "山本"], ["松本部長", "松本"], ["橋本部長", "橋本"], ["佐藤本部長", "佐藤"], ["山本本部長", "山本"],
  ]) {
    test(`person in ${text}`, () => {
      assert.deepEqual(ofCategory(text, "JP_PERSON"), [name]);
    });
  }

  test("氏名 label with a spaced full name", () => {
    assert.deepEqual(ofCategory("氏名：山田　花子", "JP_PERSON"), ["山田　花子"]);
    assert.deepEqual(ofCategory('"氏名": "高橋 健一"', "JP_PERSON"), ["高橋 健一"]);
  });

  test("false-positive regression: business phrases are never flagged", () => {
    const phrases = [
      "お客様", "皆様", "皆さん", "各位", "関係各位", "担当者様", "ご担当者様", "システム部長", "営業部長",
      "営業本部長", "事業部長", "総務課長", "副社長", "代表取締役社長", "取引先様", "クライアント様",
      "ユーザー様", "パートナー様", "仕様書", "同様の模様", "多様な様式", "様々な様子", "お客さん", "業者さん",
      "たくさん", "息子さん", "本屋さん", "神殿", "貴殿", "彼氏の氏名", "各部長", "新社長", "東京支店長",
      "先方の担当者さん", "プロジェクトマネージャー", "株式会社です", "弊社は株式会社です", "株式会社サンプルA",
      "担当者A様", "医療法人の先生", "日本部長", "大学院長", "会社社長", "教室長",
      "代理店様", "ご家族様", "お得意様", "ご苦労様", "ご馳走様", "お陰様", "旦那様", "女将さん", "店員さん",
      "大家さん", "委託先様", "企業様", "法人様", "配達員さん", "お隣さん", "上様", "経営者様", "ご本人様",
      "ご契約者様", "入居者様", "株式会社設立の手続き", "合同会社設立", "有限会社制度",
      "京都府内の市町村別データ", "神奈川県内の区市町村", "北海道の市場動向",
    ];
    for (const phrase of phrases) assert.deepEqual(raws(`本件、${phrase}について`), [], phrase);
  });

  test("no stopword is ever flagged as org or person, with any honorific", () => {
    for (const word of JP_STOPWORDS) {
      for (const title of ["様", "さん", "部長", ""]) {
        const hit = spans(`、${word}${title}。`).filter((s) => s.category === "JP_ORG" || s.category === "JP_PERSON");
        assert.deepEqual(hit, [], word + title);
      }
    }
  });

  test("postal code, with and without an address", () => {
    assert.deepEqual(ofCategory("〒920-0961 と 〒9200961", "JP_ADDRESS"), ["〒920-0961", "〒9200961"]);
    assert.deepEqual(ofCategory("〒100-0001 東京都千代田区千代田1-1にあります", "JP_ADDRESS"), ["〒100-0001 東京都千代田区千代田1-1"]);
  });

  test("prefecture-anchored address stops before the sentence continues", () => {
    assert.deepEqual(ofCategory("住所神奈川県横浜市西区高島2丁目3番地の件", "JP_ADDRESS"), ["神奈川県横浜市西区高島2丁目3番地"]);
    assert.deepEqual(raws("東京都千代田区の方針について"), []);
  });

  test("detectJapaneseNames:false disables the Japanese layer only", () => {
    const text = "株式会社北陸精機 佐藤様 〒920-0961 a@corp.jp";
    assert.deepEqual(raws(text, { detectJapaneseNames: false }), ["a@corp.jp"]);
  });
});

describe("overlap resolution and input handling", () => {
  test("spans are sorted and never overlap", () => {
    for (const sample of DEMO_SAMPLES) {
      let last = 0;
      for (const s of spans(sample.text)) {
        assert.ok(s.start >= last && s.end > s.start);
        assert.equal(sample.text.slice(s.start, s.end), s.rawValue);
        last = s.end;
      }
    }
  });

  test("the longer span wins", () => {
    const uri = "postgres://admin:S3cretPw99@db.corp.co.jp/app";
    assert.deepEqual(spans(uri).map((s) => s.ruleId), ["db_uri"]);
  });

  test("higher severity wins between equal spans", () => {
    const found = spans("株式会社北陸精機", { customDictionary: ["株式会社北陸精機"] });
    assert.deepEqual(found.map((s) => s.category), ["CUSTOM_TERM"]);
  });

  test("non-string and empty input", () => {
    for (const input of ["", null, undefined, 42, {}]) assert.deepEqual(scanSecrets(input), []);
    assert.equal(cloakOne(null).cloakedText, "");
  });
});

describe("vault", () => {
  test("same /16 shares a network and keeps the last octet", () => {
    const result = cloakOne("192.168.10.45 192.168.99.7 172.16.0.9");
    assert.equal(result.cloakedText, "10.240.1.45 10.240.1.7 10.240.2.9");
  });

  test("hosts colliding on the last octet stay distinct", () => {
    const result = cloakOne("192.168.1.5 192.168.2.5");
    assert.equal(result.cloakedText, "10.240.1.5 10.240.1.6");
  });

  test("email domains keep their grouping", () => {
    const result = cloakOne("a@one.jp b@one.jp c@two.jp");
    assert.equal(result.cloakedText, "member_01@company-a.example member_02@company-a.example member_01@company-b.example");
  });

  test("category formats", () => {
    const key = j("sk-", "proj-", "Ab3dEf6hIj9kLm2nOp5qRs8t");
    const pem = j("-----BEGIN ", "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJ\n-----END ", "PRIVATE KEY-----");
    const value = (text, options) => cloakOne(text, options).entries[0].cloakValue;
    assert.equal(value(key), "sk-proj-CLOAK_01_REDACTED");
    assert.equal(value(pem), "-----BEGIN PRIVATE KEY-----\n[CLOAK_PEM_01]\n-----END PRIVATE KEY-----");
    assert.equal(value("postgres://u:pw123456@h/db"), "postgres://cloak_user_01:CLOAK_PASS_01@cloak-db-01.internal:5432/cloak_db_01");
    assert.equal(value("03-1234-5678"), "090-0000-0001");
    assert.equal(value("4111111111111111"), "4000-0000-0000-0001");
    assert.equal(value("1234-5678-9018"), "0000-0000-0001");
    assert.equal(value("株式会社北陸精機"), "株式会社サンプルA");
    assert.equal(value("青空商事株式会社"), "サンプルA株式会社");
    assert.equal(value("佐藤様"), "担当者A");
    assert.equal(value("大阪府大阪市北区梅田3-1-3"), "〒000-0001 東京都サンプル区架空町1-1-1");
    assert.equal(value("オーロラ計画", { customDictionary: ["オーロラ計画"] }), "[CUSTOM_TERM_A]");
  });

  test("card and My Number cloaks never pass their own checksums", () => {
    const cards = ["4111111111111111", "5555555555554444", "378282246310005", "4222222222222"];
    const entries = cloakOne(cards.join(" / ")).entries;
    assert.equal(entries.length, 4);
    for (const e of entries) assert.equal(isValidLuhn(e.cloakValue.replace(/-/g, "")), false);
    assert.equal(new Set(entries.map((e) => e.cloakValue)).size, 4);
  });

  test("mapping is stable across calls", () => {
    const vault = new CloakVault();
    const first = vault.cloak("佐藤様と鈴木様");
    const second = vault.cloak("鈴木様と佐藤様");
    assert.equal(first.cloakedText, "担当者A様と担当者B様");
    assert.equal(second.cloakedText, "担当者B様と担当者A様");
    assert.equal(vault.getEntries().length, 2);
  });

  test("a cloak already present in the source is skipped", () => {
    const result = cloakOne("担当者Aは仮名。佐藤様は実名。");
    assert.equal(result.entries[0].cloakValue, "担当者B");
  });

  test("cloakedSpans point at cloak values and stats add up", () => {
    const result = cloakOne(getSampleById("incident-log").text);
    for (const s of result.cloakedSpans) {
      assert.equal(result.cloakedText.slice(s.start, s.end), s.cloakValue);
    }
    const { stats } = result;
    assert.equal(stats.totalCount, result.spans.length);
    assert.equal(stats.enabledCount, result.cloakedSpans.length);
    assert.equal(stats.criticalCount + stats.highCount + stats.mediumCount, stats.totalCount);
    assert.ok(stats.elapsedMs >= 0);
  });

  test("toggleEntry leaves the value in the clear and survives re-cloaking", () => {
    const vault = new CloakVault();
    vault.cloak("佐藤様 a@corp.jp");
    assert.equal(vault.toggleEntry("佐藤", false), true);
    assert.equal(vault.toggleEntry("存在しない", false), false);
    const result = vault.cloak("佐藤様 a@corp.jp");
    assert.equal(result.cloakedText, "佐藤様 member_01@company-a.example");
    assert.equal(result.spans[0].enabled, false);
    assert.equal(result.stats.enabledCount, 1);
    assert.equal(result.cloakedSpans.length, 1);
  });

  test("updateCustomCloak rejects empty, colliding and leaking values", () => {
    const vault = new CloakVault();
    const [a, b] = vault.cloak("佐藤様と鈴木様").entries;
    assert.equal(vault.updateCustomCloak(a.tokenId, "   "), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, b.cloakValue), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, "鈴木"), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, "佐藤さん"), false);
    assert.equal(vault.updateCustomCloak("missing", "X様"), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, "甲役"), true);
    assert.equal(vault.cloak("佐藤様").cloakedText, "甲役様");
  });

  test("returned objects are copies", () => {
    const vault = new CloakVault();
    vault.cloak("佐藤様").entries[0].cloakValue = "x";
    vault.getEntries()[0].enabled = false;
    assert.equal(vault.cloak("佐藤様").cloakedText, "担当者A様");
  });

  for (const method of ["burn", "clear"]) {
    test(`${method}() empties the vault and restarts numbering`, () => {
      const vault = new CloakVault();
      vault.cloak("佐藤様");
      vault[method]();
      assert.deepEqual(vault.getEntries(), []);
      assert.equal(vault.cloak("鈴木様").cloakedText, "担当者A様");
    });
  }
});

describe("restorer", () => {
  const entry = (cloakValue, rawValue, extra = {}) => ({ tokenId: cloakValue, cloakValue, rawValue, enabled: true, ...extra });

  test("restores and reports segments", () => {
    const r = restoreFromAI("A: CUSTOM_TERM_A.", [entry("CUSTOM_TERM_A", "オーロラ")]);
    assert.equal(r.restoredText, "A: オーロラ.");
    assert.equal(r.replacedCount, 1);
    const [seg] = r.replacedSegments;
    assert.equal(r.restoredText.slice(seg.start, seg.end), "オーロラ");
    assert.deepEqual(r.unmatchedTokens, []);
    assert.ok(r.elapsedMs >= 0);
  });

  test("single pass: restored text is never replaced again", () => {
    const r = restoreFromAI("AAA BBB", [entry("AAA", "BBB"), entry("BBB", "CCC")]);
    assert.equal(r.restoredText, "BBB CCC");
  });

  test("longest token wins", () => {
    const r = restoreFromAI("担当者AAと担当者A", [entry("担当者A", "佐藤"), entry("担当者AA", "鈴木")]);
    assert.equal(r.restoredText, "鈴木と佐藤");
  });

  test("a token is not replaced inside a longer unknown one", () => {
    const r = restoreFromAI("10.240.1.45 と 担当者AB", [entry("10.240.1.4", "192.168.0.4"), entry("担当者A", "佐藤")]);
    assert.equal(r.restoredText, "10.240.1.45 と 担当者AB");
    assert.deepEqual(r.unmatchedTokens, ["10.240.1.45", "担当者AB"]);
  });

  test("tokens after a JSON newline escape are restored", () => {
    const r = restoreFromAI('"a\\n10.240.1.4"', [entry("10.240.1.4", "192.168.0.4")]);
    assert.equal(r.restoredText, '"a\\n192.168.0.4"');
  });

  test("ASCII case drift restores the exact raw value", () => {
    const r = restoreFromAI("Member_01@Company-A.example / cloak_token_01", [
      entry("member_01@company-a.example", "Sato@Corp.jp"),
      entry("CLOAK_TOKEN_01", "XyZ"),
    ]);
    assert.equal(r.restoredText, "Sato@Corp.jp / XyZ");
  });

  test("__proto__ and constructor are plain strings", () => {
    const r = restoreFromAI("__proto__ constructor toString", [entry("__proto__", "a"), entry("constructor", "b")]);
    assert.equal(r.restoredText, "a b toString");
    assert.equal(({}).a, undefined);
    const vault = new CloakVault();
    const c = vault.cloak("__proto__ constructor", { customDictionary: ["__proto__", "constructor"] });
    assert.equal(restoreFromAI(c.cloakedText, c.entries).restoredText, "__proto__ constructor");
  });

  test("regex metacharacters and $ sequences are literal", () => {
    const r = restoreFromAI("[x](1).", [entry("[x](1)", "$& $1 \\")]);
    assert.equal(r.restoredText, "$& $1 \\.");
  });

  test("disabled entries and empty input", () => {
    assert.equal(restoreFromAI("AAA", [entry("AAA", "b", { enabled: false })]).restoredText, "AAA");
    assert.equal(restoreFromAI("", [entry("AAA", "b")]).replacedCount, 0);
    assert.equal(restoreFromAI(null, null).restoredText, "");
  });

  test("unknown pseudonyms are listed once", () => {
    const r = restoreFromAI("CLOAK_SECRET_09 CLOAK_SECRET_09 株式会社サンプルZ", []);
    assert.deepEqual(r.unmatchedTokens, ["CLOAK_SECRET_09", "株式会社サンプルZ"]);
  });

  test("a one-line PEM stays one line so JSON stays valid", () => {
    const pem = j("-----BEGIN ", "PRIVATE KEY-----\\nMIIEowIBAAKCAQEA0Z3VS5JJ\\n-----END ", "PRIVATE KEY-----");
    const text = `{"k":"${pem}"}`;
    const c = cloakOne(text);
    assert.ok(!c.cloakedText.includes("\n"));
    assert.doesNotThrow(() => JSON.parse(c.cloakedText));
    assert.equal(restoreFromAI(c.cloakedText, c.entries).restoredText, text);
  });

  test("PEM cloak survives CRLF re-flow", () => {
    const pem = j("-----BEGIN ", "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJ\n-----END ", "PRIVATE KEY-----");
    const c = cloakOne(pem);
    const reply = c.cloakedText.replace(/\n/g, "\r\n");
    assert.equal(restoreFromAI(reply, c.entries).restoredText, pem);
  });
});

describe("samples and round trip", () => {
  test("three samples with the expected ids", () => {
    assert.deepEqual(DEMO_SAMPLES.map((s) => s.id), ["incident-log", "client-email", "customer-json"]);
    assert.equal(getSampleById("client-email").id, "client-email");
    assert.equal(getSampleById("nope"), null);
  });

  for (const sample of DEMO_SAMPLES) {
    test(`${sample.id}: no raw value survives cloaking and restore is exact`, () => {
      const result = cloakOne(sample.text);
      assert.ok(result.entries.length >= 8);
      for (const e of result.entries) assert.ok(!result.cloakedText.includes(e.rawValue), e.rawValue);
      assert.equal(restoreFromAI(result.cloakedText, result.entries).restoredText, sample.text);
    });

    test(`${sample.id}: stopwords stay readable`, () => {
      const result = cloakOne(sample.text);
      for (const word of ["お客様", "皆様", "弊社"]) {
        assert.ok(sample.text.includes(word));
        assert.equal(result.cloakedText.split(word).length, sample.text.split(word).length, word);
      }
    });

    test(`${sample.id}: cloaked text scans clean`, () => {
      assert.deepEqual(leftIn(cloakOne(sample.text).cloakedText, { strictEntropy: true }), []);
    });

    for (const lang of ["ja", "en"]) {
      test(`${sample.id}: simulated ${lang} reply round-trips`, () => {
        const result = cloakOne(sample.text);
        const reply = buildSimulatedAiReply(result, sample.id, lang);
        for (const e of result.entries) assert.ok(!reply.includes(e.rawValue), e.rawValue);
        const restored = restoreFromAI(reply, result.entries);
        assert.equal(restored.replacedCount, result.entries.length);
        assert.deepEqual(restored.unmatchedTokens, []);
        for (const e of result.entries) assert.ok(restored.restoredText.includes(e.rawValue), e.rawValue);
      });
    }
  }

  test("reply uses custom cloaks and omits disabled entries", () => {
    const vault = new CloakVault();
    const text = "佐藤様と鈴木様";
    const first = vault.cloak(text);
    vault.updateCustomCloak(first.entries[0].tokenId, "甲さま役");
    vault.toggleEntry("鈴木", false);
    const result = vault.cloak(text);
    const reply = buildSimulatedAiReply(result, "unknown-id");
    assert.ok(reply.includes("甲さま役") && !reply.includes("担当者B") && !reply.includes("鈴木"));
    assert.ok(restoreFromAI(reply, result.entries).restoredText.includes("佐藤"));
  });

  test("property: generated mixed documents round-trip", () => {
    let seed = 42;
    const rand = (n) => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return Math.floor((seed / 2147483648) * n);
    };
    const parts = [
      () => `192.168.${rand(255)}.${1 + rand(254)}`,
      () => `user${rand(50)}@corp${rand(5)}.co.jp`,
      () => `0${3 + rand(3)}-${1000 + rand(9000)}-${1000 + rand(9000)}`,
      () => `password=Pw${rand(1e9)}xyz`,
      () => ["佐藤様", "鈴木部長", "高橋さん", "お客様", "皆様"][rand(5)],
      () => "株式会社北陸精機",
      () => "の件です。",
      () => "\n",
    ];
    for (let run = 0; run < 200; run += 1) {
      const text = Array.from({ length: 30 }, () => parts[rand(parts.length)]()).join(" ");
      const result = cloakOne(text);
      assert.equal(restoreFromAI(result.cloakedText, result.entries).restoredText, text);
      assert.deepEqual(leftIn(result.cloakedText), []);
      assert.ok(result.roundTripOk);
    }
  });
});

describe("ReDoS resistance: 100 KB adversarial input under 150 ms", () => {
  const fill = (unit) => unit.repeat(Math.ceil(102400 / unit.length)).slice(0, 102400);
  const units = [
    "a", "A1", "1", "1 ", "1-", "4111 ", ".", "a.", "@", "a@a.", ":", "a:", "=", " ", "-", "_", "/",
    "sk-", "sk-proj-", "-sk-ant-", "eyJ", "-eyJ", "eyJaaaaaaaa.", "Bearer ", "AKIA", "SG.",
    "-----BEGIN PRIVATE KEY-----", "-----BEGIN ", "postgres://", "postgres://a:", "redis://:a@",
    "token=", "password: ", 'secret="', "key ", "+81-", "0", "090", "様", "佐藤様", "部長", "佐藤 ",
    "漢", "漢様", "漢さん", "営業部長", "アア様", "ア", "株式会社", "漢株式会社", "氏名: ", "氏名:漢 ", "〒", "〒000-", "東京都", "神奈川県漢市",
    "東京都あ区1", "aA1+", "Xy9_", "2001:db8:", "1.1.1.",
  ];
  for (const unit of units) {
    test(JSON.stringify(unit), () => {
      const text = fill(unit);
      const started = performance.now();
      scanSecrets(text, { strictEntropy: true, customDictionary: ["zzzz-not-there"] });
      const elapsed = performance.now() - started;
      assert.ok(elapsed < 150, `${elapsed.toFixed(1)} ms`);
    });
  }

  test("restorer on 100 KB of near-miss tokens", () => {
    const entries = Array.from({ length: 200 }, (_, i) => ({ cloakValue: `CUSTOM_TERM_${i}`, rawValue: `r${i}`, enabled: true }));
    for (const unit of ["CUSTOM_TERM_", "a", "10.240.", "CLOAK_", "a".repeat(16) + "CLOAK_"]) {
      const started = performance.now();
      restoreFromAI(fill(unit), entries);
      const elapsed = performance.now() - started;
      assert.ok(elapsed < 150, `${unit}: ${elapsed.toFixed(1)} ms`);
    }
  });
});

// ---------------------------------------------------------------------------
// Audit regressions
// ---------------------------------------------------------------------------

const PW = j("Hk9v", "Q2mZx7p");

// Cloaks, checks that none of `secrets` survives and that restoring is exact.
function assertHidden(text, secrets, options) {
  const result = cloakOne(text, options);
  for (const secret of secrets) {
    assert.ok(!result.cloakedText.includes(secret), `${secret} left in: ${result.cloakedText}`);
  }
  assert.equal(restoreFromAI(result.cloakedText, result.entries).restoredText, text);
  assert.equal(result.roundTripOk, true);
  assert.equal(result.stats.roundTripOk, true);
  return result;
}

describe("B1: a detected value is hidden everywhere", () => {
  test("password repeated without a key gets the same cloak", () => {
    const result = assertHidden(`DB_PASSWORD=${PW}\nretry with ${PW}`, [PW]);
    assert.equal(result.cloakedText, "DB_PASSWORD=CLOAK_SECRET_01\nretry with CLOAK_SECRET_01");
    assert.equal(result.entries[0].occurrences, 2);
  });

  test("occurrence before the detection, and glued to other text", () => {
    assertHidden(`tried ${PW} then x_${PW}_y\npassword: ${PW}`, [PW]);
  });

  test("URI password, user and host are hidden on their own", () => {
    const text = [
      `URL=postgres://orders_rw:${PW}@db01.corp-x.jp:6543/orders`,
      `pw was ${PW}`,
      "login orders_rw failed",
      "ping db01.corp-x.jp",
    ].join("\n");
    const result = assertHidden(text, [PW, "orders_rw", "db01.corp-x.jp"]);
    assert.ok(result.cloakedText.includes("pw was CLOAK_PASS_01"));
    assert.ok(result.cloakedText.includes("login cloak_user_01 failed"));
    assert.ok(result.cloakedText.includes("ping cloak-db-01.internal"));
    assert.equal(result.entries.length, 1);
    assert.equal(result.entries[0].occurrences, 4);
  });

  test("an AI may quote one part of the URI cloak", () => {
    const { entries } = cloakOne(`postgres://orders_rw:${PW}@db01.corp-x.jp:6543/orders`);
    const reply = "CLOAK_PASS_01 / cloak_user_01 @ cloak-db-01.internal (cloak-db-01.internal:5432) cloak_db_01";
    const restored = restoreFromAI(reply, entries);
    assert.equal(restored.restoredText, `${PW} / orders_rw @ db01.corp-x.jp (db01.corp-x.jp:6543) orders`);
    assert.deepEqual(restored.unmatchedTokens, []);
  });

  test("generic user names and local hosts are not swept", () => {
    const text = `postgres://admin:${PW}@localhost:5432/app\nadmin page on localhost`;
    assert.ok(cloakOne(text).cloakedText.includes("admin page on localhost"));
  });

  test("disabling the entry leaves every occurrence", () => {
    const vault = new CloakVault();
    const text = `DB_PASSWORD=${PW} / ${PW}`;
    vault.cloak(text);
    vault.toggleEntry(PW, false);
    assert.equal(vault.cloak(text).cloakedText, text);
  });

  test("company stem is hidden and restorable", () => {
    const result = assertHidden("株式会社青空商事の件。青空商事との契約。", ["青空商事"]);
    assert.equal(result.cloakedText, "株式会社サンプルAの件。サンプルAとの契約。");
    assert.equal(restoreFromAI("サンプルA社へ", result.entries).restoredText, "青空商事社へ");
  });

  test("person without an honorific later on", () => {
    const result = assertHidden("佐藤部長に相談。佐藤が後日回答。弊社佐藤担当。", ["佐藤"]);
    assert.equal(result.cloakedText, "担当者A部長に相談。担当者Aが後日回答。弊社担当者A担当。");
  });

  test("a stem cloak already written in the text is not reused", () => {
    const result = assertHidden("サンプルA と 株式会社青空商事。青空商事へ。", ["青空商事"]);
    assert.equal(result.cloakedText, "サンプルA と 株式会社サンプルB。サンプルBへ。");
  });

  test("greetings are not swept as names", () => {
    const text = "毎度お世話様です。いつもお世話になっております。";
    assert.equal(cloakOne(text).cloakedText, text);
  });

  test("surname of a full name is hidden on its own", () => {
    assertHidden("佐藤 太郎様より。佐藤が来社。", ["佐藤"]);
  });

  test("two people side by side are both hidden everywhere", () => {
    assertHidden("氏名：山田花子 佐藤部長に共有。佐藤が対応。", ["山田花子", "佐藤"]);
    assertHidden("山田花子 佐藤部長に共有。佐藤が対応。", ["佐藤"]);
    assertHidden("佐藤 太郎様より。太郎が来社。", ["太郎"]);
  });

  test("names are not matched inside longer words", () => {
    const text = "青山さんと打合せ。南青山の青山学院へ。林様の森林";
    const result = assertHidden(text, ["青山さん"]);
    assert.ok(result.cloakedText.includes("南青山の青山学院へ"));
    assert.ok(result.cloakedText.includes("森林"));
  });
});

describe("B2: everyday ways of writing a password", () => {
  const found = [
    `本番DB_PASSWORD=${PW}`,
    `社内api_key: ${PW}`,
    `１２３postgres://svc:${PW}@db7.corp-x.jp/app`,
    `password            = "${PW}"`,
    `password${" ".repeat(60)}: ${PW}`,
    `pass=${PW}`,
    `pw: ${PW}`,
    `passphrase = ${PW}`,
    `credential=${PW}`,
    `auth_key=${PW}`,
    `authkey=${PW}`,
    `smtp_pass=${PW}`,
    `db_pass=${PW}`,
    `DB_PASSWORD_PROD=${PW}`,
    `パスワード：${PW}`,
    `ログインパスワード: ${PW}`,
    `暗証番号＝${PW}`,
    `<password>${PW}</password>`,
    `<secret>${PW}</secret>`,
    `<apiKey>${PW}</apiKey>`,
    `{\\"password\\":\\"${PW}\\"}`,
    `curl -u admin:${PW} https://api.corp-x.jp/v1`,
    `curl --user admin:${PW} https://api.corp-x.jp/v1`,
    `パスワードは ${PW} ではなく password: ${PW}です`,
  ];
  for (const text of found) {
    test(text.replace(/ {4,}/g, " … "), () => assertHidden(text, [PW]));
  }

  test("strong keys accept four characters", () => {
    for (const [text, value] of [
      ["DB_PASSWORD=abc1234", "abc1234"],
      ["暗証番号: 4821", "4821"],
      ["token=ab12", "ab12"],
    ]) assert.deepEqual(raws(text), [value], text);
    assert.deepEqual(raws("signing_key=abc1234"), []);
  });

  test("a parenthesis inside a password does not make it a call", () => {
    for (const value of ["Hk9v(Q2mZx7p", "Hk9v(Q2)mZx7p"]) assert.deepEqual(raws(`DB_PASSWORD=${value}`), [value]);
    assert.deepEqual(raws("password = getSecret(name, 2)\ntoken = z.string().min(8)"), []);
  });

  test("placeholders are matched as a whole", () => {
    const value = j("example-prod-", PW);
    assert.deepEqual(raws(`password=${value}`), [value]);
    assert.deepEqual(raws("password=example\ntoken=test\nsecret=<your-secret>\npassword: ${{ secrets.X }}"), []);
  });

  test("type names, settings and labels are not secrets", () => {
    const text = [
      "password: string;",
      "token: Optional[str]",
      "token = await fetchToken()",
      "tokenType: Bearer",
      "token_ttl: 86400",
      "パスワード: 変更済み",
      "password: 'パスワード'",
      "password: req.body.password",
      "<password></password>",
      "docker run --user 1000:1000 img",
      "PASS: renders_header",
      "if (password === confirm) {",
      "const token = cookie;",
    ].join("\n");
    assert.deepEqual(raws(text), []);
  });
});

describe("B3: cloaks next to letters and digits", () => {
  for (const text of [
    "TEL03-1234-5678 まで",
    "host192.168.1.5:80 が落ちた",
    "release v1.2.3.4 を配布",
    "No.0312345678番",
  ]) {
    test(text, () => {
      const result = cloakOne(text);
      assert.ok(result.entries.length === 1, result.cloakedText);
      assert.equal(restoreFromAI(result.cloakedText, result.entries).restoredText, text);
      assert.equal(result.roundTripOk, true);
    });
  }

  test("a custom term inside a longer word round-trips", () => {
    const options = { customDictionary: ["acme"] };
    const result = assertHidden("acme01.local と myacmeserver", ["acme"], options);
    assert.equal(result.cloakedText, "[CUSTOM_TERM_A]01.local と my[CUSTOM_TERM_A]server");
    assert.equal(restoreFromAI("CUSTOM_TERM_A01.local", result.entries).restoredText, "acme01.local");
  });

  test("Markdown escapes are restored", () => {
    const { entries } = cloakOne(`sato@corp-x.jp password=${PW} acme`, { customDictionary: ["acme"] });
    const reply = "member\\_01@company-a.example / CLOAK\\_SECRET\\_01 / \\[CUSTOM\\_TERM\\_A\\] / CUSTOM\\_TERM\\_A.";
    const restored = restoreFromAI(reply, entries);
    assert.equal(restored.restoredText, `sato@corp-x.jp / ${PW} / acme / acme.`);
    assert.deepEqual(restored.unmatchedTokens, []);
  });

  test("roundTripOk reports an ambiguous result", () => {
    const vault = new CloakVault();
    vault.cloak("佐藤様と鈴木様");
    const [a] = vault.getEntries();
    vault.updateCustomCloak(a.tokenId, "甲役");
    vault.toggleEntry("鈴木", false);
    assert.equal(typeof vault.cloak("佐藤様").roundTripOk, "boolean");
  });
});

describe("B4: the cloak ranges also exist in real documents", () => {
  test("a real value equal to an issued cloak gets its own cloak", () => {
    const vault = new CloakVault();
    assert.equal(vault.cloak("192.168.1.5").cloakedText, "10.240.1.5");
    const second = vault.cloak("10.240.1.5 と 192.168.1.5");
    const [real, cloaked] = second.cloakedText.split(" と ");
    assert.notEqual(real, "10.240.1.5");
    assert.notEqual(real, cloaked);
    assert.equal(second.roundTripOk, true);
    assert.equal(restoreFromAI(second.cloakedText, vault.getEntries()).restoredText, "10.240.1.5 と 192.168.1.5");
  });

  test("an issued cloak appearing as plain text is renumbered", () => {
    const vault = new CloakVault();
    vault.cloak("佐藤様");
    const second = vault.cloak("担当者Aは仮の呼び名。佐藤様");
    assert.equal(second.cloakedText, "担当者Aは仮の呼び名。担当者B様");
    assert.equal(second.roundTripOk, true);
  });

  test("a real 10.240 address later in the text is never reused", () => {
    assertHidden("192.168.1.5 then 10.240.1.5", ["192.168.1.5"]);
  });

  test("15,000 distinct addresses in 200 KB stay fast", () => {
    const lines = Array.from({ length: 15000 }, (_, i) => `10.${100 + (i >> 8)}.${i & 255}.7`);
    for (let i = 0; i < 200; i += 1) lines[i * 70] = `10.240.1.${i}`;
    const text = lines.join("\n");
    assert.ok(text.length > 180000);
    const started = performance.now();
    const result = cloakOne(text);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 800, `${elapsed.toFixed(1)} ms`);
    assert.equal(result.entries.length, 15000);
    assert.equal(new Set(result.entries.map((e) => e.cloakValue)).size, 15000);
    assert.ok(result.entries.every((e) => /^10\.2[45][0-9](\.[0-9]{1,3}){2}$/.test(e.cloakValue)));
    assert.equal(result.roundTripOk, true);
  });

  test("many distinct /16 networks still give valid addresses", () => {
    const text = Array.from({ length: 3000 }, (_, i) => `${11 + (i >> 8)}.${i & 255}.1.1`).join("\n");
    const result = cloakOne(text);
    for (const e of result.entries) {
      assert.ok(e.cloakValue.split(".").every((part) => Number(part) <= 255), e.cloakValue);
    }
    assert.equal(result.roundTripOk, true);
  });
});

describe("M1: secrets containing a slash", () => {
  test("Slack incoming webhook URL", () => {
    const url = j("https://hooks.slack.com/services/", "T0AB1CD2E/", "B0FG3HJ4K/", "a1B2c3D4e5F6g7H8i9J0k1L2");
    const result = assertHidden(`post to ${url} now`, ["T0AB1CD2E", "a1B2c3D4e5F6g7H8i9J0k1L2"]);
    assert.equal(result.entries[0].cloakValue, "https://hooks.slack.com/services/CLOAK_01_REDACTED");
  });

  test("Azure storage account key", () => {
    const key = j("Zm9vYmFy/Q2xvYWs+", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6==");
    const text = `DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=${key};EndpointSuffix=core.windows.net`;
    const result = assertHidden(text, [key]);
    assert.ok(result.cloakedText.includes("AccountName=demo;AccountKey=CLOAK_SECRET_01;EndpointSuffix"));
  });

  test("random Base64 with a slash in strict mode", () => {
    const key = j("wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYzR4mP9qL2vT8x");
    assert.deepEqual(raws(`aws ${key} end`, { strictEntropy: true }), [key]);
  });

  test("paths and URL paths stay readable", () => {
    const text = [
      "/usr/local/share/Application1/Resources2/Localization3",
      "src/components/UserProfile2/AccountSettings3/index",
      "https://cdn.corp-x.jp/assets/Ab3dEf6hIj9kLm2nOp5qRs8tUv/1XyZ",
    ].join(" ");
    assert.deepEqual(raws(text, { strictEntropy: true }), []);
  });
});

describe("M2: cut-off PEM and PGP keys", () => {
  const body = j("MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MrFQ1sE9dQ+aBcD\n", "kR9mZ2xQ7vLpT4nWc8yHs3JdF6gKaUb1Ee5Oi0VtYrXqPjNhMlDwSzAfCgBv2m9\n", "q8W3e7R1t5Y9==");

  test("BEGIN line without END hides the Base64 block only", () => {
    const head = j("-----BEGIN RSA ", "PRIVATE KEY-----");
    const result = assertHidden(`${head}\n${body}\n\n以上がログです。`, ["MIIEowIBAAKCAQEA", "kR9mZ2xQ7vLp", "q8W3e7R1t5Y9"]);
    assert.ok(result.cloakedText.endsWith("\n\n以上がログです。"));
    assert.equal(result.entries[0].category, "PRIVATE_KEY");
  });

  test("escaped one-line key cut off inside JSON", () => {
    const head = j("-----BEGIN ", "PRIVATE KEY-----");
    const text = `{"k":"${head}\\n${body.replace(/\n/g, "\\n")}"}`;
    const result = assertHidden(text, ["MIIEowIBAAKCAQEA", "q8W3e7R1t5Y9"]);
    assert.doesNotThrow(() => JSON.parse(result.cloakedText));
  });

  test("PGP private key block", () => {
    const block = j("-----BEGIN PGP PRIVATE KEY", " BLOCK-----\nVersion: GnuPG v2\n\n", body, "\n=abcd\n-----END PGP PRIVATE KEY", " BLOCK-----");
    assert.deepEqual(raws(`key:\n${block}\ndone`), [block]);
  });

  test("the marker alone in prose is left as it is", () => {
    assert.deepEqual(raws(j("-----BEGIN ", "PRIVATE KEY----- という行が必要です")), []);
  });
});

describe("M3: credentials in a URL of any scheme", () => {
  for (const scheme of ["http", "https", "ftp", "ssh", "sftp", "git+ssh", "smtp"]) {
    test(scheme, () => {
      const text = `${scheme}://deploy:Hk9!vQ2mZx7p@git.corp-x.jp/repo を確認`;
      const result = assertHidden(text, ["Hk9!", "vQ2mZx7p", "git.corp-x.jp"]);
      assert.equal(result.cloakedText, `${scheme}://cloak_user_01:CLOAK_PASS_01@cloak-host-01.internal/repo を確認`);
    });
  }

  test("example.com, ports and awkward passwords", () => {
    for (const password of ["Hk9!vQ2mZx7p", "p@ss@W0rd", "ab/cd#Ef12"]) {
      assertHidden(`https://deploy:${password}@git.example.com:8443/repo`, [password]);
    }
  });

  test("a CLOAK_ look-alike elsewhere in the URI does not exempt the password", () => {
    assertHidden(`postgres://svc:${PW}@db7.corp-x.jp/CLOAK_SECRET_01`, [PW]);
  });

  test("URLs without credentials are not flagged", () => {
    assert.deepEqual(raws("https://registry.corp-x.jp:443/@scope/pkg と https://a.jp/x:y@z"), []);
    assert.deepEqual(raws("https://user:${TOKEN}@github.com/o/r"), []);
  });
});

describe("M4: notation variants and full-width characters", () => {
  for (const phone of [
    "03(1234)5678", "(03)1234-5678", "0312345678", "090 1234 5678", "03 1234 5678",
    "+1 415-555-2671", "+14155552671",
    "０９０－１２３４－５６７８", "０３（１２３４）５６７８", "090ー1234ー5678", "090−1234−5678", "090‐1234‐5678",
  ]) {
    test(`phone ${phone}`, () => {
      assert.deepEqual(ofCategory(`電話は ${phone} です`, "PERSONAL_ID"), [phone]);
      assertHidden(`電話は ${phone} です`, [phone]);
    });
  }

  test("full-width e-mail, card, My Number, IP and key/value", () => {
    assertHidden("連絡先：sato＠client.jp", ["sato＠client.jp"]);
    assertHidden("カード　４１１１　１１１１　１１１１　１１１１", ["４１１１"]);
    assertHidden("番号１２３４５６７８９０１８です", ["１２３４５６７８９０１８"]);
    assertHidden("接続元１９２．１６８．１．５", ["１９２．１６８．１．５"]);
    assertHidden(`password：${PW}`, [PW]);
  });

  test("long vowels in Japanese are untouched", () => {
    assert.deepEqual(raws("ユーザーのサーバー１号ー２号"), []);
  });
});

describe("M5: company and person names in business mail", () => {
  for (const org of [
    "(株)青空商事", "（株）青空商事", "㈱青空商事", "(有)青空商事", "（有）青空商事", "㈲青空商事",
    "青空商事(株)", "青空商事㈱", "株式会社 青空商事", "株式会社　青空商事", "株式会社さくら", "株式会社みどり",
  ]) {
    test(`company ${org}`, () => {
      assert.deepEqual(ofCategory(`、${org}の件`, "JP_ORG"), [org]);
      assertHidden(`、${org}の件`, [org.includes("さくら") ? "さくら" : org.includes("みどり") ? "みどり" : "青空商事"]);
    });
  }

  test("abbreviated forms keep their shape in the cloak", () => {
    assert.equal(cloakOne("（株）青空商事").cloakedText, "（株）サンプルA");
    assert.equal(cloakOne("青空商事㈱").cloakedText, "サンプルA㈱");
  });

  test("phrases that are not company names", () => {
    for (const phrase of [
      "株式会社です", "株式会社ですが", "株式会社という形態", "株式会社かどうか", "株式会社になる", "株式会社ならば",
      "株式会社の場合", "添付（有）", "駐車場(有)", "（有）・（無）", "株式会社 御中",
    ]) assert.deepEqual(ofCategory(`、${phrase}。`, "JP_ORG"), [], phrase);
    assert.deepEqual(ofCategory("青空株式会社 営業窓口", "JP_ORG"), ["青空株式会社"]);
  });

  for (const [text, name] of [
    ["氏名：山田花子", "山田花子"], ["担当: 田中太郎", "田中太郎"], ["名前: 鈴木一郎", "鈴木一郎"],
    ["担当者：佐藤", "佐藤"], ["氏名: 高橋さくら", "高橋さくら"], ["高橋さくら様", "高橋さくら"],
    ["山田　花子 様", "山田　花子"], ["山田 様", "山田"],
  ]) {
    test(`person in ${text}`, () => assert.deepEqual(ofCategory(text, "JP_PERSON"), [name]));
  }

  test("phrases that are not person names", () => {
    for (const phrase of [
      "株主様", "自治体様", "金融機関様", "校長先生", "職人さん", "担当: 営業部", "担当：未定", "氏名: 不明",
      "お疲れ様", "皆さまの様子", "今後ともお客様", "毎度お世話様", "氏名 様", "担当: 別途連絡", "名前: 未入力",
    ]) assert.deepEqual(ofCategory(`、${phrase}。`, "JP_PERSON"), [], phrase);
  });
});

describe("minor: custom cloaks, false positives, addresses, samples, leftovers", () => {
  test("updateCustomCloak refuses short, leaking and already-present values", () => {
    const vault = new CloakVault();
    const [a] = vault.cloak(`佐藤様 DB_PASSWORD=${PW}`).entries;
    assert.equal(vault.updateCustomCloak(a.tokenId, "甲"), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, `x-${PW}`), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, "取引先A", "これは取引先Aの件"), false);
    assert.equal(vault.updateCustomCloak(a.tokenId, "取引先A", "別の本文"), true);
  });

  test("code and business text stay readable", () => {
    const text = [
      "maxTokens: 100000000",
      "accessToken: accessToken",
      'className="sk-loading-indicator-container"',
    ].join("\n");
    assert.deepEqual(raws(text), []);
  });

  for (const [text, address] of [
    ["東京都新宿区西新宿2-8-1東京都庁の田中さん", "東京都新宿区西新宿2-8-1"],
    ["大阪府大阪市北区梅田3-1-3山田太郎", "大阪府大阪市北区梅田3-1-3"],
    ["北海道札幌市中央区北1条西2丁目担当まで", "北海道札幌市中央区北1条西2丁目"],
    ["東京都港区芝公園4-2-8東京タワー3階にて", "東京都港区芝公園4-2-8東京タワー3階"],
  ]) {
    test(`address in ${text}`, () => assert.deepEqual(ofCategory(text, "JP_ADDRESS"), [address]));
  }

  test("the person after an address is detected separately", () => {
    assert.deepEqual(ofCategory("東京都新宿区西新宿2-8-1東京都庁の田中さん", "JP_PERSON"), ["田中"]);
  });

  test("samples use only made-up domains and phone numbers", () => {
    const all = DEMO_SAMPLES.map((s) => s.text).join("\n");
    assert.doesNotMatch(all, /\.co\.jp|systems\.jp|4821-7735|221-4567|3333-9021|5555-1284/);
    for (const m of all.matchAll(/@([A-Za-z0-9.-]+\.[a-z]+)/g)) {
      if (!m[1].startsWith("db01.")) assert.match(m[1], /\.example$/);
    }
    for (const id of ["incident-log", "client-email"]) {
      assert.ok(ofCategory(getSampleById(id).text, "PERSONAL_ID").some((v) => v.endsWith(".example")), id);
    }
  });

  test("leftover pseudonyms are reported", () => {
    const reply = "サンプルA社の担当者 A と担当者Ｂ、cloak-db-01.internal、cloak-host-02.internal、[CUSTOM_TERM_C]";
    assert.deepEqual(restoreFromAI(reply, []).unmatchedTokens, [
      "サンプルA社", "担当者 A", "担当者Ｂ", "cloak-db-01.internal", "cloak-host-02.internal", "CUSTOM_TERM_C",
    ]);
  });
});

describe("ReDoS resistance for the new rules", () => {
  const fill = (unit) => unit.repeat(Math.ceil(102400 / unit.length)).slice(0, 102400);
  const units = [
    "password ", `password${" ".repeat(64)}`, "パスワード", "パス:", "<password>", "<a>a</", "curl -u ", "curl -u a:",
    "://a:", "https://a:", "a://a:b@", "https://a:bbbb@h ", '\\"', 'password: \\"', "password=a(", "password=a.a",
    "+1 ", "+1 1 ", "(03)", "0(1)", "０", "－", "㈱", "株式会社 ", "株式会社あ", "あ株式会社", "担当: ", "名前:漢 ",
    "様 ", " 様", "高橋さくら様", "佐藤様佐藤 ", "AccountKey=", "https://hooks.slack.com/services/T", "a/", "Ab1/",
    "PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY-----\n", "〒000 市1-", "東京都a市1-1-", "sk-a-", "cloak_",
  ];
  for (const unit of units) {
    test(JSON.stringify(unit), () => {
      const text = fill(unit);
      const started = performance.now();
      cloakOne(text, { strictEntropy: true });
      const elapsed = performance.now() - started;
      assert.ok(elapsed < 150, `${elapsed.toFixed(1)} ms`);
    });
  }

  test("thousands of distinct secrets and names", () => {
    const secrets = Array.from({ length: 2000 }, (_, i) => `password=Pw${i}xQ9z${"a".repeat(i % 40)}`);
    const text = secrets.join("\n").slice(0, 102400);
    const started = performance.now();
    const result = cloakOne(text);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 300, `${elapsed.toFixed(1)} ms`);
    assert.equal(result.roundTripOk, true);
  });
});

describe("core purity", () => {
  test("no network, DOM or storage APIs and no runtime dependencies", () => {
    const dir = new URL("../src/core/", import.meta.url);
    for (const name of readdirSync(dir)) {
      const source = readFileSync(new URL(name, dir), "utf8");
      assert.doesNotMatch(source, /\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon|innerHTML|localStorage|sessionStorage|indexedDB|document|window)\s*[.(]/, name);
      for (const m of source.matchAll(/from\s+"([^"]+)"/g)) assert.ok(m[1].startsWith("./"), `${name}: ${m[1]}`);
    }
  });
});
