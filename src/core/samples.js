// Fictional demo data. Secret-shaped strings are assembled from pieces so that
// repository secret scanners do not mistake the sources for leaked credentials.
const join = (...pieces) => pieces.join("");

const OPENAI_KEY = join("sk-", "proj-", "Qm7vT2xLp9RkWd4NsY8cHb3JfZ6gA1eU5tKo0iXr");
const AWS_KEY = join("AKIA", "Z7Q4MNB2XK9TRW5P");
const GITHUB_TOKEN = join("ghp", "_", "R4tY8uI2oP6aS0dF3gH7jK1lZ5xC9vB2nM4q");
const STRIPE_KEY = join("sk_", "live_", "51NqXr7TbLm2VwKc9ZpHd4Js");
const DB_URI = join("postgres", "://", "app_admin", ":", "Hk9!vQ2mZx7p", "@", "db01.hokuriku-seiki.example:5432/orders_prod");
const JWT = join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiJvcGVyYXRvci0wNDIiLCJyb2xlIjoiYWRtaW4ifQ", ".", "c2lnbmF0dXJlLWRlbW8tb25seS0wMDE");

const INCIDENT_LOG = `【障害報告】受注APIが断続的に500を返しています。皆様ご確認ください。
お客様への影響が出ているため、弊社の佐藤部長に報告済みです。一次対応は鈴木さんです。

--- app.log ---
2026-12-22T09:14:03Z ERROR api 192.168.10.45 -> 192.168.10.12 connection pool exhausted
2026-12-22T09:14:05Z WARN  api retry from 192.168.22.8 user=sato@hokuriku-seiki.example
2026-12-22T09:14:09Z ERROR auth Authorization: Bearer ${JWT}
2026-12-22T09:15:11Z INFO  alert sent to ops-oncall@hokuriku-seiki.example

--- .env ---
NODE_ENV=production
DATABASE_URL=${DB_URI}
OPENAI_API_KEY=${OPENAI_KEY}
AWS_ACCESS_KEY_ID=${AWS_KEY}
GITHUB_TOKEN=${GITHUB_TOKEN}
SESSION_SECRET="v8Lq2Zr7Nc4Xy9Tb6Wm3"

原因の切り分けと、修正案をお願いします。`;

const CLIENT_EMAIL = `件名: 次回お打ち合わせと見積書の件

株式会社北陸精機
佐藤部長

いつもお世話になっております。皆様お変わりありませんでしょうか。
弊社の新しい保守プランについて、貴社のご担当者様向けに資料をまとめました。
お客様から頂いたご要望は、弊社窓口の鈴木様と共有しております。

打ち合わせ先: 〒920-0961 石川県金沢市香林坊2-5-1
直通電話: 03-5550-0123（携帯 090-1234-5678）
返信先: tanaka@aozora-systems.example
CC: sato@hokuriku-seiki.example

佐藤様のご都合のよい日時をお知らせください。
青空システムズ株式会社 営業窓口`;

const CUSTOMER_JSON = `{
  "note": "お客様データの移行テスト用。皆様は弊社の環境以外に貼らないでください。",
  "server": "203.0.113.57",
  "api_key": "${STRIPE_KEY}",
  "customers": [
    {
      "氏名": "山田 花子",
      "email": "hanako.yamada@hanamaru-shoji.example",
      "phone": "080-1234-5678",
      "address": "大阪府大阪市北区梅田3-1-3",
      "card": "4111 1111 1111 1111",
      "my_number": "1234-5678-9018"
    },
    {
      "氏名": "高橋 健一",
      "email": "kenichi@hanamaru-shoji.example",
      "phone": "+81-3-5555-0147",
      "address": "愛知県名古屋市中区栄4-8-12",
      "card": "5555-5555-5555-4444",
      "my_number": "9876-5432-1093"
    }
  ]
}`;

const sample = (id, title, description, text) =>
  Object.freeze({
    id,
    label: title.ja,
    title: Object.freeze(title),
    description: Object.freeze(description),
    text,
    customDictionary: Object.freeze([]),
  });

export const DEMO_SAMPLES = Object.freeze([
  sample(
    "incident-log",
    { ja: "障害ログ+.env", en: "Incident log + .env" },
    { ja: "本番ログと.envを貼って原因を相談する例", en: "Ask about a production log and its .env" },
    INCIDENT_LOG,
  ),
  sample(
    "client-email",
    { ja: "取引先メール", en: "Client email" },
    { ja: "取引先へのメールを推敲してもらう例", en: "Polish an email to a client" },
    CLIENT_EMAIL,
  ),
  sample(
    "customer-json",
    { ja: "顧客JSON", en: "Customer JSON" },
    { ja: "顧客データの変換コードを相談する例", en: "Ask for code that converts customer data" },
    CUSTOMER_JSON,
  ),
]);

export function getSampleById(id) {
  return DEMO_SAMPLES.find((s) => s.id === id) || null;
}

const REPLY_TEXT = {
  ja: {
    "incident-log": {
      intro: "ログを確認しました。コネクションプールの枯渇が直接の原因と考えられます。",
      outro: "プール上限の引き上げと、タイムアウトの設定を順に試してください。",
    },
    "client-email": {
      intro: "メール文面を整えました。丁寧さを保ったまま、要件を先に伝える構成にしています。",
      outro: "ご都合の候補日を2〜3件添えると、返信をもらいやすくなります。",
    },
    "customer-json": {
      intro: "データ移行用の変換手順をまとめました。",
      outro: "個人番号とカード番号は、移行先では保存しない設計をおすすめします。",
    },
    default: { intro: "内容を確認しました。", outro: "以上の点をご確認ください。" },
    heading: "確認した項目:",
    labels: {
      API_KEY: "認証情報", PRIVATE_KEY: "秘密鍵", HIGH_ENTROPY: "トークン", NETWORK_ID: "接続元・接続先",
      PERSONAL_ID: "連絡先・個人ID", JP_ORG: "会社", JP_PERSON: "担当", JP_ADDRESS: "所在地", CUSTOM_TERM: "指定語句",
    },
  },
  en: {
    "incident-log": {
      intro: "I reviewed the log. Connection pool exhaustion looks like the direct cause.",
      outro: "Try raising the pool limit first, then set a timeout.",
    },
    "client-email": {
      intro: "I tightened the email so that the request comes first while staying polite.",
      outro: "Offering two or three time slots usually gets a faster reply.",
    },
    "customer-json": {
      intro: "Here is a conversion plan for the data migration.",
      outro: "Avoid storing ID numbers and card numbers in the destination system.",
    },
    default: { intro: "I reviewed the content.", outro: "Please check the points above." },
    heading: "Items reviewed:",
    labels: {
      API_KEY: "Credential", PRIVATE_KEY: "Private key", HIGH_ENTROPY: "Token", NETWORK_ID: "Host",
      PERSONAL_ID: "Contact / ID", JP_ORG: "Company", JP_PERSON: "Contact person", JP_ADDRESS: "Address",
      CUSTOM_TERM: "Listed term",
    },
  },
};

// Quotes the cloaks that are active right now, so restoring always round-trips.
export function buildSimulatedAiReply(cloakResult, sampleId, lang = "ja") {
  const text = lang === "en" ? REPLY_TEXT.en : REPLY_TEXT.ja;
  const known = DEMO_SAMPLES.some((sample) => sample.id === sampleId);
  const body = known ? text[sampleId] : text.default;
  const entries = ((cloakResult && cloakResult.entries) || []).filter((e) => e.enabled !== false);
  const lines = [body.intro, ""];
  if (entries.length > 0) {
    lines.push(text.heading);
    for (const entry of entries) {
      const label = text.labels[entry.category] || entry.category;
      // PEM cloaks span several lines and need their own block.
      if (entry.cloakValue.includes("\n")) lines.push(`- ${label}:`, entry.cloakValue);
      else lines.push(`- ${label}: ${entry.cloakValue}`);
    }
    lines.push("");
  }
  lines.push(body.outro);
  return lines.join("\n");
}
