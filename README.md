# PromptCloak

[![CI](https://github.com/hikabotdesk-tech/prompt-cloak/actions/workflows/ci.yml/badge.svg)](https://github.com/hikabotdesk-tech/prompt-cloak/actions/workflows/ci.yml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](package.json)
[![CSP connect-src none](https://img.shields.io/badge/CSP-connect--src%20'none'-10b981)](index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/demo-GitHub%20Pages-38bdf8)](https://hikabotdesk-tech.github.io/prompt-cloak/)

**Cloak secrets before prompting AI. Restore real names, IPs & keys in 0.01 s.**
100% client-side, CSP-locked (`connect-src 'none'`), zero-dependency prompt sanitizer + round-trip restorer + single-HTML offline portable build + EXIF-strip screenshot redactor.

### ▶ Live Demo: https://hikabotdesk-tech.github.io/prompt-cloak/
### 📦 Offline Single-HTML Portable Build: [promptcloak-offline.html](https://hikabotdesk-tech.github.io/prompt-cloak/promptcloak-offline.html)

![PromptCloak — Cloak secrets before prompting AI & Restore in 0.01s](og-image.png)

- **Topology-Preserving Smart Pseudonymization** — instead of destroying context with `[REDACTED]`, keeps structure intact (`192.168.10.45 → 10.240.1.45`, `sato@example.co.jp → member_01@company-a.example`, `sk-proj-9f8a... → sk-proj-CLOAK_01_REDACTED`, `株式会社北陸精機 → 株式会社サンプルA`) so AI reasoning stays sharp. To preserve network structure, an IPv4 cloak keeps the last octet (the final number) of the original when that address is still free
- **0.01 s Round-Trip Restore** — paste the AI's reply (even if wrapped in Markdown backticks or shifted in casing) and restore every real company name, person, IP, and key in a single longest-match pass (immune to double-replacement bugs)
- **3-Layer Hybrid Detector** — 30+ high-precision patterns across 3 layers
  1. **High-precision signatures** (OpenAI, Anthropic, AWS, GCP, GitHub, Stripe, Slack, JWT, PEM private keys, DB URIs, Bearer tokens, Luhn-verified credit cards, check-digit-verified Japan My Number, emails, IPv4/IPv6, JP/intl phones)
  2. **Shannon Entropy Scanner** — catches unknown internal tokens/secrets in `key=value` / JSON / YAML / `.env` via randomness math ($H \ge 4.1$ bits/char) with false-positive whitelists
  3. **Japanese Business Entity Detector + Custom Dictionary** — detects Japanese corporate entities (`株式会社〇〇`, `合同会社〇〇`), honorific/titled names (`佐藤部長`, `鈴木様`), and postal addresses with a strict stop-word list so common phrases (`お客様`, `皆様`, `担当者様`, `弊社`) are never mangled
- **Verifiable Zero-Network Security** —
  - Strict browser-enforced CSP: `default-src 'none'; connect-src 'none'; form-action 'none'; object-src 'none'` — this blocks script requests such as fetch / XHR / Beacon. It is not a shield against browser extensions, malware, clipboard sync, page navigation, same-origin assets or WebRTC (the app does not send your input through any of them)
  - **Live Block Test** inside the Trust Modal (click to prove the browser itself rejects outbound `fetch`)
  - **Airplane-Mode Ready** + **RAM-Only Vault** (your text and the mapping are never written to `localStorage`, `IndexedDB`, or cookies; blocklist terms stay in memory unless you choose to save them) + **`🔥 Burn Session`** (`Esc` ×2 outside text fields)
  - **1-File Portable Offline HTML (`promptcloak-offline.html`)** protected by exact **SHA-256 CSP hashes** — drop one file on any restricted corporate PC and use forever offline
- **Built-in Screenshot Redaction Pad** — `Ctrl+V` any screenshot, strip EXIF/GPS metadata via Canvas re-encoding, and cover areas with solid blackout boxes (use these for text) or pixelation (not for text, which can sometimes be guessed back); never a Gaussian blur
- **Zero Dependencies, Zero Build for Pages, Bilingual JA / EN** — pure ES modules, zero `innerHTML`, zero external fonts or CDNs

---

## 日本語ガイド

**ChatGPT・Claude・Gemini・Codex に社外秘のログ・ソースコード・取引先メールを貼る前に、機密情報だけを 0.01 秒で安全な仮名へ変換し、AIの返答をワンタップで元の実名・実IPへ自動復元できる無料・完全オフラインツールです。**

### 使い方（最短3ステップ）

1. **原文を貼る（またはサンプルを1クリック）** — 危険箇所が重大度別（🔴 秘密鍵・トークン / 🟠 個人情報・IP / 🟡 日本語の社名・人名）に色分けハイライトされます。漏れた語句もドラッグ選択1クリックで即伏字（このタブのメモリにのみ保持）。「社内NG辞書」に追加した語句も初期状態はメモリのみで、「ブラウザに保存」を選んだものだけが localStorage に残ります。保存した語句は同じ配信元の他ページ等から読める可能性があるため、機密性の高い顧客名・パスワードは保存しないでください。
2. **安全なプロンプトをコピーしてAIへ貼る** — 同じ会社・同じサーバーの関係性を保ったダミーに変換されるため、AIの回答精度が落ちません。IPv4 はネットワーク構造を保つため、末尾オクテット（最後の数字）を空きがあれば引き継ぎます（例：`192.168.10.45 → 10.240.1.45`）。
3. **AIの返答を右枠へ貼って復元** — AIが返してきた修正コードや返信メール文を貼り戻すと、0.01秒で元の実名・実IP・実キーへ自動復元されます。

> **ご注意（補助ツールとしての位置づけ）**：自動検知は100%の完全一致を保証するものではありません。AIへ送信する前に必ず中央枠のプレビューを目視で確認してください。敬称やラベルのない日本語人名（例：単体の「田中」）は自動検知されないため、必要に応じて社内NG辞書や選択伏字を使ってください。

### 「本当に外部送信していないの？」の確かめ方

- **ブラウザの CSP（`connect-src 'none'`）による fetch/XHR 等の通信遮断**：仮にプログラムが通信しようとしても、ブラウザ自体がブロックします（ヘッダの盾バッジから「通信遮断を今すぐテスト」を実行できます）。ブラウザ拡張機能・マルウェア・クリップボード履歴・ページ遷移・同一オリジン資産・WebRTC 等は CSP では防げません（本アプリはそれらで入力内容を送りません）。
- **機内モードで動作確認**：Wi-Fiをオフにしたまま、すべての機能が100%動作します。
- **1枚HTMLオフライン版（`promptcloak-offline.html`）**：社内の制限PCでも、単一のHTMLファイルをデスクトップに置くだけでオフライン利用できます。
- **メモリ揮発＆即時焼却**：原文と変換対応表はRAM（メモリ）のみに保持され、`localStorage` や Cookie には一切保存しません。`🔥 全消去`（または入力欄の外で `Esc` キー2回）で即座に破棄できます。

---

## Run locally & Tests / ローカル実行・テスト

Zero runtime dependencies — run directly with Node 22+ and any static server:

```bash
git clone https://github.com/hikabotdesk-tech/prompt-cloak.git
cd prompt-cloak
node --test tests/*.test.mjs        # Unit, round-trip, JP NER, ReDoS & security policy tests
node scripts/build-portable.mjs     # Rebuild single-file promptcloak-offline.html with SHA-256 CSP
python -m http.server 8000          # Open http://localhost:8000/
```

## License

[MIT](LICENSE) © 2026 hikabotdesk-tech
