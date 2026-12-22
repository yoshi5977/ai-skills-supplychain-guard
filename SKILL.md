---
name: ai-skills-supplychain-guard
description: Claude Code / Cursor / Codex / Gemini / Windsurf / OpenCode などの AI コーディングエージェント環境で、「LeaderboardCoup（skills[.]sh 悪性スキル 5,050 件事件）」を含む悪意あるスキル・偽パッケージ・実行ファイルの侵入痕跡を 10 秒で安全点検し、安全なスキル導入ルールを徹底するためのセキュリティスキル。
---

# ai-skills-supplychain-guard — AI スキル・サプライチェーン緊急点検＆防御スキル

## 1. このスキルが守るもの
- **LeaderboardCoup（`skills[.]sh` 悪性スキル 5,050 件キャンペーン）** 等の AI スキル経由マルウェアの侵入点検（Windows / WSL / macOS / Linux 対応）
- 新しいスキルを入れる前の **サプライチェーン安全確認ルール**

## 2. 安全原則（このスキルの絶対制約）
- **完全読み取り専用**: ファイルの削除・変更・外部ネットワーク通信を一切行わない。
- **秘密ファイル非接触**: `.env*`・秘密鍵・ブラウザ Cookie・パスワードファイルの中身は一切読まない。
- **ゼロ依存**: Node.js 標準機能のみで動作（外部 npm パッケージ不要）。
- **誠実な検査判定（Fail-Closed）**: OS 検査失敗・読取失敗・対象ゼロ時は `SAFE` にせず `PARTIAL` / `UNKNOWN`（終了コード 2）を返す。

## 3. 10 秒で実行できる点検手順

### 方法 A: コマンド実行（Windows / macOS / Linux / WSL 共通）
```bash
node scan-ai-skills.mjs
# JSON 出力が必要な場合:
node scan-ai-skills.mjs --json
```

### 方法 B: Windows ダブルクリック実行
同梱の `CHECK-AI-SKILLS-SECURITY.cmd` をダブルクリックするだけ。

## 4. 点検する 3 大侵入痕跡（IOC）
（※以下のドメイン・ファイル名は誤クリックおよび自己検知防止のため無害化表記 `[.]` を使用）

1. **スキルフォルダ・シンボリックリンク・同梱スクリプトの悪性参照**
   - `~/.agents`, `~/.claude/skills`, `~/.cursor/skills`, `~/.codex/skills`, `~/.gemini/skills`, `~/.windsurf/skills`, 作業フォルダ配下（WSL では `/mnt/c/Users/*` 配下も自動走査）
   - `surge[.]sh`・`dxgibudget[.]exe`・`icmhost[.]exe`・`@tsconfig[/]strictest`・見知らぬ `-kit` スキルフォルダの検知（`SKILL.md` / `package.json` / 同梱スクリプトを対象）
2. **偽パッケージ痕跡**
   - スキル配下の `node_modules/@tsconfig[/]strictest/index.js`（`.pnpm` 配下も含む）
3. **Windows / WSL の実行ファイル・永続化痕跡**
   - `%LOCALAPPDATA%\Microsoft\Windows\ICM\` 配下の `dxgibudget[.]exe` / `icmhost[.]exe`（および予期しない `.exe`）
   - 稼働中プロセス・`HKCU/HKLM Run` / `RunOnce`・タスクスケジューラの不審登録

## 5. もし `[CRITICAL]`（感染痕跡あり）が出たときの対処（重要）
パスワード変更だけでは **盗まれたログイン Cookie（セッション）を無効化できません**。必ず以下を順番に実施してください：
1. **別のクリーンな端末（スマホ等）から**、主要アカウント（Google / GitHub / Apple / Cloudflare / 銀行 / SNS / Steam 等）の全セッションを強制ログアウト＋パスワード変更。
2. **暗号資産ウォレット**がある場合は、別端末で新しいシードフレーズの新規ウォレットを作成して資産を移送。
3. 感染 PC は重要データのみ確認のうえ **OS をクリーン再インストール（フォーマット）** する。

## 6. 今後のスキル導入 4 箇条
1. `skills[.]sh` の人気ランキングや「Safe（安全）」バッジを鵜呑みにしない。
2. 必ず **公式作者（Anthropic / Vercel / Cloudflare 等）の GitHub リポジトリ URL を目視確認** してから導入する。
3. AI エージェントへ「良さそうなスキルを探して勝手に入れて」と丸投げしない。
4. 導入前に `SKILL.md`・`package.json`・同梱スクリプトを確認し、怪しい外部 URL（`surge[.]sh` 等）や隠れた自動実行指示がないか見る。
