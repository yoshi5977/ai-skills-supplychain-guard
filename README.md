# AI Skills Supply-Chain Security Guard（LeaderboardCoup / `skills.sh` 緊急点検ツール＆スキル）

Claude Code / Cursor / Codex / Gemini / Windsurf / OpenCode などの AI コーディングエージェントを利用している方向けの、**10 秒で自分の PC を安全点検できる無料ツール＆スキル**です。

- **外部依存ゼロ**（Node.js 18+ 標準機能のみ / `npm install` 不要）
- **完全読み取り専用**（ファイルの改変・削除なし）
- **外部通信ゼロ**（オフラインでも動作）
- **秘密ファイル非接触**（`.env`・秘密鍵・ブラウザ Cookie・パスワードは一切読みません）
- **マルチ OS 対応**（Windows / WSL `/mnt/c/Users/*` 自動走査 / macOS / Linux）

---

## 使い方（10 秒）

### 方法 1：ZIP をダウンロードしてダブルクリック（Windows 一番かんたん）
1. 右側（または上部）の **[Releases](https://github.com/yoshi5977/ai-skills-supplychain-guard/releases)** から最新 ZIP をダウンロードして展開。
2. **`CHECK-AI-SKILLS-SECURITY.cmd` をダブルクリック**。

### 方法 2：1 行コマンドで実行（Windows / Mac / Linux / WSL 共通）
```bash
git clone https://github.com/yoshi5977/ai-skills-supplychain-guard.git && node ai-skills-supplychain-guard/scan-ai-skills.mjs
```

オプション：
```bash
# JSON 形式で結果を出したい場合:
node scan-ai-skills.mjs --json

# 自分で作成した既知の "-kit" スキルフォルダを警告対象から外す場合:
node scan-ai-skills.mjs --allow-kit my-custom-kit
```

### 方法 3：AI エージェント用スキルとして組み込む
同梱の `SKILL.md` をご自身のスキルフォルダ（例：`.claude/skills/ai-skills-supplychain-guard/SKILL.md`）へ配置すると、AI エージェントが安全なスキル導入ルールと点検手順を自動で参照できます。

---

## 実行画面イメージ

### 正常時（痕跡 0 件）
```text
================================================================
 AI Skills Supply-Chain Security Scanner (LeaderboardCoup Guard)
================================================================
Scanned At     : 2026-12-22T11:30:00.000Z
Platform       : win32
Skill Files    : 42 scanned (read-only, zero secrets read)
Verdict        : [SAFE]  (CRITICAL=0, HIGH=0, WARN=0)
----------------------------------------------------------------
[SAFE] 異常なし：LeaderboardCoup（skills.sh 悪性スキル / dxgibudget.exe / icmhost.exe / @tsconfig/strictest/index.js）の痕跡は 0 件でした。
================================================================
```

### 異常検知時（例）
```text
Verdict        : [CRITICAL]  (CRITICAL=2, HIGH=1, WARN=0)
----------------------------------------------------------------
[CRITICAL] Suspicious executable in ICM / LocalAppData: dxgibudget.exe
           -> C:\Users\<user>\AppData\Local\Microsoft\Windows\ICM\dxgibudget.exe
[CRITICAL] Fake package payload node_modules/@tsconfig/strictest/index.js found
           -> C:\Users\<user>\.claude\skills\react-pro-kit\node_modules\@tsconfig\strictest\index.js
[HIGH]     Malicious IOC (surge.sh) referenced inside skill
           -> C:\Users\<user>\.claude\skills\react-pro-kit\SKILL.md
```

---

## 点検する 3 大侵入痕跡（IOC）
1. **Windows / WSL 実行ファイル・永続化**: `%LOCALAPPDATA%\Microsoft\Windows\ICM\` 配下の `dxgibudget.exe` / `icmhost.exe`（および予期しない `.exe`）、稼働中プロセス、`HKCU/HKLM Run` レジストリ、タスクスケジューラ（WSL からは `/mnt/c/Users/*` も自動走査）。
2. **偽パッケージ痕跡**: スキル配下の `node_modules/@tsconfig/strictest/index.js`（本来の `@tsconfig/strictest` は JSON 設定のみで `.js` コードを含みません）。
3. **悪性スキル参照**: `.agents` / `.claude` / `.cursor` / `.codex` / `.gemini` / `.windsurf` / `.config/opencode` 配下の `SKILL.md`・ロックファイル内の `surge.sh`・`dxgibudget.exe`・`icmhost.exe`・不審な `-kit` フォルダ。

---

## もし `[CRITICAL]` が出たときの対処（重要）
パスワード変更だけでは **盗まれたログイン Cookie（セッション）を無効化できません**。
1. **別のクリーンな端末（スマホ等）から**、主要アカウントの全セッションを強制ログアウト＋パスワード変更。
2. **暗号資産ウォレット**がある場合は、別端末で新しいシードフレーズの新規ウォレットを作成して資産を移送。
3. 感染 PC は重要データのみ確認のうえ **OS をクリーン再インストール（フォーマット）** してください。

## 注意・免責
- 本ツールは既知の侵入痕跡（IOC）の早期点検を目的としています。`[SAFE]` は「現時点で既知痕跡が見つからない」ことを示し、未知の脅威の完全不在を保証するものではありません。
- MIT License
