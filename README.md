# AI Skills Supply-Chain Security Guard（LeaderboardCoup / `skills.sh` 緊急点検ツール＆スキル）

Claude Code / Cursor / Codex / Gemini / Windsurf / OpenCode を利用している方向けの、**10 秒で自分の PC を安全点検できる無料配布キット**です。

- **外部依存ゼロ**（Node.js 18+ 標準機能のみ）
- **完全読み取り専用**（ファイルの改変・削除なし）
- **外部通信ゼロ**（オフラインでも動作）
- **秘密ファイル非接触**（`.env`・秘密鍵・ブラウザ Cookie・パスワードは一切読みません）

---

## 使い方（10 秒）

### Windows の方（一番かんたん）
1. ZIP を展開し、**`CHECK-AI-SKILLS-SECURITY.cmd` をダブルクリック**。
2. `[SAFE]` と出れば、現時点で LeaderboardCoup の侵入痕跡は 0 件です。

### Mac / Linux / WSL / ターミナル派の方
```bash
node scan-ai-skills.mjs
# JSON 出力したい場合:
node scan-ai-skills.mjs --json
```

### AI エージェント用スキルとして組み込む場合
`SKILL.md` をご自身のスキルフォルダ（例: `.claude/skills/ai-skills-supplychain-guard/SKILL.md`）へ配置すると、AI エージェントが安全なスキル導入ルールと点検手順を自動で参照できます。

---

## 点検内容
1. **Windows / WSL 実行ファイル・永続化**: `%LOCALAPPDATA%\Microsoft\Windows\ICM\` 配下の `dxgibudget.exe` / `icmhost.exe`（および予期しない `.exe`）、稼働中プロセス、`Run` レジストリ、タスクスケジューラ（WSL からは `/mnt/c/Users/*` も自動走査）。
2. **偽パッケージ痕跡**: スキル配下の `node_modules/@tsconfig/strictest/index.js`（本来のパッケージは JSON 設定のみで JS コードを含みません）。
3. **悪性スキル参照**: `.agents` / `.claude` / `.cursor` / `.codex` / `.gemini` / `.windsurf` 配下の `SKILL.md`・ロックファイル内の `surge.sh`・`dxgibudget.exe`・`icmhost.exe`・不審な `-kit` フォルダ。

## 注意
- 本ツールは既知の侵入痕跡（IOC）の早期点検を目的としています。`[SAFE]` は「現時点で既知痕跡が見つからない」ことを示し、未知の脅威の完全不在を保証するものではありません。
- 万一 `[CRITICAL]` が出た場合は、パスワード変更だけでは不十分です（Cookie 窃取のため）。別端末からの全セッションログアウト・ウォレット退避・OS クリーン再インストールを検討してください。
