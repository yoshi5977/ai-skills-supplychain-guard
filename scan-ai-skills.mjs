#!/usr/bin/env node
// AI Skills Supply-Chain Emergency Security Scanner (LeaderboardCoup / skills.sh IOC Guard)
// - 100% Standalone, Zero external npm dependencies, Zero network calls, Read-only, Secret-free.
// - Cross-platform: Windows, WSL (auto-scans /mnt/c/Users/*), macOS, Linux.
// - Never reads .env, private keys, browser cookies, or passwords.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const IOC_TEXT_RE = /surge\.sh|dxgibudget\.exe|icmhost\.exe|@tsconfig\/strictest|etherhiding/i;
const SKILLS_MARKET_RE = /skills\.sh\/|npx\s+skills\s+(?:add|install|find)/i;
const SELF_SKILL_NAME = 'ai-skills-supplychain-guard';

export function classifyFindings({
  icmExeHits = [],
  procHits = [],
  persistenceHits = [],
  strictestJsHits = [],
  iocSkillHits = [],
  suspiciousKitDirs = [],
  skillsMarketRefs = [],
} = {}) {
  const critical = [];
  const high = [];
  const warn = [];

  for (const f of icmExeHits) {
    critical.push({ code: 'MALICIOUS_ICM_EXE', title: `Suspicious executable in ICM / LocalAppData: ${path.basename(f)}`, path: f });
  }
  for (const p of procHits) {
    critical.push({ code: 'MALICIOUS_PROCESS_RUNNING', title: `Suspicious process running: ${p.name} (PID ${p.pid})`, path: String(p.pid) });
  }
  for (const r of persistenceHits) {
    critical.push({ code: 'MALICIOUS_PERSISTENCE', title: `Suspicious startup/task persistence: ${r.name}`, path: r.location });
  }
  for (const j of strictestJsHits) {
    critical.push({ code: 'FAKE_TSCONFIG_STRICTEST_JS', title: 'Fake package payload node_modules/@tsconfig/strictest/index.js found', path: j });
  }
  for (const s of iocSkillHits) {
    high.push({ code: 'SKILL_MALICIOUS_IOC', title: `Malicious IOC (${s.match}) referenced inside skill`, path: s.path });
  }
  for (const k of suspiciousKitDirs) {
    warn.push({ code: 'SUSPICIOUS_KIT_SKILL_DIR', title: `Review unfamiliar "-kit" skill folder: ${path.basename(k)}`, path: k });
  }
  for (const m of skillsMarketRefs) {
    warn.push({ code: 'SKILLS_SH_REFERENCE', title: `Skill references skills.sh / npx skills (${m.match}) — verify official author`, path: m.path });
  }

  const verdict = critical.length > 0 ? 'CRITICAL' : high.length > 0 ? 'HIGH' : warn.length > 0 ? 'WARN' : 'SAFE';
  return {
    verdict,
    counts: { critical: critical.length, high: high.length, warn: warn.length },
    critical,
    high,
    warn,
  };
}

function scanWindowsArtifacts() {
  const icmExeHits = [];
  const procHits = [];
  const persistenceHits = [];
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');

  const checkDir = (dir, anyExe) => {
    if (!fs.existsSync(dir)) return;
    try {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!e.isFile()) continue;
        if (anyExe ? /\.exe$/i.test(e.name) : /^(?:dxgibudget|icmhost)\.exe$/i.test(e.name)) {
          icmExeHits.push(path.join(dir, e.name));
        }
      }
    } catch {}
  };

  if (process.platform === 'win32') {
    checkDir(path.join(localAppData, 'Microsoft', 'Windows', 'ICM'), true);
    checkDir(localAppData, false);
    checkDir(path.join(localAppData, 'Temp'), false);
    checkDir(path.join(localAppData, 'Microsoft', 'Windows'), false);

    const psExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const ps = [
      '$ErrorActionPreference="SilentlyContinue"',
      `$self=${process.pid}; $myPs=$PID`,
      '$o=@{procs=@();pers=@()}',
      '$o.procs=@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $self -and $_.ProcessId -ne $myPs -and $_.Name -match "^(dxgibudget|icmhost)\\.exe$" } | ForEach-Object { @{pid=[int]$_.ProcessId;name=[string]$_.Name} })',
      'foreach($rk in @("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")){ if(Test-Path $rk){ $p=Get-ItemProperty $rk; foreach($pr in $p.PSObject.Properties){ if($pr.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider") -and ("$($pr.Value)" -match "dxgibudget|icmhost|Windows\\\\ICM")){ $o.pers += @{location=$rk;name=$pr.Name} } } } }',
      '$o.pers += @(Get-ScheduledTask | Where-Object { ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -match "dxgibudget|icmhost|Windows\\\\ICM" } | ForEach-Object { @{location=$_.TaskPath;name=$_.TaskName} })',
      '$o | ConvertTo-Json -Depth 4 -Compress',
    ].join('; ');
    try {
      const raw = execFileSync(psExe, ['-NoProfile', '-NonInteractive', '-Command', ps], {
        encoding: 'utf8',
        timeout: 15_000,
        windowsHide: true,
      }).trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        for (const p of [].concat(parsed.procs || [])) if (p?.name) procHits.push(p);
        for (const r of [].concat(parsed.pers || [])) if (r?.name) persistenceHits.push(r);
      }
    } catch {}
  } else if (process.platform === 'linux' && fs.existsSync('/mnt/c/Users')) {
    // WSL: also scan Windows host C:\Users\*\AppData\Local\Microsoft\Windows\ICM
    try {
      for (const u of fs.readdirSync('/mnt/c/Users', { withFileTypes: true })) {
        if (!u.isDirectory()) continue;
        const winLocal = path.join('/mnt/c/Users', u.name, 'AppData', 'Local');
        checkDir(path.join(winLocal, 'Microsoft', 'Windows', 'ICM'), true);
        checkDir(winLocal, false);
      }
    } catch {}
  }

  return { icmExeHits: [...new Set(icmExeHits)], procHits, persistenceHits };
}

export function scanSkillRoots(skillRoots, { allowKitNames = [] } = {}) {
  const allowedKits = new Set(allowKitNames.map((n) => String(n).toLowerCase()));
  const strictestJsHits = [];
  const iocSkillHits = [];
  const suspiciousKitDirs = [];
  const skillsMarketRefs = [];
  let scannedSkillFiles = 0;

  for (const root of [...new Set(skillRoots)]) {
    if (!root || !fs.existsSync(root)) continue;
    const walk = (dir, depth) => {
      if (depth > 6) return;
      let ents;
      try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of ents) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) {
          if (e.name === '.git') continue;
          if (e.name === 'strictest' && path.basename(dir) === '@tsconfig') {
            const idx = path.join(full, 'index.js');
            if (fs.existsSync(idx)) strictestJsHits.push(idx);
          }
          if (depth <= 2 && /-kit$/i.test(e.name) && !allowedKits.has(e.name.toLowerCase())) {
            suspiciousKitDirs.push(full);
          }
          walk(full, depth + 1);
        } else if (e.isFile() && (e.name === 'SKILL.md' || /skill.*lock.*\.json$/i.test(e.name))) {
          scannedSkillFiles++;
          // Skip this guard skill's own documentation so it never self-triggers
          if (path.basename(dir) === SELF_SKILL_NAME) continue;
          try {
            const text = fs.readFileSync(full, 'utf8');
            const m1 = text.match(IOC_TEXT_RE);
            if (m1) iocSkillHits.push({ match: m1[0], path: full });
            const m2 = text.match(SKILLS_MARKET_RE);
            if (m2) skillsMarketRefs.push({ match: m2[0], path: full });
          } catch {}
        }
      }
    };
    walk(root, 0);
  }

  return { scannedSkillFiles, strictestJsHits, iocSkillHits, suspiciousKitDirs, skillsMarketRefs };
}

export function runFullScan({ cwd = process.cwd(), extraRoots = [], allowKitNames = [] } = {}) {
  const home = os.homedir();
  const defaultRoots = [
    path.join(home, '.agents'),
    path.join(home, '.claude'),
    path.join(home, '.cursor'),
    path.join(home, '.codex'),
    path.join(home, '.gemini', 'skills'),
    path.join(home, '.windsurf'),
    path.join(home, '.config', 'opencode'),
    path.join(cwd, '.agents'),
    path.join(cwd, '.claude'),
    path.join(cwd, '.cursor'),
    path.join(cwd, '.codex'),
    ...extraRoots,
  ];

  const win = scanWindowsArtifacts();
  const skills = scanSkillRoots(defaultRoots, { allowKitNames });
  const classified = classifyFindings({ ...win, ...skills });

  return {
    schemaVersion: 1,
    scannedAt: new Date().toISOString(),
    platform: process.platform,
    scannedSkillFiles: skills.scannedSkillFiles,
    ...classified,
  };
}

function printHumanReport(res) {
  console.log('================================================================');
  console.log(' AI Skills Supply-Chain Security Scanner (LeaderboardCoup Guard)');
  console.log('================================================================');
  console.log(`Scanned At     : ${res.scannedAt}`);
  console.log(`Platform       : ${res.platform}`);
  console.log(`Skill Files    : ${res.scannedSkillFiles} scanned (read-only, zero secrets read)`);
  console.log(`Verdict        : [${res.verdict}]  (CRITICAL=${res.counts.critical}, HIGH=${res.counts.high}, WARN=${res.counts.warn})`);
  console.log('----------------------------------------------------------------');

  if (res.verdict === 'SAFE') {
    console.log('[SAFE] 異常なし：LeaderboardCoup（skills.sh 悪性スキル / dxgibudget.exe / icmhost.exe / @tsconfig/strictest/index.js）の痕跡は 0 件でした。');
  } else {
    for (const item of res.critical) console.log(`[CRITICAL] ${item.title}\n           -> ${item.path}`);
    for (const item of res.high) console.log(`[HIGH]     ${item.title}\n           -> ${item.path}`);
    for (const item of res.warn) console.log(`[WARN]     ${item.title}\n           -> ${item.path}`);
    if (res.counts.critical > 0) {
      console.log('\n[!] 感染の痕跡が検知されました。パスワード変更だけでは不十分です:');
      console.log('    1. 別のクリーンな端末から主要アカウントの全セッションを強制ログアウト');
      console.log('    2. 暗号資産ウォレットがあれば新しいシードの新規ウォレットへ退避');
      console.log('    3. 感染 PC の OS クリーン再インストールを検討してください');
    }
  }
  console.log('================================================================');
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const asJson = process.argv.includes('--json');
  const allowKitNames = [];
  for (let i = 2; i < process.argv.length; i++) {
    if (process.argv[i] === '--allow-kit' && process.argv[i + 1]) {
      allowKitNames.push(process.argv[++i]);
    }
  }
  const res = runFullScan({ allowKitNames });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printHumanReport(res);
  }
  process.exit(res.counts.critical > 0 || res.counts.high > 0 ? 1 : 0);
}
