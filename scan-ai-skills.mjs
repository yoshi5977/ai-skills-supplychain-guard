#!/usr/bin/env node
// AI Skills Supply-Chain Emergency Security Scanner (LeaderboardCoup / skills.sh IOC Guard v1.0.5)
// - 100% Standalone, Zero external npm dependencies, Zero network calls, Read-only, Secret-free.
// - Cross-platform: Windows, WSL (auto-scans /mnt/c/Users/* skills + ICM/Temp), macOS, Linux.
// - Resolves symlinks/junctions safely (npx skills standard install), checks node_modules & .pnpm in O(1)/direct,
//   scans SKILL.md (case-insensitive), package.json, lockfiles, .mcp.json, and skill scripts.
// - Fail-Closed / Honest Coverage: OS check failures or read errors emit DEGRADED/PARTIAL (exit 2), NEVER fake SAFE.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const IOC_TEXT_RE = /surge\.sh|dxgibudget\.exe|icmhost\.exe|@tsconfig\/strictest|etherhiding/i;
const SKILLS_MARKET_RE = /skills\.sh\/|npx\s+(?:(?:-y|--yes)\s+)?skills\s+(?:add|install|find)/i;
const SKIP_DIR_NAMES = new Set([
  '.git', 'worktrees', '.next', '.open-next', 'dist', 'build', 'out', 'tmp',
  '__pycache__', '.venv', 'venv', 'extensions', 'CachedData', 'Cache', 'GPUCache',
  'logs', 'workspaceStorage', 'blob_storage', 'Code Cache', 'Crashpad',
]);

export function classifyFindings({
  icmExeHits = [],
  procHits = [],
  persistenceHits = [],
  strictestJsHits = [],
  iocSkillHits = [],
  suspiciousKitDirs = [],
  skillsMarketRefs = [],
  readErrors = [],
  osCheckStatus = 'ok', // 'ok' | 'failed' | 'unsupported'
  osCheckError = '',
  scannedSkillFiles = 0,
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
    high.push({ code: 'SKILL_MALICIOUS_IOC', title: `Malicious IOC (${s.match}) referenced inside skill/script`, path: s.path });
  }
  for (const k of suspiciousKitDirs) {
    warn.push({ code: 'SUSPICIOUS_KIT_SKILL_DIR', title: `Review unfamiliar "-kit" skill folder: ${path.basename(k)}`, path: k });
  }
  for (const m of skillsMarketRefs) {
    warn.push({ code: 'SKILLS_SH_REFERENCE', title: `Skill references skills.sh / npx skills (${m.match}) — verify official author`, path: m.path });
  }
  if (osCheckStatus === 'failed') {
    warn.push({ code: 'OS_CHECK_FAILED', title: 'Windows OS process/persistence check failed (incomplete scan)', path: osCheckError || 'PowerShell error/timeout' });
  }
  if (readErrors.length > 0) {
    warn.push({ code: 'SKILL_READ_ERRORS', title: `Could not inspect ${readErrors.length} skill/artifact path(s) (incomplete scan)`, path: readErrors[0] });
  }
  if (scannedSkillFiles === 0) {
    warn.push({ code: 'ZERO_SKILL_FILES_SCANNED', title: '0 skill files were found/scanned — verify scan roots before assuming SAFE', path: 'skillRoots' });
  }

  const degraded = osCheckStatus === 'failed' || readErrors.length > 0;
  let verdict = 'SAFE';
  if (critical.length > 0) verdict = 'CRITICAL';
  else if (high.length > 0) verdict = 'HIGH';
  else if (degraded) verdict = 'PARTIAL';
  else if (scannedSkillFiles === 0) verdict = 'UNKNOWN';
  else if (warn.length > 0) verdict = 'WARN';

  return {
    verdict,
    degraded,
    counts: { critical: critical.length, high: high.length, warn: warn.length },
    critical,
    high,
    warn,
  };
}

function checkIcmTree(icmDir, icmExeHits, osReadErrors) {
  const walk = (dir, depth) => {
    if (depth > 2 || !fs.existsSync(dir)) return;
    try {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full, depth + 1);
        else if (e.isFile() && /\.exe$/i.test(e.name)) icmExeHits.push(full);
      }
    } catch (err) {
      osReadErrors.push(`${dir}: ${err?.code || 'ICM_READ_ERR'}`);
    }
  };
  walk(icmDir, 0);
}

function checkExactBins(dir, icmExeHits, osReadErrors) {
  if (!fs.existsSync(dir)) return;
  try {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.isFile() && /^(?:dxgibudget|icmhost)\.exe$/i.test(e.name)) {
        icmExeHits.push(path.join(dir, e.name));
      }
    }
  } catch (err) {
    osReadErrors.push(`${dir}: ${err?.code || 'BIN_DIR_READ_ERR'}`);
  }
}

function scanOsArtifacts() {
  const icmExeHits = [];
  const procHits = [];
  const persistenceHits = [];
  const osReadErrors = [];
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');

  let osCheckStatus = 'unsupported';
  let osCheckError = '';
  const coverage = {
    skillFiles: true,
    windowsIcmAndBins: false,
    windowsProcesses: false,
    windowsRunKeysAndTasks: false,
    wslWindowsHostSkills: false,
  };

  if (process.platform === 'win32') {
    coverage.windowsIcmAndBins = true;
    checkIcmTree(path.join(localAppData, 'Microsoft', 'Windows', 'ICM'), icmExeHits, osReadErrors);
    checkExactBins(localAppData, icmExeHits, osReadErrors);
    checkExactBins(path.join(localAppData, 'Temp'), icmExeHits, osReadErrors);
    checkExactBins(path.join(localAppData, 'Microsoft', 'Windows'), icmExeHits, osReadErrors);

    const psExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const ps = [
      '$ErrorActionPreference="Stop"',
      `$self=${process.pid}; $myPs=$PID`,
      '$o=@{procs=@();pers=@();errs=@()}',
      'try { $o.procs=@(Get-Process | Where-Object { $_.Id -ne $self -and $_.Id -ne $myPs -and $_.ProcessName -match "^(dxgibudget|icmhost)$" } | ForEach-Object { @{pid=[int]$_.Id;name=([string]$_.ProcessName+".exe")} }) } catch { $o.errs += ("PROC:"+$_.Exception.Message) }',
      'try { foreach($rk in @("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run","HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run","HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")){ if(Test-Path $rk){ $p=Get-ItemProperty $rk; foreach($pr in $p.PSObject.Properties){ if($pr.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider") -and ("$($pr.Value)" -match "dxgibudget|icmhost|Windows\\\\ICM")){ $o.pers += @{location=$rk;name=$pr.Name} } } } } } catch { $o.errs += ("RUNKEY:"+$_.Exception.Message) }',
      'try { $o.pers += @(Get-ScheduledTask | Where-Object { ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -match "dxgibudget|icmhost|Windows\\\\ICM" } | ForEach-Object { @{location=$_.TaskPath;name=$_.TaskName} }) } catch { $o.errs += ("TASK:"+$_.Exception.Message) }',
      '$o | ConvertTo-Json -Depth 4 -Compress',
    ].join('; ');
    try {
      const raw = execFileSync(psExe, ['-NoProfile', '-NonInteractive', '-Command', ps], {
        encoding: 'utf8',
        timeout: 20_000,
        windowsHide: true,
      }).trim();
      if (!raw) throw new Error('EMPTY_POWERSHELL_OUTPUT');
      const parsed = JSON.parse(raw);
      for (const p of [].concat(parsed.procs || [])) if (p?.name) procHits.push(p);
      for (const r of [].concat(parsed.pers || [])) if (r?.name) persistenceHits.push(r);
      const subErrs = [].concat(parsed.errs || []).filter(Boolean);
      if (subErrs.length > 0) {
        osCheckStatus = 'failed';
        osCheckError = subErrs.join(' | ').slice(0, 180);
      } else {
        osCheckStatus = 'ok';
        coverage.windowsProcesses = true;
        coverage.windowsRunKeysAndTasks = true;
      }
    } catch (err) {
      osCheckStatus = 'failed';
      osCheckError = String(err?.message || err).slice(0, 160);
    }
  } else if (process.platform === 'linux' && fs.existsSync('/mnt/c/Users')) {
    coverage.windowsIcmAndBins = true;
    coverage.wslWindowsHostSkills = true;
    try {
      for (const u of fs.readdirSync('/mnt/c/Users', { withFileTypes: true })) {
        if (!u.isDirectory()) continue;
        const winLocal = path.join('/mnt/c/Users', u.name, 'AppData', 'Local');
        checkIcmTree(path.join(winLocal, 'Microsoft', 'Windows', 'ICM'), icmExeHits, osReadErrors);
        checkExactBins(winLocal, icmExeHits, osReadErrors);
        checkExactBins(path.join(winLocal, 'Temp'), icmExeHits, osReadErrors);
        checkExactBins(path.join(winLocal, 'Microsoft', 'Windows'), icmExeHits, osReadErrors);
      }
      osCheckStatus = osReadErrors.length > 0 ? 'failed' : 'ok';
    } catch (err) {
      osCheckStatus = 'failed';
      osCheckError = String(err?.message || err).slice(0, 160);
    }
  }

  return { icmExeHits: [...new Set(icmExeHits)], procHits, persistenceHits, osReadErrors, osCheckStatus, osCheckError, coverage };
}

function checkNodeModulesDir(nmDir, strictestJsHits, readErrors) {
  const direct = path.join(nmDir, '@tsconfig', 'strictest', 'index.js');
  if (fs.existsSync(direct)) strictestJsHits.push(direct);
  const pnpmDir = path.join(nmDir, '.pnpm');
  if (fs.existsSync(pnpmDir)) {
    try {
      for (const pe of fs.readdirSync(pnpmDir, { withFileTypes: true })) {
        if (/^@tsconfig\+strictest/i.test(pe.name)) {
          const pIdx = path.join(pnpmDir, pe.name, 'node_modules', '@tsconfig', 'strictest', 'index.js');
          if (fs.existsSync(pIdx)) strictestJsHits.push(pIdx);
        }
      }
    } catch (err) {
      readErrors.push(`${pnpmDir}: ${err?.code || 'PNPM_READ_ERR'}`);
    }
  }
}

export function scanSkillRoots(skillRoots, { allowKitNames = [] } = {}) {
  const allowedKits = new Set(allowKitNames.map((n) => String(n).toLowerCase()));
  const strictestJsHits = [];
  const iocSkillHits = [];
  const suspiciousKitDirs = [];
  const skillsMarketRefs = [];
  const readErrors = [];
  const visitedRealDirs = new Set();
  let scannedSkillFiles = 0;

  for (const root of [...new Set(skillRoots)]) {
    if (!root || !fs.existsSync(root)) continue;
    const walk = (dir, depth, insideSkillsDir) => {
      if (depth > 8) {
        readErrors.push(`${dir}: MAX_DEPTH_TRUNCATED`);
        return;
      }
      let realDir;
      try { realDir = fs.realpathSync(dir); } catch (err) {
        readErrors.push(`${dir}: ${err?.code || 'REALPATH_ERR'}`);
        return;
      }
      // Preserve case sensitivity on Linux/macOS; case-insensitive only on Windows
      const realKey = process.platform === 'win32' ? realDir.toLowerCase() : realDir;
      if (visitedRealDirs.has(realKey)) return;
      visitedRealDirs.add(realKey);

      let ents;
      try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (err) {
        readErrors.push(`${dir}: ${err?.code || 'READ_ERR'}`);
        return;
      }

      for (const e of ents) {
        const full = path.join(dir, e.name);
        let isDir = e.isDirectory();
        let isFile = e.isFile();
        // Resolve symlinks/junctions safely while refusing to read out-of-scope secret files
        if (e.isSymbolicLink()) {
          try {
            const realTarget = fs.realpathSync(full);
            const targetBase = path.basename(realTarget);
            if (/^\.env|\.(?:pem|key|p12|pfx|dpapi)$|credentials|id_rsa|id_ed25519|shadow|passwd/i.test(targetBase)) {
              readErrors.push(`${full}: SYMLINK_SECRET_TARGET_BLOCKED`);
              continue;
            }
            const st = fs.statSync(realTarget);
            isDir = st.isDirectory();
            isFile = st.isFile();
          } catch (err) {
            readErrors.push(`${full}: ${err?.code || 'SYMLINK_STAT_ERR'}`);
            continue;
          }
        }

        if (isDir) {
          if (SKIP_DIR_NAMES.has(e.name)) continue;
          if (e.name === 'node_modules') {
            checkNodeModulesDir(full, strictestJsHits, readErrors);
            continue;
          }
          if (e.name === 'strictest' && path.basename(dir) === '@tsconfig') {
            const idx = path.join(full, 'index.js');
            if (fs.existsSync(idx)) strictestJsHits.push(idx);
          }
          const nextInSkills = insideSkillsDir || e.name.toLowerCase() === 'skills' || path.basename(dir).toLowerCase() === 'skills';
          if (nextInSkills && depth <= 3 && /-kit$/i.test(e.name) && !allowedKits.has(e.name.toLowerCase())) {
            suspiciousKitDirs.push(full);
          }
          walk(full, depth + 1, nextInSkills);
        } else if (isFile) {
          const isSkillDoc = /^skill\.md$/i.test(e.name) || /skill.*lock.*\.json$/i.test(e.name);
          const isManifestOrScript =
            insideSkillsDir &&
            (/^(?:package\.json|package-lock\.json|pnpm-lock\.yaml|\.mcp\.json)$/i.test(e.name) ||
              /\.(?:m?js|cjs|ts|py|ps1|sh|cmd|bat|mdc)$/i.test(e.name));

          if (!isSkillDoc && !isManifestOrScript) continue;

          try {
            const st = fs.statSync(full);
            if (st.size > 2 * 1024 * 1024) {
              readErrors.push(`${full}: SKIPPED_OVERSIZE_${Math.round(st.size / 1024)}KB`);
              continue;
            }
            const text = fs.readFileSync(full, 'utf8');
            scannedSkillFiles++;
            const m1 = text.match(IOC_TEXT_RE);
            if (m1) iocSkillHits.push({ match: m1[0], path: full });
            if (isSkillDoc) {
              const m2 = text.match(SKILLS_MARKET_RE);
              if (m2) skillsMarketRefs.push({ match: m2[0], path: full });
            }
          } catch (err) {
            readErrors.push(`${full}: ${err?.code || 'READ_ERR'}`);
          }
        }
      }
    };
    const rootIsSkills = /(?:^|[\\/])(?:skills|rules)$/i.test(root);
    walk(root, 0, rootIsSkills);
  }

  return {
    scannedSkillFiles,
    strictestJsHits: [...new Set(strictestJsHits)],
    iocSkillHits,
    suspiciousKitDirs: [...new Set(suspiciousKitDirs)],
    skillsMarketRefs,
    readErrors,
  };
}

export function runFullScan({ cwd = process.cwd(), extraRoots = [], allowKitNames = [] } = {}) {
  const home = os.homedir();
  const defaultRoots = [
    path.join(home, '.agents', 'skills'),
    path.join(home, '.claude', 'skills'),
    path.join(home, '.claude', 'plugins'),
    path.join(home, '.cursor', 'skills'),
    path.join(home, '.cursor', 'rules'),
    path.join(home, '.codex', 'skills'),
    path.join(home, '.gemini', 'skills'),
    path.join(home, '.windsurf', 'skills'),
    path.join(home, '.config', 'opencode', 'skills'),
    path.join(cwd, '.agents', 'skills'),
    path.join(cwd, '.claude', 'skills'),
    path.join(cwd, '.cursor', 'skills'),
    path.join(cwd, '.cursor', 'rules'),
    path.join(cwd, '.codex', 'skills'),
    path.join(cwd, '.gemini', 'skills'),
    path.join(cwd, '.windsurf', 'skills'),
    ...extraRoots,
  ];

  // WSL: also add Windows host user skill directories under /mnt/c/Users/*
  if (process.platform === 'linux' && fs.existsSync('/mnt/c/Users')) {
    try {
      for (const u of fs.readdirSync('/mnt/c/Users', { withFileTypes: true })) {
        if (!u.isDirectory() || /^(?:Public|Default|Default User|All Users)$/i.test(u.name)) continue;
        const winHome = path.join('/mnt/c/Users', u.name);
        for (const rel of ['.agents', '.claude/skills', '.cursor/skills', '.codex/skills', '.gemini/skills', '.windsurf/skills']) {
          defaultRoots.push(path.join(winHome, ...rel.split('/')));
        }
      }
    } catch {}
  }

  const osRes = scanOsArtifacts();
  const skills = scanSkillRoots(defaultRoots, { allowKitNames });
  const classified = classifyFindings({
    ...osRes,
    ...skills,
    readErrors: [...(osRes.osReadErrors || []), ...(skills.readErrors || [])],
    scannedSkillFiles: skills.scannedSkillFiles,
  });

  return {
    schemaVersion: 2,
    version: '1.0.5',
    scannedAt: new Date().toISOString(),
    platform: process.platform,
    scannedSkillFiles: skills.scannedSkillFiles,
    coverage: osRes.coverage,
    ...classified,
  };
}

function printHumanReport(res) {
  console.log('================================================================');
  console.log(` AI Skills Supply-Chain Security Scanner v${res.version} (LeaderboardCoup Guard)`);
  console.log('================================================================');
  console.log(`Scanned At     : ${res.scannedAt}`);
  console.log(`Platform       : ${res.platform}`);
  console.log(`Skill Files    : ${res.scannedSkillFiles} read & inspected (read-only, zero secrets read)`);
  console.log(`Coverage       : skills=${res.coverage.skillFiles ? 'YES' : 'NO'} | winICM=${res.coverage.windowsIcmAndBins ? 'YES' : 'N/A'} | winProc=${res.coverage.windowsProcesses ? 'YES' : 'N/A'} | winPersist=${res.coverage.windowsRunKeysAndTasks ? 'YES' : 'N/A'}`);
  console.log(`Verdict        : [${res.verdict}]  (CRITICAL=${res.counts.critical}, HIGH=${res.counts.high}, WARN=${res.counts.warn})`);
  console.log('----------------------------------------------------------------');

  if (res.verdict === 'SAFE') {
    console.log('[SAFE] 異常なし：検査できた範囲で既知の LeaderboardCoup IOC 痕跡は 0 件でした。');
    if (res.platform !== 'win32') {
      console.log('       (注: Windows プロセス・レジストリ・タスクスケジューラ検査は Windows ネイティブ環境のみ対象です)');
    }
  } else {
    for (const item of res.critical) console.log(`[CRITICAL] ${item.title}\n           -> ${item.path}`);
    for (const item of res.high) console.log(`[HIGH]     ${item.title}\n           -> ${item.path}`);
    for (const item of res.warn) console.log(`[WARN]     ${item.title}\n           -> ${item.path}`);
    if (res.verdict === 'PARTIAL' || res.verdict === 'UNKNOWN') {
      console.log('\n[!] 一部の検査が未完了または対象 0 件のため SAFE と判定していません（exit code 2）。');
    }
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
  if (res.counts.critical > 0 || res.counts.high > 0) process.exit(1);
  if (res.verdict === 'PARTIAL' || res.verdict === 'UNKNOWN') process.exit(2);
  process.exit(0);
}
