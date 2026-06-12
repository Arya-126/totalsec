// TotalSec — local Windows security dashboard.
// Zero dependencies. Binds to 127.0.0.1 only. Read-only unless an action
// button is explicitly clicked (and actions are disabled in --audit mode).

const http = require('http');
const fs = require('fs');
const path = require('path');
const { execFile, spawn } = require('child_process');

const PORT = 7700;
const AUDIT_ONLY = process.argv.includes('--audit') || process.env.TOTALSEC_AUDIT === '1';
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---------- PowerShell helpers ----------

function ps(script) {
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
      { maxBuffer: 16 * 1024 * 1024, timeout: 90000, windowsHide: true },
      (err, stdout, stderr) => {
        const out = (stdout || '').replace(/^﻿/, '').trim();
        if (err && !out) return reject(new Error((stderr || err.message).trim()));
        resolve(out);
      }
    );
  });
}

async function psJson(script) {
  const out = await ps(script);
  return out ? JSON.parse(out) : null;
}

function asArray(x) {
  if (x === null || x === undefined) return [];
  return Array.isArray(x) ? x : [x];
}

// ---------- Scan history & change detection ----------
// Each scan stores a snapshot of stable "fingerprints" (startup items, tasks,
// ports, exclusions...). A new fingerprint appearing between scans is exactly
// how an infection shows up. History stays in this folder — never sent anywhere.

const HISTORY_FILE = path.join(__dirname, 'history.json');
const HISTORY_LIMIT = 50;

function loadHistory() {
  try {
    const h = JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
    return Array.isArray(h) ? h : [];
  } catch {
    return [];
  }
}

function saveHistory(history) {
  try {
    fs.writeFileSync(HISTORY_FILE, JSON.stringify(history.slice(-HISTORY_LIMIT)));
    return true;
  } catch {
    return false; // read-only folder (e.g. sandbox) — diffing just won't persist
  }
}

function computeDiff(prev, cur, titles) {
  if (!prev) return null;
  const changes = [];
  const ids = new Set([
    ...Object.keys(prev.fingerprints || {}),
    ...Object.keys(cur.fingerprints || {}),
  ]);
  for (const id of ids) {
    const before = new Set((prev.fingerprints || {})[id] || []);
    const after = new Set((cur.fingerprints || {})[id] || []);
    const added = [...after].filter((x) => !before.has(x));
    const removed = [...before].filter((x) => !after.has(x));
    if (added.length || removed.length) {
      changes.push({ check: titles[id] || id, added, removed });
    }
  }
  const statusChanges = [];
  for (const id of Object.keys(cur.statuses || {})) {
    const was = (prev.statuses || {})[id];
    if (was && was !== cur.statuses[id]) {
      statusChanges.push({ check: titles[id] || id, from: was, to: cur.statuses[id] });
    }
  }
  return { previousScanAt: prev.generatedAt, changes, statusChanges };
}

// ---------- Checks ----------
// Each check returns { id, title, status, summary, details }
// status: 'ok' | 'warn' | 'bad' | 'info' | 'error'

const SUSPICIOUS_PATH = /\\Temp\\|\\AppData\\Local\\Temp|%temp%|\.vbs\b|\.bat"?\s*$|-enc(odedcommand)?\s/i;

async function checkDefender() {
  const d = await psJson(`
    $s = Get-MpComputerStatus
    [ordered]@{
      antivirusEnabled   = [bool]$s.AntivirusEnabled
      realTimeProtection = [bool]$s.RealTimeProtectionEnabled
      tamperProtection   = [bool]$s.IsTamperProtected
      signatureAgeDays   = [int]$s.AntivirusSignatureAge
      signatureUpdated   = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm') } else { '' }
      lastQuickScan      = if ($s.QuickScanEndTime)  { $s.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm') }  else { '' }
      lastFullScan       = if ($s.FullScanEndTime)   { $s.FullScanEndTime.ToString('yyyy-MM-dd HH:mm') }   else { '' }
    } | ConvertTo-Json`);
  let status = 'ok';
  const notes = [];
  if (!d.antivirusEnabled || !d.realTimeProtection) {
    status = 'bad';
    notes.push('Antivirus or real-time protection is OFF — turn it on in Windows Security.');
  } else if (d.signatureAgeDays > 3) {
    status = 'warn';
    notes.push(`Virus definitions are ${d.signatureAgeDays} days old — update them.`);
  }
  if (!d.lastFullScan) notes.push('A full scan has never been run on this machine.');
  return {
    id: 'defender', title: 'Windows Defender', status,
    summary: status === 'ok'
      ? `Active. Real-time protection on, definitions updated ${d.signatureUpdated}.`
      : notes[0],
    details: [
      `Antivirus enabled: ${d.antivirusEnabled}`,
      `Real-time protection: ${d.realTimeProtection}`,
      `Tamper protection: ${d.tamperProtection}`,
      `Definitions updated: ${d.signatureUpdated} (${d.signatureAgeDays} day(s) old)`,
      `Last quick scan: ${d.lastQuickScan || 'never'}`,
      `Last full scan: ${d.lastFullScan || 'never'}`,
      ...notes,
    ],
  };
}

async function checkThreats() {
  const d = await psJson(`
    $t = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
      Sort-Object InitialDetectionTime -Descending | Select-Object -First 25 |
      ForEach-Object { [PSCustomObject]@{
        time = $_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')
        process = "$($_.ProcessName)"
        resources = ($_.Resources -join '; ')
      } })
    @{ count = $t.Count; items = $t } | ConvertTo-Json -Depth 4`);
  const items = asArray(d.items);
  return {
    id: 'threats', title: 'Threat detection history',
    status: items.length === 0 ? 'ok' : 'bad',
    summary: items.length === 0
      ? 'No malware detections in Defender history.'
      : `${items.length} detection(s) found — review them in Windows Security > Protection history.`,
    fingerprints: items.map((t) => `${t.time} | ${t.resources}`),
    details: items.length === 0
      ? ['Defender has not flagged anything on this machine.']
      : items.map((t) => `${t.time} — ${t.process}: ${t.resources}`),
  };
}

async function checkFirewall() {
  const d = asArray(await psJson(`
    @(Get-NetFirewallProfile | ForEach-Object {
      [PSCustomObject]@{ name = $_.Name; enabled = [bool]$_.Enabled }
    }) | ConvertTo-Json`));
  const off = d.filter((p) => !p.enabled);
  return {
    id: 'firewall', title: 'Firewall',
    status: off.length === 0 ? 'ok' : 'bad',
    summary: off.length === 0
      ? 'Enabled on all profiles (Domain, Private, Public).'
      : `DISABLED on: ${off.map((p) => p.name).join(', ')} — enable it in Windows Security.`,
    fingerprints: d.map((p) => `${p.name}: ${p.enabled ? 'enabled' : 'disabled'}`),
    details: d.map((p) => `${p.name}: ${p.enabled ? 'enabled' : 'DISABLED'}`),
  };
}

async function checkPorts() {
  const d = asArray(await psJson(`
    @(Get-NetTCPConnection -State Listen | ForEach-Object {
      $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
      [PSCustomObject]@{
        port = [int]$_.LocalPort
        address = "$($_.LocalAddress)"
        procId = [int]$_.OwningProcess
        process = if ($p) { $p.ProcessName } else { 'unknown' }
      }
    } | Sort-Object port, address -Unique) | ConvertTo-Json`));
  const exposed = d.filter(
    (r) => r.address !== '127.0.0.1' && r.address !== '::1' && r.port < 49000
  );
  return {
    id: 'ports', title: 'Open (listening) ports',
    status: exposed.length === 0 ? 'ok' : 'warn',
    summary: exposed.length === 0
      ? `${d.length} listener(s), none reachable from the network.`
      : `${exposed.length} service(s) reachable from your local network — fine at home, risky on public Wi-Fi.`,
    // Ephemeral ports (>=49152) are assigned randomly per boot — excluding them
    // keeps reboots from showing up as changes.
    fingerprints: d
      .filter((r) => r.port < 49152)
      .map((r) => `Port ${r.port} on ${r.address} — ${r.process}`),
    details: d.map(
      (r) =>
        `Port ${r.port} (${r.address === '127.0.0.1' || r.address === '::1' ? 'localhost only' : 'network-reachable'}) — ${r.process} [PID ${r.procId}]`
    ),
  };
}

async function checkConnections() {
  const d = asArray(await psJson(`
    @(Get-NetTCPConnection -State Established | Where-Object {
      $_.RemoteAddress -notmatch '^(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|::1|fe80)'
    } | ForEach-Object {
      $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
      [PSCustomObject]@{
        remote = "$($_.RemoteAddress):$($_.RemotePort)"
        process = if ($p) { $p.ProcessName } else { 'unknown' }
      }
    } | Sort-Object process, remote -Unique) | ConvertTo-Json`));
  return {
    id: 'connections', title: 'Active internet connections',
    status: 'info',
    summary: `${d.length} external connection(s). Review the list — every process should be one you recognize.`,
    details: d.map((r) => `${r.process} → ${r.remote}`),
  };
}

async function checkStartup() {
  const d = asArray(await psJson(`
    function Get-RunKey($regPath, $scope) {
      if (Test-Path $regPath) {
        $k = Get-Item $regPath
        foreach ($n in $k.GetValueNames()) {
          if ($n) { [PSCustomObject]@{ scope = $scope; name = $n; command = "$($k.GetValue($n))" } }
        }
      }
    }
    $items = @()
    $items += @(Get-RunKey 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' 'HKCU Run')
    $items += @(Get-RunKey 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' 'HKLM Run')
    $items += @(Get-RunKey 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run' 'HKLM Run (32-bit)')
    $sf = "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
    if (Test-Path $sf) {
      $items += @(Get-ChildItem $sf -File | ForEach-Object {
        [PSCustomObject]@{ scope = 'Startup folder'; name = $_.Name; command = $_.FullName }
      })
    }
    @($items | Where-Object { $_ }) | ConvertTo-Json -Depth 3`));
  const suspicious = d.filter((i) => SUSPICIOUS_PATH.test(i.command));
  return {
    id: 'startup', title: 'Startup programs',
    status: suspicious.length === 0 ? 'ok' : 'warn',
    summary: suspicious.length === 0
      ? `${d.length} startup item(s), none running from suspicious locations.`
      : `${suspicious.length} item(s) run from temp folders or use encoded commands — investigate these.`,
    fingerprints: d.map((i) => `[${i.scope}] ${i.name} — ${i.command}`),
    details: d.map(
      (i) => `${suspicious.includes(i) ? '⚠ ' : ''}[${i.scope}] ${i.name} — ${i.command}`
    ),
  };
}

async function checkTasks() {
  const d = asArray(await psJson(`
    @(Get-ScheduledTask | Where-Object {
      $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled'
    } | ForEach-Object {
      [PSCustomObject]@{
        name = $_.TaskName
        action = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; ')
      }
    }) | ConvertTo-Json -Depth 3`));
  const suspicious = d.filter((t) => SUSPICIOUS_PATH.test(t.action || ''));
  return {
    id: 'tasks', title: 'Scheduled tasks (non-Microsoft)',
    status: suspicious.length === 0 ? 'ok' : 'warn',
    summary: suspicious.length === 0
      ? `${d.length} third-party task(s), none with suspicious commands.`
      : `${suspicious.length} task(s) run suspicious commands — investigate these.`,
    fingerprints: d.map((t) => `${t.name}${t.action ? ' — ' + t.action : ''}`),
    details: d.map(
      (t) => `${suspicious.includes(t) ? '⚠ ' : ''}${t.name}${t.action ? ' — ' + t.action : ''}`
    ),
  };
}

async function checkUsers() {
  const d = await psJson(`
    $users = @(Get-LocalUser | ForEach-Object {
      [PSCustomObject]@{ name = $_.Name; enabled = [bool]$_.Enabled }
    })
    $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
      ForEach-Object { "$($_.Name)" })
    @{ users = $users; admins = $admins } | ConvertTo-Json -Depth 4`);
  const users = asArray(d.users);
  const admins = asArray(d.admins);
  const risky = users.filter(
    (u) => u.enabled && (u.name === 'Guest' || u.name === 'Administrator')
  );
  return {
    id: 'users', title: 'User accounts',
    status: risky.length === 0 ? 'ok' : 'warn',
    summary: risky.length === 0
      ? `${users.filter((u) => u.enabled).length} active account(s); built-in Administrator and Guest are disabled.`
      : `Built-in account(s) enabled: ${risky.map((u) => u.name).join(', ')} — these should normally be disabled.`,
    fingerprints: [
      ...users.map((u) => `${u.name}: ${u.enabled ? 'enabled' : 'disabled'}`),
      ...admins.map((a) => `Administrators member: ${a}`),
    ],
    details: [
      ...users.map((u) => `${u.name}: ${u.enabled ? 'enabled' : 'disabled'}`),
      `Administrators group: ${admins.join(', ') || '(could not read)'}`,
    ],
  };
}

async function checkRdp() {
  const d = await psJson(`
    $v = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
    @{ rdpDisabled = ($v -eq 1) } | ConvertTo-Json`);
  return {
    id: 'rdp', title: 'Remote Desktop (RDP)',
    status: d.rdpDisabled ? 'ok' : 'warn',
    summary: d.rdpDisabled
      ? 'Disabled — no one can remote into this machine.'
      : 'ENABLED — if you do not use Remote Desktop, disable it (Settings > System > Remote Desktop).',
    details: [`Remote Desktop connections: ${d.rdpDisabled ? 'blocked' : 'allowed'}`],
  };
}

async function checkExclusions() {
  const d = await psJson(`
    $p = Get-MpPreference
    $all = @($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension)
    if (@($all | Where-Object { "$_" -match 'Must be an administrator' }).Count -gt 0) {
      @{ needsAdmin = $true } | ConvertTo-Json
    } else {
      @{
        needsAdmin = $false
        paths      = @($p.ExclusionPath      | Where-Object { $_ })
        processes  = @($p.ExclusionProcess   | Where-Object { $_ })
        extensions = @($p.ExclusionExtension | Where-Object { $_ })
      } | ConvertTo-Json -Depth 3
    }`);
  if (d.needsAdmin) {
    return {
      id: 'exclusions', title: 'Defender exclusions',
      status: 'info',
      summary: 'Needs administrator rights to read. Run TotalSec from an elevated terminal to check.',
      details: ['Malware sometimes adds itself to the exclusion list so Defender ignores it. Worth checking with admin rights.'],
    };
  }
  const all = [...asArray(d.paths), ...asArray(d.processes), ...asArray(d.extensions)];
  return {
    id: 'exclusions', title: 'Defender exclusions',
    status: all.length === 0 ? 'ok' : 'warn',
    summary: all.length === 0
      ? 'No exclusions — Defender scans everything.'
      : `${all.length} exclusion(s) found — make sure you added every one of these yourself.`,
    fingerprints: all,
    details: all.length === 0 ? ['Exclusion list is empty.'] : all,
  };
}

async function checkUpdates() {
  const d = await psJson(`
    $h = @(Get-HotFix | Where-Object { $_.InstalledOn } |
      Sort-Object InstalledOn -Descending | Select-Object -First 5 |
      ForEach-Object { [PSCustomObject]@{
        id = $_.HotFixID
        installedOn = $_.InstalledOn.ToString('yyyy-MM-dd')
      } })
    @{ latest = $h } | ConvertTo-Json -Depth 3`);
  const latest = asArray(d.latest);
  let status = 'info';
  let summary = 'Could not determine update history.';
  if (latest.length > 0) {
    const days = Math.floor((Date.now() - new Date(latest[0].installedOn)) / 86400000);
    status = days > 45 ? 'warn' : 'ok';
    summary =
      days > 45
        ? `Last update installed ${days} days ago — check Windows Update for pending patches.`
        : `Last update installed ${days} day(s) ago (${latest[0].id}).`;
  }
  return {
    id: 'updates', title: 'Windows updates', status, summary,
    details: latest.map((h) => `${h.id} — installed ${h.installedOn}`),
  };
}

async function checkSignatures() {
  const d = asArray(await psJson(`
    $paths = New-Object System.Collections.Generic.HashSet[string]
    function Add-ExePath([string]$cmd) {
      if (-not $cmd) { return }
      $p = $null
      if ($cmd -match '^"([^"]+)"') { $p = $Matches[1] }
      elseif ($cmd -match '^(\\S+\\.exe)') { $p = $Matches[1] }
      elseif ($cmd -match '^(\\S+)') { $p = $Matches[1] }
      if ($p -and (Test-Path $p -PathType Leaf)) { [void]$paths.Add($p) }
    }
    foreach ($rk in @('HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
                      'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
                      'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run')) {
      if (Test-Path $rk) {
        $k = Get-Item $rk
        foreach ($n in $k.GetValueNames()) { if ($n) { Add-ExePath "$($k.GetValue($n))" } }
      }
    }
    Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object {
      $pr = Get-Process -Id $_ -ErrorAction SilentlyContinue
      if ($pr -and $pr.Path) { [void]$paths.Add($pr.Path) }
    }
    @(foreach ($p in $paths) {
      $sig = Get-AuthenticodeSignature -FilePath $p -ErrorAction SilentlyContinue
      [PSCustomObject]@{
        path = $p
        sigStatus = if ($sig) { "$($sig.Status)" } else { 'Unknown' }
        signer = if ($sig -and $sig.SignerCertificate) { ($sig.SignerCertificate.Subject -replace '^CN=("?)([^,"]+).*','$2') } else { '' }
        isWindowsDir = $p -like "$env:windir\\*"
      }
    }) | ConvertTo-Json -Depth 3`));
  // Files under C:\Windows are mostly catalog-signed, which
  // Get-AuthenticodeSignature can't see — don't flag those.
  const flagged = d.filter((f) => f.sigStatus !== 'Valid' && !f.isWindowsDir);
  return {
    id: 'signatures', title: 'Program signatures',
    status: flagged.length === 0 ? 'ok' : 'warn',
    summary: flagged.length === 0
      ? `All ${d.length} startup/listening program(s) are digitally signed by their publisher.`
      : `${flagged.length} program(s) lack a valid digital signature — legit software is almost always signed. Confirm you installed each one.`,
    fingerprints: flagged.map((f) => f.path),
    details: d.map(
      (f) =>
        `${f.sigStatus === 'Valid' ? '✔' : f.isWindowsDir ? '•' : '⚠'} ${f.path}` +
        `${f.signer ? ' — ' + f.signer : ''} [${f.sigStatus}` +
        `${f.sigStatus !== 'Valid' && f.isWindowsDir ? ', Windows system file (catalog-signed)' : ''}]`
    ),
  };
}

async function checkHosts() {
  const d = await psJson(`
    $lines = Get-Content "$env:windir\\System32\\drivers\\etc\\hosts" -ErrorAction SilentlyContinue
    $active = @($lines | Where-Object { $_ -match '\\S' -and $_ -notmatch '^\\s*#' } | ForEach-Object { $_.Trim() })
    @{ entries = $active } | ConvertTo-Json`);
  const entries = asArray(d.entries);
  const SENSITIVE = /(microsoft|windowsupdate|defender|virustotal|avast|avg\b|kaspersky|norton|mcafee|bitdefender|malwarebytes|sophos|eset|paypal|bank)/i;
  const hijacks = entries.filter((e) => SENSITIVE.test(e));
  return {
    id: 'hosts', title: 'Hosts file',
    status: hijacks.length > 0 ? 'bad' : entries.length > 0 ? 'warn' : 'ok',
    summary:
      hijacks.length > 0
        ? `${hijacks.length} entry(ies) redirect security or financial domains — a classic malware trick. Investigate immediately.`
        : entries.length > 0
          ? `${entries.length} custom entry(ies) — fine if you added them yourself (developers often do).`
          : 'Clean — no domain redirections.',
    fingerprints: entries,
    details: entries.length === 0
      ? ['The hosts file contains only comments (the Windows default).']
      : entries.map((e) => `${hijacks.includes(e) ? '⚠ ' : ''}${e}`),
  };
}

async function checkBitLocker() {
  const d = await psJson(`
    try {
      $v = (New-Object -ComObject Shell.Application).NameSpace('C:\\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
      @{ readable = $true; state = [int]$v } | ConvertTo-Json
    } catch { @{ readable = $false } | ConvertTo-Json }`);
  if (!d.readable) {
    return {
      id: 'bitlocker', title: 'Disk encryption (BitLocker)', status: 'info',
      summary: 'Could not read BitLocker state on this system.', details: [],
    };
  }
  const STATES = {
    0: 'not encryptable', 1: 'encrypted (protection on)', 2: 'NOT encrypted',
    3: 'encrypting…', 4: 'decrypting…', 5: 'encrypted but protection suspended', 6: 'encrypted (locked)',
  };
  const good = [1, 3, 6].includes(d.state);
  return {
    id: 'bitlocker', title: 'Disk encryption (BitLocker)',
    status: good ? 'ok' : d.state === 0 ? 'info' : 'warn',
    summary: good
      ? `Drive C: is ${STATES[d.state]} — your files are protected if the device is lost or stolen.`
      : `Drive C: is ${STATES[d.state] || 'in an unknown state'} — anyone with physical access to this device can read your files. Consider enabling Device Encryption (Settings > Privacy & security).`,
    details: [`C: BitLocker state: ${STATES[d.state] || d.state}`],
  };
}

async function checkSmb1() {
  const d = await psJson(`
    $svc = Get-Service mrxsmb10 -ErrorAction SilentlyContinue
    $reg = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -ErrorAction SilentlyContinue).SMB1
    @{
      clientPresent = [bool]$svc
      serverValue = if ($null -eq $reg) { -1 } else { [int]$reg }
    } | ConvertTo-Json`);
  const enabled = d.clientPresent || d.serverValue === 1;
  return {
    id: 'smb1', title: 'SMBv1 (legacy file sharing)',
    status: enabled ? 'bad' : 'ok',
    summary: enabled
      ? 'SMBv1 is present/enabled — this is the protocol WannaCry ransomware spread through. Remove it: Windows Features > uncheck "SMB 1.0/CIFS".'
      : 'Disabled/removed — the WannaCry-era protocol is not on this system.',
    details: [
      `SMBv1 client driver installed: ${d.clientPresent}`,
      `SMBv1 server registry override: ${d.serverValue === -1 ? 'not set (default: off)' : d.serverValue}`,
    ],
  };
}

async function checkSecureBootUac() {
  const d = await psJson(`
    $sb = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
    $pol = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction SilentlyContinue
    @{
      secureBoot = if ($null -eq $sb) { -1 } else { [int]$sb }
      enableLua = if ($null -eq $pol.EnableLUA) { -1 } else { [int]$pol.EnableLUA }
      consentPrompt = if ($null -eq $pol.ConsentPromptBehaviorAdmin) { -1 } else { [int]$pol.ConsentPromptBehaviorAdmin }
    } | ConvertTo-Json`);
  const issues = [];
  if (d.enableLua === 0) issues.push('UAC is DISABLED — programs can gain admin rights without asking you.');
  if (d.consentPrompt === 0) issues.push('UAC elevates without prompting — silent privilege escalation is possible.');
  if (d.secureBoot === 0) issues.push('Secure Boot is OFF — boot-level malware (rootkits) cannot be blocked.');
  return {
    id: 'secureboot-uac', title: 'Secure Boot & UAC',
    status: d.enableLua === 0 ? 'bad' : issues.length ? 'warn' : 'ok',
    summary: issues.length ? issues[0] : 'Secure Boot is on and UAC prompts before anything gets admin rights.',
    details: [
      `Secure Boot: ${d.secureBoot === 1 ? 'enabled' : d.secureBoot === 0 ? 'DISABLED' : 'not available (legacy BIOS?)'}`,
      `UAC: ${d.enableLua === 1 ? 'enabled' : d.enableLua === 0 ? 'DISABLED' : 'unknown'}`,
      `UAC admin prompt: ${d.consentPrompt === 0 ? 'never prompts (!)' : d.consentPrompt === -1 ? 'unknown' : 'prompts (level ' + d.consentPrompt + ')'}`,
      ...issues.slice(1),
    ],
  };
}

async function checkNetworkProfile() {
  const d = asArray(await psJson(`
    @(Get-NetConnectionProfile | ForEach-Object {
      [PSCustomObject]@{ name = "$($_.Name)"; category = "$($_.NetworkCategory)"; adapter = "$($_.InterfaceAlias)" }
    }) | ConvertTo-Json`));
  return {
    id: 'network', title: 'Network profile', status: 'info',
    summary: d.length
      ? d.map((n) => `"${n.name}" is set to ${n.category}`).join('; ') + '.'
      : 'No active network connection.',
    details: [
      ...d.map((n) => `${n.adapter}: "${n.name}" — ${n.category}`),
      'Rule of thumb: home/work networks → Private; café/airport/hotel Wi-Fi → Public (strictest firewall). Change it in Settings > Network & internet.',
    ],
  };
}

const CHECKS = [
  checkDefender, checkThreats, checkFirewall, checkPorts, checkConnections,
  checkStartup, checkTasks, checkUsers, checkRdp, checkExclusions, checkUpdates,
  checkSignatures, checkHosts, checkBitLocker, checkSmb1, checkSecureBootUac,
  checkNetworkProfile,
];

async function runAllChecks() {
  const results = await Promise.all(
    CHECKS.map((fn) =>
      fn().catch((e) => ({
        id: fn.name, title: fn.name, status: 'error',
        summary: `Check failed: ${e.message.split('\n')[0]}`,
        details: [],
      }))
    )
  );
  // Score: ok = 1, warn = 0.5, bad = 0; info/error excluded.
  const scored = results.filter((r) => ['ok', 'warn', 'bad'].includes(r.status));
  const points = scored.reduce(
    (s, r) => s + (r.status === 'ok' ? 1 : r.status === 'warn' ? 0.5 : 0), 0
  );
  const score = scored.length ? Math.round((points / scored.length) * 100) : 0;
  const generatedAt = new Date().toISOString();

  // Snapshot fingerprints + statuses, diff against the previous scan, persist.
  const fingerprints = {};
  const statuses = {};
  const titles = {};
  for (const r of results) {
    statuses[r.id] = r.status;
    titles[r.id] = r.title;
    if (r.fingerprints) {
      fingerprints[r.id] = r.fingerprints;
      delete r.fingerprints;
    }
  }
  const history = loadHistory();
  const prev = history.length ? history[history.length - 1] : null;
  const diff = computeDiff(prev, { fingerprints, statuses }, titles);
  history.push({ generatedAt, score, statuses, fingerprints });
  const historySaved = saveHistory(history);
  const scoreHistory = history.slice(-20).map((h) => ({ t: h.generatedAt, score: h.score }));

  return {
    score, generatedAt, auditOnly: AUDIT_ONLY,
    diff, scoreHistory, historySaved, checks: results,
  };
}

// ---------- Protective actions (explicit, never automatic) ----------

const ACTIONS = {
  'quick-scan': {
    label: 'Defender quick scan',
    command: 'Start-MpScan -ScanType QuickScan',
    message: 'Quick scan started. Watch progress in Windows Security > Virus & threat protection.',
  },
  'full-scan': {
    label: 'Defender full scan',
    command: 'Start-MpScan -ScanType FullScan',
    message: 'Full scan started. This can take an hour or more; results appear in Windows Security.',
  },
  'update-signatures': {
    label: 'Update virus definitions',
    command: 'Update-MpSignature',
    message: 'Definition update started.',
  },
};

function runAction(id) {
  const action = ACTIONS[id];
  if (!action) return { ok: false, message: 'Unknown action.' };
  if (AUDIT_ONLY) return { ok: false, message: 'Audit mode: actions are disabled. Restart without --audit to enable them.' };
  const child = spawn(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', action.command],
    { detached: true, stdio: 'ignore', windowsHide: true }
  );
  child.unref();
  return { ok: true, message: action.message };
}

// ---------- HTTP server ----------

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };

const server = http.createServer(async (req, res) => {
  const sendJson = (code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
  };
  try {
    const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
    if (url.pathname === '/api/checks' && req.method === 'GET') {
      return sendJson(200, await runAllChecks());
    }
    if (url.pathname === '/api/action' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        try {
          const { id } = JSON.parse(body || '{}');
          sendJson(200, runAction(id));
        } catch {
          sendJson(400, { ok: false, message: 'Bad request.' });
        }
      });
      return;
    }
    // Static files
    let file = url.pathname === '/' ? '/index.html' : url.pathname;
    file = path.normalize(file).replace(/^([.][.][/\\])+/, '');
    const full = path.join(PUBLIC_DIR, file);
    if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full)) {
      res.writeHead(404); return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream' });
    fs.createReadStream(full).pipe(res);
  } catch (e) {
    sendJson(500, { error: e.message });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`TotalSec running at http://localhost:${PORT}${AUDIT_ONLY ? '  [AUDIT MODE — actions disabled]' : ''}`);
  console.log('This server is only reachable from this computer (127.0.0.1).');
});
