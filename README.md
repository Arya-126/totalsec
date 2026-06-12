# 🛡️ TotalSec — Local Windows Security Dashboard

A tiny, fully-auditable security dashboard for your own Windows PC. One click runs
17 system checks and gives you a security score, plain-English findings, change
detection between scans, and one-click protective actions powered by Windows Defender.

## What it checks

| Check | What it tells you |
|---|---|
| Windows Defender | Antivirus on? Real-time protection? Definitions fresh? Scans run? |
| Threat history | Has Defender ever detected malware on this machine? |
| Firewall | Enabled on Domain / Private / Public profiles? |
| Open ports | What's listening, and is it reachable from your network? |
| Internet connections | Which processes are talking to the internet right now |
| Startup programs | Everything that auto-starts (registry + Startup folder), flags temp-folder/encoded-command entries |
| Scheduled tasks | Non-Microsoft tasks and what they execute |
| User accounts | Active accounts; warns if built-in Administrator/Guest are enabled |
| Remote Desktop | Whether RDP is open (a common attack path) |
| Defender exclusions | Folders/processes Defender is told to ignore (malware hides here) — needs admin |
| Windows updates | How recently the system was patched |
| Program signatures | Whether startup/listening programs are digitally signed — malware usually isn't |
| Hosts file | Domain redirections (malware blocks antivirus/banking sites this way) |
| Disk encryption | BitLocker status — protects your files if the device is stolen |
| SMBv1 | The legacy protocol WannaCry ransomware spread through — should be off |
| Secure Boot & UAC | Rootkit protection at boot + admin-elevation prompting |
| Network profile | Whether the current network is treated as Private or Public |

## Change detection (the most important feature)

Every scan saves a local snapshot (`history.json`, capped at 50 scans, never
leaves this folder). The next scan diffs against it and shows exactly what
**appeared or disappeared**: new startup programs, new scheduled tasks, new
open ports, new Defender exclusions, new admin users, new unsigned binaries,
new hosts-file entries — which is precisely how a real infection announces
itself. A score trend line shows your posture over time.

Tip: run a scan when you know the machine is clean (that's your baseline),
then re-scan whenever something feels off.

## What it is NOT (read this)

**TotalSec is not an antivirus and does not claim to "block all malware."**
No small app honestly can — real-time protection on Windows is Windows Defender's
job, and it's good at it. TotalSec's protection model is:

1. **Verify** your built-in defenses (Defender, firewall) are actually on and healthy.
2. **Expose** the places malware hides: startup entries, scheduled tasks, exclusions, open ports.
3. **Act** through Defender — update definitions, run quick/full scans — only when you click.

Any product that promises total protection in one click is overpromising. This one tells you the truth instead.

## Why you can trust it

- **Zero dependencies** — no `npm install`, no third-party code. Just Node.js built-ins.
- **~4 small source files** you can read in 15 minutes: `server.js`, `public/index.html`, `public/app.js`, `public/style.css`.
- **Localhost only** — the server binds to `127.0.0.1:7700`; nothing on your network can reach it.
- **No telemetry, no internet access** — it never sends data anywhere. (Verify yourself: search the code for `http` requests — there are none outbound.)
- **Read-only by design** — every check only *reads* system state. The only writes are the three Defender actions, each behind an explicit button + confirmation dialog, and all disabled in audit mode.

## How to run

Requires [Node.js](https://nodejs.org) (any recent version).

```powershell
cd C:\Users\arya1\OneDrive\Desktop\totalsec
node server.js
# open http://localhost:7700
```

**Safe trial run (recommended first time):**

```powershell
node server.js --audit
```

Audit mode disables the three action buttons — the app becomes 100% read-only.

**For the full picture**, run from an *administrator* terminal — the Defender
exclusions check needs admin rights to read the exclusion list.

## Testing it in a sandbox first

Your machine runs **Windows 11 Home**, which does not include Windows Sandbox
(that's a Pro/Enterprise feature). You have these options, best first:

1. **Audit mode** (`node server.js --audit`) — genuinely read-only, the practical
   equivalent of a sandbox for an app this small. Combined with reading the
   source (it's short), this is the recommended way to build trust.
2. **VMware** (already installed on your machine) — create a Windows VM, copy
   this folder in, install Node, and run it there. The checks will report the
   VM's security state, proving the app works without touching your real system.
3. **Windows Sandbox** (only if you upgrade to Windows Pro) — a ready-made
   `totalsec-sandbox.wsb` config is included: double-click it and the sandbox
   boots with this folder mounted read-only and the app auto-starting in audit mode.

## Architecture

```
Browser (localhost:7700)
   │  fetch /api/checks
   ▼
server.js  (Node, zero deps, binds 127.0.0.1)
   │  spawns read-only PowerShell commands
   ▼
Windows built-ins: Get-MpComputerStatus, Get-NetFirewallProfile,
Get-NetTCPConnection, Get-ScheduledTask, Get-LocalUser, registry reads…
```

Score: each pass/warn/fail check contributes to a 0–100 score
(OK = full credit, Review = half, Problem = none).
