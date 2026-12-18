# HostGuard v1

Windows security monitor: watches processes, network connections, startup items and new files, and warns you about suspicious activity.

## Run
```
dotnet build HostGuard.sln -c Release
HostGuard\bin\Release\net10.0-windows\HostGuard.exe
```
Requires admin (UAC prompt). Closing the window keeps it running in the tray. Exit from the tray menu.

## What it detects
- **Processes:** fake system processes, unsigned programs running from Temp/AppData/Downloads, Office/PDF apps launching shells, encoded/hidden PowerShell (it decodes the payload), LOLBin abuse (certutil, mshta, regsvr32), Defender tampering, shadow-copy deletion.
- **Network:** backdoor ports, unsigned programs in user folders talking to the internet, script hosts online, new open ports, malicious IPs (AbuseIPDB).
- **Startup:** Run keys, Startup folders, services, scheduled tasks, Winlogon hijacks. It alerts on every new entry.
- **Files:** new executables/scripts in Downloads, Desktop and Startup. Checks double extensions, disguised executables, signature, entropy and VirusTotal.

## Alerts
- Tray icon changes colour: green (clear), orange (suspicious), red (critical).
- Windows notification for every alert. Critical alerts also open a popup window and play a sound.
- Actions: kill process, block internet access (Windows Firewall), block IP, quarantine, trust.
- **Learning mode:** for the first 3 days, only critical alerts fire. Everything else is recorded as normal.
- **Sensitivity:** Low, Medium or Paranoid.

## Optional online lookups
Add free API keys in Settings:
- VirusTotal (file hashes)
- AbuseIPDB (IP reputation)

Only hashes and IPs are sent, never your files.

## Data
`C:\ProgramData\HostGuard`: settings, baseline, alert history (`alerts.jsonl`), quarantine, log.

## v2 additions
- **Real-time ETW (kernel events):** sees every process start and outgoing TCP connection the moment it happens, including processes that live for less than a second. New unsigned programs in user folders are YARA-scanned the moment they start.
- **Event Log monitor:**
  - Password-guessing attacks (5+ failed logins in 10 minutes)
  - Remote Desktop logins and network logins from the internet
  - New user accounts, and users added to the Administrators group
  - New services, and cleared event logs
  - Defender detections, protection being turned off, and exclusions being added
  - Suspicious PowerShell scripts (event 4104)
  - It catches up on events from the last 24 hours that happened while HostGuard wasn't running.
- **YARA engine:** built in, no native dependency. 17 built-in rules: credential dumpers, reverse shells, download cradles, AMSI bypass, ransomware, browser and wallet stealers, keyloggers, process injection, malicious LNK files, script droppers, macros, webshells and the EICAR test file. Add your own `.yar` files to `C:\ProgramData\HostGuard\rules`. Rules that use modules (`pe.*`), `for` loops, or the `xor`/`base64` modifiers are skipped and listed in Settings.
- **Scan tab:** quick scan (Downloads, Desktop, Temp, AppData, Startup, Public), folder scan or file scan, and drag & drop.
- **Telegram phone alerts:** use your own bot. Settings has "Find my chat ID" and "Send test" buttons. Flood protection limits it to 20 messages per 10 minutes.

## v3 additions
- **Custom rules (Rules tab):** your own detections on processes, connections or files, using regular expressions for name, path, command line, parent and remote IP, plus a port list and an "unsigned only" option.
  - Actions: alert, kill, block internet, kill + block, quarantine.
  - "Test now" shows what a rule would match without taking any action.
  - Critical Windows processes are never auto-killed.
  - Built-in rules:
    - remote-access tools (common in tech-support scams)
    - attack tools such as netcat, PsExec and procdump
    - LSASS dumping (auto-kill)
    - crypto miners (auto kill + block)
    - mining-pool ports and Tor ports
- **Reports (Reports tab):** HTML and PDF reports (the PDF is made with Edge headless) covering the score, protection status, recommendations, alerts, risky programs, internet connections, open ports, startup items, security events and scan results.
- **Scheduled scans:** a daily quick or full scan at a set time, which raises an alert if anything is found and can write a report automatically.
- **E-mail alerts:** sent over SMTP, for example Gmail with an app password. Includes a test button and flood protection.
- **Process tree view** in the Processes tab.
- **Hardening:**
  - API keys, the bot token and the SMTP password are encrypted with Windows DPAPI.
  - `C:\ProgramData\HostGuard` can only be modified by Administrators and SYSTEM, so malware that isn't running as admin cannot add itself to the trusted list.

### Trusted parent apps
- Alerts → **Trust the app that started it**, for example Claude or VS Code. After that, commands started by that app (even through cmd/PowerShell) are **logged quietly**: they appear in the list as "Trusted", but there's no popup, no phone/e-mail notification, and no effect on the score.
- Both the name **and** the digital signer must match (e.g. `claude.exe` signed by `Anthropic, PBC`), so malware can't just rename itself.
- Generic Windows hosts (explorer, svchost, cmd, powershell…) can never be trusted this way.
- YARA malware matches and custom rules still alert normally.
- You can manage the list in Settings → Alerts.

## Roadmap ideas
- v4: browser-extension/phishing URL checks, USB device control, Wi-Fi network trust, signed installer + auto-update.
