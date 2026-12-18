/*
  HostGuard built-in rules (generic behaviour/indicator rules).
  This file is rewritten on every start. Put your own .yar files next to it in the same folder.
  meta.severity: critical | suspicious | info
*/

rule HG_EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless, used to test detection)"
        severity = "critical"
    strings:
        $head = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $tail = "-STANDARD-ANTIVIRUS-TEST-FILE!"
    condition:
        $head at 0 and $tail and filesize < 256
}

rule HG_Mimikatz_Strings
{
    meta:
        description = "Credential dumping tool (Mimikatz or derivative)"
        severity = "critical"
    strings:
        $a1 = "sekurlsa::logonpasswords" ascii wide nocase
        $a2 = "lsadump::sam" ascii wide nocase
        $a3 = "privilege::debug" ascii wide nocase
        $a4 = "gentilkiwi" ascii wide nocase
        $a5 = "kerberos::golden" ascii wide nocase
        $a6 = "mimikatz" ascii wide nocase fullword
    condition:
        2 of them
}

rule HG_PowerShell_Reverse_Shell
{
    meta:
        description = "PowerShell reverse shell (remote attacker gets a command prompt)"
        severity = "critical"
    strings:
        $tcp = "Net.Sockets.TCPClient" ascii wide nocase
        $stream = "GetStream" ascii wide nocase
        $exec1 = "iex" ascii wide nocase fullword
        $exec2 = "Invoke-Expression" ascii wide nocase
        $exec3 = "Out-String" ascii wide nocase
        $send = ".Write(" ascii wide nocase
    condition:
        $tcp and $stream and $send and any of ($exec*)
}

rule HG_PowerShell_Download_Cradle
{
    meta:
        description = "Script downloads and immediately executes code from the internet"
        severity = "critical"
    strings:
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadData(" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $x1 = "IEX" ascii wide nocase fullword
        $x2 = "Invoke-Expression" ascii wide nocase
        $x3 = "[Reflection.Assembly]::Load" ascii wide nocase
    condition:
        filesize < 5MB and any of ($dl*) and any of ($x*)
}

rule HG_AMSI_Bypass
{
    meta:
        description = "Attempts to disable AMSI (Windows anti-malware scanning for scripts)"
        severity = "critical"
    strings:
        $a1 = "amsiInitFailed" ascii wide nocase
        $a2 = "AmsiScanBuffer" ascii wide nocase
        $a3 = "System.Management.Automation.AmsiUtils" ascii wide nocase
        $p1 = "VirtualProtect" ascii wide nocase
        $p2 = "GetProcAddress" ascii wide nocase
    condition:
        $a1 or $a3 or ($a2 and any of ($p*))
}

rule HG_Defender_Tampering_Script
{
    meta:
        description = "Script that disables Microsoft Defender or adds exclusions"
        severity = "critical"
    strings:
        $s1 = "Set-MpPreference" ascii wide nocase
        $s2 = "Add-MpPreference" ascii wide nocase
        $o1 = "DisableRealtimeMonitoring" ascii wide nocase
        $o2 = "ExclusionPath" ascii wide nocase
        $o3 = "DisableBehaviorMonitoring" ascii wide nocase
        $o4 = "DisableIOAVProtection" ascii wide nocase
        $r1 = "\\Windows Defender\\DisableAntiSpyware" ascii wide nocase
    condition:
        (any of ($s*) and any of ($o*)) or $r1
}

rule HG_Ransomware_Behaviour
{
    meta:
        description = "Ransomware behaviour: deletes backups / shadow copies or contains a ransom note"
        severity = "critical"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "wbadmin delete catalog" ascii wide nocase
        $v5 = "recoveryenabled no" ascii wide nocase
        $n1 = "your files have been encrypted" ascii wide nocase
        $n2 = "all your files are encrypted" ascii wide nocase
        $n3 = "to decrypt your files" ascii wide nocase
        $n4 = "bitcoin" ascii wide nocase
        $n5 = ".onion" ascii wide nocase
    condition:
        any of ($v*) or (any of ($n1, $n2, $n3) and any of ($n4, $n5))
}

rule HG_Browser_Credential_Stealer
{
    meta:
        description = "Info-stealer: reads saved browser passwords, cookies or crypto wallets"
        severity = "critical"
    strings:
        $b1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $b2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $b3 = "\\BraveSoftware\\Brave-Browser\\User Data" ascii wide nocase
        $b4 = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $f1 = "Login Data" ascii wide
        $f2 = "logins.json" ascii wide nocase
        $f3 = "encrypted_key" ascii wide
        $f4 = "Cookies" ascii wide fullword
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $w3 = "Electrum\\wallets" ascii wide nocase
        $w4 = "MetaMask" ascii wide nocase
        $x1 = "api.telegram.org/bot" ascii wide nocase
        $x2 = "discord.com/api/webhooks" ascii wide nocase
    condition:
        (2 of ($b*) and 2 of ($f*)) or (any of ($b*) and any of ($f*) and any of ($x*)) or 2 of ($w*)
}

rule HG_Keylogger_PE
{
    meta:
        description = "Program with keylogger capabilities (keyboard hooks + data exfiltration)"
        severity = "suspicious"
    strings:
        $k1 = "SetWindowsHookEx" ascii wide
        $k2 = "GetAsyncKeyState" ascii wide
        $k3 = "GetKeyboardState" ascii wide
        $x1 = "smtp." ascii wide nocase
        $x2 = "api.telegram.org" ascii wide nocase
        $x3 = "discord.com/api/webhooks" ascii wide nocase
        $x4 = "ftp://" ascii wide nocase
        $x5 = "[ENTER]" ascii wide nocase
        $x6 = "[BACKSPACE]" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of ($k*) and any of ($x*)
}

rule HG_Process_Injection_PE
{
    meta:
        description = "Program can inject code into other processes (common in trojans and loaders)"
        severity = "suspicious"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtCreateThreadEx" ascii wide
        $a5 = "QueueUserAPC" ascii wide
        $a6 = "NtUnmapViewOfSection" ascii wide
        $a7 = "SetThreadContext" ascii wide
    condition:
        uint16(0) == 0x5A4D and $a1 and $a2 and 2 of ($a3, $a4, $a5, $a6, $a7)
}

rule HG_Exfil_Via_Chat_Apps
{
    meta:
        description = "Program sends data to Telegram bots or Discord webhooks (typical stealer exfiltration)"
        severity = "suspicious"
    strings:
        $t1 = "api.telegram.org/bot" ascii wide nocase
        $t2 = "/sendDocument" ascii wide nocase
        $d1 = "discord.com/api/webhooks/" ascii wide nocase
        $d2 = "discordapp.com/api/webhooks/" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and ($t1 or $d1 or $d2)
}

rule HG_Reflective_Loader
{
    meta:
        description = "Reflective DLL loader (used by many attack frameworks to run code in memory)"
        severity = "suspicious"
    strings:
        $r1 = "ReflectiveLoader" ascii
        $r2 = "beacon.dll" ascii nocase
        $r3 = "beacon.x64.dll" ascii nocase
        $r4 = "%s as %s\\%s: %d" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule HG_Malicious_Shortcut
{
    meta:
        description = "Windows shortcut (.lnk) that launches a script host or PowerShell"
        severity = "critical"
    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "mshta" ascii wide nocase
        $p3 = "wscript" ascii wide nocase
        $p4 = "cmd.exe /c" ascii wide nocase
        $p5 = "rundll32" ascii wide nocase
        $h = "http" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 2MB and (any of ($p1, $p2, $p3) or (any of ($p4, $p5) and $h))
}

rule HG_Script_Dropper
{
    meta:
        description = "VBScript/JScript/HTA that downloads and runs programs"
        severity = "suspicious"
    strings:
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "Shell.Application" ascii wide nocase
        $r1 = ".Run" ascii wide nocase
        $r2 = ".ShellExecute" ascii wide nocase
        $h1 = "MSXML2.XMLHTTP" ascii wide nocase
        $h2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $h3 = "ADODB.Stream" ascii wide nocase
    condition:
        filesize < 2MB and any of ($s*) and any of ($r*) and any of ($h*)
}

rule HG_Office_Macro_AutoExec
{
    meta:
        description = "Office macro that runs automatically and starts other programs"
        severity = "suspicious"
    strings:
        $a1 = "AutoOpen" ascii wide nocase
        $a2 = "Document_Open" ascii wide nocase
        $a3 = "Workbook_Open" ascii wide nocase
        $a4 = "Auto_Open" ascii wide nocase
        $e1 = "WScript.Shell" ascii wide nocase
        $e2 = "Shell(" ascii wide nocase
        $e3 = "CreateObject" ascii wide nocase
        $e4 = "powershell" ascii wide nocase
        $e5 = "URLDownloadToFile" ascii wide nocase
    condition:
        any of ($a*) and 2 of ($e*)
}

rule HG_PHP_Webshell
{
    meta:
        description = "Web shell (remote control backdoor for web servers)"
        severity = "critical"
    strings:
        $p = "<?php" nocase
        $e1 = "eval(base64_decode(" nocase
        $e2 = "eval(gzinflate(" nocase
        $e3 = "eval($_POST[" nocase
        $e4 = "system($_GET[" nocase
        $e5 = "assert($_REQUEST[" nocase
    condition:
        $p and any of ($e*)
}

rule HG_Packed_UPX
{
    meta:
        description = "Executable packed with UPX (often legitimate, but also used to hide malware)"
        severity = "info"
    strings:
        $u0 = "UPX0" ascii
        $u1 = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and $u0 in (0..1024) and $u1 in (0..1024)
}
