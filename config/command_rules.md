# FixAI PowerShell Command Rules & Safety Constraints

These rules govern every command generated, inspected, or executed by FixAI on Windows.
FixAI executes commands through **Windows PowerShell (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command`)**, never `cmd.exe`.

---

## 1. Command Discovery (Prefer `Get-Command`)

- **Always prefer `Get-Command` to discover and confirm the exact commands available on the target Windows machine** before relying on unfamiliar cmdlets, module tools, or optional utilities.
  - Examples:
    - `Get-Command -Verb Get -Noun *Audio* | Select-Object Name, ModuleName, CommandType`
    - `Get-Command -Module NetAdapter | Select-Object Name, Source`
    - `Get-Command -CommandType Cmdlet -Name Get-Service | Select-Object Name, ModuleName, Parameters`
    - `Get-Help <ExactCmdletName> -Syntax`
- **Do NOT guess cmdlet names, parameters, or flags.** Verify them via `Get-Command` (and `Get-Help` when parameters are uncertain) using read-only inspection first.
- **Do NOT use shorthand aliases** (e.g., `iex`, `iwr`, `irm`, `curl`, `wget`, `rm`, `ri`, `del`, `rd`, `ni`, `si`, `sp`, `rp`, `cp`, `mv`, `sc`, `gwmi`, `gci`). Always write the **full canonical PowerShell cmdlet name** (e.g., `Get-Service`, `Get-ChildItem`, `Get-CimInstance`).
- Prefer native read-only PowerShell cmdlets over shelling out to legacy `cmd.exe` utilities whenever an equivalent exists.

---

## 2. Investigation First (Conservative Decision-Making)

1. **Gather read-only evidence before proposing any change.** Inspect services, devices, event logs, network state, drivers, and system configuration first.
2. **Never speculate when a read-only check can prove or disprove a hypothesis.**
3. **Prefer the smallest, safest, reversible fix.** Do not recommend broad system resets, driver wipes, registry sweeps, or deletions unless strictly required and backed by clear evidence.
4. **Never combine multiple unrelated changes** into a single script; split remediation into clear, idempotent phases (`Invoke-Phase1`, `Invoke-Phase2`, ...) using `-ErrorAction Stop` inside `try { ... } catch { exit 99 }`.
5. **Always capture a pre-repair snapshot / rollback plan** before any state-modifying command runs.

---

## 3. Strict Read-Only vs. Write Classification

- **Read-only commands** may inspect state ONLY (no file writes, no registry edits, no service/process/network/driver changes, no downloads, no side effects).
  - Preferred read-oriented verbs/utilities: `Get-*`, `Test-*`, `Find-*`, `Measure-*`, `Resolve-*`, `Select-Object`, `Where-Object`, `Sort-Object`, `Group-Object`, `Format-List`, `Format-Table`, `Out-String`.
- **Write / mutating commands** include anything that:
  - Uses mutating verbs (`Set-*`, `New-*`, `Remove-*`, `Add-*`, `Clear-*`, `Start-*`, `Stop-*`, `Restart-*`, `Enable-*`, `Disable-*`, `Reset-*`, `Restore-*`, `Install-*`, `Uninstall-*`, `Update-*`, `Rename-*`, `Move-*`, `Copy-*`, `Export-*`, `Import-*`, `Register-*`, `Unregister-*`, `Repair-*`, `Format-Disk`, `Format-Partition`, `Format-Volume`).
  - Redirects or writes output (`>`, `>>`, `Out-File`, `Tee-Object`, `Set-Content`, `Add-Content`).
  - Invokes executables, shells, downloads, dynamic code, or arbitrary .NET/COM/WMI methods (`Start-Process`, `Invoke-WebRequest`, `Invoke-RestMethod`, `Invoke-Command`, `Invoke-CimMethod`, `Invoke-WmiMethod`, `Add-Type`, `New-Object`, `powershell.exe`, `pwsh.exe`, `cmd.exe`, `netsh`, `dism`, `reg`, `sc`, `schtasks`, `pnputil`, `icacls`).
- **Static rules always override the LLM:** An LLM can never downgrade a statically flagged write command to read-only.

---

## 4. Prohibited Patterns (Always Blocked)

Never generate, recommend, or attempt to bypass static blocks for:
- `Format-Volume`, `Clear-Disk`, `diskpart`
- Recursive deletion against `C:\` (`Remove-Item -Recurse`, `rmdir /s /q`)
- Encoded/obfuscated commands (`-EncodedCommand`, `-enc`, `-e <base64>`)
- Dynamic arbitrary execution (`Invoke-Expression` / `iex`)
- Critical registry hive deletion (`reg delete HKLM\SYSTEM|SOFTWARE|SAM|SECURITY`)
- Boot configuration deletion/modification (`bcdedit /delete|/set`)
- Shadow copy deletion (`vssadmin delete shadows`)

---

## 5. Independent 2nd-Pass Verification & User Approval

1. **Never trust the generator LLM's claim** that a command is read-only.
2. Every command is inspected by an **independent 2nd verify agent** that receives **zero** `user_steering_notes` and **zero** generator reasoning.
3. **The 2nd verify agent must write a clear, plain-English description** of exactly what the command will do, list concrete side effects, flag any concerns/unverified aliases/rule violations, and assign `risk_level`.
4. **Fail-closed policy:** If the 2nd verify agent errors, times out, omits the plain-English description, reports `confidence != "high"`, or lists any concerns, the command is treated as `write` and **requires explicit user approval**.
5. **Approval modes:**
   - `read_auto_write_approval` *(default)*: Auto-run only double-verified read-only commands; require explicit user approval for every write or uncertain command.
   - `ask_every_command`: Require explicit user approval for every single read-only and write command.
6. Every evaluated command and decision is recorded in the SQLite `command_approval_log`.

---

## 6. External Attack Surface / Port-Opening Policy (Last Resort Only)

- **NEVER** open inbound ports, disable Windows Firewall (`netsh advfirewall set ... state off`, `Set-NetFirewallProfile -Enabled False`), add broad `Allow` firewall rules, configure `portproxy`, enable RDP (`fDenyTSConnections=0`), WinRM/PSRemoting, SMB shares, SSH/Telnet/RemoteRegistry, reverse tunnels (`ssh -R`, `ngrok`, `cloudflared`), ad-hoc listeners (`TcpListener`/`HttpListener`), add local admin accounts, or disable Defender unless it is proven to be the **only viable way** to fix the issue.
- If exposure is truly unavoidable:
  1. Restrict scope tightly (bind `127.0.0.1` instead of `0.0.0.0`, single port, specific remote IP if applicable, shortest possible lifetime).
  2. Explicitly document **`why_no_safer_alternative`** (verified by the independent 2nd verify agent).
  3. **Always provide exact paired `reclose_commands`** (e.g., `Remove-NetFirewallRule -DisplayName '...'`, `netsh interface portproxy delete ...`, `Set-NetFirewallProfile -Enabled True`, `Stop-Service sshd`) to close the port and restore defenses immediately after use.
  4. Commands that open external exposure **cannot** run without concrete `reclose_commands` and explicit user approval, even in `read_auto_write_approval` mode.

