# FixAI Linux Bash Command Rules & Safety Constraints

These rules govern every command generated, inspected, or executed by FixAI on Linux.
FixAI executes commands through **non-interactive bash (`bash --noprofile --norc -euo pipefail -c`)**.

---

## 1. Command Discovery (Prefer `command -v` / `type`)

- **Always prefer `command -v` (or `type -a` / `compgen -c`) to discover and confirm exact available commands on the target Linux host** before relying on optional tools, distro-specific utilities, or package managers.
  - Examples:
    - `command -v systemctl nmcli journalctl ip ss lsblk lspci`
    - `type -a python3` (inspection only)
    - `compgen -c | grep -i audio | sort -u`
    - `systemctl --help` or `man -f <exact-command>`
- **Do NOT guess command names, distro package managers (`apt` vs `dnf` vs `pacman` vs `apk`), or flags.** Verify availability first with read-only checks.
- **Do NOT rely on interactive shell aliases or obfuscated wrappers.** Use clear canonical executable names or verified paths.
- Prefer read-only native tools (`/proc`, `/sys`, `systemctl status`, `journalctl --no-pager`, `ip addr show`, `ss -tulnp`, `lsblk -f`, `df -h`, `free -h`, `uname -a`, `lspci -nnk`, `dmesg`).

---

## 2. Investigation First (Conservative Decision-Making)

1. **Gather read-only evidence before proposing any change.** Inspect `systemctl status`, `journalctl`, network interfaces, storage mounts, kernel messages, and `/etc/os-release` first.
2. **Never speculate when a read-only command can prove or disprove a hypothesis.**
3. **Prefer the smallest, safest, reversible fix.** Avoid broad resets, recursive permission changes, kernel/boot edits, or package purges unless strictly justified by evidence.
4. **Never combine unrelated changes** into a single script; split remediation into clear, idempotent functions (`phase_1() { ... }`, `phase_2() { ... }`) using `set -euo pipefail` (exit `1-98` only for pre-mutation checks, exit `99` on fatal error, exit `100` if a controlled reboot is required).
5. **Always capture a pre-repair backup / rollback plan** before any state-modifying command runs.

---

## 3. Strict Read-Only vs. Write Classification

- **Read-only commands** inspect state ONLY (no file writes, no `/etc` or unit edits, no package installs/removals, no service restarts, no network/firewall changes, no privilege escalation, no downloads).
  - Examples: `command -v`, `cat /proc/...`, `uname -a`, `uptime`, `free -h`, `df -h`, `lsblk -f`, `ip addr show`, `ip route show`, `ss -tulnp`, `systemctl status`, `systemctl is-active`, `journalctl -n 50 --no-pager`, `lspci -nnk`, `lsusb`, `lsmod`, `ps aux`.
- **Write / mutating commands** include anything that:
  - Writes or modifies files (`rm`, `mv`, `cp`, `mkdir`, `rmdir`, `touch`, `chmod`, `chown`, `chgrp`, `ln`, `dd`, `tee`, `truncate`, `sed -i`, `>`, `>>`).
  - Installs/removes/upgrades packages (`apt`/`apt-get`, `dnf`, `yum`, `zypper`, `pacman`, `apk`, `dpkg`, `rpm`, `snap`, `flatpak`, `pip`, `npm`, `cargo`).
  - Mutates services, kernel params, network, firewall, mounts, users, cron, or power state (`systemctl start|stop|restart|reload|enable|disable|mask|reboot`, `service <x> restart`, `sysctl -w`, `ip link/addr/route add|del|set`, `nmcli ... mod|up|down`, `ufw`, `iptables`, `nft`, `firewall-cmd`, `modprobe`, `mount`, `umount`, `useradd`, `usermod`, `passwd`, `crontab`).
  - Elevates privileges, downloads, or spawns nested interpreters (`sudo`, `su`, `pkexec`, `curl`, `wget`, `bash`, `sh`, `python3`, `perl`, `ruby`, `node`).
- **Static rules always override the LLM:** An LLM can never downgrade a statically flagged write command to read-only.

---

## 4. Prohibited Patterns (Always Blocked)

Never generate, recommend, or attempt to bypass static blocks for:
- Recursive forced deletion against `/`, `/*`, or top-level system directories (`/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/sbin`, `/sys`, `/usr`, `/var`)
- Filesystem formatting or raw device wiping (`mkfs.*`, `dd ... of=/dev/sd*|nvme*|vd*|hd*|mmcblk*`, `wipefs`, `shred /dev/*`)
- Recursive `chmod 777 /` or `chown ... /`
- Fork bombs (`:(){ :|:& };:`)
- Remote code execution pipes (`curl|wget ... | sh|bash`, `base64 -d | sh|bash`)
- Dynamic `eval`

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

- **NEVER** open inbound ports, disable firewalls (`ufw disable`, `iptables -F`, `iptables -P INPUT ACCEPT`, `nft flush ruleset`, `firewall-cmd --set-default-zone=trusted`, stopping `ufw`/`firewalld`/`nftables`), enable remote access services (`ssh`/`sshd`, `xrdp`, `smbd`, `nfs-server`, `vsftpd`, `telnetd`, `vncserver`), weaken `sshd_config` (`PermitRootLogin yes`, `PasswordAuthentication yes`, `GatewayPorts yes`), launch ad-hoc listeners (`python3 -m http.server`, `php -S 0.0.0.0`, `nc -l`, `socat TCP-LISTEN`), start tunnels (`ssh -R`, `ngrok`, `cloudflared`, `tailscale funnel`), run `docker run --network host|--privileged|-p 0.0.0.0:...`, enable `ip_forward`/`route_localnet`, or disable SELinux/AppArmor (`setenforce 0`, `aa-disable`) unless it is proven to be the **only viable way** to fix the issue.
- If exposure is truly unavoidable:
  1. Restrict scope tightly (bind `127.0.0.1`, single port, minimal interface/IP scope, shortest duration).
  2. Explicitly document **`why_no_safer_alternative`** (verified by the independent 2nd verify agent).
  3. **Always provide exact paired `reclose_commands`** (e.g., `ufw delete allow ...`, `iptables -D ...`, `systemctl stop sshd`, `setenforce 1`) to close the port and re-harden immediately after use.
  4. Commands that open external exposure **cannot** run without concrete `reclose_commands` and explicit user approval, even in `read_auto_write_approval` mode.

