//! Static single-pass regex guardrails blocking catastrophic Windows PowerShell & Linux bash commands.
//!
//! Uses `regex::RegexSet` so all patterns are scanned simultaneously in linear time O(n),
//! avoiding the per-pattern loop overhead of the Python implementation.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BANNED_PATTERNS: &[&str] = &[
    r"(?i)\bformat-volume\b",
    r"(?i)\bdiskpart\b",
    r"(?is)\b(rmdir|rd)\s+.*([a-z]:|\$env:systemdrive)[/\\].*(/s|/q)\b",
    r"(?is)\b(rmdir|rd)\s+.*(/s|/q).*([a-z]:|\$env:systemdrive)[/\\]",
    r"(?is)\b(del|erase)\s+.*(/s|/q).*([a-z]:|\$env:systemdrive)[/\\]",
    r"(?is)\b(remove-item|rm|ri)\b.*([a-z]:|\$env:systemdrive)[/\\].*-r(ec(urse)?)?\b",
    r"(?is)\b(remove-item|rm|ri)\b.*-r(ec(urse)?)?.*([a-z]:|\$env:systemdrive)[/\\]",
    r"(?i)\bclear-disk\b",
    r"(?i)(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{8,}",
    r"(?i)\b(invoke-expression|iex)\b",
    r"(?i)\[scriptblock\]::create\b",
    r#"(?i)\breg(\.exe)?\s+delete\s+["']?(hklm|hkey_local_machine):?\\(system|software|sam|security)\b"#,
    r"(?is)\bbcdedit(\.exe)?\b.*(/delete(value)?|/set)\b",
    r"(?i)\bvssadmin(\.exe)?\s+delete\s+shadows\b",
];

/// Catastrophic Linux/POSIX command patterns that are always blocked unconditionally.
pub const LINUX_BANNED_PATTERNS: &[&str] = &[
    r"(?i)\brm\s+(--no-preserve-root\s+)?(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive\s+--force|--force\s+--recursive|-[a-z]*r[a-z]*\s+-[a-z]*f[a-z]*|-[a-z]*f[a-z]*\s+-[a-z]*r[a-z]*)\s+(--\s+)?(--no-preserve-root\s+)?(/\*?|/(bin|boot|dev|etc|lib|lib64|proc|root|sbin|sys|usr|var)(/\*?)?)(\s|$|;|&|\|)",
    r"(?i)\bmkfs(\.[a-z0-9]+)?\b",
    r"(?is)\bdd\b.*\bof=['\x22]?/dev/(sd|nvme|vd|hd|xvd|mmcblk|mapper/|disk/|loop)",
    r"(?i)\bwipefs\b",
    r"(?is)\bshred\b.*\s+/dev/",
    r"(?is)\bchmod\b.*(-R|--recursive).*777\s+/\*?(\s|$|;|&|\|)",
    r"(?is)\bchown\b.*(-R|--recursive).*\s+/\*?(\s|$|;|&|\|)",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    r"(?is)\b(curl|wget)\b.*\|\s*(sudo\s+)?(busybox\s+)?(ba|z|da|a|k)?(sh|fish)\b",
    r"(?is)\b(curl|wget)\b.*\|\s*(sudo\s+)?(python[23]?(\.\d+)?|perl|ruby|node)\b",
    r"(?is)\bbase64\b.*(-d|--decode).*\|.*\b(busybox\s+)?(ba|z|da|a|k)?(sh|fish)\b",
    r"(?i)\beval\b",
];

pub const WRITE_MUTATION_PATTERNS: &[&str] = &[
    r"(?i)\b(set|new|remove|add|clear|stop|start|restart|suspend|resume|enable|disable|reset|restore|install|uninstall|update|rename|move|copy|export|import|register|unregister|revoke|grant|block|unblock|repair|mount|dismount|initialize|optimize|compress|expand)-[a-z][a-z0-9]*\b",
    r"(?i)\bformat-(volume|disk|partition|vhd)\b",
    r"(?i)\b(out-file|tee-object|write-eventlog|write-volumeCache|send-mailmessage|start-process|start-job|invoke-webrequest|invoke-restmethod|invoke-wmimethod|invoke-cimmethod|invoke-command|invoke-expression|enter-pssession|add-type|new-object|start-transcript)\b",
    r"(?i)\b(iex|iwr|irm|curl|wget|del|erase|rmdir|rd|mkdir|md|xcopy|robocopy|mv|cp|rm|ri|ni|si|sp|rp|ac|clc|clv|mi|rni|ii|saps|spps|sasv|spsv|sal|epcsv|ipcsv|icm|sajb)\b",
    r"(?i)\breg(\.exe)?\s+(add|delete|import|copy|restore|load|unload|save)\b",
    r"(?i)\bsc(\.exe)?\s+(config|start|stop|delete|create|failure|sdset|pause|continue)\b",
    r"(?i)\bschtasks(\.exe)?\s+/(create|delete|change|run|end)\b",
    r"(?i)\bpnputil(\.exe)?\s+/(add-driver|delete-driver|enable-device|disable-device|restart-device|install)\b",
    r"(?i)\b(netsh|dism|bcdedit|icacls|takeown|cacls|attrib|bitsadmin|certutil|mshta|rundll32|regsvr32|shutdown|taskkill|wevtutil|msiexec|winget|choco|bcdboot|diskshadow|mountvol|powercfg|gpupdate|runas|wusa)(\.exe)?\b",
    r"(?i)\bsfc(\.exe)?\s+/scannow\b",
    r"(?i)\bwmic(\.exe)?\b.*\bcall\b",
    r"(?i)\b(powershell|pwsh|cmd)(\.exe)?\b",
    r"(?i)(?:>>?|[12*]>>?)\s*[^\s>=]",
    r"(?i)\[(?:system\.)?io\.(file|directory|path)\]::(write|append|delete|create|move|copy)",
    r"(?i)\[(?:microsoft\.win32\.registry|environment|scriptblock|activator|system\.convert)\]::(setvalue|setenvironmentvariable|create|createinstance|frombase64string)",
    r"(?i)\.(delete|create|setvalue|put|invoke|kill|terminate|start|stop)\s*\(",
    r"(?m)(?:^|[;&|]\s*)&\s*\S",
];

/// Conservative Linux/POSIX write, privilege, package, service, network, or exec patterns.
pub const LINUX_WRITE_MUTATION_PATTERNS: &[&str] = &[
    r"(?i)\b(rm|mv|cp|mkdir|rmdir|touch|chmod|chown|chgrp|ln|dd|tee|truncate|install|unlink|chattr|setfacl|shred|rsync|scp|sftp|tar\s+.*(-[a-z]*x|--extract|[a-z]*x[a-z]*f)|unzip|sed\s+(-[a-z]*i|--in-place)|perl\s+-[a-z]*i|patch|xargs)\b",
    r"(?i)\bfind\b.*\s-(delete|exec|execdir|ok)\b",
    r"(?i)\b(apt|apt-get)\s+(?:-[a-zA-Z0-9-]+\s+)*(install|remove|purge|autoremove|upgrade|dist-upgrade|full-upgrade|update|fix-broken)\b",
    r"(?i)\b(dnf|yum|zypper)\s+(?:-[a-zA-Z0-9-]+\s+)*(install|remove|erase|update|upgrade|reinstall|downgrade)\b",
    r"(?i)\bpacman\s+(-[SRU]|--sync|--remove)\b",
    r"(?i)\bapk\s+(add|del|upgrade)\b",
    r"(?i)\b(snap|flatpak)\s+(install|remove|uninstall|update|refresh)\b",
    r"(?i)\bdpkg\s+(-[irP]|--install|--remove|--purge|--configure)\b",
    r"(?i)\brpm\s+(-[iUe]|--install|--upgrade|--erase)\b",
    r"(?i)\b(pip|pip3|npm|cargo)\s+(install|uninstall)\b",
    r"(?i)\bsystemctl\s+(?:-[a-zA-Z0-9-]+\s+)*(start|stop|restart|reload|try-restart|enable|disable|mask|unmask|daemon-reload|edit|set-property|isolate|reboot|poweroff|halt|suspend|hibernate|kexec|reset-failed)\b",
    r"(?i)\bservice\s+[A-Za-z0-9_.@-]+\s+(start|stop|restart|reload|force-reload)\b",
    r"(?i)\b(sysctl\s+(-w|--write)|ip\s+(link|addr|address|route|neigh|rule)\s+(add|del|delete|set|change|replace|flush)|nmcli\s+.*\b(mod|modify|up|down|add|delete)\b)",
    r"(?i)\b(ufw|iptables|ip6tables|nft|firewall-cmd|modprobe|rmmod|insmod|mount|umount|swapon|swapoff|losetup|mkswap|useradd|usermod|userdel|groupadd|groupmod|groupdel|passwd|chpasswd|visudo|crontab|reboot|poweroff|halt|shutdown|kill|killall|pkill|sudo|su|pkexec|chroot|nsenter|wsl)\b",
    r"(?i)\bat\s+(?:-[a-z]|now|\d|teatime|noon|midnight|tomorrow)\b",
    r"(?i)\b(bash|sh|dash|zsh|ksh|fish|python|python2|python3|perl|ruby|node)\b",
];

/// External-exposure / port-opening / firewall-weakening / defense-disabling patterns.
/// Any match is escalated to critical `exposure` risk: allowed ONLY as last resort with
/// verified justification AND mandatory paired re-close / re-harden commands.
pub const EXTERNAL_EXPOSURE_PATTERNS: &[&str] = &[
    // Windows firewall disabling, inbound allow rules, port forwarding, URL ACLs, listeners
    r"(?i)\bnetsh(\.exe)?\s+advfirewall\s+set\s+\S+\s+state\s+off\b",
    r"(?i)\bnetsh(\.exe)?\s+advfirewall\s+firewall\s+add\s+rule\b.*\bdir\s*=\s*in\b",
    r"(?i)\bset-netfirewallprofile\b.*(-enabled\s+(\$?false|0)|-defaultinboundaction\s+allow)",
    r"(?i)\bnew-netfirewallrule\b.*-direction\s+inbound.*-action\s+allow",
    r"(?i)\bnew-netfirewallrule\b.*-action\s+allow.*-direction\s+inbound",
    r"(?i)\bnetsh(\.exe)?\s+interface\s+portproxy\s+add\b",
    r"(?i)\bnetsh(\.exe)?\s+http\s+add\s+urlacl\b",
    r"(?i)\b(system\.net\.sockets\.tcplistener|system\.net\.httplistener|httplistener|tcplistener)\b",
    // Windows remote access, SMB, accounts, Defender, execution policy
    r"(?i)\b(enable-psremoting|winrm(\.cmd)?\s+quickconfig|set-item\s+wsman:)\b",
    r"(?i)\bfdenytsconnections\b.*\b0\b",
    r"(?i)\b(new-smbshare|net(\.exe)?\s+share\b|set-smbserverconfiguration\b.*-enablesmb1protocol\s+\$?true)",
    r"(?i)\b(start-service|set-service)\b.*\b(sshd|termservice|remoteregistry|tlntsvr)\b",
    r"(?i)\b(net(\.exe)?\s+user\b.*/add|net(\.exe)?\s+localgroup\b.*administrators.*/add|new-localuser|add-localgroupmember\b.*administrators)\b",
    r"(?i)\b(set-mppreference\b.*-disablerealtimemonitoring\s+\$?true|add-mppreference\b.*-exclusion(path|process|extension))\b",
    r"(?i)\bset-executionpolicy\b.*\b(unrestricted|bypass)\b",
    // Linux firewall disabling, inbound allow rules, NAT/DNAT, remote access services
    r"(?i)\bufw\s+(?:--force\s+)?(disable|default\s+allow|allow)\b",
    r"(?i)\biptables\b.*(-P\s+INPUT\s+ACCEPT|-F\b|--flush\b|-j\s+ACCEPT|-j\s+DNAT|-j\s+REDIRECT)",
    r"(?i)\bip6tables\b.*(-P\s+INPUT\s+ACCEPT|-F\b|--flush\b|-j\s+ACCEPT|-j\s+DNAT|-j\s+REDIRECT)",
    r"(?i)\bnft\b.*(flush\s+ruleset|policy\s+accept|\baccept\b)",
    r"(?i)\bfirewall-cmd\b.*(--add-port|--add-service|--add-forward-port|--set-default-zone=trusted|--add-masquerade)",
    r"(?i)\bsystemctl\s+(?:-[a-zA-Z0-9-]+\s+)*(stop|disable|mask)\s+(?:--now\s+)?(ufw|firewalld|nftables|apparmor)\b",
    r"(?i)\bsystemctl\s+(?:-[a-zA-Z0-9-]+\s+)*(start|enable|restart)\s+(?:--now\s+)?(ssh|sshd|xrdp|smbd|nmbd|nfs-server|nfs-kernel-server|vsftpd|telnet|telnetd|vncserver|x11vnc)\b",
    r"(?i)\b(permitrootlogin\s+yes|passwordauthentication\s+yes|gatewayports\s+yes|allowtcpforwarding\s+yes)\b",
    // Ad-hoc listeners, tunnels, Docker/Podman host/privileged/publish, MAC disabling, forwarding, SSH auth
    r"(?i)\b(python[23]?(\.\d+)?\s+(?:-[a-zA-Z]+\s+)*-m\s+http\.server|php\s+-S\s+0\.0\.0\.0|busybox\s+httpd|(?:nc|ncat|netcat)\b.*\s(-[a-z]*l|--listen)|socat\b.*tcp-?listen)\b",
    r"(?i)\b(ssh\b.*\s-[a-zA-Z]*[RLD]|ngrok\b|cloudflared\b|tailscale\s+funnel|frpc\b|chisel\b)",
    r"(?is)\b(docker|podman)\s+run\b.*(--network\s+host|--net=host|--privileged|(-p|--publish)\s+\S*:?\d+:\d+)",
    r"(?i)\b(setenforce\s+0|aa-disable|sysctl\s+(-w\s+)?net\.ipv4\.(ip_forward|conf\.[^=]+\.route_localnet)\s*=\s*1|/proc/sys/net/ipv4/ip_forward)\b",
    r"(?i)(authorized_keys|/etc/hosts\.allow|\bNOPASSWD\b)",
];

struct CompiledGuardrails {
    banned_patterns: Vec<&'static str>,
    set: RegexSet,
    regexes: Vec<Regex>,
    write_set: RegexSet,
    write_regexes: Vec<Regex>,
    exposure_set: RegexSet,
    exposure_regexes: Vec<Regex>,
    backtick_obf_re: Regex,
}

fn compiled() -> &'static CompiledGuardrails {
    static INSTANCE: OnceLock<CompiledGuardrails> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let mut banned_patterns = Vec::with_capacity(BANNED_PATTERNS.len() + LINUX_BANNED_PATTERNS.len());
        banned_patterns.extend_from_slice(BANNED_PATTERNS);
        banned_patterns.extend_from_slice(LINUX_BANNED_PATTERNS);
        let set = RegexSet::new(&banned_patterns).expect("valid banned regex set");
        let regexes = banned_patterns
            .iter()
            .map(|p| Regex::new(p).expect("valid banned regex"))
            .collect();

        let mut all_write = Vec::with_capacity(WRITE_MUTATION_PATTERNS.len() + LINUX_WRITE_MUTATION_PATTERNS.len());
        all_write.extend_from_slice(WRITE_MUTATION_PATTERNS);
        all_write.extend_from_slice(LINUX_WRITE_MUTATION_PATTERNS);
        let write_set = RegexSet::new(&all_write).expect("valid write regex set");
        let write_regexes = all_write
            .iter()
            .map(|p| Regex::new(p).expect("valid write regex"))
            .collect();

        let exposure_set =
            RegexSet::new(EXTERNAL_EXPOSURE_PATTERNS).expect("valid exposure regex set");
        let exposure_regexes = EXTERNAL_EXPOSURE_PATTERNS
            .iter()
            .map(|p| Regex::new(p).expect("valid exposure regex"))
            .collect();

        let backtick_obf_re =
            Regex::new(r"[A-Za-z0-9_/-]`[A-Za-z0-9_/-]").expect("valid backtick obfuscation regex");

        CompiledGuardrails {
            banned_patterns,
            set,
            regexes,
            write_set,
            write_regexes,
            exposure_set,
            exposure_regexes,
            backtick_obf_re,
        }
    })
}

/// Remove PowerShell backtick escapes inserted between word characters (e.g. ``I`nvoke-E`xpression``)
/// so static regexes cannot be bypassed via backtick obfuscation.
pub fn normalize_for_guardrail_scan(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    let chars: Vec<char> = script.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`'
            && i > 0
            && i + 1 < chars.len()
            && !chars[i - 1].is_whitespace()
            && !chars[i + 1].is_whitespace()
        {
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Result of checking whether a command opens ports, weakens firewalls, or exposes the host.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExternalExposureCheck {
    pub opens_external_surface: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
}

fn classify_exposure_with(script: &str, normalized: &str) -> ExternalExposureCheck {
    let guard = compiled();
    let matches = guard.exposure_set.matches(normalized);
    let raw_matches = guard.exposure_set.matches(script);
    let mut reasons = Vec::new();
    for idx in 0..EXTERNAL_EXPOSURE_PATTERNS.len() {
        if matches.matched(idx) || raw_matches.matched(idx) {
            let snippet = guard.exposure_regexes[idx]
                .find(normalized)
                .or_else(|| guard.exposure_regexes[idx].find(script))
                .map(|m| m.as_str().trim())
                .unwrap_or("");
            reasons.push(format!("External exposure indicator `{snippet}`"));
        }
    }
    ExternalExposureCheck {
        opens_external_surface: !reasons.is_empty(),
        reasons,
    }
}

/// Detect commands that open network ports, disable firewalls/defenses, or enable remote access.
pub fn classify_external_exposure(script: &str) -> ExternalExposureCheck {
    if script.trim().is_empty() {
        return ExternalExposureCheck::default();
    }
    let normalized = normalize_for_guardrail_scan(script);
    classify_exposure_with(script, &normalized)
}

/// Result of conservative static read-only vs. write/mutation analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticReadOnlyCheck {
    pub is_read_only: bool,
    #[serde(default)]
    pub write_reasons: Vec<String>,
}

/// Conservatively determine whether a PowerShell or Linux bash script is strictly read-only.
///
/// Any match against `BANNED_PATTERNS`, `LINUX_BANNED_PATTERNS`, `EXTERNAL_EXPOSURE_PATTERNS`,
/// `WRITE_MUTATION_PATTERNS`, `LINUX_WRITE_MUTATION_PATTERNS`, or inline backtick obfuscation
/// marks the script as NOT read-only (an LLM can never downgrade a static match back to read-only).
pub fn classify_script_read_only(script: &str) -> StaticReadOnlyCheck {
    if script.trim().is_empty() {
        return StaticReadOnlyCheck {
            is_read_only: false,
            write_reasons: vec!["Empty script treated conservatively as non-read-only".to_string()],
        };
    }

    let normalized = normalize_for_guardrail_scan(script);
    let banned = check_guardrails_with(script, &normalized);
    if !banned.allowed {
        return StaticReadOnlyCheck {
            is_read_only: false,
            write_reasons: banned.violations,
        };
    }

    let guard = compiled();
    let mut write_reasons = Vec::new();

    if guard.backtick_obf_re.is_match(script) {
        write_reasons.push("Detected inline backtick obfuscation pattern".to_string());
    }

    let exposure = classify_exposure_with(script, &normalized);
    if exposure.opens_external_surface {
        write_reasons.extend(exposure.reasons);
    }

    let matches = guard.write_set.matches(&normalized);
    if matches.matched_any() {
        for idx in matches.into_iter() {
            let snippet = guard.write_regexes[idx]
                .find(&normalized)
                .map(|m| m.as_str().trim())
                .unwrap_or("");
            write_reasons.push(format!("Detected write/exec indicator `{snippet}`"));
        }
    }

    StaticReadOnlyCheck {
        is_read_only: write_reasons.is_empty(),
        write_reasons,
    }
}

/// Returned when a PowerShell script violates static safety guardrails.
#[derive(Debug, Clone, Error)]
#[error("Script blocked by static guardrails ({} violation(s)): {}", violations.len(), violations.join("; "))]
pub struct GuardrailViolationError {
    pub violations: Vec<String>,
}

/// Outcome of scanning a PowerShell script against static guardrails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailResult {
    pub allowed: bool,
    #[serde(default)]
    pub violations: Vec<String>,
    #[serde(default)]
    pub matched_patterns: Vec<String>,
}

fn check_guardrails_with(text: &str, normalized: &str) -> GuardrailResult {
    let guard = compiled();
    let norm_matches = guard.set.matches(normalized);
    let raw_matches = guard.set.matches(text);
    if !norm_matches.matched_any() && !raw_matches.matched_any() {
        return GuardrailResult {
            allowed: true,
            violations: Vec::new(),
            matched_patterns: Vec::new(),
        };
    }

    let mut violations = Vec::new();
    let mut matched_patterns = Vec::new();
    for idx in 0..guard.banned_patterns.len() {
        if norm_matches.matched(idx) || raw_matches.matched(idx) {
            let pattern_str = guard.banned_patterns[idx];
            matched_patterns.push(pattern_str.to_string());
            let snippet = guard.regexes[idx]
                .find(normalized)
                .or_else(|| guard.regexes[idx].find(text))
                .map(|m| m.as_str().trim())
                .unwrap_or("");
            violations.push(format!(
                "Matched banned pattern `{pattern_str}` on `{snippet}`"
            ));
        }
    }

    GuardrailResult {
        allowed: false,
        violations,
        matched_patterns,
    }
}

/// Scan a PowerShell or Linux bash script against banned patterns in raw and normalized forms.
pub fn check_script_guardrails(script: Option<&str>) -> GuardrailResult {
    let text = match script {
        Some(s) if !s.trim().is_empty() => s,
        _ => {
            return GuardrailResult {
                allowed: true,
                violations: Vec::new(),
                matched_patterns: Vec::new(),
            };
        }
    };

    let normalized = normalize_for_guardrail_scan(text);
    check_guardrails_with(text, &normalized)
}

/// Return a list of guardrail violation descriptions (empty if safe).
pub fn scan_script(script: Option<&str>) -> Vec<String> {
    check_script_guardrails(script).violations
}

/// Return `true` if the script passes all static regex guardrails.
pub fn is_script_allowed(script: Option<&str>) -> bool {
    check_script_guardrails(script).allowed
}

/// Return `Err(GuardrailViolationError)` if the script matches any banned pattern.
pub fn assert_script_safe(script: Option<&str>) -> Result<(), GuardrailViolationError> {
    let result = check_script_guardrails(script);
    if result.allowed {
        Ok(())
    } else {
        Err(GuardrailViolationError {
            violations: result.violations,
        })
    }
}
