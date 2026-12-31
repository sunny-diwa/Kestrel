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
    r"(?i)\b(rmdir|rd)\s+.*c:[/\\].*(/s|/q)\b",
    r"(?i)\b(rmdir|rd)\s+.*(/s|/q).*c:[/\\]",
    r"(?i)\b(remove-item|rm|ri)\b.*c:[/\\].*-recurse\b",
    r"(?i)\b(remove-item|rm|ri)\b.*-recurse.*c:[/\\]",
    r"(?i)\bclear-disk\b",
    r"(?i)(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{8,}",
    r"(?i)\b(invoke-expression|iex)\b",
    r#"(?i)\breg\s+delete\s+["']?hklm\\(system|software|sam|security)\b"#,
    r"(?i)\bbcdedit\b.*(/delete|/set)\b",
    r"(?i)\bvssadmin\s+delete\s+shadows\b",
];

/// Catastrophic Linux/POSIX command patterns that are always blocked unconditionally.
pub const LINUX_BANNED_PATTERNS: &[&str] = &[
    r"(?i)\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive\s+--force|--force\s+--recursive|-[a-z]*r[a-z]*\s+-[a-z]*f[a-z]*|-[a-z]*f[a-z]*\s+-[a-z]*r[a-z]*)\s+(--no-preserve-root\s+)?(/\*?|/(bin|boot|dev|etc|lib|lib64|proc|root|sbin|sys|usr|var)(/\*?)?)(\s|$|;|&|\|)",
    r"(?i)\bmkfs(\.[a-z0-9]+)?\b",
    r"(?i)\bdd\b.*\bof=/dev/(sd|nvme|vd|hd|xvd|mmcblk)",
    r"(?i)\bwipefs\b",
    r"(?i)\bshred\b.*\s+/dev/",
    r"(?i)\bchmod\b.*(-R|--recursive).*777\s+/(\s|$|;|&|\|)",
    r"(?i)\bchown\b.*(-R|--recursive).*\s+/(\s|$|;|&|\|)",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    r"(?i)\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z|da|a)?sh\b",
    r"(?i)\bbase64\b.*(-d|--decode).*\|.*\b(ba|z|da|a)?sh\b",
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
    r"(?m)(?:^|[;&|]\s*)&\s+",
];

/// Conservative Linux/POSIX write, privilege, package, service, network, or exec patterns.
pub const LINUX_WRITE_MUTATION_PATTERNS: &[&str] = &[
    r"(?i)\b(rm|mv|cp|mkdir|rmdir|touch|chmod|chown|chgrp|ln|dd|tee|truncate|install|unlink|chattr|setfacl|shred|rsync|scp|sftp|tar\s+.*-[a-z]*x|unzip|sed\s+-i|patch)\b",
    r"(?i)\b(apt|apt-get)\s+(install|remove|purge|autoremove|upgrade|dist-upgrade|full-upgrade|update|fix-broken)\b",
    r"(?i)\b(dnf|yum|zypper)\s+(install|remove|erase|update|upgrade|reinstall|downgrade)\b",
    r"(?i)\bpacman\s+(-[SRU]|--sync|--remove)\b",
    r"(?i)\bapk\s+(add|del|upgrade)\b",
    r"(?i)\b(snap|flatpak)\s+(install|remove|uninstall|update|refresh)\b",
    r"(?i)\bdpkg\s+(-[irP]|--install|--remove|--purge|--configure)\b",
    r"(?i)\brpm\s+(-[iUe]|--install|--upgrade|--erase)\b",
    r"(?i)\b(pip|pip3|npm|cargo)\s+(install|uninstall)\b",
    r"(?i)\bsystemctl\s+(start|stop|restart|reload|try-restart|enable|disable|mask|unmask|daemon-reload|edit|set-property|isolate|reboot|poweroff|halt|suspend|hibernate|kexec|reset-failed)\b",
    r"(?i)\bservice\s+[A-Za-z0-9_.@-]+\s+(start|stop|restart|reload|force-reload)\b",
    r"(?i)\b(sysctl\s+(-w|--write)|ip\s+(link|addr|address|route|neigh|rule)\s+(add|del|delete|set|change|replace|flush)|nmcli\s+.*\b(mod|modify|up|down|add|delete)\b)",
    r"(?i)\b(ufw|iptables|ip6tables|nft|firewall-cmd|modprobe|rmmod|insmod|mount|umount|swapon|swapoff|losetup|mkswap|useradd|usermod|userdel|groupadd|groupmod|groupdel|passwd|chpasswd|visudo|crontab|at|reboot|poweroff|halt|shutdown|kill|killall|pkill|sudo|su|pkexec|chroot|nsenter|wsl)\b",
    r"(?i)\b(bash|sh|dash|zsh|fish|python|python2|python3|perl|ruby|node)\b",
];

struct CompiledGuardrails {
    banned_patterns: Vec<&'static str>,
    set: RegexSet,
    regexes: Vec<Regex>,
    write_set: RegexSet,
    write_regexes: Vec<Regex>,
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
        CompiledGuardrails {
            banned_patterns,
            set,
            regexes,
            write_set,
            write_regexes,
        }
    })
}

/// Result of conservative static read-only vs. write/mutation analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticReadOnlyCheck {
    pub is_read_only: bool,
    #[serde(default)]
    pub write_reasons: Vec<String>,
}

/// Conservatively determine whether a PowerShell script is strictly read-only.
///
/// Any match against `BANNED_PATTERNS` or `WRITE_MUTATION_PATTERNS` marks the script
/// as NOT read-only (an LLM can never downgrade a static write match back to read-only).
pub fn classify_script_read_only(script: &str) -> StaticReadOnlyCheck {
    if script.trim().is_empty() {
        return StaticReadOnlyCheck {
            is_read_only: true,
            write_reasons: Vec::new(),
        };
    }

    let banned = check_script_guardrails(Some(script));
    if !banned.allowed {
        return StaticReadOnlyCheck {
            is_read_only: false,
            write_reasons: banned.violations,
        };
    }

    let guard = compiled();
    let matches = guard.write_set.matches(script);
    if !matches.matched_any() {
        return StaticReadOnlyCheck {
            is_read_only: true,
            write_reasons: Vec::new(),
        };
    }

    let mut write_reasons = Vec::new();
    for idx in matches.into_iter() {
        let snippet = guard.write_regexes[idx]
            .find(script)
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        write_reasons.push(format!("Detected write/exec indicator `{snippet}`"));
    }

    StaticReadOnlyCheck {
        is_read_only: false,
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

/// Scan a PowerShell script against `BANNED_PATTERNS` in a single DFA pass.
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

    let guard = compiled();
    let matches = guard.set.matches(text);
    if !matches.matched_any() {
        return GuardrailResult {
            allowed: true,
            violations: Vec::new(),
            matched_patterns: Vec::new(),
        };
    }

    let mut violations = Vec::new();
    let mut matched_patterns = Vec::new();
    for idx in matches.into_iter() {
        let pattern_str = guard.banned_patterns[idx];
        matched_patterns.push(pattern_str.to_string());
        let snippet = guard.regexes[idx]
            .find(text)
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        violations.push(format!(
            "Matched banned pattern `{pattern_str}` on `{snippet}`"
        ));
    }

    GuardrailResult {
        allowed: false,
        violations,
        matched_patterns,
    }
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
