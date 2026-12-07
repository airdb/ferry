use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Sqli,
    Xss,
    PathTraversal,
    Rce,
    Scanner,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub category: RuleCategory,
    pub score: u32,
    pub checkpoint: String,
    pub message: String,
}

pub struct WafRule {
    pub id: &'static str,
    pub category: RuleCategory,
    pub score: u32,
    pub message: &'static str,
    pub regex: Regex,
}

/// Built-in OWASP CRS v4 semantic ruleset (compiled once at snapshot load; linear-time zero-ReDoS).
pub fn default_crs_rules() -> Vec<WafRule> {
    let raw: &[(&'static str, RuleCategory, u32, &'static str, &'static str)] = &[
        // 942xxx — SQL Injection
        (
            "942100",
            RuleCategory::Sqli,
            5,
            "SQLi: UNION SELECT statement detected",
            r"(?i)\bunion\b[\s/+*]+(all[\s/+*]+)?\bselect\b",
        ),
        (
            "942110",
            RuleCategory::Sqli,
            5,
            "SQLi: tautology / boolean injection detected",
            r"(?i)('|\x22|%27)\s*(or|and)\s*('?\d+'?\s*=\s*'?\d+'?|true)",
        ),
        (
            "942120",
            RuleCategory::Sqli,
            5,
            "SQLi: time-based blind function (sleep/benchmark/waitfor)",
            r"(?i)\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay\b",
        ),
        (
            "942130",
            RuleCategory::Sqli,
            4,
            "SQLi: metadata schema or stacked query",
            r"(?i)\binformation_schema\b|;\s*(drop|delete|truncate|alter|insert)\s+(table|from|into)\b",
        ),
        // 941xxx — Cross-Site Scripting (XSS)
        (
            "941100",
            RuleCategory::Xss,
            5,
            "XSS: <script> or <iframe> tag injection",
            r"(?i)<\s*(script|iframe|object|embed|svg)\b",
        ),
        (
            "941110",
            RuleCategory::Xss,
            5,
            "XSS: javascript: URI or inline event handler",
            r"(?i)\bjavascript\s*:|\bon(error|load|click|mouseover|focus)\s*=",
        ),
        (
            "941120",
            RuleCategory::Xss,
            4,
            "XSS: DOM sink (document.cookie / alert / eval)",
            r"(?i)\b(document\.cookie|window\.location|eval\s*\(|alert\s*\()",
        ),
        // 930xxx — Path Traversal / LFI
        (
            "930100",
            RuleCategory::PathTraversal,
            5,
            "LFI: directory traversal sequence",
            r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e)",
        ),
        (
            "930110",
            RuleCategory::PathTraversal,
            5,
            "LFI: sensitive OS file access attempt",
            r"(?i)(/etc/passwd|/etc/shadow|/proc/self/environ|win\.ini|boot\.ini)",
        ),
        // 932xxx — Remote Code / Command Injection
        (
            "932100",
            RuleCategory::Rce,
            5,
            "RCE: shell command chaining / execution",
            r"(?i)(;|\|\||&&|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl)\b",
        ),
        (
            "932110",
            RuleCategory::Rce,
            5,
            "RCE: subshell / interpreter binary path",
            r"(?i)(/bin/(ba)?sh|cmd\.exe|powershell\.exe|\$\(\s*(cat|id|curl|wget|sh)\b)",
        ),
        // 913xxx — Known Scanners & Sensitive File Probes
        (
            "913100",
            RuleCategory::Scanner,
            5,
            "Scanner: automated vulnerability scanner User-Agent",
            r"(?i)\b(sqlmap|nikto|acunetix|nessus|masscan|zgrab|wpscan|dirbuster|gobuster|nuclei)\b",
        ),
        (
            "913110",
            RuleCategory::Scanner,
            5,
            "Probe: sensitive config or VCS file access",
            r"(?i)(^|/)\.env(\.|$)|(^|/)\.git/(config|head)|(^|/)wp-config\.php|phpinfo\.php",
        ),
    ];

    raw.iter()
        .map(|(id, category, score, message, pat)| WafRule {
            id,
            category: *category,
            score: *score,
            message,
            regex: Regex::new(pat).expect("builtin CRS rule regex must compile"),
        })
        .collect()
}
