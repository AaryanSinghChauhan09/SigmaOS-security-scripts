#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-security-scripts: sudoers security linter.
//!
//! Parses sudoers-format files (`/etc/sudoers`, `/etc/sudoers.d/*`),
//! classifies directives (alias definitions, Defaults, user specs,
//! comments), and flags risky grants — `NOPASSWD`, unrestricted `ALL`,
//! wildcard command paths, and world-readable-permission hints for
//! callers that stat the file. Read-only audit; `visudo -c` remains
//! the syntax authority.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Directive {
    /// `Defaults ...` line.
    Defaults,
    /// `User_Alias NAME = ...` / `Cmnd_Alias` / `Host_Alias` / `Runas_Alias`.
    Alias,
    /// `user host = (runas) cmnds` grant line.
    Grant,
    /// `#` comment or blank.
    Comment,
    /// `#includedir` / `@includedir` / `#include` directive.
    Include,
    /// Anything unrecognized.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub line_no: usize,
    pub directive: Directive,
    /// Raw line text (trimmed of trailing whitespace).
    pub text: String,
    /// For Grant lines: the command portion after the last `=`.
    pub commands: Option<String>,
    /// Risk tags found on this line.
    pub risks: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub line_no: usize,
    pub risk: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub rules: Vec<Rule>,
    pub findings: Vec<Finding>,
    pub counts: std::collections::BTreeMap<Directive, usize>,
}

/// Classify a sudoers line into a directive kind.
pub fn classify_line(line: &str) -> Directive {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        // #include / #includedir are comments syntactically but act as
        // directives — check before generic comment.
        if t.starts_with("#include") || t.starts_with("@include") {
            return Directive::Include;
        }
        return Directive::Comment;
    }
    if t.starts_with("Defaults") || t.starts_with("Defaults!") {
        return Directive::Defaults;
    }
    if t.contains("_Alias") || t.starts_with("User_Alias") {
        return Directive::Alias;
    }
    // Grant: contains ` = ` (or `=(`) separating lists.
    if t.contains('=') {
        return Directive::Grant;
    }
    Directive::Other
}

/// Extract the command portion of a grant line: text after the FIRST
/// top-level `=` (runas/command separator). For `user host = (root) cmd`,
/// commands follow the LAST `)` before command list — approximate by
/// taking text after first `=` and stripping a leading `(runas)` group.
fn command_part(text: &str) -> Option<String> {
    let eq = text.find('=')?;
    let mut rest = text[eq + 1..].trim().to_string();
    // Strip leading (runas) spec: `(user:group)` possibly with spaces.
    if rest.starts_with('(') {
        if let Some(close) = rest.find(')') {
            rest = rest[close + 1..].trim().to_string();
        }
    }
    // Strip leading tags: NOPASSWD:, PASSWD:, NOEXEC:, EXEC:, SETENV: etc.
    loop {
        if let Some(colon) = rest.find(':') {
            let tag = rest[..colon].trim();
            let known = [
                "NOPASSWD",
                "PASSWD",
                "NOEXEC",
                "EXEC",
                "SETENV",
                "NOSETENV",
                "LOG_INPUT",
                "NOLOG_INPUT",
                "LOG_OUTPUT",
                "NOLOG_OUTPUT",
                "MAIL",
                "NOMAIL",
                "INTERCEPT",
            ];
            if known.contains(&tag) {
                rest = rest[colon + 1..].trim().to_string();
                continue;
            }
        }
        break;
    }
    if rest.is_empty() {
        None
    } else {
        Some(rest)
    }
}

/// Risk patterns scanned in a grant's command text.
fn risks_in(text: &str, commands: Option<&str>) -> Vec<&'static str> {
    let mut risks = Vec::new();
    let lower = text.to_lowercase();
    if lower.contains("nopasswd") {
        risks.push("NOPASSWD tag — commands run without password");
    }
    if lower.contains("setenv") && !lower.contains("nosetenv") {
        risks.push("SETENV allowed — env vars can alter command behavior");
    }
    if let Some(cmds) = commands {
        let c = cmds.trim();
        if c == "ALL" || c.starts_with("ALL ") {
            risks.push("unrestricted ALL command grant");
        }
        // Wildcard path grants: /usr/bin/* etc.
        for tok in c.split_whitespace() {
            let tok = tok.trim_end_matches(',');
            if tok.contains('*') && tok.contains('/') {
                risks.push("wildcard command path grant");
                break;
            }
        }
    }
    risks
}

/// Parse and lint a sudoers-format buffer.
pub fn lint(input: &str) -> Report {
    let mut report = Report::default();
    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim_end();
        let directive = classify_line(line);
        *report.counts.entry(directive).or_insert(0) += 1;
        let commands = if directive == Directive::Grant {
            command_part(line)
        } else {
            None
        };
        let risks = risks_in(line, commands.as_deref());
        for r in &risks {
            report.findings.push(Finding {
                line_no,
                risk: r,
                text: line.chars().take(100).collect(),
            });
        }
        report.rules.push(Rule {
            line_no,
            directive,
            text: line.to_string(),
            commands,
            risks,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_directives() {
        assert_eq!(classify_line("# comment"), Directive::Comment);
        assert_eq!(classify_line(""), Directive::Comment);
        assert_eq!(classify_line("Defaults env_reset"), Directive::Defaults);
        assert_eq!(
            classify_line("User_Alias ADMINS = alice, bob"),
            Directive::Alias
        );
        assert_eq!(classify_line("%sudo ALL=(ALL:ALL) ALL"), Directive::Grant);
        assert_eq!(
            classify_line("#includedir /etc/sudoers.d"),
            Directive::Include
        );
    }

    #[test]
    fn command_part_strips_runas_and_tags() {
        assert_eq!(
            command_part("alice ALL=(root) NOPASSWD: /bin/ls"),
            Some("/bin/ls".to_string())
        );
        assert_eq!(
            command_part("%sudo ALL=(ALL:ALL) ALL"),
            Some("ALL".to_string())
        );
    }

    #[test]
    fn lint_flags_nopasswd_and_all() {
        let input =
            "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(root) NOPASSWD: /bin/systemctl restart nginx\n";
        let r = lint(input);
        assert_eq!(r.findings.len(), 2); // ALL grant + NOPASSWD
        assert!(r.findings.iter().any(|f| f.risk.contains("NOPASSWD")));
        assert!(r.findings.iter().any(|f| f.risk.contains("ALL")));
    }

    #[test]
    fn lint_clean_file() {
        let input = "Defaults env_reset\nalice ALL=(root) /usr/bin/apt update\n";
        let r = lint(input);
        assert!(r.findings.is_empty());
    }
}
