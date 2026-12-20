use std::fs;
use std::path::Path;

use crate::format::{CitationPolicy, DepthTier};

/// Project-level policy loaded from `lore.toml` and `.loreignore` (or CLI overrides).
#[derive(Debug, Clone, Default)]
pub struct LorePolicy {
    pub slug: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub repo_url: Option<String>,
    pub depth: Option<DepthTier>,
    pub cite: Option<CitationPolicy>,
    pub tone: Option<String>,
    pub escalation: Option<String>,
    pub exclude_globs: Vec<String>,
    pub redact_patterns: Vec<String>,
    pub refuse_topics: Vec<String>,
    pub scrub_internal_hosts: bool,
    pub github_repo: Option<String>,
    pub github_issues: Option<String>,
    pub github_discussions: bool,
    pub github_releases: bool,
    pub max_issues: Option<usize>,
}

impl LorePolicy {
    pub fn load_from_repo(repo_root: &Path, explicit_policy: Option<&Path>) -> Result<Self, String> {
        let mut policy = Self::default();

        // 1. Load `.loreignore` if present
        let ignore_path = repo_root.join(".loreignore");
        if ignore_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&ignore_path) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('#') {
                        policy.exclude_globs.push(trimmed.trim_start_matches('/').to_string());
                    }
                }
            }
        }

        // 2. Load `lore.toml` (explicit path or `<repo>/lore.toml`)
        let toml_candidate = match explicit_policy {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let p = repo_root.join("lore.toml");
                if p.is_file() {
                    Some(p)
                } else {
                    None
                }
            }
        };

        if let Some(p) = toml_candidate {
            let raw = fs::read_to_string(&p)
                .map_err(|e| format!("Failed reading policy file '{}': {}", p.display(), e))?;
            policy.parse_toml(&raw)?;
        }

        Ok(policy)
    }

    pub fn parse_toml(&mut self, content: &str) -> Result<(), String> {
        // Lightweight line/multi-line array TOML parser for LorePolicy keys
        let mut lines = content.lines().peekable();
        while let Some(raw_line) = lines.next() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() || (line.starts_with('[') && line.ends_with(']')) {
                continue;
            }
            let Some((k, v_first)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let mut val = v_first.trim().to_string();

            // Support multi-line arrays `exclude = [\n "a",\n "b"\n]`
            if val.starts_with('[') && !val.ends_with(']') {
                while let Some(next_raw) = lines.next() {
                    let cleaned = strip_toml_comment(next_raw).trim();
                    val.push(' ');
                    val.push_str(cleaned);
                    if cleaned.ends_with(']') {
                        break;
                    }
                }
            }

            match key {
                "slug" | "name" => self.slug = parse_toml_str(&val),
                "title" => self.title = parse_toml_str(&val),
                "description" | "identity" => self.description = parse_toml_str(&val),
                "repo_url" => self.repo_url = parse_toml_str(&val),
                "depth" => {
                    if let Some(s) = parse_toml_str(&val) {
                        self.depth = Some(DepthTier::parse(&s)?);
                    }
                }
                "cite" | "citation_policy" => {
                    if let Some(s) = parse_toml_str(&val) {
                        self.cite = Some(CitationPolicy::parse(&s)?);
                    }
                }
                "tone" => self.tone = parse_toml_str(&val),
                "escalation" => self.escalation = parse_toml_str(&val),
                "scrub_internal_hosts" => {
                    self.scrub_internal_hosts = val.eq_ignore_ascii_case("true");
                }
                "github_repo" => self.github_repo = parse_toml_str(&val),
                "github_issues" | "issues" => {
                    if let Some(s) = parse_toml_str(&val) {
                        self.github_issues = Some(s.to_ascii_lowercase());
                    }
                }
                "github_discussions" | "discussions" => {
                    self.github_discussions = val.eq_ignore_ascii_case("true");
                }
                "github_releases" | "releases" => {
                    self.github_releases = val.eq_ignore_ascii_case("true");
                }
                "max_issues" => {
                    if let Ok(n) = val.trim().parse::<usize>() {
                        self.max_issues = Some(n.clamp(1, 200));
                    }
                }
                "exclude" => {
                    for item in parse_toml_array(&val) {
                        self.exclude_globs.push(item.trim_start_matches('/').to_string());
                    }
                }
                "redact_patterns" | "redact" => {
                    self.redact_patterns.extend(parse_toml_array(&val));
                }
                "refuse_topics" | "forbidden_topics" => {
                    self.refuse_topics.extend(parse_toml_array(&val));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn is_excluded(&self, rel_path: &str) -> bool {
        let norm = rel_path.replace('\\', "/");
        self.exclude_globs
            .iter()
            .any(|pat| glob_matches(pat, &norm))
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote_ch = '"';
    for (idx, ch) in line.char_indices() {
        if !in_quotes && (ch == '"' || ch == '\'') {
            in_quotes = true;
            quote_ch = ch;
        } else if in_quotes && ch == quote_ch {
            in_quotes = false;
        } else if !in_quotes && ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_str(v: &str) -> Option<String> {
    let t = v.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        if t.len() >= 2 {
            let inner = &t[1..t.len() - 1];
            if !inner.trim().is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    None
}

fn parse_toml_array(v: &str) -> Vec<String> {
    let t = v.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out = Vec::new();
    for part in t.split(',') {
        if let Some(s) = parse_toml_str(part) {
            out.push(s);
        }
    }
    out
}

/// Supports `*`, `**`, `dir/**`, `*.ext`, and exact relative path matches.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix("/**") {
        return text == prefix || text.starts_with(&format!("{}/", prefix));
    }
    if let Some(suffix) = pat.strip_prefix("**/") {
        return text == suffix || text.ends_with(&format!("/{}", suffix)) || wildcard_match(suffix, text);
    }
    wildcard_match(pat, text)
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Computes Shannon entropy in bits per character for secret detection.
pub fn shannon_entropy(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut total = 0u32;
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    let n = total as f32;
    let mut ent = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = (c as f32) / n;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Checks if a single unspaced literal looks like an unstructured high-entropy secret key/token.
pub fn looks_like_high_entropy_secret(token: &str) -> bool {
    if token.len() < 24 || token.len() > 160 {
        return false;
    }
    if token.contains(' ')
        || token.contains('/')
        || token.contains('\\')
        || token.contains("://")
        || token.starts_with("http")
        || token.contains('{')
        || token.contains('}')
        || token.contains('.')
    {
        return false;
    }
    // Pure lowercase hex (like public git commit SHAs or MD5/SHA1 BIOS hashes) is normal metadata;
    // real mixed-case/base64/API secrets have upper + lower + digits with high entropy.
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    if !(has_upper && has_lower && has_digit) {
        return false;
    }
    // CamelCase class/method identifiers rarely exceed 4.35 bits/char AND don't have random digit interleaving
    let digit_count = token.bytes().filter(|b| b.is_ascii_digit()).count();
    if digit_count < 3 {
        return false;
    }
    shannon_entropy(token) >= 4.35
}

/// Applies multi-layer secret, JWT, basic-auth URI, custom pattern, and Shannon entropy scrubbing.
/// Returns `(cleaned_line, was_redacted)`.
pub fn scrub_line_with_policy(
    line: &str,
    custom_patterns: &[String],
    scrub_internal_hosts: bool,
) -> (String, bool) {
    // 1. Custom policy redaction substrings
    let lower = line.to_ascii_lowercase();
    for pat in custom_patterns {
        if !pat.is_empty() && lower.contains(&pat.to_ascii_lowercase()) {
            return ("[redacted]".to_string(), true);
        }
    }

    // 2. PEM private key headers
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return ("[redacted]".to_string(), true);
    }

    // 3. Known API key prefixes
    for prefix in [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "glpat-",
        "AIzaSy",
    ] {
        if let Some(idx) = line.find(prefix) {
            let tail = &line[idx + prefix.len()..];
            let token_chars = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if token_chars >= 16 {
                return ("[redacted]".to_string(), true);
            }
        }
    }

    // 4. JWT bearer tokens (`eyJ... . eyJ... . ...`)
    if let Some(pos) = line.find("eyJ") {
        let rest = &line[pos..];
        let jwt_token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        if jwt_token.matches('.').count() == 2 && jwt_token.len() >= 36 {
            return ("[redacted]".to_string(), true);
        }
    }

    // 5. Connection URIs with embedded `user:password@host` credentials
    for scheme in ["http://", "https://", "postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://", "amqp://"] {
        if let Some(pos) = lower.find(scheme) {
            let after = &line[pos + scheme.len()..];
            let authority = after.split(['/', ' ', '"', '\'']).next().unwrap_or("");
            if let Some((creds, _host)) = authority.split_once('@') {
                if creds.contains(':') && !creds.contains('{') && !creds.contains('$') {
                    return ("[redacted]".to_string(), true);
                }
            }
        }
    }

    // 6. Optional corporate internal hostname scrubbing (`*.corp.internal`, `*.svc.cluster.local`)
    if scrub_internal_hosts
        && (lower.contains(".corp.")
            || lower.ends_with(".internal")
            || lower.contains(".internal:")
            || lower.contains(".internal/")
            || lower.contains(".svc.cluster.local"))
    {
        return ("[redacted]".to_string(), true);
    }

    // 7. Key/value hardcoded secret assignments
    for key in [
        "api_key",
        "apikey",
        "api-key",
        "client_secret",
        "connectionstring",
        "password",
        "passwd",
        "private_key",
        "secret",
        "access_token",
        "auth_token",
        "token",
    ] {
        if let Some(pos) = lower.find(key) {
            let after = lower[pos + key.len()..].trim_start();
            if let Some(rest) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                let val = rest.trim_start();
                if (val.starts_with('"') || val.starts_with('\'')) && val.len() >= 14 {
                    let quote = val.chars().next().unwrap();
                    if let Some(end_q) = val[1..].find(quote) {
                        let inner = &val[1..1 + end_q];
                        if inner.len() >= 12
                            && !inner.contains(' ')
                            && !inner.contains('{')
                            && !inner.starts_with('$')
                            && !inner.contains("example")
                            && !inner.contains("placeholder")
                        {
                            return ("[redacted]".to_string(), true);
                        }
                    }
                }
            }
        }
    }

    // 8. High-Shannon-entropy quoted string literals (catches unlabeled hardcoded keys!)
    if !lower.contains("placeholder") {
        let mut scan = line;
        while let Some(qpos) = scan.find(['"', '\'']) {
            let q = scan[qpos..].chars().next().unwrap();
            let after_q = &scan[qpos + 1..];
            if let Some(end_q) = after_q.find(q) {
                let literal = &after_q[..end_q];
                if looks_like_high_entropy_secret(literal) {
                    return ("[redacted]".to_string(), true);
                }
                scan = &after_q[end_q + 1..];
            } else {
                break;
            }
        }
    }

    (line.to_string(), false)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspacePackSpec {
    pub source: String,
    pub name: Option<String>,
    pub title: Option<String>,
    pub depth: Option<DepthTier>,
    pub github_issues: Option<String>,
    pub github_releases: Option<bool>,
    pub github_discussions: Option<bool>,
    pub max_issues: Option<usize>,
    pub encrypt_to: Option<String>,
    pub sign: Option<String>,
    pub docs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceManifest {
    pub resources: String,
    pub packs: Vec<WorkspacePackSpec>,
}

impl Default for WorkspaceManifest {
    fn default() -> Self {
        Self {
            resources: "resources".to_string(),
            packs: Vec::new(),
        }
    }
}

/// Parses a `lore.workspace.toml` manifest with `resources` and `[[pack]]` sections.
pub fn parse_workspace_manifest(raw: &str) -> Result<WorkspaceManifest, String> {
    let mut manifest = WorkspaceManifest::default();
    let mut current: Option<WorkspacePackSpec> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let stripped = raw_line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped == "[[pack]]" {
            if let Some(pack) = current.take() {
                if pack.source.is_empty() {
                    return Err(format!(
                        "lore.workspace.toml: [[pack]] before line {} is missing 'source'",
                        line_idx + 1
                    ));
                }
                manifest.packs.push(pack);
            }
            current = Some(WorkspacePackSpec::default());
            continue;
        }
        let Some((k_raw, v_raw)) = stripped.split_once('=') else {
            return Err(format!(
                "lore.workspace.toml line {}: expected key = value or [[pack]]",
                line_idx + 1
            ));
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        let unquote = |s: &str| -> String {
            s.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string()
        };

        if let Some(ref mut pack) = current {
            match key {
                "source" => pack.source = unquote(val),
                "name" | "slug" => pack.name = Some(unquote(val)),
                "title" => pack.title = Some(unquote(val)),
                "depth" => pack.depth = Some(DepthTier::parse(&unquote(val))?),
                "github_issues" => pack.github_issues = Some(unquote(val)),
                "github_releases" => pack.github_releases = Some(unquote(val) == "true"),
                "github_discussions" => pack.github_discussions = Some(unquote(val) == "true"),
                "max_issues" => {
                    pack.max_issues = Some(unquote(val).parse::<usize>().map_err(|_| {
                        format!("lore.workspace.toml line {}: invalid max_issues", line_idx + 1)
                    })?);
                }
                "encrypt_to" => pack.encrypt_to = Some(unquote(val)),
                "sign" => pack.sign = Some(unquote(val)),
                "docs" => {
                    if val.starts_with('[') && val.ends_with(']') {
                        for item in val[1..val.len() - 1].split(',') {
                            let s = unquote(item);
                            if !s.is_empty() {
                                pack.docs.push(s);
                            }
                        }
                    } else {
                        let s = unquote(val);
                        if !s.is_empty() {
                            pack.docs.push(s);
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "lore.workspace.toml line {}: unknown [[pack]] key '{}'",
                        line_idx + 1,
                        other
                    ));
                }
            }
        } else {
            match key {
                "resources" => manifest.resources = unquote(val),
                other => {
                    return Err(format!(
                        "lore.workspace.toml line {}: unknown top-level key '{}'",
                        line_idx + 1,
                        other
                    ));
                }
            }
        }
    }

    if let Some(pack) = current {
        if pack.source.is_empty() {
            return Err("lore.workspace.toml: last [[pack]] is missing 'source'".to_string());
        }
        manifest.packs.push(pack);
    }

    Ok(manifest)
}
