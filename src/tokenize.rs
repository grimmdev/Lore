use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const STOP_LIST: &[&str] = &[
    "a", "about", "above", "after", "again", "against", "all", "also", "am", "an", "and", "any",
    "are", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
    "but", "by", "can", "could", "did", "do", "does", "doing", "down", "during", "each", "either",
    "else", "even", "ever", "every", "for", "from", "further", "get", "gets", "getting", "give",
    "given", "got", "had", "has", "have", "having", "he", "her", "here", "hers", "herself", "him",
    "himself", "his", "how", "however", "i", "if", "in", "into", "is", "it", "its", "itself",
    "just", "know", "kind", "kinds", "let", "like", "make", "makes", "making", "many", "may", "me",
    "meant", "might", "more", "most", "much", "must", "my", "myself", "need", "needs", "neither",
    "no", "nor", "not", "now", "of", "off", "often", "on", "once", "one", "only", "onto", "or",
    "other", "ought", "our", "ours", "ourselves", "out", "over", "own", "per", "please", "put",
    "quite", "rather", "really", "receive", "received", "regarding", "right", "said", "same",
    "say", "says", "see", "seem", "seemed", "seems", "several", "shall", "she", "should", "show",
    "shown", "shows", "since", "so", "some", "someone", "something", "still", "such", "take",
    "taken", "tell", "than", "that", "the", "their", "theirs", "them", "themselves", "then",
    "there", "therefore", "these", "they", "thing", "things", "think", "this", "those", "though",
    "through", "thus", "to", "together", "too", "top", "toward", "towards", "try", "under",
    "unless", "until", "up", "upon", "us", "use", "used", "uses", "using", "very", "via", "want",
    "was", "way", "we", "well", "were", "what", "whatever", "when", "whenever", "where",
    "wherever", "whether", "which", "while", "who", "whom", "whose", "why", "will", "with",
    "within", "without", "work", "works", "would", "yet", "you", "your", "yours", "yourself",
    "exact", "exactly", "name", "named", "described", "according", "besides", "including",
];

/// Domain-agnostic software engineering & casual chat slang concept groups.
const CONCEPT_GROUPS: &[&[&str]] = &[
    &["folder", "folders", "directory", "directories", "path", "paths", "dir", "location"],
    &["config", "configs", "cfg", "configuration", "setting", "settings", "option", "options", "preference", "preferences"],
    &["permission", "permissions", "privilege", "privileges", "admin", "administrator", "administrative", "authorize", "authorization", "elevation", "elevated", "role", "policy"],
    &["small", "smallest", "min", "minimum", "lower", "clamp"],
    &["large", "largest", "max", "maximum", "upper", "clamp"],
    &["limit", "limits", "clamp", "bound", "bounds", "cap", "range", "capacity", "size"],
    &["extension", "extensions", "ext", "format", "formats", "suffix", "filename", "filenames"],
    &["credential", "credentials", "creds", "username", "password", "pwd", "secret", "login", "authenticate", "authentication", "auth"],
    &["account", "acct"],
    &["cache", "cached", "caching", "ttl", "expire", "expiration", "duration", "retention"],
    &["scan", "rescan", "rescans", "refresh", "discover", "discovery", "reload"],
    &["url", "urls", "uri", "endpoint", "endpoints", "address"],
    &["default", "defaults", "fallback", "blank", "empty", "omit", "omitted", "unset"],
    &["sync", "synchronize", "synchronization", "push", "report"],
    &["checksum", "checksums", "hash", "hashes", "md5", "sha1", "sha256", "validate", "validation"],
    &["key", "keys", "button", "buttons", "btn", "mapping", "mappings", "bind", "binding", "shortcut", "input"],
    &["version", "versions", "ver", "compatibility", "compatible", "supported"],
    &["multiplayer", "netplay", "room", "rooms", "lobby", "player", "players"],
    &["create", "created", "open", "opened", "host"],
    &["disc", "discs", "disk", "disks", "multidisc", "playlist", "swap"],
    &["save", "saves", "savestate", "savestates", "slot", "slots"],
    &["bios", "firmware"],
    &["rom", "roms", "cart", "cartridge", "cartridges", "game", "games"],
    &["provider", "providers", "scraper", "scrapers", "metadata", "artwork"],
    &["error", "err", "fail", "failed", "failure", "warning", "warn", "troubleshoot"],
];

pub fn stop_words() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| STOP_LIST.iter().copied().collect())
}

pub fn concept_lookup() -> &'static HashMap<String, Vec<String>> {
    static MAP: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for group in CONCEPT_GROUPS {
            let stems: Vec<String> = group
                .iter()
                .flat_map(|w| [w.to_string(), stem_word(w)])
                .collect();
            for &word in *group {
                for key in [word.to_string(), stem_word(word)] {
                    let entry = map.entry(key).or_default();
                    for s in &stems {
                        if !entry.contains(s) {
                            entry.push(s.clone());
                        }
                    }
                }
            }
        }
        map
    })
}

pub fn is_stop_word(token: &str) -> bool {
    stop_words().contains(token)
}

pub fn stem_word(word: &str) -> String {
    let w = word.to_ascii_lowercase();
    if w.len() <= 3 || w.starts_with('.') || w.contains('.') || w.contains(':') || w.contains('_') {
        return w;
    }
    if w.bytes().all(|b| b.is_ascii_digit()) {
        return w;
    }
    if w.ends_with("ies") && w.len() > 4 {
        return format!("{}y", &w[..w.len() - 3]);
    }
    if w.ends_with("sses") || w.ends_with("ches") || w.ends_with("shes") || w.ends_with("xes") {
        return w[..w.len() - 2].to_string();
    }
    if w.ends_with("ves") && w.len() > 5 {
        return format!("{}f", &w[..w.len() - 3]);
    }
    let mut cur = w;
    if cur.ends_with('s')
        && !cur.ends_with("ss")
        && !cur.ends_with("us")
        && !cur.ends_with("is")
        && cur.len() > 3
    {
        cur.pop();
    }
    for &(suffix, min_root) in &[
        ("ization", 3),
        ("ation", 3),
        ("ments", 3),
        ("ment", 3),
        ("ness", 3),
        ("ings", 3),
        ("ing", 3),
        ("able", 4),
        ("ible", 4),
        ("ally", 3),
        ("ed", 3),
        ("ly", 4),
    ] {
        if cur.ends_with(suffix) && cur.len() >= suffix.len() + min_root {
            let mut base = cur[..cur.len() - suffix.len()].to_string();
            if (suffix == "ing" || suffix == "ings" || suffix == "ed") && base.len() >= 3 {
                let bytes = base.as_bytes();
                let last = bytes[bytes.len() - 1];
                let prev = bytes[bytes.len() - 2];
                if last == prev && !matches!(last, b'l' | b's' | b'z' | b'e' | b'o') {
                    base.pop();
                }
            }
            return base;
        }
    }
    if cur.ends_with('e') && cur.len() >= 5 && !cur.ends_with("ee") && !cur.ends_with("le") {
        cur.pop();
    }
    cur
}

pub fn split_identifier(ident: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for segment in ident.split(|c: char| c == '_' || c == '-' || c == '/' || c == '\\' || c == ':') {
        if segment.is_empty() {
            continue;
        }
        let chars: Vec<char> = segment.chars().collect();
        let mut start = 0usize;
        for i in 1..chars.len() {
            let prev = chars[i - 1];
            let curr = chars[i];
            let next_is_lower = chars
                .get(i + 1)
                .map(|c| c.is_ascii_lowercase())
                .unwrap_or(false);
            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_digit() && curr.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && curr.is_ascii_uppercase() && next_is_lower);
            if boundary {
                let slice: String = chars[start..i].iter().collect();
                if !slice.is_empty() {
                    parts.push(slice.to_ascii_lowercase());
                }
                start = i;
            }
        }
        let tail: String = chars[start..].iter().collect();
        if !tail.is_empty() {
            parts.push(tail.to_ascii_lowercase());
        }
    }
    parts
}

#[derive(Debug, Clone)]
pub struct ExtractedTerm {
    pub term: String,
    pub exact: bool,
}

pub fn extract_index_terms(text: &str) -> Vec<ExtractedTerm> {
    let mut out = Vec::new();

    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | '`' | ',' | ';' | '|' | '=' | '?' | '!' | '*'
            )
    }) {
        let trimmed = raw.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '\'' | '"' | '`' | '(' | ')'));
        if trimmed.len() < 2 {
            continue;
        }
        if trimmed.starts_with('.')
            && trimmed.len() <= 16
            && trimmed[1..].chars().any(|c| c.is_ascii_alphanumeric())
        {
            let clean_ext = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if clean_ext.len() >= 2
                && clean_ext
                    .chars()
                    .skip(1)
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
            {
                out.push(ExtractedTerm {
                    term: clean_ext.clone(),
                    exact: true,
                });
                let without_dot = clean_ext.trim_start_matches('.').to_string();
                if without_dot.len() >= 2 && !is_stop_word(&without_dot) {
                    out.push(ExtractedTerm {
                        term: without_dot,
                        exact: true,
                    });
                }
            }
        }
        let clean = trimmed.trim_matches('.').to_ascii_lowercase();
        if (clean.contains('.') || clean.contains(':'))
            && clean.len() >= 3
            && clean.len() <= 64
            && clean.chars().any(|c| c.is_ascii_alphanumeric())
            && clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
        {
            out.push(ExtractedTerm {
                term: clean.clone(),
                exact: true,
            });
            if let Some(stripped) = clean.strip_suffix(".x") {
                if stripped.contains('.') {
                    out.push(ExtractedTerm {
                        term: stripped.to_string(),
                        exact: true,
                    });
                }
            }
        }
    }

    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let c = text[i..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    if c == '-' {
                        let next_ok = text[i + 1..]
                            .chars()
                            .next()
                            .map(|n| n.is_ascii_alphanumeric())
                            .unwrap_or(false);
                        if !next_ok {
                            break;
                        }
                    }
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let raw_ident = &text[start..i];
            let lower = raw_ident.to_ascii_lowercase();
            let keep_single_digit = lower.len() == 1 && lower.as_bytes()[0].is_ascii_digit();
            if (lower.len() >= 2 || keep_single_digit) && !is_stop_word(&lower) {
                out.push(ExtractedTerm {
                    term: lower.clone(),
                    exact: true,
                });
                let stemmed = stem_word(&lower);
                if stemmed != lower && stemmed.len() >= 2 && !is_stop_word(&stemmed) {
                    out.push(ExtractedTerm {
                        term: stemmed,
                        exact: false,
                    });
                }
            }
            let subparts = split_identifier(raw_ident);
            if subparts.len() > 1 {
                let joined: String = subparts.concat();
                if joined.len() >= 3 && joined != lower && !is_stop_word(&joined) {
                    out.push(ExtractedTerm {
                        term: joined,
                        exact: false,
                    });
                }
                for part in subparts {
                    let keep_digit = part.len() == 1 && part.as_bytes()[0].is_ascii_digit();
                    if (part.len() >= 2 || keep_digit) && !is_stop_word(&part) {
                        out.push(ExtractedTerm {
                            term: part.clone(),
                            exact: false,
                        });
                        let st = stem_word(&part);
                        if st != part && st.len() >= 2 && !is_stop_word(&st) {
                            out.push(ExtractedTerm {
                                term: st,
                                exact: false,
                            });
                        }
                    }
                }
            }
        } else {
            i += ch.len_utf8();
        }
    }

    out
}

#[derive(Debug, Clone)]
pub struct QueryConcept {
    pub raw: String,
    pub stem: String,
    pub is_compound_literal: bool,
    pub alternatives: Vec<String>,
}

pub fn parse_query_concepts(question: &str) -> Vec<QueryConcept> {
    let mut concepts: Vec<QueryConcept> = Vec::new();
    let mut seen_stems: HashSet<String> = HashSet::new();

    for raw in question.split_whitespace() {
        let trimmed = raw
            .trim_matches(|c: char| matches!(c, '?' | '!' | ',' | ';' | '"' | '\'' | '`' | '(' | ')' | '[' | ']'))
            .trim_end_matches('.');
        if trimmed.len() >= 2
            && (trimmed.starts_with('.')
                || (trimmed.contains('.') && trimmed.chars().any(|c| c.is_ascii_alphabetic()))
                || (trimmed.contains(':') && trimmed.len() >= 5))
        {
            let lit = trimmed.to_ascii_lowercase();
            if seen_stems.insert(lit.clone()) {
                let mut alts = vec![lit.clone()];
                for sub in split_identifier(&lit.replace('.', "_")) {
                    if sub.len() >= 2 && !is_stop_word(&sub) && !alts.contains(&sub) {
                        alts.push(sub);
                    }
                }
                concepts.push(QueryConcept {
                    raw: lit.clone(),
                    stem: lit,
                    is_compound_literal: true,
                    alternatives: alts,
                });
            }
        }
    }

    let bytes = question.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = question[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let c = question[i..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    if c == '-' {
                        let next_ok = question[i + 1..]
                            .chars()
                            .next()
                            .map(|n| n.is_ascii_alphanumeric())
                            .unwrap_or(false);
                        if !next_ok {
                            break;
                        }
                    }
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let raw = question[start..i].to_ascii_lowercase();
            if raw.len() < 2 || is_stop_word(&raw) {
                continue;
            }
            let stem = stem_word(&raw);
            if is_stop_word(&stem) || !seen_stems.insert(stem.clone()) {
                continue;
            }
            let is_compound = raw.contains('_') || raw.contains('-');
            let mut alts = vec![raw.clone()];
            if stem != raw {
                alts.push(stem.clone());
            }
            if is_compound {
                let joined = raw.replace(['-', '_'], "");
                if joined.len() >= 3 && !alts.contains(&joined) {
                    alts.push(joined);
                }
            }
            if let Some(group) = concept_lookup()
                .get(&raw)
                .or_else(|| concept_lookup().get(&stem))
            {
                for g in group {
                    if !alts.contains(g) {
                        alts.push(g.clone());
                    }
                }
            }
            concepts.push(QueryConcept {
                raw,
                stem,
                is_compound_literal: is_compound,
                alternatives: alts,
            });
            if concepts.len() >= 28 {
                break;
            }
        } else {
            i += ch.len_utf8();
        }
    }

    concepts
}

/// Bounded Damerau-Levenshtein edit distance (supports adjacent transpositions like `ie` <-> `ei`)
/// used to snap misspelled project identifiers (`retroachievments` -> `retroachievements`, `stremu` -> `streamu`).
pub fn damerau_levenshtein_bounded(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let n = ac.len();
    let m = bc.len();
    if n.abs_diff(m) > max_dist {
        return None;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for i in 0..=n {
        d[i][0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        let mut row_min = usize::MAX;
        for j in 1..=m {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
            row_min = row_min.min(best);
        }
        if row_min > max_dist {
            return None;
        }
    }
    let dist = d[n][m];
    if dist <= max_dist {
        Some(dist)
    } else {
        None
    }
}

/// Snaps a misspelled token to a canonical glossary term when confident (same first character, edit distance <= 1..2).
pub fn snap_typo_to_glossary<'a>(token: &str, glossary: &'a [String]) -> Option<&'a str> {
    if token.len() < 5 || token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let first = token.as_bytes()[0].to_ascii_lowercase();
    let max_dist = if token.len() >= 9 { 2 } else { 1 };
    let mut best: Option<(usize, usize, &'a str)> = None;

    for cand in glossary {
        if cand.is_empty() || cand.as_bytes()[0].to_ascii_lowercase() != first {
            continue;
        }
        if cand == token {
            return Some(cand.as_str());
        }
        if let Some(dist) = damerau_levenshtein_bounded(token, cand, max_dist) {
            let len_diff = cand.len().abs_diff(token.len());
            let pick = match best {
                None => true,
                Some((b_dist, b_diff, _)) => (dist, len_diff) < (b_dist, b_diff),
            };
            if pick {
                best = Some((dist, len_diff, cand.as_str()));
            }
        }
    }
    best.map(|(_, _, w)| w)
}

pub fn is_secret_path(rel_path: &str) -> bool {
    for part in rel_path.split('/') {
        let lower = part.to_ascii_lowercase();
        if (lower == ".env"
            || (lower.starts_with(".env.")
                && !lower.ends_with(".example")
                && !lower.ends_with(".sample")
                && !lower.ends_with(".template")))
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".pfx")
            || lower.ends_with(".p12")
            || lower.starts_with("id_rsa")
            || lower.starts_with("id_ed25519")
        {
            return true;
        }
        let stem = lower.split('.').next().unwrap_or(&lower);
        for token in stem.split(['_', '-']) {
            if matches!(
                token,
                "secret" | "secrets" | "credential" | "credentials" | "private" | "keypair"
            ) {
                return true;
            }
        }
    }
    false
}

pub fn has_private_key_block(content: &str) -> bool {
    content.contains("-----BEGIN ") && content.contains("PRIVATE KEY-----")
}

/// Checks if a file path represents a unit/integration test or spec file.
pub fn is_test_file_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    for seg in lower.split('/') {
        if matches!(seg, "test" | "tests" | "__tests__" | "spec" | "specs") {
            return true;
        }
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    fname.contains(".test.")
        || fname.contains(".spec.")
        || fname.contains("_test.")
        || fname.starts_with("test_")
        || fname.ends_with("tests.cs")
        || fname.ends_with("test.cs")
}
