use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use sha2::{Digest, Sha256};

use crate::format::{encode_numbered_lines, CitationPolicy, ChunkKind, DepthTier};
use crate::policy::{scrub_line_with_policy, LorePolicy};
use crate::tokenize::{
    extract_index_terms, has_private_key_block, is_secret_path, is_test_file_path,
};

pub const MAX_FILE_BYTES: u64 = 384 * 1024;
pub const MAX_FILES_PER_PACK: usize = 6_000;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "bin",
    "obj",
    "dist",
    "build",
    "out",
    "vendor",
    "coverage",
    "publish",
    "third_party",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
];

const IGNORED_FILES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "uv.lock",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
    "packages.lock.json",
];

#[derive(Debug, Clone)]
pub struct RawChunk {
    pub file_id: u32,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: ChunkKind,
    pub scope: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct IngestedFile {
    /// Original relative path (used during build-time anchor verification).
    pub orig_rel_path: String,
    /// Publicly stored path in the `.lore` archive (sanitized logical label when `hides_internal_paths` is active!).
    pub stored_path: String,
    pub lang: String,
    pub kind: ChunkKind,
    pub line_count: u32,
    pub raw_bytes: u64,
    pub sha256: [u8; 32],
    pub symbols: Vec<String>,
    pub raw_lines: Vec<String>,
}

#[derive(Debug)]
pub struct IngestedCorpus {
    pub files: Vec<IngestedFile>,
    pub chunks: Vec<RawChunk>,
    pub readme_summary: Option<String>,
    pub language_counts: BTreeMap<String, u32>,
    pub fact_card_count: u32,
    pub faq_count: u32,
    pub redacted_items: u32,
}

pub fn classify_file(rel_path: &str) -> Option<(ChunkKind, &'static str)> {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower_name = file_name.to_ascii_lowercase();
    if IGNORED_FILES.contains(&lower_name.as_str()) || lower_name == "lore.toml" {
        return None;
    }
    if lower_name.ends_with(".min.js")
        || lower_name.ends_with(".min.css")
        || lower_name.ends_with(".bundle.js")
        || lower_name.ends_with(".map")
        || lower_name.ends_with(".generated.cs")
        || lower_name.ends_with(".designer.cs")
        || lower_name.ends_with(".g.cs")
        || lower_name.ends_with(".d.ts")
        || lower_name.ends_with(".lore")
        || lower_name.ends_with(".zik")
    {
        return None;
    }
    if lower_name == "dockerfile" || lower_name.starts_with("dockerfile.") {
        return Some((ChunkKind::Config, "dockerfile"));
    }
    if lower_name == "makefile" || lower_name == "justfile" {
        return Some((ChunkKind::Config, "makefile"));
    }
    if lower_name.ends_with(".env.example") || lower_name.ends_with(".env.sample") {
        return Some((ChunkKind::Config, "env"));
    }

    let ext = lower_name.rsplit_once('.')?.1;
    let base_kind_lang = match ext {
        "md" | "mdx" | "markdown" => (ChunkKind::Doc, "markdown"),
        "rst" | "adoc" | "txt" => (ChunkKind::Doc, "text"),
        "pdf" => (ChunkKind::Doc, "pdf"),
        "html" | "htm" => (ChunkKind::Ui, "html"),
        "tsx" | "jsx" => (ChunkKind::Ui, "tsx"),
        "vue" | "svelte" => (ChunkKind::Ui, "vue"),
        "json" | "jsonc" => (ChunkKind::Config, "json"),
        "yaml" | "yml" => (ChunkKind::Config, "yaml"),
        "toml" => (ChunkKind::Config, "toml"),
        "csproj" | "fsproj" | "props" | "targets" | "xml" => (ChunkKind::Config, "xml"),
        "ini" | "cfg" | "conf" => (ChunkKind::Config, "ini"),
        "rs" => (ChunkKind::Code, "rust"),
        "py" => (ChunkKind::Code, "python"),
        "cs" => (ChunkKind::Code, "csharp"),
        "ts" => (ChunkKind::Code, "typescript"),
        "js" | "mjs" | "cjs" => (ChunkKind::Code, "javascript"),
        "go" => (ChunkKind::Code, "go"),
        "java" => (ChunkKind::Code, "java"),
        "kt" | "kts" => (ChunkKind::Code, "kotlin"),
        "swift" => (ChunkKind::Code, "swift"),
        "c" | "h" => (ChunkKind::Code, "c"),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" => (ChunkKind::Code, "cpp"),
        "rb" => (ChunkKind::Code, "ruby"),
        "php" => (ChunkKind::Code, "php"),
        "sql" => (ChunkKind::Code, "sql"),
        "sh" | "bash" | "zsh" | "ps1" => (ChunkKind::Code, "shell"),
        "lua" => (ChunkKind::Code, "lua"),
        "zig" => (ChunkKind::Code, "zig"),
        _ => return None,
    };

    if base_kind_lang.0 == ChunkKind::Code && is_test_file_path(rel_path) {
        return Some((ChunkKind::Test, base_kind_lang.1));
    }
    Some(base_kind_lang)
}

fn should_skip_rel_path(rel_path: &str, policy: &LorePolicy, depth: DepthTier) -> bool {
    if is_secret_path(rel_path) || policy.is_excluded(rel_path) {
        return true;
    }
    for part in rel_path.split('/') {
        let lower = part.to_ascii_lowercase();
        if IGNORED_DIRS.contains(&lower.as_str()) {
            return true;
        }
        // Only include `.github` CI workflows at `Deep` tier!
        if lower == ".github" && depth < DepthTier::Deep {
            return true;
        }
        if lower.starts_with('.')
            && lower != ".github"
            && !lower.ends_with(".env.example")
            && !lower.ends_with(".env.sample")
        {
            return true;
        }
    }
    false
}

/// Sanitizes internal file paths into public logical module labels when proprietary path masking is active.
fn make_logical_label(rel_path: &str, kind: ChunkKind) -> String {
    let stem = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .split('.')
        .next()
        .unwrap_or("Overview");
    let clean_title = humanize_identifier(stem);
    match kind {
        ChunkKind::Faq => format!("FAQ > {}", clean_title),
        ChunkKind::Doc => {
            if stem.eq_ignore_ascii_case("readme") {
                "Docs > Overview".to_string()
            } else {
                format!("Docs > {}", clean_title)
            }
        }
        ChunkKind::Ui => format!("UI > {}", clean_title.trim_end_matches(" Section").trim_end_matches(" Tab")),
        ChunkKind::Config => format!("Config > {}", clean_title),
        ChunkKind::Signature | ChunkKind::FactCard | ChunkKind::Code => {
            format!("Surface > {}", clean_title.trim_end_matches(" Controller").trim_end_matches(" Service"))
        }
        ChunkKind::Test => format!("Examples > {}", clean_title),
    }
}

fn humanize_identifier(ident: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = ident.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' || c == '-' {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
            continue;
        }
        if i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).map(|n| n.is_ascii_lowercase()).unwrap_or(false);
            if (prev.is_ascii_lowercase() && c.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && c.is_ascii_uppercase() && next_lower)
            {
                out.push(' ');
            }
        }
        out.push(c);
    }
    out.trim().to_string()
}

fn collect_candidate_files(
    root: &Path,
    prefix: Option<&str>,
    policy: &LorePolicy,
    depth: DepthTier,
) -> Result<Vec<(String, PathBuf)>, String> {
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("Cannot access source path '{}': {}", root.display(), e))?;
    if canon_root.is_file() {
        let name = canon_root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Invalid UTF-8 filename".to_string())?;
        let rel = match prefix {
            Some(p) if !p.is_empty() => format!("{}/{}", p.trim_matches('/'), name),
            _ => name.to_string(),
        };
        return Ok(vec![(rel, canon_root)]);
    }

    let mut items = Vec::new();
    let walker = WalkBuilder::new(&canon_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false)
        .build();

    for entry in walker.flatten() {
        let ft = match entry.file_type() {
            Some(t) => t,
            None => continue,
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Ok(canon_file) = fs::canonicalize(path) else {
            continue;
        };
        if !canon_file.starts_with(&canon_root) {
            continue;
        }
        let Ok(rel_os) = canon_file.strip_prefix(&canon_root) else {
            continue;
        };
        let mut rel = rel_os
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if should_skip_rel_path(&rel, policy, depth) {
            continue;
        }
        if let Some(p) = prefix {
            if !p.is_empty() {
                rel = format!("{}/{}", p.trim_matches('/'), rel);
            }
        }
        if classify_file(&rel).is_some() {
            items.push((rel, canon_file));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

pub fn ingest_sources(
    primary_root: &Path,
    extra_docs: &[PathBuf],
    depth: DepthTier,
    cite: CitationPolicy,
    policy: &LorePolicy,
) -> Result<IngestedCorpus, String> {
    let mut candidates = collect_candidate_files(primary_root, None, policy, depth)?;
    for (idx, extra) in extra_docs.iter().enumerate() {
        let label = extra
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(|s| format!("docs/{}", s))
            .unwrap_or_else(|| format!("docs/extra_{}", idx + 1));
        let mut more = collect_candidate_files(extra, Some(&label), policy, depth)?;
        candidates.append(&mut more);
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.dedup_by(|a, b| a.0 == b.0);

    let hide_paths = depth.hides_internal_paths(cite);
    let scrub_hosts = policy.scrub_internal_hosts || depth <= DepthTier::Surface;

    let mut files = Vec::new();
    let mut chunks = Vec::new();
    let mut readme_summary: Option<String> = None;
    let mut language_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut fact_card_count = 0u32;
    let mut faq_count = 0u32;
    let mut redacted_items = 0u32;

    for (rel_path, full_path) in candidates.into_iter().take(MAX_FILES_PER_PACK) {
        let Some((kind, lang)) = classify_file(&rel_path) else {
            continue;
        };

        // Enforce strict DepthTier gating before reading/extracting
        match depth {
            DepthTier::Docs => {
                // Only Docs + JSON files that turn out to be OpenAPI specs or Discussions Q&A exports
                if kind != ChunkKind::Doc && lang != "json" {
                    continue;
                }
            }
            DepthTier::Surface | DepthTier::Contracts | DepthTier::Source => {
                if kind == ChunkKind::Test {
                    continue;
                }
            }
            DepthTier::Deep => {}
        }

        let max_bytes = if lang == "pdf" {
            4 * 1024 * 1024
        } else {
            MAX_FILE_BYTES
        };
        let Ok(meta) = fs::metadata(&full_path) else {
            continue;
        };
        if meta.len() == 0 || meta.len() > max_bytes {
            continue;
        }
        let Ok(bytes) = fs::read(&full_path) else {
            continue;
        };
        let extracted_pdf_text: String;
        let content_cow: std::borrow::Cow<'_, str> = if lang == "pdf" {
            match pdf_extract::extract_text_from_mem(&bytes) {
                Ok(txt) if !txt.trim().is_empty() => {
                    extracted_pdf_text = txt;
                    std::borrow::Cow::Borrowed(&extracted_pdf_text)
                }
                _ => continue,
            }
        } else {
            if bytes.iter().take(8192).any(|&b| b == 0) {
                continue;
            }
            String::from_utf8_lossy(&bytes)
        };
        let content = content_cow.as_ref();
        if has_private_key_block(&content) {
            redacted_items += 1;
            continue;
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha256: [u8; 32] = hasher.finalize().into();

        let mut raw_lines = Vec::new();
        for raw_line in content.lines() {
            let (scrubbed, was_redacted) =
                scrub_line_with_policy(raw_line, &policy.redact_patterns, scrub_hosts);
            if was_redacted {
                redacted_items += 1;
            }
            raw_lines.push(scrubbed);
        }
        let line_count = raw_lines.len() as u32;
        if line_count == 0 {
            continue;
        }

        if readme_summary.is_none() && rel_path.eq_ignore_ascii_case("readme.md") {
            readme_summary = extract_readme_summary(&raw_lines);
        }

        let file_id = files.len() as u32;
        let mut symbols = Vec::new();

        // Check specialized structured FAQ formats first (OpenAPI / Swagger & Discussions / Q&A JSON)
        let extracted = if lang == "json" {
            if let Some(special_chunks) = try_parse_openapi_or_discussions_json(file_id, &content, &raw_lines) {
                special_chunks
            } else if depth == DepthTier::Docs {
                // Ordinary config JSON is excluded in `docs`-only tier
                continue;
            } else if depth == DepthTier::Surface && !is_public_surface_config(&rel_path) {
                continue;
            } else {
                chunk_structured_config(file_id, lang, &raw_lines, &content)
            }
        } else {
            match kind {
                ChunkKind::Doc => chunk_markdown_with_auto_faq(file_id, &raw_lines),
                ChunkKind::Ui => {
                    if lang == "html" {
                        chunk_html_ui(file_id, &raw_lines)
                    } else {
                        chunk_jsx_ui(file_id, &raw_lines, &mut symbols, depth <= DepthTier::Surface)
                    }
                }
                ChunkKind::Config => {
                    if depth == DepthTier::Surface && !is_public_surface_config(&rel_path) {
                        continue;
                    }
                    chunk_structured_config(file_id, lang, &raw_lines, &content)
                }
                ChunkKind::Code => match depth {
                    DepthTier::Docs => continue,
                    DepthTier::Surface => extract_code_surface_cards_only(file_id, &raw_lines),
                    DepthTier::Contracts => {
                        let mut c = extract_code_surface_cards_only(file_id, &raw_lines);
                        c.extend(extract_code_public_contracts(file_id, &raw_lines, &mut symbols));
                        c
                    }
                    DepthTier::Source | DepthTier::Deep => {
                        let mut c = extract_code_surface_cards_only(file_id, &raw_lines);
                        c.extend(chunk_source_code(file_id, ChunkKind::Code, &raw_lines, &mut symbols));
                        c
                    }
                },
                ChunkKind::Test => {
                    chunk_source_code(file_id, ChunkKind::Test, &raw_lines, &mut symbols)
                }
                _ => Vec::new(),
            }
        };

        let mut kept_any = false;
        for ch in extracted {
            if !extract_index_terms(&ch.text).is_empty() {
                match ch.kind {
                    ChunkKind::Faq => faq_count += 1,
                    ChunkKind::FactCard => fact_card_count += 1,
                    _ => {}
                }
                chunks.push(ch);
                kept_any = true;
            }
        }
        if kept_any {
            *language_counts.entry(lang.to_string()).or_insert(0) += 1;
            let stored_path = if hide_paths {
                make_logical_label(&rel_path, kind)
            } else {
                rel_path.clone()
            };
            // In proprietary Surface/Docs tiers, do not expose internal code symbol lists either
            let stored_symbols = if depth <= DepthTier::Surface {
                Vec::new()
            } else {
                symbols
            };
            files.push(IngestedFile {
                orig_rel_path: rel_path,
                stored_path,
                lang: lang.to_string(),
                kind,
                line_count,
                raw_bytes: bytes.len() as u64,
                sha256,
                symbols: stored_symbols,
                raw_lines,
            });
        }
    }

    if files.is_empty() {
        return Err(format!(
            "No indexable files matched depth='{}' under '{}'",
            depth.as_str(),
            primary_root.display()
        ));
    }

    Ok(IngestedCorpus {
        files,
        chunks,
        readme_summary,
        language_counts,
        fact_card_count,
        faq_count,
        redacted_items,
    })
}

fn is_public_surface_config(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    fname.ends_with(".env.example")
        || fname.ends_with(".env.sample")
        || fname == "manifest.json"
        || lower.starts_with("resources/")
        || lower.starts_with("config/")
        || lower.starts_with("docs/")
}

/// First-class parser for OpenAPI/Swagger specs and GitHub Discussions / Issues / FAQ JSON exports.
fn try_parse_openapi_or_discussions_json(
    file_id: u32,
    raw_content: &str,
    lines: &[String],
) -> Option<Vec<RawChunk>> {
    let val: serde_json::Value = serde_json::from_str(raw_content).ok()?;
    let total_lines = lines.len().max(1) as u32;

    // 1. OpenAPI 3.x / Swagger 2.0 specification
    if let Some(obj) = val.as_object() {
        if (obj.contains_key("openapi") || obj.contains_key("swagger")) && obj.contains_key("paths") {
            let mut out = Vec::new();
            let api_title = obj
                .get("info")
                .and_then(|i| i.get("title"))
                .and_then(|t| t.as_str())
                .unwrap_or("API");
            if let Some(paths) = obj.get("paths").and_then(|p| p.as_object()) {
                for (route, methods_val) in paths {
                    let Some(methods) = methods_val.as_object() else {
                        continue;
                    };
                    for (verb, op_val) in methods {
                        let v_upper = verb.to_ascii_uppercase();
                        if !matches!(
                            v_upper.as_str(),
                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                        ) {
                            continue;
                        }
                        let summary = op_val
                            .get("summary")
                            .and_then(|s| s.as_str())
                            .unwrap_or("");
                        let desc = op_val
                            .get("description")
                            .and_then(|s| s.as_str())
                            .unwrap_or("");
                        let mut params_list = Vec::new();
                        if let Some(params) = op_val.get("parameters").and_then(|p| p.as_array()) {
                            for p in params.iter().take(10) {
                                if let Some(pname) = p.get("name").and_then(|n| n.as_str()) {
                                    let loc = p.get("in").and_then(|l| l.as_str()).unwrap_or("param");
                                    let req = p
                                        .get("required")
                                        .and_then(|r| r.as_bool())
                                        .unwrap_or(false);
                                    params_list.push(format!(
                                        "{} ({}{})",
                                        pname,
                                        loc,
                                        if req { ", required" } else { "" }
                                    ));
                                }
                            }
                        }
                        let mut card_lines = vec![(
                            1,
                            format!("API Endpoint: {} {}: {} {}", v_upper, route, summary, desc)
                                .trim()
                                .to_string(),
                        )];
                        if !params_list.is_empty() {
                            card_lines.push((1, format!("Parameters: {}", params_list.join(", "))));
                        }
                        out.push(RawChunk {
                            file_id,
                            start_line: 1,
                            end_line: total_lines.min(10),
                            kind: ChunkKind::FactCard,
                            scope: format!("{} :: {} {}", api_title, v_upper, route),
                            text: encode_numbered_lines(&card_lines),
                        });
                    }
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }

    // 2. GitHub Discussions / Issues / FAQ Q&A JSON array
    let items = if let Some(arr) = val.as_array() {
        Some(arr)
    } else if let Some(arr) = val.get("discussions").and_then(|d| d.as_array()) {
        Some(arr)
    } else {
        val.get("faqs").and_then(|d| d.as_array())
    }?;

    let mut qa_chunks = Vec::new();
    for item in items.iter().take(500) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let q = obj
            .get("question")
            .or_else(|| obj.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let a = obj
            .get("answer")
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("body").and_then(|b| b.as_str()))
            })
            .or_else(|| obj.get("resolution").and_then(|v| v.as_str()))
            .unwrap_or("")
            .trim();
        if q.len() >= 8 && a.len() >= 8 {
            let body = obj
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let mut lines_buf = vec![(1, format!("Q: {}", truncate_str(q, 240)))];
            if !body.is_empty() && body != q {
                lines_buf.push((1, format!("Context: {}", truncate_str(body, 220))));
            }
            lines_buf.push((1, format!("A: {}", truncate_str(a, 460))));
            qa_chunks.push(RawChunk {
                file_id,
                start_line: 1,
                end_line: 1,
                kind: ChunkKind::Faq,
                scope: format!("FAQ :: {}", truncate_str(q, 80)),
                text: encode_numbered_lines(&lines_buf),
            });
        }
    }
    if !qa_chunks.is_empty() {
        Some(qa_chunks)
    } else {
        None
    }
}

fn extract_readme_summary(lines: &[String]) -> Option<String> {
    let mut para = Vec::new();
    let mut in_comment = false;
    for raw in lines {
        let trimmed = raw.trim();
        if trimmed.contains("<!--") {
            in_comment = true;
        }
        if in_comment {
            if trimmed.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        let cleaned = clean_markdown_line(trimmed);
        let c = cleaned.trim();
        if c.is_empty() || c.starts_with('#') || c.starts_with("```") || c.starts_with('|') {
            if !para.is_empty() {
                break;
            }
            continue;
        }
        if trimmed.starts_with("[![")
            || trimmed.starts_with("![")
            || trimmed.starts_with("<img")
            || trimmed.starts_with("<p ")
            || trimmed.starts_with("</p>")
        {
            continue;
        }
        if c.len() >= 25 {
            para.push(c.to_string());
            if para.join(" ").len() >= 220 {
                break;
            }
        }
    }
    if para.is_empty() {
        None
    } else {
        let mut s = para.join(" ");
        if s.len() > 280 {
            s.truncate(280);
        }
        Some(s)
    }
}

pub fn clean_markdown_line(line: &str) -> String {
    let mut s = line.trim().to_string();
    if s == "[redacted]" {
        return String::new();
    }
    while let Some(start) = s.find("![") {
        if let Some(mid) = s[start + 2..].find("](") {
            let alt_end = start + 2 + mid;
            if let Some(end) = s[alt_end + 2..].find(')') {
                let close = alt_end + 2 + end;
                s.replace_range(start..=close, "");
                continue;
            }
        }
        break;
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(mid_rel) = s[i + 1..].find("](") {
                let label = &s[i + 1..i + 1 + mid_rel];
                let url_start = i + 1 + mid_rel + 2;
                if let Some(end_rel) = s[url_start..].find(')') {
                    let url = &s[url_start..url_start + end_rel];
                    out.push_str(label);
                    if let Some(tail) = url.trim_end_matches('/').rsplit('/').next() {
                        let tail_clean = tail.split('#').next().unwrap_or(tail);
                        if !tail_clean.is_empty()
                            && tail_clean.len() <= 40
                            && !label
                                .to_ascii_lowercase()
                                .contains(&tail_clean.to_ascii_lowercase())
                            && tail_clean.chars().any(|c| c.is_ascii_alphabetic())
                        {
                            out.push_str(" (");
                            out.push_str(tail_clean);
                            out.push(')');
                        }
                    }
                    i = url_start + end_rel + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    strip_html_tags_preserving_attrs(&out)
}

pub fn strip_html_tags_preserving_attrs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '<' {
            let rest = &input[idx..];
            if rest.starts_with("<!--") {
                if let Some(end_c) = rest.find("-->") {
                    for _ in 0..(end_c + 3 - 1) {
                        chars.next();
                    }
                    continue;
                }
            }
            if let Some(gt_rel) = rest.find('>') {
                let tag_body = &rest[1..gt_rel];
                for attr in [
                    "label=",
                    "placeholder=",
                    "description=",
                    "helperText=",
                    "title=",
                    "aria-label=",
                    "data-label=",
                ] {
                    if let Some(apos) = tag_body.find(attr) {
                        let after = &tag_body[apos + attr.len()..];
                        let q = after.chars().next().unwrap_or(' ');
                        if q == '"' || q == '\'' {
                            if let Some(end_q) = after[1..].find(q) {
                                let val = after[1..1 + end_q].trim();
                                if !val.is_empty() && !val.chars().all(|c| c == '•' || c == '*') {
                                    if !out.ends_with(' ') && !out.is_empty() {
                                        out.push(' ');
                                    }
                                    out.push_str(&format!(
                                        "[{}: {}] ",
                                        attr.trim_end_matches('='),
                                        val
                                    ));
                                }
                            }
                        }
                    }
                }
                let advance_to = idx + gt_rel;
                while let Some(&(next_idx, _)) = chars.peek() {
                    if next_idx <= advance_to {
                        chars.next();
                    } else {
                        break;
                    }
                }
                if !out.ends_with(' ') && !out.is_empty() {
                    out.push(' ');
                }
                continue;
            }
        }
        out.push(ch);
    }
    decode_basic_entities(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&mdash;", "—")
        .replace("&ndash;", "–")
}

/// Parses Markdown docs while preserving heading breadcrumbs, propagating table headers,
/// AND auto-promoting `### Question?` / FAQ sections into first-class `ChunkKind::Faq` cards!
fn chunk_markdown_with_auto_faq(file_id: u32, lines: &[String]) -> Vec<RawChunk> {
    let mut chunks = Vec::new();
    let mut headings: Vec<(usize, String)> = Vec::new();
    let mut buf: Vec<(u32, String)> = Vec::new();
    let mut buf_chars = 0usize;
    let mut in_fence = false;
    let mut active_table_header: Option<String> = None;
    let mut prev_table_candidate: Option<String> = None;

    let flush = |buf: &mut Vec<(u32, String)>,
                 buf_chars: &mut usize,
                 headings: &[(usize, String)],
                 chunks: &mut Vec<RawChunk>| {
        if buf.is_empty() {
            return;
        }
        let start_line = buf.first().unwrap().0;
        let end_line = buf.last().unwrap().0;
        let scope = headings
            .iter()
            .map(|(_, h)| h.as_str())
            .collect::<Vec<_>>()
            .join(" > ");

        // Promote sections whose leaf heading is a question (`?`) or inside a `FAQ` / `Troubleshooting` section!
        let is_faq_section = headings.last().map(|(_, h)| h.ends_with('?')).unwrap_or(false)
            || headings.iter().any(|(_, h)| {
                let l = h.to_ascii_lowercase();
                l.contains("faq") || l.contains("frequently asked") || l.contains("troubleshoot")
            });

        let plain_len: usize = buf.iter().map(|(_, l)| l.trim().len()).sum();
        if plain_len >= 12 {
            let mut card_buf = buf.clone();
            if is_faq_section {
                if let Some((_, leaf_q)) = headings.last() {
                    if leaf_q.ends_with('?') {
                        card_buf.insert(0, (start_line, format!("Q: {}", leaf_q)));
                    }
                }
            }
            chunks.push(RawChunk {
                file_id,
                start_line,
                end_line,
                kind: if is_faq_section { ChunkKind::Faq } else { ChunkKind::Doc },
                scope,
                text: encode_numbered_lines(&card_buf),
            });
        }
        buf.clear();
        *buf_chars = 0;
    };

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed == "[redacted]" {
            flush(&mut buf, &mut buf_chars, &headings, &mut chunks);
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && trimmed.starts_with('#') {
            let hashes = trimmed.chars().take_while(|&c| c == '#').count();
            if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
                active_table_header = None;
                prev_table_candidate = None;
                flush(&mut buf, &mut buf_chars, &headings, &mut chunks);
                let title = clean_markdown_line(trimmed[hashes..].trim());
                while let Some(&(lvl, _)) = headings.last() {
                    if lvl >= hashes {
                        headings.pop();
                    } else {
                        break;
                    }
                }
                if !title.is_empty() {
                    headings.push((hashes, truncate_str(&title, 90)));
                }
                continue;
            }
        }

        let is_pipe_row = !in_fence && trimmed.contains('|');
        if is_pipe_row {
            let is_sep = trimmed
                .chars()
                .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
                && trimmed.contains("---");
            if is_sep {
                if let Some(hdr) = prev_table_candidate.take() {
                    active_table_header = Some(hdr);
                }
                continue;
            }
        } else if trimmed.is_empty() {
            active_table_header = None;
            prev_table_candidate = None;
        }

        let cleaned = if in_fence {
            trimmed.to_string()
        } else {
            clean_markdown_line(trimmed)
        };
        let cleaned_trim = cleaned.trim().trim_matches('|').trim();
        if cleaned_trim.is_empty() {
            if buf_chars >= 480 {
                flush(&mut buf, &mut buf_chars, &headings, &mut chunks);
            }
            continue;
        }
        if is_pipe_row && active_table_header.is_none() {
            prev_table_candidate = Some(truncate_str(cleaned_trim, 320));
        }
        let line_str = truncate_str(cleaned_trim, 380);
        if buf.is_empty() && is_pipe_row {
            if let Some(ref hdr) = active_table_header {
                if hdr != &line_str {
                    buf_chars += hdr.len() + 1;
                    buf.push((line_no, hdr.clone()));
                }
            }
        }
        buf_chars += line_str.len() + 1;
        buf.push((line_no, line_str));
        if buf_chars >= 920 || buf.len() >= 22 {
            flush(&mut buf, &mut buf_chars, &headings, &mut chunks);
        }
    }
    flush(&mut buf, &mut buf_chars, &headings, &mut chunks);
    chunks
}

fn chunk_html_ui(file_id: u32, lines: &[String]) -> Vec<RawChunk> {
    let mut chunks = Vec::new();
    let mut current_heading = String::new();
    let mut buf: Vec<(u32, String)> = Vec::new();
    let mut buf_chars = 0usize;
    let mut multi_tag_buf = String::new();
    let mut multi_tag_line = 1u32;

    let flush = |buf: &mut Vec<(u32, String)>,
                 buf_chars: &mut usize,
                 heading: &str,
                 chunks: &mut Vec<RawChunk>| {
        if buf.is_empty() {
            return;
        }
        let start = buf.first().unwrap().0;
        let end = buf.last().unwrap().0;
        let plain_len: usize = buf.iter().map(|(_, s)| s.trim().len()).sum();
        if plain_len >= 12 {
            chunks.push(RawChunk {
                file_id,
                start_line: start,
                end_line: end,
                kind: ChunkKind::Ui,
                scope: heading.to_string(),
                text: encode_numbered_lines(buf),
            });
        }
        buf.clear();
        *buf_chars = 0;
    };

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[redacted]" {
            continue;
        }

        let effective_line;
        let effective_no;
        if !multi_tag_buf.is_empty() {
            multi_tag_buf.push(' ');
            multi_tag_buf.push_str(trimmed);
            if multi_tag_buf.matches('<').count() <= multi_tag_buf.matches('>').count()
                || multi_tag_buf.len() > 800
            {
                effective_line = std::mem::take(&mut multi_tag_buf);
                effective_no = multi_tag_line;
            } else {
                continue;
            }
        } else if trimmed.contains('<') && trimmed.matches('<').count() > trimmed.matches('>').count() {
            multi_tag_buf = trimmed.to_string();
            multi_tag_line = line_no;
            continue;
        } else {
            effective_line = trimmed.to_string();
            effective_no = line_no;
        }

        let lower = effective_line.to_ascii_lowercase();
        if lower.starts_with("<script")
            || lower.starts_with("<style")
            || lower.starts_with("<svg")
            || lower.starts_with("<path ")
        {
            continue;
        }
        let is_heading = lower.contains("<h1")
            || lower.contains("<h2")
            || lower.contains("<h3")
            || lower.contains("<h4")
            || lower.contains("<legend");
        let cleaned = strip_html_tags_preserving_attrs(&effective_line);
        if cleaned.len() < 3 {
            continue;
        }
        if is_heading && cleaned.len() <= 100 {
            if buf_chars >= 260 {
                flush(&mut buf, &mut buf_chars, &current_heading, &mut chunks);
            }
            current_heading = cleaned.clone();
        }
        let line_str = truncate_str(&cleaned, 360);
        buf_chars += line_str.len() + 1;
        buf.push((effective_no, line_str));
        if buf_chars >= 980 || buf.len() >= 24 {
            flush(&mut buf, &mut buf_chars, &current_heading, &mut chunks);
        }
    }
    flush(&mut buf, &mut buf_chars, &current_heading, &mut chunks);
    chunks
}

/// Extracts JSX/TSX UI sections. When `surface_only` is true (`--depth surface`),
/// strips 100% of TypeScript code/logic lines and retains ONLY human-visible UI labels, copy, and placeholders!
fn chunk_jsx_ui(
    file_id: u32,
    lines: &[String],
    symbols: &mut Vec<String>,
    surface_only: bool,
) -> Vec<RawChunk> {
    let mut chunks = Vec::new();
    let mut component = String::new();
    let mut section = String::new();
    let mut buf: Vec<(u32, String)> = Vec::new();
    let mut buf_chars = 0usize;

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[redacted]" || trimmed.starts_with("import ") {
            continue;
        }
        if let Some(sym) = detect_code_symbol(trimmed) {
            if !symbols.contains(&sym) {
                symbols.push(sym.clone());
            }
            if buf_chars >= 260 {
                let scope = if surface_only {
                    section.clone()
                } else {
                    format_scope(&component, &section)
                };
                emit_window_chunk(file_id, ChunkKind::Ui, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
            }
            component = sym;
            if surface_only {
                continue;
            }
        }
        if trimmed.starts_with("{/*") && trimmed.ends_with("*/}") && trimmed.len() <= 90 {
            let comment_title = trimmed
                .trim_start_matches("{/*")
                .trim_end_matches("*/}")
                .trim()
                .to_string();
            if !comment_title.is_empty() {
                if buf_chars >= 120 {
                    let scope = if surface_only {
                        section.clone()
                    } else {
                        format_scope(&component, &section)
                    };
                    emit_window_chunk(file_id, ChunkKind::Ui, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
                }
                section = comment_title;
            }
            if surface_only {
                continue;
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("<h1")
            || lower.starts_with("<h2")
            || lower.starts_with("<h3")
            || lower.starts_with("<h4")
        {
            if buf_chars >= 140 {
                let scope = if surface_only {
                    section.clone()
                } else {
                    format_scope(&component, &section)
                };
                emit_window_chunk(file_id, ChunkKind::Ui, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
            }
            let h = strip_html_tags_preserving_attrs(trimmed);
            if (3..=80).contains(&h.len()) {
                section = h;
            }
        }
        if matches!(
            trimmed,
            "{" | "}" | "};" | ");" | ")" | "</>" | "</div>" | "</section>" | "</span>" | "</p>"
        ) || lower.starts_with("<svg")
            || lower.starts_with("<path d=")
            || lower.starts_with("</svg")
        {
            continue;
        }
        let cleaned = clean_jsx_line(trimmed, surface_only);
        if cleaned.len() < 3 {
            continue;
        }
        let line_str = truncate_str(&cleaned, 360);
        buf_chars += line_str.len() + 1;
        buf.push((line_no, line_str));
        if buf_chars >= 1050 || buf.len() >= 28 {
            let scope = if surface_only {
                section.clone()
            } else {
                format_scope(&component, &section)
            };
            emit_window_chunk(file_id, ChunkKind::Ui, &scope, &mut buf, &mut buf_chars, &mut chunks, true);
        }
    }
    let scope = if surface_only {
        section
    } else {
        format_scope(&component, &section)
    };
    emit_window_chunk(file_id, ChunkKind::Ui, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
    chunks
}

fn clean_jsx_line(line: &str, surface_only: bool) -> String {
    let trimmed = line.trim();
    for noisy_prefix in [
        "className=",
        "style=",
        "variant=",
        "size=",
        "color=",
        "onClick=",
        "onBlur=",
        "onFocus=",
        "onChange=",
        "onValueChange=",
        "onSelectionChange=",
        "onPress=",
        "value={",
        "defaultValue={",
        "isSelected={",
        "isDisabled={",
        "startContent={",
        "endContent={",
        "ref={",
        "autoComplete=",
        "spellCheck=",
        "initial={{",
        "animate={{",
        "exit={{",
        "transition={{",
        "key=",
    ] {
        if trimmed.starts_with(noisy_prefix) {
            return String::new();
        }
    }
    if surface_only {
        // In proprietary Surface tier, reject all raw JS/TS logic statements!
        for code_prefix in [
            "const ", "let ", "var ", "function ", "export ", "interface ", "type ", "return ",
            "if (", "else ", "switch ", "case ", "try ", "catch ", "await ", "async ", "//",
        ] {
            if trimmed.starts_with(code_prefix) {
                return String::new();
            }
        }
        if trimmed.contains("=>") || trimmed.starts_with('{') || trimmed.ends_with(';') {
            return String::new();
        }
    }
    if matches!(
        trimmed,
        "<div>" | "<div >" | "<span>" | "<span >" | "<p>" | "<p >" | "/>" | ">"
    ) {
        return String::new();
    }
    let mut s = if trimmed.contains('<') && trimmed.matches('<').count() == trimmed.matches('>').count() {
        strip_html_tags_preserving_attrs(trimmed)
    } else {
        let mut tmp = trimmed.to_string();
        for attr in ["className=\"", "class=\""] {
            while let Some(pos) = tmp.find(attr) {
                let val_start = pos + attr.len();
                if let Some(end) = tmp[val_start..].find('"') {
                    tmp.replace_range(pos..=val_start + end, "");
                } else {
                    break;
                }
            }
        }
        for prop in ["label=\"", "placeholder=\"", "description=\"", "helperText=\"", "title=\""] {
            if let Some(pos) = tmp.find(prop) {
                let vstart = pos + prop.len();
                if let Some(end) = tmp[vstart..].find('"') {
                    let pname = prop.trim_end_matches("=\"");
                    let pval = &tmp[vstart..vstart + end];
                    if !pval.chars().all(|c| c == '•' || c == '*') {
                        return format!("[{}: {}]", pname, pval);
                    }
                    return String::new();
                }
            }
        }
        if tmp.starts_with('<') && !tmp.contains('"') && !tmp.contains('\'') {
            return String::new();
        }
        if surface_only && (tmp.contains('{') || tmp.contains('}') || tmp.starts_with('<')) {
            return String::new();
        }
        tmp
    };
    s = decode_basic_entities(&s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if matches!(
        s.as_str(),
        "<div >" | "<span >" | "<p >" | "<h3 >" | "<h4 >" | "</h3>" | "</h4>"
    ) {
        return String::new();
    }
    s
}

/// Compile-time Fact Card extractor from code!
/// Emits atomic `ChunkKind::FactCard` entries for:
/// 1. Public HTTP/API Routes + Auth attributes + Doc-summaries (zero implementation bodies!)
/// 2. Numeric clamp/range constraints (`Math.Clamp(..., min, max)`)
/// 3. User-visible log warning/error templates (`LogWarning("...")`, `LogError("...")`)
fn extract_code_surface_cards_only(file_id: u32, lines: &[String]) -> Vec<RawChunk> {
    let mut cards = Vec::new();
    let mut recent_docs: Vec<String> = Vec::new();
    let mut route_prefix = String::new();
    let mut auth_badge = String::new();

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[redacted]" {
            continue;
        }

        // Collect doc-comments (`///` or `/**`) preceding public routes
        if let Some(doc) = trimmed.strip_prefix("///") {
            let clean = strip_html_tags_preserving_attrs(doc.trim());
            if !clean.is_empty() {
                recent_docs.push(clean);
                if recent_docs.len() > 4 {
                    recent_docs.remove(0);
                }
            }
            continue;
        }

        // Track controller/router-level base routes & authorization badges
        if let Some(rp) = parse_route_attribute(trimmed) {
            if rp.0 == "ROUTE" {
                route_prefix = rp.1;
                continue;
            } else {
                let full_route = join_routes(&route_prefix, &rp.1);
                let summary = recent_docs.join(" ");
                let auth_note = if auth_badge.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", auth_badge)
                };
                let desc = if summary.is_empty() {
                    format!("Endpoint: {} {}{}", rp.0, full_route, auth_note)
                } else {
                    format!("Endpoint: {} {}{}: {}", rp.0, full_route, auth_note, truncate_str(&summary, 280))
                };
                cards.push(RawChunk {
                    file_id,
                    start_line: line_no,
                    end_line: line_no,
                    kind: ChunkKind::FactCard,
                    scope: format!("API :: {} {}", rp.0, full_route),
                    text: encode_numbered_lines(&[(line_no, desc)]),
                });
                recent_docs.clear();
                continue;
            }
        }

        if trimmed.starts_with("[Authorize") || trimmed.starts_with("@RequireAdmin") {
            auth_badge = if trimmed.to_ascii_lowercase().contains("admin")
                || trimmed.to_ascii_lowercase().contains("elevation")
            {
                "Requires Admin".to_string()
            } else {
                "Authenticated".to_string()
            };
            continue;
        }
        if trimmed.starts_with("[AllowAnonymous") {
            auth_badge = "Public / Anonymous".to_string();
            continue;
        }

        // Numeric Clamp / Limit Fact Cards (e.g. `maxPlayers = Math.Clamp(mp, 2, 8);` or `.clamp(2, 8)`)
        if let Some(clamp_card) = detect_clamp_fact_card(trimmed) {
            cards.push(RawChunk {
                file_id,
                start_line: line_no,
                end_line: line_no,
                kind: ChunkKind::FactCard,
                scope: "Limits & Defaults".to_string(),
                text: encode_numbered_lines(&[(line_no, clamp_card)]),
            });
        }

        // User-facing Warning / Error message templates for troubleshooting!
        if let Some(err_card) = detect_log_or_error_template(trimmed) {
            cards.push(RawChunk {
                file_id,
                start_line: line_no,
                end_line: line_no,
                kind: ChunkKind::FactCard,
                scope: "Troubleshooting & Logs".to_string(),
                text: encode_numbered_lines(&[(line_no, err_card)]),
            });
        }

        if !trimmed.starts_with('[') && !trimmed.starts_with('@') && !trimmed.starts_with("//") {
            recent_docs.clear();
        }
    }
    cards
}

fn parse_route_attribute(trimmed: &str) -> Option<(&'static str, String)> {
    // C# ASP.NET `[HttpGet("...")]`, `[Route("...")]` & Python FastAPI/Flask `@app.get("...")`
    for (prefix, verb) in [
        ("[HttpGet", "GET"),
        ("[HttpPost", "POST"),
        ("[HttpPut", "PUT"),
        ("[HttpDelete", "DELETE"),
        ("[HttpPatch", "PATCH"),
        ("[Route(", "ROUTE"),
        ("@app.get(", "GET"),
        ("@app.post(", "POST"),
        ("@router.get(", "GET"),
        ("@router.post(", "POST"),
    ] {
        if trimmed.starts_with(prefix) {
            let path = extract_first_quoted(trimmed).unwrap_or_default();
            return Some((verb, path));
        }
    }
    None
}

fn join_routes(prefix: &str, sub: &str) -> String {
    match (prefix.trim_matches('/'), sub.trim_matches('/')) {
        ("", "") => "/".to_string(),
        (p, "") => format!("/{}", p),
        ("", s) => format!("/{}", s),
        (p, s) => format!("/{}/{}", p, s),
    }
}

fn detect_clamp_fact_card(trimmed: &str) -> Option<String> {
    let lower = trimmed.to_ascii_lowercase();
    let pos = lower.find("math.clamp(").or_else(|| lower.find(".clamp("))?;
    let open_paren = pos + trimmed[pos..].find('(')?;
    let close_paren = open_paren + trimmed[open_paren..].find(')')?;
    let args: Vec<&str> = trimmed[open_paren + 1..close_paren]
        .split(',')
        .map(|s| s.trim())
        .collect();
    let (min_v, max_v) = if lower[pos..].starts_with("math.clamp(") && args.len() == 3 {
        (args[1], args[2])
    } else if args.len() == 2 {
        (args[0], args[1])
    } else {
        return None;
    };
    if !min_v.chars().all(|c| c.is_ascii_digit() || c == '.')
        || !max_v.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return None;
    }
    let lhs = trimmed
        .split('=')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .last()
        .unwrap_or("value");
    let human_lhs = humanize_identifier(lhs);
    Some(format!(
        "Constraint / Limit: {} ({}) minimum is {} and maximum is {} (range {} to {}).",
        human_lhs, lhs, min_v, max_v, min_v, max_v
    ))
}

fn detect_log_or_error_template(trimmed: &str) -> Option<String> {
    for marker in ["LogWarning(", "LogError(", "LogCritical(", "console.error("] {
        if trimmed.contains(marker) {
            if let Some(msg) = extract_first_quoted(trimmed) {
                if msg.len() >= 18 && msg.chars().any(|c| c.is_ascii_alphabetic()) {
                    return Some(format!("Log / Diagnostic Message: \"{}\"", truncate_str(&msg, 240)));
                }
            }
        }
    }
    None
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let qpos = s.find('"')?;
    let after = &s[qpos + 1..];
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// Extracts ONLY public/exported type declarations and function signatures + docstrings (`--depth contracts`),
/// completely omitting implementation bodies!
fn extract_code_public_contracts(
    file_id: u32,
    lines: &[String],
    symbols: &mut Vec<String>,
) -> Vec<RawChunk> {
    let mut chunks = Vec::new();
    let mut doc_buf: Vec<(u32, String)> = Vec::new();
    let mut current_type = String::new();
    let mut in_public_type_body = false;
    let mut type_brace_depth: i32 = 0;
    let mut type_lines: Vec<(u32, String)> = Vec::new();

    let flush_type = |type_name: &str,
                      tlines: &mut Vec<(u32, String)>,
                      chunks: &mut Vec<RawChunk>| {
        if tlines.is_empty() {
            return;
        }
        let s = tlines.first().unwrap().0;
        let e = tlines.last().unwrap().0;
        chunks.push(RawChunk {
            file_id,
            start_line: s,
            end_line: e,
            kind: ChunkKind::Signature,
            scope: type_name.to_string(),
            text: encode_numbered_lines(tlines),
        });
        tlines.clear();
    };

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[redacted]" {
            continue;
        }
        if trimmed.starts_with("///") || trimmed.starts_with("/**") || trimmed.starts_with("* ") {
            let clean = clean_code_line(trimmed);
            if !clean.is_empty() {
                doc_buf.push((line_no, truncate_str(&clean, 280)));
                if doc_buf.len() > 6 {
                    doc_buf.remove(0);
                }
            }
            continue;
        }

        let is_public_decl = trimmed.starts_with("pub ")
            || trimmed.starts_with("public ")
            || trimmed.starts_with("export ");

        if is_public_decl {
            if let Some((is_type, sym)) = detect_typed_symbol(trimmed) {
                if !symbols.contains(&sym) {
                    symbols.push(sym.clone());
                }
                if is_type {
                    flush_type(&current_type, &mut type_lines, &mut chunks);
                    current_type = sym.clone();
                    type_lines.append(&mut doc_buf);
                    let sig_only = trimmed
                        .split('{')
                        .next()
                        .unwrap_or(trimmed)
                        .trim()
                        .to_string();
                    type_lines.push((line_no, truncate_str(&sig_only, 300)));
                    let opens = trimmed.chars().filter(|&c| c == '{').count() as i32;
                    let closes = trimmed.chars().filter(|&c| c == '}').count() as i32;
                    type_brace_depth = opens - closes;
                    in_public_type_body = type_brace_depth > 0;
                    if !in_public_type_body {
                        flush_type(&current_type, &mut type_lines, &mut chunks);
                    }
                    continue;
                } else {
                    let sig_only = trimmed
                        .split('{')
                        .next()
                        .unwrap_or(trimmed)
                        .split("=>")
                        .next()
                        .unwrap_or(trimmed)
                        .trim()
                        .trim_end_matches(';')
                        .to_string();
                    let mut entry_lines = std::mem::take(&mut doc_buf);
                    let start = entry_lines.first().map(|x| x.0).unwrap_or(line_no);
                    entry_lines.push((line_no, truncate_str(&sig_only, 300)));
                    let scope = if current_type.is_empty() {
                        sym
                    } else {
                        format!("{} :: {}", current_type, sym)
                    };
                    chunks.push(RawChunk {
                        file_id,
                        start_line: start,
                        end_line: line_no,
                        kind: ChunkKind::Signature,
                        scope,
                        text: encode_numbered_lines(&entry_lines),
                    });
                    continue;
                }
            }
        }

        // Capture public struct/interface/enum fields inside an open public type block (Depth = 1)
        if in_public_type_body {
            if type_brace_depth == 1
                && !trimmed.starts_with("fn ")
                && !trimmed.starts_with("private ")
                && !trimmed.contains('=')
                && (is_public_decl
                    || (trimmed.contains(':') && !trimmed.contains('(') && trimmed.len() <= 140)
                    || (trimmed.ends_with(',') && !trimmed.contains('(') && trimmed.len() <= 80))
            {
                type_lines.append(&mut doc_buf);
                type_lines.push((line_no, truncate_str(trimmed, 240)));
            }
            let opens = trimmed.chars().filter(|&c| c == '{').count() as i32;
            let closes = trimmed.chars().filter(|&c| c == '}').count() as i32;
            type_brace_depth += opens - closes;
            if type_brace_depth <= 0 || type_lines.len() >= 24 {
                in_public_type_body = type_brace_depth > 0;
                flush_type(&current_type, &mut type_lines, &mut chunks);
            }
            continue;
        }

        doc_buf.clear();
    }
    flush_type(&current_type, &mut type_lines, &mut chunks);
    chunks
}

fn chunk_structured_config(
    file_id: u32,
    lang: &str,
    lines: &[String],
    raw_content: &str,
) -> Vec<RawChunk> {
    if lang == "json" {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_content) {
            let mut flat = Vec::new();
            flatten_json_value("", &val, &mut flat, 0);
            if !flat.is_empty() {
                let mut chunks = Vec::new();
                let mut buf = Vec::new();
                let mut chars = 0usize;
                let total_lines = lines.len().max(1) as u32;
                for item in flat {
                    chars += item.len() + 1;
                    buf.push(item);
                    if chars >= 750 || buf.len() >= 18 {
                        let (s_line, e_line) = locate_line_span(lines, &buf, total_lines);
                        let numbered: Vec<(u32, String)> =
                            buf.iter().map(|s| (s_line, s.clone())).collect();
                        chunks.push(RawChunk {
                            file_id,
                            start_line: s_line,
                            end_line: e_line,
                            kind: ChunkKind::Config,
                            scope: "json".to_string(),
                            text: encode_numbered_lines(&numbered),
                        });
                        buf.clear();
                        chars = 0;
                    }
                }
                if !buf.is_empty() {
                    let (s_line, e_line) = locate_line_span(lines, &buf, total_lines);
                    let numbered: Vec<(u32, String)> =
                        buf.iter().map(|s| (s_line, s.clone())).collect();
                    chunks.push(RawChunk {
                        file_id,
                        start_line: s_line,
                        end_line: e_line,
                        kind: ChunkKind::Config,
                        scope: "json".to_string(),
                        text: encode_numbered_lines(&numbered),
                    });
                }
                return chunks;
            }
        }
    }

    let mut chunks = Vec::new();
    let mut section = String::new();
    let mut buf: Vec<(u32, String)> = Vec::new();
    let mut buf_chars = 0usize;

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[redacted]" {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() <= 80 {
            section = trimmed.trim_matches(&['[', ']'][..]).to_string();
        } else if !raw.starts_with(' ')
            && !raw.starts_with('\t')
            && trimmed.ends_with(':')
            && !trimmed.starts_with('#')
        {
            section = trimmed.trim_end_matches(':').to_string();
        }
        let cleaned = if lang == "xml" {
            trimmed.to_string()
        } else {
            truncate_str(trimmed, 340)
        };
        buf_chars += cleaned.len() + 1;
        buf.push((line_no, cleaned));
        if buf_chars >= 780 || buf.len() >= 20 {
            emit_window_chunk(file_id, ChunkKind::Config, &section, &mut buf, &mut buf_chars, &mut chunks, false);
        }
    }
    emit_window_chunk(file_id, ChunkKind::Config, &section, &mut buf, &mut buf_chars, &mut chunks, false);
    chunks
}

fn flatten_json_value(
    prefix: &str,
    val: &serde_json::Value,
    out: &mut Vec<String>,
    depth: usize,
) {
    if out.len() >= 400 || depth > 8 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.to_string()
                } else {
                    format!("{}.{}", prefix, k)
                };
                flatten_json_value(&next, v, out, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return;
            }
            let all_scalar = arr.iter().all(|x| !x.is_object() && !x.is_array());
            if all_scalar {
                let joined = arr
                    .iter()
                    .take(24)
                    .map(scalar_to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                if !joined.is_empty() {
                    out.push(format!("{}: [{}]", prefix, truncate_str(&joined, 300)));
                }
            } else {
                for (idx, item) in arr.iter().take(30).enumerate() {
                    let next = format!("{}[{}]", prefix, idx);
                    flatten_json_value(&next, item, out, depth + 1);
                }
            }
        }
        other => {
            let s = scalar_to_string(other);
            if !s.is_empty() && s != "[redacted]" {
                out.push(format!("{}: {}", prefix, truncate_str(&s, 280)));
            }
        }
    }
}

fn scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => scrub_line_with_policy(s, &[], false).0,
        _ => String::new(),
    }
}

fn locate_line_span(lines: &[String], entries: &[String], total_lines: u32) -> (u32, u32) {
    let mut min_line = u32::MAX;
    let mut max_line = 1u32;
    for entry in entries.iter().take(4) {
        if let Some((key_path, _)) = entry.split_once(':') {
            let leaf = key_path
                .rsplit('.')
                .next()
                .unwrap_or(key_path)
                .split('[')
                .next()
                .unwrap_or(key_path);
            if leaf.len() >= 2 {
                let needle = format!("\"{}\"", leaf);
                for (idx, raw) in lines.iter().enumerate() {
                    if raw.contains(&needle) {
                        let ln = (idx + 1) as u32;
                        min_line = min_line.min(ln);
                        max_line = max_line.max(ln);
                        break;
                    }
                }
            }
        }
    }
    if min_line == u32::MAX {
        (1, total_lines.min(20))
    } else {
        (min_line, max_line.max(min_line))
    }
}

fn chunk_source_code(
    file_id: u32,
    code_kind: ChunkKind,
    lines: &[String],
    symbols: &mut Vec<String>,
) -> Vec<RawChunk> {
    let mut chunks = Vec::new();
    let mut current_type = String::new();
    let mut current_member = String::new();
    let mut pending_attrs_or_docs: Vec<(u32, String)> = Vec::new();
    let mut buf: Vec<(u32, String)> = Vec::new();
    let mut buf_chars = 0usize;

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw.trim();
        // Skip leading license/copyright header noise in first 25 lines
        if line_no <= 25 && is_license_boilerplate_line(trimmed) {
            continue;
        }
        if trimmed.is_empty() {
            if buf_chars >= 520 {
                let scope = format_scope(&current_type, &current_member);
                emit_window_chunk(file_id, code_kind, &scope, &mut buf, &mut buf_chars, &mut chunks, true);
            }
            continue;
        }
        if trimmed == "[redacted]"
            || trimmed.starts_with("using ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("#region")
            || trimmed.starts_with("#endregion")
            || trimmed.starts_with("package ")
            || trimmed.starts_with("namespace ")
        {
            continue;
        }

        let is_doc_or_attr = trimmed.starts_with("///")
            || trimmed.starts_with("//")
            || trimmed.starts_with("/**")
            || trimmed.starts_with("* ")
            || (trimmed.starts_with('#') && !trimmed.starts_with("#include"))
            || (trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() <= 120)
            || trimmed.starts_with('@');

        if let Some((is_type, sym)) = detect_typed_symbol(trimmed) {
            if !symbols.contains(&sym) {
                symbols.push(sym.clone());
            }
            if !buf.is_empty() && buf_chars >= 180 {
                let scope = format_scope(&current_type, &current_member);
                emit_window_chunk(file_id, code_kind, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
            }
            if is_type {
                current_type = sym;
                current_member.clear();
            } else {
                current_member = sym;
            }
            for (pln, ptxt) in pending_attrs_or_docs.drain(..) {
                buf_chars += ptxt.len() + 1;
                buf.push((pln, ptxt));
            }
        } else if is_doc_or_attr && buf.is_empty() {
            let clean_doc = clean_code_line(trimmed);
            if !clean_doc.is_empty() {
                pending_attrs_or_docs.push((line_no, truncate_str(&clean_doc, 320)));
                if pending_attrs_or_docs.len() > 10 {
                    for (pln, ptxt) in pending_attrs_or_docs.drain(..) {
                        buf_chars += ptxt.len() + 1;
                        buf.push((pln, ptxt));
                    }
                }
            }
            continue;
        } else if !pending_attrs_or_docs.is_empty() {
            for (pln, ptxt) in pending_attrs_or_docs.drain(..) {
                buf_chars += ptxt.len() + 1;
                buf.push((pln, ptxt));
            }
        }

        if matches!(trimmed, "{" | "}" | "};") {
            continue;
        }
        let cleaned = clean_code_line(trimmed);
        if cleaned.len() < 2 {
            continue;
        }
        let line_str = truncate_str(&cleaned, 340);
        buf_chars += line_str.len() + 1;
        buf.push((line_no, line_str));

        if buf_chars >= 1020 || buf.len() >= 26 {
            let scope = format_scope(&current_type, &current_member);
            emit_window_chunk(file_id, code_kind, &scope, &mut buf, &mut buf_chars, &mut chunks, true);
        }
    }

    for (pln, ptxt) in pending_attrs_or_docs.drain(..) {
        buf_chars += ptxt.len() + 1;
        buf.push((pln, ptxt));
    }
    let scope = format_scope(&current_type, &current_member);
    emit_window_chunk(file_id, code_kind, &scope, &mut buf, &mut buf_chars, &mut chunks, false);
    chunks
}

fn is_license_boilerplate_line(trimmed: &str) -> bool {
    if !(trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") || trimmed.starts_with('*')) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("spdx-license-identifier")
        || lower.contains("copyright (c)")
        || lower.contains("copyright ©")
        || lower.contains("all rights reserved")
        || lower.contains("licensed under the ")
        || lower.contains("permission is hereby granted, free of charge")
}

fn clean_code_line(trimmed: &str) -> String {
    let mut s = trimmed;
    if let Some(rest) = s.strip_prefix("///") {
        s = rest.trim();
        return strip_html_tags_preserving_attrs(s);
    }
    if let Some(rest) = s.strip_prefix("//") {
        return rest.trim().to_string();
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_scope(primary: &str, secondary: &str) -> String {
    match (!primary.is_empty(), !secondary.is_empty()) {
        (true, true) => format!("{} :: {}", primary, secondary),
        (true, false) => primary.to_string(),
        (false, true) => secondary.to_string(),
        (false, false) => String::new(),
    }
}

fn emit_window_chunk(
    file_id: u32,
    kind: ChunkKind,
    scope: &str,
    buf: &mut Vec<(u32, String)>,
    buf_chars: &mut usize,
    chunks: &mut Vec<RawChunk>,
    keep_overlap: bool,
) {
    if buf.is_empty() {
        return;
    }
    let start_line = buf.first().unwrap().0;
    let end_line = buf.last().unwrap().0;
    let plain_len: usize = buf.iter().map(|(_, s)| s.trim().len()).sum();
    if plain_len >= 12 {
        chunks.push(RawChunk {
            file_id,
            start_line,
            end_line,
            kind,
            scope: scope.to_string(),
            text: encode_numbered_lines(buf),
        });
    }
    if keep_overlap && buf.len() > 4 {
        let overlap_start = buf.len() - 3;
        let tail: Vec<(u32, String)> = buf[overlap_start..].to_vec();
        *buf_chars = tail.iter().map(|(_, s)| s.len() + 1).sum();
        *buf = tail;
    } else {
        buf.clear();
        *buf_chars = 0;
    }
}

fn detect_code_symbol(line: &str) -> Option<String> {
    detect_typed_symbol(line).map(|(_, s)| s)
}

fn detect_typed_symbol(line: &str) -> Option<(bool, String)> {
    let tokens: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | '<' | ':' | '{' | '=' | ';'))
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 2 {
        return None;
    }
    for (i, &tok) in tokens.iter().enumerate() {
        match tok {
            "class" | "struct" | "interface" | "enum" | "trait" | "impl" | "type" | "record" => {
                if let Some(&name) = tokens.get(i + 1) {
                    if is_valid_ident(name) {
                        return Some((true, name.to_string()));
                    }
                }
            }
            "fn" | "def" | "func" | "function" => {
                if let Some(&name) = tokens.get(i + 1) {
                    if is_valid_ident(name) {
                        return Some((false, name.to_string()));
                    }
                }
            }
            "const" | "let" if line.contains("=>") || line.contains("function") => {
                if let Some(&name) = tokens.get(i + 1) {
                    if is_valid_ident(name) {
                        let is_comp = name
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_uppercase())
                            .unwrap_or(false);
                        return Some((is_comp, name.to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    if (line.starts_with("public ")
        || line.starts_with("private ")
        || line.starts_with("protected ")
        || line.starts_with("internal ")
        || line.starts_with("async "))
        && line.contains('(')
        && !line.contains('=')
        && !line.ends_with(';')
    {
        let before_paren = line.split('(').next().unwrap_or("");
        if let Some(name) = before_paren.split_whitespace().last() {
            let clean = name.split('<').next().unwrap_or(name);
            if is_valid_ident(clean)
                && !matches!(clean, "if" | "for" | "foreach" | "while" | "switch" | "catch")
            {
                return Some((false, clean.to_string()));
            }
        }
    }
    None
}

fn is_valid_ident(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 80
        && s.chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}
