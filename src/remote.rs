use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use tar::Archive;

pub struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub fn create(prefix: &str) -> Result<Self, String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), ts));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed creating temp directory '{}': {}", dir.display(), e))?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct FetchedRemoteRepo {
    pub _guard: TempDirGuard,
    pub local_dir: PathBuf,
    pub inferred_slug: String,
    pub repo_url: Option<String>,
    pub resolved_sha: Option<String>,
    pub github_slug: Option<(String, String)>,
}

pub fn is_remote_git_source(source: &str) -> bool {
    let s = source.trim();
    s.starts_with("https://")
        || s.starts_with("http://")
        || s.starts_with("ssh://")
        || s.starts_with("git@")
        || s.starts_with("gh:")
        || s.ends_with(".git")
}

/// Parses `gh:owner/repo`, `https://github.com/owner/repo(.git)`, `https://github.com/owner/repo/tree/branch`,
/// or `git@github.com:owner/repo.git` into `(owner, repo, optional_branch)`.
pub fn parse_github_slug(input: &str) -> Option<(String, String, Option<String>)> {
    let s = input.trim().trim_end_matches('/');
    if let Some(rest) = s.strip_prefix("gh:") {
        let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 {
            let repo = parts[1].trim_end_matches(".git");
            return Some((parts[0].to_string(), repo.to_string(), None));
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix("git@github.com:") {
        let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 {
            let repo = parts[1].trim_end_matches(".git");
            return Some((parts[0].to_string(), repo.to_string(), None));
        }
        return None;
    }
    for prefix in ["https://github.com/", "http://github.com/"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 2 {
                let owner = parts[0].to_string();
                let repo = parts[1].trim_end_matches(".git").to_string();
                let branch = if parts.len() >= 4 && parts[2] == "tree" {
                    Some(parts[3..].join("/"))
                } else {
                    None
                };
                return Some((owner, repo, branch));
            }
        }
    }
    None
}

pub fn parse_owner_repo_pair(s: &str) -> Option<(String, String)> {
    if let Some((o, r, _)) = parse_github_slug(s) {
        return Some((o, r));
    }
    let parts: Vec<&str> = s.trim().trim_matches('/').split('/').collect();
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Some((
            parts[0].to_string(),
            parts[1].trim_end_matches(".git").to_string(),
        ))
    } else {
        None
    }
}

/// Fetches a remote repository without requiring `git` for GitHub HTTPS URLs,
/// falling back to `git clone --depth 1` for SSH or non-GitHub hosts.
pub fn fetch_remote_repo(
    source: &str,
    explicit_ref: Option<&str>,
    github_token: Option<&str>,
) -> Result<FetchedRemoteRepo, String> {
    let guard = TempDirGuard::create("lore_remote")?;
    let checkout_dir = guard.path.join("repo");

    if let Some((owner, repo, url_branch)) = parse_github_slug(source) {
        let is_ssh = source.trim().starts_with("git@") || source.trim().starts_with("ssh://");
        if !is_ssh {
            match fetch_github_tarball(
                &owner,
                &repo,
                explicit_ref.or(url_branch.as_deref()),
                github_token,
                &checkout_dir,
            ) {
                Ok(resolved_sha) => {
                    return Ok(FetchedRemoteRepo {
                        _guard: guard,
                        local_dir: checkout_dir,
                        inferred_slug: repo.to_ascii_lowercase(),
                        repo_url: Some(format!("https://github.com/{}/{}", owner, repo)),
                        resolved_sha,
                        github_slug: Some((owner, repo)),
                    });
                }
                Err(tar_err) => {
                    // If `git` is installed, fall back cleanly before failing
                    if Command::new("git").arg("--version").output().is_err() {
                        return Err(tar_err);
                    }
                }
            }
        }
    }

    // Generic `git clone --depth 1` fallback for GitLab, Gitea, Codeberg, SSH, or self-hosted Git
    let clone_url = if let Some((owner, repo, _)) = parse_github_slug(source) {
        if source.trim().starts_with("gh:") {
            format!("https://github.com/{}/{}.git", owner, repo)
        } else {
            source.trim().to_string()
        }
    } else {
        source.trim().to_string()
    };

    eprintln!("Cloning remote repository '{}' (shallow)...", clone_url);
    let mut cmd = Command::new("git");
    cmd.args(["clone", "--depth", "1"]);
    if let Some(r) = explicit_ref {
        if !r.is_empty() && r.len() < 40 {
            cmd.args(["--branch", r]);
        }
    }
    cmd.arg(&clone_url).arg(&checkout_dir);

    let output = cmd.output().map_err(|e| {
        format!(
            "Failed running 'git clone' for '{}': {} (install git or use a GitHub HTTPS URL)",
            clone_url, e
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git clone failed for '{}': {}", clone_url, stderr.trim()));
    }

    let resolved_sha = Command::new("git")
        .args(["-C", &checkout_dir.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()));

    let inferred_slug = clone_url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("pack")
        .trim_end_matches(".git")
        .to_ascii_lowercase();

    let repo_url = if clone_url.starts_with("https://") || clone_url.starts_with("http://") {
        Some(clone_url.trim_end_matches(".git").to_string())
    } else {
        None
    };
    let github_slug = parse_github_slug(&clone_url).map(|(o, r, _)| (o, r));

    Ok(FetchedRemoteRepo {
        _guard: guard,
        local_dir: checkout_dir,
        inferred_slug,
        repo_url,
        resolved_sha,
        github_slug,
    })
}

fn github_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build()
}

fn github_get_json(url: &str, token: Option<&str>) -> Result<serde_json::Value, String> {
    let agent = github_agent();
    let mut req = agent
        .get(url)
        .set("User-Agent", "lore-cli/1.0")
        .set("Accept", "application/vnd.github+json");
    if let Some(tok) = token {
        if !tok.trim().is_empty() {
            req = req.set("Authorization", &format!("Bearer {}", tok.trim()));
        }
    }
    let resp = req
        .call()
        .map_err(|e| format!("GitHub API request failed for '{}': {}", url, e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading GitHub API response: {}", e))?;
    serde_json::from_slice(&buf).map_err(|e| format!("Invalid GitHub API JSON: {}", e))
}

fn fetch_github_tarball(
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
    token: Option<&str>,
    dest_dir: &Path,
) -> Result<Option<String>, String> {
    // Resolve branch / commit SHA so permalink citations are exact
    let target_ref = match git_ref {
        Some(r) if !r.trim().is_empty() => r.trim().to_string(),
        _ => {
            let meta_url = format!("https://api.github.com/repos/{}/{}", owner, repo);
            let meta = github_get_json(&meta_url, token)?;
            meta["default_branch"]
                .as_str()
                .unwrap_or("main")
                .to_string()
        }
    };

    let resolved_sha = if target_ref.len() == 40 && target_ref.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(target_ref.clone())
    } else {
        let commit_url = format!(
            "https://api.github.com/repos/{}/{}/commits/{}",
            owner, repo, target_ref
        );
        github_get_json(&commit_url, token)
            .ok()
            .and_then(|v| v["sha"].as_str().map(|s| s.to_string()))
            .filter(|s| s.len() == 40)
    };

    let tarball_url = format!(
        "https://api.github.com/repos/{}/{}/tarball/{}",
        owner, repo, target_ref
    );
    eprintln!("Downloading GitHub archive {}/{} ({})...", owner, repo, target_ref);

    let agent = github_agent();
    let mut req = agent
        .get(&tarball_url)
        .set("User-Agent", "lore-cli/1.0")
        .set("Accept", "application/vnd.github+json");
    if let Some(tok) = token {
        if !tok.trim().is_empty() {
            req = req.set("Authorization", &format!("Bearer {}", tok.trim()));
        }
    }
    let resp = req
        .call()
        .map_err(|e| format!("Failed downloading GitHub tarball '{}': {}", tarball_url, e))?;

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Cannot create extract directory: {}", e))?;

    let gz = GzDecoder::new(BufReader::new(resp.into_reader()));
    let mut archive = Archive::new(gz);
    for entry_res in archive.entries().map_err(|e| format!("Tar read error: {}", e))? {
        let mut entry = entry_res.map_err(|e| format!("Tar entry error: {}", e))?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() {
            continue;
        }
        let Ok(entry_path) = entry.path() else {
            continue;
        };
        // Strip GitHub's top-level `<owner>-<repo>-<sha>/` prefix and reject any traversal
        let mut rel_parts = Vec::new();
        for (idx, comp) in entry_path.components().enumerate() {
            if idx == 0 {
                continue;
            }
            if let Component::Normal(seg) = comp {
                rel_parts.push(seg.to_os_string());
            } else {
                rel_parts.clear();
                break;
            }
        }
        if rel_parts.is_empty() {
            continue;
        }
        let mut out_path = dest_dir.to_path_buf();
        for p in rel_parts {
            out_path.push(p);
        }
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut out_f) = File::create(&out_path) {
            let _ = std::io::copy(&mut entry, &mut out_f);
        }
    }

    Ok(resolved_sha)
}

/// Fetches GitHub Issues (filtering out PRs) and formats them into Q&A JSON objects
/// that `try_parse_openapi_or_discussions_json` compiles into `ChunkKind::Faq` cards.
pub fn fetch_github_issues_faq(
    owner: &str,
    repo: &str,
    state: &str,
    max_issues: usize,
    token: Option<&str>,
) -> Result<Vec<serde_json::Value>, String> {
    let norm_state = match state.trim().to_ascii_lowercase().as_str() {
        "closed" | "open" | "all" => state.trim().to_ascii_lowercase(),
        "none" | "off" => return Ok(Vec::new()),
        other => {
            return Err(format!(
                "Invalid GitHub issues state '{}' (expected: closed, open, all, or none)",
                other
            ))
        }
    };

    let per_page = max_issues.clamp(1, 100);
    let url = format!(
        "https://api.github.com/repos/{}/{}/issues?state={}&sort=comments&direction=desc&per_page={}",
        owner, repo, norm_state, per_page
    );
    eprintln!("Fetching GitHub issues ({}) from {}/{}...", norm_state, owner, repo);
    let val = github_get_json(&url, token)?;
    let Some(items) = val.as_array() else {
        return Ok(Vec::new());
    };

    let mut faqs = Vec::new();
    let max_comment_calls = if token.is_some() { 50 } else { 25 };
    let mut comment_calls = 0usize;

    for item in items.iter().take(max_issues) {
        // GitHub's /issues endpoint includes pull requests; skip them
        if item.get("pull_request").is_some() {
            continue;
        }
        let title = item["title"].as_str().unwrap_or("").trim();
        let body = item["body"].as_str().unwrap_or("").trim();
        let number = item["number"].as_u64().unwrap_or(0);
        let comments_count = item["comments"].as_u64().unwrap_or(0);
        if title.len() < 8 {
            continue;
        }

        let mut answer_text = String::new();
        if comments_count > 0 && comment_calls < max_comment_calls {
            if let Some(comments_url) = item["comments_url"].as_str() {
                comment_calls += 1;
                if let Ok(cval) = github_get_json(&format!("{}?per_page=10", comments_url), token) {
                    if let Some(arr) = cval.as_array() {
                        // Prefer maintainer/collaborator/member comment or the last non-trivial reply
                        let best = arr
                            .iter()
                            .rev()
                            .find(|c| {
                                let assoc = c["author_association"].as_str().unwrap_or("");
                                let cbody = c["body"].as_str().unwrap_or("").trim();
                                cbody.len() >= 20
                                    && matches!(assoc, "OWNER" | "MEMBER" | "COLLABORATOR")
                            })
                            .or_else(|| {
                                arr.iter()
                                    .rev()
                                    .find(|c| c["body"].as_str().unwrap_or("").trim().len() >= 20)
                            });
                        if let Some(c) = best {
                            answer_text = c["body"].as_str().unwrap_or("").trim().to_string();
                        }
                    }
                }
            }
        }
        if answer_text.is_empty() && body.len() >= 20 {
            answer_text = body.to_string();
        }
        if answer_text.len() < 12 {
            continue;
        }

        faqs.push(serde_json::json!({
            "question": format!("Issue #{}: {}", number, title),
            "body": body,
            "answer": answer_text
        }));
    }

    Ok(faqs)
}

/// Fetches GitHub Releases and formats them into a clean Markdown changelog document.
pub fn fetch_github_releases_md(
    owner: &str,
    repo: &str,
    max_releases: usize,
    token: Option<&str>,
) -> Result<String, String> {
    let url = format!(
        "https://api.github.com/repos/{}/{}/releases?per_page={}",
        owner,
        repo,
        max_releases.clamp(1, 30)
    );
    eprintln!("Fetching GitHub releases from {}/{}...", owner, repo);
    let val = github_get_json(&url, token)?;
    let Some(items) = val.as_array() else {
        return Ok(String::new());
    };
    let mut md = format!("# {} Release Notes\n\n", repo);
    let mut count = 0usize;
    for r in items {
        let tag = r["tag_name"].as_str().unwrap_or("").trim();
        let name = r["name"].as_str().unwrap_or(tag).trim();
        let date = r["published_at"]
            .as_str()
            .unwrap_or("")
            .split('T')
            .next()
            .unwrap_or("");
        let body = r["body"].as_str().unwrap_or("").trim();
        if tag.is_empty() && body.is_empty() {
            continue;
        }
        md.push_str(&format!("## {} ({})\n\n{}\n\n", name, date, body));
        count += 1;
    }
    if count == 0 {
        Ok(String::new())
    } else {
        Ok(md)
    }
}

/// Crawls a static/documentation website (via `sitemap.xml` or same-origin `<a href>` links)
/// and writes cleaned HTML pages into a temp directory for `.lore` packing.
pub fn fetch_web_docs_site(
    start_url: &str,
    max_pages: usize,
) -> Result<(TempDirGuard, PathBuf, String), String> {
    let guard = TempDirGuard::create("lore_webdocs")?;
    let docs_dir = guard.path.join("docs");
    fs::create_dir_all(&docs_dir).map_err(|e| e.to_string())?;

    let base_trimmed = start_url.trim().trim_end_matches('/');
    let origin = extract_origin(base_trimmed)
        .ok_or_else(|| format!("Invalid HTTP(S) documentation URL '{}'", start_url))?;
    let host_slug = origin
        .split("://")
        .nth(1)
        .unwrap_or("docs")
        .split(':')
        .next()
        .unwrap_or("docs")
        .replace('.', "-");

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(20))
        .build();

    let mut queue = Vec::new();
    let mut visited = std::collections::HashSet::new();

    // Try `<origin>/sitemap.xml` first for fast, clean doc discovery
    let sitemap_url = format!("{}/sitemap.xml", origin);
    if let Ok(resp) = agent.get(&sitemap_url).set("User-Agent", "lore-cli/1.0").call() {
        let mut xml = String::new();
        let _ = resp.into_reader().take(2 * 1024 * 1024).read_to_string(&mut xml);
        for seg in xml.split("<loc>").skip(1) {
            if let Some(u) = seg.split("</loc>").next() {
                let clean = u.trim();
                if clean.starts_with(base_trimmed) {
                    queue.push(clean.to_string());
                }
                if queue.len() >= max_pages * 2 {
                    break;
                }
            }
        }
    }
    if queue.is_empty() {
        queue.push(start_url.trim().to_string());
    }

    eprintln!("Fetching web docs from '{}' (max {} pages)...", start_url, max_pages);
    let mut saved = 0usize;
    let mut idx = 0usize;
    while idx < queue.len() && saved < max_pages {
        let url = queue[idx].clone();
        idx += 1;
        if !visited.insert(url.clone()) {
            continue;
        }
        let Ok(resp) = agent.get(&url).set("User-Agent", "lore-cli/1.0").call() else {
            continue;
        };
        let ctype = resp.header("Content-Type").unwrap_or("").to_ascii_lowercase();
        if !ctype.contains("text/html") && !ctype.contains("text/plain") && !ctype.contains("markdown") {
            continue;
        }
        let mut body = String::new();
        if resp.into_reader().take(1024 * 1024).read_to_string(&mut body).is_err() {
            continue;
        }

        // Enqueue same-origin doc links if we didn't come from sitemap
        if queue.len() < max_pages * 3 {
            for href in extract_same_origin_links(&body, &origin, base_trimmed) {
                if !visited.contains(&href) {
                    queue.push(href);
                }
            }
        }

        let cleaned_html = strip_noisy_html_blocks(&body);
        if cleaned_html.trim().len() < 40 {
            continue;
        }
        let page_name = url_to_safe_filename(&url, saved);
        let out_file = docs_dir.join(page_name);
        if fs::write(&out_file, cleaned_html).is_ok() {
            saved += 1;
        }
    }

    if saved == 0 {
        return Err(format!("No readable documentation pages fetched from '{}'", start_url));
    }
    Ok((guard, docs_dir, host_slug))
}

fn extract_origin(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let rest = &url[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    Some(url[..scheme_end + 3 + host_end].to_string())
}

fn extract_same_origin_links(html: &str, origin: &str, base_prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in html.split("href=\"").skip(1) {
        let Some(raw) = seg.split('"').next() else {
            continue;
        };
        let clean = raw.split('#').next().unwrap_or(raw).trim();
        if clean.is_empty()
            || clean.starts_with("mailto:")
            || clean.starts_with("javascript:")
            || clean.ends_with(".png")
            || clean.ends_with(".jpg")
            || clean.ends_with(".css")
            || clean.ends_with(".js")
            || clean.ends_with(".svg")
        {
            continue;
        }
        let full = if clean.starts_with("http://") || clean.starts_with("https://") {
            clean.to_string()
        } else if clean.starts_with('/') {
            format!("{}{}", origin, clean)
        } else {
            continue;
        };
        if full.starts_with(base_prefix) {
            out.push(full);
        }
    }
    out
}

fn strip_noisy_html_blocks(html: &str) -> String {
    let mut s = html.to_string();
    for tag in ["script", "style", "nav", "footer", "noscript", "svg"] {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(start) = lower.find(&open) else {
                break;
            };
            if let Some(end_rel) = lower[start..].find(&close) {
                s.replace_range(start..start + end_rel + close.len(), " ");
            } else {
                break;
            }
        }
    }
    s
}

fn url_to_safe_filename(url: &str, idx: usize) -> String {
    let path_part = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .skip(1)
        .collect::<Vec<_>>()
        .join("_");
    let slug: String = path_part
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        format!("index_{}.html", idx)
    } else {
        let short = &trimmed[..trimmed.len().min(60)];
        format!("{}_{}.html", short, idx)
    }
}

/// Fetches answered GitHub Discussions via GraphQL (requires `GITHUB_TOKEN` / `GH_TOKEN`).
pub fn fetch_github_discussions_faq(
    owner: &str,
    repo: &str,
    max_items: usize,
    token: &str,
) -> Result<Vec<serde_json::Value>, String> {
    if token.trim().is_empty() {
        return Err("GitHub Discussions GraphQL API requires GITHUB_TOKEN / GH_TOKEN".to_string());
    }
    let query = r#"query($owner: String!, $repo: String!, $limit: Int!) {
  repository(owner: $owner, name: $repo) {
    discussions(first: $limit, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        title
        body
        answer { body }
      }
    }
  }
}"#;
    let payload = serde_json::json!({
        "query": query,
        "variables": {
            "owner": owner,
            "repo": repo,
            "limit": max_items.clamp(1, 100)
        }
    });

    eprintln!("Fetching GitHub discussions from {}/{}...", owner, repo);
    let agent = github_agent();
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let resp = agent
        .post("https://api.github.com/graphql")
        .set("User-Agent", "lore-cli/1.0")
        .set("Authorization", &format!("Bearer {}", token.trim()))
        .set("Content-Type", "application/json")
        .send_bytes(&body_bytes)
        .map_err(|e| format!("GitHub GraphQL request failed: {}", e))?;

    let mut buf = Vec::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let val: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;

    let mut faqs = Vec::new();
    if let Some(nodes) = val["data"]["repository"]["discussions"]["nodes"].as_array() {
        for n in nodes {
            let title = n["title"].as_str().unwrap_or("").trim();
            let ans = n["answer"]["body"].as_str().unwrap_or("").trim();
            let body = n["body"].as_str().unwrap_or("").trim();
            if title.len() >= 8 && ans.len() >= 12 {
                faqs.push(serde_json::json!({
                    "question": title,
                    "body": body,
                    "answer": ans
                }));
            }
        }
    }
    Ok(faqs)
}
