use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::format::{CitationPolicy, SourceRef};
use crate::llm::{verify_answer_grounding, CpuLlmClient, RagMode};
use crate::pack::hex_encode;
use crate::registry::PackRegistry;
use crate::search::{is_unanswerable_live_or_future_query, SearchHit};

pub const ABSTAIN_MESSAGE: &str =
    "I couldn't find enough information in the loaded Lore knowledge packs to answer that.";
pub const POLICY_REFUSAL_MESSAGE: &str =
    "I cannot answer questions on that restricted topic according to this project's knowledge policy.";
const MAX_HTTP_BODY: usize = 32_768;
const MAX_QUESTION_CHARS: usize = 1_500;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const ANSWER_CACHE_CAP: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerResult {
    pub pack: String,
    pub content: String,
    pub sources: Vec<SourceRef>,
    pub abstained: bool,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GapEntry {
    pub pack: String,
    pub question: String,
    pub count: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromotedFaq {
    pub pack: String,
    pub question: String,
    pub answer: String,
    pub created_unix: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct EngineMetrics {
    pub total_queries: u64,
    pub abstentions: u64,
    pub cache_hits: u64,
    pub llm_calls: u64,
}

struct TelemetryState {
    metrics: EngineMetrics,
    gaps: BTreeMap<String, GapEntry>,
    gaps_log_path: Option<PathBuf>,
}

pub struct RagEngine {
    pub registry: Arc<PackRegistry>,
    pub llm: CpuLlmClient,
    pub mode: RagMode,
    pub api_key: String,
    pub auto_synthesize: bool,
    cache: Mutex<(u64, VecDeque<(String, AnswerResult)>)>,
    telemetry: Mutex<TelemetryState>,
    promoted_faqs: Mutex<Vec<PromotedFaq>>,
    promoted_path: Option<PathBuf>,
}

impl RagEngine {
    pub fn new(
        registry: Arc<PackRegistry>,
        llm: CpuLlmClient,
        mode: RagMode,
        api_key: String,
        auto_synthesize: bool,
    ) -> Self {
        Self::with_gaps_log(registry, llm, mode, api_key, auto_synthesize, None)
    }

    pub fn with_gaps_log(
        registry: Arc<PackRegistry>,
        llm: CpuLlmClient,
        mode: RagMode,
        api_key: String,
        auto_synthesize: bool,
        gaps_log_path: Option<PathBuf>,
    ) -> Self {
        let gen = registry.generation();
        let promoted_path = Some(registry.resources_dir().join(".promoted-faqs.json"));
        let promoted_list = promoted_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Vec<PromotedFaq>>(&raw).ok())
            .unwrap_or_default();
        Self {
            registry,
            llm,
            mode,
            api_key,
            auto_synthesize,
            cache: Mutex::new((gen, VecDeque::with_capacity(ANSWER_CACHE_CAP))),
            telemetry: Mutex::new(TelemetryState {
                metrics: EngineMetrics::default(),
                gaps: BTreeMap::new(),
                gaps_log_path,
            }),
            promoted_faqs: Mutex::new(promoted_list),
            promoted_path,
        }
    }

    pub fn promote_gap(&self, pack: &str, question: &str, answer: &str) -> Result<PromotedFaq, String> {
        let q_norm: String = question.split_whitespace().collect::<Vec<_>>().join(" ");
        let a_trimmed = answer.trim();
        let p_trimmed = if pack.trim().is_empty() { "auto" } else { pack.trim() };
        if q_norm.is_empty() || a_trimmed.is_empty() {
            return Err("Both 'question' and 'answer' must be non-empty".to_string());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = PromotedFaq {
            pack: p_trimmed.to_string(),
            question: q_norm.clone(),
            answer: a_trimmed.to_string(),
            created_unix: now,
        };
        let norm_key = normalize_faq_key(&q_norm);
        {
            let mut faqs = self.promoted_faqs.lock().unwrap();
            if let Some(existing) = faqs.iter_mut().find(|f| {
                f.pack.eq_ignore_ascii_case(&entry.pack)
                    && normalize_faq_key(&f.question) == norm_key
            }) {
                *existing = entry.clone();
            } else {
                faqs.push(entry.clone());
            }
            if let Some(ref path) = self.promoted_path {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(json) = serde_json::to_string_pretty(&*faqs) {
                    let _ = std::fs::write(path, json);
                }
            }
        }
        {
            let mut t = self.telemetry.lock().unwrap();
            let lower_q = q_norm.to_ascii_lowercase();
            t.gaps.retain(|k, v| {
                !(v.question.to_ascii_lowercase() == lower_q
                    && (p_trimmed == "auto" || k.starts_with(&format!("{}\0", p_trimmed))))
            });
        }
        {
            let mut c = self.cache.lock().unwrap();
            c.1.clear();
        }
        Ok(entry)
    }

    pub fn telemetry_snapshot(&self) -> serde_json::Value {
        let guard = self.telemetry.lock().unwrap();
        let mut gaps: Vec<&GapEntry> = guard.gaps.values().collect();
        gaps.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix)));
        gaps.truncate(50);
        serde_json::json!({
            "metrics": guard.metrics,
            "top_unanswered": gaps,
        })
    }

    fn record_outcome(&self, res: &AnswerResult, raw_question: &str) {
        let mut guard = self.telemetry.lock().unwrap();
        guard.metrics.total_queries += 1;
        if res.strategy == "cache" {
            guard.metrics.cache_hits += 1;
        }
        if res.strategy == "model-synthesized" || res.strategy == "model-selected" {
            guard.metrics.llm_calls += 1;
        }
        if res.abstained && res.strategy == "abstain" {
            guard.metrics.abstentions += 1;
            let norm: String = raw_question
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(180)
                .collect();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let key = format!("{}\0{}", res.pack, norm.to_ascii_lowercase());
            let entry = guard.gaps.entry(key).or_insert_with(|| GapEntry {
                pack: res.pack.clone(),
                question: norm.clone(),
                count: 0,
                last_seen_unix: now,
            });
            entry.count += 1;
            entry.last_seen_unix = now;
            if guard.gaps.len() > 250 {
                if let Some(first_k) = guard.gaps.keys().next().cloned() {
                    guard.gaps.remove(&first_k);
                }
            }
            if let Some(ref log_path) = guard.gaps_log_path {
                if let Some(parent) = log_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
                    let line = serde_json::json!({
                        "ts": now,
                        "pack": res.pack,
                        "question": norm
                    });
                    let _ = writeln!(f, "{}", line);
                }
            }
        }
    }

    pub fn answer(&self, target_model: &str, question: &str) -> Result<AnswerResult, String> {
        self.answer_with_context(target_model, question, None)
    }

    pub fn answer_with_context(
        &self,
        target_model: &str,
        question: &str,
        prior_turn: Option<&str>,
    ) -> Result<AnswerResult, String> {
        let res = self.answer_inner(target_model, question, prior_turn)?;
        self.record_outcome(&res, question);
        Ok(res)
    }

    fn answer_inner(
        &self,
        target_model: &str,
        question: &str,
        prior_turn: Option<&str>,
    ) -> Result<AnswerResult, String> {
        if !self.registry.has_model(target_model) {
            return Err(format!("model_not_found: {}", target_model));
        }
        let gen = self.registry.generation();
        let norm_q = question
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let norm_ctx = prior_turn
            .unwrap_or("")
            .split_whitespace()
            .take(24)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let cache_key = format!("{}\0{}\0{}", target_model, norm_ctx, norm_q);

        {
            let mut guard = self.cache.lock().unwrap();
            if guard.0 != gen {
                guard.0 = gen;
                guard.1.clear();
            } else if let Some(pos) = guard.1.iter().position(|(k, _)| k == &cache_key) {
                let (_, mut hit) = guard.1.remove(pos).unwrap();
                let cached_copy = hit.clone();
                guard.1.push_back((cache_key, cached_copy));
                hit.strategy = "cache".to_string();
                return Ok(hit);
            }
        }

        if is_unanswerable_live_or_future_query(question) {
            return Ok(AnswerResult {
                pack: target_model.to_string(),
                content: ABSTAIN_MESSAGE.to_string(),
                sources: Vec::new(),
                abstained: true,
                strategy: "abstain".to_string(),
            });
        }

        // 0. Check maintainer-promoted Gap-to-FAQ answers
        {
            let q_key = normalize_faq_key(question);
            let faqs = self.promoted_faqs.lock().unwrap();
            if let Some(hit) = faqs.iter().find(|f| {
                (f.pack == target_model || target_model == "auto" || f.pack == "auto")
                    && normalize_faq_key(&f.question) == q_key
            }) {
                return Ok(AnswerResult {
                    pack: hit.pack.clone(),
                    content: hit.answer.clone(),
                    sources: Vec::new(),
                    abstained: false,
                    strategy: "promoted-faq".to_string(),
                });
            }
        }

        // 1. Check compile-time source-anchored facts unless explicitly forcing LLM mode
        if !matches!(self.mode, RagMode::Select | RagMode::Synthesize) {
            if let Some((pack_slug, cite_policy, body, sources)) =
                self.registry.match_fact(target_model, question)
            {
                let content = if cite_policy == CitationPolicy::None {
                    body
                } else {
                    let refs_str = sources
                        .iter()
                        .map(|s| format_source_ref(s, cite_policy))
                        .collect::<Vec<_>>()
                        .join("; ");
                    format!("{}\n\nSources: {}", body, refs_str)
                };
                let exposed_sources = if cite_policy == CitationPolicy::None {
                    Vec::new()
                } else {
                    sources
                };
                let res = AnswerResult {
                    pack: pack_slug,
                    content,
                    sources: exposed_sources,
                    abstained: false,
                    strategy: "curated".to_string(),
                };
                self.put_cache(gen, cache_key, &res);
                return Ok(res);
            }
        }

        // 2. Retrieve ranked structured evidence (with typo snap, multi-turn carryover, and policy check)
        let Some(resolved) = self.registry.search(target_model, question, prior_turn, 6) else {
            return Err(format!("model_not_found: {}", target_model));
        };

        if resolved.policy_refused {
            return Ok(AnswerResult {
                pack: resolved.pack_slug,
                content: POLICY_REFUSAL_MESSAGE.to_string(),
                sources: Vec::new(),
                abstained: true,
                strategy: "policy-refusal".to_string(),
            });
        }

        if resolved.hits.is_empty() {
            let mut abstain_text = ABSTAIN_MESSAGE.to_string();
            if let Some(ref esc) = resolved.steering.escalation {
                if !esc.trim().is_empty() {
                    abstain_text.push(' ');
                    abstain_text.push_str(esc.trim());
                }
            }
            let res = AnswerResult {
                pack: resolved.pack_slug,
                content: abstain_text,
                sources: Vec::new(),
                abstained: true,
                strategy: "abstain".to_string(),
            };
            self.put_cache(gen, cache_key, &res);
            return Ok(res);
        }

        // 3. Decide extractive vs CPU LLM selection / steered grounded synthesis
        let hits = resolved.hits;
        let ambiguous = hits.len() >= 4
            && hits[0].score < hits[3].score * 1.17
            && hits[0].path != hits[3].path;

        let should_call_llm = match self.mode {
            RagMode::Extractive => false,
            RagMode::Select | RagMode::Synthesize => true,
            RagMode::Auto => self.auto_synthesize || ambiguous,
        };

        let mut chosen: Vec<SearchHit> = hits.iter().take(3).cloned().collect();
        let mut strategy = "extractive".to_string();
        let mut synthesized_prose: Option<String> = None;

        if should_call_llm {
            if let Some(_slot) = self.llm.try_acquire_slot() {
                let want_synth = self.mode == RagMode::Synthesize
                    || (self.mode == RagMode::Auto && self.auto_synthesize);
                if want_synth {
                    match self
                        .llm
                        .synthesize_steered_answer(&resolved.steering, question, &chosen)
                    {
                        Ok(Some(prose)) => {
                            if verify_answer_grounding(&prose, question, &chosen) {
                                synthesized_prose = Some(prose);
                                strategy = "model-synthesized".to_string();
                            } else {
                                strategy = "grounding-rejected-fallback".to_string();
                            }
                        }
                        Ok(None) => {
                            return Ok(AnswerResult {
                                pack: resolved.pack_slug,
                                content: ABSTAIN_MESSAGE.to_string(),
                                sources: Vec::new(),
                                abstained: true,
                                strategy: "model-abstain".to_string(),
                            });
                        }
                        Err(_) => {
                            strategy = "extractive-fallback".to_string();
                        }
                    }
                } else {
                    match self.llm.select_best_excerpt(question, &chosen) {
                        Ok(idx) => {
                            let primary = chosen[idx].clone();
                            let mut reordered = vec![primary];
                            for (i, h) in chosen.into_iter().enumerate() {
                                if i != idx && reordered.len() < 3 {
                                    reordered.push(h);
                                }
                            }
                            chosen = reordered;
                            strategy = "model-selected".to_string();
                        }
                        Err(_) => {
                            strategy = "extractive-fallback".to_string();
                        }
                    }
                }
            } else {
                strategy = "extractive-fallback".to_string();
            }
        }

        let exposed_sources: Vec<SourceRef> = if resolved.citation_policy == CitationPolicy::None {
            Vec::new()
        } else {
            chosen.iter().map(|h| h.to_source_ref()).collect()
        };

        let content = if let Some(prose) = synthesized_prose {
            if resolved.citation_policy == CitationPolicy::None {
                prose
            } else {
                let cites = chosen
                    .iter()
                    .map(|h| h.citation.as_str())
                    .filter(|c| !c.is_empty())
                    .collect::<Vec<_>>()
                    .join("; ");
                if cites.is_empty() {
                    prose
                } else {
                    format!("{}\n\nSources: {}", prose, cites)
                }
            }
        } else {
            format_extractive_answer(&resolved.pack_title, &chosen, resolved.citation_policy)
        };

        let res = AnswerResult {
            pack: resolved.pack_slug,
            content,
            sources: exposed_sources,
            abstained: false,
            strategy: strategy.clone(),
        };
        if !strategy.ends_with("fallback") {
            self.put_cache(gen, cache_key, &res);
        }
        Ok(res)
    }

    fn put_cache(&self, gen: u64, key: String, val: &AnswerResult) {
        let mut guard = self.cache.lock().unwrap();
        if guard.0 != gen {
            guard.0 = gen;
            guard.1.clear();
        }
        if guard.1.len() >= ANSWER_CACHE_CAP {
            guard.1.pop_front();
        }
        guard.1.push_back((key, val.clone()));
    }
}

fn format_extractive_answer(
    pack_title: &str,
    hits: &[SearchHit],
    cite_policy: CitationPolicy,
) -> String {
    let mut lines = Vec::with_capacity(hits.len());
    for h in hits {
        let cite_suffix = if cite_policy == CitationPolicy::None || h.citation.is_empty() {
            String::new()
        } else {
            format!(" ({})", h.citation)
        };
        if h.scope.is_empty() {
            lines.push(format!("- {}{}", h.text, cite_suffix));
        } else {
            lines.push(format!("- [{}] {}{}", h.scope, h.text, cite_suffix));
        }
    }
    format!("From the {} knowledge pack:\n{}", pack_title, lines.join("\n"))
}

fn format_source_ref(s: &SourceRef, policy: CitationPolicy) -> String {
    match policy {
        CitationPolicy::None => String::new(),
        CitationPolicy::Logical | CitationPolicy::FileOnly | CitationPolicy::Module => {
            s.path.clone()
        }
        CitationPolicy::Exact => {
            let span = if s.start_line == 0 {
                s.path.clone()
            } else if s.start_line == s.end_line {
                format!("{}:{}", s.path, s.start_line)
            } else {
                format!("{}:{}-{}", s.path, s.start_line, s.end_line)
            };
            if let Some(ref u) = s.url {
                format!("[{}]({})", span, u)
            } else {
                span
            }
        }
    }
}

pub fn run_http_server(bind_addr: &str, engine: Arc<RagEngine>) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("Failed binding HTTP server on '{}': {}", bind_addr, e))?;
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_addr.to_string());

    let packs = engine.registry.list_summaries();
    println!(
        "Lore FAQ Agent API listening on http://{} (mode={}, packs_loaded={}, resources='{}')",
        local_addr,
        engine.mode.as_str(),
        packs.len(),
        engine.registry.resources_dir().display()
    );

    serve_listener(listener, engine);
    Ok(())
}

pub fn serve_listener(listener: TcpListener, engine: Arc<RagEngine>) {
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_REQUESTS {
            active.fetch_sub(1, Ordering::Release);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let body = br#"{"error":{"message":"Server busy","type":"rate_limit_error"}}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
            continue;
        }

        let eng = Arc::clone(&engine);
        let counter = Arc::clone(&active);
        thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
            handle_connection(&mut stream, &eng);
            counter.fetch_sub(1, Ordering::Release);
        });
    }
}

#[derive(Deserialize)]
struct ChatRequest {
    model: Option<String>,
    messages: Option<serde_json::Value>,
    stream: Option<serde_json::Value>,
    n: Option<serde_json::Value>,
    tools: Option<serde_json::Value>,
    functions: Option<serde_json::Value>,
    tool_choice: Option<serde_json::Value>,
    response_format: Option<serde_json::Value>,
    stream_options: Option<serde_json::Value>,
}

fn handle_connection(stream: &mut TcpStream, engine: &RagEngine) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        write_error(stream, 400, "Malformed HTTP request line", None);
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
                if headers.len() > 64 {
                    write_error(stream, 400, "Too many HTTP headers", None);
                    return;
                }
            }
        }
    }

    if method == "OPTIONS" {
        let _ = write!(
            stream,
            "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return;
    }

    if method == "GET" && (path == "/ui" || path == "/") {
        write_html(stream, LORE_INSPECTOR_HTML);
        return;
    }

    if method == "GET" && path == "/health" {
        let packs = engine.registry.list_summaries();
        let total_files: u32 = packs.iter().map(|p| p.files).sum();
        let total_chunks: u32 = packs.iter().map(|p| p.chunks).sum();
        let payload = serde_json::json!({
            "status": "ready",
            "mode": engine.mode.as_str(),
            "packs_loaded": packs.len(),
            "files": total_files,
            "passages": total_chunks,
            "packs": packs,
        });
        write_json(stream, 200, &payload);
        return;
    }

    if !engine.api_key.is_empty() {
        let expected = format!("Bearer {}", engine.api_key);
        let actual = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            write_error(stream, 401, "Invalid API key", Some("invalid_api_key"));
            return;
        }
    }

    if method == "GET" && (path == "/v1/models" || path == "/models") {
        let data: Vec<serde_json::Value> = engine
            .registry
            .model_ids()
            .into_iter()
            .map(|id| {
                serde_json::json!({
                    "id": id,
                    "object": "model",
                    "created": 0,
                    "owned_by": "lore-local"
                })
            })
            .collect();
        write_json(
            stream,
            200,
            &serde_json::json!({
                "object": "list",
                "data": data
            }),
        );
        return;
    }

    if method == "GET" && (path == "/v1/packs" || path == "/packs") {
        let packs = engine.registry.list_summaries();
        write_json(
            stream,
            200,
            &serde_json::json!({
                "object": "list",
                "resources_dir": engine.registry.resources_dir().to_string_lossy(),
                "data": packs
            }),
        );
        return;
    }

    if method == "GET" && (path == "/v1/gaps" || path == "/gaps") {
        write_json(stream, 200, &engine.telemetry_snapshot());
        return;
    }

    if method == "POST" && (path == "/v1/gaps/promote" || path == "/gaps/promote") {
        let content_len: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .unwrap_or(0);
        if content_len == 0 || content_len > MAX_HTTP_BODY {
            write_error(stream, 400, "Invalid Content-Length for /v1/gaps/promote", None);
            return;
        }
        let mut body = vec![0u8; content_len];
        if reader.read_exact(&mut body).is_err() {
            write_error(stream, 400, "Failed reading request body", None);
            return;
        }
        #[derive(Deserialize)]
        struct PromoteReq {
            pack: Option<String>,
            question: String,
            answer: String,
        }
        let req: PromoteReq = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                write_error(stream, 400, &format!("Invalid JSON: {}", e), None);
                return;
            }
        };
        match engine.promote_gap(
            req.pack.as_deref().unwrap_or("auto"),
            &req.question,
            &req.answer,
        ) {
            Ok(entry) => {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({ "ok": true, "promoted": entry }),
                );
            }
            Err(e) => write_error(stream, 400, &e, None),
        }
        return;
    }

    if method != "POST" || (path != "/v1/chat/completions" && path != "/chat/completions") {
        write_error(stream, 404, "Not found", None);
        return;
    }

    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        write_error(
            stream,
            413,
            "Send a JSON body of up to 32768 bytes with Content-Length",
            None,
        );
        return;
    }
    let content_len: usize = match headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        Some(n) if n > 0 && n <= MAX_HTTP_BODY => n,
        Some(_) => {
            write_error(
                stream,
                413,
                "Send a JSON body of up to 32768 bytes with Content-Length",
                None,
            );
            return;
        }
        None => {
            write_error(stream, 400, "Missing or invalid Content-Length", None);
            return;
        }
    };

    let mut body_buf = vec![0u8; content_len];
    if reader.read_exact(&mut body_buf).is_err() {
        write_error(stream, 400, "Incomplete request body", None);
        return;
    }

    let req_val: serde_json::Value = match serde_json::from_slice(&body_buf) {
        Ok(v) => v,
        Err(_) => {
            write_error(stream, 400, "Invalid JSON", None);
            return;
        }
    };
    if !req_val.is_object() {
        write_error(stream, 400, "Expected a JSON object", None);
        return;
    }

    let req: ChatRequest = match serde_json::from_value(req_val) {
        Ok(r) => r,
        Err(_) => {
            write_error(stream, 400, "Invalid chat completion schema", None);
            return;
        }
    };

    let model = req.model.unwrap_or_else(|| "auto".to_string());
    if !engine.registry.has_model(&model) {
        write_error(
            stream,
            404,
            "Unknown model/pack; see /v1/models",
            Some("model_not_found"),
        );
        return;
    }

    let n_ok = match req.n {
        None => true,
        Some(serde_json::Value::Number(ref num)) => num.as_i64() == Some(1),
        _ => false,
    };
    let stream_flag = match req.stream {
        None => false,
        Some(serde_json::Value::Bool(b)) => b,
        _ => {
            write_error(
                stream,
                400,
                "Only single plain-text responses without tools or stream_options are supported",
                None,
            );
            return;
        }
    };
    let tools_empty = req
        .tools
        .as_ref()
        .map(|v| v.is_null() || (v.is_array() && v.as_array().unwrap().is_empty()))
        .unwrap_or(true);
    let funcs_empty = req
        .functions
        .as_ref()
        .map(|v| v.is_null() || (v.is_array() && v.as_array().unwrap().is_empty()))
        .unwrap_or(true);
    let tc_ok = match req.tool_choice {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(ref s)) => s == "none",
        _ => false,
    };
    let rf_ok = match req.response_format {
        None | Some(serde_json::Value::Null) => true,
        Some(ref v) => v == &serde_json::json!({"type": "text"}),
    };
    let so_ok = req.stream_options.as_ref().map(|v| v.is_null()).unwrap_or(true);

    if !n_ok || !tools_empty || !funcs_empty || !tc_ok || !rf_ok || !so_ok {
        write_error(
            stream,
            400,
            "Only single plain-text responses without tools or stream_options are supported",
            None,
        );
        return;
    }

    let Some(serde_json::Value::Array(msgs)) = req.messages else {
        write_error(stream, 400, "Expected 1-30 text messages", None);
        return;
    };
    if msgs.is_empty() || msgs.len() > 30 {
        write_error(stream, 400, "Expected 1-30 text messages", None);
        return;
    }

    let mut last_role = "";
    let mut last_content = "";
    let mut prior_user_or_assistant = Vec::new();
    let total_msgs = msgs.len();

    for (idx, m) in msgs.iter().enumerate() {
        let Some(obj) = m.as_object() else {
            write_error(stream, 400, "Each message must be an object", None);
            return;
        };
        let Some(role) = obj.get("role").and_then(|r| r.as_str()) else {
            write_error(
                stream,
                400,
                "Messages must have a supported role and string content",
                None,
            );
            return;
        };
        if !matches!(role, "user" | "assistant" | "system" | "developer") {
            write_error(
                stream,
                400,
                "Messages must have a supported role and string content",
                None,
            );
            return;
        }
        let Some(content) = obj.get("content").and_then(|c| c.as_str()) else {
            write_error(
                stream,
                400,
                "Messages must have a supported role and string content",
                None,
            );
            return;
        };
        if idx + 1 < total_msgs && matches!(role, "user" | "assistant") {
            prior_user_or_assistant.push(content.trim());
        }
        last_role = role;
        last_content = content.trim();
    }

    if last_role != "user"
        || last_content.is_empty()
        || last_content.chars().count() > MAX_QUESTION_CHARS
    {
        write_error(
            stream,
            400,
            "The last message must be a nonempty user question of at most 1500 characters",
            None,
        );
        return;
    }

    // Take at most the immediate previous 2 user/assistant turns for entity carryover
    let prior_ctx = if prior_user_or_assistant.is_empty() {
        None
    } else {
        let start = prior_user_or_assistant.len().saturating_sub(2);
        Some(prior_user_or_assistant[start..].join(" "))
    };

    let ans = match engine.answer_with_context(&model, last_content, prior_ctx.as_deref()) {
        Ok(a) => a,
        Err(e) if e.starts_with("model_not_found") => {
            write_error(
                stream,
                404,
                "Unknown model; see /v1/models",
                Some("model_not_found"),
            );
            return;
        }
        Err(_) => {
            write_error(stream, 503, "Knowledge pack index unavailable", None);
            return;
        }
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let completion_id = generate_completion_id(now, last_content);
    let rag_meta = serde_json::json!({
        "pack": ans.pack,
        "sources": ans.sources,
        "abstained": ans.abstained,
        "strategy": ans.strategy
    });

    if !stream_flag {
        let resp = serde_json::json!({
            "id": completion_id,
            "object": "chat.completion",
            "created": now,
            "model": model,
            "rag": rag_meta,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": ans.content
                    },
                    "finish_reason": "stop"
                }
            ]
        });
        write_json(stream, 200, &resp);
        return;
    }

    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n"
    );
    let frames = [
        (
            serde_json::json!({"role": "assistant"}),
            serde_json::Value::Null,
            false,
        ),
        (
            serde_json::json!({"content": ans.content}),
            serde_json::Value::Null,
            false,
        ),
        (
            serde_json::json!({}),
            serde_json::Value::String("stop".to_string()),
            true,
        ),
    ];
    for (delta, finish, attach_rag) in frames {
        let mut chunk = serde_json::json!({
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": now,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": delta,
                    "finish_reason": finish
                }
            ]
        });
        if attach_rag {
            chunk["rag"] = rag_meta.clone();
        }
        if let Ok(s) = serde_json::to_string(&chunk) {
            let _ = write!(stream, "data: {}\n\n", s);
        }
    }
    let _ = stream.write_all(b"data: [DONE]\n\n");
    let _ = stream.flush();
}

fn write_html(stream: &mut TcpStream, html: &str) {
    let body = html.as_bytes();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

const LORE_INSPECTOR_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lore Inspector</title>
<style>
  :root { --bg:#0a0c10; --panel:#121620; --border:#232938; --text:#f1f5f9; --muted:#94a3b8; --gold:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:980px; margin:0 auto; padding:24px 16px; }
  header { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; }
  h1 { font-size:20px; margin:0; display:flex; align-items:center; gap:10px; }
  .badge { font-size:12px; padding:2px 8px; border-radius:999px; background:#1e2433; color:var(--gold); border:1px solid #333b4f; }
  .grid { display:grid; grid-template-columns:1fr; gap:16px; }
  @media(min-width:780px){ .grid { grid-template-columns:1.1fr 0.9fr; } }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card h2 { font-size:14px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); margin:0 0 12px 0; }
  input, select, button { font:inherit; background:#0d1017; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 10px; }
  button { background:var(--gold); color:#0a0c10; font-weight:600; cursor:pointer; border:none; }
  button:hover { filter:brightness(1.08); }
  .row { display:flex; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
  .row input[type=text] { flex:1; min-width:180px; }
  pre { background:#080a0e; border:1px solid var(--border); border-radius:6px; padding:12px; white-space:pre-wrap; word-break:break-word; font-size:13px; line-height:1.45; max-height:360px; overflow:auto; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:7px 6px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:500; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Lore Inspector <span class="badge" id="statusBadge">loading...</span></h1>
    <input id="apiKey" type="password" placeholder="Optional API Key (Bearer)">
  </header>
  <div class="grid">
    <div class="card">
      <h2>Ask Loaded Packs</h2>
      <div class="row">
        <select id="modelSelect"><option value="auto">auto</option></select>
        <input id="question" type="text" placeholder="Ask a project question...">
        <button onclick="ask()">Ask</button>
      </div>
      <pre id="answerBox">Enter a question to test retrieval and grounding.</pre>
    </div>
    <div class="card">
      <h2>Loaded .lore Packs</h2>
      <table><thead><tr><th>Slug</th><th>Depth</th><th>Security</th><th>Size</th><th>Cards</th></tr></thead><tbody id="packsBody"></tbody></table>
    </div>
  </div>
  <div class="card" style="margin-top:16px">
    <h2>Query Metrics &amp; Unanswered Gaps</h2>
    <div id="metricsLine" style="font-size:13px;color:var(--muted);margin-bottom:10px"></div>
    <table><thead><tr><th>Pack</th><th>Unanswered Question</th><th>Count</th><th>Action</th></tr></thead><tbody id="gapsBody"></tbody></table>
  </div>
</div>
<script>
function headers(){ const k=document.getElementById('apiKey').value.trim(); const h={'Content-Type':'application/json'}; if(k) h['Authorization']='Bearer '+k; return h; }
async function promoteGap(pack, question){
  const answer = window.prompt('Enter the verified FAQ answer for:\n\n' + question);
  if(!answer || !answer.trim()) return;
  const r = await fetch('/v1/gaps/promote', {
    method: 'POST',
    headers: headers(),
    body: JSON.stringify({pack, question, answer: answer.trim()})
  });
  if(r.ok){
    document.getElementById('answerBox').textContent = 'Promoted FAQ for "' + question + '" in pack "' + pack + '".';
    refresh();
  } else {
    const d = await r.json().catch(()=>({}));
    alert('Promote failed: ' + (d.error && d.error.message || r.status));
  }
}
async function refresh(){
  const h=await fetch('/health').then(r=>r.json());
  document.getElementById('statusBadge').textContent=h.mode+' | '+h.packs_loaded+' pack(s)';
  const sel=document.getElementById('modelSelect');
  const prev=sel.value; sel.innerHTML='<option value="auto">auto</option>';
  const pb=document.getElementById('packsBody'); pb.innerHTML='';
  for(const p of (h.packs||[])){
    const o=document.createElement('option'); o.value=p.slug; o.textContent=p.slug; sel.appendChild(o);
    const sec=(p.encrypted?'ENC ':'')+(p.signed?(p.signature_verified?'SIG-OK':'SIG'):'PLAIN');
    pb.innerHTML+=`<tr><td><b>${p.slug}</b></td><td>${p.depth}</td><td>${sec}</td><td>${(p.pack_bytes/1024).toFixed(1)} KB</td><td>${p.fact_cards+p.faqs}</td></tr>`;
  }
  if(prev) sel.value=prev;
  try {
    const g=await fetch('/v1/gaps',{headers:headers()}).then(r=>r.ok?r.json():null);
    if(g){
      const m=g.metrics;
      document.getElementById('metricsLine').textContent=`Queries: ${m.total_queries} | Cache: ${m.cache_hits} | LLM: ${m.llm_calls} | Abstentions: ${m.abstentions}`;
      const gb=document.getElementById('gapsBody'); gb.innerHTML='';
      for(const item of (g.top_unanswered||[])){
        const tr=document.createElement('tr');
        const tdP=document.createElement('td'); tdP.textContent=item.pack;
        const tdQ=document.createElement('td'); tdQ.textContent=item.question;
        const tdC=document.createElement('td'); tdC.textContent=String(item.count);
        const tdA=document.createElement('td');
        const btn=document.createElement('button'); btn.textContent='Promote'; btn.style.padding='4px 10px'; btn.style.fontSize='12px';
        btn.onclick=()=>promoteGap(item.pack, item.question);
        tdA.appendChild(btn);
        tr.append(tdP, tdQ, tdC, tdA);
        gb.appendChild(tr);
      }
    }
  } catch(e){}
}
async function ask(){
  const q=document.getElementById('question').value.trim(); if(!q) return;
  const model=document.getElementById('modelSelect').value;
  const box=document.getElementById('answerBox'); box.textContent='Searching...';
  const r=await fetch('/v1/chat/completions',{method:'POST',headers:headers(),body:JSON.stringify({model,messages:[{role:'user',content:q}]})});
  const d=await r.json();
  if(!r.ok){ box.textContent='Error '+r.status+': '+(d.error&&d.error.message||'Request failed'); return; }
  const rag=d.rag||{};
  box.textContent=`[pack=${rag.pack} | strategy=${rag.strategy} | abstained=${rag.abstained}]\n\n${d.choices[0].message.content}`;
  refresh();
}
document.getElementById('question').addEventListener('keydown',e=>{ if(e.key==='Enter') ask(); });
refresh();
</script>
</body>
</html>
"##;

fn write_json(stream: &mut TcpStream, status: u16, data: &serde_json::Value) {
    let body = serde_json::to_vec(data).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

fn write_error(stream: &mut TcpStream, status: u16, msg: &str, code: Option<&str>) {
    let err_type = if status < 500 {
        "invalid_request_error"
    } else {
        "server_error"
    };
    write_json(
        stream,
        status,
        &serde_json::json!({
            "error": {
                "message": msg,
                "type": err_type,
                "param": serde_json::Value::Null,
                "code": code
            }
        }),
    );
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn normalize_faq_key(q: &str) -> String {
    q.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(&['?', '.', '!'][..])
        .to_ascii_lowercase()
}

fn generate_completion_id(now: u64, seed_text: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(now.to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(seed_text.as_bytes());
    let hex = hex_encode(&h.finalize());
    format!("chatcmpl-{}", &hex[..24])
}
