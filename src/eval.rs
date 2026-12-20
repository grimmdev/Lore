use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::server::AnswerResult;

#[derive(Debug, Deserialize)]
pub struct EvalCase {
    pub id: String,
    pub question: String,
    pub sources: Vec<String>,
    pub any_terms: Vec<Vec<String>>,
    pub abstain: bool,
}

#[derive(Debug, Serialize)]
pub struct EvalCaseResult {
    pub id: String,
    pub pass: bool,
    pub citation: bool,
    pub terms: bool,
    pub abstained: bool,
    pub expected_abstain: bool,
    pub strategy: String,
    pub elapsed_ms: f64,
    pub sources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct EvalSummary {
    pub passed: usize,
    pub total: usize,
    pub known_answer_and_citation: usize,
    pub known_total: usize,
    pub correct_abstentions: usize,
    pub unknown_total: usize,
    pub model_selected: usize,
    pub model_synthesized: usize,
    pub model_fallback: usize,
    pub median_ms: f64,
    pub cases: Vec<EvalCaseResult>,
}

pub fn load_eval_cases(path: &Path) -> Result<Vec<EvalCase>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Cannot read eval cases '{}': {}", path.display(), e))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid eval JSON in '{}': {}", path.display(), e))
}

pub fn run_evaluation<F>(cases: &[EvalCase], mut ask: F) -> Result<EvalSummary, String>
where
    F: FnMut(&str) -> Result<AnswerResult, String>,
{
    if cases.is_empty() {
        return Err("Evaluation requires at least one test case".to_string());
    }

    let mut rows = Vec::with_capacity(cases.len());
    for case in cases {
        let start = Instant::now();
        let ans = ask(&case.question)?;
        let elapsed_ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        let returned_paths: Vec<String> = ans.sources.iter().map(|s| s.path.clone()).collect();
        let citation = if case.sources.is_empty() {
            returned_paths.is_empty()
        } else {
            case.sources
                .iter()
                .any(|wanted| returned_paths.iter().any(|got| got == wanted))
        };

        let norm_answer = format!(" {} ", normalize_alnum(&ans.content));
        let terms = case.any_terms.iter().all(|group| {
            group.iter().any(|term| {
                let phrase = normalize_alnum(term);
                !phrase.is_empty() && norm_answer.contains(&format!(" {} ", phrase))
            })
        });

        let pass = (ans.abstained == case.abstain) && citation && terms;
        rows.push(EvalCaseResult {
            id: case.id.clone(),
            pass,
            citation,
            terms,
            abstained: ans.abstained,
            expected_abstain: case.abstain,
            strategy: ans.strategy,
            elapsed_ms,
            sources: returned_paths,
        });
    }

    let known: Vec<&EvalCaseResult> = rows.iter().filter(|r| !r.expected_abstain).collect();
    let unknown: Vec<&EvalCaseResult> = rows.iter().filter(|r| r.expected_abstain).collect();

    let mut times: Vec<f64> = rows.iter().map(|r| r.elapsed_ms).collect();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median_ms = if times.len() % 2 == 1 {
        times[times.len() / 2]
    } else {
        ((times[times.len() / 2 - 1] + times[times.len() / 2]) / 2.0 * 100.0).round() / 100.0
    };

    Ok(EvalSummary {
        passed: rows.iter().filter(|r| r.pass).count(),
        total: rows.len(),
        known_answer_and_citation: known.iter().filter(|r| r.pass).count(),
        known_total: known.len(),
        correct_abstentions: unknown.iter().filter(|r| r.pass).count(),
        unknown_total: unknown.len(),
        model_selected: rows.iter().filter(|r| r.strategy == "model-selected").count(),
        model_synthesized: rows.iter().filter(|r| r.strategy == "model-synthesized").count(),
        model_fallback: rows.iter().filter(|r| r.strategy == "extractive-fallback").count(),
        median_ms,
        cases: rows,
    })
}

pub fn query_remote_api(
    base_url: &str,
    model: &str,
    api_key: &str,
    question: &str,
) -> Result<AnswerResult, String> {
    let mut url = base_url.trim().trim_end_matches('/').to_string();
    if !url.ends_with("/v1") {
        url.push_str("/v1");
    }
    url.push_str("/chat/completions");

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .build();

    let payload = serde_json::json!({
        "model": model,
        "messages": [
            { "role": "user", "content": question }
        ]
    });
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut req = agent.post(&url).set("Content-Type", "application/json");
    if !api_key.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", api_key));
    }

    let resp = req
        .send_bytes(&body)
        .map_err(|e| format!("Remote API call failed: {}", e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(256 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;

    let val: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
    let content = val["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let rag = &val["rag"];
    let sources: Vec<crate::format::SourceRef> =
        serde_json::from_value(rag["sources"].clone()).unwrap_or_default();
    let abstained = rag["abstained"].as_bool().unwrap_or(false);
    let strategy = rag["strategy"].as_str().unwrap_or("remote").to_string();
    let pack = rag["pack"].as_str().unwrap_or(model).to_string();

    Ok(AnswerResult {
        pack,
        content,
        sources,
        abstained,
        strategy,
    })
}

fn normalize_alnum(s: &str) -> String {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words.join(" ")
}
