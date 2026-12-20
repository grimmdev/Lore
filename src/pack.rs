use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};

use crate::ast::build_call_graph_cards;
use crate::crypto::{encrypt_lore_bytes, EncryptTarget};
use crate::format::{
    decode_numbered_lines, encode_numbered_lines, encode_postings, ChunkKind, ChunkMeta,
    CitationPolicy, ClusterEntry, DepthTier, FactSpec, FileMeta, PackHeader, PackIndex,
    PackManifest, PackStats, Posting, SourceRef, SteeringProfile, TermEntry, VerifiedFact,
    FIELD_BODY, FIELD_EXACT, FIELD_PATH, FIELD_SCOPE, FORMAT_VERSION, HEADER_SIZE,
    TARGET_CLUSTER_BYTES,
};
use crate::ingest::{ingest_sources, IngestedCorpus, IngestedFile, RawChunk};
use crate::llm::CpuLlmClient;
use crate::policy::LorePolicy;
use crate::tokenize::extract_index_terms;

#[derive(Debug, Clone)]
pub struct PackBuildOptions {
    pub source_dir: PathBuf,
    pub extra_docs: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub policy_path: Option<PathBuf>,
    pub slug: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub depth: Option<DepthTier>,
    pub cite: Option<CitationPolicy>,
    pub tone: Option<String>,
    pub escalation: Option<String>,
    pub extra_excludes: Vec<String>,
    pub extra_redacts: Vec<String>,
    pub extra_refuse_topics: Vec<String>,
    pub repo_url: Option<String>,
    pub source_ref: Option<String>,
    pub facts_path: Option<PathBuf>,
    pub distill_llm: Option<CpuLlmClient>,
    pub distill_only: bool,
    pub distill_max_chunks: usize,
    pub encrypt_to: Option<EncryptTarget>,
}

impl PackBuildOptions {
    pub fn minimal(source_dir: PathBuf, output_path: PathBuf) -> Self {
        Self {
            source_dir,
            extra_docs: Vec::new(),
            output_path,
            policy_path: None,
            slug: None,
            title: None,
            description: None,
            depth: None,
            cite: None,
            tone: None,
            escalation: None,
            extra_excludes: Vec::new(),
            extra_redacts: Vec::new(),
            extra_refuse_topics: Vec::new(),
            repo_url: None,
            source_ref: None,
            facts_path: None,
            distill_llm: None,
            distill_only: false,
            distill_max_chunks: 40,
            encrypt_to: None,
        }
    }
}

pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

pub fn compile_pack(opts: &PackBuildOptions) -> Result<PackManifest, String> {
    if let Some(ref sha) = opts.source_ref {
        if !sha.is_empty() && (sha.len() != 40 || !sha.chars().all(|c| c.is_ascii_hexdigit())) {
            return Err("source_ref must be a 40-character hexadecimal Git commit SHA".to_string());
        }
    }
    let canon_source = fs::canonicalize(&opts.source_dir)
        .map_err(|e| format!("Failed to resolve source '{}': {}", opts.source_dir.display(), e))?;

    let mut policy = LorePolicy::load_from_repo(&canon_source, opts.policy_path.as_deref())?;
    policy.exclude_globs.extend(opts.extra_excludes.clone());
    policy.redact_patterns.extend(opts.extra_redacts.clone());
    policy.refuse_topics.extend(opts.extra_refuse_topics.clone());

    let inferred_name = canon_source
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("knowledge-pack");

    let slug = opts
        .slug
        .as_deref()
        .or(policy.slug.as_deref())
        .map(slugify)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let s = slugify(inferred_name);
            if s.is_empty() {
                "pack".to_string()
            } else {
                s
            }
        });

    let title = opts
        .title
        .clone()
        .or_else(|| policy.title.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| inferred_name.to_string());

    let depth = opts.depth.or(policy.depth).unwrap_or(DepthTier::Source);
    let citation_policy = opts
        .cite
        .or(policy.cite)
        .unwrap_or_else(|| depth.default_citation_policy());
    let hide_paths = depth.hides_internal_paths(citation_policy);

    let mut corpus = ingest_sources(&canon_source, &opts.extra_docs, depth, citation_policy, &policy)?;

    // Build pure-Rust architectural & call-graph Fact Cards
    let arch_cards = build_call_graph_cards(&corpus.files, depth);
    corpus.fact_card_count += arch_cards.len() as u32;
    corpus.chunks.extend(arch_cards);

    // Optional offline build-time LLM Q&A distillation (`--distill` / `--distill-only`)
    if let Some(ref llm) = opts.distill_llm {
        let distilled = run_offline_distillation(
            llm,
            &title,
            &corpus.chunks,
            opts.distill_max_chunks.max(1),
        );
        corpus.faq_count += distilled.len() as u32;
        if opts.distill_only && !distilled.is_empty() {
            corpus
                .chunks
                .retain(|c| matches!(c.kind, ChunkKind::Faq | ChunkKind::FactCard | ChunkKind::Doc));
        }
        corpus.chunks.extend(distilled);
    }

    let facts = load_and_verify_facts(
        &canon_source,
        opts.facts_path.as_deref(),
        &corpus.files,
        hide_paths,
    )?;

    // Deterministic content revision hash over all included files, depth, citation policy & facts
    let mut rev_hasher = Sha256::new();
    rev_hasher.update(b"lore-format-v2\0");
    rev_hasher.update(slug.as_bytes());
    rev_hasher.update(b"\0");
    rev_hasher.update(depth.as_str().as_bytes());
    rev_hasher.update(b"\0");
    rev_hasher.update(citation_policy.as_str().as_bytes());
    rev_hasher.update(b"\0");
    for f in &corpus.files {
        rev_hasher.update(f.stored_path.as_bytes());
        rev_hasher.update(b"\0");
        rev_hasher.update(f.sha256);
    }
    for vf in &facts {
        rev_hasher.update(vf.answer.as_bytes());
    }
    let revision: [u8; 32] = rev_hasher.finalize().into();
    let revision_hex = hex_encode(&revision);

    // Order chunks for maximum LZ77 cross-file dictionary compression inside ~64 KB clusters
    let mut chunk_order: Vec<usize> = (0..corpus.chunks.len()).collect();
    chunk_order.sort_by(|&a, &b| {
        let ca = &corpus.chunks[a];
        let cb = &corpus.chunks[b];
        let fa = &corpus.files[ca.file_id as usize];
        let fb = &corpus.files[cb.file_id as usize];
        ca.kind
            .cmp(&cb.kind)
            .then_with(|| fa.lang.cmp(&fb.lang))
            .then_with(|| fa.stored_path.cmp(&fb.stored_path))
            .then_with(|| ca.start_line.cmp(&cb.start_line))
    });

    let mut clusters: Vec<ClusterEntry> = Vec::new();
    let mut compressed_blobs: Vec<Vec<u8>> = Vec::new();
    let mut placements = vec![(0u32, 0u32, 0u32); corpus.chunks.len()];
    let mut current_raw: Vec<u8> = Vec::with_capacity(TARGET_CLUSTER_BYTES + 4096);
    let mut current_offset: u64 = HEADER_SIZE as u64;
    let mut raw_chunk_bytes = 0u64;

    let seal_cluster = |raw: &mut Vec<u8>,
                        offset: &mut u64,
                        clusters: &mut Vec<ClusterEntry>,
                        blobs: &mut Vec<Vec<u8>>|
     -> Result<(), String> {
        if raw.is_empty() {
            return Ok(());
        }
        let compressed = deflate_bytes(raw)?;
        let entry = ClusterEntry {
            offset: *offset,
            compressed_len: compressed.len() as u32,
            raw_len: raw.len() as u32,
        };
        *offset += compressed.len() as u64;
        clusters.push(entry);
        blobs.push(compressed);
        raw.clear();
        Ok(())
    };

    for &orig_idx in &chunk_order {
        let payload = corpus.chunks[orig_idx].text.as_bytes();
        if !current_raw.is_empty() && current_raw.len() + payload.len() > TARGET_CLUSTER_BYTES {
            seal_cluster(
                &mut current_raw,
                &mut current_offset,
                &mut clusters,
                &mut compressed_blobs,
            )?;
        }
        let cluster_id = clusters.len() as u32;
        let in_cluster_offset = current_raw.len() as u32;
        current_raw.extend_from_slice(payload);
        raw_chunk_bytes += payload.len() as u64;
        placements[orig_idx] = (cluster_id, in_cluster_offset, payload.len() as u32);
    }
    seal_cluster(
        &mut current_raw,
        &mut current_offset,
        &mut clusters,
        &mut compressed_blobs,
    )?;

    // Build chunk metadata, inverted BM25F index & exact-term frequency counter for glossary mining
    let mut term_postings: BTreeMap<String, Vec<Posting>> = BTreeMap::new();
    let mut exact_term_scores: BTreeMap<String, u32> = BTreeMap::new();
    let mut chunk_metas = Vec::with_capacity(corpus.chunks.len());
    let mut total_tokens = 0u64;

    for (chunk_id, raw_chunk) in corpus.chunks.iter().enumerate() {
        let cid = chunk_id as u32;
        let file = &corpus.files[raw_chunk.file_id as usize];
        let mut local: BTreeMap<String, (u16, u8)> = BTreeMap::new();

        for t in extract_index_terms(&file.stored_path) {
            if t.exact && is_glossary_candidate(&t.term) {
                *exact_term_scores.entry(t.term.clone()).or_insert(0) += 3;
            }
            let entry = local.entry(t.term).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 |= FIELD_PATH | if t.exact { FIELD_EXACT } else { 0 };
        }
        for t in extract_index_terms(&raw_chunk.scope) {
            if t.exact && is_glossary_candidate(&t.term) {
                *exact_term_scores.entry(t.term.clone()).or_insert(0) += 4;
            }
            let entry = local.entry(t.term).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 |= FIELD_SCOPE | if t.exact { FIELD_EXACT } else { 0 };
        }
        let clean_body = decode_numbered_lines(&raw_chunk.text)
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n");
        let body_terms = extract_index_terms(&clean_body);
        let body_token_count = body_terms.len().min(u16::MAX as usize) as u16;
        total_tokens += body_token_count as u64;
        for t in body_terms {
            if t.exact && is_glossary_candidate(&t.term) {
                *exact_term_scores.entry(t.term.clone()).or_insert(0) += 1;
            }
            let entry = local.entry(t.term).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 |= FIELD_BODY | if t.exact { FIELD_EXACT } else { 0 };
        }

        for (term, (tf, fields)) in local {
            term_postings.entry(term).or_default().push(Posting {
                chunk_id: cid,
                tf,
                fields,
            });
        }

        let (cluster_id, cluster_offset, byte_len) = placements[chunk_id];
        let (s_line, e_line) = if hide_paths {
            (0, 0)
        } else {
            (raw_chunk.start_line, raw_chunk.end_line)
        };
        chunk_metas.push(ChunkMeta {
            file_id: raw_chunk.file_id,
            start_line: s_line,
            end_line: e_line,
            kind: raw_chunk.kind,
            scope: raw_chunk.scope.clone(),
            cluster_id,
            cluster_offset,
            byte_len,
            token_count: body_token_count.max(1),
        });
    }

    let mut postings_buf = Vec::new();
    let mut terms = Vec::with_capacity(term_postings.len());
    for (term, plist) in term_postings {
        let doc_freq = plist.len() as u32;
        let (postings_offset, postings_len) = encode_postings(&plist, &mut postings_buf);
        terms.push(TermEntry {
            term,
            doc_freq,
            postings_offset,
            postings_len,
        });
    }

    // Build top-1200 domain glossary for fuzzy typo correction
    let mut glossary_scored: Vec<(String, u32)> = exact_term_scores.into_iter().collect();
    glossary_scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut glossary: Vec<String> = glossary_scored
        .into_iter()
        .take(1200)
        .map(|(w, _)| w)
        .collect();
    glossary.sort();

    let raw_source_bytes: u64 = corpus.files.iter().map(|f| f.raw_bytes).sum();
    let compressed_cluster_bytes: u64 = clusters.iter().map(|c| c.compressed_len as u64).sum();
    let symbol_count: u32 = corpus.files.iter().map(|f| f.symbols.len() as u32).sum();
    let mut languages: Vec<(String, u32)> = corpus
        .language_counts
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    languages.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let description = opts
        .description
        .clone()
        .or_else(|| policy.description.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| corpus.readme_summary.clone())
        .unwrap_or_else(|| format!("Knowledge pack for {}", title));
    let overview = build_ai_overview(&title, depth, &corpus, &languages, hide_paths);

    let steering = SteeringProfile {
        identity: format!("{}: {}", title, description),
        tone: opts
            .tone
            .clone()
            .or(policy.tone)
            .unwrap_or_else(|| "concise-support".to_string()),
        escalation: opts.escalation.clone().or(policy.escalation),
        refuse_topics: policy.refuse_topics,
    };

    let created_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Do not embed repo_url or source_ref if path hiding is active!
    let (stored_repo_url, stored_source_ref) = if hide_paths {
        (None, None)
    } else {
        (
            opts.repo_url
                .clone()
                .or(policy.repo_url)
                .filter(|s| !s.trim().is_empty()),
            opts.source_ref.clone().filter(|s| !s.trim().is_empty()),
        )
    };

    let manifest = PackManifest {
        slug,
        title,
        description,
        overview,
        depth,
        citation_policy,
        steering,
        glossary,
        repo_url: stored_repo_url,
        source_ref: stored_source_ref,
        created_unix,
        revision_hex,
        stats: PackStats {
            file_count: corpus.files.len() as u32,
            symbol_count,
            fact_card_count: corpus.fact_card_count,
            faq_count: corpus.faq_count,
            chunk_count: chunk_metas.len() as u32,
            cluster_count: clusters.len() as u32,
            term_count: terms.len() as u32,
            redacted_items: corpus.redacted_items,
            raw_source_bytes,
            raw_chunk_bytes,
            compressed_cluster_bytes,
        },
        languages,
        facts,
    };

    let file_metas: Vec<FileMeta> = corpus
        .files
        .into_iter()
        .map(|f| FileMeta {
            path: f.stored_path,
            lang: if hide_paths { "surface".to_string() } else { f.lang },
            kind: f.kind,
            lines: if hide_paths { 0 } else { f.line_count },
            symbols: f.symbols,
        })
        .collect();

    let avg_chunk_tokens = if chunk_metas.is_empty() {
        1.0
    } else {
        (total_tokens as f32) / (chunk_metas.len() as f32)
    };

    let pack_index = PackIndex {
        manifest: manifest.clone(),
        files: file_metas,
        chunks: chunk_metas,
        clusters,
        avg_chunk_tokens,
        terms,
        postings: postings_buf,
    };

    let index_blob = pack_index.to_binary_blob()?;
    let compressed_index = deflate_bytes(&index_blob)?;

    let header = PackHeader {
        version: FORMAT_VERSION,
        revision,
        index_offset: current_offset,
        index_len: compressed_index.len() as u64,
        chunk_count: manifest.stats.chunk_count,
        cluster_count: manifest.stats.cluster_count,
    };

    if let Some(parent) = opts.output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory '{}': {}", parent.display(), e))?;
        }
    }
    let tmp_path = opts.output_path.with_extension("lore.tmp");
    {
        let mut raw_pack = Vec::new();
        raw_pack.extend_from_slice(&header.encode());
        for blob in &compressed_blobs {
            raw_pack.extend_from_slice(blob);
        }
        raw_pack.extend_from_slice(&compressed_index);

        let final_bytes = match opts.encrypt_to {
            Some(ref target) => encrypt_lore_bytes(&raw_pack, target)?,
            None => raw_pack,
        };

        let mut out = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create '{}': {}", tmp_path.display(), e))?;
        out.write_all(&final_bytes)
            .map_err(|e| format!("Write pack failed: {}", e))?;
        out.flush().map_err(|e| format!("Flush failed: {}", e))?;
    }
    if opts.output_path.exists() {
        let _ = fs::remove_file(&opts.output_path);
    }
    fs::rename(&tmp_path, &opts.output_path).map_err(|e| {
        format!(
            "Failed to finalize pack '{}': {}",
            opts.output_path.display(),
            e
        )
    })?;

    Ok(manifest)
}

fn is_glossary_candidate(term: &str) -> bool {
    term.len() >= 5
        && term.len() <= 32
        && term.chars().any(|c| c.is_ascii_alphabetic())
        && !term.contains("://")
}

fn run_offline_distillation(
    llm: &CpuLlmClient,
    project_title: &str,
    chunks: &[RawChunk],
    max_chunks: usize,
) -> Vec<RawChunk> {
    let mut distilled = Vec::new();
    for ch in chunks.iter().take(max_chunks) {
        let plain = decode_numbered_lines(&ch.text)
            .into_iter()
            .map(|(_, l)| l)
            .collect::<Vec<_>>()
            .join(" ");
        if plain.len() < 40 {
            continue;
        }
        if let Ok(pairs) = llm.distill_qa_pairs(project_title, &ch.scope, &plain) {
            for (q, a) in pairs {
                let encoded = encode_numbered_lines(&[
                    (ch.start_line, format!("Q: {}", q)),
                    (ch.start_line, format!("A: {}", a)),
                ]);
                distilled.push(RawChunk {
                    file_id: ch.file_id,
                    start_line: ch.start_line,
                    end_line: ch.end_line,
                    kind: ChunkKind::Faq,
                    scope: if ch.scope.is_empty() {
                        "Distilled FAQ".to_string()
                    } else {
                        format!("FAQ :: {}", ch.scope)
                    },
                    text: encoded,
                });
            }
        }
    }
    distilled
}

fn build_ai_overview(
    title: &str,
    depth: DepthTier,
    corpus: &IngestedCorpus,
    languages: &[(String, u32)],
    hide_paths: bool,
) -> String {
    if hide_paths {
        return format!(
            "{} (depth={}): {} public surface modules, {} FAQ/Fact cards.",
            title,
            depth.as_str(),
            corpus.files.len(),
            corpus.faq_count + corpus.fact_card_count
        );
    }
    let mut top_dirs: BTreeMap<String, u32> = BTreeMap::new();
    for f in &corpus.files {
        let top = f.stored_path.split('/').next().unwrap_or(&f.stored_path);
        *top_dirs.entry(top.to_string()).or_insert(0) += 1;
    }
    let mut dirs_vec: Vec<(String, u32)> = top_dirs.into_iter().collect();
    dirs_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let langs_str = languages
        .iter()
        .take(6)
        .map(|(l, n)| format!("{} ({})", l, n))
        .collect::<Vec<_>>()
        .join(", ");
    let dirs_str = dirs_vec
        .iter()
        .take(8)
        .map(|(d, n)| {
            if *n > 1 {
                format!("{}/ ({})", d, n)
            } else {
                d.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{} (depth={}): {} files across [{}]. Top modules/roots: {}.",
        title,
        depth.as_str(),
        corpus.files.len(),
        langs_str,
        dirs_str
    )
}

fn load_and_verify_facts(
    source_root: &Path,
    explicit_facts: Option<&Path>,
    ingested_files: &[IngestedFile],
    hide_paths: bool,
) -> Result<Vec<VerifiedFact>, String> {
    let candidate = match explicit_facts {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let p1 = source_root.join(".lore-facts.json");
            let p2 = source_root.join(".zik-facts.json");
            if p1.is_file() {
                Some(p1)
            } else if p2.is_file() {
                Some(p2)
            } else {
                None
            }
        }
    };
    let Some(path) = candidate else {
        return Ok(Vec::new());
    };
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read facts file '{}': {}", path.display(), e))?;
    let specs: Vec<FactSpec> = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in facts file '{}': {}", path.display(), e))?;

    let mut file_map: BTreeMap<&str, &IngestedFile> = BTreeMap::new();
    for f in ingested_files {
        file_map.insert(f.orig_rel_path.as_str(), f);
    }

    let mut verified = Vec::new();
    'spec_loop: for spec in specs {
        if spec.match_all.is_empty() || spec.anchors.is_empty() {
            continue;
        }
        let mut refs = Vec::new();
        for (rel_file, anchor) in &spec.anchors {
            let Some(ing_file) = file_map.get(rel_file.as_str()) else {
                continue 'spec_loop;
            };
            let needle = anchor.to_ascii_lowercase();
            let found_line = ing_file
                .raw_lines
                .iter()
                .enumerate()
                .find(|(_, l)| l.to_ascii_lowercase().contains(&needle))
                .map(|(i, _)| (i + 1) as u32);
            let Some(ln) = found_line else {
                continue 'spec_loop;
            };
            refs.push(SourceRef {
                path: ing_file.stored_path.clone(),
                start_line: if hide_paths { 0 } else { ln },
                end_line: if hide_paths { 0 } else { ln },
                url: None,
            });
        }
        verified.push(VerifiedFact {
            match_all: spec.match_all,
            answer: spec.answer,
            sources: refs,
        });
    }
    Ok(verified)
}

pub fn deflate_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data)
        .map_err(|e| format!("Deflate compression error: {}", e))?;
    enc.finish()
        .map_err(|e| format!("Deflate finalize error: {}", e))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}
